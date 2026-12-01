//! Cross-platform read-only WAL integrity and deterministic replay verifier (`tts-box wal verify`, `contract/boxes.md` §1, §8.2).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::File;
use std::path::PathBuf;
use std::process::Child;

use rusqlite::{Connection, ErrorCode, OpenFlags};

use super::super::config::{self, Manifest};
use super::super::json::{Json, Kind, quoted};
use super::super::peer::{Lines, Writer};
use super::super::replay::{engine_ok, format_spawn_body, start_pure_engine, sync_call};
use super::super::wal::{SnapHashView, TurnHashView, has_column, verify_hash_chains};
use super::super::wal::{SnapshotRow, TurnRow};

fn parse_verify_args(args: &[OsString]) -> Result<(bool, PathBuf, PathBuf), String> {
    let (mut json_mode, mut pos) = (false, Vec::new());
    for arg in args {
        let s = arg.to_str().ok_or("invalid UTF-8 argument")?;
        if s == "--json" {
            if std::mem::replace(&mut json_mode, true) {
                return Err("--json given more than once".into());
            }
        } else if s.is_empty() || s.starts_with('-') {
            return Err(format!("unknown wal verify flag {s:?}"));
        } else {
            pos.push(PathBuf::from(s));
        }
    }
    if pos.len() != 2 {
        return Err("usage: tts-box wal verify [--json] <manifest> <db>".into());
    }
    let db = pos.pop().expect("two positional args checked");
    Ok((
        json_mode,
        pos.pop().expect("two positional args checked"),
        db,
    ))
}

fn json_eq(a: &Json<'_>, b: &Json<'_>) -> bool {
    match (&a.kind, &b.kind) {
        (Kind::Null, Kind::Null) => true,
        (Kind::Bool(x), Kind::Bool(y)) => x == y,
        (Kind::Number(x), Kind::Number(y)) => x == y,
        (Kind::String(x), Kind::String(y)) => x == y,
        (Kind::Array(xs), Kind::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| json_eq(x, y))
        }
        (Kind::Object(xs), Kind::Object(ys)) => {
            xs.len() == ys.len()
                && xs.iter().all(|(kx, vx)| {
                    ys.iter()
                        .find(|(ky, _)| ky == kx)
                        .is_some_and(|(_, vy)| json_eq(vx, vy))
                })
        }
        _ => false,
    }
}

fn emit_report(
    json: bool,
    integrity: &str,
    chain: &str,
    counts: (u64, u64, u64),
    errors: &[String],
) -> i32 {
    let (turns, snaps, verified) = counts;
    let ok = integrity == "ok" && chain != "broken" && errors.is_empty();
    if json {
        let errs = errors
            .iter()
            .map(|e| quoted(e))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            r#"{{"ok":{ok},"integrity":{},"chain":{},"turns":{turns},"snapshots":{snaps},"verifiedSnapshots":{verified},"errors":[{errs}]}}"#,
            quoted(integrity),
            quoted(chain)
        );
    } else {
        let tag = if ok { "ok" } else { "FAILED" };
        println!(
            "tts-box wal verify: {tag} (integrity={integrity}, chain={chain}, turns={turns}, snapshots={snaps}, verifiedSnapshots={verified})"
        );
        errors.iter().for_each(|e| println!("  error: {e}"));
    }
    i32::from(!ok)
}

fn expected_actor_spec(m: &Manifest, process: &str) -> Option<(String, Option<u64>)> {
    if let Some((pool_name, key)) = process.split_once(':') {
        let p = (!key.is_empty()).then(|| m.pools.iter().find(|p| p.name == pool_name))??;
        Some((p.kind.clone(), p.cap))
    } else {
        let p = m.processes.iter().find(|p| p.name == process)?;
        let f = p.program.file_name()?.to_string_lossy();
        Some((f.strip_suffix(".ts").unwrap_or(&f).into(), None))
    }
}

type Migrations = HashMap<String, (u64, u64)>;

struct VerifyEngine<'a> {
    manifest: &'a Manifest,
    engine: Child,
    input: Writer,
    output: Lines,
    req_id: u64,
    alive: HashMap<String, bool>,
    verified: u64,
    visited: BTreeSet<(String, u64)>,
    pending_snaps: BTreeMap<(u64, String), SnapshotRow>,
    migrations: &'a Migrations,
    errors: Vec<String>,
}

impl<'a> VerifyEngine<'a> {
    fn call_op(&mut self, body: &str) -> Result<String, String> {
        let id = self.req_id;
        self.req_id += 1;
        let line = format!(r#"{{"id":{id},{body}}}"#);
        sync_call(
            &mut self.engine,
            &mut self.input,
            &mut self.output,
            &line,
            self.manifest.depth,
        )
    }

    fn alive(&self, name: &str) -> bool {
        self.alive.get(name) == Some(&true)
    }

    fn stop(&mut self, name: &str) -> Result<(), String> {
        let _ = self.call_op(&format!(r#""op":"stop","name":{}"#, quoted(name)))?;
        self.alive.insert(name.into(), false);
        Ok(())
    }

    fn spawn(
        &mut self,
        name: &str,
        kind: &str,
        cap: Option<u64>,
        state: Option<&str>,
    ) -> Result<(), String> {
        if self.alive(name) {
            self.stop(name)?;
        }
        let resp = self.call_op(&format_spawn_body(kind, name, cap, state))?;
        let ok = engine_ok(&resp, self.manifest.depth);
        self.alive.insert(name.into(), ok);
        ok.then_some(())
            .ok_or_else(|| format!("spawn {name:?} failed: {resp}"))
    }

    fn check_snap(&mut self, s: &SnapshotRow, prefix: Result<(), String>) {
        let res = prefix.and_then(|()| {
            let ctx = format!("snapshot for {:?} at seq {}", s.process, s.snap_seq);
            if !self.alive(&s.process) {
                return Err(format!("{ctx}: process is not live at that sequence"));
            }
            let d = self.manifest.depth;
            let stored = Json::parse(&s.state_json, d)
                .ok_or_else(|| format!("{ctx}: invalid stored JSON state"))?;
            let resp =
                self.call_op(&format!(r#""op":"snapshot","name":{}"#, quoted(&s.process)))?;
            let parsed =
                Json::parse(&resp, d).ok_or_else(|| format!("{ctx}: malformed engine reply"))?;
            if let Some(err) = parsed.get("error").and_then(Json::text) {
                return Err(format!("{ctx}: engine returned error {err}"));
            }
            let live = parsed
                .get("state")
                .ok_or_else(|| format!("{ctx}: missing state in engine reply"))?;
            if !json_eq(live, &stored) {
                return Err(format!(
                    "snapshot mismatch for {:?} at seq {}: replayed {} != stored {}",
                    s.process, s.snap_seq, live.raw, s.state_json
                ));
            }
            Ok(())
        });
        match res {
            Ok(()) => self.verified += 1,
            Err(e) => self.errors.push(e),
        }
        self.visited.insert((s.process.clone(), s.snap_seq));
    }

    fn drain_snaps(&mut self, max_seq: u64, inclusive: bool) {
        let keys: Vec<_> = self
            .pending_snaps
            .keys()
            .take_while(|(s, _)| {
                if inclusive {
                    *s <= max_seq
                } else {
                    *s < max_seq
                }
            })
            .cloned()
            .collect();
        for k in keys {
            if let Some(s) = self.pending_snaps.remove(&k) {
                self.check_snap(&s, Ok(()));
            }
        }
    }

    fn replay_turn(&mut self, t: &TurnRow) -> bool {
        let ctx = format!("turn seq {} on {:?}", t.seq, t.process);
        let recorded_before_migration = self
            .migrations
            .get(&t.process)
            .is_some_and(|(_, last_seq)| t.seq <= *last_seq);
        let known_errors = self.errors.len();
        if !self.alive(&t.process)
            && let Err(e) = self.spawn(&t.process, &t.kind, t.cap, None)
        {
            self.errors.push(format!("turn seq {}: {e}", t.seq));
            return true;
        }
        let body = format!(
            r#""op":"send","to":{},"msg":{}"#,
            quoted(&t.process),
            t.envelope_json
        );
        let resp = match self.call_op(&body) {
            Ok(r) => r,
            Err(e) => {
                self.errors.push(format!("{ctx}: {e}"));
                return false;
            }
        };
        let Some(parsed) = Json::parse(&resp, self.manifest.depth) else {
            self.errors.push(format!("{ctx}: malformed engine reply"));
            return false;
        };
        if let Some(code) = parsed.get("error").map(|v| v.text().unwrap_or("unknown")) {
            if code == "ended" {
                let reason = parsed.get("reason").and_then(Json::text).unwrap_or("error");
                let _ = self.stop(&t.process);
                if t.effect_kind != "ended" || t.effect_json != reason {
                    self.errors
                        .push(format!("{ctx}: unexpected actor ended ({reason})"));
                }
            } else {
                self.errors
                    .push(format!("{ctx}: unexpected replay error {code} ({resp})"));
            }
        } else if let [(ek, ev)] = parsed.get("reply").map_or(&[][..], Json::entries) {
            if ek != &t.effect_kind {
                self.errors.push(format!(
                    "{ctx}: replayed effect {ek:?} != recorded {:?}",
                    t.effect_kind
                ));
            } else if Json::parse(&t.effect_json, self.manifest.depth)
                .is_some_and(|e| !json_eq(ev, &e))
            {
                self.errors.push(format!(
                    "{ctx}: replayed effect payload {} != recorded {}",
                    ev.raw, t.effect_json
                ));
            }
            if ek == "stop" {
                let _ = self.stop(&t.process);
            }
        } else {
            self.errors
                .push(format!("{ctx}: unexpected engine response {resp}"));
        }
        if recorded_before_migration {
            self.errors.truncate(known_errors);
        }
        true
    }

    fn verify_replay(
        &mut self,
        turns: &[TurnRow],
        first_seq: &HashMap<String, u64>,
        snaps: &BTreeMap<String, Vec<&SnapshotRow>>,
    ) {
        for p in &self.manifest.processes {
            let f = p
                .program
                .file_name()
                .expect("program file name")
                .to_string_lossy();
            if let Err(e) = self.spawn(&p.name, f.strip_suffix(".ts").unwrap_or(&f), None, None) {
                self.errors.push(e);
            }
        }
        for (proc_name, list) in snaps {
            let ft = first_seq.get(proc_name).copied();
            for &s in list {
                let migrated = self
                    .migrations
                    .get(proc_name)
                    .is_some_and(|(snap_seq, _)| *snap_seq == s.snap_seq);
                if s.snap_seq == 0 && !migrated {
                    let r = if self.alive(proc_name) {
                        Ok(())
                    } else {
                        self.spawn(proc_name, &s.kind, s.cap, None)
                    };
                    self.check_snap(s, r);
                } else if migrated || ft.is_none_or(|f| s.snap_seq < f) {
                    let r = self.spawn(proc_name, &s.kind, s.cap, Some(&s.state_json));
                    self.check_snap(s, r);
                } else {
                    self.pending_snaps
                        .insert((s.snap_seq, proc_name.clone()), s.clone());
                }
            }
        }
        let max_seq = turns.last().map_or(0, |t| t.seq);
        for t in turns {
            self.drain_snaps(t.seq, false);
            if !self.replay_turn(t) {
                break;
            }
            self.drain_snaps(t.seq, true);
        }
        for ((s_seq, _), s) in std::mem::take(&mut self.pending_snaps) {
            if self.visited.contains(&(s.process.clone(), s_seq)) {
                continue;
            }
            if s_seq > max_seq {
                self.errors.push(format!(
                    "snapshot for {:?} at seq {s_seq} exceeds latest WAL turn seq {max_seq}",
                    s.process
                ));
            } else {
                self.check_snap(&s, Ok(()));
            }
        }
    }
}

fn check_opt_cap(raw: Option<i64>, ctx: &str, errors: &mut Vec<String>) -> Option<u64> {
    match raw {
        None => None,
        Some(c) if c >= 1 => Some(c as u64),
        Some(c) => {
            errors.push(format!("{ctx}: invalid cap {c}"));
            None
        }
    }
}

fn read_table(
    conn: &Connection,
    table: &str,
    sql: &str,
    errors: &mut Vec<String>,
    mut on_row: impl FnMut(&rusqlite::Row<'_>, &mut Vec<String>) -> rusqlite::Result<()>,
) {
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(e) => return errors.push(format!("failed preparing {table} query: {e}")),
    };
    let mut rows = match stmt.query([]) {
        Ok(r) => r,
        Err(e) => return errors.push(format!("failed querying {table}: {e}")),
    };
    loop {
        match rows.next() {
            Ok(Some(r)) => {
                if let Err(e) = on_row(r, errors) {
                    errors.push(format!("failed reading {table} row: {e}"));
                }
            }
            Ok(None) => break,
            Err(e) => {
                errors.push(format!("failed reading {table} row: {e}"));
                break;
            }
        }
    }
}

fn read_turns_and_snapshots(
    conn: &Connection,
    errors: &mut Vec<String>,
) -> (Vec<TurnRow>, Vec<SnapshotRow>) {
    let (mut turns, mut prev_seq, mut snaps) = (Vec::new(), 0u64, Vec::new());
    let has_turn_hash = has_column(conn, "wal_turns", "row_hash");
    let turns_sql = if has_turn_hash {
        "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json, prev_hash, row_hash FROM wal_turns ORDER BY rowid ASC"
    } else {
        "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json FROM wal_turns ORDER BY rowid ASC"
    };
    read_table(conn, "wal_turns", turns_sql, errors, |r, errs| {
        let (raw_seq, raw_wf): (i64, i64) = (r.get(0)?, r.get(1)?);
        let (process, kind, raw_cap): (String, String, Option<i64>) =
            (r.get(2)?, r.get(3)?, r.get(4)?);
        let (envelope_json, effect_kind, effect_json) = (r.get(5)?, r.get(6)?, r.get(7)?);
        let (prev_hash, row_hash) = if has_turn_hash {
            (r.get(8).unwrap_or_default(), r.get(9).unwrap_or_default())
        } else {
            (String::new(), String::new())
        };
        if raw_seq < 1 {
            errs.push(format!("invalid non-positive wal_turns.seq {raw_seq}"));
            return Ok(());
        }
        let seq = raw_seq as u64;
        if seq <= prev_seq {
            errs.push(format!(
                "non-monotonic wal_turns.seq {seq} after {prev_seq}"
            ));
        } else {
            prev_seq = seq;
        }
        if raw_wf < 1 {
            errs.push(format!("turn seq {seq}: invalid workflow_id {raw_wf}"));
        }
        let cap = check_opt_cap(raw_cap, &format!("turn seq {seq}"), errs);
        turns.push(TurnRow {
            seq,
            workflow_id: raw_wf.max(0) as u64,
            process,
            kind,
            cap,
            envelope_json,
            effect_kind,
            effect_json,
            prev_hash,
            row_hash,
        });
        Ok(())
    });
    let has_snap_hash = has_column(conn, "wal_snapshots", "turn_hash");
    let snaps_sql = if has_snap_hash {
        "SELECT process, snap_seq, kind, cap, state_json, turn_hash, schema_hash FROM wal_snapshots ORDER BY process ASC, snap_seq ASC"
    } else {
        "SELECT process, snap_seq, kind, cap, state_json FROM wal_snapshots ORDER BY process ASC, snap_seq ASC"
    };
    read_table(conn, "wal_snapshots", snaps_sql, errors, |r, errs| {
        let (process, raw_seq, kind, raw_cap, state_json): (
            String,
            i64,
            String,
            Option<i64>,
            String,
        ) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
        let (turn_hash, schema_hash) = if has_snap_hash {
            (r.get(5).unwrap_or_default(), r.get(6).unwrap_or_default())
        } else {
            (String::new(), String::new())
        };
        if raw_seq < 0 {
            errs.push(format!(
                "snapshot for {process:?} has negative snap_seq {raw_seq}"
            ));
            return Ok(());
        }
        let cap = check_opt_cap(
            raw_cap,
            &format!("snapshot for {process:?} at seq {raw_seq}"),
            errs,
        );
        snaps.push(SnapshotRow {
            process,
            snap_seq: raw_seq as u64,
            kind,
            cap,
            state_json,
            turn_hash,
            schema_hash,
        });
        Ok(())
    });
    (turns, snaps)
}

fn check_spec(
    m: &Manifest,
    process: &str,
    kind: &str,
    cap: Option<u64>,
    lbl: &str,
    seq: u64,
    errors: &mut Vec<String>,
) {
    match expected_actor_spec(m, process) {
        Some((ek, ec)) if ek == kind && ec == cap => {}
        Some((ek, ec)) => errors.push(format!(
            "{lbl}: recorded kind/cap ({kind:?}, {cap:?}) != manifest ({ek:?}, {ec:?})"
        )),
        None => {
            let w = if lbl.starts_with("turn") {
                "turn"
            } else {
                "snapshot"
            };
            errors.push(format!(
                "{w} at seq {seq}: unknown process {process:?} in manifest"
            ));
        }
    }
}

fn read_migrations(conn: &Connection, snaps: &[SnapshotRow]) -> Migrations {
    let mut migrations = Migrations::new();
    let Ok(mut stmt) = conn.prepare("SELECT k, v FROM wal_meta WHERE k LIKE 'migrated:%'") else {
        return migrations;
    };
    let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
    else {
        return migrations;
    };
    for (key, value) in rows.flatten() {
        let Some((process, snap_seq)) = key["migrated:".len()..]
            .rsplit_once(':')
            .and_then(|(process, seq)| Some((process, seq.parse::<u64>().ok()?)))
        else {
            continue;
        };
        let last_seq = value
            .rsplit_once('@')
            .and_then(|(_, seq)| seq.parse().ok())
            .unwrap_or(snap_seq);
        let stored = snaps
            .iter()
            .any(|s| s.process == process && s.snap_seq == snap_seq);
        let newest = migrations
            .get(process)
            .is_none_or(|(known, _)| snap_seq > *known);
        if stored && newest {
            migrations.insert(process.to_string(), (snap_seq, last_seq));
        }
    }
    migrations
}

fn replay_and_verify(
    m: &Manifest,
    turns: &[TurnRow],
    snaps: &[SnapshotRow],
    migrations: &Migrations,
    errors: &mut Vec<String>,
) -> u64 {
    let migrated_at = |process: &str| migrations.get(process).map_or(0, |(snap_seq, _)| *snap_seq);
    let mut first_seq: HashMap<String, u64> = HashMap::new();
    let mut replayed = Vec::new();
    for t in turns {
        let lbl = format!("turn seq {} on {:?}", t.seq, t.process);
        if t.seq > migrated_at(&t.process) {
            first_seq.entry(t.process.clone()).or_insert(t.seq);
            replayed.push(t.clone());
        }
        if Json::parse(&t.envelope_json, m.depth).is_none() {
            errors.push(format!("{lbl}: invalid JSON in envelope_json"));
        }
        match t.effect_kind.as_str() {
            "reply" | "stop" | "ask" | "peer" | "http" | "timer" | "kv" | "crypto" => {
                if Json::parse(&t.effect_json, m.depth).is_none() {
                    errors.push(format!("{lbl}: invalid JSON in effect_json"));
                }
            }
            "ended" if t.effect_json.is_empty() => {
                errors.push(format!("{lbl}: empty ended reason"))
            }
            "ended" => {}
            other => errors.push(format!("{lbl}: unknown effect_kind {other:?}")),
        }
        check_spec(m, &t.process, &t.kind, t.cap, &lbl, t.seq, errors);
    }
    let mut by_proc: BTreeMap<String, Vec<&SnapshotRow>> = BTreeMap::new();
    for s in snaps {
        let lbl = format!("snapshot for {:?} at seq {}", s.process, s.snap_seq);
        if Json::parse(&s.state_json, m.depth).is_none() {
            errors.push(format!("{lbl}: state_json is not valid JSON"));
        }
        check_spec(m, &s.process, &s.kind, s.cap, &lbl, s.snap_seq, errors);
        if s.snap_seq >= migrated_at(&s.process) {
            by_proc.entry(s.process.clone()).or_default().push(s);
        }
    }
    if !errors.is_empty() {
        return 0;
    }
    let (engine, input, output) = match start_pure_engine(m) {
        Ok(e) => e,
        Err(e) => {
            errors.push(format!("failed starting tts run for verification: {e}"));
            return 0;
        }
    };
    let mut v = VerifyEngine {
        manifest: m,
        engine,
        input,
        output,
        req_id: 1,
        alive: HashMap::new(),
        verified: 0,
        visited: BTreeSet::new(),
        pending_snaps: BTreeMap::new(),
        migrations,
        errors: Vec::new(),
    };
    v.verify_replay(&replayed, &first_seq, &by_proc);
    errors.extend(v.errors);
    let _ = (v.engine.kill(), v.engine.wait());
    v.verified
}

pub(crate) fn run_verify_cli(args: &[OsString]) -> Result<i32, String> {
    let (json, m_path, db_path) = parse_verify_args(args)?;
    let manifest = config::read_with_db(&m_path, Some(&db_path))?;
    if !db_path.is_file() {
        return Err(format!(
            "{}: database file does not exist",
            db_path.display()
        ));
    }
    File::open(&db_path).map_err(|e| format!("{}: {e}", db_path.display()))?;
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("{}: {e}", db_path.display()))?;
    let mut errors = Vec::new();
    let check_res: Result<Vec<String>, _> = conn
        .prepare("PRAGMA integrity_check")
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect());
    let integrity = match check_res {
        Ok(rows) if rows.len() == 1 && rows[0] == "ok" => "ok".to_string(),
        Ok(rows) => {
            let msg = if rows.is_empty() {
                "empty integrity_check result".into()
            } else {
                rows.join("; ")
            };
            errors.push(format!("SQLite integrity_check failed: {msg}"));
            msg
        }
        Err(e) => {
            if matches!(
                e.sqlite_error_code(),
                Some(ErrorCode::NotADatabase | ErrorCode::CannotOpen)
            ) {
                return Err(format!("{}: {e}", db_path.display()));
            }
            let msg = e.to_string();
            errors.push(format!("SQLite integrity_check error: {msg}"));
            return Ok(emit_report(json, &msg, "broken", (0, 0, 0), &errors));
        }
    };
    let tables: i64 = match conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('wal_turns', 'wal_snapshots')",
        [],
        |r| r.get(0),
    ) {
        Ok(n) => n,
        Err(e) => {
            errors.push(format!("failed reading sqlite_master: {e}"));
            return Ok(emit_report(json, &integrity, "broken", (0, 0, 0), &errors));
        }
    };
    if tables != 2 {
        errors.push(format!(
            "{}: missing wal_turns or wal_snapshots table",
            db_path.display()
        ));
        return Ok(emit_report(json, &integrity, "broken", (0, 0, 0), &errors));
    }
    let (turns, snaps) = read_turns_and_snapshots(&conn, &mut errors);
    let verified = if integrity == "ok" {
        let migrations = read_migrations(&conn, &snaps);
        replay_and_verify(&manifest, &turns, &snaps, &migrations, &mut errors)
    } else {
        0
    };
    let turn_views: Vec<TurnHashView<'_>> = turns
        .iter()
        .map(|t| TurnHashView {
            seq: t.seq,
            workflow_id: t.workflow_id,
            process: &t.process,
            kind: &t.kind,
            cap: t.cap,
            envelope_json: &t.envelope_json,
            effect_kind: &t.effect_kind,
            effect_json: &t.effect_json,
            prev_hash: &t.prev_hash,
            row_hash: &t.row_hash,
        })
        .collect();
    let snap_views: Vec<SnapHashView<'_>> = snaps
        .iter()
        .map(|s| SnapHashView {
            process: &s.process,
            snap_seq: s.snap_seq,
            turn_hash: &s.turn_hash,
        })
        .collect();
    let chain = if integrity == "ok" {
        verify_hash_chains(&conn, &turn_views, &snap_views, &mut errors)
    } else {
        "broken"
    };
    Ok(emit_report(
        json,
        &integrity,
        chain,
        (turns.len() as u64, snaps.len() as u64, verified),
        &errors,
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::super::super::json::{DEPTH, Json};
    use super::{json_eq, parse_verify_args};

    #[test]
    fn parses_wal_verify_cli_flags_in_any_order_and_compares_canonical_json() {
        for valid in [
            vec!["--json", "m.json", "s.db"],
            vec!["m.json", "--json", "s.db"],
            vec!["m.json", "s.db", "--json"],
        ] {
            let os: Vec<OsString> = valid.into_iter().map(OsString::from).collect();
            assert_eq!(
                parse_verify_args(&os).unwrap(),
                (true, PathBuf::from("m.json"), PathBuf::from("s.db"))
            );
        }
        assert_eq!(
            parse_verify_args(&[OsString::from("m.json"), OsString::from("s.db")]).unwrap(),
            (false, PathBuf::from("m.json"), PathBuf::from("s.db"))
        );
        for bad in [
            vec![],
            vec!["m.json"],
            vec!["m.json", "s.db", "extra"],
            vec!["--json", "--json", "m.json", "s.db"],
            vec!["--unknown", "m.json", "s.db"],
        ] {
            let os: Vec<OsString> = bad.into_iter().map(OsString::from).collect();
            assert!(parse_verify_args(&os).is_err());
        }

        let a = Json::parse(r#"{"b": [1, true], "a": "ok"}"#, DEPTH).unwrap();
        let b = Json::parse(r#"{"a":"ok","b":[1.0,true]}"#, DEPTH).unwrap();
        let c = Json::parse(r#"{"a":"ok","b":[2,true]}"#, DEPTH).unwrap();
        assert!(json_eq(&a, &b));
        assert!(!json_eq(&a, &c));
    }
}
