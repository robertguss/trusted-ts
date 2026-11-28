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
use super::super::wal::{SnapshotRow, TurnRow};

fn parse_verify_args(args: &[OsString]) -> Result<(bool, PathBuf, PathBuf), String> {
    let mut json_mode = false;
    let mut positional: Vec<PathBuf> = Vec::new();
    for arg in args {
        let s = arg
            .to_str()
            .ok_or_else(|| "invalid UTF-8 argument".to_string())?;
        if s == "--json" {
            if json_mode {
                return Err("--json given more than once".to_string());
            }
            json_mode = true;
        } else if s.is_empty() || s.starts_with('-') {
            return Err(format!("unknown wal verify flag {s:?}"));
        } else {
            positional.push(PathBuf::from(s));
        }
    }
    if positional.len() != 2 {
        return Err("usage: tts-box wal verify [--json] <manifest> <db>".to_string());
    }
    let db = positional.pop().expect("two positional args checked");
    let manifest = positional.pop().expect("two positional args checked");
    Ok((json_mode, manifest, db))
}

fn json_eq(a: &Json<'_>, b: &Json<'_>) -> bool {
    match (&a.kind, &b.kind) {
        (Kind::Null, Kind::Null) => true,
        (Kind::Bool(x), Kind::Bool(y)) => x == y,
        (Kind::Number(x), Kind::Number(y)) => x == y,
        (Kind::String(x), Kind::String(y)) => x == y,
        (Kind::Array(xs), Kind::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| json_eq(x, y))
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

fn emit_verify_report(
    json_mode: bool,
    integrity: &str,
    turns: u64,
    snapshots: u64,
    verified: u64,
    errors: &[String],
) -> i32 {
    let ok = integrity == "ok" && errors.is_empty();
    if json_mode {
        let errs = errors
            .iter()
            .map(|e| quoted(e))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            r#"{{"ok":{ok},"integrity":{},"turns":{turns},"snapshots":{snapshots},"verifiedSnapshots":{verified},"errors":[{errs}]}}"#,
            quoted(integrity)
        );
    } else {
        let tag = if ok { "ok" } else { "FAILED" };
        println!(
            "tts-box wal verify: {tag} (integrity={integrity}, turns={turns}, snapshots={snapshots}, verifiedSnapshots={verified})"
        );
        for err in errors {
            println!("  error: {err}");
        }
    }
    i32::from(!ok)
}

fn query_integrity_check(conn: &Connection) -> Result<Vec<String>, rusqlite::Error> {
    let mut stmt = conn.prepare("PRAGMA integrity_check")?;
    stmt.query_map([], |r| r.get::<_, String>(0))?.collect()
}

fn expected_actor_spec(manifest: &Manifest, process: &str) -> Option<(String, Option<u64>, bool)> {
    if let Some((pool_name, key)) = process.split_once(':') {
        let pool =
            (!key.is_empty()).then(|| manifest.pools.iter().find(|p| p.name == pool_name))??;
        Some((pool.kind.clone(), pool.cap, true))
    } else {
        let proc_def = manifest.processes.iter().find(|p| p.name == process)?;
        let file = proc_def.program.file_name()?.to_string_lossy();
        Some((
            file.strip_suffix(".ts").unwrap_or(&file).to_string(),
            None,
            false,
        ))
    }
}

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
    errors: Vec<String>,
}

impl<'a> VerifyEngine<'a> {
    fn start(manifest: &'a Manifest) -> Result<Self, String> {
        let (engine, input, output) = start_pure_engine(manifest)?;
        Ok(Self {
            manifest,
            engine,
            input,
            output,
            req_id: 1,
            alive: HashMap::new(),
            verified: 0,
            visited: BTreeSet::new(),
            pending_snaps: BTreeMap::new(),
            errors: Vec::new(),
        })
    }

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

    fn is_alive(&self, proc_name: &str) -> bool {
        self.alive.get(proc_name) == Some(&true)
    }

    fn spawn_actor(
        &mut self,
        proc_name: &str,
        kind: &str,
        cap: Option<u64>,
        state_json: Option<&str>,
    ) -> Result<(), String> {
        if self.is_alive(proc_name) {
            self.stop_actor(proc_name)?;
        }
        let resp = self.call_op(&format_spawn_body(kind, proc_name, cap, state_json))?;
        let ok = engine_ok(&resp, self.manifest.depth);
        self.alive.insert(proc_name.to_string(), ok);
        if ok {
            Ok(())
        } else {
            Err(format!("spawn {proc_name:?} failed: {resp}"))
        }
    }

    fn stop_actor(&mut self, proc_name: &str) -> Result<(), String> {
        let _ = self.call_op(&format!(r#""op":"stop","name":{}"#, quoted(proc_name)))?;
        self.alive.insert(proc_name.to_string(), false);
        Ok(())
    }

    fn check_snapshot(&mut self, snap: &SnapshotRow) -> Result<(), String> {
        let ctx = format!("snapshot for {:?} at seq {}", snap.process, snap.snap_seq);
        if !self.is_alive(&snap.process) {
            return Err(format!("{ctx}: process is not live at that sequence"));
        }
        let stored = Json::parse(&snap.state_json, self.manifest.depth)
            .ok_or_else(|| format!("{ctx}: invalid stored JSON state"))?;
        let resp = self.call_op(&format!(
            r#""op":"snapshot","name":{}"#,
            quoted(&snap.process)
        ))?;
        let parsed = Json::parse(&resp, self.manifest.depth)
            .ok_or_else(|| format!("{ctx}: malformed engine reply"))?;
        if let Some(err) = parsed.get("error").and_then(Json::text) {
            return Err(format!("{ctx}: engine returned error {err}"));
        }
        let live = parsed
            .get("state")
            .ok_or_else(|| format!("{ctx}: missing state in engine reply"))?;
        if !json_eq(live, &stored) {
            return Err(format!(
                "snapshot mismatch for {:?} at seq {}: replayed {} != stored {}",
                snap.process, snap.snap_seq, live.raw, snap.state_json
            ));
        }
        Ok(())
    }

    fn record_snap_check(&mut self, snap: &SnapshotRow, prefix: Result<(), String>) {
        match prefix.and_then(|()| self.check_snapshot(snap)) {
            Ok(()) => self.verified += 1,
            Err(e) => self.errors.push(e),
        }
        self.visited.insert((snap.process.clone(), snap.snap_seq));
    }

    fn drain_pending_snaps(&mut self, max_seq: u64, inclusive: bool) {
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
        for key in keys {
            if let Some(snap) = self.pending_snaps.remove(&key) {
                self.record_snap_check(&snap, Ok(()));
            }
        }
    }

    fn verify_replay(
        &mut self,
        turns: &[TurnRow],
        first_turn_seq: &HashMap<String, u64>,
        snaps_by_proc: &BTreeMap<String, Vec<&SnapshotRow>>,
    ) {
        for proc_def in &self.manifest.processes {
            let file = proc_def
                .program
                .file_name()
                .expect("program file name")
                .to_string_lossy();
            let kind = file.strip_suffix(".ts").unwrap_or(&file);
            if let Err(e) = self.spawn_actor(&proc_def.name, kind, None, None) {
                self.errors.push(e);
            }
        }
        for (proc_name, proc_snaps) in snaps_by_proc {
            let first_seq = first_turn_seq.get(proc_name).copied();
            for &snap in proc_snaps {
                if snap.snap_seq == 0 {
                    let p = if self.is_alive(proc_name) {
                        Ok(())
                    } else {
                        self.spawn_actor(proc_name, &snap.kind, snap.cap, None)
                    };
                    self.record_snap_check(snap, p);
                } else if first_seq.is_none_or(|ft| snap.snap_seq < ft) {
                    let p =
                        self.spawn_actor(proc_name, &snap.kind, snap.cap, Some(&snap.state_json));
                    self.record_snap_check(snap, p);
                } else {
                    self.pending_snaps
                        .insert((snap.snap_seq, proc_name.clone()), snap.clone());
                }
            }
        }
        let max_turn_seq = turns.last().map_or(0, |t| t.seq);
        for turn in turns {
            self.drain_pending_snaps(turn.seq, false);
            let ctx = format!("turn seq {} on {:?}", turn.seq, turn.process);
            if !self.is_alive(&turn.process)
                && let Err(e) = self.spawn_actor(&turn.process, &turn.kind, turn.cap, None)
            {
                self.errors.push(format!("turn seq {}: {e}", turn.seq));
                continue;
            }
            let body = format!(
                r#""op":"send","to":{},"msg":{}"#,
                quoted(&turn.process),
                turn.envelope_json
            );
            let resp = match self.call_op(&body) {
                Ok(r) => r,
                Err(e) => {
                    self.errors.push(format!("{ctx}: {e}"));
                    break;
                }
            };
            let Some(parsed) = Json::parse(&resp, self.manifest.depth) else {
                self.errors.push(format!("{ctx}: malformed engine reply"));
                break;
            };
            if let Some(code) = parsed.get("error").map(|v| v.text().unwrap_or("unknown")) {
                if code == "ended" {
                    let reason = parsed.get("reason").and_then(Json::text).unwrap_or("error");
                    let _ = self.stop_actor(&turn.process);
                    if turn.effect_kind != "ended" || turn.effect_json != reason {
                        self.errors
                            .push(format!("{ctx}: unexpected actor ended ({reason})"));
                    }
                } else {
                    self.errors
                        .push(format!("{ctx}: unexpected replay error {code} ({resp})"));
                }
            } else if let [(eff_key, eff_val)] = parsed.get("reply").map_or(&[][..], Json::entries)
            {
                if eff_key != &turn.effect_kind {
                    self.errors.push(format!(
                        "{ctx}: replayed effect {eff_key:?} != recorded {:?}",
                        turn.effect_kind
                    ));
                } else if Json::parse(&turn.effect_json, self.manifest.depth)
                    .is_some_and(|e| !json_eq(eff_val, &e))
                {
                    self.errors.push(format!(
                        "{ctx}: replayed effect payload {} != recorded {}",
                        eff_val.raw, turn.effect_json
                    ));
                }
                if eff_key == "stop" {
                    let _ = self.stop_actor(&turn.process);
                }
            } else {
                self.errors
                    .push(format!("{ctx}: unexpected engine response {resp}"));
            }
            self.drain_pending_snaps(turn.seq, true);
        }
        for ((s_seq, _), snap) in std::mem::take(&mut self.pending_snaps) {
            if self.visited.contains(&(snap.process.clone(), s_seq)) {
                continue;
            }
            if s_seq > max_turn_seq {
                self.errors.push(format!(
                    "snapshot for {:?} at seq {s_seq} exceeds latest WAL turn seq {max_turn_seq}",
                    snap.process
                ));
            } else {
                self.record_snap_check(&snap, Ok(()));
            }
        }
    }

    fn finish(mut self, errors: &mut Vec<String>) -> u64 {
        errors.extend(self.errors);
        let _ = self.engine.kill();
        let _ = self.engine.wait();
        self.verified
    }
}

fn query_rows<T>(
    conn: &Connection,
    table: &str,
    sql: &str,
    errors: &mut Vec<String>,
    map_row: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Vec<T> {
    let mut out = Vec::new();
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!("failed preparing {table} query: {e}"));
            return out;
        }
    };
    match stmt.query_map([], map_row) {
        Ok(rows) => {
            for row in rows {
                match row {
                    Ok(item) => out.push(item),
                    Err(e) => errors.push(format!("failed reading {table} row: {e}")),
                }
            }
        }
        Err(e) => errors.push(format!("failed querying {table}: {e}")),
    }
    out
}

fn check_opt_cap(raw_cap: Option<i64>, ctx: &str, errors: &mut Vec<String>) -> Option<u64> {
    match raw_cap {
        None => None,
        Some(c) if c >= 1 => Some(c as u64),
        Some(c) => {
            errors.push(format!("{ctx}: invalid cap {c}"));
            None
        }
    }
}

fn read_turns_and_snapshots(
    conn: &Connection,
    errors: &mut Vec<String>,
) -> (Vec<TurnRow>, Vec<SnapshotRow>) {
    let raw_turns = query_rows(
        conn,
        "wal_turns",
        "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json FROM wal_turns ORDER BY rowid ASC",
        errors,
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        },
    );
    let mut turns = Vec::new();
    let mut prev_seq: u64 = 0;
    for (raw_seq, raw_wf, process, kind, raw_cap, envelope_json, effect_kind, effect_json) in
        raw_turns
    {
        if raw_seq < 1 {
            errors.push(format!("invalid non-positive wal_turns.seq {raw_seq}"));
            continue;
        }
        let seq = raw_seq as u64;
        if seq <= prev_seq {
            errors.push(format!(
                "non-monotonic wal_turns.seq {seq} after {prev_seq}"
            ));
        } else {
            prev_seq = seq;
        }
        if raw_wf < 1 {
            errors.push(format!("turn seq {seq}: invalid workflow_id {raw_wf}"));
        }
        let cap = check_opt_cap(raw_cap, &format!("turn seq {seq}"), errors);
        turns.push(TurnRow {
            seq,
            workflow_id: raw_wf.max(0) as u64,
            process,
            kind,
            cap,
            envelope_json,
            effect_kind,
            effect_json,
        });
    }

    let raw_snaps = query_rows(
        conn,
        "wal_snapshots",
        "SELECT process, snap_seq, kind, cap, state_json FROM wal_snapshots ORDER BY process ASC, snap_seq ASC",
        errors,
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, String>(4)?,
            ))
        },
    );
    let mut snapshots = Vec::new();
    for (process, raw_seq, kind, raw_cap, state_json) in raw_snaps {
        if raw_seq < 0 {
            errors.push(format!(
                "snapshot for {process:?} has negative snap_seq {raw_seq}"
            ));
            continue;
        }
        let cap = check_opt_cap(
            raw_cap,
            &format!("snapshot for {process:?} at seq {raw_seq}"),
            errors,
        );
        snapshots.push(SnapshotRow {
            process,
            snap_seq: raw_seq as u64,
            kind,
            cap,
            state_json,
        });
    }
    (turns, snapshots)
}

fn check_actor_spec(
    manifest: &Manifest,
    process: &str,
    kind: &str,
    cap: Option<u64>,
    label: &str,
    seq: u64,
    errors: &mut Vec<String>,
) {
    match expected_actor_spec(manifest, process) {
        Some((ek, ec, _)) if ek == kind && ec == cap => {}
        Some((ek, ec, _)) => errors.push(format!(
            "{label}: recorded kind/cap ({kind:?}, {cap:?}) != manifest ({ek:?}, {ec:?})"
        )),
        None => errors.push(format!(
            "{} at seq {seq}: unknown process {process:?} in manifest",
            if label.starts_with("turn") {
                "turn"
            } else {
                "snapshot"
            }
        )),
    }
}

fn replay_and_verify(
    manifest: &Manifest,
    turns: &[TurnRow],
    snapshots: &[SnapshotRow],
    errors: &mut Vec<String>,
) -> u64 {
    let mut first_turn_seq: HashMap<String, u64> = HashMap::new();
    for t in turns {
        let lbl = format!("turn seq {} on {:?}", t.seq, t.process);
        first_turn_seq
            .entry(t.process.clone())
            .and_modify(|c| *c = (*c).min(t.seq))
            .or_insert(t.seq);
        if Json::parse(&t.envelope_json, manifest.depth).is_none() {
            errors.push(format!("{lbl}: invalid JSON in envelope_json"));
        }
        match t.effect_kind.as_str() {
            "reply" | "stop" | "ask" | "peer" | "http" | "timer" | "kv" | "crypto" => {
                if Json::parse(&t.effect_json, manifest.depth).is_none() {
                    errors.push(format!("{lbl}: invalid JSON in effect_json"));
                }
            }
            "ended" if t.effect_json.is_empty() => {
                errors.push(format!("{lbl}: empty ended reason"))
            }
            "ended" => {}
            other => errors.push(format!("{lbl}: unknown effect_kind {other:?}")),
        }
        check_actor_spec(manifest, &t.process, &t.kind, t.cap, &lbl, t.seq, errors);
    }

    let mut snaps_by_proc: BTreeMap<String, Vec<&SnapshotRow>> = BTreeMap::new();
    for s in snapshots {
        let lbl = format!("snapshot for {:?} at seq {}", s.process, s.snap_seq);
        if Json::parse(&s.state_json, manifest.depth).is_none() {
            errors.push(format!("{lbl}: state_json is not valid JSON"));
        }
        check_actor_spec(
            manifest, &s.process, &s.kind, s.cap, &lbl, s.snap_seq, errors,
        );
        snaps_by_proc.entry(s.process.clone()).or_default().push(s);
    }
    if !errors.is_empty() {
        return 0;
    }
    let mut runner = match VerifyEngine::start(manifest) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("failed starting tts run for verification: {e}"));
            return 0;
        }
    };
    runner.verify_replay(turns, &first_turn_seq, &snaps_by_proc);
    runner.finish(errors)
}

pub(crate) fn run_verify_cli(args: &[OsString]) -> Result<i32, String> {
    let (json_mode, manifest_path, db_path) = parse_verify_args(args)?;
    let manifest = config::read_with_db(&manifest_path, Some(&db_path))?;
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

    let mut errors: Vec<String> = Vec::new();
    let integrity = match query_integrity_check(&conn) {
        Ok(rows) if rows.len() == 1 && rows[0] == "ok" => "ok".to_string(),
        Ok(rows) => {
            let msg = if rows.is_empty() {
                "empty integrity_check result".to_string()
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
            return Ok(emit_verify_report(json_mode, &msg, 0, 0, 0, &errors));
        }
    };

    let table_count: i64 = match conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('wal_turns', 'wal_snapshots')",
        [],
        |r| r.get(0),
    ) {
        Ok(n) => n,
        Err(e) => {
            errors.push(format!("failed reading sqlite_master: {e}"));
            return Ok(emit_verify_report(json_mode, &integrity, 0, 0, 0, &errors));
        }
    };
    if table_count != 2 {
        errors.push(format!(
            "{}: missing wal_turns or wal_snapshots table",
            db_path.display()
        ));
        return Ok(emit_verify_report(json_mode, &integrity, 0, 0, 0, &errors));
    }

    let (turns, snapshots) = read_turns_and_snapshots(&conn, &mut errors);
    let turns_count = turns.len() as u64;
    let snaps_count = snapshots.len() as u64;
    let verified = if integrity == "ok" {
        replay_and_verify(&manifest, &turns, &snapshots, &mut errors)
    } else {
        0
    };

    Ok(emit_verify_report(
        json_mode,
        &integrity,
        turns_count,
        snaps_count,
        verified,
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
