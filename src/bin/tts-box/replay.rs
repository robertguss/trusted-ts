//! Offline deterministic time-travel replay and WAL compaction (`tts-box replay`, `tts-box wal compact`, `contract/boxes.md` §8).

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::io::{Write, stdout};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};

use super::config::{self, Manifest};
use super::json::{Json, Kind, quoted};
use super::listen::http_resp::Listener;
use super::peer::{Lines, Writer};
use super::wal::{
    ReadOnlyWal, SnapshotRow, index_pending_turns, load_snapshots_by_proc, path_err,
    prune_turns_under_watermark, query_all_turns, snapshot_watermark, table_counts,
    validate_wal_schema,
};
use super::wal_chain::{has_column, write_compaction_anchor};

pub fn sync_call(
    engine: &mut Child,
    input: &mut Writer,
    output: &mut Lines,
    line: &str,
    depth: usize,
) -> Result<String, String> {
    input.push(line);
    let mut open = input.flush();
    loop {
        if !open {
            let _ = engine.wait();
            return Err("the engine did not start".to_string());
        }
        let (lines, more) = output.pull();
        open = more;
        if let Some(first) = lines.into_iter().next() {
            let raw = first.ok_or_else(|| "engine reply exceeded line limit".to_string())?;
            let text = String::from_utf8(raw).map_err(|_| "invalid UTF-8 from engine")?;
            if Json::parse(&text, depth).is_none() {
                return Err("malformed JSON from engine".to_string());
            }
            return Ok(text);
        }
    }
}

pub(crate) fn engine_ok(resp: &str, depth: usize) -> bool {
    Json::parse(resp, depth)
        .is_some_and(|j| matches!(j.get("ok").map(|v| &v.kind), Some(Kind::Bool(true))))
}

pub(crate) fn format_spawn_body(
    kind: &str,
    name: &str,
    cap: Option<u64>,
    state_json: Option<&str>,
) -> String {
    let cap_f = cap.map_or_else(String::new, |c| format!(r#","cap":{c}"#));
    let state_f = state_json.map_or_else(String::new, |s| format!(r#","state":{s}"#));
    format!(
        r#""op":"spawn","kind":{},"name":{}{cap_f}{state_f}"#,
        quoted(kind),
        quoted(name)
    )
}

pub(crate) fn start_pure_engine(manifest: &Manifest) -> Result<(Child, Writer, Lines), String> {
    let mut cmd = Command::new(&manifest.tts);
    cmd.arg("run")
        .args(&manifest.flags)
        .args(manifest.unique_programs());
    for origin in &manifest.http {
        for secret_var in &origin.secret_envs {
            cmd.env_remove(secret_var);
        }
    }
    for auth in manifest.listen.iter().flat_map(Listener::auth_entries) {
        cmd.env_remove(auth.env_name());
        if let Some(prev) = auth.prev_env_name() {
            cmd.env_remove(prev);
        }
    }
    for grant in &manifest.crypto {
        cmd.env_remove(&grant.env_name);
        if let Some(prev) = grant.prev_env_name.as_deref() {
            cmd.env_remove(prev);
        }
    }
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let input = Writer::new(child.stdin.take().unwrap().into());
    let output = Lines::new(child.stdout.take().unwrap().into(), manifest.line);
    Ok((child, input, output))
}

struct PureEngineClient {
    engine: Child,
    input: Writer,
    output: Lines,
    depth: usize,
    req_id: u64,
}

impl PureEngineClient {
    fn start(manifest: &Manifest) -> Result<Self, String> {
        let (engine, input, output) = start_pure_engine(manifest)?;
        Ok(Self {
            engine,
            input,
            output,
            depth: manifest.depth,
            req_id: 1,
        })
    }

    fn call(&mut self, body: &str) -> Result<String, String> {
        let line = format!(r#"{{"id":{},{body}}}"#, self.req_id);
        self.req_id += 1;
        sync_call(
            &mut self.engine,
            &mut self.input,
            &mut self.output,
            &line,
            self.depth,
        )
    }

    fn spawn_checked(
        &mut self,
        kind: &str,
        name: &str,
        cap: Option<u64>,
        state: Option<&str>,
        err_ctx: &str,
    ) -> Result<(), String> {
        let resp = self.call(&format_spawn_body(kind, name, cap, state))?;
        if !engine_ok(&resp, self.depth) {
            return Err(format!("{err_ctx}: {resp}"));
        }
        Ok(())
    }
}

impl Drop for PureEngineClient {
    fn drop(&mut self) {
        let _ = self.engine.kill();
        let _ = self.engine.wait();
    }
}

pub fn run_cli(arguments: &[OsString], usage: &str) -> Result<(), String> {
    let mut positional: Vec<PathBuf> = Vec::new();
    let mut want_process: Option<String> = None;
    let mut want_seq: Option<u64> = None;

    for arg in arguments {
        let s = arg.to_str().ok_or(usage)?;
        if let Some(proc_name) = s.strip_prefix("--process=") {
            if proc_name.is_empty() || want_process.is_some() {
                return Err(usage.to_string());
            }
            want_process = Some(proc_name.to_string());
        } else if let Some(seq_str) = s.strip_prefix("--to-seq=") {
            if want_seq.is_some() {
                return Err(usage.to_string());
            }
            let n: u64 = seq_str
                .parse()
                .map_err(|_| format!("invalid --to-seq value {seq_str:?}"))?;
            want_seq = Some(n);
        } else if s.starts_with("--") {
            return Err(usage.to_string());
        } else {
            positional.push(PathBuf::from(s));
        }
    }

    if positional.len() != 2 {
        return Err(usage.to_string());
    }
    let manifest_path = &positional[0];
    let db_path = &positional[1];

    let manifest = config::read_with_db(manifest_path, Some(db_path))?;
    let wal = ReadOnlyWal::open(db_path)?;
    let target_seq = match want_seq {
        Some(n) => n,
        None => wal.max_seq()?,
    };
    let targets = match want_process {
        Some(name) => vec![name],
        None => wal.processes_up_to(target_seq)?,
    };

    let mut client = PureEngineClient::start(&manifest)?;
    let mut out_lines = Vec::new();

    for proc_name in &targets {
        let q_proc = quoted(proc_name);
        let Some((snap, turns)) = wal.process_plan(proc_name, target_seq)? else {
            if target_seq == 0
                && let Some(static_def) = manifest.processes.iter().find(|p| p.name == *proc_name)
            {
                let file = static_def.program.file_name().unwrap().to_string_lossy();
                let kind = file.strip_suffix(".ts").unwrap_or(&file);
                client.spawn_checked(
                    kind,
                    proc_name,
                    None,
                    None,
                    &format!("replay failed to spawn {proc_name}"),
                )?;
                let snap_resp = client.call(&format!(r#""op":"snapshot","name":{q_proc}"#))?;
                let parsed_snap = Json::parse(&snap_resp, manifest.depth).unwrap();
                let state_raw = parsed_snap.get("state").map_or("null", |v| v.raw);
                out_lines.push(format!(
                    r#"{{"process":{q_proc},"seq":0,"state":{state_raw}}}"#
                ));
                continue;
            }
            return Err(format!(
                "process {proc_name:?} has no committed state at or before seq {target_seq}"
            ));
        };

        let mut alive = false;
        let mut last_seq = snap.as_ref().map_or(0, |s| s.snap_seq);
        let mut ended_reason: Option<String> = None;

        if let Some(s) = &snap {
            client.spawn_checked(
                &s.kind,
                proc_name,
                s.cap,
                Some(&s.state_json),
                &format!("replay failed to restore {proc_name}"),
            )?;
            alive = true;
        }

        for turn in &turns {
            last_seq = turn.seq;
            if !alive {
                client.spawn_checked(
                    &turn.kind,
                    proc_name,
                    turn.cap,
                    None,
                    &format!("replay failed to spawn {proc_name}"),
                )?;
                alive = true;
                ended_reason = None;
            }

            let resp = client.call(&format!(
                r#""op":"send","to":{q_proc},"msg":{}"#,
                turn.envelope_json
            ))?;
            let parsed_resp = Json::parse(&resp, manifest.depth).unwrap();
            if parsed_resp.get("error").and_then(Json::text) == Some("ended") {
                ended_reason = Some(
                    parsed_resp
                        .get("reason")
                        .and_then(Json::text)
                        .unwrap_or("error")
                        .to_string(),
                );
                let _ = client.call(&format!(r#""op":"stop","name":{q_proc}"#))?;
                alive = false;
                continue;
            }

            if turn.effect_kind == "stop" {
                let _ = client.call(&format!(r#""op":"stop","name":{q_proc}"#))?;
                alive = false;
                ended_reason = Some("stopped".to_string());
            }
        }

        if alive {
            let snap_resp = client.call(&format!(r#""op":"snapshot","name":{q_proc}"#))?;
            let parsed_snap = Json::parse(&snap_resp, manifest.depth).unwrap();
            if let Some(err) = parsed_snap.get("error").and_then(Json::text) {
                return Err(format!("replay snapshot of {proc_name} failed: {err}"));
            }
            let state_raw = parsed_snap.get("state").map_or("null", |v| v.raw);
            out_lines.push(format!(
                r#"{{"process":{q_proc},"seq":{last_seq},"state":{state_raw}}}"#
            ));
        } else {
            let reason = ended_reason.as_deref().unwrap_or("stopped");
            out_lines.push(format!(
                r#"{{"process":{q_proc},"seq":{last_seq},"ended":{}}}"#,
                quoted(reason)
            ));
        }
    }
    drop(client);

    let mut out = stdout().lock();
    for line in out_lines {
        writeln!(out, "{line}").map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) fn compact_wal(
    manifest_path: &Path,
    db_path: &Path,
    keep_snapshots: usize,
) -> Result<String, String> {
    let manifest = config::read_with_db(manifest_path, Some(db_path))?;
    if !db_path.is_file() {
        return Err(format!(
            "{}: database file does not exist",
            db_path.display()
        ));
    }
    let err = path_err(db_path);
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(&err)?;
    conn.busy_timeout(Duration::from_millis(100))
        .map_err(&err)?;
    validate_wal_schema(&conn, db_path)?;
    conn.execute_batch("BEGIN EXCLUSIVE").map_err(&err)?;

    let (compacted_turns, compacted_snapshots, retained_turns, retained_snapshots) = {
        let mut snaps_by_proc = load_snapshots_by_proc(&conn, db_path)?;
        let all_turns = query_all_turns(&conn, None)?;
        let idx = index_pending_turns(&all_turns);

        let mut all_procs: BTreeSet<String> = BTreeSet::new();
        all_procs.extend(snaps_by_proc.keys().cloned());
        all_procs.extend(idx.turns_by_proc.keys().cloned());

        let mut unprunable_actors: HashSet<String> = HashSet::new();
        if !all_procs.is_empty() {
            let mut client = PureEngineClient::start(&manifest)?;
            for proc_name in &all_procs {
                let latest_snap = snaps_by_proc.get(proc_name).and_then(|v| v.last()).cloned();
                let after_seq = latest_snap.as_ref().map_or(0, |s| s.snap_seq);
                let mut alive = false;
                let mut last_seq = after_seq;
                let mut last_kind = latest_snap
                    .as_ref()
                    .map_or_else(String::new, |s| s.kind.clone());
                let mut last_cap = latest_snap.as_ref().and_then(|s| s.cap);

                if let Some(s) = &latest_snap {
                    client.spawn_checked(
                        &s.kind,
                        proc_name,
                        s.cap,
                        Some(&s.state_json),
                        &format!("compact failed to restore {proc_name}"),
                    )?;
                    alive = true;
                }

                if let Some(proc_turns) = idx.turns_by_proc.get(proc_name) {
                    for turn in proc_turns.iter().filter(|t| t.seq > after_seq) {
                        last_seq = turn.seq;
                        last_kind.clone_from(&turn.kind);
                        last_cap = turn.cap;
                        if !alive {
                            client.spawn_checked(
                                &turn.kind,
                                proc_name,
                                turn.cap,
                                None,
                                &format!("compact failed to spawn {proc_name}"),
                            )?;
                            alive = true;
                        }
                        let resp = client.call(&format!(
                            r#""op":"send","to":{},"msg":{}"#,
                            quoted(proc_name),
                            turn.envelope_json
                        ))?;
                        let parsed_resp = Json::parse(&resp, manifest.depth).unwrap();
                        if parsed_resp.get("error").and_then(Json::text) == Some("ended")
                            || turn.effect_kind == "stop"
                        {
                            let _ = client
                                .call(&format!(r#""op":"stop","name":{}"#, quoted(proc_name)))?;
                            alive = false;
                        }
                    }
                }

                if alive {
                    let snap_resp =
                        client.call(&format!(r#""op":"snapshot","name":{}"#, quoted(proc_name)))?;
                    let parsed_snap = Json::parse(&snap_resp, manifest.depth).unwrap();
                    if parsed_snap.get("error").is_some() {
                        unprunable_actors.insert(proc_name.clone());
                    } else if let Some(state_val) = parsed_snap.get("state")
                        && !idx.pending_actors.contains(proc_name)
                        && last_seq > after_seq
                    {
                        let cap_i64 = last_cap.map(|c| c as i64);
                        let has_v26 = has_column(&conn, "wal_snapshots", "turn_hash");
                        let turn_hash = idx
                            .turns_by_proc
                            .get(proc_name)
                            .and_then(|ts| ts.iter().rev().find(|t| t.seq == last_seq))
                            .map_or_else(String::new, |t| t.row_hash.clone());
                        let schema_hash = latest_snap
                            .as_ref()
                            .map_or_else(String::new, |s| s.schema_hash.clone());
                        if has_v26 {
                            conn.execute(
                                "INSERT OR REPLACE INTO wal_snapshots (process, snap_seq, kind, cap, state_json, turn_hash, schema_hash)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                                params![proc_name, last_seq as i64, &last_kind, cap_i64, state_val.raw, &turn_hash, &schema_hash],
                            )
                            .map_err(&err)?;
                        } else {
                            conn.execute(
                                "INSERT OR REPLACE INTO wal_snapshots (process, snap_seq, kind, cap, state_json)
                                 VALUES (?1, ?2, ?3, ?4, ?5)",
                                params![proc_name, last_seq as i64, &last_kind, cap_i64, state_val.raw],
                            )
                            .map_err(&err)?;
                        }
                        snaps_by_proc
                            .entry(proc_name.clone())
                            .or_default()
                            .push(SnapshotRow {
                                process: proc_name.clone(),
                                snap_seq: last_seq,
                                kind: last_kind,
                                cap: last_cap,
                                state_json: state_val.raw.to_string(),
                                turn_hash,
                                schema_hash,
                            });
                    }
                }
            }
        }

        let mut compacted_snapshots: u64 = 0;
        for (proc_name, snaps) in &mut snaps_by_proc {
            if unprunable_actors.contains(proc_name) || snaps.len() <= keep_snapshots {
                continue;
            }
            let cutoff_seq = snaps[snaps.len() - keep_snapshots].snap_seq;
            let watermark = snapshot_watermark(snaps, idx.min_pending_seq.get(proc_name).copied());
            let deleted = conn
                .execute(
                    "DELETE FROM wal_snapshots WHERE process = ?1 AND snap_seq < ?2 AND snap_seq != ?3",
                    params![
                        proc_name,
                        cutoff_seq as i64,
                        watermark.map_or(-1, |seq| seq as i64)
                    ],
                )
                .map_err(&err)?;
            snaps.retain(|s| s.snap_seq >= cutoff_seq || Some(s.snap_seq) == watermark);
            compacted_snapshots += deleted as u64;
        }

        let mut compacted_turns: u64 = 0;
        for (proc_name, snaps) in &snaps_by_proc {
            if unprunable_actors.contains(proc_name) || snaps.is_empty() {
                continue;
            }
            let Some(watermark_seq) =
                snapshot_watermark(snaps, idx.min_pending_seq.get(proc_name).copied())
            else {
                continue;
            };
            if let Some(proc_turns) = idx.turns_by_proc.get(proc_name) {
                let pruned = prune_turns_under_watermark(
                    &conn,
                    db_path,
                    proc_turns,
                    watermark_seq,
                    &idx.pending_wf_ids,
                )?;
                compacted_turns += pruned;
                if pruned > 0
                    && let Some(wm_snap) = snaps.iter().find(|s| s.snap_seq == watermark_seq)
                {
                    write_compaction_anchor(&conn, proc_name, watermark_seq, &wm_snap.turn_hash)
                        .map_err(&err)?;
                }
            }
        }

        let (retained_turns, retained_snapshots) = table_counts(&conn).map_err(&err)?;
        conn.execute_batch("COMMIT").map_err(&err)?;
        (
            compacted_turns,
            compacted_snapshots,
            retained_turns,
            retained_snapshots,
        )
    };

    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
        .map_err(&err)?;

    Ok(format!(
        r#"{{"compactedTurns":{compacted_turns},"compactedSnapshots":{compacted_snapshots},"retainedTurns":{retained_turns},"retainedSnapshots":{retained_snapshots}}}"#
    ))
}
