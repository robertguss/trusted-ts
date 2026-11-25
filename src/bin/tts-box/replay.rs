//! Offline deterministic time-travel replay (`tts-box replay`, `contract/boxes.md` §8).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::io::{self, Write, stdout};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};

use super::json::{Json, Kind, quoted};
use super::manifest::{self, Manifest};
use super::peer::{Lines, Writer};
use super::wal::{
    ReadOnlyWal, SnapshotRow, TurnRow, compute_pending_workflows, query_all_turns,
    validate_wal_schema, wal_backup, wal_status,
};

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

pub(crate) fn start_pure_engine(manifest: &Manifest) -> Result<(Child, Writer, Lines), String> {
    let failed = |error: io::Error| error.to_string();
    let mut programs: Vec<&Path> = Vec::new();
    for process in &manifest.processes {
        if !programs.contains(&process.program.as_path()) {
            programs.push(&process.program);
        }
    }
    for pool in &manifest.pools {
        if !programs.contains(&pool.program.as_path()) {
            programs.push(&pool.program);
        }
    }
    let mut cmd = Command::new(&manifest.tts);
    cmd.arg("run").args(&manifest.flags).args(programs);
    for origin in &manifest.http {
        for secret_var in &origin.secret_envs {
            cmd.env_remove(secret_var);
        }
    }
    for listener in &manifest.listen {
        if let Some(auth) = &listener.auth {
            cmd.env_remove(auth.env_name());
        }
    }
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = cmd.spawn().map_err(failed)?;
    let input = Writer::new(child.stdin.take().unwrap().into());
    let output = Lines::new(child.stdout.take().unwrap().into(), manifest.line);
    Ok((child, input, output))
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

    let manifest = manifest::read_with_db(manifest_path, Some(db_path))?;
    let wal = ReadOnlyWal::open(db_path)?;
    let target_seq = match want_seq {
        Some(n) => n,
        None => wal.max_seq()?,
    };

    let targets = match want_process {
        Some(name) => vec![name],
        None => wal.processes_up_to(target_seq)?,
    };

    let (mut engine, mut input, mut output) = start_pure_engine(&manifest)?;
    let mut out_lines = Vec::new();

    let result = (|| -> Result<(), String> {
        let mut req_id: u64 = 1;
        for proc_name in &targets {
            let Some((snap, turns)) = wal.process_plan(proc_name, target_seq)? else {
                // If `--process=<name>` names a static process at seq 0 with no WAL turns yet, spawn from `start`.
                if target_seq == 0
                    && let Some(static_def) =
                        manifest.processes.iter().find(|p| p.name == *proc_name)
                {
                    let file = static_def.program.file_name().unwrap().to_string_lossy();
                    let kind = file.strip_suffix(".ts").unwrap_or(&file);
                    let spawn_line = format!(
                        r#"{{"id":{req_id},"op":"spawn","kind":{},"name":{}}}"#,
                        quoted(kind),
                        quoted(proc_name)
                    );
                    req_id += 1;
                    let resp = sync_call(
                        &mut engine,
                        &mut input,
                        &mut output,
                        &spawn_line,
                        manifest.depth,
                    )?;
                    let ok = Json::parse(&resp, manifest.depth)
                        .and_then(|j| matches!(j.get("ok")?.kind, Kind::Bool(true)).then_some(()));
                    if ok.is_none() {
                        return Err(format!("replay failed to spawn {proc_name}: {resp}"));
                    }
                    let snap_req = format!(
                        r#"{{"id":{req_id},"op":"snapshot","name":{}}}"#,
                        quoted(proc_name)
                    );
                    req_id += 1;
                    let snap_resp = sync_call(
                        &mut engine,
                        &mut input,
                        &mut output,
                        &snap_req,
                        manifest.depth,
                    )?;
                    let parsed_snap = Json::parse(&snap_resp, manifest.depth).unwrap();
                    let state_raw = parsed_snap.get("state").map_or("null", |v| v.raw);
                    out_lines.push(format!(
                        r#"{{"process":{},"seq":0,"state":{state_raw}}}"#,
                        quoted(proc_name)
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
                let cap_field = s.cap.map_or(String::new(), |c| format!(r#","cap":{c}"#));
                let spawn_line = format!(
                    r#"{{"id":{req_id},"op":"spawn","kind":{},"name":{}{cap_field},"state":{}}}"#,
                    quoted(&s.kind),
                    quoted(proc_name),
                    s.state_json
                );
                req_id += 1;
                let resp = sync_call(
                    &mut engine,
                    &mut input,
                    &mut output,
                    &spawn_line,
                    manifest.depth,
                )?;
                let ok = Json::parse(&resp, manifest.depth)
                    .and_then(|j| matches!(j.get("ok")?.kind, Kind::Bool(true)).then_some(()));
                if ok.is_none() {
                    return Err(format!("replay failed to restore {proc_name}: {resp}"));
                }
                alive = true;
            }

            for turn in &turns {
                last_seq = turn.seq;
                if !alive {
                    let cap_field = turn.cap.map_or(String::new(), |c| format!(r#","cap":{c}"#));
                    let spawn_line = format!(
                        r#"{{"id":{req_id},"op":"spawn","kind":{},"name":{}{cap_field}}}"#,
                        quoted(&turn.kind),
                        quoted(proc_name)
                    );
                    req_id += 1;
                    let resp = sync_call(
                        &mut engine,
                        &mut input,
                        &mut output,
                        &spawn_line,
                        manifest.depth,
                    )?;
                    let ok = Json::parse(&resp, manifest.depth)
                        .and_then(|j| matches!(j.get("ok")?.kind, Kind::Bool(true)).then_some(()));
                    if ok.is_none() {
                        return Err(format!("replay failed to spawn {proc_name}: {resp}"));
                    }
                    alive = true;
                    ended_reason = None;
                }

                let send_line = format!(
                    r#"{{"id":{req_id},"op":"send","to":{},"msg":{}}}"#,
                    quoted(proc_name),
                    turn.envelope_json
                );
                req_id += 1;
                let resp = sync_call(
                    &mut engine,
                    &mut input,
                    &mut output,
                    &send_line,
                    manifest.depth,
                )?;
                let parsed_resp = Json::parse(&resp, manifest.depth).unwrap();
                if let Some(err) = parsed_resp.get("error").and_then(Json::text)
                    && err == "ended"
                {
                    let reason = parsed_resp
                        .get("reason")
                        .and_then(Json::text)
                        .unwrap_or("error")
                        .to_string();
                    ended_reason = Some(reason);
                    // Remove ended slot so a pool respawn can reuse the name if needed.
                    let stop_line = format!(
                        r#"{{"id":{req_id},"op":"stop","name":{}}}"#,
                        quoted(proc_name)
                    );
                    req_id += 1;
                    let _ = sync_call(
                        &mut engine,
                        &mut input,
                        &mut output,
                        &stop_line,
                        manifest.depth,
                    )?;
                    alive = false;
                    continue;
                }

                if turn.effect_kind == "stop" {
                    let stop_line = format!(
                        r#"{{"id":{req_id},"op":"stop","name":{}}}"#,
                        quoted(proc_name)
                    );
                    req_id += 1;
                    let _ = sync_call(
                        &mut engine,
                        &mut input,
                        &mut output,
                        &stop_line,
                        manifest.depth,
                    )?;
                    alive = false;
                    ended_reason = Some("stopped".to_string());
                }
            }

            if alive {
                let snap_req = format!(
                    r#"{{"id":{req_id},"op":"snapshot","name":{}}}"#,
                    quoted(proc_name)
                );
                req_id += 1;
                let snap_resp = sync_call(
                    &mut engine,
                    &mut input,
                    &mut output,
                    &snap_req,
                    manifest.depth,
                )?;
                let parsed_snap = Json::parse(&snap_resp, manifest.depth).unwrap();
                if let Some(err) = parsed_snap.get("error").and_then(Json::text) {
                    return Err(format!("replay snapshot of {proc_name} failed: {err}"));
                }
                let state_raw = parsed_snap.get("state").map_or("null", |v| v.raw);
                out_lines.push(format!(
                    r#"{{"process":{},"seq":{last_seq},"state":{state_raw}}}"#,
                    quoted(proc_name)
                ));
            } else {
                let reason = ended_reason.as_deref().unwrap_or("stopped");
                out_lines.push(format!(
                    r#"{{"process":{},"seq":{last_seq},"ended":{}}}"#,
                    quoted(proc_name),
                    quoted(reason)
                ));
            }
        }
        Ok(())
    })();

    let _ = engine.kill();
    let _ = engine.wait();
    result?;

    let mut out = stdout().lock();
    for line in out_lines {
        writeln!(out, "{line}").map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) fn run_wal_cli(arguments: &[OsString], usage: &str) -> Result<i32, String> {
    let Some((sub, rest)) = arguments.split_first() else {
        return Err(usage.to_string());
    };
    match sub.to_str() {
        Some("status") => {
            if rest.len() != 1 {
                return Err(usage.to_string());
            }
            let arg = rest[0].to_str().ok_or(usage)?;
            if arg.starts_with("--") || arg.is_empty() {
                return Err(usage.to_string());
            }
            let summary = wal_status(Path::new(arg))?;
            println!("{summary}");
            Ok(0)
        }
        Some("compact") => {
            let mut positional: Vec<PathBuf> = Vec::new();
            let mut keep_snapshots: Option<usize> = None;
            for raw in rest {
                let s = raw.to_str().ok_or(usage)?;
                if let Some(val) = s.strip_prefix("--keep-snapshots=") {
                    if keep_snapshots.is_some() {
                        return Err(usage.to_string());
                    }
                    let n: usize = val
                        .parse()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| format!("invalid --keep-snapshots value {val:?}"))?;
                    keep_snapshots = Some(n);
                } else if s.starts_with("--") {
                    return Err(usage.to_string());
                } else {
                    positional.push(PathBuf::from(s));
                }
            }
            if positional.len() != 2 {
                return Err(usage.to_string());
            }
            let summary = compact_wal(&positional[0], &positional[1], keep_snapshots.unwrap_or(1))?;
            println!("{summary}");
            Ok(0)
        }
        Some("backup") => {
            if rest.len() != 2 {
                return Err(usage.to_string());
            }
            let db_raw = rest[0].to_str().ok_or(usage)?;
            let dest_raw = rest[1].to_str().ok_or(usage)?;
            if db_raw.is_empty()
                || dest_raw.is_empty()
                || db_raw.starts_with('-')
                || dest_raw.starts_with('-')
            {
                return Err(usage.to_string());
            }
            let summary = wal_backup(db_raw, dest_raw)?;
            println!("{summary}");
            Ok(0)
        }
        Some("verify") => super::wal_verify::run_verify_cli(rest),
        _ => Err(usage.to_string()),
    }
}

pub(crate) fn compact_wal(
    manifest_path: &Path,
    db_path: &Path,
    keep_snapshots: usize,
) -> Result<String, String> {
    let manifest = manifest::read_with_db(manifest_path, Some(db_path))?;
    if !db_path.is_file() {
        return Err(format!(
            "{}: database file does not exist",
            db_path.display()
        ));
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("{}: {e}", db_path.display()))?;
    conn.busy_timeout(Duration::from_millis(100))
        .map_err(|e| format!("{}: {e}", db_path.display()))?;
    validate_wal_schema(&conn, db_path)?;
    conn.execute_batch("BEGIN EXCLUSIVE")
        .map_err(|e| format!("{}: {e}", db_path.display()))?;

    let (compacted_turns, compacted_snapshots, retained_turns, retained_snapshots) = {
        let mut snaps_by_proc: BTreeMap<String, Vec<SnapshotRow>> = BTreeMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT process, snap_seq, kind, cap, state_json
                     FROM wal_snapshots
                     ORDER BY process ASC, snap_seq ASC",
                )
                .map_err(|e| format!("{}: {e}", db_path.display()))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(SnapshotRow {
                        process: r.get(0)?,
                        snap_seq: r.get::<_, i64>(1)? as u64,
                        kind: r.get(2)?,
                        cap: r.get::<_, Option<i64>>(3)?.map(|c| c as u64),
                        state_json: r.get(4)?,
                    })
                })
                .map_err(|e| format!("{}: {e}", db_path.display()))?;
            for row in rows {
                let s = row.map_err(|e| format!("{}: {e}", db_path.display()))?;
                snaps_by_proc.entry(s.process.clone()).or_default().push(s);
            }
        }

        let all_turns = query_all_turns(&conn, None)?;
        let pending_wfs = compute_pending_workflows(&all_turns);
        let pending_wf_ids: HashSet<u64> = pending_wfs.iter().map(|w| w.workflow_id).collect();
        let pending_actors: HashSet<String> = pending_wfs
            .iter()
            .flat_map(|w| w.stack.iter().map(|s| s.process.clone()))
            .collect();
        let mut min_pending_seq: HashMap<String, u64> = HashMap::new();
        let mut turns_by_proc: BTreeMap<String, Vec<&TurnRow>> = BTreeMap::new();
        for t in &all_turns {
            if pending_wf_ids.contains(&t.workflow_id) {
                min_pending_seq
                    .entry(t.process.clone())
                    .and_modify(|cur| *cur = (*cur).min(t.seq))
                    .or_insert(t.seq);
            }
            turns_by_proc.entry(t.process.clone()).or_default().push(t);
        }

        let mut all_procs: BTreeSet<String> = BTreeSet::new();
        all_procs.extend(snaps_by_proc.keys().cloned());
        all_procs.extend(turns_by_proc.keys().cloned());

        let mut unprunable_actors: HashSet<String> = HashSet::new();
        if !all_procs.is_empty() {
            let (mut engine, mut input, mut output) = start_pure_engine(&manifest)?;
            let recon_res = (|| -> Result<(), String> {
                let mut req_id: u64 = 1;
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
                        let cap_f = s.cap.map_or(String::new(), |c| format!(r#","cap":{c}"#));
                        let spawn_line = format!(
                            r#"{{"id":{req_id},"op":"spawn","kind":{},"name":{}{cap_f},"state":{}}}"#,
                            quoted(&s.kind),
                            quoted(proc_name),
                            s.state_json
                        );
                        req_id += 1;
                        let resp = sync_call(
                            &mut engine,
                            &mut input,
                            &mut output,
                            &spawn_line,
                            manifest.depth,
                        )?;
                        if Json::parse(&resp, manifest.depth)
                            .and_then(|j| {
                                matches!(j.get("ok")?.kind, Kind::Bool(true)).then_some(())
                            })
                            .is_none()
                        {
                            return Err(format!("compact failed to restore {proc_name}: {resp}"));
                        }
                        alive = true;
                    }

                    if let Some(proc_turns) = turns_by_proc.get(proc_name) {
                        for turn in proc_turns.iter().filter(|t| t.seq > after_seq) {
                            last_seq = turn.seq;
                            last_kind.clone_from(&turn.kind);
                            last_cap = turn.cap;
                            if !alive {
                                let cap_f =
                                    turn.cap.map_or(String::new(), |c| format!(r#","cap":{c}"#));
                                let spawn_line = format!(
                                    r#"{{"id":{req_id},"op":"spawn","kind":{},"name":{}{cap_f}}}"#,
                                    quoted(&turn.kind),
                                    quoted(proc_name)
                                );
                                req_id += 1;
                                let resp = sync_call(
                                    &mut engine,
                                    &mut input,
                                    &mut output,
                                    &spawn_line,
                                    manifest.depth,
                                )?;
                                if Json::parse(&resp, manifest.depth)
                                    .and_then(|j| {
                                        matches!(j.get("ok")?.kind, Kind::Bool(true)).then_some(())
                                    })
                                    .is_none()
                                {
                                    return Err(format!(
                                        "compact failed to spawn {proc_name}: {resp}"
                                    ));
                                }
                                alive = true;
                            }
                            let send_line = format!(
                                r#"{{"id":{req_id},"op":"send","to":{},"msg":{}}}"#,
                                quoted(proc_name),
                                turn.envelope_json
                            );
                            req_id += 1;
                            let resp = sync_call(
                                &mut engine,
                                &mut input,
                                &mut output,
                                &send_line,
                                manifest.depth,
                            )?;
                            let parsed_resp = Json::parse(&resp, manifest.depth).unwrap();
                            if parsed_resp.get("error").and_then(Json::text) == Some("ended")
                                || turn.effect_kind == "stop"
                            {
                                let stop_line = format!(
                                    r#"{{"id":{req_id},"op":"stop","name":{}}}"#,
                                    quoted(proc_name)
                                );
                                req_id += 1;
                                let _ = sync_call(
                                    &mut engine,
                                    &mut input,
                                    &mut output,
                                    &stop_line,
                                    manifest.depth,
                                )?;
                                alive = false;
                            }
                        }
                    }

                    if alive {
                        let snap_req = format!(
                            r#"{{"id":{req_id},"op":"snapshot","name":{}}}"#,
                            quoted(proc_name)
                        );
                        req_id += 1;
                        let snap_resp = sync_call(
                            &mut engine,
                            &mut input,
                            &mut output,
                            &snap_req,
                            manifest.depth,
                        )?;
                        let parsed_snap = Json::parse(&snap_resp, manifest.depth).unwrap();
                        if parsed_snap.get("error").is_some() {
                            unprunable_actors.insert(proc_name.clone());
                        } else if let Some(state_val) = parsed_snap.get("state")
                            && !pending_actors.contains(proc_name)
                            && last_seq > after_seq
                        {
                            let cap_i64 = last_cap.map(|c| c as i64);
                            conn.execute(
                                "INSERT OR REPLACE INTO wal_snapshots (process, snap_seq, kind, cap, state_json)
                                 VALUES (?1, ?2, ?3, ?4, ?5)",
                                params![proc_name, last_seq as i64, &last_kind, cap_i64, state_val.raw],
                            )
                            .map_err(|e| format!("{}: {e}", db_path.display()))?;
                            snaps_by_proc
                                .entry(proc_name.clone())
                                .or_default()
                                .push(SnapshotRow {
                                    process: proc_name.clone(),
                                    snap_seq: last_seq,
                                    kind: last_kind,
                                    cap: last_cap,
                                    state_json: state_val.raw.to_string(),
                                });
                        }
                    }
                }
                Ok(())
            })();
            let _ = engine.kill();
            let _ = engine.wait();
            recon_res?;
        }

        let mut compacted_snapshots: u64 = 0;
        for (proc_name, snaps) in &mut snaps_by_proc {
            if unprunable_actors.contains(proc_name) || snaps.len() <= keep_snapshots {
                continue;
            }
            let cutoff_seq = snaps[snaps.len() - keep_snapshots].snap_seq;
            let deleted = conn
                .execute(
                    "DELETE FROM wal_snapshots WHERE process = ?1 AND snap_seq < ?2",
                    params![proc_name, cutoff_seq as i64],
                )
                .map_err(|e| format!("{}: {e}", db_path.display()))?;
            snaps.retain(|s| s.snap_seq >= cutoff_seq);
            compacted_snapshots += deleted as u64;
        }

        let mut compacted_turns: u64 = 0;
        for (proc_name, snaps) in &snaps_by_proc {
            if unprunable_actors.contains(proc_name) || snaps.is_empty() {
                continue;
            }
            let watermark = match min_pending_seq.get(proc_name) {
                Some(&min_wf) => snaps
                    .iter()
                    .rev()
                    .find(|s| s.snap_seq < min_wf)
                    .map(|s| s.snap_seq),
                None => snaps.last().map(|s| s.snap_seq),
            };
            let Some(watermark_seq) = watermark else {
                continue;
            };
            if let Some(proc_turns) = turns_by_proc.get(proc_name) {
                for t in proc_turns {
                    if t.seq <= watermark_seq && !pending_wf_ids.contains(&t.workflow_id) {
                        let deleted = conn
                            .execute(
                                "DELETE FROM wal_turns WHERE seq = ?1",
                                params![t.seq as i64],
                            )
                            .map_err(|e| format!("{}: {e}", db_path.display()))?;
                        compacted_turns += deleted as u64;
                    }
                }
            }
        }

        let retained_turns: i64 = conn
            .query_row("SELECT COUNT(*) FROM wal_turns", [], |r| r.get(0))
            .map_err(|e| format!("{}: {e}", db_path.display()))?;
        let retained_snapshots: i64 = conn
            .query_row("SELECT COUNT(*) FROM wal_snapshots", [], |r| r.get(0))
            .map_err(|e| format!("{}: {e}", db_path.display()))?;
        conn.execute_batch("COMMIT")
            .map_err(|e| format!("{}: {e}", db_path.display()))?;
        (
            compacted_turns,
            compacted_snapshots,
            retained_turns,
            retained_snapshots,
        )
    };

    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
        .map_err(|e| format!("{}: {e}", db_path.display()))?;

    Ok(format!(
        r#"{{"compactedTurns":{compacted_turns},"compactedSnapshots":{compacted_snapshots},"retainedTurns":{retained_turns},"retainedSnapshots":{retained_snapshots}}}"#
    ))
}
