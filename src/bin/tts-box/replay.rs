//! Offline deterministic time-travel replay (`tts-box replay`, `contract/boxes.md` §8).

use std::ffi::OsString;
use std::io::{self, Write, stdout};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use super::json::{Json, Kind, quoted};
use super::manifest::{self, Manifest};
use super::peer::{Lines, Writer};
use super::wal::ReadOnlyWal;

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

fn start_pure_engine(manifest: &Manifest) -> Result<(Child, Writer, Lines), String> {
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
