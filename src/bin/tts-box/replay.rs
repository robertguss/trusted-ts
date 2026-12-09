//! Offline deterministic time-travel replay and WAL compaction (`tts-box replay`, `tts-box wal compact`, `contract/boxes.md` §8).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::io::{Write, stdout};
use std::path::{Path, PathBuf};

use tts_engine::compiler::compile_file_with_meta;
use tts_engine::runtime::{Config, Kind, Runtime};
use tts_kernel::crypto::sha256_hex;
use tts_kernel::names::Names;
use tts_kernel::region::{self, RESERVE};
use tts_wal::{WalReader, WalStore};

use super::attest::{VerifiedAttestation, canonical_module_key};
use super::config::{self, Manifest};
use super::json::{Json, Kind as JsonKind, quoted};

fn sync_replies(engine: &mut Runtime, line: &str, depth: usize) -> Result<Vec<String>, String> {
    let lines = engine.run_line_until_idle(line.as_bytes());
    if lines.is_empty() {
        return Err("the engine did not start".to_string());
    }
    for text in &lines {
        if Json::parse(text, depth).is_none() {
            return Err("malformed JSON from engine".to_string());
        }
    }
    Ok(lines)
}

pub fn sync_call(engine: &mut Runtime, line: &str, depth: usize) -> Result<String, String> {
    let mut lines = sync_replies(engine, line, depth)?;
    if lines.len() != 1 {
        return Err(format!(
            "expected one engine reply, got {} replies",
            lines.len()
        ));
    }
    Ok(lines.pop().expect("length checked"))
}

pub(crate) fn replay_turn(
    engine: &mut Runtime,
    turn: &tts_wal::TurnRow,
    depth: usize,
) -> Result<String, String> {
    if turn.effect_kind == "abort" {
        if !engine.abort_suspended_workflow(&turn.process) {
            return Err(format!(
                "turn seq {} has no suspended workflow to abort",
                turn.seq
            ));
        }
        return Ok(format!(
            r#"{{"id":0,"reply":{{"abort":{}}}}}"#,
            turn.effect_json
        ));
    }
    sync_call(
        engine,
        &format!(
            r#"{{"id":0,"op":"send","to":{},"msg":{}}}"#,
            quoted(&turn.process),
            turn.envelope_json
        ),
        depth,
    )
}

pub(crate) fn engine_ok(resp: &str, depth: usize) -> bool {
    Json::parse(resp, depth)
        .is_some_and(|j| matches!(j.get("ok").map(|v| &v.kind), Some(JsonKind::Bool(true))))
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

fn single_line_engine_err(err: impl std::fmt::Display) -> String {
    let flat = err
        .to_string()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    format!("the engine did not start: {flat}")
}

pub(crate) type ProcessSchemas = HashMap<String, (String, bool)>;

pub(crate) fn start_in_process_engine(
    manifest: &Manifest,
) -> Result<(Runtime, ProcessSchemas), String> {
    start_in_process_engine_attested(manifest, None)
}

pub(crate) fn start_in_process_engine_attested(
    manifest: &Manifest,
    attest: Option<&VerifiedAttestation>,
) -> Result<(Runtime, ProcessSchemas), String> {
    let mut config = Config::default();
    for flag in &manifest.flags {
        config
            .set(flag)
            .ok_or_else(|| single_line_engine_err(format!("{flag}: not a flag of tts run")))?;
    }
    if !region::reserved() {
        return Err(single_line_engine_err(format!(
            "cannot reserve {RESERVE} bytes of address space for process memory"
        )));
    }
    let mut names = Names::default();
    let mut kinds: Vec<Kind> = Vec::new();
    let mut schemas = HashMap::new();
    let mut compiled_modules: BTreeMap<String, String> = BTreeMap::new();
    for path in manifest.unique_programs() {
        let stem = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let kind_str = stem.strip_suffix(".ts").unwrap_or(&stem).to_string();
        let kind_u16: Vec<u16> = kind_str.encode_utf16().collect();
        if kinds.iter().any(|k| k.name == kind_u16) {
            return Err(single_line_engine_err(format!(
                "{}: the kind {stem} is defined twice",
                path.display()
            )));
        }
        let (program, meta) =
            compile_file_with_meta(path, &mut names).map_err(single_line_engine_err)?;
        if let Some(att) = attest {
            for (shown, bytes) in &meta.module_sources {
                let key = canonical_module_key(shown, &att.manifest_dir);
                let digest = sha256_hex(bytes);
                if let Some(prev) = compiled_modules.insert(key.clone(), digest.clone())
                    && prev != digest
                {
                    return Err(format!(
                        "attest: module {key} changed during startup compilation"
                    ));
                }
            }
        }
        schemas.insert(
            kind_str,
            (meta.state_schema_hash, program.migrate.is_some()),
        );
        kinds.push(Kind {
            name: kind_u16,
            program,
        });
    }
    if let Some(att) = attest {
        if let Some((prelude, prelude_src)) =
            manifest.codemode.as_ref().and_then(|c| c.prelude.as_ref())
        {
            let key = canonical_module_key(&prelude.to_string_lossy(), &att.manifest_dir);
            let digest = sha256_hex(prelude_src.as_bytes());
            if let Some(prev) = compiled_modules.insert(key.clone(), digest.clone())
                && prev != digest
            {
                return Err(format!(
                    "attest: module {key} changed during startup compilation"
                ));
            }
        }
        att.verify_compiled_modules(&compiled_modules)?;
    }
    Ok((Runtime::headless(config, kinds, names), schemas))
}

struct PureEngineClient {
    engine: Runtime,
    depth: usize,
    req_id: u64,
}

impl PureEngineClient {
    fn start(manifest: &Manifest) -> Result<Self, String> {
        let (engine, _) = start_in_process_engine(manifest)?;
        Ok(Self {
            engine,
            depth: manifest.depth,
            req_id: 1,
        })
    }

    fn call(&mut self, body: &str) -> Result<String, String> {
        let line = format!(r#"{{"id":{},{body}}}"#, self.req_id);
        self.req_id += 1;
        sync_call(&mut self.engine, &line, self.depth)
    }

    fn replay(&mut self, turn: &tts_wal::TurnRow) -> Result<String, String> {
        replay_turn(&mut self.engine, turn, self.depth)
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
    let wal = WalReader::open(db_path)?;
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
        if snap.is_none() && turns.iter().all(|t| t.kind == "codemode") {
            return Err(format!(
                "process {proc_name:?} has no replayable actor state at or before seq {target_seq}"
            ));
        }

        let mut alive = false;
        let mut last_seq = snap.as_ref().map_or(0, |s| s.snap_seq);
        let mut ended_reason: Option<String> = None;

        if let Some(s) = &snap {
            client.spawn_checked(
                &s.kind,
                proc_name,
                s.cap,
                Some(s.cps_state_json.as_deref().unwrap_or(&s.state_json)),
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

            let resp = client.replay(turn)?;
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
    let mut compactor = WalStore::begin_offline_compaction(db_path)?;
    let mut unprunable_actors: HashSet<String> = HashSet::new();
    let mut fresh_snaps = Vec::new();
    {
        let plan = compactor.plan();
        if !plan.actors.is_empty() {
            let mut client = PureEngineClient::start(&manifest)?;
            for proc_name in &plan.actors {
                let latest_snap = plan
                    .snaps_by_proc
                    .get(proc_name)
                    .and_then(|v| v.last())
                    .cloned();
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
                        Some(s.cps_state_json.as_deref().unwrap_or(&s.state_json)),
                        &format!("compact failed to restore {proc_name}"),
                    )?;
                    alive = true;
                }

                if let Some(indices) = plan.turns_by_proc.get(proc_name) {
                    for turn in indices
                        .iter()
                        .map(|&idx| &plan.all_turns[idx])
                        .filter(|t| t.seq > after_seq)
                    {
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
                        let resp = client.replay(turn)?;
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
                        && !plan.pending_actors.contains(proc_name)
                        && last_seq > after_seq
                    {
                        let schema_hash = latest_snap
                            .as_ref()
                            .map_or_else(String::new, |s| s.schema_hash.clone());
                        fresh_snaps.push((
                            proc_name.clone(),
                            last_seq,
                            last_kind,
                            last_cap,
                            state_val.raw.to_string(),
                            schema_hash,
                        ));
                    }
                }
            }
        }
    }

    for (proc_name, snap_seq, kind, cap, state_json, schema_hash) in fresh_snaps {
        compactor.record_fresh_snapshot(
            &proc_name,
            snap_seq,
            &kind,
            cap,
            &state_json,
            &schema_hash,
        )?;
    }

    let result = compactor.finish(&unprunable_actors, keep_snapshots)?;
    Ok(result.to_json())
}
