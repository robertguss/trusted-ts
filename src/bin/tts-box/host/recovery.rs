//! Engine bootstrap, SQLite WAL snapshot/turn recovery, and host construction (`contract/boxes.md` §6, §8).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::env;
use std::io::{self, stdin};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::super::cli::mcp;
#[cfg(target_os = "linux")]
use super::super::config::Bound;
use super::super::config::{self, Manifest};
use super::super::json::{Json, quoted};
use super::super::listen::log::LogFormat;
use super::super::listen::{ListenHub, ListenHubConfig};
use super::super::net::http;
use super::super::net::http_cb::CircuitBreaker;
use super::super::net::http_pool::HttpPool;
use super::super::peer::{Lines, Writer};
#[cfg(target_os = "linux")]
use super::super::pkg::lockfile::node;
use super::super::replay::{engine_ok, format_spawn_body, start_pure_engine, sync_call};
use super::super::router::{FrameId, Router};
use super::super::wal::{PendingWorkflow, SnapshotRow, WalStore};
#[cfg(target_os = "linux")]
use super::core::trial;
use super::core::{ConformLog, DurabilityConformLog, Host, Mode, StartMode, boxed, wake_pipe};
use super::timer::{ScheduleState, TimerWheel};
use tts_engine::compiler::compile_file_with_meta;
use tts_kernel::names::Names;

impl Host {
    fn redrive_pending(&mut self, pending: Vec<PendingWorkflow>) {
        let now = Instant::now();
        for wf in pending {
            let mut cur_frame: Option<FrameId> = None;
            for (depth, step) in wf.stack.iter().enumerate() {
                let Some(actor_id) = self.router.lookup_any(&step.process) else {
                    cur_frame = None;
                    break;
                };
                if !self.router.is_live(actor_id) {
                    cur_frame = None;
                    break;
                }
                let frame_id = match cur_frame {
                    None => match wf.schedule.as_ref().and_then(|(sn, _)| {
                        self.manifest
                            .schedule
                            .iter()
                            .position(|s| s.name == *sn && s.to == actor_id)
                    }) {
                        Some(s_idx) => {
                            self.schedules[s_idx].in_flight = true;
                            if self.schedules[s_idx].next_due <= now {
                                self.schedules[s_idx].next_due =
                                    now + self.manifest.schedule[s_idx].every;
                            }
                            self.router
                                .open_schedule_frame(s_idx, actor_id, wf.workflow_id)
                        }
                        None => self.router.open_recovered_frame(actor_id, wf.workflow_id),
                    },
                    Some(parent) => {
                        let tag = step
                            .peer_tag_in_parent
                            .clone()
                            .unwrap_or_else(|| "0".to_string());
                        self.router.open_peer_frame(
                            parent,
                            tag,
                            actor_id,
                            depth as u8,
                            wf.workflow_id,
                        )
                    }
                };
                cur_frame = Some(frame_id);
            }
            let (Some(top_frame), Some(top_step)) = (cur_frame, wf.stack.last()) else {
                continue;
            };
            let Some(effect_json) = Json::parse(&top_step.effect_json, self.manifest.depth) else {
                self.fail_frame(top_frame, "bad_return");
                continue;
            };
            match top_step.effect_kind.as_str() {
                "ask" => self.ask(top_frame, &effect_json),
                "http" => self.http_call(top_frame, &effect_json),
                "timer" => self.timer_call(top_frame, &effect_json),
                "peer" => self.peer_call(top_frame, &effect_json),
                "kv" => self.kv_call(top_frame, &effect_json),
                "crypto" => self.crypto_call(top_frame, &effect_json),
                _ => {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_checked(
    engine: &mut Child,
    input: &mut Writer,
    output: &mut Lines,
    depth: usize,
    kind: &str,
    name: &str,
    cap: Option<u64>,
    state: Option<&str>,
    migrate: bool,
    err_prefix: &str,
) -> Result<(), String> {
    let mig = if migrate { r#","migrate":true"# } else { "" };
    let spawn_line = format!(
        r#"{{"id":0,{}{mig}}}"#,
        format_spawn_body(kind, name, cap, state)
    );
    let resp = sync_call(engine, input, output, &spawn_line, depth)?;
    if !engine_ok(&resp, depth) {
        let _ = engine.kill();
        return Err(format!("{err_prefix}: {resp}"));
    }
    Ok(())
}

fn compile_actor_schemas(manifest: &Manifest) -> HashMap<String, (String, bool)> {
    let mut out = HashMap::new();
    let mut names = Names::default();
    for path in manifest.unique_programs() {
        let Some(file) = path.file_name().map(|f| f.to_string_lossy()) else {
            continue;
        };
        let kind = file.strip_suffix(".ts").unwrap_or(&file).to_string();
        if let Ok((prog, meta)) = compile_file_with_meta(path, &mut names) {
            out.insert(kind, (meta.state_schema_hash, prog.migrate.is_some()));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn run_snapshot_migration(
    engine: &mut Child,
    input: &mut Writer,
    output: &mut Lines,
    depth: usize,
    kind: &str,
    name: &str,
    cap: Option<u64>,
    snap: &SnapshotRow,
    cur_hash: &str,
    wal: Option<&mut WalStore>,
) -> Result<(), String> {
    spawn_checked(
        engine,
        input,
        output,
        depth,
        kind,
        name,
        cap,
        Some(&snap.state_json),
        true,
        &format!("snapshot migration failed for {name}"),
    )?;
    let snap_req = format!(r#"{{"id":0,"op":"snapshot","name":{}}}"#, quoted(name));
    let snap_resp = sync_call(engine, input, output, &snap_req, depth)?;
    let parsed = Json::parse(&snap_resp, depth)
        .ok_or_else(|| format!("malformed snapshot reply after migrating {name}"))?;
    let state_val = parsed
        .get("state")
        .ok_or_else(|| format!("snapshot after migrating {name} failed: {snap_resp}"))?;
    if let Some(store) = wal {
        store.update_migrated_snapshot(snap, state_val.raw, cur_hash)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn restore_with_migration(
    engine: &mut Child,
    input: &mut Writer,
    output: &mut Lines,
    depth: usize,
    kind: &str,
    name: &str,
    cap: Option<u64>,
    snap: Option<&SnapshotRow>,
    schemas: &HashMap<String, (String, bool)>,
    wal: Option<&mut WalStore>,
    err_prefix: &str,
) -> Result<(), String> {
    let Some(s) = snap else {
        return spawn_checked(
            engine, input, output, depth, kind, name, cap, None, false, err_prefix,
        );
    };
    let (cur_hash, has_migrate) = schemas
        .get(kind)
        .map_or(("", false), |(h, m)| (h.as_str(), *m));
    if !cur_hash.is_empty() && !s.schema_hash.is_empty() && s.schema_hash != cur_hash {
        if !has_migrate {
            let _ = engine.kill();
            return Err(format!(
                "snapshot for {name} has schema {} != current {cur_hash}; export function migrate(old: PrevState): State",
                s.schema_hash
            ));
        }
        return run_snapshot_migration(
            engine, input, output, depth, kind, name, cap, s, cur_hash, wal,
        );
    }
    if s.schema_hash.is_empty() && has_migrate {
        let plain_line = format!(
            r#"{{"id":0,{}}}"#,
            format_spawn_body(kind, name, cap, Some(&s.state_json))
        );
        let resp = sync_call(engine, input, output, &plain_line, depth)?;
        if engine_ok(&resp, depth) {
            if let Some(store) = wal
                && !cur_hash.is_empty()
            {
                store.update_migrated_snapshot(s, &s.state_json, cur_hash)?;
            }
            return Ok(());
        }
        return run_snapshot_migration(
            engine, input, output, depth, kind, name, cap, s, cur_hash, wal,
        );
    }
    spawn_checked(
        engine,
        input,
        output,
        depth,
        kind,
        name,
        cap,
        Some(&s.state_json),
        false,
        err_prefix,
    )
}

fn engine_with_recovery(
    manifest: &Manifest,
    router: &mut Router,
    mut wal: Option<&mut WalStore>,
    schemas: &HashMap<String, (String, bool)>,
) -> Result<(Child, Writer, Lines, Vec<PendingWorkflow>, bool), String> {
    let (mut engine, mut input, mut output) = start_pure_engine(manifest)?;

    let plan = match wal.as_deref_mut() {
        Some(store) => Some(store.load_recovery_plan()?),
        None => None,
    };
    let had_prior_history = plan
        .as_ref()
        .is_some_and(|p| !p.snapshots.is_empty() || !p.replay_turns.is_empty());

    // 1. Spawn static processes (from snapshot if present, else from `start`).
    for process in &manifest.processes {
        let file = process.program.file_name().unwrap().to_string_lossy();
        let kind = file.strip_suffix(".ts").unwrap_or(&file);
        let snap = plan.as_ref().and_then(|p| p.snapshots.get(&process.name));
        restore_with_migration(
            &mut engine,
            &mut input,
            &mut output,
            manifest.depth,
            kind,
            &process.name,
            None,
            snap,
            schemas,
            wal.as_deref_mut(),
            "the engine did not start a process",
        )?;
    }

    // 2. Restore snapshotted pool actors and replay post-snapshot WAL turns without external calls!
    let mut pending = Vec::new();
    if let Some(plan) = plan {
        for (proc_name, snap) in &plan.snapshots {
            if let Some((pool_name, _)) = proc_name.split_once(':')
                && let Some(pool_idx) = manifest.pools.iter().position(|p| p.name == pool_name)
            {
                let actor_id = router.allocate_pool_actor(pool_idx, proc_name.clone());
                router.mark_live(actor_id);
                restore_with_migration(
                    &mut engine,
                    &mut input,
                    &mut output,
                    manifest.depth,
                    &snap.kind,
                    proc_name,
                    snap.cap,
                    Some(snap),
                    schemas,
                    wal.as_deref_mut(),
                    &format!("the engine failed to restore pool actor {proc_name}"),
                )?;
            }
        }

        for turn in &plan.replay_turns {
            let actor_id = match router.lookup_any(&turn.process) {
                Some(id) => id,
                None => {
                    let Some((pool_name, _)) = turn.process.split_once(':') else {
                        let _ = engine.kill();
                        return Err(format!("WAL references unknown process {}", turn.process));
                    };
                    let Some(pool_idx) = manifest.pools.iter().position(|p| p.name == pool_name)
                    else {
                        let _ = engine.kill();
                        return Err(format!("WAL references unknown pool {pool_name}"));
                    };
                    let id = router.allocate_pool_actor(pool_idx, turn.process.clone());
                    router.mark_live(id);
                    spawn_checked(
                        &mut engine,
                        &mut input,
                        &mut output,
                        manifest.depth,
                        &turn.kind,
                        &turn.process,
                        turn.cap,
                        None,
                        false,
                        &format!("the engine failed to spawn pool actor {}", turn.process),
                    )?;
                    id
                }
            };

            let send_line = format!(
                r#"{{"id":0,"op":"send","to":{},"msg":{}}}"#,
                quoted(&turn.process),
                turn.envelope_json
            );
            let resp = sync_call(
                &mut engine,
                &mut input,
                &mut output,
                &send_line,
                manifest.depth,
            )?;
            let parsed_resp = Json::parse(&resp, manifest.depth).unwrap();
            let ended = parsed_resp.get("error").and_then(Json::text) == Some("ended");
            if ended {
                router.mark_ended(actor_id);
            }
            if (ended && router.is_pool(actor_id)) || (!ended && turn.effect_kind == "stop") {
                let stop_line =
                    format!(r#"{{"id":0,"op":"stop","name":{}}}"#, quoted(&turn.process));
                let _ = sync_call(
                    &mut engine,
                    &mut input,
                    &mut output,
                    &stop_line,
                    manifest.depth,
                )?;
                if ended {
                    router.reclaim_pool_actor(actor_id);
                } else {
                    router.stop_or_reclaim(actor_id);
                }
            }
        }
        pending = plan.pending_workflows;
    }

    input.unblock();
    output.unblock();
    Ok((engine, input, output, pending, had_prior_history))
}

pub(super) fn build_host(
    file: &Path,
    db_file: Option<&Path>,
    start_mode: StartMode,
    log_format: LogFormat,
) -> Result<(Host, Option<Lines>), String> {
    let failed = |error: io::Error| error.to_string();
    let manifest_path =
        env::current_dir().map_or_else(|_| file.to_path_buf(), |cwd| cwd.join(file));
    let manifest = config::read_with_db(file, db_file)?;
    if matches!(start_mode, StartMode::Serve)
        && manifest.listen.is_empty()
        && manifest.schedule.is_empty()
    {
        return Err(
            "serve requires at least one listen or schedule entry in the manifest".to_string(),
        );
    }
    let mut wal = match db_file {
        Some(db) => Some(WalStore::open(db)?),
        None => None,
    };
    let tls = if manifest
        .http
        .iter()
        .any(|origin| origin.https && origin.tls.is_none())
    {
        Some(http::tls_config()?)
    } else {
        None
    };
    let mut http_tls = BTreeMap::new();
    for (idx, origin) in manifest.http.iter().enumerate() {
        if let Some(loaded) = &origin.tls {
            http_tls.insert(idx, Arc::clone(&loaded.config));
        }
    }
    #[cfg(target_os = "linux")]
    let node: Option<PathBuf> = if manifest.boxes.is_empty() {
        None
    } else {
        Some(node()?)
    };
    #[cfg(not(target_os = "linux"))]
    let node: Option<PathBuf> = None;
    let own = env::current_exe().map_err(failed)?;
    let tools_json = if matches!(start_mode, StartMode::Mcp) || manifest.has_mcp_listen() {
        Some(mcp::build_tools_json(&manifest)?)
    } else {
        None
    };
    let listen = ListenHub::bind(
        ListenHubConfig {
            listeners: &manifest.listen,
            max_waiting: manifest.waiting,
            max_line: manifest.line,
            json_depth: manifest.depth,
            deadline: manifest.deadline,
        },
        tools_json.clone(),
        log_format,
    )?;
    #[cfg(target_os = "linux")]
    if matches!(manifest.bound, Bound::Group { .. })
        && let Some(node_path) = node.as_deref()
    {
        trial(&own, node_path, &manifest)?;
    }
    let mode = match start_mode {
        StartMode::Line => Mode::Line,
        StartMode::Serve => Mode::Serve,
        StartMode::Mcp => Mode::Mcp {
            tools_json: tools_json.ok_or_else(|| "missing MCP tools schema".to_string())?,
            calls: HashMap::new(),
            next_caller: 1,
        },
    };
    let schemas = compile_actor_schemas(&manifest);
    let mut router = Router::new(&manifest);
    let (engine, input, output, pending, had_prior_history) =
        engine_with_recovery(&manifest, &mut router, wal.as_mut(), &schemas)?;
    let schema_hashes = schemas
        .into_iter()
        .map(|(k, (h, _))| (k, h))
        .collect::<HashMap<_, _>>();
    let mut boxes = Vec::new();
    if !manifest.boxes.is_empty() {
        let node_path = node
            .as_deref()
            .ok_or_else(|| super::super::pkg::lockfile::linux_only_refusal("boxes"))?;
        for index in 0..manifest.boxes.len() {
            boxes.push(boxed(&own, node_path, &manifest, index).map_err(failed)?);
        }
    }
    let (http_rx, http_tx) = wake_pipe()?;
    let http_counts = vec![0; manifest.http.len()];
    let http_breakers = manifest
        .http
        .iter()
        .map(|o| o.circuit_breaker.map(CircuitBreaker::new))
        .collect();
    let caller = match start_mode {
        StartMode::Serve => None,
        StartMode::Line | StartMode::Mcp => {
            let fd = stdin().as_fd().try_clone_to_owned().map_err(failed)?;
            Some(Lines::new(fd, manifest.line))
        }
    };
    let mut durability_conform = DurabilityConformLog::from_env();
    if had_prior_history && let Some(dlog) = durability_conform.as_mut() {
        dlog.write(r#"{"instance":"Host","key":"recover"}"#);
    }
    let started_at = Instant::now();
    let schedules = manifest
        .schedule
        .iter()
        .map(|entry| ScheduleState {
            next_tick: wal
                .as_ref()
                .map_or(1, |w| w.next_schedule_tick(&entry.name)),
            next_due: if entry.start_immediately {
                started_at
            } else {
                started_at + entry.every
            },
            in_flight: false,
        })
        .collect();
    let kv_bytes = match wal.as_ref() {
        Some(w) => w.kv_total_bytes()?,
        None => 0,
    };
    let mut host = Host {
        manifest_path,
        manifest,
        own,
        node,
        mode,
        router,
        listen,
        timers: TimerWheel::default(),
        schedules,
        wal,
        mem_kv: BTreeMap::new(),
        kv_bytes,
        engine,
        input,
        output,
        boxes,
        http_rx,
        http_tx,
        http_done: Arc::new(Mutex::new(VecDeque::new())),
        http_pool: Arc::new(HttpPool::new()),
        http_open: BTreeMap::new(),
        http_counts,
        http_breakers,
        tls,
        http_tls,
        chains: HashMap::new(),
        conform: ConformLog::from_env(),
        durability_conform,
        started_at,
        log_format,
        http_outbound_requests_total: 0,
        http_outbound_errors_total: 0,
        http_outbound_pool_reuses_total: 0,
        http_outbound_retries_total: 0,
        http_outbound_circuit_open_total: 0,
        turns_since_compact: 0,
        wal_compactions_total: 0,
        compact_armed: false,
        compact_quiescing: HashSet::new(),
        compact_quiesce_deadline: None,
        deferred_inbound: Vec::new(),
        deferred_frames: Vec::new(),
        wal_batch: Vec::new(),
        wal_batch_deadline: None,
        mcp_calls_total: 0,
        schedule_ticks_total: 0,
        kv_ops_total: 0,
        crypto_ops_total: 0,
        box_restarts_total: 0,
        reloads_total: 0,
        reload_failures_total: 0,
        schema_hashes,
        next: 1,
    };
    host.redrive_pending(pending);
    Ok((host, caller))
}
