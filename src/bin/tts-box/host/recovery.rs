//! Engine bootstrap, SQLite WAL snapshot/turn recovery, and host construction (`contract/boxes.md` §6, §8).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::env;
use std::io::{self, stdin};
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::super::attest::{AttestConfig, verify_boot_attestation};
use super::super::cli::mcp;
use super::super::config::{self, Manifest};
use super::super::json::{Json, quoted};
use super::super::listen::log::LogFormat;
use super::super::listen::{ListenHub, ListenHubConfig};
use super::super::net::http;
use super::super::net::http_cb::CircuitBreaker;
use super::super::net::http_pool::HttpPool;
use super::super::peer::Lines;
use super::super::replay::{
    ProcessSchemas, engine_ok, format_spawn_body, replay_turn, start_in_process_engine,
    start_in_process_engine_attested, sync_call,
};
use super::super::router::{FrameId, Router};
#[cfg(target_os = "linux")]
use super::super::sandbox::lock;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::core::trial;
use super::core::{ConformLog, DurabilityConformLog, Host, Mode, StartMode, boxed, wake_pipe};
use super::kv_overlay::CodeModeState;
use super::timer::{ScheduleState, TimerWheel};
use tts_engine::runtime::Runtime;
use tts_wal::{PendingWorkflow, SnapshotRow, WalStore};

impl Host {
    fn redrive_pending(&mut self, pending: Vec<PendingWorkflow>, mut wal: Option<&mut WalStore>) {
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
                if self.engine.serializes_workflows(&step.process) {
                    self.router.activate_frame(actor_id, frame_id);
                }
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
                "timer" => self.timer_call_at(top_frame, &effect_json, top_step.fire_at_ms),
                "peer" => self.peer_call(top_frame, &effect_json),
                kind @ ("peer_error" | "peer_ok") => {
                    let answer = if kind == "peer_ok" { "ok" } else { "error" };
                    if let (Some(tag), Some(value)) =
                        (effect_json.get("tag"), effect_json.get(answer))
                    {
                        self.peer_answer(
                            top_frame,
                            tag.raw,
                            &format!(r#""{answer}":{}"#, value.raw),
                        );
                    } else {
                        self.fail_frame(top_frame, "bad_return");
                    }
                }
                "kv" => {
                    let saved = wal
                        .as_ref()
                        .map_or(Ok(None), |wal| wal.kv_tail(wf.workflow_id, top_step.seq));
                    if let Some(answer) = self.wal_or_exit(saved) {
                        self.kv_ops_total += 1;
                        self.deliver_kv_answer(top_frame, &answer);
                    } else {
                        self.kv_call(
                            top_frame,
                            &effect_json,
                            wal.as_deref_mut().map(|w| (w, top_step.seq)),
                        );
                    }
                }
                "crypto" => self.crypto_call(top_frame, &effect_json),
                _ => {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_checked(
    engine: &mut Runtime,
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
    let resp = sync_call(engine, &spawn_line, depth)?;
    if !engine_ok(&resp, depth) {
        return Err(format!("{err_prefix}: {resp}"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_snapshot_migration(
    engine: &mut Runtime,
    depth: usize,
    kind: &str,
    name: &str,
    cap: Option<u64>,
    snap: &SnapshotRow,
    cur_hash: &str,
    wal: Option<&mut WalStore>,
) -> Result<(), String> {
    if snap.cps_state_json.is_some() {
        return Err(format!(
            "cannot migrate {name}: suspended workflows in the WAL checkpoint"
        ));
    }
    spawn_checked(
        engine,
        depth,
        kind,
        name,
        cap,
        Some(&snap.state_json),
        true,
        &format!("snapshot migration failed for {name}"),
    )?;
    let snap_req = format!(r#"{{"id":0,"op":"snapshot","name":{}}}"#, quoted(name));
    let snap_resp = sync_call(engine, &snap_req, depth)?;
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
    engine: &mut Runtime,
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
        return spawn_checked(engine, depth, kind, name, cap, None, false, err_prefix);
    };
    let (cur_hash, has_migrate) = schemas
        .get(kind)
        .map_or(("", false), |(h, m)| (h.as_str(), *m));
    if !cur_hash.is_empty() && !s.schema_hash.is_empty() && s.schema_hash != cur_hash {
        if !has_migrate {
            return Err(format!(
                "snapshot for {name} has schema {} != current {cur_hash}; export function migrate(old: PrevState): State",
                s.schema_hash
            ));
        }
        return run_snapshot_migration(engine, depth, kind, name, cap, s, cur_hash, wal);
    }
    if s.schema_hash.is_empty() && has_migrate {
        if s.cps_state_json.is_some() {
            return Err(format!(
                "cannot restore {name}: suspended workflows require a matching WAL checkpoint schema"
            ));
        }
        let plain_line = format!(
            r#"{{"id":0,{}}}"#,
            format_spawn_body(kind, name, cap, Some(&s.state_json))
        );
        let resp = sync_call(engine, &plain_line, depth)?;
        if engine_ok(&resp, depth) {
            if let Some(store) = wal
                && !cur_hash.is_empty()
            {
                store.stamp_snapshot_schema(s, cur_hash)?;
            }
            return Ok(());
        }
        return run_snapshot_migration(engine, depth, kind, name, cap, s, cur_hash, wal);
    }
    spawn_checked(
        engine,
        depth,
        kind,
        name,
        cap,
        Some(s.cps_state_json.as_deref().unwrap_or(&s.state_json)),
        false,
        err_prefix,
    )
}

type RecoveredEngine = (Runtime, HashMap<String, String>, Vec<PendingWorkflow>, bool);

fn engine_with_recovery(
    manifest: &Manifest,
    router: &mut Router,
    mut wal: Option<&mut WalStore>,
    pre_engine: Option<(Runtime, ProcessSchemas)>,
) -> Result<RecoveredEngine, String> {
    let (mut engine, schemas) = match pre_engine {
        Some(pair) => pair,
        None => start_in_process_engine(manifest)?,
    };

    let plan = match wal.as_deref_mut() {
        Some(store) => Some(store.load_recovery_plan()?),
        None => None,
    };
    let had_prior_history = plan
        .as_ref()
        .is_some_and(|p| !p.snapshots.is_empty() || !p.replay_turns.is_empty());

    for process in &manifest.processes {
        let file = process.program.file_name().unwrap().to_string_lossy();
        let kind = file.strip_suffix(".ts").unwrap_or(&file);
        let snap = plan.as_ref().and_then(|p| p.snapshots.get(&process.name));
        restore_with_migration(
            &mut engine,
            manifest.depth,
            kind,
            &process.name,
            None,
            snap,
            &schemas,
            wal.as_deref_mut(),
            "the engine did not start a process",
        )?;
    }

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
                    manifest.depth,
                    &snap.kind,
                    proc_name,
                    snap.cap,
                    Some(snap),
                    &schemas,
                    wal.as_deref_mut(),
                    &format!("the engine failed to restore pool actor {proc_name}"),
                )?;
            }
        }

        for turn in &plan.replay_turns {
            if turn.kind == "codemode" {
                continue;
            }
            let actor_id = match router.lookup_any(&turn.process) {
                Some(id) => id,
                None => {
                    let Some((pool_name, _)) = turn.process.split_once(':') else {
                        return Err(format!("WAL references unknown process {}", turn.process));
                    };
                    let Some(pool_idx) = manifest.pools.iter().position(|p| p.name == pool_name)
                    else {
                        return Err(format!("WAL references unknown pool {pool_name}"));
                    };
                    let id = router.allocate_pool_actor(pool_idx, turn.process.clone());
                    router.mark_live(id);
                    spawn_checked(
                        &mut engine,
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

            let resp = replay_turn(&mut engine, turn, manifest.depth)?;
            let parsed_resp = Json::parse(&resp, manifest.depth).expect("validated replay reply");
            let ended = parsed_resp.get("error").and_then(Json::text) == Some("ended");
            if ended {
                router.mark_ended(actor_id);
            }
            if (ended && router.is_pool(actor_id)) || (!ended && turn.effect_kind == "stop") {
                let stop_line =
                    format!(r#"{{"id":0,"op":"stop","name":{}}}"#, quoted(&turn.process));
                let _ = sync_call(&mut engine, &stop_line, manifest.depth)?;
                if ended {
                    router.reclaim_pool_actor(actor_id);
                } else {
                    router.stop_or_reclaim(actor_id);
                }
            }
        }
        pending = plan.pending_workflows;
    }

    let schema_hashes = schemas
        .into_iter()
        .map(|(k, (h, _))| (k, h))
        .collect::<HashMap<_, _>>();
    Ok((engine, schema_hashes, pending, had_prior_history))
}

pub(super) fn build_host(
    file: &Path,
    db_file: Option<&Path>,
    start_mode: StartMode,
    log_format: LogFormat,
    attest_cfg: Option<&AttestConfig>,
) -> Result<(Host, Option<Lines>), String> {
    let failed = |error: io::Error| error.to_string();
    let manifest_path =
        env::current_dir().map_or_else(|_| file.to_path_buf(), |cwd| cwd.join(file));
    let verified_attest = attest_cfg
        .map(|cfg| verify_boot_attestation(cfg, &manifest_path))
        .transpose()?;
    let extra_guarded = attest_cfg.map_or_else(Vec::new, AttestConfig::guarded_paths);
    let manifest = config::read_with_db_and_guards(
        file,
        db_file,
        &extra_guarded,
        verified_attest.as_ref().map(|a| a.manifest_raw.as_str()),
    )?;
    if matches!(start_mode, StartMode::Serve)
        && manifest.listen.is_empty()
        && manifest.schedule.is_empty()
    {
        return Err(
            "serve requires at least one listen or schedule entry in the manifest".to_string(),
        );
    }
    let pre_engine = if let Some(att) = verified_attest.as_ref() {
        att.verify_manifest_boxes_and_actors(&manifest)?;
        Some(start_in_process_engine_attested(&manifest, Some(att))?)
    } else {
        None
    };
    let attested_manifest_sha256 = verified_attest.map(|a| a.manifest_sha256);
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
    let node = manifest.resolved_node.clone();
    #[cfg(target_os = "linux")]
    if node.is_some() {
        lock::require_abi(
            lock::effective_abi(lock::abi()),
            manifest.min_landlock_abi,
            manifest.has_scoped_tcp(),
        )?;
    }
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
    if matches!(manifest.bound, config::Bound::Group { .. })
        && let Some(node_path) = node.as_deref()
    {
        trial(&own, node_path, &manifest)?;
    }
    #[cfg(target_os = "macos")]
    if let Some(node_path) = node.as_deref() {
        trial(&own, node_path, &manifest)?;
    }
    let (codemode_cfg, codemode) = if matches!(start_mode, StartMode::Code)
        || manifest.codemode.is_some()
        || manifest.has_codemode_listen()
    {
        let cfg = manifest.effective_codemode();
        let policy = manifest.codemode_policy_spec(&cfg)?;
        (Some(cfg), CodeModeState::with_policy(policy))
    } else {
        (None, CodeModeState::default())
    };
    let mode = match start_mode {
        StartMode::Line => Mode::Line,
        StartMode::Serve => Mode::Serve,
        StartMode::Code => Mode::Code,
        StartMode::Mcp => Mode::Mcp {
            tools_json: tools_json.ok_or_else(|| "missing MCP tools schema".to_string())?,
            calls: HashMap::new(),
            next_caller: 1,
        },
    };
    let mut router = Router::new(&manifest);
    let (engine, schema_hashes, pending, had_prior_history) =
        engine_with_recovery(&manifest, &mut router, wal.as_mut(), pre_engine)?;
    let (http_rx, http_tx) = wake_pipe()?;
    #[cfg(target_os = "macos")]
    let footprint_wake = node
        .as_ref()
        .map(|_| super::super::sandbox::seatbelt_darwin::FootprintWake::new(Arc::clone(&http_tx)))
        .transpose()
        .map_err(failed)?;
    let http_counts = vec![0; manifest.http.len()];
    let http_breakers = manifest
        .http
        .iter()
        .map(|o| o.circuit_breaker.map(CircuitBreaker::new))
        .collect();
    let caller = match start_mode {
        StartMode::Serve => None,
        StartMode::Line | StartMode::Mcp | StartMode::Code => {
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
    let mut boxes: Vec<super::core::Held> = Vec::new();
    if let Some(node_path) = node.as_deref() {
        for index in 0..manifest.boxes.len() {
            match boxed(&own, node_path, &manifest, index) {
                Ok(held) => boxes.push(held),
                Err(error) => {
                    for child in boxes.iter_mut().filter_map(|held| held.child.as_mut()) {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                    return Err(failed(error));
                }
            }
        }
    }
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
        wal: None,
        mem_kv: tts_wal::MemKv::default(),
        kv_bytes: 0,
        engine,
        engine_in: VecDeque::new(),
        boxes,
        http_rx,
        #[cfg(target_os = "macos")]
        footprint_wake,
        http_tx,
        http_done: Arc::new(Mutex::new(VecDeque::new())),
        http_pool: Arc::new(HttpPool::new()),
        http_live_workers: Arc::new(AtomicUsize::new(0)),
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
        compact_submitted: false,
        compact_quiescing: HashSet::new(),
        compact_quiesce_deadline: None,
        deferred_inbound: Vec::new(),
        deferred_frames: Vec::new(),
        mcp_calls_total: 0,
        schedule_ticks_total: 0,
        kv_ops_total: 0,
        crypto_ops_total: 0,
        box_restarts_total: 0,
        reloads_total: 0,
        reload_failures_total: 0,
        schema_hashes,
        attested_manifest_sha256,
        codemode_cfg,
        codemode,
        next: 1,
    };
    host.redrive_pending(pending, wal.as_mut());
    if let Some(store) = wal {
        let config = host.manifest.kv.clone();
        let writer = super::core::HostWal::new(store, super::kv_seal::StoreCodec(config));
        let writer = match writer {
            Ok(writer) => writer,
            Err(error) => {
                for child in host.boxes.iter_mut().filter_map(|held| held.child.as_mut()) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                return Err(error);
            }
        };
        host.kv_bytes = writer.stats.kv_total_bytes;
        host.wal = Some(writer);
    }
    Ok((host, caller))
}
