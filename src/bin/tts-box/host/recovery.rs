//! Engine bootstrap, SQLite WAL snapshot/turn recovery, box spawning, and host startup (`contract/boxes.md` §6, §8).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::env;
use std::io::{self, stdin};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::id;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[cfg(target_os = "linux")]
use super::super::group;
use super::super::http;
use super::super::http_cb::CircuitBreaker;
use super::super::http_pool::HttpPool;
use super::super::json::{Json, Kind, quoted};
use super::super::listen::log::LogFormat;
use super::super::listen::{self, ListenHub};
#[cfg(target_os = "linux")]
use super::super::lockfile::node;
#[cfg(target_os = "linux")]
use super::super::manifest::Bound;
use super::super::manifest::{self, Manifest};
use super::super::mcp;
use super::super::peer::{Lines, Writer, unblock};
use super::super::replay::sync_call;
use super::super::router::{ActorKind, ActorState, FrameId, Router};
use super::super::supervise::{self, Supervisor};
use super::super::timer::{ScheduleState, TimerWheel};
use super::super::wal::{PendingWorkflow, WalStore};
use super::{ConformLog, DurabilityConformLog, Held, Host, Mode, StartMode};

struct StagedReload {
    listen: Vec<(usize, Arc<rustls::ServerConfig>)>,
    http: Vec<(usize, Arc<rustls::ClientConfig>)>,
    net_policies: Vec<manifest::ListenerNetPolicy>,
}

impl Host {
    fn stage_reload(&self) -> Result<StagedReload, String> {
        let listen = self.listen.stage_tls_reload()?;
        let mut http = Vec::new();
        for (idx, origin) in self.manifest.http.iter().enumerate() {
            if let Some(loaded) = &origin.tls {
                let cfg = listen::tls::load_client_config(&loaded.spec, &origin.name)?;
                http.push((idx, cfg));
            }
        }
        let names = self.listen.listener_names();
        let net_policies = manifest::reload_listen_network_policies(&self.manifest_path, &names)?;
        Ok(StagedReload {
            listen,
            http,
            net_policies,
        })
    }

    pub(super) fn check_reload(&mut self) {
        if listen::take_reload_signals() == 0 {
            return;
        }
        match self.stage_reload() {
            Ok(staged) => {
                let count = staged.net_policies.len() + staged.http.len();
                self.listen.commit_tls_reload(staged.listen);
                self.listen.commit_net_policies(staged.net_policies);
                for (idx, cfg) in staged.http {
                    self.http_tls.insert(idx, cfg);
                }
                self.http_pool.clear_all();
                self.reloads_total += 1;
                listen::log::log_reload(self.log_format, count);
            }
            Err(err) => {
                self.reload_failures_total += 1;
                listen::log::log_reload_error(self.log_format, &err);
            }
        }
    }

    fn redrive_pending(&mut self, pending: Vec<PendingWorkflow>) {
        let now = Instant::now();
        for wf in pending {
            let mut cur_frame: Option<FrameId> = None;
            for (depth, step) in wf.stack.iter().enumerate() {
                let Some(actor_id) = self.router.lookup_any(&step.process) else {
                    cur_frame = None;
                    break;
                };
                if !matches!(self.router.actors[actor_id].state, ActorState::Live) {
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
                _ => {}
            }
        }
    }
}

fn engine_with_recovery(
    manifest: &Manifest,
    router: &mut Router,
    wal: Option<&mut WalStore>,
) -> Result<(Child, Writer, Lines, Vec<PendingWorkflow>, bool), String> {
    let failed = |error: io::Error| error.to_string();
    let mut engine = Command::new(&manifest.tts);
    engine
        .arg("run")
        .args(&manifest.flags)
        .args(manifest.unique_programs());
    for origin in &manifest.http {
        for secret_var in &origin.secret_envs {
            engine.env_remove(secret_var);
        }
    }
    for auth in manifest
        .listen
        .iter()
        .flat_map(manifest::Listener::auth_entries)
    {
        engine.env_remove(auth.env_name());
        if let Some(prev) = auth.prev_env_name() {
            engine.env_remove(prev);
        }
    }
    engine.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut engine = engine.spawn().map_err(failed)?;
    let mut input = Writer::new(engine.stdin.take().unwrap().into());
    let mut output = Lines::new(engine.stdout.take().unwrap().into(), manifest.line);

    let plan = match wal {
        Some(store) => Some(store.load_recovery_plan()?),
        None => None,
    };
    let had_prior_history = plan
        .as_ref()
        .is_some_and(|p| !p.snapshots.is_empty() || !p.replay_turns.is_empty());

    // 1. Spawn static processes (from snapshot if present, else from `start`).
    for process in &manifest.processes {
        let file = process.program.file_name().unwrap().to_string_lossy();
        let kind = quoted(file.strip_suffix(".ts").unwrap_or(&file));
        let name = quoted(&process.name);
        let state_part = plan
            .as_ref()
            .and_then(|p| p.snapshots.get(&process.name))
            .map_or(String::new(), |s| format!(r#","state":{}"#, s.state_json));
        let spawn_line =
            format!(r#"{{"id":0,"op":"spawn","kind":{kind},"name":{name}{state_part}}}"#);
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
            let _ = engine.kill();
            return Err(format!("the engine did not start a process: {resp}"));
        }
    }

    // 2. Restore snapshotted pool actors and replay post-snapshot WAL turns without external calls!
    let mut pending = Vec::new();
    if let Some(plan) = plan {
        for (proc_name, snap) in &plan.snapshots {
            if let Some((pool_name, _)) = proc_name.split_once(':')
                && let Some(pool_idx) = manifest.pools.iter().position(|p| p.name == pool_name)
            {
                let actor_id = router.allocate_pool_actor(pool_idx, proc_name.clone());
                router.actors[actor_id].state = ActorState::Live;
                let cap_field = snap.cap.map_or(String::new(), |c| format!(r#","cap":{c}"#));
                let spawn_line = format!(
                    r#"{{"id":0,"op":"spawn","kind":{},"name":{}{cap_field},"state":{}}}"#,
                    quoted(&snap.kind),
                    quoted(proc_name),
                    snap.state_json
                );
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
                    let _ = engine.kill();
                    return Err(format!(
                        "the engine failed to restore pool actor {proc_name}: {resp}"
                    ));
                }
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
                    router.actors[id].state = ActorState::Live;
                    let cap_field = turn.cap.map_or(String::new(), |c| format!(r#","cap":{c}"#));
                    let spawn_line = format!(
                        r#"{{"id":0,"op":"spawn","kind":{},"name":{}{cap_field}}}"#,
                        quoted(&turn.kind),
                        quoted(&turn.process)
                    );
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
                        let _ = engine.kill();
                        return Err(format!(
                            "the engine failed to spawn pool actor {}: {resp}",
                            turn.process
                        ));
                    }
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
            if parsed_resp.get("error").and_then(Json::text) == Some("ended") {
                router.actors[actor_id].state = ActorState::Ended;
                if matches!(router.actors[actor_id].kind, ActorKind::Pool(_)) {
                    let stop_line =
                        format!(r#"{{"id":0,"op":"stop","name":{}}}"#, quoted(&turn.process));
                    let _ = sync_call(
                        &mut engine,
                        &mut input,
                        &mut output,
                        &stop_line,
                        manifest.depth,
                    )?;
                    router.reclaim_pool_actor(actor_id);
                }
                continue;
            }
            if turn.effect_kind == "stop" {
                let stop_line =
                    format!(r#"{{"id":0,"op":"stop","name":{}}}"#, quoted(&turn.process));
                let _ = sync_call(
                    &mut engine,
                    &mut input,
                    &mut output,
                    &stop_line,
                    manifest.depth,
                )?;
                match router.actors[actor_id].kind {
                    ActorKind::Static(_) => router.actors[actor_id].state = ActorState::Stopped,
                    ActorKind::Pool(_) => router.reclaim_pool_actor(actor_id),
                }
            }
        }
        pending = plan.pending_workflows;
    }

    unblock(&input.fd);
    unblock(&output.fd);
    Ok((engine, input, output, pending, had_prior_history))
}

#[cfg(target_os = "linux")]
fn launcher(own: &Path, manifest: &Manifest, index: usize) -> Command {
    let mut command = match manifest.bound {
        Bound::Group {
            memory,
            tasks,
            cpu_weight,
        } => {
            let mut cmd = group::scope(memory, tasks, cpu_weight, own);
            cmd.arg("run")
                .arg(id().to_string())
                .arg(&manifest.boxes[index].folder)
                .arg(format!("--memory={memory}"))
                .arg(format!("--tasks={tasks}"))
                .arg(format!("--cpu-weight={cpu_weight}"));
            cmd
        }
        Bound::Space(space) => {
            let mut cmd = Command::new(own);
            cmd.arg("run")
                .arg(id().to_string())
                .arg(&manifest.boxes[index].folder)
                .arg(format!("--address-space={space}"));
            cmd
        }
    };
    command.arg(format!("--descriptors={}", manifest.descriptors));
    command
}

#[cfg(target_os = "linux")]
fn trial(own: &Path, node: &Path, manifest: &Manifest) -> Result<(), String> {
    let mut command = launcher(own, manifest, 0);
    command.arg("--").arg(node).args(["-e", "0"]);
    let tried = command.stdin(Stdio::null()).output();
    let tried = tried.map_err(|error| format!("systemd-run: {error}"))?;
    if tried.status.success() {
        return Ok(());
    }
    let said = group::said(tried.status, &[&tried.stderr]);
    Err(format!("no box starts in a memory group: {said}"))
}

#[cfg(target_os = "linux")]
pub(super) fn spawn_box(
    own: &Path,
    node: &Path,
    manifest: &Manifest,
    index: usize,
) -> io::Result<(Child, Writer, Lines, OwnedFd)> {
    let held = &manifest.boxes[index];
    let mut command = launcher(own, manifest, index);
    command.args(&held.flags).arg("--").arg(node);
    command.arg(held.folder.join("entry.mjs"));
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let Some(stdin_pipe) = child.stdin.take() else {
        return Err(io::Error::other("missing box stdin pipe"));
    };
    let Some(stdout_pipe) = child.stdout.take() else {
        return Err(io::Error::other("missing box stdout pipe"));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        return Err(io::Error::other("missing box stderr pipe"));
    };
    let input: OwnedFd = stdin_pipe.into();
    let output: OwnedFd = stdout_pipe.into();
    let error: OwnedFd = stderr_pipe.into();
    for fd in [&input, &output, &error] {
        unblock(fd);
    }
    Ok((
        child,
        Writer::new(input),
        Lines::new(output, manifest.line),
        error,
    ))
}

#[cfg(not(target_os = "linux"))]
pub(super) fn spawn_box(
    _own: &Path,
    _node: &Path,
    manifest: &Manifest,
    index: usize,
) -> io::Result<(Child, Writer, Lines, OwnedFd)> {
    let _ = (
        &manifest.bound,
        manifest.descriptors,
        &manifest.boxes[index].flags,
    );
    Err(io::Error::other(
        super::super::lockfile::linux_only_refusal("boxes"),
    ))
}

fn boxed(own: &Path, node: &Path, manifest: &Manifest, index: usize) -> io::Result<Held> {
    let (child, input, output, error) = spawn_box(own, node, manifest, index)?;
    Ok(Held {
        child: Some(child),
        input: Some(input),
        output: Some(output),
        error: Some(error),
        stderr: supervise::StderrRing::default(),
        open: BTreeMap::new(),
        alive: true,
        supervisor: Supervisor::new(manifest.boxes[index].restart),
    })
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn pipe_cloexec_posix() -> Result<(OwnedFd, OwnedFd), String> {
    let mut ends = [0; 2];
    // SAFETY: `ends` is a valid 2-element `c_int` buffer; on `0` return `pipe(2)` has opened
    // two fresh descriptors whose ownership transfers immediately to `OwnedFd`, guaranteeing both
    // descriptors are closed via `Drop` if a subsequent `fcntl` call fails.
    let (rx, tx) = unsafe {
        if libc::pipe(ends.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1]))
    };
    for fd in [&rx, &tx] {
        // SAFETY: `fd` is a live file descriptor owned by `OwnedFd`; `F_GETFD` and `F_SETFD`
        // take scalar integer flag arguments (`FD_CLOEXEC`) and dereference no pointers.
        let rc = unsafe {
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFD);
            if flags < 0 {
                -1
            } else {
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC)
            }
        };
        if rc < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
    }
    Ok((rx, tx))
}

pub(crate) fn pipe_cloexec() -> Result<(OwnedFd, OwnedFd), String> {
    #[cfg(target_os = "linux")]
    {
        let mut ends = [0; 2];
        // SAFETY: `ends` is a valid 2-element `c_int` array; on `0` return `pipe2(2)` has freshly
        // opened two `O_CLOEXEC` file descriptors whose ownership transfers to `OwnedFd`.
        unsafe {
            if libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
                return Err(io::Error::last_os_error().to_string());
            }
            Ok((OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])))
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        pipe_cloexec_posix()
    }
}

fn wake_pipe() -> Result<(OwnedFd, Arc<OwnedFd>), String> {
    let (rx, tx) = pipe_cloexec()?;
    unblock(&rx);
    unblock(&tx);
    Ok((rx, Arc::new(tx)))
}

pub(super) fn start_with_mode(
    file: &Path,
    db_file: Option<&Path>,
    start_mode: StartMode,
    log_format: LogFormat,
) -> Result<Infallible, String> {
    let failed = |error: io::Error| error.to_string();
    let manifest_path =
        env::current_dir().map_or_else(|_| file.to_path_buf(), |cwd| cwd.join(file));
    let manifest = manifest::read_with_db(file, db_file)?;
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
    let listen = ListenHub::bind(&manifest, tools_json.clone(), log_format)?;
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
    let mut router = Router::new(&manifest);
    let (engine, input, output, pending, had_prior_history) =
        engine_with_recovery(&manifest, &mut router, wal.as_mut())?;
    let mut boxes = Vec::new();
    if !manifest.boxes.is_empty() {
        let node_path = node
            .as_deref()
            .ok_or_else(|| super::super::lockfile::linux_only_refusal("boxes"))?;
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
        deferred_frames: Vec::new(),
        mcp_calls_total: 0,
        schedule_ticks_total: 0,
        box_restarts_total: 0,
        reloads_total: 0,
        reload_failures_total: 0,
        next: 1,
    };
    host.redrive_pending(pending);
    host.serve(caller)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    use super::{pipe_cloexec, pipe_cloexec_posix};

    #[test]
    fn pipe_cloexec_and_posix_fallback_set_fd_cloexec_and_transfer_bytes() {
        for (label, pair) in [("native", pipe_cloexec()), ("posix", pipe_cloexec_posix())] {
            let (rx, tx) = pair.unwrap();
            for fd in [&rx, &tx] {
                // SAFETY: `fd` is a live `OwnedFd` created above; `F_GETFD` reads descriptor flags.
                let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
                assert!(flags >= 0, "{label}: F_GETFD failed");
                assert_ne!(
                    flags & libc::FD_CLOEXEC,
                    0,
                    "{label}: expected FD_CLOEXEC set"
                );
            }
            let msg = b"ping";
            // SAFETY: `tx` and `rx` are live pipe endpoints and buffers are valid 4-byte stack arrays.
            unsafe {
                assert_eq!(
                    libc::write(tx.as_raw_fd(), msg.as_ptr().cast(), msg.len()),
                    4
                );
                let mut got = [0u8; 4];
                assert_eq!(
                    libc::read(rx.as_raw_fd(), got.as_mut_ptr().cast(), got.len()),
                    4
                );
                assert_eq!(&got, msg);
            }
        }
    }
}
