//! Engine bootstrap, SQLite WAL snapshot/turn recovery, box spawning, and host startup (`contract/boxes.md` §6, §8).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::env;
use std::io::{self, stdin};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Child, Command, Stdio, id};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::super::group;
use super::super::http;
use super::super::install::node;
use super::super::json::{Json, Kind, quoted};
use super::super::listen::ListenHub;
use super::super::manifest::{self, Bound, Manifest};
use super::super::mcp;
use super::super::peer::{Lines, Writer, unblock};
use super::super::replay::sync_call;
use super::super::router::{ActorKind, ActorState, FrameId, Router};
use super::super::supervise::{self, Supervisor};
use super::super::timer::TimerWheel;
use super::super::wal::{PendingWorkflow, WalStore};
use super::{ConformLog, DurabilityConformLog, Held, Host, Mode, StartMode};

impl Host {
    fn redrive_pending(&mut self, pending: Vec<PendingWorkflow>) {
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
                    None => self.router.open_recovered_frame(actor_id, wf.workflow_id),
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
    let mut engine = Command::new(&manifest.tts);
    engine.arg("run").args(&manifest.flags).args(programs);
    for origin in &manifest.http {
        for secret_var in &origin.secret_envs {
            engine.env_remove(secret_var);
        }
    }
    for listener in &manifest.listen {
        if let Some(auth) = &listener.auth {
            engine.env_remove(auth.env_name());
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
    let input: OwnedFd = child.stdin.take().unwrap().into();
    let output: OwnedFd = child.stdout.take().unwrap().into();
    let error: OwnedFd = child.stderr.take().unwrap().into();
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

fn wake_pipe() -> Result<(OwnedFd, Arc<OwnedFd>), String> {
    let mut ends = [0; 2];
    // SAFETY: `ends` is a valid 2-element `c_int` array; on `0` return both fds are freshly opened.
    let (rx, tx) = unsafe {
        if libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1]))
    };
    unblock(&rx);
    unblock(&tx);
    Ok((rx, Arc::new(tx)))
}

pub(super) fn start_with_mode(
    file: &Path,
    db_file: Option<&Path>,
    start_mode: StartMode,
) -> Result<Infallible, String> {
    let failed = |error: io::Error| error.to_string();
    let manifest = manifest::read_with_db(file, db_file)?;
    if matches!(start_mode, StartMode::Serve) && manifest.listen.is_empty() {
        return Err("serve requires at least one listen entry in the manifest".to_string());
    }
    let mut wal = match db_file {
        Some(db) => Some(WalStore::open(db)?),
        None => None,
    };
    let tls = if manifest.http.iter().any(|origin| origin.https) {
        Some(http::tls_config()?)
    } else {
        None
    };
    let node = node()?;
    let own = env::current_exe().map_err(failed)?;
    let tools_json = if matches!(start_mode, StartMode::Mcp) || manifest.has_mcp_listen() {
        Some(mcp::build_tools_json(&manifest)?)
    } else {
        None
    };
    let listen = ListenHub::bind(&manifest, tools_json.clone())?;
    if matches!(manifest.bound, Bound::Group { .. }) && !manifest.boxes.is_empty() {
        trial(&own, &node, &manifest)?;
    }
    let mode = match start_mode {
        StartMode::Line => Mode::Line,
        StartMode::Serve => Mode::Serve,
        StartMode::Mcp => Mode::Mcp {
            tools_json: tools_json.expect("invariant: MCP mode builds tools_json"),
            calls: HashMap::new(),
            next_caller: 1,
        },
    };
    let mut router = Router::new(&manifest);
    let (engine, input, output, pending, had_prior_history) =
        engine_with_recovery(&manifest, &mut router, wal.as_mut())?;
    let mut boxes = Vec::new();
    for index in 0..manifest.boxes.len() {
        boxes.push(boxed(&own, &node, &manifest, index).map_err(failed)?);
    }
    let (http_rx, http_tx) = wake_pipe()?;
    let http_counts = vec![0; manifest.http.len()];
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
    let mut host = Host {
        manifest,
        own,
        node,
        mode,
        router,
        listen,
        timers: TimerWheel::default(),
        wal,
        engine,
        input,
        output,
        boxes,
        http_rx,
        http_tx,
        http_done: Arc::new(Mutex::new(VecDeque::new())),
        http_open: BTreeMap::new(),
        http_counts,
        tls,
        chains: HashMap::new(),
        conform: ConformLog::from_env(),
        durability_conform,
        started_at: Instant::now(),
        mcp_calls_total: 0,
        box_restarts_total: 0,
        next: 1,
    };
    host.redrive_pending(pending);
    host.serve(caller)
}
