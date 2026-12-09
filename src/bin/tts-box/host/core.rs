//! Core host state, stdout writer, box launcher, SIGHUP reload, and snapshot queue helpers (`contract/boxes.md` §6, §7).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write, stdout};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::id;
use std::process::{Child, ExitStatus, exit};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::super::config::Bound;
use super::super::config::{self, CodeModeConfig, Manifest};
use super::super::json::quoted;
use super::super::listen::http_resp::ListenerNetPolicy;
use super::super::listen::log::LogFormat;
use super::super::listen::{self, AdminRoute, InboundEvent, ListenHub, mcp_tool_result_json};
use super::super::net::http::HttpOutcome;
use super::super::net::http_cb::CircuitBreaker;
use super::super::net::http_pool::HttpPool;
use super::super::net::tls_load::load_client_config;
use super::super::peer::{Writer, unblock};
use super::super::router::{ActorId, Frame, FrameId, Router};
#[cfg(target_os = "linux")]
use super::super::sandbox::cgroup;
#[cfg(target_os = "macos")]
use super::super::sandbox::{seatbelt, seatbelt_darwin};
use super::super::supervise::{self, Supervisor};
use super::framed::FramedReader;
use super::kv_overlay::CodeModeState;
use super::timer::{ScheduleState, TimerWheel};
use tts_wal::{
    KvCodec, KvRequest, MemKv, PendingKvOp, PendingWalTurn, WalAck, WalCommand, WalStats, WalStore,
    WalWriter,
};

pub(super) enum EngineOp {
    Send {
        actor: ActorId,
        frame: FrameId,
        envelope: String,
        crossing: Option<(&'static str, String)>,
    },
    SpawnPool {
        actor: ActorId,
    },
    Snapshot {
        process: String,
        kind: String,
        cap: Option<u64>,
        seq: u64,
    },
    StopActor,
}

pub(super) struct Ask {
    pub(super) frame: FrameId,
    pub(super) tag: String,
    pub(super) conform_tag: Option<String>,
    pub(super) deadline: Instant,
}

pub(super) struct LiveStream {
    pub(super) conn_id: u64,
    pub(super) deadline: Instant,
}

#[derive(Clone, Copy)]
pub(super) enum HttpParse {
    Text,
    Json,
    Base64,
}

pub(super) struct PendingHttp {
    pub(super) frame: FrameId,
    pub(super) origin: usize,
    pub(super) tag: String,
    pub(super) deadline: Instant,
    pub(super) parse: HttpParse,
}

pub(super) struct Held {
    pub(super) child: Option<BoxChild>,
    pub(super) input: Option<Writer>,
    pub(super) output: Option<FramedReader>,
    pub(super) error: Option<OwnedFd>,
    pub(super) stderr: supervise::StderrRing,
    pub(super) open: BTreeMap<u64, Ask>,
    pub(super) streams: BTreeMap<u64, LiveStream>,
    pub(super) cancelled: HashSet<u64>,
    pub(super) consecutive_timeouts: u32,
    pub(super) ping: Option<(u64, Instant)>,
    pub(super) next_ping: u64,
    pub(super) alive: bool,
    pub(super) supervisor: Supervisor,
}

#[derive(Clone, Copy)]
pub(super) enum StartMode {
    Line,
    Serve,
    Mcp,
    Code,
}

pub(super) enum Mode {
    Line,
    Serve,
    Code,
    Mcp {
        tools_json: String,
        calls: HashMap<u64, String>,
        next_caller: u64,
    },
}

fn open_log(var: &str, append: bool) -> Option<(PathBuf, fs::File)> {
    let path = PathBuf::from(env::var_os(var)?);
    let mut opts = OpenOptions::new();
    opts.create(true);
    if append {
        opts.append(true);
    } else {
        opts.write(true).truncate(true);
    }
    Some((path.clone(), opts.open(path).ok()?))
}

fn write_log_line(file: &mut fs::File, line: &str) {
    let _ = writeln!(file, "{line}");
    let _ = file.flush();
}

pub(super) struct ConformLog {
    file: fs::File,
    next_ask: u64,
}

impl ConformLog {
    pub(super) fn from_env() -> Option<Self> {
        let (_, file) = open_log("TTS_CONFORM_SUPERVISION_LOG", false)?;
        Some(ConformLog { file, next_ask: 1 })
    }

    pub(super) fn fresh_tag(&mut self) -> String {
        let tag = format!("tag-{}", self.next_ask);
        self.next_ask += 1;
        tag
    }

    pub(super) fn write(&mut self, line: &str) {
        write_log_line(&mut self.file, line);
    }
}

pub(super) struct DurabilityConformLog {
    file: fs::File,
    pub(super) epoch: usize,
}

impl DurabilityConformLog {
    pub(super) fn from_env() -> Option<Self> {
        let path = env::var_os("TTS_CONFORM_DURABILITY_LOG")?;
        let epoch = fs::read_to_string(&path).map_or(0, |t| {
            t.lines()
                .filter(|l| l.contains(r#""key":"sigkill""#))
                .count()
        });
        let (_, file) = open_log("TTS_CONFORM_DURABILITY_LOG", true)?;
        Some(DurabilityConformLog { file, epoch })
    }

    pub(super) fn write(&mut self, line: &str) {
        write_log_line(&mut self.file, line);
    }
}

pub(super) enum PreparedKv {
    BadReturn,
    Denied { tag: String },
    Error { tag: String, code: &'static str },
    Op(KvRequest),
}

pub(super) struct PendingWalEffect {
    pub(super) actor_id: ActorId,
    pub(super) frame_id: FrameId,
    pub(super) item: (PendingWalTurn, Option<PendingKvOp>),
    pub(super) action: PostCommitAction,
}

pub(super) enum PostKvAction {
    BadReturn,
    Denied { tag: String },
    Error { tag: String, code: &'static str },
    Apply,
}

pub(super) enum PostCommitAction {
    Abort {
        detail: String,
        peer_err: &'static str,
    },
    Ended {
        detail: String,
        peer_err: &'static str,
    },
    Reply,
    Stop,
    Ask,
    Peer,
    Http,
    Timer,
    Kv(PostKvAction),
    Crypto,
}

pub(super) type Post = (ActorId, FrameId, PostCommitAction);

pub(super) enum Fence {
    Admin(u64, AdminRoute),
    Reload,
}

pub(super) struct HostWal {
    pub(super) commands: SyncSender<WalCommand>,
    pub(super) replies: Receiver<Result<(WalAck, WalStats), String>>,
    pub(super) thread: JoinHandle<()>,
    pub(super) wake_rx: OwnedFd,
    pub(super) queued: VecDeque<WalCommand>,
    pub(super) effects: HashMap<u64, Post>,
    pub(super) pending_actors: HashMap<ActorId, usize>,
    pub(super) next_workflow: u64,
    pub(super) dirty: HashMap<String, (u64, u64)>,
    pub(super) unprunable: std::collections::HashSet<String>,
    pub(super) stats: WalStats,
    pub(super) fences: HashMap<u64, Fence>,
    pub(super) shutting_down: bool,
}

impl HostWal {
    pub(super) fn new(
        store: WalStore,
        codec: impl KvCodec + Send + 'static,
    ) -> Result<Self, String> {
        let (wake_rx, wake_tx) = wake_pipe()?;
        let WalWriter {
            commands,
            replies,
            thread,
            stats,
            snapshot_progress,
            next_workflow,
        } = WalWriter::start(store, codec, move || {
            let _ = (&*wake_tx).write_all(&[1]);
        })
        .map_err(|e| format!("start WAL writer: {e}"))?;
        Ok(Self {
            commands,
            replies,
            thread,
            wake_rx,
            queued: VecDeque::new(),
            effects: HashMap::new(),
            pending_actors: HashMap::new(),
            next_workflow,
            dirty: snapshot_progress,
            unprunable: Default::default(),
            stats,
            fences: HashMap::new(),
            shutting_down: false,
        })
    }

    pub(super) fn submit(&mut self) -> Result<(), String> {
        while let Some(command) = self.queued.pop_front() {
            match self.commands.try_send(command) {
                Ok(()) => {}
                Err(TrySendError::Full(command)) => {
                    self.queued.push_front(command);
                    break;
                }
                Err(TrySendError::Disconnected(_)) => return Err("WAL writer disconnected".into()),
            }
        }
        Ok(())
    }
}

pub(super) struct Host {
    pub(super) manifest_path: PathBuf,
    pub(super) manifest: Manifest,
    pub(super) own: PathBuf,
    pub(super) node: Option<PathBuf>,
    pub(super) mode: Mode,
    pub(super) router: Router,
    pub(super) listen: ListenHub,
    pub(super) timers: TimerWheel,
    pub(super) schedules: Vec<ScheduleState>,
    pub(super) wal: Option<HostWal>,
    pub(super) mem_kv: MemKv,
    pub(super) kv_bytes: u64,
    pub(super) engine: tts_engine::runtime::Runtime,
    pub(super) engine_in: VecDeque<String>,
    pub(super) boxes: Vec<Held>,
    pub(super) http_rx: OwnedFd,
    #[cfg(target_os = "macos")]
    pub(super) footprint_wake: Option<seatbelt_darwin::FootprintWake>,
    pub(super) http_tx: Arc<fs::File>,
    pub(super) http_done: Arc<Mutex<VecDeque<(u64, HttpOutcome)>>>,
    pub(super) http_pool: Arc<HttpPool>,
    pub(super) http_live_workers: Arc<AtomicUsize>,
    pub(super) http_open: BTreeMap<u64, PendingHttp>,
    pub(super) http_counts: Vec<usize>,
    pub(super) http_breakers: Vec<Option<CircuitBreaker>>,
    pub(super) tls: Option<Arc<rustls::ClientConfig>>,
    pub(super) http_tls: BTreeMap<usize, Arc<rustls::ClientConfig>>,
    pub(super) chains: HashMap<u64, EngineOp>,
    pub(super) conform: Option<ConformLog>,
    pub(super) durability_conform: Option<DurabilityConformLog>,
    pub(super) started_at: Instant,
    pub(super) log_format: LogFormat,
    pub(super) http_outbound_requests_total: u64,
    pub(super) http_outbound_errors_total: u64,
    pub(super) http_outbound_pool_reuses_total: u64,
    pub(super) http_outbound_retries_total: u64,
    pub(super) http_outbound_circuit_open_total: u64,
    pub(super) turns_since_compact: u64,
    pub(super) wal_compactions_total: u64,
    pub(super) compact_armed: bool,
    pub(super) compact_submitted: bool,
    pub(super) compact_quiescing: HashSet<ActorId>,
    pub(super) compact_quiesce_deadline: Option<Instant>,
    pub(super) deferred_inbound: Vec<InboundEvent>,
    pub(super) deferred_frames: Vec<(Frame, String)>,
    pub(super) mcp_calls_total: u64,
    pub(super) schedule_ticks_total: u64,
    pub(super) kv_ops_total: u64,
    pub(super) crypto_ops_total: u64,
    pub(super) box_restarts_total: u64,
    pub(super) reloads_total: u64,
    pub(super) reload_failures_total: u64,
    pub(super) schema_hashes: HashMap<String, String>,
    pub(super) attested_manifest_sha256: Option<String>,
    pub(super) codemode_cfg: Option<CodeModeConfig>,
    pub(super) codemode: CodeModeState,
    pub(super) next: u64,
}

struct StagedReload {
    listen: Vec<(usize, Arc<rustls::ServerConfig>)>,
    http: Vec<(usize, Arc<rustls::ClientConfig>)>,
    net_policies: Vec<ListenerNetPolicy>,
}

impl Host {
    pub(super) fn wal_backpressured(&self) -> bool {
        self.wal
            .as_ref()
            .is_some_and(|w| w.effects.len() >= 256 || w.queued.len() >= 256)
    }

    pub(super) fn enqueue_wal_effect(&mut self, effect: PendingWalEffect) {
        let id = self.next;
        self.next += 1;
        let wal = self
            .wal
            .as_mut()
            .expect("durable effect requires WAL writer");
        let PendingWalEffect {
            actor_id,
            frame_id,
            item: (turn, op),
            action,
        } = effect;
        *wal.pending_actors.entry(actor_id).or_default() += 1;
        wal.effects.insert(id, (actor_id, frame_id, action));
        self.submit_wal(WalCommand::Commit(id, turn, op));
    }

    pub(super) fn submit_wal(&mut self, command: WalCommand) {
        if let Some(wal) = &mut self.wal
            && !wal.shutting_down
        {
            wal.queued.push_back(command);
            let result = wal.submit();
            self.wal_or_exit(result);
        }
    }

    pub(super) fn wal_or_exit<T>(&mut self, res: Result<T, String>) -> T {
        match res {
            Ok(v) => v,
            Err(err) => {
                eprintln!("tts-box: {err}");
                self.finish(1);
            }
        }
    }

    pub(super) fn write_stdout_line(&mut self, line: &str) {
        let mut out = stdout().lock();
        if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
            self.finish(1);
        }
    }

    fn emit_mode(&mut self, caller: u64, line_body: &str, mcp_body: &str, is_err: bool) {
        match &mut self.mode {
            Mode::Line => self.write_stdout_line(&format!(r#"{{"id":{caller},{line_body}}}"#)),
            Mode::Serve | Mode::Code => {}
            Mode::Mcp { calls, .. } => {
                if let Some(rpc_id) = calls.remove(&caller) {
                    self.write_stdout_line(&mcp_tool_result_json(&rpc_id, mcp_body, is_err));
                }
            }
        }
    }

    pub(super) fn emit_reply(&mut self, caller: u64, value_raw: &str) {
        self.emit_mode(caller, &format!(r#""reply":{value_raw}"#), value_raw, false);
    }

    pub(super) fn emit_error_detail(&mut self, caller: u64, error_fields: &str) {
        self.emit_mode(caller, error_fields, &format!("{{{error_fields}}}"), true);
    }

    pub(super) fn fail(&mut self, caller: u64, code: &str) {
        self.emit_error_detail(caller, &format!(r#""error":"{code}""#));
    }

    pub(super) fn finish(&mut self, status: i32) -> ! {
        self.listen.close_all();
        listen::log::emit(self.log_format, "info", "shutdown", || {
            format!(r#""status":{status}"#)
        });
        for child in self.boxes.iter_mut().filter_map(|h| h.child.as_mut()) {
            let _ = child.kill();
            let _ = child.wait();
        }
        exit(status);
    }

    pub(super) fn admit_actor_trigger(&self, actor: ActorId) -> bool {
        !self.wal_backpressured()
            && (self.router.admit_external(self.manifest.waiting)
                || !self
                    .engine
                    .serializes_workflows(self.router.actor_name(actor)))
    }

    pub(super) fn make_wal_effect(
        &self,
        frame_id: FrameId,
        actor_id: ActorId,
        envelope: String,
        effect_json: &str,
        action: PostCommitAction,
        kv_op: Option<tts_wal::PendingKvOp>,
    ) -> Option<PendingWalEffect> {
        let frame = self.router.frame(frame_id)?;
        let process = self.router.actor_name(actor_id).to_string();
        let (kind, cap) = self.router.actor_kind_and_cap(&self.manifest, actor_id);
        let effect_kind = match action {
            PostCommitAction::Abort { .. } => "abort",
            PostCommitAction::Ended { .. } => "ended",
            PostCommitAction::Reply => "reply",
            PostCommitAction::Stop => "stop",
            PostCommitAction::Ask => "ask",
            PostCommitAction::Peer => "peer",
            PostCommitAction::Http => "http",
            PostCommitAction::Timer => "timer",
            PostCommitAction::Kv(_) => "kv",
            PostCommitAction::Crypto => "crypto",
        };
        Some(PendingWalEffect {
            actor_id,
            frame_id,
            item: (
                PendingWalTurn {
                    workflow_id: frame.workflow_id,
                    process,
                    kind,
                    cap,
                    envelope_json: envelope,
                    effect_kind: effect_kind.to_string(),
                    effect_json: effect_json.to_string(),
                },
                kv_op,
            ),
            action,
        })
    }
    pub(super) fn alloc_workflow(&mut self) -> u64 {
        if let Some(wal) = self.wal.as_mut() {
            let id = wal.next_workflow;
            wal.next_workflow += 1;
            id
        } else {
            let id = self.next;
            self.next += 1;
            id
        }
    }

    pub(super) fn queue_snapshot(
        &mut self,
        process: String,
        kind: String,
        cap: Option<u64>,
        seq: u64,
    ) {
        let id = self.next;
        self.next += 1;
        let line = format!(
            r#"{{"id":{id},"op":"snapshot","name":{}}}"#,
            quoted(&process)
        );
        self.chains.insert(
            id,
            EngineOp::Snapshot {
                process,
                kind,
                cap,
                seq,
            },
        );
        self.engine_in.push_back(line);
    }

    pub(super) fn has_pending_snapshots(&self) -> bool {
        self.chains
            .values()
            .any(|op| matches!(op, EngineOp::Snapshot { .. }))
    }

    pub(super) fn has_pending_send_for(&self, actor: ActorId) -> bool {
        self.chains
            .values()
            .any(|op| matches!(op, EngineOp::Send { actor: a, .. } if *a == actor))
            || self
                .wal
                .as_ref()
                .is_some_and(|w| w.pending_actors.contains_key(&actor))
    }

    pub(super) fn has_pending_snapshot_for(&self, process: &str, target_seq: u64) -> bool {
        self.chains
            .values()
            .any(|op| matches!(op, EngineOp::Snapshot { process: p, seq, .. } if p == process && *seq >= target_seq))
    }

    fn stage_reload(&self) -> Result<StagedReload, String> {
        if let Some(expected_sha) = &self.attested_manifest_sha256 {
            let raw = fs::read(&self.manifest_path)
                .map_err(|e| format!("{}: {e}", self.manifest_path.display()))?;
            let actual = tts_kernel::crypto::sha256_hex(&raw);
            if actual != *expected_sha {
                return Err(format!(
                    "attestation mismatch on SIGHUP: {} sha256 {actual} != attested {expected_sha}",
                    self.manifest_path.display()
                ));
            }
        }
        let listen = self.listen.stage_tls_reload()?;
        let mut http = Vec::new();
        for (idx, origin) in self.manifest.http.iter().enumerate() {
            if let Some(loaded) = &origin.tls {
                http.push((idx, load_client_config(&loaded.spec, &origin.name)?));
            }
        }
        let net_policies = config::reload_listen_network_policies(
            &self.manifest_path,
            &self.listen.listener_names(),
        )?;
        Ok(StagedReload {
            listen,
            http,
            net_policies,
        })
    }

    pub(super) fn reload(&mut self) {
        match self.stage_reload() {
            Ok(staged) => {
                let count = staged.net_policies.len() + staged.http.len();
                self.listen.commit_tls_reload(staged.listen);
                self.listen.commit_net_policies(staged.net_policies);
                self.http_tls.extend(staged.http);
                self.http_pool.clear_all();
                self.reloads_total += 1;
                listen::log::emit(self.log_format, "info", "reload", || {
                    format!(r#""listeners":{count}"#)
                });
            }
            Err(err) => {
                self.reload_failures_total += 1;
                listen::log::log_reload_error(self.log_format, &err);
            }
        }
    }
}

pub(super) struct BoxChild {
    process: Child,
    #[cfg(target_os = "linux")]
    leaf: Option<cgroup::Leaf>,
}

impl BoxChild {
    pub(super) fn kill(&mut self) -> io::Result<()> {
        self.process.kill()
    }

    pub(super) fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.process.wait()?;
        #[cfg(target_os = "linux")]
        self.leaf.take();
        Ok(status)
    }

    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.process.try_wait()?;
        #[cfg(target_os = "linux")]
        if status.is_some() {
            self.leaf.take();
        }
        Ok(status)
    }
}

#[cfg(target_os = "linux")]
fn launcher(own: &Path, m: &Manifest, index: usize) -> io::Result<(Command, Option<cgroup::Leaf>)> {
    use cgroup::ActiveResourceMode::{Container, DirectCgroup, SystemdUser};

    let mut limits = Vec::new();
    let mut leaf = None;
    let mut cmd = match (&m.active_resource, m.bound) {
        (
            Ok(Some(SystemdUser)),
            Bound::Group {
                memory,
                tasks,
                cpu_weight,
            },
        ) => {
            limits.extend([
                format!("--memory={memory}"),
                format!("--tasks={tasks}"),
                format!("--cpu-weight={cpu_weight}"),
            ]);
            cgroup::scope(memory, tasks, cpu_weight, own)
        }
        (
            Ok(Some(DirectCgroup(parent))),
            Bound::Group {
                memory,
                tasks,
                cpu_weight,
            },
        ) => {
            let (group, cpu_enabled) = cgroup::Leaf::new(parent, memory, tasks, cpu_weight)?;
            let mut command = Command::new(own);
            group.attach(&mut command)?;
            leaf = Some(group);
            limits.extend([format!("--memory={memory}"), format!("--tasks={tasks}")]);
            if cpu_enabled {
                limits.push(format!("--cpu-weight={cpu_weight}"));
            }
            command
        }
        (Ok(Some(Container)), Bound::Group { memory, tasks, .. }) => {
            let (_, space, _) = cgroup::container_bounds(memory, tasks);
            limits.push(format!("--address-space={space}"));
            Command::new(own)
        }
        (Ok(Some(Container)), Bound::Space(space)) => {
            limits.push(format!("--address-space={space}"));
            Command::new(own)
        }
        _ => return Err(io::Error::other("box resource mode is unavailable")),
    };
    launch_args(&mut cmd, m, index);
    cmd.args(limits)
        .arg(format!("--min-landlock-abi={}", m.min_landlock_abi));
    Ok((cmd, leaf))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn launch_args(cmd: &mut Command, m: &Manifest, index: usize) {
    cmd.args(["run", &id().to_string()])
        .arg(&m.boxes[index].folder)
        .arg(format!("--descriptors={}", m.descriptors));
    for c in &m.crypto {
        cmd.env_remove(&c.env_name);
        if let Some(p) = c.prev_env_name.as_deref() {
            cmd.env_remove(p);
        }
    }
    for l in &m.listen {
        if let Some(auth) = &l.auth {
            cmd.env_remove(auth.env_name());
            if let Some(p) = auth.prev_env_name() {
                cmd.env_remove(p);
            }
        }
    }
    for store in &m.kv {
        if let Some(env_name) = &store.key_env {
            cmd.env_remove(env_name);
        }
    }
    for h in &m.http {
        for env_name in &h.secret_envs {
            cmd.env_remove(env_name);
        }
    }
    cmd.env_remove("TTS_ATTEST_SIGNING_KEY");
}

#[cfg(target_os = "linux")]
fn node_command(cmd: &mut Command, node: &Path, m: &Manifest) {
    if matches!(
        m.active_resource,
        Ok(Some(cgroup::ActiveResourceMode::Container))
    ) && let Bound::Group { memory, tasks, .. } = m.bound
    {
        let (heap, _, pool) = cgroup::container_bounds(memory, tasks);
        cmd.env("UV_THREADPOOL_SIZE", pool.to_string())
            .arg("--env=UV_THREADPOOL_SIZE")
            .arg("--")
            .arg(node)
            .arg(format!("--max-old-space-size={heap}"))
            .arg(format!("--v8-pool-size={pool}"));
    } else {
        cmd.arg("--").arg(node);
    }
}

#[cfg(target_os = "linux")]
pub(super) fn trial(own: &Path, node: &Path, manifest: &Manifest) -> Result<(), String> {
    let (mut cmd, _leaf) = launcher(own, manifest, 0).map_err(|e| e.to_string())?;
    node_command(&mut cmd, node, manifest);
    let bound = match manifest.active_resource {
        Ok(Some(cgroup::ActiveResourceMode::SystemdUser)) => "a memory group (systemd-run)",
        Ok(Some(cgroup::ActiveResourceMode::DirectCgroup(_))) => {
            "a memory group (delegated cgroup v2)"
        }
        _ => "container resource bounds",
    };
    let tried = cmd
        .args(["-e", "0"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("no box starts in {bound}: {e}"))?;
    if tried.status.success() {
        return Ok(());
    }
    Err(format!(
        "no box starts in {bound}: {}",
        cgroup::said(tried.status, &[&tried.stderr])
    ))
}

#[cfg(target_os = "macos")]
fn launcher(own: &Path, m: &Manifest, index: usize) -> Command {
    let mut cmd = Command::new(own);
    launch_args(&mut cmd, m, index);
    cmd
}

#[cfg(target_os = "macos")]
fn memory_bytes(bound: Bound) -> u64 {
    match bound {
        Bound::Group { memory, .. } | Bound::Space(memory) => memory,
    }
}

#[cfg(target_os = "macos")]
fn node_command(cmd: &mut Command, node: &Path, m: &Manifest) {
    let heap = seatbelt::heap_mib(memory_bytes(m.bound));
    cmd.arg("--")
        .arg(node)
        .arg(format!("--max-old-space-size={heap}"));
}

#[cfg(target_os = "macos")]
pub(super) fn trial(own: &Path, node: &Path, manifest: &Manifest) -> Result<(), String> {
    let mut cmd = launcher(own, manifest, 0);
    node_command(&mut cmd, node, manifest);
    let output = cmd
        .args(["-e", "0"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "no box starts in macos-seatbelt: {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

#[cfg(target_os = "macos")]
impl Host {
    pub(super) fn check_box_footprints(&mut self) {
        let limit = memory_bytes(self.manifest.bound);
        for index in 0..self.boxes.len() {
            let held = &self.boxes[index];
            if held.alive
                && held.child.as_ref().is_some_and(|child| {
                    seatbelt_darwin::footprint(child.process.id())
                        .is_ok_and(|usage| seatbelt::exceeds_footprint(limit, usage))
                })
            {
                self.kill(index);
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn spawn_box(
    own: &Path,
    node: &Path,
    m: &Manifest,
    i: usize,
) -> io::Result<(BoxChild, Writer, FramedReader, OwnedFd)> {
    let held = &m.boxes[i];
    #[cfg(target_os = "linux")]
    let (mut cmd, leaf) = launcher(own, m, i)?;
    #[cfg(target_os = "macos")]
    let mut cmd = launcher(own, m, i);
    cmd.args(&held.flags);
    node_command(&mut cmd, node, m);
    let mut child = cmd
        .arg(held.folder.join("entry.mjs"))
        .arg("--framed")
        .arg(format!("--max-line={}", m.line))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let input: OwnedFd = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing box stdin pipe"))?
        .into();
    let output: OwnedFd = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing box stdout pipe"))?
        .into();
    let error: OwnedFd = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing box stderr pipe"))?
        .into();
    [&input, &output, &error].into_iter().for_each(unblock);
    Ok((
        BoxChild {
            process: child,
            #[cfg(target_os = "linux")]
            leaf,
        },
        Writer::new(input),
        FramedReader::new(output, m.line),
        error,
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn spawn_box(
    _own: &Path,
    _node: &Path,
    manifest: &Manifest,
    index: usize,
) -> io::Result<(BoxChild, Writer, FramedReader, OwnedFd)> {
    let _ = (
        &manifest.bound,
        manifest.descriptors,
        &manifest.boxes[index].flags,
    );
    Err(io::Error::other(
        super::super::pkg::lockfile::unsupported_sandbox("boxes"),
    ))
}

pub(super) fn boxed(
    own: &Path,
    node: &Path,
    manifest: &Manifest,
    index: usize,
) -> io::Result<Held> {
    let (child, input, output, error) = spawn_box(own, node, manifest, index)?;
    Ok(Held {
        child: Some(child),
        input: Some(input),
        output: Some(output),
        error: Some(error),
        stderr: supervise::StderrRing::default(),
        open: BTreeMap::new(),
        streams: BTreeMap::new(),
        cancelled: HashSet::new(),
        consecutive_timeouts: 0,
        ping: None,
        next_ping: 1,
        alive: true,
        supervisor: Supervisor::new(manifest.boxes[index].restart),
    })
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn pipe_cloexec_posix() -> Result<(OwnedFd, OwnedFd), String> {
    let mut ends = [0; 2];
    // SAFETY: `ends` is a valid 2-element `c_int` buffer; on `0` return `pipe(2)` has opened two fresh descriptors whose ownership transfers immediately to `OwnedFd`, guaranteeing both descriptors are closed via `Drop` if a subsequent `fcntl` call fails.
    let (rx, tx) = unsafe {
        if libc::pipe(ends.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1]))
    };
    for fd in [&rx, &tx] {
        // SAFETY: `fd` is a live file descriptor owned by `OwnedFd`; `F_GETFD` and `F_SETFD` take scalar integer flag arguments (`FD_CLOEXEC`) and dereference no pointers.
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
        // SAFETY: `ends` is a valid 2-element `c_int` array; on `0` return `pipe2(2)` has freshly opened two `O_CLOEXEC` file descriptors whose ownership transfers to `OwnedFd`.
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

pub(super) fn wake_pipe() -> Result<(OwnedFd, Arc<fs::File>), String> {
    let (rx, tx) = pipe_cloexec()?;
    unblock(&rx);
    unblock(&tx);
    Ok((rx, Arc::new(fs::File::from(tx))))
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
