//! Core host state, stdout writer, box launcher, SIGHUP reload, and snapshot queue helpers (`contract/boxes.md` §6, §7).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write, stdout};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::id;
use std::process::{Child, exit};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[cfg(target_os = "linux")]
use super::super::config::Bound;
use super::super::config::{self, Manifest};
use super::super::json::quoted;
use super::super::listen::http_resp::ListenerNetPolicy;
use super::super::listen::log::LogFormat;
use super::super::listen::{self, ListenHub, mcp_tool_result_json};
use super::super::net::http::HttpOutcome;
use super::super::net::http_cb::CircuitBreaker;
use super::super::net::http_pool::HttpPool;
use super::super::net::tls_load::load_client_config;
use super::super::peer::{Lines, Writer, unblock};
use super::super::router::{ActorId, Frame, FrameId, Router};
#[cfg(target_os = "linux")]
use super::super::sandbox::group;
use super::super::supervise::{self, Supervisor};
use super::super::wal::WalStore;
use super::timer::{ScheduleState, TimerWheel};

pub(super) enum EngineOp {
    Send {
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

pub(super) struct PendingHttp {
    pub(super) frame: FrameId,
    pub(super) origin: usize,
    pub(super) tag: String,
    pub(super) deadline: Instant,
    pub(super) parse_json: bool,
}

pub(super) struct Held {
    pub(super) child: Option<Child>,
    pub(super) input: Option<Writer>,
    pub(super) output: Option<Lines>,
    pub(super) error: Option<OwnedFd>,
    pub(super) stderr: supervise::StderrRing,
    pub(super) open: BTreeMap<u64, Ask>,
    pub(super) alive: bool,
    pub(super) supervisor: Supervisor,
}

#[derive(Clone, Copy)]
pub(super) enum StartMode {
    Line,
    Serve,
    Mcp,
}

pub(super) enum Mode {
    Line,
    Serve,
    Mcp {
        tools_json: String,
        calls: HashMap<u64, String>,
        next_caller: u64,
    },
}

pub(super) struct ConformLog {
    file: fs::File,
    next_ask: u64,
}

impl ConformLog {
    pub(super) fn from_env() -> Option<Self> {
        let path = env::var_os("TTS_CONFORM_SUPERVISION_LOG")?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .ok()?;
        Some(ConformLog { file, next_ask: 1 })
    }

    pub(super) fn fresh_tag(&mut self) -> String {
        let tag = format!("tag-{}", self.next_ask);
        self.next_ask += 1;
        tag
    }

    pub(super) fn write(&mut self, line: &str) {
        let _ = writeln!(self.file, "{line}");
        let _ = self.file.flush();
    }
}

pub(super) struct DurabilityConformLog {
    file: fs::File,
    pub(super) epoch: usize,
}

impl DurabilityConformLog {
    pub(super) fn from_env() -> Option<Self> {
        let path = env::var_os("TTS_CONFORM_DURABILITY_LOG")?;
        let epoch = fs::read_to_string(&path)
            .map(|text| {
                text.lines()
                    .filter(|l| l.contains(r#""key":"sigkill""#))
                    .count()
            })
            .unwrap_or(0);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()?;
        Some(DurabilityConformLog { file, epoch })
    }

    pub(super) fn write(&mut self, line: &str) {
        let _ = writeln!(self.file, "{line}");
        let _ = self.file.flush();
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
    pub(super) wal: Option<WalStore>,
    pub(super) engine: Child,
    pub(super) input: Writer,
    pub(super) output: Lines,
    pub(super) boxes: Vec<Held>,
    pub(super) http_rx: OwnedFd,
    pub(super) http_tx: Arc<OwnedFd>,
    pub(super) http_done: Arc<Mutex<VecDeque<(u64, HttpOutcome)>>>,
    pub(super) http_pool: Arc<HttpPool>,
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
    pub(super) deferred_frames: Vec<(Frame, String)>,
    pub(super) mcp_calls_total: u64,
    pub(super) schedule_ticks_total: u64,
    pub(super) box_restarts_total: u64,
    pub(super) reloads_total: u64,
    pub(super) reload_failures_total: u64,
    pub(super) next: u64,
}

pub(super) fn write_stdout_line(line: &str) {
    let mut out = stdout().lock();
    if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
        exit(1);
    }
}

struct StagedReload {
    listen: Vec<(usize, Arc<rustls::ServerConfig>)>,
    http: Vec<(usize, Arc<rustls::ClientConfig>)>,
    net_policies: Vec<ListenerNetPolicy>,
}

impl Host {
    pub(super) fn emit_reply(&mut self, caller: u64, value_raw: &str) {
        match &mut self.mode {
            Mode::Line => write_stdout_line(&format!(r#"{{"id":{caller},"reply":{value_raw}}}"#)),
            Mode::Serve => {}
            Mode::Mcp { calls, .. } => {
                if let Some(rpc_id) = calls.remove(&caller) {
                    write_stdout_line(&mcp_tool_result_json(&rpc_id, value_raw, false));
                }
            }
        }
    }

    pub(super) fn emit_error_detail(&mut self, caller: u64, error_fields: &str) {
        match &mut self.mode {
            Mode::Line => write_stdout_line(&format!(r#"{{"id":{caller},{error_fields}}}"#)),
            Mode::Serve => {}
            Mode::Mcp { calls, .. } => {
                if let Some(rpc_id) = calls.remove(&caller) {
                    write_stdout_line(&mcp_tool_result_json(
                        &rpc_id,
                        &format!("{{{error_fields}}}"),
                        true,
                    ));
                }
            }
        }
    }

    pub(super) fn fail(&mut self, caller: u64, code: &str) {
        self.emit_error_detail(caller, &format!(r#""error":"{code}""#));
    }

    pub(super) fn finish(&mut self, status: i32) -> ! {
        self.listen.close_all();
        listen::log::log_shutdown(self.log_format, status);
        let boxes = self.boxes.iter_mut().filter_map(|held| held.child.as_mut());
        for child in boxes.chain([&mut self.engine]) {
            let _ = child.kill();
            let _ = child.wait();
        }
        exit(status);
    }

    pub(super) fn alloc_workflow(&mut self) -> u64 {
        if let Some(wal) = self.wal.as_mut() {
            wal.alloc_workflow()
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
        let snap_line = format!(
            r#"{{"id":{},"op":"snapshot","name":{}}}"#,
            self.next,
            quoted(&process)
        );
        self.chains.insert(
            self.next,
            EngineOp::Snapshot {
                process,
                kind,
                cap,
                seq,
            },
        );
        self.next += 1;
        self.input.push(&snap_line);
    }

    pub(super) fn has_pending_snapshots(&self) -> bool {
        self.chains
            .values()
            .any(|op| matches!(op, EngineOp::Snapshot { .. }))
    }

    pub(super) fn has_pending_snapshot_for(&self, process: &str, target_seq: u64) -> bool {
        self.chains.values().any(|op| {
            matches!(
                op,
                EngineOp::Snapshot {
                    process: p,
                    seq,
                    ..
                } if p == process && *seq >= target_seq
            )
        })
    }

    fn stage_reload(&self) -> Result<StagedReload, String> {
        let listen = self.listen.stage_tls_reload()?;
        let mut http = Vec::new();
        for (idx, origin) in self.manifest.http.iter().enumerate() {
            if let Some(loaded) = &origin.tls {
                let cfg = load_client_config(&loaded.spec, &origin.name)?;
                http.push((idx, cfg));
            }
        }
        let names = self.listen.listener_names();
        let net_policies = config::reload_listen_network_policies(&self.manifest_path, &names)?;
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
pub(super) fn trial(own: &Path, node: &Path, manifest: &Manifest) -> Result<(), String> {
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
        super::super::pkg::lockfile::linux_only_refusal("boxes"),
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

pub(super) fn wake_pipe() -> Result<(OwnedFd, Arc<OwnedFd>), String> {
    let (rx, tx) = pipe_cloexec()?;
    unblock(&rx);
    unblock(&tx);
    Ok((rx, Arc::new(tx)))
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
