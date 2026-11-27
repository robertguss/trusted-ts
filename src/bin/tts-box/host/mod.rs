//! Host actor runtime, box supervision, inbound listeners, and MCP/line/serve modes (`contract/boxes.md` §6, §7).

mod calls;
mod mcp_rpc;
mod recovery;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::http::HttpOutcome;
use super::http_cb::CircuitBreaker;
use super::http_pool::HttpPool;
use super::listen::ListenHub;
use super::listen::log::LogFormat;
use super::manifest::Manifest;
use super::peer::{Lines, Writer};
use super::router::{ActorId, Frame, FrameId, Router};
use super::supervise::{self, Supervisor};
use super::timer::{ScheduleState, TimerWheel};
use super::wal::WalStore;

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

pub(crate) fn run(
    file: &Path,
    db_file: Option<&Path>,
    log_format: LogFormat,
) -> Result<Infallible, String> {
    recovery::start_with_mode(file, db_file, StartMode::Line, log_format)
}

pub(crate) fn run_serve(
    file: &Path,
    db_file: Option<&Path>,
    log_format: LogFormat,
) -> Result<Infallible, String> {
    recovery::start_with_mode(file, db_file, StartMode::Serve, log_format)
}

pub(crate) fn run_mcp(
    file: &Path,
    db_file: Option<&Path>,
    log_format: LogFormat,
) -> Result<Infallible, String> {
    recovery::start_with_mode(file, db_file, StartMode::Mcp, log_format)
}
