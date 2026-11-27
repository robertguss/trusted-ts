//! Non-blocking HTTP/1.1, TLS 1.2/1.3 & Streamable HTTP MCP inbound hub (`contract/boxes.md` §5, §6.1, §6.7, §7.2, §7.3).

pub(crate) mod auth;
pub(crate) mod cidr;
pub(crate) mod cors;
mod http_resp;
mod http_wire;
pub(crate) mod log;
mod mcp_http;
pub(crate) mod rate_limit;
pub(crate) mod tls;

use std::collections::BTreeMap;
use std::net::{IpAddr, TcpListener};
use std::os::fd::{OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use std::{env, fs};

use super::json::quoted;
use super::manifest::{ListenParse, ListenTarget, Manifest};
use auth::InboundAuth;
use cidr::CidrNet;
use cors::CorsSpec;
use http_wire::BoundRoute;
use log::{LogFormat, Logger};
use mcp_http::McpEndpoint;
use rate_limit::RateLimiter;
use tls::TlsSpec;

pub(crate) use http_resp::{HstsSpec, HttpDurationHistogram, is_body_bad_message};
pub(crate) use mcp_http::{
    mcp_error_json, mcp_init_json, mcp_tool_result_json, parse_mcp_envelope,
};

static STOP_SIGNALS: AtomicUsize = AtomicUsize::new(0);
static RELOAD_SIGNALS: AtomicUsize = AtomicUsize::new(0);
static SIGNAL_WAKE_FD: AtomicI32 = AtomicI32::new(-1);

fn wake_signal_pipe(byte: u8) {
    let fd = SIGNAL_WAKE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: `libc::write` on a 1-byte stack buffer is async-signal-safe per POSIX `signal-safety(7)`.
        let _ = unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
    }
}

extern "C" fn on_stop_signal(_sig: libc::c_int) {
    STOP_SIGNALS.fetch_add(1, Ordering::SeqCst);
    wake_signal_pipe(b's');
}

extern "C" fn on_reload_signal(_sig: libc::c_int) {
    RELOAD_SIGNALS.fetch_add(1, Ordering::SeqCst);
    wake_signal_pipe(b'h');
}

pub(crate) fn install_signal_handlers(wake_fd: RawFd) {
    STOP_SIGNALS.store(0, Ordering::SeqCst);
    RELOAD_SIGNALS.store(0, Ordering::SeqCst);
    SIGNAL_WAKE_FD.store(wake_fd, Ordering::SeqCst);
    // SAFETY: `sigaction` is all-bits-zero valid on POSIX (Linux and macOS), `sa_mask` is initialized
    // via `sigemptyset`, and both handlers invoke only async-signal-safe atomic/write operations.
    unsafe {
        let mut stop_act: libc::sigaction = std::mem::zeroed();
        stop_act.sa_sigaction = on_stop_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut stop_act.sa_mask);
        libc::sigaction(libc::SIGINT, &stop_act, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &stop_act, std::ptr::null_mut());

        let mut reload_act: libc::sigaction = std::mem::zeroed();
        reload_act.sa_sigaction = on_reload_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut reload_act.sa_mask);
        libc::sigaction(libc::SIGHUP, &reload_act, std::ptr::null_mut());
    }
}

pub(crate) fn stop_count() -> usize {
    STOP_SIGNALS.load(Ordering::SeqCst)
}

pub(crate) fn take_reload_signals() -> usize {
    RELOAD_SIGNALS.swap(0, Ordering::SeqCst)
}

pub(crate) struct InboundRequest {
    pub(crate) conn_id: u64,
    pub(crate) to_process: usize,
    pub(crate) envelope: String,
    pub(crate) traceparent: Option<String>,
}

pub(crate) struct InboundMcpCall {
    pub(crate) conn_id: u64,
    pub(crate) request_id: String,
    pub(crate) rpc_id: String,
    pub(crate) session_id: Option<String>,
    pub(crate) tool_name: String,
    pub(crate) arguments_raw: String,
    pub(crate) traceparent: Option<String>,
}

#[derive(Clone, Copy)]
pub(crate) enum AdminRoute {
    Healthz,
    Readyz,
    Metrics,
}

pub(crate) enum InboundEvent {
    Http(InboundRequest),
    McpCall(InboundMcpCall),
    Admin { conn_id: u64, route: AdminRoute },
}

enum ListenerKind {
    Http {
        fallback: Option<(usize, ListenParse)>,
        routes: Vec<BoundRoute>,
    },
    Mcp(McpEndpoint),
    Admin,
}

struct BoundListener {
    name: String,
    kind: ListenerKind,
    auth: Option<InboundAuth>,
    allow_cidrs: Option<Vec<CidrNet>>,
    trusted_proxies: Option<Vec<CidrNet>>,
    cors: Option<CorsSpec>,
    hsts: Option<String>,
    rate_limiter: Option<RateLimiter>,
    max_body_bytes: Option<usize>,
    tls_spec: Option<TlsSpec>,
    tls: Option<Arc<rustls::ServerConfig>>,
    listener: Option<TcpListener>,
    open: usize,
}

enum ConnPhase {
    Reading {
        buf: Vec<u8>,
    },
    WaitingActor {
        is_head: bool,
        parse_json: bool,
        keep_alive: bool,
        leftover: Vec<u8>,
    },
    Writing {
        buf: Vec<u8>,
        pos: usize,
        keep_alive: bool,
        close_notified: bool,
        leftover: Vec<u8>,
    },
    Draining,
}

struct Conn {
    listener_idx: usize,
    peer_ip: IpAddr,
    effective_ip: IpAddr,
    fd: OwnedFd,
    tls: Option<rustls::ServerConnection>,
    request_id: String,
    req_started_at: Instant,
    deadline: Instant,
    counted: bool,
    logged: bool,
    observed: bool,
    ready_buffered: bool,
    requests_handled: usize,
    method: Option<String>,
    path: Option<String>,
    cors_origin: Option<String>,
    traceparent: Option<String>,
    phase: ConnPhase,
}

pub(crate) struct ListenHub {
    listeners: Vec<BoundListener>,
    conns: BTreeMap<u64, Conn>,
    next_conn: u64,
    max_waiting: usize,
    max_line: usize,
    json_depth: usize,
    deadline: Duration,
    tools_json: String,
    draining: bool,
    pub(super) logger: Logger,
    pub(super) http_requests_total: u64,
    pub(super) http_auth_failures_total: u64,
    pub(super) http_ip_denied_total: u64,
    pub(super) http_rate_limited_total: u64,
    pub(super) http_duration: HttpDurationHistogram,
}

impl ListenHub {
    pub(crate) fn bind(
        manifest: &Manifest,
        tools_json: Option<String>,
        log_format: LogFormat,
    ) -> Result<Self, String> {
        let now = Instant::now();
        let mut listeners = Vec::with_capacity(manifest.listen.len());
        let mut bound_json = Vec::with_capacity(manifest.listen.len());
        for spec in &manifest.listen {
            let listener = TcpListener::bind(spec.bind)
                .map_err(|e| format!("listen {}: {}: {e}", spec.name, spec.bind))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("listen {}: {e}", spec.name))?;
            let local = listener
                .local_addr()
                .map_err(|e| format!("listen {}: {e}", spec.name))?;
            bound_json.push(format!(
                "{}:{}",
                quoted(&spec.name),
                quoted(&local.to_string())
            ));
            let kind = match &spec.target {
                ListenTarget::Http { fallback, routes } => ListenerKind::Http {
                    fallback: *fallback,
                    routes: routes
                        .iter()
                        .map(|r| BoundRoute::from_spec(r, now))
                        .collect(),
                },
                ListenTarget::Mcp {
                    path,
                    allowed_origins,
                } => ListenerKind::Mcp(McpEndpoint::new(
                    path.clone(),
                    allowed_origins.clone(),
                    manifest.waiting,
                )),
                ListenTarget::Admin => ListenerKind::Admin,
            };
            let (tls_spec, tls) = match &spec.tls {
                Some(loaded) => (Some(loaded.spec.clone()), Some(Arc::clone(&loaded.config))),
                None => (None, None),
            };
            let rate_limiter = spec.rate_limit.map(|rl| RateLimiter::new(rl, now));
            let hsts = spec.hsts.map(HstsSpec::header_value);
            listeners.push(BoundListener {
                name: spec.name.clone(),
                kind,
                auth: spec.auth.clone(),
                allow_cidrs: spec.allow_cidrs.clone(),
                trusted_proxies: spec.trusted_proxies.clone(),
                cors: spec.cors.clone(),
                hsts,
                rate_limiter,
                max_body_bytes: spec.max_body_bytes,
                tls_spec,
                tls,
                listener: Some(listener),
                open: 0,
            });
        }
        if let Some(path) = env::var_os("TTS_BOX_LISTEN_FILE").filter(|v| !v.is_empty()) {
            fs::write(&path, format!("{{{}}}\n", bound_json.join(",")))
                .map_err(|e| format!("{}: {e}", std::path::Path::new(&path).display()))?;
        }
        Ok(ListenHub {
            listeners,
            conns: BTreeMap::new(),
            next_conn: 1,
            max_waiting: manifest.waiting,
            max_line: manifest.line,
            json_depth: manifest.depth,
            deadline: manifest.deadline,
            tools_json: tools_json.unwrap_or_else(|| "[]".to_string()),
            draining: false,
            logger: Logger::new(log_format),
            http_requests_total: 0,
            http_auth_failures_total: 0,
            http_ip_denied_total: 0,
            http_rate_limited_total: 0,
            http_duration: HttpDurationHistogram::default(),
        })
    }
}
