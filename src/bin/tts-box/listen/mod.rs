//! Non-blocking HTTP/1.1, TLS 1.2/1.3 & Streamable HTTP MCP inbound hub (`contract/boxes.md` §5, §6.1, §6.7, §7.2, §7.3).

pub(crate) mod auth;
pub(crate) mod cidr;
pub(crate) mod cors;
pub(crate) mod http_resp;
mod http_wire;
mod hub;
pub(crate) mod log;
mod mcp_http;
pub(crate) mod rate_limit;
mod signals;
pub(crate) mod sse;
mod tls;

use std::collections::BTreeMap;
use std::net::{IpAddr, TcpListener};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, fs};

use auth::InboundAuth;
use cidr::{CidrNet, cidr_list_allows, normalize_ip};
use cors::{CorsSpec, append_cors_headers};
use http_resp::{
    BoundRoute, HstsSpec, HttpDurationHistogram, InboundCodeMode, ListenParse, ListenTarget,
    ListenerNetPolicy, RouteOverride, build_http_response, build_preflight_response, cors_headers,
    encode_http_body, extract_request_id, extract_traceparent, flush_interim_bytes,
    format_listen_envelope, peek_effective_ip, peek_raw_request_id, peek_request_line,
    plain_response_cors, rate_limited_response, status_forces_close, try_write_bytes,
};
use http_wire::{
    ParsedRequest, ReadOutcome, ReadStage, advance_http_read, read_plain_socket,
    route_prefix_matches,
};
use log::{LogFormat, Logger};
use mcp_http::{McpDispatch, McpEndpoint};
use rate_limit::RateLimiter;

use super::json::quoted;
use super::net::tls_load::{TlsSpec, load_server_config};
use super::peer::{read, unblock};

pub(crate) use http_resp::{
    AdminRoute, InboundEvent, InboundMcpCall, InboundRequest, ListenHubConfig, is_body_bad_message,
};
pub(crate) use mcp_http::{
    mcp_error_json, mcp_init_json, mcp_tool_result_json, parse_mcp_envelope, parse_mcp_tool_call,
};
pub(crate) use signals::{install_signal_handlers, stop_count, take_reload_signals};

const MAX_KEEP_ALIVE_REQS: usize = 100;

enum ListenerKind {
    Http {
        fallback: Option<(usize, ListenParse)>,
        routes: Vec<BoundRoute>,
    },
    Mcp(McpEndpoint),
    CodeMode {
        path: String,
    },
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

impl BoundListener {
    fn match_route(&self, path_only: &str) -> Option<usize> {
        match &self.kind {
            ListenerKind::Http { routes, .. } => routes
                .iter()
                .position(|r| route_prefix_matches(&r.prefix, path_only)),
            _ => None,
        }
    }

    fn verify_auth(
        &self,
        route_idx: Option<usize>,
        headers: &mut Vec<(String, String)>,
        body: &[u8],
    ) -> Option<Option<(&'static str, &'static str)>> {
        let eff = match (&self.kind, route_idx) {
            (ListenerKind::Http { routes, .. }, Some(i)) => {
                routes[i].auth.resolve(self.auth.as_ref())
            }
            _ => self.auth.as_ref(),
        };
        eff.and_then(|a| {
            if a.verify_request(headers, body) {
                a.strip_auth_headers(headers);
                None
            } else {
                Some(a.www_authenticate())
            }
        })
    }

    fn check_rate_limit(
        &mut self,
        route_idx: Option<usize>,
        ip: IpAddr,
        now: Instant,
    ) -> Option<u64> {
        let eff = match (&mut self.kind, route_idx) {
            (ListenerKind::Http { routes, .. }, Some(i)) => match &mut routes[i].rate_limiter {
                RouteOverride::Override(rl) => Some(rl),
                RouteOverride::Disabled => None,
                RouteOverride::Inherit => self.rate_limiter.as_mut(),
            },
            _ => self.rate_limiter.as_mut(),
        };
        eff.and_then(|rl| rl.check_and_take(ip, now).err())
    }

    fn dec_open(&mut self) {
        self.open = self.open.saturating_sub(1);
    }
}

enum ConnPhase {
    Reading {
        buf: Vec<u8>,
        stage: ReadStage,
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
    Streaming(sse::StreamState),
    Draining,
}

#[derive(Default)]
struct ReqMeta {
    logged: bool,
    observed: bool,
    method: Option<String>,
    path: Option<String>,
    cors_origin: Option<String>,
    traceparent: Option<String>,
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
    ready_buffered: bool,
    requests_handled: usize,
    req: ReqMeta,
    pending_interim: Vec<u8>,
    phase: ConnPhase,
}

impl Conn {
    fn poll_fd(&self) -> libc::pollfd {
        let events = match (&self.phase, &self.tls) {
            (ConnPhase::Reading { .. }, Some(t)) => {
                libc::POLLIN | if t.wants_write() { libc::POLLOUT } else { 0 }
            }
            (ConnPhase::Writing { buf, pos, .. }, Some(t)) => {
                (if t.wants_write() || *pos < buf.len() {
                    libc::POLLOUT
                } else {
                    0
                }) | if t.is_handshaking() && t.wants_read() {
                    libc::POLLIN
                } else {
                    0
                }
            }
            (ConnPhase::WaitingActor { .. }, Some(t)) if t.wants_write() => libc::POLLOUT,
            (ConnPhase::Streaming(s), t) => s.poll_events(t.as_ref()),
            (ConnPhase::Reading { .. }, None) => {
                libc::POLLIN
                    | if self.pending_interim.is_empty() {
                        0
                    } else {
                        libc::POLLOUT
                    }
            }
            (ConnPhase::Draining, _) => libc::POLLIN,
            (ConnPhase::Writing { .. }, None) => libc::POLLOUT,
            (ConnPhase::WaitingActor { .. }, _) => 0,
        };
        let fd = if events == 0 { -1 } else { self.fd.as_raw_fd() };
        libc::pollfd {
            fd,
            events,
            revents: 0,
        }
    }

    fn drain_socket(&self) -> bool {
        let mut scratch = [0u8; 4096];
        while let Some(n) = read(&self.fd, &mut scratch) {
            if n == 0 {
                return true;
            }
        }
        false
    }
}

#[derive(Default)]
struct HttpMetrics {
    requests: u64,
    auth_failures: u64,
    ip_denied: u64,
    rate_limited: u64,
    sse_events: u64,
    duration: HttpDurationHistogram,
}

pub(crate) struct ListenHub {
    listeners: Vec<BoundListener>,
    conns: BTreeMap<u64, Conn>,
    next_conn: u64,
    uncounted_open: usize,
    max_waiting: usize,
    max_line: usize,
    json_depth: usize,
    deadline: Duration,
    tools_json: String,
    draining: bool,
    logger: Logger,
    metrics: HttpMetrics,
}
