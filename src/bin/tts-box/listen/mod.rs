//! Non-blocking HTTP/1.1, TLS 1.2/1.3 & Streamable HTTP MCP inbound hub (`contract/boxes.md` §5, §6.1, §6.7, §7.2, §7.3).

pub(crate) mod auth;
pub(crate) mod cidr;
pub(crate) mod cors;
pub(crate) mod http_resp;
mod http_wire;
pub(crate) mod log;
mod mcp_http;
pub(crate) mod rate_limit;
mod signals;
mod tls;

use std::collections::BTreeMap;
use std::net::{IpAddr, TcpListener};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, fs};

use auth::InboundAuth;
use cidr::{CidrNet, cidr_list_allows, normalize_ip};
use cors::CorsSpec;
use http_resp::{
    BoundRoute, HstsSpec, HttpDurationHistogram, ListenParse, ListenTarget, ListenerNetPolicy,
    RouteOverride, build_http_response, build_preflight_response, cors_headers, encode_actor_reply,
    encode_http_body, extract_request_id, extract_traceparent, format_listen_envelope,
    peek_effective_ip, peek_raw_request_id, peek_request_line, plain_response_cors,
    rate_limited_response, status_forces_close, try_write_bytes,
};
use http_wire::{
    ParseOutcome, ParsedRequest, parse_http_request_for_peer, read_plain_socket,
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
            ListenerKind::Mcp(_) | ListenerKind::Admin => None,
        }
    }

    fn verify_auth(
        &self,
        route_idx: Option<usize>,
        headers: &mut Vec<(String, String)>,
        body: &[u8],
    ) -> Option<Option<(&'static str, &'static str)>> {
        let eff_auth = match (&self.kind, route_idx) {
            (ListenerKind::Http { routes, .. }, Some(i)) => {
                routes[i].auth.resolve(self.auth.as_ref())
            }
            _ => self.auth.as_ref(),
        };
        eff_auth.and_then(|a| {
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
        let eff_rl = match (&mut self.kind, route_idx) {
            (ListenerKind::Http { routes, .. }, Some(i)) => match &mut routes[i].rate_limiter {
                RouteOverride::Override(rl) => Some(rl),
                RouteOverride::Disabled => None,
                RouteOverride::Inherit => self.rate_limiter.as_mut(),
            },
            _ => self.rate_limiter.as_mut(),
        };
        eff_rl.and_then(|rl| rl.check_and_take(ip, now).err())
    }

    fn dec_open(&mut self) {
        self.open = self.open.saturating_sub(1);
    }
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

impl ConnPhase {
    fn writing(buf: Vec<u8>, pos: usize, keep_alive: bool, leftover: Vec<u8>) -> Self {
        Self::Writing {
            buf,
            pos,
            keep_alive,
            close_notified: false,
            leftover,
        }
    }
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

impl Conn {
    fn reading(
        listener_idx: usize,
        peer_ip: IpAddr,
        fd: OwnedFd,
        tls: Option<rustls::ServerConnection>,
        request_id: String,
        now: Instant,
        deadline: Instant,
    ) -> Self {
        Self {
            listener_idx,
            peer_ip,
            effective_ip: peer_ip,
            fd,
            tls,
            request_id,
            req_started_at: now,
            deadline,
            counted: true,
            logged: false,
            observed: false,
            ready_buffered: false,
            requests_handled: 0,
            method: None,
            path: None,
            cors_origin: None,
            traceparent: None,
            phase: ConnPhase::Reading { buf: Vec::new() },
        }
    }

    fn poll_fd(&self) -> libc::pollfd {
        let events = match (&self.phase, &self.tls) {
            (ConnPhase::Reading { .. }, Some(t)) => {
                libc::POLLIN | if t.wants_write() { libc::POLLOUT } else { 0 }
            }
            (ConnPhase::Writing { .. }, Some(t)) => {
                libc::POLLOUT
                    | if t.is_handshaking() && t.wants_read() {
                        libc::POLLIN
                    } else {
                        0
                    }
            }
            (ConnPhase::WaitingActor { .. }, Some(t)) if t.wants_write() => libc::POLLOUT,
            (ConnPhase::Reading { .. } | ConnPhase::Draining, _) => libc::POLLIN,
            (ConnPhase::Writing { .. }, None) => libc::POLLOUT,
            (ConnPhase::WaitingActor { .. }, _) => 0,
        };
        libc::pollfd {
            fd: if events == 0 { -1 } else { self.fd.as_raw_fd() },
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
    logger: Logger,
    http_requests_total: u64,
    http_auth_failures_total: u64,
    http_ip_denied_total: u64,
    http_rate_limited_total: u64,
    http_duration: HttpDurationHistogram,
}

impl ListenHub {
    pub(crate) fn bind(
        cfg: ListenHubConfig<'_>,
        tools_json: Option<String>,
        log_format: LogFormat,
    ) -> Result<Self, String> {
        let now = Instant::now();
        let mut listeners = Vec::with_capacity(cfg.listeners.len());
        let mut bound_json = Vec::with_capacity(cfg.listeners.len());
        for spec in cfg.listeners {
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
                    cfg.max_waiting,
                )),
                ListenTarget::Admin => ListenerKind::Admin,
            };
            let (tls_spec, tls) = match &spec.tls {
                Some(loaded) => (Some(loaded.spec.clone()), Some(Arc::clone(&loaded.config))),
                None => (None, None),
            };
            listeners.push(BoundListener {
                name: spec.name.clone(),
                kind,
                auth: spec.auth.clone(),
                allow_cidrs: spec.allow_cidrs.clone(),
                trusted_proxies: spec.trusted_proxies.clone(),
                cors: spec.cors.clone(),
                hsts: spec.hsts.map(HstsSpec::header_value),
                rate_limiter: spec.rate_limit.map(|rl| RateLimiter::new(rl, now)),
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
            max_waiting: cfg.max_waiting,
            max_line: cfg.max_line,
            json_depth: cfg.json_depth,
            deadline: cfg.deadline,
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

    pub(crate) fn listener_names(&self) -> Vec<&str> {
        self.listeners.iter().map(|b| b.name.as_str()).collect()
    }

    pub(crate) fn stage_tls_reload(
        &self,
    ) -> Result<Vec<(usize, Arc<rustls::ServerConfig>)>, String> {
        let mut staged = Vec::new();
        for (idx, bound) in self.listeners.iter().enumerate() {
            if let Some(spec) = &bound.tls_spec {
                staged.push((idx, load_server_config(spec, &bound.name)?));
            }
        }
        Ok(staged)
    }

    pub(crate) fn commit_tls_reload(&mut self, staged: Vec<(usize, Arc<rustls::ServerConfig>)>) {
        for (idx, cfg) in staged {
            self.listeners[idx].tls = Some(cfg);
        }
    }

    pub(crate) fn commit_net_policies(&mut self, staged: Vec<ListenerNetPolicy>) {
        for (bound, (allow_cidrs, trusted_proxies)) in self.listeners.iter_mut().zip(staged) {
            bound.allow_cidrs = allow_cidrs;
            bound.trusted_proxies = trusted_proxies;
        }
    }

    pub(crate) fn stop_accepting(&mut self) {
        self.draining = true;
        for bound in &mut self.listeners {
            if !matches!(bound.kind, ListenerKind::Admin) {
                bound.listener = None;
            }
        }
        let idle: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&id, c)| {
                let is_admin = matches!(self.listeners[c.listener_idx].kind, ListenerKind::Admin);
                let idle_read = matches!(&c.phase, ConnPhase::Reading { buf } if buf.is_empty())
                    && (!is_admin || c.requests_handled > 0);
                idle_read.then_some(id)
            })
            .collect();
        for id in idle {
            self.close_conn(id);
        }
    }

    pub(crate) fn close_all(&mut self) {
        for bound in &mut self.listeners {
            bound.listener = None;
        }
    }

    pub(crate) fn active_traffic_conns(&self) -> usize {
        self.conns
            .values()
            .filter(|c| match self.listeners[c.listener_idx].kind {
                ListenerKind::Http { .. } | ListenerKind::Mcp(_) => true,
                ListenerKind::Admin => matches!(
                    c.phase,
                    ConnPhase::WaitingActor { .. } | ConnPhase::Writing { .. }
                ),
            })
            .count()
    }

    pub(crate) fn push_pollfds(&self, fds: &mut Vec<libc::pollfd>) {
        for bound in &self.listeners {
            fds.push(libc::pollfd {
                fd: bound.listener.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: if bound.listener.is_some() {
                    libc::POLLIN
                } else {
                    0
                },
                revents: 0,
            });
        }
        for conn in self.conns.values() {
            fds.push(conn.poll_fd());
        }
    }

    pub(crate) fn request_counters(&self) -> (u64, u64, u64, u64) {
        (
            self.http_requests_total,
            self.http_auth_failures_total,
            self.http_ip_denied_total,
            self.http_rate_limited_total,
        )
    }

    pub(crate) fn write_duration_prometheus(&self, out: &mut String) {
        self.http_duration.write_prometheus(out);
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.draining
    }

    pub(crate) fn is_json_conn(&self, conn_id: u64) -> bool {
        self.conns.get(&conn_id).is_some_and(|c| {
            matches!(
                c.phase,
                ConnPhase::WaitingActor {
                    parse_json: true,
                    ..
                }
            )
        })
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        if self.conns.values().any(|c| c.ready_buffered) {
            return Some(Instant::now());
        }
        self.conns.values().map(|c| c.deadline).min()
    }

    fn cors_origin_for(&self, conn_id: u64) -> Option<String> {
        let conn = self.conns.get(&conn_id)?;
        let listener = &self.listeners[conn.listener_idx];
        let eff_ip = match &conn.phase {
            ConnPhase::Reading { buf } => {
                peek_effective_ip(conn.peer_ip, buf, listener.trusted_proxies.as_deref())
            }
            _ => conn.effective_ip,
        };
        if listener
            .allow_cidrs
            .as_ref()
            .is_some_and(|cidrs| !cidr_list_allows(cidrs, eff_ip))
        {
            return None;
        }
        if let Some(ref orig) = conn.cors_origin {
            return Some(orig.clone());
        }
        if let ConnPhase::Reading { buf } = &conn.phase
            && let Some(ref cors) = listener.cors
        {
            return cors.peek_raw_origin(buf);
        }
        None
    }

    fn log_conn_http(&mut self, conn_id: u64, event: &str, status: u16) {
        let Some(c) = self.conns.get_mut(&conn_id) else {
            return;
        };
        if c.logged {
            return;
        }
        c.logged = true;
        let dur_ms = u64::try_from(c.req_started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.logger.log_http(
            event,
            &self.listeners[c.listener_idx].name,
            c.method.as_deref().unwrap_or("-"),
            c.path.as_deref().unwrap_or("-"),
            status,
            dur_ms,
            &c.request_id,
            c.traceparent.as_deref(),
        );
    }

    fn respond_built(
        &mut self,
        conn_id: u64,
        status: u16,
        extra: &[(&str, &str)],
        body: &[u8],
        ka_leftover: Option<Vec<u8>>,
        dl_secs: u64,
    ) {
        let Some(c) = self.conns.get(&conn_id) else {
            return;
        };
        let ka = ka_leftover.is_some();
        let is_head = c.method.as_deref() == Some("HEAD");
        let hsts = self.listeners[c.listener_idx].hsts.as_deref();
        let wire = build_http_response(status, &c.request_id, extra, body, ka, is_head, hsts);
        self.start_response(
            conn_id,
            status,
            wire,
            ka,
            ka_leftover.unwrap_or_default(),
            Instant::now() + Duration::from_secs(dl_secs),
        );
    }

    fn respond_plain_close(
        &mut self,
        conn_id: u64,
        status: u16,
        cors_origin: Option<&str>,
        dl_secs: u64,
    ) {
        let Some(c) = self.conns.get(&conn_id) else {
            return;
        };
        let hsts = self.listeners[c.listener_idx].hsts.as_deref();
        let wire = plain_response_cors(status, &c.request_id, false, cors_origin, hsts);
        self.start_response(
            conn_id,
            status,
            wire,
            false,
            Vec::new(),
            Instant::now() + Duration::from_secs(dl_secs),
        );
    }

    fn set_waiting(
        &mut self,
        conn_id: u64,
        is_head: bool,
        parse_json: bool,
        keep_alive: bool,
        leftover: Vec<u8>,
    ) {
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.phase = ConnPhase::WaitingActor {
                is_head,
                parse_json,
                keep_alive,
                leftover,
            };
        }
    }

    fn take_waiting(&mut self, conn_id: u64) -> Option<(bool, bool, Vec<u8>)> {
        match &mut self.conns.get_mut(&conn_id)?.phase {
            ConnPhase::WaitingActor {
                is_head,
                keep_alive,
                leftover,
                ..
            } => Some((*is_head, *keep_alive, std::mem::take(leftover))),
            _ => None,
        }
    }

    pub(crate) fn respond_actor(&mut self, conn_id: u64, value_raw: &str, depth: usize) {
        let Some((is_head, keep_alive, leftover)) = self.take_waiting(conn_id) else {
            return;
        };
        let Some(c) = self.conns.get(&conn_id) else {
            return;
        };
        let hsts = self.listeners[c.listener_idx].hsts.as_deref();
        let (status, ka, bytes) = encode_actor_reply(
            value_raw,
            &c.request_id,
            depth,
            is_head,
            keep_alive && !self.draining,
            c.cors_origin.as_deref(),
            hsts,
        );
        self.start_response(
            conn_id,
            status,
            bytes,
            ka,
            leftover,
            Instant::now() + Duration::from_secs(2),
        );
    }

    pub(crate) fn respond_status(&mut self, conn_id: u64, status: u16) {
        if self.take_waiting(conn_id).is_some() {
            let cors_orig = self.conns.get(&conn_id).and_then(|c| c.cors_origin.clone());
            self.respond_plain_close(conn_id, status, cors_orig.as_deref(), 2);
        }
    }

    pub(crate) fn respond_admin(
        &mut self,
        conn_id: u64,
        status: u16,
        content_type: &str,
        body: &[u8],
    ) {
        let Some((_, keep_alive, leftover)) = self.take_waiting(conn_id) else {
            return;
        };
        let ka = (keep_alive && !self.draining && !status_forces_close(status)).then_some(leftover);
        self.respond_built(
            conn_id,
            status,
            &[("Content-Type", content_type)],
            body,
            ka,
            2,
        );
    }

    pub(crate) fn respond_mcp_json(
        &mut self,
        conn_id: u64,
        session_id: Option<&str>,
        json_body: &str,
    ) {
        let Some((_, keep_alive, leftover)) = self.take_waiting(conn_id) else {
            return;
        };
        let mut hdrs = vec![("Content-Type", "application/json")];
        if let Some(sid) = session_id {
            hdrs.push(("Mcp-Session-Id", sid));
        }
        let ka = (keep_alive && !self.draining).then_some(leftover);
        self.respond_built(conn_id, 200, &hdrs, json_body.as_bytes(), ka, 2);
    }

    fn fail_parse(&mut self, conn_id: u64, status: u16) {
        let cors_orig = self.cors_origin_for(conn_id);
        if let Some(conn) = self.conns.get_mut(&conn_id)
            && let ConnPhase::Reading { buf } = &conn.phase
        {
            if let Some((m, p)) = peek_request_line(buf) {
                conn.method = Some(m);
                conn.path = Some(p);
            }
            if let Some(id) = peek_raw_request_id(buf) {
                conn.request_id = id;
            }
        }
        self.respond_plain_close(conn_id, status, cors_orig.as_deref(), 1);
    }

    fn step_write(&mut self, conn_id: u64) {
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        let ConnPhase::Writing {
            buf,
            pos,
            keep_alive,
            close_notified,
            leftover,
        } = &mut conn.phase
        else {
            return;
        };
        let done = if let Some(tls_conn) = conn.tls.as_mut() {
            tls::advance_tls_write(tls_conn, &conn.fd, buf, pos, !*keep_alive, close_notified)
        } else {
            try_write_bytes(&conn.fd, &buf[*pos..]).map(|n| {
                *pos += n;
                *pos >= buf.len()
            })
        };
        match done {
            Ok(true) => {
                let (ka, rem) = (*keep_alive, std::mem::take(leftover));
                self.finish_response(conn_id, ka, rem);
            }
            Ok(false) => {}
            Err(()) => self.close_conn(conn_id),
        }
    }

    fn start_response(
        &mut self,
        conn_id: u64,
        status: u16,
        bytes: Vec<u8>,
        keep_alive: bool,
        leftover: Vec<u8>,
        write_deadline: Instant,
    ) {
        if let Some(conn) = self.conns.get_mut(&conn_id) {
            if !conn.observed {
                conn.observed = true;
                self.http_duration
                    .observe(conn.req_started_at.elapsed().as_secs_f64());
            }
            conn.deadline = write_deadline;
            conn.phase = ConnPhase::writing(bytes, 0, keep_alive, leftover);
            self.log_conn_http(conn_id, "http_request", status);
            self.step_write(conn_id);
        }
    }

    fn finish_response(&mut self, conn_id: u64, keep_alive: bool, leftover: Vec<u8>) {
        if keep_alive && !self.draining {
            let next_req_id = self.logger.fresh_request_id();
            if let Some(conn) = self.conns.get_mut(&conn_id) {
                let now = Instant::now();
                conn.effective_ip = conn.peer_ip;
                conn.request_id = next_req_id;
                conn.req_started_at = now;
                conn.deadline = now + self.deadline;
                conn.logged = false;
                conn.observed = false;
                conn.method = None;
                conn.path = None;
                conn.cors_origin = None;
                conn.traceparent = None;
                let tls_buf = conn.tls.as_mut().is_some_and(tls::has_buffered_plaintext);
                conn.ready_buffered = !leftover.is_empty() || tls_buf;
                conn.phase = ConnPhase::Reading { buf: leftover };
                return;
            }
        }
        self.begin_drain(conn_id);
    }

    fn begin_drain(&mut self, conn_id: u64) {
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        if conn.counted {
            conn.counted = false;
            self.listeners[conn.listener_idx].dec_open();
        }
        // SAFETY: `conn.fd` is a live `OwnedFd` socket descriptor owned by `self.conns`.
        unsafe { libc::shutdown(conn.fd.as_raw_fd(), libc::SHUT_WR) };
        if conn.drain_socket() {
            conn.deadline = Instant::now() + Duration::from_millis(100);
            conn.phase = ConnPhase::Draining;
            return;
        }
        self.close_conn(conn_id);
    }

    fn close_conn(&mut self, conn_id: u64) {
        if let Some(conn) = self.conns.remove(&conn_id)
            && conn.counted
        {
            self.listeners[conn.listener_idx].dec_open();
        }
    }

    fn dispatch_mcp_request(
        &mut self,
        conn_id: u64,
        idx: usize,
        req: &ParsedRequest,
        allow_ka: bool,
        leftover: Vec<u8>,
    ) -> Option<InboundEvent> {
        let ListenerKind::Mcp(endpoint) = &mut self.listeners[idx].kind else {
            return None;
        };
        match endpoint.handle_request(
            &req.method,
            &req.path,
            &req.headers,
            &req.body,
            &self.tools_json,
            self.json_depth,
        ) {
            McpDispatch::Respond {
                status,
                extra,
                body,
            } => {
                let ka = (allow_ka && !status_forces_close(status)).then_some(leftover);
                let refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
                self.respond_built(conn_id, status, &refs, &body, ka, 2);
                None
            }
            McpDispatch::ToolCall {
                rpc_id,
                session_id,
                tool_name,
                arguments_raw,
            } => {
                let (request_id, traceparent) = self
                    .conns
                    .get(&conn_id)
                    .map(|c| (c.request_id.clone(), c.traceparent.clone()))?;
                self.set_waiting(conn_id, false, false, allow_ka, leftover);
                Some(InboundEvent::McpCall(InboundMcpCall {
                    conn_id,
                    request_id,
                    rpc_id,
                    session_id,
                    tool_name,
                    arguments_raw,
                    traceparent,
                }))
            }
        }
    }

    fn accept_listener(&mut self, idx: usize, now: Instant, events: &mut Vec<InboundEvent>) {
        while let Some(Ok((stream, peer_addr))) = self.listeners[idx]
            .listener
            .as_ref()
            .map(TcpListener::accept)
        {
            let peer_ip = normalize_ip(peer_addr.ip());
            let fd: OwnedFd = stream.into();
            unblock(&fd);
            let tls = match &self.listeners[idx].tls {
                Some(cfg) => match tls::new_server_conn(cfg) {
                    Some(c) => Some(c),
                    None => continue,
                },
                None => None,
            };
            let conn_id = self.next_conn;
            self.next_conn += 1;
            let request_id = self.logger.fresh_request_id();
            let mut conn =
                Conn::reading(idx, peer_ip, fd, tls, request_id, now, now + self.deadline);
            if self.listeners[idx].open >= self.max_waiting {
                self.logger.log_http(
                    "http_request",
                    &self.listeners[idx].name,
                    "-",
                    "-",
                    503,
                    0,
                    &conn.request_id,
                    None,
                );
                let resp = plain_response_cors(
                    503,
                    &conn.request_id,
                    false,
                    None,
                    self.listeners[idx].hsts.as_deref(),
                );
                let needs_step = conn.tls.is_some();
                let pos = if needs_step {
                    0
                } else {
                    try_write_bytes(&conn.fd, &resp).unwrap_or(resp.len())
                };
                conn.counted = false;
                conn.logged = true;
                conn.observed = true;
                conn.deadline = now + Duration::from_millis(200);
                conn.phase = if pos < resp.len() {
                    ConnPhase::writing(resp, pos, false, Vec::new())
                } else {
                    // SAFETY: `conn.fd` is a live accepted socket descriptor owned by `OwnedFd`.
                    unsafe { libc::shutdown(conn.fd.as_raw_fd(), libc::SHUT_WR) };
                    ConnPhase::Draining
                };
                self.conns.insert(conn_id, conn);
                if needs_step {
                    self.step_write(conn_id);
                }
                continue;
            }
            self.listeners[idx].open += 1;
            self.conns.insert(conn_id, conn);
            if let Some(ev) = self.advance_conn(conn_id, now) {
                events.push(ev);
            }
        }
    }

    fn expire_conns(&mut self, now: Instant) {
        let expired: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&id, c)| (c.deadline <= now).then_some(id))
            .collect();
        for conn_id in expired {
            match self
                .conns
                .get(&conn_id)
                .map(|c| (&c.phase, c.requests_handled))
            {
                Some((ConnPhase::Reading { buf }, n)) if n > 0 && buf.is_empty() => {
                    self.close_conn(conn_id)
                }
                Some((ConnPhase::Reading { .. } | ConnPhase::WaitingActor { .. }, _)) => {
                    let cors_orig = self.cors_origin_for(conn_id);
                    self.respond_plain_close(conn_id, 504, cors_orig.as_deref(), 1);
                }
                Some((ConnPhase::Writing { .. } | ConnPhase::Draining, _)) => {
                    self.close_conn(conn_id)
                }
                None => {}
            }
        }
    }

    pub(crate) fn drive(&mut self, pollfds: &[libc::pollfd], now: Instant) -> Vec<InboundEvent> {
        let mut events = Vec::new();
        let num_listeners = self.listeners.len();
        let conn_ids: Vec<u64> = self.conns.keys().copied().collect();
        for (offset, conn_id) in conn_ids.into_iter().enumerate() {
            let revents = pollfds
                .get(num_listeners + offset)
                .map_or(0, |pfd| pfd.revents);
            let buffered = self.conns.get(&conn_id).is_some_and(|c| c.ready_buffered);
            if (revents != 0 || buffered)
                && let Some(ev) = self.advance_conn(conn_id, now)
            {
                events.push(ev);
            }
        }
        for idx in 0..num_listeners {
            if pollfds.get(idx).is_some_and(|pfd| pfd.revents != 0)
                && self.listeners[idx].listener.is_some()
            {
                self.accept_listener(idx, now, &mut events);
            }
        }
        self.expire_conns(now);
        events
    }

    fn advance_conn(&mut self, conn_id: u64, now: Instant) -> Option<InboundEvent> {
        let conn = self.conns.get_mut(&conn_id)?;
        conn.ready_buffered = false;
        let idx = conn.listener_idx;
        match &mut conn.phase {
            ConnPhase::Writing { .. } => {
                self.step_write(conn_id);
                None
            }
            ConnPhase::Draining => {
                if !conn.drain_socket() {
                    self.close_conn(conn_id);
                }
                None
            }
            ConnPhase::WaitingActor { .. } => None,
            ConnPhase::Reading { buf } => {
                let was_empty = buf.is_empty();
                let saw_eof = if let Some(tls_conn) = conn.tls.as_mut() {
                    match tls::pump_tls_read(tls_conn, &conn.fd, buf, self.max_line) {
                        tls::TlsReadStep::Ok { saw_eof } => saw_eof,
                        tls::TlsReadStep::Fatal => {
                            self.begin_drain(conn_id);
                            return None;
                        }
                    }
                } else {
                    read_plain_socket(&conn.fd, buf, self.max_line)
                };
                if was_empty && !buf.is_empty() {
                    conn.req_started_at = now;
                    conn.deadline = now + self.deadline;
                }
                let mut req = match parse_http_request_for_peer(
                    buf,
                    self.max_line,
                    self.listeners[idx].max_body_bytes,
                    conn.peer_ip,
                    self.listeners[idx].trusted_proxies.as_deref(),
                    self.listeners[idx].allow_cidrs.as_deref(),
                ) {
                    ParseOutcome::NeedMore => {
                        if saw_eof {
                            self.close_conn(conn_id);
                        }
                        return None;
                    }
                    ParseOutcome::BadRequest => {
                        self.fail_parse(conn_id, 400);
                        return None;
                    }
                    ParseOutcome::TooLarge => {
                        self.fail_parse(conn_id, 413);
                        return None;
                    }
                    ParseOutcome::Ready(r) => r,
                };
                let leftover = buf[req.consumed..].to_vec();
                conn.effective_ip = req.effective_ip;
                if let Some(client_req_id) = extract_request_id(&req.headers) {
                    conn.request_id = client_req_id.to_string();
                }
                let traceparent = if matches!(self.listeners[idx].kind, ListenerKind::Admin) {
                    None
                } else {
                    extract_traceparent(&req.headers).map(str::to_string)
                };
                conn.traceparent = traceparent.clone();
                let req_id = conn.request_id.clone();
                conn.requests_handled += 1;
                conn.deadline = now + self.deadline;
                conn.method = Some(req.method.clone());
                conn.path = Some(req.path.clone());
                self.http_requests_total += 1;
                let allow_ka =
                    req.keep_alive && conn.requests_handled < MAX_KEEP_ALIVE_REQS && !self.draining;
                let hsts = self.listeners[idx].hsts.clone();
                let short_dl = now + Duration::from_secs(1);
                let is_head = req.method == "HEAD";
                if req.ip_denied {
                    self.http_ip_denied_total += 1;
                    self.log_conn_http(conn_id, "ip_denied", 403);
                    self.respond_built(
                        conn_id,
                        403,
                        &[("Content-Type", "application/json")],
                        br#"{"error":"ip_denied"}"#,
                        None,
                        1,
                    );
                    return None;
                }
                let mut cors_origin = None;
                if let Some(cors) = &self.listeners[idx].cors {
                    if CorsSpec::is_preflight(&req.method, &req.headers) {
                        let (status, ka, wire) = build_preflight_response(
                            cors,
                            &req.headers,
                            &req_id,
                            allow_ka,
                            hsts.as_deref(),
                        );
                        let rem = if ka { leftover } else { Vec::new() };
                        self.start_response(conn_id, status, wire, ka, rem, short_dl);
                        return None;
                    }
                    cors_origin = cors.match_origin(&req.headers).map(str::to_string);
                    if let Some(c) = self.conns.get_mut(&conn_id) {
                        c.cors_origin = cors_origin.clone();
                    }
                }
                let path_only = req.path.split('?').next().unwrap_or(&req.path);
                let route_idx = self.listeners[idx].match_route(path_only);
                let http_route_target = match &self.listeners[idx].kind {
                    ListenerKind::Http { fallback, routes } => route_idx
                        .map(|i| (routes[i].to, routes[i].parse))
                        .or(*fallback),
                    ListenerKind::Mcp(_) | ListenerKind::Admin => None,
                };
                if !matches!(http_route_target, Some((_, ListenParse::Base64)))
                    && std::str::from_utf8(&req.body).is_err()
                {
                    self.respond_plain_close(conn_id, 400, cors_origin.as_deref(), 1);
                    return None;
                }
                if let Some(www_auth) =
                    self.listeners[idx].verify_auth(route_idx, &mut req.headers, &req.body)
                {
                    self.http_auth_failures_total += 1;
                    let extra = cors_headers(www_auth.as_slice(), cors_origin.as_deref());
                    self.respond_built(conn_id, 401, &extra, &[], None, 1);
                    return None;
                }
                let http_target = if matches!(self.listeners[idx].kind, ListenerKind::Http { .. }) {
                    let Some(target) = http_route_target else {
                        let extra = cors_headers(
                            &[("Content-Type", "application/json")],
                            cors_origin.as_deref(),
                        );
                        self.respond_built(
                            conn_id,
                            404,
                            &extra,
                            br#"{"error":"not_found"}"#,
                            allow_ka.then_some(leftover),
                            1,
                        );
                        return None;
                    };
                    Some(target)
                } else {
                    None
                };
                if let Some(retry_after) =
                    self.listeners[idx].check_rate_limit(route_idx, req.effective_ip, now)
                {
                    self.http_rate_limited_total += 1;
                    self.log_conn_http(conn_id, "rate_limited", 429);
                    let wire = rate_limited_response(
                        &req_id,
                        retry_after,
                        allow_ka,
                        is_head,
                        cors_origin.as_deref(),
                        hsts.as_deref(),
                    );
                    self.start_response(conn_id, 429, wire, allow_ka, leftover, short_dl);
                    return None;
                }
                if let Some((to, parse_mode)) = http_target {
                    return match encode_http_body(parse_mode, &req.body, self.json_depth) {
                        Err(st) => {
                            self.respond_plain_close(conn_id, st, cors_origin.as_deref(), 1);
                            None
                        }
                        Ok(body_json) => {
                            let envelope = format_listen_envelope(
                                &self.listeners[idx].name,
                                &req.method,
                                &req.path,
                                &req.headers,
                                &body_json,
                            );
                            self.set_waiting(
                                conn_id,
                                is_head,
                                parse_mode == ListenParse::Json,
                                allow_ka,
                                leftover,
                            );
                            Some(InboundEvent::Http(InboundRequest {
                                conn_id,
                                to_process: to,
                                envelope,
                                traceparent,
                            }))
                        }
                    };
                }
                match &self.listeners[idx].kind {
                    ListenerKind::Http { .. } => unreachable!(),
                    ListenerKind::Mcp(_) => {
                        self.dispatch_mcp_request(conn_id, idx, &req, allow_ka, leftover)
                    }
                    ListenerKind::Admin => {
                        let ka = allow_ka.then_some(leftover);
                        let route = match path_only {
                            "/healthz" => AdminRoute::Healthz,
                            "/readyz" => AdminRoute::Readyz,
                            "/metrics" => AdminRoute::Metrics,
                            _ => {
                                self.respond_built(conn_id, 404, &[], &[], ka, 1);
                                return None;
                            }
                        };
                        if req.method != "GET" {
                            self.respond_built(conn_id, 405, &[("Allow", "GET")], &[], ka, 1);
                            return None;
                        }
                        self.set_waiting(conn_id, false, false, allow_ka, ka.unwrap_or_default());
                        Some(InboundEvent::Admin { conn_id, route })
                    }
                }
            }
        }
    }
}
