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
    BoundRoute, HstsSpec, HttpDurationHistogram, ListenParse, ListenTarget, ListenerNetPolicy,
    RouteOverride, build_http_response, build_preflight_response, cors_headers, encode_http_body,
    extract_request_id, extract_traceparent, flush_interim_bytes, format_listen_envelope,
    peek_effective_ip, peek_raw_request_id, peek_request_line, plain_response_cors,
    rate_limited_response, status_forces_close, try_write_bytes,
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

impl ListenHub {
    pub(crate) fn bind(
        cfg: ListenHubConfig<'_>,
        tools_json: Option<String>,
        log_format: LogFormat,
    ) -> Result<Self, String> {
        let now = Instant::now();
        let (mut listeners, mut bound_json) = (
            Vec::with_capacity(cfg.listeners.len()),
            Vec::with_capacity(cfg.listeners.len()),
        );
        for s in cfg.listeners {
            let err = |e| format!("listen {}: {e}", s.name);
            let listener = TcpListener::bind(s.bind)
                .map_err(|e| format!("listen {}: {}: {e}", s.name, s.bind))?;
            listener.set_nonblocking(true).map_err(err)?;
            let local = listener.local_addr().map_err(err)?;
            bound_json.push(format!(
                "{}:{}",
                quoted(&s.name),
                quoted(&local.to_string())
            ));
            let kind = match &s.target {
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
            let (tls_spec, tls) = s.tls.as_ref().map_or((None, None), |l| {
                (Some(l.spec.clone()), Some(Arc::clone(&l.config)))
            });
            listeners.push(BoundListener {
                name: s.name.clone(),
                kind,
                auth: s.auth.clone(),
                allow_cidrs: s.allow_cidrs.clone(),
                trusted_proxies: s.trusted_proxies.clone(),
                cors: s.cors.clone(),
                hsts: s.hsts.map(HstsSpec::header_value),
                rate_limiter: s.rate_limit.map(|rl| RateLimiter::new(rl, now)),
                max_body_bytes: s.max_body_bytes,
                tls_spec,
                tls,
                listener: Some(listener),
                open: 0,
            });
        }
        if let Some(p) = env::var_os("TTS_BOX_LISTEN_FILE").filter(|v| !v.is_empty()) {
            fs::write(&p, format!("{{{}}}\n", bound_json.join(",")))
                .map_err(|e| format!("{}: {e}", std::path::Path::new(&p).display()))?;
        }
        Ok(ListenHub {
            listeners,
            conns: BTreeMap::new(),
            next_conn: 1,
            uncounted_open: 0,
            max_waiting: cfg.max_waiting,
            max_line: cfg.max_line,
            json_depth: cfg.json_depth,
            deadline: cfg.deadline,
            tools_json: tools_json.unwrap_or_else(|| "[]".into()),
            draining: false,
            logger: Logger::new(log_format),
            metrics: HttpMetrics::default(),
        })
    }

    pub(crate) fn listener_names(&self) -> Vec<&str> {
        self.listeners.iter().map(|b| b.name.as_str()).collect()
    }

    pub(crate) fn stage_tls_reload(
        &self,
    ) -> Result<Vec<(usize, Arc<rustls::ServerConfig>)>, String> {
        self.listeners
            .iter()
            .enumerate()
            .filter_map(|(i, b)| {
                b.tls_spec
                    .as_ref()
                    .map(|sp| load_server_config(sp, &b.name).map(|c| (i, c)))
            })
            .collect()
    }

    pub(crate) fn commit_tls_reload(&mut self, staged: Vec<(usize, Arc<rustls::ServerConfig>)>) {
        for (i, cfg) in staged {
            self.listeners[i].tls = Some(cfg);
        }
    }

    pub(crate) fn commit_net_policies(&mut self, staged: Vec<ListenerNetPolicy>) {
        for (b, (a, p)) in self.listeners.iter_mut().zip(staged) {
            (b.allow_cidrs, b.trusted_proxies) = (a, p);
        }
    }

    pub(crate) fn stop_accepting(&mut self) {
        self.draining = true;
        for b in &mut self.listeners {
            if !matches!(b.kind, ListenerKind::Admin) {
                b.listener = None;
            }
        }
        let idle: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&id, c)| {
                let admin = matches!(self.listeners[c.listener_idx].kind, ListenerKind::Admin);
                (matches!(
                    &c.phase,
                    ConnPhase::Reading { buf, stage }
                        if buf.is_empty() && matches!(stage, ReadStage::Headers { .. })
                ) && (!admin || c.requests_handled > 0))
                    .then_some(id)
            })
            .collect();
        for id in idle {
            self.close_conn(id);
        }
    }

    pub(crate) fn close_all(&mut self) {
        self.listeners.iter_mut().for_each(|b| b.listener = None);
    }

    pub(crate) fn active_traffic_conns(&self) -> usize {
        self.conns
            .values()
            .filter(|c| match self.listeners[c.listener_idx].kind {
                ListenerKind::Admin => matches!(
                    c.phase,
                    ConnPhase::WaitingActor { .. } | ConnPhase::Writing { .. }
                ),
                _ => true,
            })
            .count()
    }

    pub(crate) fn push_pollfds(&self, fds: &mut Vec<libc::pollfd>) {
        for b in &self.listeners {
            let fd = b.listener.as_ref().map_or(-1, AsRawFd::as_raw_fd);
            fds.push(libc::pollfd {
                fd,
                events: if fd >= 0 { libc::POLLIN } else { 0 },
                revents: 0,
            });
        }
        fds.extend(self.conns.values().map(Conn::poll_fd));
    }

    pub(crate) fn request_counters(&self) -> (u64, u64, u64, u64) {
        let m = &self.metrics;
        (m.requests, m.auth_failures, m.ip_denied, m.rate_limited)
    }

    pub(crate) fn write_duration_prometheus(&self, out: &mut String) {
        self.metrics.duration.write_prometheus(out);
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
        let c = self.conns.get(&conn_id)?;
        let l = &self.listeners[c.listener_idx];
        let ip = match &c.phase {
            ConnPhase::Reading {
                buf,
                stage: ReadStage::Headers { .. },
            } => peek_effective_ip(c.peer_ip, buf, l.trusted_proxies.as_deref()),
            _ => c.effective_ip,
        };
        if l.allow_cidrs
            .as_ref()
            .is_some_and(|a| !cidr_list_allows(a, ip))
        {
            return None;
        }
        c.req
            .cors_origin
            .clone()
            .or_else(|| match (&c.phase, &l.cors) {
                (
                    ConnPhase::Reading {
                        buf,
                        stage: ReadStage::Headers { .. },
                    },
                    Some(cors),
                ) => cors.peek_raw_origin(buf),
                _ => None,
            })
    }

    fn log_conn_http(&mut self, conn_id: u64, event: &str, status: u16) {
        let Some(c) = self.conns.get_mut(&conn_id) else {
            return;
        };
        if std::mem::replace(&mut c.req.logged, true) {
            return;
        }
        let dur_ms = u64::try_from(c.req_started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.logger.log_http(
            event,
            &self.listeners[c.listener_idx].name,
            c.req.method.as_deref().unwrap_or("-"),
            c.req.path.as_deref().unwrap_or("-"),
            status,
            dur_ms,
            &c.request_id,
            c.req.traceparent.as_deref(),
        );
    }

    fn respond_built(
        &mut self,
        id: u64,
        status: u16,
        extra: &[(&str, &str)],
        body: &[u8],
        ka: Option<Vec<u8>>,
        dl: u64,
    ) {
        let Some(c) = self.conns.get(&id) else { return };
        let (is_head, hsts) = (
            c.req.method.as_deref() == Some("HEAD"),
            self.listeners[c.listener_idx].hsts.as_deref(),
        );
        let wire = build_http_response(
            status,
            &c.request_id,
            extra,
            body,
            ka.is_some(),
            is_head,
            hsts,
        );
        self.start_response(
            id,
            status,
            wire,
            ka.is_some(),
            ka.unwrap_or_default(),
            Instant::now() + Duration::from_secs(dl),
        );
    }

    fn respond_plain_close(&mut self, id: u64, status: u16, cors: Option<&str>, dl: u64) {
        if status == 413 {
            let body =
                br#"{"error":"payload_too_large","hint":"set limits.maxLine or listen[].maxBodyBytes"}"#;
            return self.respond_json_err(id, 413, body, cors, None);
        }
        let extra = cors_headers(&[], cors);
        self.respond_built(id, status, &extra, &[], None, dl);
    }

    fn respond_json_err(
        &mut self,
        id: u64,
        status: u16,
        body: &[u8],
        cors: Option<&str>,
        ka: Option<Vec<u8>>,
    ) {
        let extra = cors_headers(&[("Content-Type", "application/json")], cors);
        self.respond_built(id, status, &extra, body, ka, 1);
    }

    fn set_waiting(
        &mut self,
        id: u64,
        is_head: bool,
        parse_json: bool,
        keep_alive: bool,
        leftover: Vec<u8>,
    ) {
        if let Some(c) = self.conns.get_mut(&id) {
            c.phase = ConnPhase::WaitingActor {
                is_head,
                parse_json,
                keep_alive,
                leftover,
            };
        }
    }

    fn take_waiting(&mut self, id: u64) -> Option<(bool, bool, Vec<u8>)> {
        match &mut self.conns.get_mut(&id)?.phase {
            ConnPhase::WaitingActor {
                is_head,
                keep_alive,
                leftover,
                ..
            } => Some((*is_head, *keep_alive, std::mem::take(leftover))),
            _ => None,
        }
    }

    pub(crate) fn sse_metrics(&self) -> (u64, u64) {
        let active = self
            .conns
            .values()
            .filter(|c| matches!(c.phase, ConnPhase::Streaming(_)))
            .count() as u64;
        (active, self.metrics.sse_events)
    }

    pub(crate) fn is_stream_open(&self, id: u64) -> bool {
        self.conns
            .get(&id)
            .is_some_and(|c| matches!(c.phase, ConnPhase::Streaming(ref s) if !s.done))
    }

    fn step_stream(&mut self, id: u64, check_read: bool) {
        let Some(c) = self.conns.get_mut(&id) else {
            return;
        };
        let ConnPhase::Streaming(st) = &mut c.phase else {
            return;
        };
        if check_read && sse::StreamState::peer_closed(&c.fd, c.tls.as_mut()) {
            return self.close_conn(id);
        }
        match st.step(&c.fd, c.tls.as_mut()) {
            Ok(true) => self.begin_drain(id),
            Ok(false) => {}
            Err(()) => self.close_conn(id),
        }
    }

    pub(crate) fn start_sse_stream(
        &mut self,
        id: u64,
        status: u16,
        headers: &[(String, String)],
    ) -> Option<bool> {
        let (is_head, _, _) = self.take_waiting(id)?;
        let c = self.conns.get_mut(&id)?;
        if !std::mem::replace(&mut c.req.observed, true) {
            self.metrics
                .duration
                .observe(c.req_started_at.elapsed().as_secs_f64());
        }
        let hsts = self.listeners[c.listener_idx].hsts.as_deref();
        let head = sse::build_sse_head(
            status,
            &c.request_id,
            headers,
            c.req.cors_origin.as_deref(),
            hsts,
        );
        c.deadline = Instant::now() + self.deadline;
        c.phase = ConnPhase::Streaming(sse::StreamState::new(head));
        self.log_conn_http(id, "http_request", status);
        self.step_stream(id, false);
        self.is_stream_open(id).then_some(is_head)
    }

    pub(crate) fn push_sse_event(&mut self, id: u64, ev: &sse::SseEvent) -> bool {
        let chunk = sse::encode_chunk(sse::format_sse_event(ev).as_bytes());
        let max_buf = self.max_line.saturating_mul(4).max(262_144);
        let Some(c) = self.conns.get_mut(&id) else {
            return false;
        };
        let ok = match &mut c.phase {
            ConnPhase::Streaming(st) => st.push(&chunk, max_buf),
            _ => false,
        };
        if !ok {
            self.close_conn(id);
            return false;
        }
        self.metrics.sse_events += 1;
        self.step_stream(id, false);
        self.is_stream_open(id)
    }

    pub(crate) fn finish_sse_stream(&mut self, id: u64) {
        if let Some(c) = self.conns.get_mut(&id)
            && let ConnPhase::Streaming(st) = &mut c.phase
        {
            st.finish();
            self.step_stream(id, false);
        }
    }

    pub(crate) fn respond_sse(
        &mut self,
        id: u64,
        status: u16,
        headers: &[(String, String)],
        events: &[sse::SseEvent],
    ) {
        let Some(is_head) = self.start_sse_stream(id, status, headers) else {
            return;
        };
        if !is_head && events.iter().any(|ev| !self.push_sse_event(id, ev)) {
            return;
        }
        self.finish_sse_stream(id);
    }

    pub(crate) fn respond_buffered(
        &mut self,
        id: u64,
        status: u16,
        mut headers: Vec<(String, String)>,
        body: &[u8],
    ) {
        let Some((is_head, ka, leftover)) = self.take_waiting(id) else {
            return;
        };
        let Some(c) = self.conns.get(&id) else { return };
        let ka = ka && !self.draining && !status_forces_close(status);
        append_cors_headers(&mut headers, c.req.cors_origin.as_deref());
        let refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let bytes = build_http_response(
            status,
            &c.request_id,
            &refs,
            body,
            ka,
            is_head,
            self.listeners[c.listener_idx].hsts.as_deref(),
        );
        self.start_response(
            id,
            status,
            bytes,
            ka,
            leftover,
            Instant::now() + Duration::from_secs(2),
        );
    }

    pub(crate) fn respond_status(&mut self, id: u64, status: u16) {
        if self.take_waiting(id).is_some() {
            let cors = self.conns.get(&id).and_then(|c| c.req.cors_origin.clone());
            self.respond_plain_close(id, status, cors.as_deref(), 2);
        }
    }

    pub(crate) fn respond_admin(&mut self, id: u64, status: u16, ct: &str, body: &[u8]) {
        let Some((_, ka, leftover)) = self.take_waiting(id) else {
            return;
        };
        let ka = (ka && !self.draining && !status_forces_close(status)).then_some(leftover);
        self.respond_built(id, status, &[("Content-Type", ct)], body, ka, 2);
    }

    pub(crate) fn respond_mcp_json(&mut self, id: u64, sid: Option<&str>, body: &str) {
        let Some((_, ka, leftover)) = self.take_waiting(id) else {
            return;
        };
        let mut hdrs = vec![("Content-Type", "application/json")];
        if let Some(s) = sid {
            hdrs.push(("Mcp-Session-Id", s));
        }
        self.respond_built(
            id,
            200,
            &hdrs,
            body.as_bytes(),
            (ka && !self.draining).then_some(leftover),
            2,
        );
    }

    fn fail_parse(&mut self, id: u64, status: u16) {
        let cors = self.cors_origin_for(id);
        if let Some(c) = self.conns.get_mut(&id)
            && let ConnPhase::Reading { buf, stage } = &c.phase
            && matches!(stage, ReadStage::Headers { .. })
        {
            if let Some((m, p)) = peek_request_line(buf) {
                (c.req.method, c.req.path) = (Some(m), Some(p));
            }
            if let Some(rid) = peek_raw_request_id(buf) {
                c.request_id = rid;
            }
        }
        self.respond_plain_close(id, status, cors.as_deref(), 1);
    }

    fn step_write(&mut self, id: u64) {
        let Some(c) = self.conns.get_mut(&id) else {
            return;
        };
        let ConnPhase::Writing {
            buf,
            pos,
            keep_alive,
            close_notified,
            leftover,
        } = &mut c.phase
        else {
            return;
        };
        let done = match c.tls.as_mut() {
            Some(t) => tls::advance_tls_write(t, &c.fd, buf, pos, !*keep_alive, close_notified),
            None => try_write_bytes(&c.fd, &buf[*pos..]).map(|n| {
                *pos += n;
                *pos >= buf.len()
            }),
        };
        match done {
            Ok(true) => {
                let (ka, rem) = (*keep_alive, std::mem::take(leftover));
                self.finish_response(id, ka, rem);
            }
            Ok(false) => {}
            Err(()) => self.close_conn(id),
        }
    }

    fn start_response(
        &mut self,
        id: u64,
        status: u16,
        buf: Vec<u8>,
        keep_alive: bool,
        leftover: Vec<u8>,
        dl: Instant,
    ) {
        if let Some(c) = self.conns.get_mut(&id) {
            if !std::mem::replace(&mut c.req.observed, true) {
                let secs = c.req_started_at.elapsed().as_secs_f64();
                self.metrics.duration.observe(secs);
            }
            c.deadline = dl;
            c.phase = ConnPhase::Writing {
                buf,
                pos: 0,
                keep_alive,
                close_notified: false,
                leftover,
            };
            self.log_conn_http(id, "http_request", status);
            self.step_write(id);
        }
    }

    fn finish_response(&mut self, id: u64, ka: bool, leftover: Vec<u8>) {
        if ka && !self.draining {
            let rid = self.logger.fresh_request_id();
            if let Some(c) = self.conns.get_mut(&id) {
                let now = Instant::now();
                (c.effective_ip, c.request_id, c.req_started_at, c.deadline) =
                    (c.peer_ip, rid, now, now + self.deadline);
                c.req = ReqMeta::default();
                c.ready_buffered =
                    !leftover.is_empty() || c.tls.as_mut().is_some_and(tls::has_buffered_plaintext);
                c.phase = ConnPhase::Reading {
                    buf: leftover,
                    stage: ReadStage::default(),
                };
                return;
            }
        }
        self.begin_drain(id);
    }

    fn begin_drain(&mut self, id: u64) {
        let Some(c) = self.conns.get_mut(&id) else {
            return;
        };
        if std::mem::replace(&mut c.counted, false) {
            self.listeners[c.listener_idx].dec_open();
            self.uncounted_open += 1;
        }
        // SAFETY: `c.fd` is a live `OwnedFd` socket descriptor owned by `self.conns`.
        unsafe { libc::shutdown(c.fd.as_raw_fd(), libc::SHUT_WR) };
        if c.drain_socket() {
            c.deadline = Instant::now() + Duration::from_millis(100);
            c.phase = ConnPhase::Draining;
            return;
        }
        self.close_conn(id);
    }

    fn close_conn(&mut self, id: u64) {
        if let Some(c) = self.conns.remove(&id) {
            if c.counted {
                self.listeners[c.listener_idx].dec_open();
            } else {
                self.uncounted_open = self.uncounted_open.saturating_sub(1);
            }
        }
    }

    fn dispatch_mcp(
        &mut self,
        id: u64,
        idx: usize,
        req: &ParsedRequest,
        ka: bool,
        leftover: Vec<u8>,
    ) -> Option<InboundEvent> {
        let ListenerKind::Mcp(ep) = &mut self.listeners[idx].kind else {
            return None;
        };
        match ep.handle_request(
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
                let refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
                self.respond_built(
                    id,
                    status,
                    &refs,
                    &body,
                    (ka && !status_forces_close(status)).then_some(leftover),
                    2,
                );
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
                    .get(&id)
                    .map(|c| (c.request_id.clone(), c.req.traceparent.clone()))?;
                self.set_waiting(id, false, false, ka, leftover);
                Some(InboundEvent::McpCall(InboundMcpCall {
                    conn_id: id,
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
            if self.listeners[idx].open >= self.max_waiting
                && self.uncounted_open >= self.max_waiting.saturating_mul(4).max(64)
            {
                drop(stream);
                continue;
            }
            let fd: OwnedFd = stream.into();
            unblock(&fd);
            let tls = match &self.listeners[idx].tls {
                Some(cfg) => match tls::new_server_conn(cfg) {
                    Some(c) => Some(c),
                    None => continue,
                },
                None => None,
            };
            let id = self.next_conn;
            self.next_conn += 1;
            let peer_ip = normalize_ip(peer_addr.ip());
            let mut conn = Conn {
                listener_idx: idx,
                peer_ip,
                effective_ip: peer_ip,
                fd,
                tls,
                request_id: self.logger.fresh_request_id(),
                req_started_at: now,
                deadline: now + self.deadline,
                counted: true,
                ready_buffered: false,
                requests_handled: 0,
                req: ReqMeta::default(),
                pending_interim: Vec::new(),
                phase: ConnPhase::Reading {
                    buf: Vec::new(),
                    stage: ReadStage::default(),
                },
            };
            if self.listeners[idx].open >= self.max_waiting {
                (conn.counted, conn.req.observed) = (false, true);
                self.uncounted_open += 1;
                let hsts = self.listeners[idx].hsts.as_deref();
                let resp = plain_response_cors(503, &conn.request_id, false, None, hsts);
                let ms = if conn.tls.is_some() { 500 } else { 200 };
                let dl = now + Duration::from_millis(ms).min(self.deadline);
                self.conns.insert(id, conn);
                self.start_response(id, 503, resp, false, Vec::new(), dl);
                continue;
            }
            self.listeners[idx].open += 1;
            self.conns.insert(id, conn);
            if let Some(ev) = self.advance_conn(id, now) {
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
        for id in expired {
            match self.conns.get(&id).map(|c| (&c.phase, c.requests_handled)) {
                Some((ConnPhase::Reading { buf, stage }, n))
                    if n > 0 && buf.is_empty() && matches!(stage, ReadStage::Headers { .. }) =>
                {
                    self.close_conn(id)
                }
                Some((ConnPhase::Reading { .. } | ConnPhase::WaitingActor { .. }, _)) => {
                    let cors = self.cors_origin_for(id);
                    self.respond_plain_close(id, 504, cors.as_deref(), 1);
                }
                Some((
                    ConnPhase::Writing { .. } | ConnPhase::Streaming(_) | ConnPhase::Draining,
                    _,
                )) => self.close_conn(id),
                None => {}
            }
        }
    }

    pub(crate) fn drive(&mut self, pollfds: &[libc::pollfd], now: Instant) -> Vec<InboundEvent> {
        let mut events = Vec::new();
        let n_l = self.listeners.len();
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for (off, id) in ids.into_iter().enumerate() {
            let rev = pollfds.get(n_l + off).map_or(0, |p| p.revents);
            if (rev != 0 || self.conns.get(&id).is_some_and(|c| c.ready_buffered))
                && let Some(ev) = self.advance_conn(id, now)
            {
                events.push(ev);
            }
        }
        for i in 0..n_l {
            if pollfds.get(i).is_some_and(|p| p.revents != 0)
                && self.listeners[i].listener.is_some()
            {
                self.accept_listener(i, now, &mut events);
            }
        }
        self.expire_conns(now);
        events
    }

    fn flush_interim(&mut self, id: u64) -> bool {
        let Some(c) = self.conns.get_mut(&id) else {
            return false;
        };
        flush_interim_bytes(&c.fd, &mut c.pending_interim).is_ok()
    }

    fn advance_conn(&mut self, id: u64, now: Instant) -> Option<InboundEvent> {
        if self
            .conns
            .get(&id)
            .is_some_and(|c| !c.pending_interim.is_empty())
        {
            if !self.flush_interim(id) {
                self.begin_drain(id);
                return None;
            }
            if self
                .conns
                .get(&id)
                .is_some_and(|c| !c.pending_interim.is_empty())
            {
                return None;
            }
        }
        let c = self.conns.get_mut(&id)?;
        c.ready_buffered = false;
        let idx = c.listener_idx;
        let (req, leftover) = match &mut c.phase {
            ConnPhase::Writing { .. } => {
                self.step_write(id);
                return None;
            }
            ConnPhase::Streaming(_) => {
                self.step_stream(id, true);
                return None;
            }
            ConnPhase::Draining => {
                if !c.drain_socket() {
                    self.close_conn(id);
                }
                return None;
            }
            ConnPhase::WaitingActor { .. } => return None,
            ConnPhase::Reading { buf, stage } => {
                let was_empty = buf.is_empty() && matches!(stage, ReadStage::Headers { .. });
                let rem_budget = self.max_line.saturating_sub(stage.wire_consumed());
                let saw_eof = match c.tls.as_mut() {
                    Some(t) => match tls::pump_tls_read(t, &c.fd, buf, rem_budget) {
                        tls::TlsReadStep::Ok { saw_eof } => saw_eof,
                        tls::TlsReadStep::Fatal => {
                            self.begin_drain(id);
                            return None;
                        }
                    },
                    None => read_plain_socket(&c.fd, buf, rem_budget),
                };
                if was_empty && !buf.is_empty() {
                    (c.req_started_at, c.deadline) = (now, now + self.deadline);
                }
                let l = &self.listeners[idx];
                let outcome = advance_http_read(
                    buf,
                    stage,
                    self.max_line,
                    l.max_body_bytes,
                    c.peer_ip,
                    l.trusted_proxies.as_deref(),
                    l.allow_cidrs.as_deref(),
                );
                if !matches!(outcome, ReadOutcome::Ready(_))
                    && let Some(head) = stage.head()
                {
                    c.effective_ip = head.effective_ip;
                    c.req.method = Some(head.method.clone());
                    c.req.path = Some(head.path.clone());
                    if let Some(rid) = extract_request_id(&head.headers) {
                        c.request_id = rid.into();
                    }
                    if let Some(cors) = &l.cors {
                        c.req.cors_origin = cors.match_origin(&head.headers).map(str::to_string);
                    }
                }
                match outcome {
                    ReadOutcome::NeedMore { send_100_continue } => {
                        let mut queued_interim = false;
                        if send_100_continue {
                            const CONTINUE_100: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
                            if let Some(t) = c.tls.as_mut() {
                                if tls::write_tls_interim(t, &c.fd, CONTINUE_100).is_err() {
                                    self.begin_drain(id);
                                    return None;
                                }
                            } else {
                                c.pending_interim.extend_from_slice(CONTINUE_100);
                                queued_interim = true;
                            }
                        }
                        if saw_eof {
                            self.close_conn(id);
                            return None;
                        }
                        if queued_interim && !self.flush_interim(id) {
                            self.begin_drain(id);
                        }
                        return None;
                    }
                    ReadOutcome::BadRequest => {
                        self.fail_parse(id, 400);
                        return None;
                    }
                    ReadOutcome::TooLarge => {
                        self.fail_parse(id, 413);
                        return None;
                    }
                    ReadOutcome::Ready(r) => {
                        let rem = std::mem::take(buf);
                        (*r, rem)
                    }
                }
            }
        };
        self.handle_parsed(id, idx, now, req, leftover)
    }

    fn handle_parsed(
        &mut self,
        id: u64,
        idx: usize,
        now: Instant,
        mut req: ParsedRequest,
        leftover: Vec<u8>,
    ) -> Option<InboundEvent> {
        let c = self.conns.get_mut(&id)?;
        let l = &self.listeners[idx];
        c.effective_ip = req.effective_ip;
        if let Some(rid) = extract_request_id(&req.headers) {
            c.request_id = rid.into();
        }
        let tp = (!matches!(l.kind, ListenerKind::Admin))
            .then(|| extract_traceparent(&req.headers).map(str::to_string))
            .flatten();
        c.req.traceparent = tp.clone();
        let req_id = c.request_id.clone();
        c.requests_handled += 1;
        c.deadline = now + self.deadline;
        (c.req.method, c.req.path) = (Some(req.method.clone()), Some(req.path.clone()));
        self.metrics.requests += 1;
        let ka = req.keep_alive && c.requests_handled < MAX_KEEP_ALIVE_REQS && !self.draining;
        let (hsts, short_dl, is_head) = (
            l.hsts.clone(),
            now + Duration::from_secs(1),
            req.method == "HEAD",
        );
        if req.ip_denied {
            self.metrics.ip_denied += 1;
            self.log_conn_http(id, "ip_denied", 403);
            self.respond_json_err(id, 403, br#"{"error":"ip_denied"}"#, None, None);
            return None;
        }
        let mut cors_orig = None;
        if let Some(cors) = &self.listeners[idx].cors {
            if CorsSpec::is_preflight(&req.method, &req.headers) {
                let (st, k, w) =
                    build_preflight_response(cors, &req.headers, &req_id, ka, hsts.as_deref());
                let rem = if k { leftover } else { Vec::new() };
                self.start_response(id, st, w, k, rem, short_dl);
                return None;
            }
            cors_orig = cors.match_origin(&req.headers).map(str::to_string);
            if let Some(c) = self.conns.get_mut(&id) {
                c.req.cors_origin = cors_orig.clone();
            }
        }
        let co = cors_orig.as_deref();
        let path_only = req.path.split('?').next().unwrap_or(&req.path);
        let ridx = self.listeners[idx].match_route(path_only);
        let target = match &self.listeners[idx].kind {
            ListenerKind::Http { fallback, routes } => {
                ridx.map(|i| (routes[i].to, routes[i].parse)).or(*fallback)
            }
            _ => None,
        };
        if !matches!(target, Some((_, ListenParse::Base64)))
            && std::str::from_utf8(&req.body).is_err()
        {
            self.respond_plain_close(id, 400, co, 1);
            return None;
        }
        if let Some(www) = self.listeners[idx].verify_auth(ridx, &mut req.headers, &req.body) {
            self.metrics.auth_failures += 1;
            let extra = cors_headers(www.as_slice(), co);
            self.respond_built(id, 401, &extra, &[], None, 1);
            return None;
        }
        let is_http = matches!(self.listeners[idx].kind, ListenerKind::Http { .. });
        if is_http && target.is_none() {
            let kal = ka.then_some(leftover);
            self.respond_json_err(id, 404, br#"{"error":"not_found"}"#, co, kal);
            return None;
        }
        if let Some(ra) = self.listeners[idx].check_rate_limit(ridx, req.effective_ip, now) {
            self.metrics.rate_limited += 1;
            self.log_conn_http(id, "rate_limited", 429);
            let wire = rate_limited_response(&req_id, ra, ka, is_head, co, hsts.as_deref());
            self.start_response(id, 429, wire, ka, leftover, short_dl);
            return None;
        }
        if let Some((to, mode)) = target.filter(|_| is_http) {
            return match encode_http_body(mode, &req.body, self.json_depth) {
                Err(st) => {
                    self.respond_plain_close(id, st, co, 1);
                    None
                }
                Ok(body) => {
                    let lname = &self.listeners[idx].name;
                    let env =
                        format_listen_envelope(lname, &req.method, &req.path, &req.headers, &body);
                    self.set_waiting(id, is_head, mode == ListenParse::Json, ka, leftover);
                    Some(InboundEvent::Http(InboundRequest {
                        conn_id: id,
                        to_process: to,
                        envelope: env,
                        traceparent: tp,
                    }))
                }
            };
        }
        match &self.listeners[idx].kind {
            ListenerKind::Http { .. } => unreachable!(),
            ListenerKind::Mcp(_) => self.dispatch_mcp(id, idx, &req, ka, leftover),
            ListenerKind::Admin => {
                let kal = ka.then_some(leftover);
                let route = match path_only {
                    "/healthz" => AdminRoute::Healthz,
                    "/readyz" => AdminRoute::Readyz,
                    "/metrics" => AdminRoute::Metrics,
                    _ => {
                        self.respond_built(id, 404, &[], &[], kal, 1);
                        return None;
                    }
                };
                if req.method != "GET" {
                    self.respond_built(id, 405, &[("Allow", "GET")], &[], kal, 1);
                    return None;
                }
                self.set_waiting(id, false, false, ka, kal.unwrap_or_default());
                Some(InboundEvent::Admin { conn_id: id, route })
            }
        }
    }
}
