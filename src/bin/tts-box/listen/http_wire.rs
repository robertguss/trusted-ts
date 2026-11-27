//! HTTP/1.1 request framing (`Content-Length` + `chunked`), `keep-alive` negotiation, and listener poll driving (`contract/boxes.md` §6.7, §7.2, §7.3).

use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use super::super::http::{is_header_token, is_header_value};
use super::super::json::{Json, quoted};
use super::super::manifest::{ListenParse, ListenRoute, RouteOverride};
use super::super::peer::{read, unblock};
use super::auth::InboundAuth;
use super::cidr::{CidrNet, cidr_list_allows, normalize_ip, resolve_client_ip};
use super::cors::{CorsSpec, PreflightOutcome};
use super::http_resp::{
    build_http_response, compact_validated_json, cors_headers, extract_request_id,
    extract_traceparent, format_listen_envelope, plain_response_cors, rate_limited_response,
    try_write_bytes,
};
use super::rate_limit::RateLimiter;
use super::{
    AdminRoute, BoundListener, Conn, ConnPhase, InboundEvent, InboundRequest, ListenHub,
    ListenerKind,
};

pub(super) struct BoundRoute {
    pub(super) prefix: String,
    pub(super) to: usize,
    pub(super) parse: ListenParse,
    pub(super) auth: RouteOverride<InboundAuth>,
    pub(super) rate_limiter: RouteOverride<RateLimiter>,
}

impl BoundRoute {
    pub(super) fn from_spec(r: &ListenRoute, now: Instant) -> Self {
        let rate_limiter = match r.rate_limit {
            RouteOverride::Inherit => RouteOverride::Inherit,
            RouteOverride::Disabled => RouteOverride::Disabled,
            RouteOverride::Override(rl) => RouteOverride::Override(RateLimiter::new(rl, now)),
        };
        Self {
            prefix: r.prefix.clone(),
            to: r.to,
            parse: r.parse,
            auth: r.auth.clone(),
            rate_limiter,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ParsedRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: String,
    pub(super) consumed: usize,
    pub(super) keep_alive: bool,
    pub(super) effective_ip: IpAddr,
    pub(super) ip_denied: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParseOutcome {
    NeedMore,
    BadRequest,
    TooLarge,
    Ready(ParsedRequest),
}

fn client_wants_keep_alive(version: &str, headers: &[(String, String)]) -> bool {
    let mut saw_keep_alive = false;
    for (k, v) in headers {
        if k == "connection" {
            for tok in v.split(',').map(|t| t.trim_matches([' ', '\t'])) {
                if tok.eq_ignore_ascii_case("close") {
                    return false;
                }
                if tok.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    version == "HTTP/1.1" || saw_keep_alive
}

enum ChunkErr {
    BadRequest,
    TooLarge,
}

fn decode_chunked_body(
    buf: &[u8],
    headers_end: usize,
    max_line: usize,
    max_body_bytes: Option<usize>,
) -> Result<Option<(String, usize)>, ChunkErr> {
    let mut cursor = headers_end;
    let mut decoded: Vec<u8> = Vec::new();
    loop {
        let rest = &buf[cursor..];
        let Some(rel_crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return if buf.len() > max_line {
                Err(ChunkErr::TooLarge)
            } else {
                Ok(None)
            };
        };
        if cursor + rel_crlf + 2 > max_line {
            return Err(ChunkErr::TooLarge);
        }
        let Ok(line_str) = std::str::from_utf8(&rest[..rel_crlf]) else {
            return Err(ChunkErr::BadRequest);
        };
        let (size_part, ext_part) = match line_str.split_once(';') {
            Some((s, e)) => (s, Some(e)),
            None => (line_str, None),
        };
        if let Some(ext) = ext_part
            && !is_header_value(ext)
        {
            return Err(ChunkErr::BadRequest);
        }
        let size_hex = size_part.trim_end_matches([' ', '\t']);
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ChunkErr::BadRequest);
        }
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            return Err(ChunkErr::BadRequest);
        };
        cursor += rel_crlf + 2;

        if size == 0 {
            loop {
                let tail = &buf[cursor..];
                let Some(line_end) = tail.windows(2).position(|w| w == b"\r\n") else {
                    return if buf.len() > max_line {
                        Err(ChunkErr::TooLarge)
                    } else {
                        Ok(None)
                    };
                };
                if cursor + line_end + 2 > max_line {
                    return Err(ChunkErr::TooLarge);
                }
                if line_end == 0 {
                    cursor += 2;
                    break;
                }
                let Ok(tline) = std::str::from_utf8(&tail[..line_end]) else {
                    return Err(ChunkErr::BadRequest);
                };
                let Some((tname, tval)) = tline.split_once(':') else {
                    return Err(ChunkErr::BadRequest);
                };
                let tval = tval.trim_matches([' ', '\t']);
                if !is_header_token(tname) || !is_header_value(tval) {
                    return Err(ChunkErr::BadRequest);
                }
                cursor += line_end + 2;
            }
            break;
        }

        let Some(body_len) = decoded.len().checked_add(size) else {
            return Err(ChunkErr::TooLarge);
        };
        if let Some(max_body) = max_body_bytes
            && body_len > max_body
        {
            return Err(ChunkErr::TooLarge);
        }
        let Some(next_decoded) = headers_end.checked_add(body_len) else {
            return Err(ChunkErr::TooLarge);
        };
        if next_decoded > max_line {
            return Err(ChunkErr::TooLarge);
        }
        let Some(chunk_wire_end) = cursor.checked_add(size).and_then(|n| n.checked_add(2)) else {
            return Err(ChunkErr::TooLarge);
        };
        if chunk_wire_end > max_line {
            return Err(ChunkErr::TooLarge);
        }
        if buf.len() < chunk_wire_end {
            return Ok(None);
        }
        if &buf[cursor + size..chunk_wire_end] != b"\r\n" {
            return Err(ChunkErr::BadRequest);
        }
        decoded.extend_from_slice(&buf[cursor..cursor + size]);
        cursor = chunk_wire_end;
    }

    String::from_utf8(decoded)
        .map(|s| Some((s, cursor)))
        .map_err(|_| ChunkErr::BadRequest)
}

fn parse_http_request_for_peer(
    buf: &[u8],
    max_line: usize,
    max_body_bytes: Option<usize>,
    socket_peer: IpAddr,
    trusted_proxies: Option<&[CidrNet]>,
    allow_cidrs: Option<&[CidrNet]>,
) -> ParseOutcome {
    let Some(hdr_pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() > max_line {
            ParseOutcome::TooLarge
        } else {
            ParseOutcome::NeedMore
        };
    };
    let headers_end = hdr_pos + 4;
    if headers_end > max_line {
        return ParseOutcome::TooLarge;
    }
    let Ok(head_str) = std::str::from_utf8(&buf[..hdr_pos]) else {
        return ParseOutcome::BadRequest;
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return ParseOutcome::BadRequest;
    };
    let mut parts = req_line.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ParseOutcome::BadRequest;
    };
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || !path.starts_with('/')
        || path.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return ParseOutcome::BadRequest;
    }

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return ParseOutcome::BadRequest;
        };
        let val = raw_val.trim_matches([' ', '\t']);
        if !is_header_token(raw_name) || !is_header_value(val) {
            return ParseOutcome::BadRequest;
        }
        let lower = raw_name.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            if chunked || content_length.is_some() || !val.eq_ignore_ascii_case("chunked") {
                return ParseOutcome::BadRequest;
            }
            chunked = true;
        } else if lower == "content-length" {
            if chunked || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return ParseOutcome::BadRequest;
            }
            let Ok(parsed_len) = val.parse::<usize>() else {
                return ParseOutcome::BadRequest;
            };
            if content_length.is_some_and(|prev| prev != parsed_len) {
                return ParseOutcome::BadRequest;
            }
            content_length = Some(parsed_len);
        }
        headers.push((lower, val.to_string()));
    }

    let effective_ip = resolve_client_ip(socket_peer, &headers, trusted_proxies);
    let ip_denied = allow_cidrs.is_some_and(|cidrs| !cidr_list_allows(cidrs, effective_ip));
    if ip_denied {
        return ParseOutcome::Ready(ParsedRequest {
            method: method.to_string(),
            path: path.to_string(),
            headers,
            body: String::new(),
            consumed: headers_end,
            keep_alive: false,
            effective_ip,
            ip_denied: true,
        });
    }

    let keep_alive = client_wants_keep_alive(version, &headers);
    if chunked {
        return match decode_chunked_body(buf, headers_end, max_line, max_body_bytes) {
            Ok(Some((body, consumed))) => ParseOutcome::Ready(ParsedRequest {
                method: method.to_string(),
                path: path.to_string(),
                headers,
                body,
                consumed,
                keep_alive,
                effective_ip,
                ip_denied: false,
            }),
            Ok(None) => ParseOutcome::NeedMore,
            Err(ChunkErr::BadRequest) => ParseOutcome::BadRequest,
            Err(ChunkErr::TooLarge) => ParseOutcome::TooLarge,
        };
    }

    let want_body = content_length.unwrap_or(0);
    if max_body_bytes.is_some_and(|max_body| want_body > max_body) {
        return ParseOutcome::TooLarge;
    }
    let Some(total_needed) = headers_end
        .checked_add(want_body)
        .filter(|&n| n <= max_line)
    else {
        return ParseOutcome::TooLarge;
    };
    if buf.len() < total_needed {
        return ParseOutcome::NeedMore;
    }
    let Ok(body) = std::str::from_utf8(&buf[headers_end..total_needed]) else {
        return ParseOutcome::BadRequest;
    };
    ParseOutcome::Ready(ParsedRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body: body.to_string(),
        consumed: total_needed,
        keep_alive,
        effective_ip,
        ip_denied: false,
    })
}

pub(super) fn route_prefix_matches(prefix: &str, path_only: &str) -> bool {
    if prefix == "/" {
        path_only.starts_with('/')
    } else {
        path_only == prefix
            || (path_only.starts_with(prefix)
                && path_only.as_bytes().get(prefix.len()) == Some(&b'/'))
    }
}

pub(super) fn peek_request_line(buf: &[u8]) -> Option<(String, String)> {
    let end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&buf[..end]).ok()?;
    let mut parts = line.split(' ');
    let (m, p) = (parts.next()?, parts.next()?);
    if m.is_empty()
        || p.is_empty()
        || m.bytes().any(|b| b <= b' ' || b >= 0x7f)
        || p.bytes().any(|b| b <= b' ' || b >= 0x7f)
    {
        return None;
    }
    Some((m.to_string(), p.to_string()))
}

const MAX_KEEP_ALIVE_REQS: usize = 100;

impl ListenHub {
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
            if pollfds.get(idx).is_none_or(|pfd| pfd.revents == 0)
                || self.listeners[idx].listener.is_none()
            {
                continue;
            }
            while let Some(Ok((stream, peer_addr))) = self.listeners[idx]
                .listener
                .as_ref()
                .map(std::net::TcpListener::accept)
            {
                let peer_ip = normalize_ip(peer_addr.ip());
                let fd: OwnedFd = stream.into();
                unblock(&fd);
                let tls = match &self.listeners[idx].tls {
                    Some(cfg) => match super::tls::new_server_conn(cfg) {
                        Some(c) => Some(c),
                        None => continue,
                    },
                    None => None,
                };
                let conn_id = self.next_conn;
                self.next_conn += 1;
                let request_id = self.logger.fresh_request_id();
                if self.listeners[idx].open >= self.max_waiting {
                    self.logger.log_http_request(
                        &self.listeners[idx].name,
                        "-",
                        "-",
                        503,
                        0,
                        &request_id,
                        None,
                    );
                    let resp = plain_response_cors(
                        503,
                        &request_id,
                        false,
                        None,
                        self.listeners[idx].hsts.as_deref(),
                    );
                    let phase = if tls.is_some() {
                        ConnPhase::Writing {
                            buf: resp,
                            pos: 0,
                            keep_alive: false,
                            close_notified: false,
                            leftover: Vec::new(),
                        }
                    } else {
                        let written = try_write_bytes(&fd, &resp).unwrap_or(resp.len());
                        if written < resp.len() {
                            ConnPhase::Writing {
                                buf: resp,
                                pos: written,
                                keep_alive: false,
                                close_notified: false,
                                leftover: Vec::new(),
                            }
                        } else {
                            // SAFETY: `fd` is a live accepted socket descriptor owned by `OwnedFd`.
                            unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_WR) };
                            ConnPhase::Draining
                        }
                    };
                    let needs_step = tls.is_some();
                    self.conns.insert(
                        conn_id,
                        Conn {
                            listener_idx: idx,
                            peer_ip,
                            effective_ip: peer_ip,
                            fd,
                            tls,
                            request_id,
                            req_started_at: now,
                            deadline: now + Duration::from_millis(200),
                            counted: false,
                            logged: true,
                            observed: true,
                            ready_buffered: false,
                            requests_handled: 0,
                            method: None,
                            path: None,
                            cors_origin: None,
                            traceparent: None,
                            phase,
                        },
                    );
                    if needs_step {
                        let _ = self.advance_conn(conn_id, now);
                    }
                    continue;
                }
                self.listeners[idx].open += 1;
                self.conns.insert(
                    conn_id,
                    Conn {
                        listener_idx: idx,
                        peer_ip,
                        effective_ip: peer_ip,
                        fd,
                        tls,
                        request_id,
                        req_started_at: now,
                        deadline: now + self.deadline,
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
                    },
                );
                if let Some(ev) = self.advance_conn(conn_id, now) {
                    events.push(ev);
                }
            }
        }
        let expired: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&id, c)| (c.deadline <= now).then_some(id))
            .collect();
        for conn_id in expired {
            match self.conns.get(&conn_id).map(|c| {
                (
                    &c.phase,
                    c.requests_handled,
                    c.request_id.clone(),
                    self.listeners[c.listener_idx].hsts.clone(),
                )
            }) {
                Some((ConnPhase::Reading { buf }, n, _, _)) if n > 0 && buf.is_empty() => {
                    self.close_conn(conn_id)
                }
                Some((
                    ConnPhase::Reading { .. } | ConnPhase::WaitingActor { .. },
                    _,
                    req_id,
                    hsts,
                )) => {
                    let cors_orig = self.cors_origin_for(conn_id);
                    self.start_response(
                        conn_id,
                        504,
                        plain_response_cors(
                            504,
                            &req_id,
                            false,
                            cors_orig.as_deref(),
                            hsts.as_deref(),
                        ),
                        false,
                        Vec::new(),
                        now + Duration::from_secs(1),
                    );
                }
                Some((ConnPhase::Writing { .. } | ConnPhase::Draining, _, _, _)) => {
                    self.close_conn(conn_id)
                }
                None => {}
            }
        }
        events
    }

    pub(super) fn advance_conn(&mut self, conn_id: u64, now: Instant) -> Option<InboundEvent> {
        let conn = self.conns.get_mut(&conn_id)?;
        conn.ready_buffered = false;
        let idx = conn.listener_idx;
        match &mut conn.phase {
            ConnPhase::Writing {
                buf,
                pos,
                keep_alive,
                close_notified,
                leftover,
            } => {
                if let Some(tls_conn) = conn.tls.as_mut() {
                    match super::tls::advance_tls_write(
                        tls_conn,
                        &conn.fd,
                        buf,
                        pos,
                        !*keep_alive,
                        close_notified,
                    ) {
                        Ok(true) => {
                            let (ka, rem) = (*keep_alive, std::mem::take(leftover));
                            self.finish_response(conn_id, ka, rem);
                        }
                        Ok(false) => {}
                        Err(()) => self.close_conn(conn_id),
                    }
                    return None;
                }
                match try_write_bytes(&conn.fd, &buf[*pos..]) {
                    Ok(n) => {
                        *pos += n;
                        if *pos >= buf.len() {
                            let (ka, rem) = (*keep_alive, std::mem::take(leftover));
                            self.finish_response(conn_id, ka, rem);
                        }
                        None
                    }
                    Err(()) => {
                        self.close_conn(conn_id);
                        None
                    }
                }
            }
            ConnPhase::Draining => {
                let mut scratch = [0u8; 4096];
                while let Some(n) = read(&conn.fd, &mut scratch) {
                    if n == 0 {
                        return None;
                    }
                }
                self.close_conn(conn_id);
                None
            }
            ConnPhase::WaitingActor { .. } => None,
            ConnPhase::Reading { buf } => {
                let was_empty = buf.is_empty();
                let saw_eof = if let Some(tls_conn) = conn.tls.as_mut() {
                    match super::tls::pump_tls_read(tls_conn, &conn.fd, buf, self.max_line) {
                        super::tls::TlsReadStep::Ok { saw_eof } => saw_eof,
                        super::tls::TlsReadStep::Fatal => {
                            self.begin_drain(conn_id);
                            return None;
                        }
                    }
                } else {
                    let mut scratch = [0u8; 4096];
                    let mut eof = false;
                    loop {
                        match read(&conn.fd, &mut scratch) {
                            Some(0) => break,
                            Some(n) => {
                                buf.extend_from_slice(&scratch[..n]);
                                if buf.len() > self.max_line {
                                    break;
                                }
                            }
                            None => {
                                eof = true;
                                break;
                            }
                        }
                    }
                    eof
                };
                if was_empty && !buf.is_empty() {
                    conn.req_started_at = now;
                    conn.deadline = now + self.deadline;
                }
                let max_body = self.listeners[idx].max_body_bytes;
                let peer_ip = conn.peer_ip;
                let mut req = match parse_http_request_for_peer(
                    buf,
                    self.max_line,
                    max_body,
                    peer_ip,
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
                        self.fail_parse(conn_id, 400, now);
                        return None;
                    }
                    ParseOutcome::TooLarge => {
                        self.fail_parse(conn_id, 413, now);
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
                    self.log_conn_denial(conn_id, false);
                    self.respond_built(
                        conn_id,
                        403,
                        &[("Content-Type", "application/json")],
                        br#"{"error":"ip_denied"}"#,
                        false,
                        Vec::new(),
                        short_dl,
                    );
                    return None;
                }
                if let Some(cors) = &self.listeners[idx].cors {
                    if CorsSpec::is_preflight(&req.method, &req.headers) {
                        let (status, ka, rem, wire) = match cors.evaluate_preflight(&req.headers) {
                            PreflightOutcome::Allow {
                                origin,
                                methods,
                                headers,
                                max_age,
                            } => {
                                let mut extra = vec![
                                    ("Access-Control-Allow-Origin", origin),
                                    ("Access-Control-Allow-Methods", methods),
                                ];
                                if let Some(h) = headers {
                                    extra.push(("Access-Control-Allow-Headers", h));
                                }
                                if let Some(age) = max_age {
                                    extra.push(("Access-Control-Max-Age", age));
                                }
                                extra.push(("Vary", "Origin"));
                                let w = build_http_response(
                                    204,
                                    &req_id,
                                    &extra,
                                    &[],
                                    allow_ka,
                                    false,
                                    hsts.as_deref(),
                                );
                                (204, allow_ka, leftover, w)
                            }
                            PreflightOutcome::Forbidden => (
                                403,
                                false,
                                Vec::new(),
                                build_http_response(
                                    403,
                                    &req_id,
                                    &[("Vary", "Origin")],
                                    &[],
                                    false,
                                    false,
                                    hsts.as_deref(),
                                ),
                            ),
                        };
                        self.start_response(conn_id, status, wire, ka, rem, short_dl);
                        return None;
                    }
                    let matched = cors.match_origin(&req.headers).map(str::to_string);
                    if let Some(c) = self.conns.get_mut(&conn_id) {
                        c.cors_origin = matched;
                    }
                }
                let cors_origin = self.conns.get(&conn_id).and_then(|c| c.cors_origin.clone());
                let path_only = req.path.split('?').next().unwrap_or(&req.path);
                let route_idx = match &self.listeners[idx].kind {
                    ListenerKind::Http { routes, .. } => routes
                        .iter()
                        .position(|r| route_prefix_matches(&r.prefix, path_only)),
                    ListenerKind::Mcp(_) | ListenerKind::Admin => None,
                };
                let auth_err = {
                    let BoundListener { kind, auth, .. } = &self.listeners[idx];
                    let eff_auth = match (kind, route_idx) {
                        (ListenerKind::Http { routes, .. }, Some(i)) => {
                            routes[i].auth.resolve(auth.as_ref())
                        }
                        _ => auth.as_ref(),
                    };
                    eff_auth.and_then(|a| {
                        if a.verify_request(&req.headers, req.body.as_bytes()) {
                            a.strip_auth_headers(&mut req.headers);
                            None
                        } else {
                            Some(a.www_authenticate())
                        }
                    })
                };
                if let Some(www_auth) = auth_err {
                    self.http_auth_failures_total += 1;
                    let base: &[(&str, &str)] = match &www_auth {
                        Some(pair) => std::slice::from_ref(pair),
                        None => &[],
                    };
                    let extra = cors_headers(base, cors_origin.as_deref());
                    self.respond_built(conn_id, 401, &extra, &[], false, Vec::new(), short_dl);
                    return None;
                }
                let http_target = match &self.listeners[idx].kind {
                    ListenerKind::Http { fallback, routes } => {
                        let Some(target) = route_idx
                            .map(|i| (routes[i].to, routes[i].parse))
                            .or(*fallback)
                        else {
                            let extra = cors_headers(
                                &[("Content-Type", "application/json")],
                                cors_origin.as_deref(),
                            );
                            self.respond_built(
                                conn_id,
                                404,
                                &extra,
                                br#"{"error":"not_found"}"#,
                                allow_ka,
                                leftover,
                                short_dl,
                            );
                            return None;
                        };
                        Some(target)
                    }
                    ListenerKind::Mcp(_) | ListenerKind::Admin => None,
                };
                let rl_err = {
                    let BoundListener {
                        kind, rate_limiter, ..
                    } = &mut self.listeners[idx];
                    let eff_rl = match (kind, route_idx) {
                        (ListenerKind::Http { routes, .. }, Some(i)) => {
                            match &mut routes[i].rate_limiter {
                                RouteOverride::Override(rl) => Some(rl),
                                RouteOverride::Disabled => None,
                                RouteOverride::Inherit => rate_limiter.as_mut(),
                            }
                        }
                        _ => rate_limiter.as_mut(),
                    };
                    eff_rl.and_then(|rl| rl.check_and_take(req.effective_ip, now).err())
                };
                if let Some(retry_after) = rl_err {
                    self.http_rate_limited_total += 1;
                    self.log_conn_denial(conn_id, true);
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
                    let body_res = match parse_mode {
                        ListenParse::Text => Ok(quoted(&req.body)),
                        ListenParse::Json if req.body.is_empty() => Ok("null".to_string()),
                        ListenParse::Json => Json::parse(&req.body, self.json_depth)
                            .map(|p| compact_validated_json(p.raw))
                            .ok_or(400u16),
                    };
                    return match body_res {
                        Err(st) => {
                            self.start_response(
                                conn_id,
                                st,
                                plain_response_cors(
                                    st,
                                    &req_id,
                                    false,
                                    cors_origin.as_deref(),
                                    hsts.as_deref(),
                                ),
                                false,
                                Vec::new(),
                                short_dl,
                            );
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
                            if let Some(c) = self.conns.get_mut(&conn_id) {
                                c.phase = ConnPhase::WaitingActor {
                                    is_head,
                                    parse_json: parse_mode == ListenParse::Json,
                                    keep_alive: allow_ka,
                                    leftover,
                                };
                            }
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
                    ListenerKind::Mcp(_) => self
                        .dispatch_mcp_request(conn_id, idx, &req, &req_id, allow_ka, leftover, now),
                    ListenerKind::Admin => {
                        let route = match path_only {
                            "/healthz" => AdminRoute::Healthz,
                            "/readyz" => AdminRoute::Readyz,
                            "/metrics" => AdminRoute::Metrics,
                            _ => {
                                self.respond_built(
                                    conn_id,
                                    404,
                                    &[],
                                    &[],
                                    allow_ka,
                                    leftover,
                                    short_dl,
                                );
                                return None;
                            }
                        };
                        if req.method != "GET" {
                            self.respond_built(
                                conn_id,
                                405,
                                &[("Allow", "GET")],
                                &[],
                                allow_ka,
                                leftover,
                                short_dl,
                            );
                            return None;
                        }
                        if let Some(c) = self.conns.get_mut(&conn_id) {
                            c.phase = ConnPhase::WaitingActor {
                                is_head: false,
                                parse_json: false,
                                keep_alive: allow_ka,
                                leftover,
                            };
                        }
                        Some(InboundEvent::Admin { conn_id, route })
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::super::cidr::CidrNet;
    use super::super::http_resp::{compact_validated_json, is_body_bad_message};
    use super::{ParseOutcome, ParsedRequest, parse_http_request_for_peer, route_prefix_matches};
    use crate::json::Json;

    fn parse_http_request(
        buf: &[u8],
        max_line: usize,
        max_body_bytes: Option<usize>,
    ) -> ParseOutcome {
        parse_http_request_for_peer(
            buf,
            max_line,
            max_body_bytes,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None,
            None,
        )
    }

    #[test]
    fn chunked_keep_alive_and_json_compaction_work_accurately() {
        let wire = b"POST /items HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: Chunked\r\n\r\n5;ext=1\r\nhello\r\n7 ;b=2\r\n\nworld!\r\n0;done\r\nX-Check: ok\r\n\r\nGET /next HTTP/1.0\r\n\r\n";
        let ok = parse_http_request(wire, 4096, None);
        let first_len = wire.len() - b"GET /next HTTP/1.0\r\n\r\n".len();
        assert_eq!(
            ok,
            ParseOutcome::Ready(ParsedRequest {
                method: "POST".to_string(),
                path: "/items".to_string(),
                headers: vec![
                    ("host".to_string(), "localhost".to_string()),
                    ("transfer-encoding".to_string(), "Chunked".to_string()),
                ],
                body: "hello\nworld!".to_string(),
                consumed: first_len,
                keep_alive: true,
                effective_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                ip_denied: false,
            })
        );
        assert_eq!(
            parse_http_request(wire, 4096, Some(11)),
            ParseOutcome::TooLarge
        );
        assert_eq!(
            parse_http_request(
                b"POST /cl HTTP/1.1\r\nContent-Length: 12\r\n\r\nhello world!",
                4096,
                Some(11)
            ),
            ParseOutcome::TooLarge
        );
        let second = parse_http_request(&wire[first_len..], 4096, None);
        assert_eq!(
            second,
            ParseOutcome::Ready(ParsedRequest {
                method: "GET".to_string(),
                path: "/next".to_string(),
                headers: vec![],
                body: String::new(),
                consumed: b"GET /next HTTP/1.0\r\n\r\n".len(),
                keep_alive: false,
                effective_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                ip_denied: false,
            })
        );

        let close_11 = parse_http_request(
            b"GET /bye HTTP/1.1\r\nConnection: keep-alive, Close\r\n\r\n",
            4096,
            None,
        );
        assert!(matches!(
            close_11,
            ParseOutcome::Ready(ParsedRequest {
                keep_alive: false,
                ..
            })
        ));
        let ka_10 = parse_http_request(
            b"GET /hi HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n",
            4096,
            None,
        );
        assert!(matches!(
            ka_10,
            ParseOutcome::Ready(ParsedRequest {
                keep_alive: true,
                ..
            })
        ));

        for bad in [
            &b"POST /x HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nhi\r\n0\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhiXX0\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nbad-trailer\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n\xff\xfe\r\n0\r\n\r\n"[..],
        ] {
            assert_eq!(parse_http_request(bad, 4096, None), ParseOutcome::BadRequest);
        }

        assert_eq!(
            parse_http_request(
                b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Long: 12345678901234567890\r\n\r\n",
                80,
                None
            ),
            ParseOutcome::TooLarge
        );

        let pretty = "{\n  \"title\": \"Fix  spaces\\nand \\\"quotes\\\" \\\\ ok\",\r\n  \"nums\": [ -0, 1.25e+4, true, false, null ]\n}";
        let parsed = Json::parse(pretty, 16).unwrap();
        assert_eq!(
            compact_validated_json(parsed.raw),
            r#"{"title":"Fix  spaces\nand \"quotes\" \\ ok","nums":[-0,1.25e+4,true,false,null]}"#
        );
        let body_err = Json::parse(r#"{"error":"bad_message","at":["body","title"]}"#, 16).unwrap();
        assert!(is_body_bad_message(&body_err));

        assert!(route_prefix_matches("/", "/"));
        assert!(route_prefix_matches("/", "/anything"));
        assert!(route_prefix_matches("/api", "/api"));
        assert!(route_prefix_matches("/api", "/api/"));
        assert!(route_prefix_matches("/api", "/api/v1"));
        assert!(!route_prefix_matches("/api", "/apiv2"));
        assert!(!route_prefix_matches("/api/v2", "/api"));

        let proxies = [CidrNet::parse("127.0.0.1/32").unwrap()];
        let allow = [CidrNet::parse("203.0.113.0/24").unwrap()];
        let denied_big = b"POST /api HTTP/1.1\r\nX-Forwarded-For: 198.51.100.5\r\nContent-Length: 999\r\n\r\noversized-body";
        match parse_http_request_for_peer(
            denied_big,
            4096,
            Some(4),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some(&proxies),
            Some(&allow),
        ) {
            ParseOutcome::Ready(r) => {
                assert!(r.ip_denied);
                assert_eq!(r.effective_ip, "198.51.100.5".parse::<IpAddr>().unwrap());
                assert!(r.body.is_empty());
            }
            other => panic!("expected header-stage ip_denied Ready, got {other:?}"),
        }
    }
}
