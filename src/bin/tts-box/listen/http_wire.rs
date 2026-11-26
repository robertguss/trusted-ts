//! HTTP/1.1 request framing (`Content-Length` + `chunked`), `keep-alive` negotiation, and listener poll driving (`contract/boxes.md` §6.7, §7.2, §7.3).

use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use super::super::http::{is_header_token, is_header_value};
use super::super::json::{Json, quoted};
use super::super::manifest::ListenParse;
use super::super::peer::{read, unblock};
use super::cidr::{cidr_list_allows, normalize_ip};
use super::cors::{CorsSpec, PreflightOutcome, append_cors_headers};
use super::http_resp::{
    build_http_response, compact_validated_json, extract_request_id, extract_traceparent,
    format_listen_envelope, plain_response_cors, rate_limited_response, try_write_bytes,
};
use super::{AdminRoute, Conn, ConnPhase, InboundEvent, InboundRequest, ListenHub, ListenerKind};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ParsedRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: String,
    pub(super) consumed: usize,
    pub(super) keep_alive: bool,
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

fn decode_chunked_body(
    buf: &[u8],
    headers_end: usize,
    max_line: usize,
    max_body_bytes: Option<usize>,
) -> Result<Option<(String, usize)>, ParseOutcome> {
    let mut cursor = headers_end;
    let mut decoded: Vec<u8> = Vec::new();
    loop {
        let rest = &buf[cursor..];
        let Some(rel_crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return if buf.len() > max_line {
                Err(ParseOutcome::TooLarge)
            } else {
                Ok(None)
            };
        };
        if cursor + rel_crlf + 2 > max_line {
            return Err(ParseOutcome::TooLarge);
        }
        let Ok(line_str) = std::str::from_utf8(&rest[..rel_crlf]) else {
            return Err(ParseOutcome::BadRequest);
        };
        let (size_part, ext_part) = match line_str.split_once(';') {
            Some((s, e)) => (s, Some(e)),
            None => (line_str, None),
        };
        if let Some(ext) = ext_part
            && !is_header_value(ext)
        {
            return Err(ParseOutcome::BadRequest);
        }
        let size_hex = size_part.trim_end_matches([' ', '\t']);
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseOutcome::BadRequest);
        }
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            return Err(ParseOutcome::BadRequest);
        };
        cursor += rel_crlf + 2;

        if size == 0 {
            loop {
                let tail = &buf[cursor..];
                let Some(line_end) = tail.windows(2).position(|w| w == b"\r\n") else {
                    return if buf.len() > max_line {
                        Err(ParseOutcome::TooLarge)
                    } else {
                        Ok(None)
                    };
                };
                if cursor + line_end + 2 > max_line {
                    return Err(ParseOutcome::TooLarge);
                }
                if line_end == 0 {
                    cursor += 2;
                    break;
                }
                let Ok(tline) = std::str::from_utf8(&tail[..line_end]) else {
                    return Err(ParseOutcome::BadRequest);
                };
                let Some((tname, tval)) = tline.split_once(':') else {
                    return Err(ParseOutcome::BadRequest);
                };
                let tval = tval.trim_matches([' ', '\t']);
                if !is_header_token(tname) || !is_header_value(tval) {
                    return Err(ParseOutcome::BadRequest);
                }
                cursor += line_end + 2;
            }
            break;
        }

        let Some(body_len) = decoded.len().checked_add(size) else {
            return Err(ParseOutcome::TooLarge);
        };
        if let Some(max_body) = max_body_bytes
            && body_len > max_body
        {
            return Err(ParseOutcome::TooLarge);
        }
        let Some(next_decoded) = headers_end.checked_add(body_len) else {
            return Err(ParseOutcome::TooLarge);
        };
        if next_decoded > max_line {
            return Err(ParseOutcome::TooLarge);
        }
        let Some(chunk_wire_end) = cursor.checked_add(size).and_then(|n| n.checked_add(2)) else {
            return Err(ParseOutcome::TooLarge);
        };
        if chunk_wire_end > max_line {
            return Err(ParseOutcome::TooLarge);
        }
        if buf.len() < chunk_wire_end {
            return Ok(None);
        }
        if &buf[cursor + size..chunk_wire_end] != b"\r\n" {
            return Err(ParseOutcome::BadRequest);
        }
        decoded.extend_from_slice(&buf[cursor..cursor + size]);
        cursor = chunk_wire_end;
    }

    String::from_utf8(decoded)
        .map(|s| Some((s, cursor)))
        .map_err(|_| ParseOutcome::BadRequest)
}

pub(super) fn parse_http_request(
    buf: &[u8],
    max_line: usize,
    max_body_bytes: Option<usize>,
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
    ) {
        return ParseOutcome::BadRequest;
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return ParseOutcome::BadRequest;
    }
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f) {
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
            if let Some(prev) = content_length
                && prev != parsed_len
            {
                return ParseOutcome::BadRequest;
            }
            content_length = Some(parsed_len);
        }
        headers.push((lower, val.to_string()));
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
            }),
            Ok(None) => ParseOutcome::NeedMore,
            Err(err) => err,
        };
    }

    let want_body = content_length.unwrap_or(0);
    if let Some(max_body) = max_body_bytes
        && want_body > max_body
    {
        return ParseOutcome::TooLarge;
    }
    let Some(total_needed) = headers_end.checked_add(want_body) else {
        return ParseOutcome::TooLarge;
    };
    if total_needed > max_line {
        return ParseOutcome::TooLarge;
    }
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
    })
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
                self.listeners[c.listener_idx].kind,
                ListenerKind::Http {
                    parse: ListenParse::Json,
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
                            fd,
                            tls,
                            request_id,
                            req_started_at: now,
                            deadline: now + Duration::from_millis(200),
                            counted: false,
                            logged: true,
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
                        fd,
                        tls,
                        request_id,
                        req_started_at: now,
                        deadline: now + self.deadline,
                        counted: true,
                        logged: false,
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
                let mut req = match parse_http_request(buf, self.max_line, max_body) {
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
                let peer_ip = conn.peer_ip;
                let allow_ka =
                    req.keep_alive && conn.requests_handled < MAX_KEEP_ALIVE_REQS && !self.draining;
                let hsts = self.listeners[idx].hsts.clone();
                if let Some(ref cidrs) = self.listeners[idx].allow_cidrs
                    && !cidr_list_allows(cidrs, peer_ip)
                {
                    self.http_ip_denied_total += 1;
                    if let Some(c) = self.conns.get_mut(&conn_id) {
                        c.logged = true;
                        let dur_ms = u64::try_from(c.req_started_at.elapsed().as_millis())
                            .unwrap_or(u64::MAX);
                        self.logger.log_ip_denied(
                            &self.listeners[idx].name,
                            &req.method,
                            &req.path,
                            dur_ms,
                            &req_id,
                            c.traceparent.as_deref(),
                        );
                    }
                    let wire = build_http_response(
                        403,
                        &req_id,
                        &[("Content-Type", "application/json")],
                        br#"{"error":"ip_denied"}"#,
                        false,
                        req.method == "HEAD",
                        hsts.as_deref(),
                    );
                    self.start_response(
                        conn_id,
                        403,
                        wire,
                        false,
                        Vec::new(),
                        now + Duration::from_secs(1),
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
                            PreflightOutcome::Forbidden => {
                                let w = build_http_response(
                                    403,
                                    &req_id,
                                    &[("Vary", "Origin")],
                                    &[],
                                    false,
                                    false,
                                    hsts.as_deref(),
                                );
                                (403, false, Vec::new(), w)
                            }
                        };
                        self.start_response(
                            conn_id,
                            status,
                            wire,
                            ka,
                            rem,
                            now + Duration::from_secs(1),
                        );
                        return None;
                    }
                    let matched = cors.match_origin(&req.headers).map(str::to_string);
                    if let Some(c) = self.conns.get_mut(&conn_id) {
                        c.cors_origin = matched;
                    }
                }
                let cors_origin = self.conns.get(&conn_id).and_then(|c| c.cors_origin.clone());
                if let Some(auth) = &self.listeners[idx].auth {
                    if !auth.verify_request(&req.headers, req.body.as_bytes()) {
                        self.http_auth_failures_total += 1;
                        let mut extra: Vec<(String, String)> = auth
                            .www_authenticate()
                            .into_iter()
                            .map(|(k, v)| (k.to_string(), v.to_string()))
                            .collect();
                        append_cors_headers(&mut extra, cors_origin.as_deref());
                        let refs: Vec<(&str, &str)> = extra
                            .iter()
                            .map(|(k, v)| (k.as_str(), v.as_str()))
                            .collect();
                        let wire = build_http_response(
                            401,
                            &req_id,
                            &refs,
                            &[],
                            false,
                            req.method == "HEAD",
                            hsts.as_deref(),
                        );
                        self.start_response(
                            conn_id,
                            401,
                            wire,
                            false,
                            Vec::new(),
                            now + Duration::from_secs(1),
                        );
                        return None;
                    }
                    auth.strip_auth_headers(&mut req.headers);
                }
                if let Some(limiter) = self.listeners[idx].rate_limiter.as_mut()
                    && let Err(retry_after) = limiter.check_and_take(peer_ip, now)
                {
                    self.http_rate_limited_total += 1;
                    if let Some(c) = self.conns.get_mut(&conn_id) {
                        c.logged = true;
                        let dur_ms = u64::try_from(c.req_started_at.elapsed().as_millis())
                            .unwrap_or(u64::MAX);
                        self.logger.log_rate_limited(
                            &self.listeners[idx].name,
                            &req.method,
                            &req.path,
                            dur_ms,
                            &req_id,
                            c.traceparent.as_deref(),
                        );
                    }
                    let wire = rate_limited_response(
                        &req_id,
                        retry_after,
                        allow_ka,
                        req.method == "HEAD",
                        cors_origin.as_deref(),
                        hsts.as_deref(),
                    );
                    self.start_response(
                        conn_id,
                        429,
                        wire,
                        allow_ka,
                        leftover,
                        now + Duration::from_secs(1),
                    );
                    return None;
                }
                match &self.listeners[idx].kind {
                    ListenerKind::Http { to_process, parse } => {
                        let (to, parse_mode) = (*to_process, *parse);
                        let body_res = match parse_mode {
                            ListenParse::Text => Ok(quoted(&req.body)),
                            ListenParse::Json if req.body.is_empty() => Ok("null".to_string()),
                            ListenParse::Json => Json::parse(&req.body, self.json_depth)
                                .map(|p| compact_validated_json(p.raw))
                                .ok_or(400u16),
                        };
                        match body_res {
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
                                    now + Duration::from_secs(1),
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
                                        is_head: req.method == "HEAD",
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
                        }
                    }
                    ListenerKind::Mcp(_) => self
                        .dispatch_mcp_request(conn_id, idx, &req, &req_id, allow_ka, leftover, now),
                    ListenerKind::Admin => {
                        let route_path = req.path.split('?').next().unwrap_or(&req.path);
                        let route = match route_path {
                            "/healthz" => AdminRoute::Healthz,
                            "/readyz" => AdminRoute::Readyz,
                            "/metrics" => AdminRoute::Metrics,
                            _ => {
                                let wire = build_http_response(
                                    404,
                                    &req_id,
                                    &[],
                                    &[],
                                    allow_ka,
                                    req.method == "HEAD",
                                    hsts.as_deref(),
                                );
                                self.start_response(
                                    conn_id,
                                    404,
                                    wire,
                                    allow_ka,
                                    leftover,
                                    now + Duration::from_secs(1),
                                );
                                return None;
                            }
                        };
                        if req.method != "GET" {
                            let wire = build_http_response(
                                405,
                                &req_id,
                                &[("Allow", "GET")],
                                &[],
                                allow_ka,
                                req.method == "HEAD",
                                hsts.as_deref(),
                            );
                            self.start_response(
                                conn_id,
                                405,
                                wire,
                                allow_ka,
                                leftover,
                                now + Duration::from_secs(1),
                            );
                            return None;
                        }
                        if let Some(c) = self.conns.get_mut(&conn_id) {
                            c.phase = ConnPhase::WaitingActor {
                                is_head: false,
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
    use super::super::http_resp::{compact_validated_json, is_body_bad_message};
    use super::{ParseOutcome, ParsedRequest, parse_http_request};
    use crate::json::Json;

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
    }
}
