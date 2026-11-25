//! HTTP/1.1 request framing (`Content-Length` + `chunked`), `keep-alive` negotiation, and response serialization (`contract/boxes.md` §6.7, §7.2).

use super::super::http::{is_header_token, is_header_value};
use super::super::json::{Json, Kind};

pub(super) fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    }
}

pub(super) fn status_forces_close(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 413 | 503 | 504)
}

pub(super) fn build_http_response(
    status: u16,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    keep_alive: bool,
    is_head: bool,
) -> Vec<u8> {
    let omit_body = is_head || (100..200).contains(&status) || status == 204 || status == 304;
    let content_len = if (100..200).contains(&status) || status == 204 {
        0
    } else {
        body.len()
    };
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let mut out = Vec::with_capacity(128 + body.len());
    out.extend_from_slice(format!("HTTP/1.1 {status} {}\r\n", reason_phrase(status)).as_bytes());
    for &(k, v) in extra_headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(
        format!("Content-Length: {content_len}\r\nConnection: {conn_hdr}\r\n\r\n").as_bytes(),
    );
    if !omit_body {
        out.extend_from_slice(body);
    }
    out
}

pub(super) fn plain_response(status: u16, keep_alive: bool) -> Vec<u8> {
    build_http_response(
        status,
        &[],
        &[],
        keep_alive && !status_forces_close(status),
        false,
    )
}

fn is_forbidden_response_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
}

pub(super) fn encode_actor_reply(
    value_raw: &str,
    depth: usize,
    is_head: bool,
    allow_keep_alive: bool,
) -> (u16, bool, Vec<u8>) {
    let fail = || (502, false, plain_response(502, false));
    let Some(json) = Json::parse(value_raw, depth) else {
        return fail();
    };
    if !matches!(json.kind, Kind::Object(_)) {
        return fail();
    }
    let allowed = ["status", "headers", "body", "json"];
    if json
        .entries()
        .iter()
        .any(|(k, _)| !allowed.contains(&k.as_str()))
    {
        return fail();
    }
    let Some(status) = json
        .get("status")
        .and_then(Json::whole)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&s| (100..=599).contains(&s))
    else {
        return fail();
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(hdrs) = json.get("headers") {
        let Some(items) = hdrs.items() else {
            return fail();
        };
        for tuple in items {
            let Some([k, v]) = tuple.items() else {
                return fail();
            };
            let (Some(k_str), Some(v_str)) = (k.text(), v.text()) else {
                return fail();
            };
            if !is_header_token(k_str)
                || !is_header_value(v_str)
                || is_forbidden_response_header(k_str)
            {
                return fail();
            }
            headers.push((k_str.to_string(), v_str.to_string()));
        }
    }

    let (body_bytes, add_json_ct): (&[u8], bool) = match (json.get("body"), json.get("json")) {
        (Some(_), Some(_)) => return fail(),
        (Some(b), None) => {
            let Some(text) = b.text() else {
                return fail();
            };
            (text.as_bytes(), false)
        }
        (None, Some(j)) => (j.raw.as_bytes(), true),
        (None, None) => (&[], false),
    };

    if add_json_ct
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("content-type".to_string(), "application/json".to_string()));
    }

    let keep_alive = allow_keep_alive && !status_forces_close(status);
    let hdr_refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let wire = build_http_response(status, &hdr_refs, body_bytes, keep_alive, is_head);
    (status, keep_alive, wire)
}

pub(crate) fn compact_validated_json(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_string = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if !matches!(ch, ' ' | '\t' | '\r' | '\n') {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn is_body_bad_message(json: &Json) -> bool {
    json.get("at")
        .and_then(Json::items)
        .and_then(|items| items.first())
        .and_then(Json::text)
        == Some("body")
}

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

        let Some(next_decoded) = decoded
            .len()
            .checked_add(size)
            .and_then(|n| headers_end.checked_add(n))
        else {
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

pub(super) fn parse_http_request(buf: &[u8], max_line: usize) -> ParseOutcome {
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
        return match decode_chunked_body(buf, headers_end, max_line) {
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

fn try_write_bytes(fd: &std::os::fd::OwnedFd, buf: &[u8]) -> Result<usize, ()> {
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;
    // SAFETY: `fd` is a live `OwnedFd` and `buf` is a valid byte slice of `buf.len()` bytes.
    let n = unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
    if n >= 0 {
        return Ok(n as usize);
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
        Ok(0)
    } else {
        Err(())
    }
}

fn format_listen_envelope(
    listener_name: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body_json: &str,
) -> String {
    use super::super::json::quoted;
    let hdrs_json: Vec<String> = headers
        .iter()
        .map(|(k, v)| format!("[{},{}]", quoted(k), quoted(v)))
        .collect();
    format!(
        r#"{{"from":"listen","listener":{},"method":{},"path":{},"headers":[{}],"body":{body_json}}}"#,
        quoted(listener_name),
        quoted(method),
        quoted(path),
        hdrs_json.join(","),
    )
}

const MAX_KEEP_ALIVE_REQS: usize = 100;

impl super::ListenHub {
    pub(crate) fn drive(
        &mut self,
        pollfds: &[libc::pollfd],
        now: std::time::Instant,
    ) -> Vec<super::InboundEvent> {
        use super::super::peer::unblock;
        use super::{Conn, ConnPhase};
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::time::Duration;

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
            while let Some(Ok((stream, _))) = self.listeners[idx]
                .listener
                .as_ref()
                .map(std::net::TcpListener::accept)
            {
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
                        request_id,
                    );
                    let resp = plain_response(503, false);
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
            match self
                .conns
                .get(&conn_id)
                .map(|c| (&c.phase, c.requests_handled))
            {
                Some((ConnPhase::Reading { buf }, n)) if n > 0 && buf.is_empty() => {
                    self.close_conn(conn_id)
                }
                Some((ConnPhase::Reading { .. } | ConnPhase::WaitingActor { .. }, _)) => {
                    self.start_response(
                        conn_id,
                        504,
                        plain_response(504, false),
                        false,
                        Vec::new(),
                        now + Duration::from_secs(1),
                    );
                }
                Some((ConnPhase::Writing { .. } | ConnPhase::Draining, _)) => {
                    self.close_conn(conn_id)
                }
                None => {}
            }
        }
        events
    }

    pub(crate) fn respond_actor(&mut self, conn_id: u64, value_raw: &str, depth: usize) {
        let Some((is_head, want_ka, leftover)) = self.take_waiting(conn_id) else {
            return;
        };
        let (status, ka, bytes) =
            encode_actor_reply(value_raw, depth, is_head, want_ka && !self.draining);
        self.start_response(
            conn_id,
            status,
            bytes,
            ka,
            leftover,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        );
    }

    pub(crate) fn respond_status(&mut self, conn_id: u64, status: u16) {
        if self.take_waiting(conn_id).is_some() {
            self.start_response(
                conn_id,
                status,
                plain_response(status, false),
                false,
                Vec::new(),
                std::time::Instant::now() + std::time::Duration::from_secs(2),
            );
        }
    }

    pub(crate) fn respond_admin(
        &mut self,
        conn_id: u64,
        status: u16,
        content_type: &str,
        body: &[u8],
    ) {
        let Some((_, want_ka, leftover)) = self.take_waiting(conn_id) else {
            return;
        };
        let ka = want_ka && !self.draining && !status_forces_close(status);
        let bytes = build_http_response(status, &[("Content-Type", content_type)], body, ka, false);
        self.start_response(
            conn_id,
            status,
            bytes,
            ka,
            leftover,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        );
    }

    fn fail_parse(&mut self, conn_id: u64, status: u16, now: std::time::Instant) {
        if let Some(conn) = self.conns.get_mut(&conn_id)
            && let super::ConnPhase::Reading { buf } = &conn.phase
            && let Some((m, p)) = peek_request_line(buf)
        {
            conn.method = Some(m);
            conn.path = Some(p);
        }
        self.start_response(
            conn_id,
            status,
            plain_response(status, false),
            false,
            Vec::new(),
            now + std::time::Duration::from_secs(1),
        );
    }

    pub(super) fn take_waiting(&mut self, conn_id: u64) -> Option<(bool, bool, Vec<u8>)> {
        let conn = self.conns.get_mut(&conn_id)?;
        match &mut conn.phase {
            super::ConnPhase::WaitingActor {
                is_head,
                keep_alive,
                leftover,
            } => Some((*is_head, *keep_alive, std::mem::take(leftover))),
            _ => None,
        }
    }

    pub(super) fn start_response(
        &mut self,
        conn_id: u64,
        status: u16,
        bytes: Vec<u8>,
        keep_alive: bool,
        leftover: Vec<u8>,
        write_deadline: std::time::Instant,
    ) {
        if let Some(conn) = self.conns.get_mut(&conn_id)
            && !conn.logged
        {
            conn.logged = true;
            let dur_ms =
                u64::try_from(conn.req_started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.logger.log_http_request(
                &self.listeners[conn.listener_idx].name,
                conn.method.as_deref().unwrap_or("-"),
                conn.path.as_deref().unwrap_or("-"),
                status,
                dur_ms,
                conn.request_id,
            );
        }
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        if conn.tls.is_some() {
            conn.deadline = write_deadline;
            conn.phase = super::ConnPhase::Writing {
                buf: bytes,
                pos: 0,
                keep_alive,
                close_notified: false,
                leftover,
            };
            let _ = self.advance_conn(conn_id, std::time::Instant::now());
            return;
        }
        match try_write_bytes(&conn.fd, &bytes) {
            Ok(written) if written < bytes.len() => {
                conn.deadline = write_deadline;
                conn.phase = super::ConnPhase::Writing {
                    buf: bytes,
                    pos: written,
                    keep_alive,
                    close_notified: false,
                    leftover,
                };
            }
            Ok(_) => self.finish_response(conn_id, keep_alive, leftover),
            Err(()) => self.close_conn(conn_id),
        }
    }

    fn finish_response(&mut self, conn_id: u64, keep_alive: bool, leftover: Vec<u8>) {
        if keep_alive && !self.draining {
            let next_req_id = self.logger.fresh_request_id();
            if let Some(conn) = self.conns.get_mut(&conn_id) {
                let now = std::time::Instant::now();
                conn.request_id = next_req_id;
                conn.req_started_at = now;
                conn.deadline = now + self.deadline;
                conn.logged = false;
                conn.method = None;
                conn.path = None;
                let tls_buf = conn
                    .tls
                    .as_mut()
                    .is_some_and(super::tls::has_buffered_plaintext);
                conn.ready_buffered = !leftover.is_empty() || tls_buf;
                conn.phase = super::ConnPhase::Reading { buf: leftover };
                return;
            }
        }
        self.begin_drain(conn_id);
    }

    fn begin_drain(&mut self, conn_id: u64) {
        use super::super::peer::read;
        use std::os::fd::AsRawFd;
        use std::time::{Duration, Instant};

        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        if conn.counted {
            conn.counted = false;
            self.listeners[conn.listener_idx].open =
                self.listeners[conn.listener_idx].open.saturating_sub(1);
        }
        // SAFETY: `conn.fd` is a live `OwnedFd` socket descriptor owned by `self.conns`.
        unsafe { libc::shutdown(conn.fd.as_raw_fd(), libc::SHUT_WR) };
        let mut scratch = [0u8; 4096];
        while let Some(n) = read(&conn.fd, &mut scratch) {
            if n == 0 {
                conn.deadline = Instant::now() + Duration::from_millis(100);
                conn.phase = super::ConnPhase::Draining;
                return;
            }
        }
        self.close_conn(conn_id);
    }

    fn advance_conn(
        &mut self,
        conn_id: u64,
        now: std::time::Instant,
    ) -> Option<super::InboundEvent> {
        use super::super::json::quoted;
        use super::super::manifest::ListenParse;
        use super::super::peer::read;
        use super::{ConnPhase, InboundEvent, InboundRequest, ListenerKind};
        use std::time::Duration;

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
                            self.close_conn(conn_id);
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
                let mut req = match parse_http_request(buf, self.max_line) {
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
                conn.requests_handled += 1;
                conn.deadline = now + self.deadline;
                conn.method = Some(req.method.clone());
                conn.path = Some(req.path.clone());
                self.http_requests_total += 1;
                let allow_ka =
                    req.keep_alive && conn.requests_handled < MAX_KEEP_ALIVE_REQS && !self.draining;
                if let Some(auth) = &self.listeners[idx].auth {
                    if !auth.verify_request(&req.headers, req.body.as_bytes()) {
                        self.http_auth_failures_total += 1;
                        let extra: Vec<(&str, &str)> =
                            auth.www_authenticate().into_iter().collect();
                        let wire =
                            build_http_response(401, &extra, &[], false, req.method == "HEAD");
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
                                    plain_response(st, false),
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
                                }))
                            }
                        }
                    }
                    ListenerKind::Mcp(_) => {
                        self.dispatch_mcp_request(conn_id, idx, &req, allow_ka, leftover, now)
                    }
                    ListenerKind::Admin => {
                        let route_path = req.path.split('?').next().unwrap_or(&req.path);
                        let route = match route_path {
                            "/healthz" => super::AdminRoute::Healthz,
                            "/readyz" => super::AdminRoute::Readyz,
                            "/metrics" => super::AdminRoute::Metrics,
                            _ => {
                                let wire = build_http_response(
                                    404,
                                    &[],
                                    &[],
                                    allow_ka,
                                    req.method == "HEAD",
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
                                &[("Allow", "GET")],
                                &[],
                                allow_ka,
                                req.method == "HEAD",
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

    pub(super) fn close_conn(&mut self, conn_id: u64) {
        if let Some(conn) = self.conns.remove(&conn_id)
            && conn.counted
        {
            self.listeners[conn.listener_idx].open =
                self.listeners[conn.listener_idx].open.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ParseOutcome, ParsedRequest, compact_validated_json, is_body_bad_message,
        parse_http_request,
    };
    use crate::json::Json;

    #[test]
    fn chunked_keep_alive_and_json_compaction_work_accurately() {
        let wire = b"POST /items HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: Chunked\r\n\r\n5;ext=1\r\nhello\r\n7 ;b=2\r\n\nworld!\r\n0;done\r\nX-Check: ok\r\n\r\nGET /next HTTP/1.0\r\n\r\n";
        let ok = parse_http_request(wire, 4096);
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
        let second = parse_http_request(&wire[first_len..], 4096);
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
        );
        assert!(matches!(
            close_11,
            ParseOutcome::Ready(ParsedRequest {
                keep_alive: false,
                ..
            })
        ));
        let ka_10 = parse_http_request(b"GET /hi HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n", 4096);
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
            assert_eq!(parse_http_request(bad, 4096), ParseOutcome::BadRequest);
        }

        assert_eq!(
            parse_http_request(
                b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Long: 12345678901234567890\r\n\r\n",
                80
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
