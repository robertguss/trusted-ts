//! HTTP/1.1 response serialization, `X-Request-Id` correlation, and socket drain helpers (`contract/boxes.md` §6.7, §7.2, §7.3).

use std::fmt::Write as _;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use super::super::http::{is_header_token, is_header_value};
use super::super::json::{Json, Kind, quoted};
use super::super::peer::read;
use super::cidr::{CidrNet, cidr_list_allows, resolve_client_ip};
use super::cors::append_cors_headers;
use super::http_wire::peek_request_line;
use super::{ConnPhase, ListenHub};

const HISTOGRAM_BOUNDS: [f64; 10] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0];
const HISTOGRAM_LABELS: [&str; 11] = [
    "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "+Inf",
];

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HttpDurationHistogram {
    buckets: [u64; 11],
    sum_secs: f64,
    count: u64,
}

impl HttpDurationHistogram {
    pub(crate) fn observe(&mut self, secs: f64) {
        let d = if secs.is_finite() && secs >= 0.0 {
            secs
        } else {
            0.0
        };
        for (bound, slot) in HISTOGRAM_BOUNDS.iter().zip(self.buckets.iter_mut()) {
            if d <= *bound {
                *slot += 1;
            }
        }
        self.buckets[10] += 1;
        self.sum_secs += d;
        self.count += 1;
    }

    pub(crate) fn write_prometheus(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# TYPE tts_box_http_request_duration_seconds histogram"
        );
        for (le, val) in HISTOGRAM_LABELS.iter().zip(self.buckets.iter()) {
            let _ = writeln!(
                out,
                r#"tts_box_http_request_duration_seconds_bucket{{le="{le}"}} {val}"#
            );
        }
        let _ = writeln!(
            out,
            "tts_box_http_request_duration_seconds_sum {}\ntts_box_http_request_duration_seconds_count {}",
            self.sum_secs, self.count
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HstsSpec {
    pub(crate) max_age_seconds: u64,
    pub(crate) include_sub_domains: bool,
}

impl HstsSpec {
    pub(crate) fn header_value(self) -> String {
        if self.include_sub_domains {
            format!("max-age={}; includeSubDomains", self.max_age_seconds)
        } else {
            format!("max-age={}", self.max_age_seconds)
        }
    }
}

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

pub(super) fn is_valid_request_id(val: &str) -> bool {
    (1..=64).contains(&val.len())
        && val
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

pub(super) fn single_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let mut found: Option<&str> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(name) {
            if found.is_some() {
                return None;
            }
            found = Some(v.as_str());
        }
    }
    found
}

pub(super) fn extract_request_id(headers: &[(String, String)]) -> Option<&str> {
    single_header_ci(headers, "x-request-id").filter(|val| is_valid_request_id(val))
}

pub(crate) fn is_valid_traceparent(val: &str) -> bool {
    let b = val.as_bytes();
    if b.len() != 55 || &b[0..3] != b"00-" || b[35] != b'-' || b[52] != b'-' {
        return false;
    }
    let (trace_id, parent_id, flags) = (&b[3..35], &b[36..52], &b[53..55]);
    let is_lower_hex = |s: &[u8]| s.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    is_lower_hex(trace_id)
        && trace_id.iter().any(|&c| c != b'0')
        && is_lower_hex(parent_id)
        && parent_id.iter().any(|&c| c != b'0')
        && is_lower_hex(flags)
}

pub(super) fn extract_traceparent(headers: &[(String, String)]) -> Option<&str> {
    single_header_ci(headers, "traceparent").filter(|val| is_valid_traceparent(val))
}

fn peek_raw_request_id(buf: &[u8]) -> Option<String> {
    let hdr_pos = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buf[..hdr_pos]).ok()?;
    let mut found: Option<&str> = None;
    for line in head.split("\r\n").skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.eq_ignore_ascii_case("x-request-id") {
            if found.is_some() {
                return None;
            }
            found = Some(v.trim_matches([' ', '\t']));
        }
    }
    found
        .filter(|val| is_valid_request_id(val))
        .map(str::to_string)
}

pub(super) fn build_http_response(
    status: u16,
    request_id: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    keep_alive: bool,
    is_head: bool,
    hsts: Option<&str>,
) -> Vec<u8> {
    let omit_body = is_head || (100..200).contains(&status) || status == 204 || status == 304;
    let content_len = if (100..200).contains(&status) || status == 204 {
        0
    } else {
        body.len()
    };
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let mut out = Vec::with_capacity(192 + body.len());
    out.extend_from_slice(format!("HTTP/1.1 {status} {}\r\n", reason_phrase(status)).as_bytes());
    for &(k, v) in extra_headers {
        if k.eq_ignore_ascii_case("x-request-id")
            || (hsts.is_some() && k.eq_ignore_ascii_case("strict-transport-security"))
        {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(hsts_val) = hsts {
        out.extend_from_slice(b"Strict-Transport-Security: ");
        out.extend_from_slice(hsts_val.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(
        format!(
            "X-Request-Id: {request_id}\r\nContent-Length: {content_len}\r\nConnection: {conn_hdr}\r\n\r\n"
        )
        .as_bytes(),
    );
    if !omit_body {
        out.extend_from_slice(body);
    }
    out
}

pub(super) fn cors_headers<'a>(
    base: &[(&'a str, &'a str)],
    cors_origin: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut out = base.to_vec();
    if let Some(orig) = cors_origin {
        out.extend([("Access-Control-Allow-Origin", orig), ("Vary", "Origin")]);
    }
    out
}

pub(super) fn plain_response_cors(
    status: u16,
    request_id: &str,
    keep_alive: bool,
    cors_origin: Option<&str>,
    hsts: Option<&str>,
) -> Vec<u8> {
    let extra = cors_headers(&[], cors_origin);
    build_http_response(
        status,
        request_id,
        &extra,
        &[],
        keep_alive && !status_forces_close(status),
        false,
        hsts,
    )
}

pub(super) fn rate_limited_response(
    request_id: &str,
    retry_after_secs: u64,
    keep_alive: bool,
    is_head: bool,
    cors_origin: Option<&str>,
    hsts: Option<&str>,
) -> Vec<u8> {
    let retry = retry_after_secs.max(1).to_string();
    let extra = cors_headers(
        &[
            ("Content-Type", "application/json"),
            ("Retry-After", retry.as_str()),
        ],
        cors_origin,
    );
    build_http_response(
        429,
        request_id,
        &extra,
        br#"{"error":"rate_limited"}"#,
        keep_alive,
        is_head,
        hsts,
    )
}

fn is_forbidden_response_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
}

pub(super) fn encode_actor_reply(
    value_raw: &str,
    request_id: &str,
    depth: usize,
    is_head: bool,
    allow_keep_alive: bool,
    cors_origin: Option<&str>,
    hsts: Option<&str>,
) -> (u16, bool, Vec<u8>) {
    let fail = || {
        (
            502,
            false,
            plain_response_cors(502, request_id, false, cors_origin, hsts),
        )
    };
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
    append_cors_headers(&mut headers, cors_origin);

    let keep_alive = allow_keep_alive && !status_forces_close(status);
    let hdr_refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let wire = build_http_response(
        status, request_id, &hdr_refs, body_bytes, keep_alive, is_head, hsts,
    );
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

pub(super) fn try_write_bytes(fd: &OwnedFd, buf: &[u8]) -> Result<usize, ()> {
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

pub(super) fn format_listen_envelope(
    listener_name: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body_json: &str,
) -> String {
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

pub(super) struct WaitingConn {
    pub(super) request_id: String,
    pub(super) is_head: bool,
    pub(super) keep_alive: bool,
    pub(super) leftover: Vec<u8>,
    pub(super) cors_origin: Option<String>,
    pub(super) hsts: Option<String>,
}

fn peek_effective_ip(peer_ip: IpAddr, buf: &[u8], trusted_proxies: Option<&[CidrNet]>) -> IpAddr {
    let Some(proxies) = trusted_proxies else {
        return peer_ip;
    };
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let Ok(head) = std::str::from_utf8(&buf[..end]) else {
        return peer_ip;
    };
    let hdrs: Vec<(String, String)> = head
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| {
            (
                k.trim().to_string(),
                v.trim_matches([' ', '\t']).to_string(),
            )
        })
        .collect();
    resolve_client_ip(peer_ip, &hdrs, Some(proxies))
}

impl ListenHub {
    pub(crate) fn request_counters(&self) -> (u64, u64, u64, u64) {
        (
            self.http_requests_total,
            self.http_auth_failures_total,
            self.http_ip_denied_total,
            self.http_rate_limited_total,
        )
    }

    pub(crate) fn http_duration(&self) -> &HttpDurationHistogram {
        &self.http_duration
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.draining
    }

    pub(super) fn cors_origin_for(&self, conn_id: u64) -> Option<String> {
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

    pub(super) fn log_conn_denial(&mut self, conn_id: u64, rate_limited: bool) {
        let Some(c) = self.conns.get_mut(&conn_id) else {
            return;
        };
        c.logged = true;
        let dur_ms = u64::try_from(c.req_started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (name, m, p, tp) = (
            self.listeners[c.listener_idx].name.as_str(),
            c.method.as_deref().unwrap_or("-"),
            c.path.as_deref().unwrap_or("-"),
            c.traceparent.as_deref(),
        );
        if rate_limited {
            self.logger
                .log_rate_limited(name, m, p, dur_ms, &c.request_id, tp);
        } else {
            self.logger
                .log_ip_denied(name, m, p, dur_ms, &c.request_id, tp);
        }
    }

    #[expect(clippy::too_many_arguments, reason = "internal wire-response helper")]
    pub(super) fn respond_built(
        &mut self,
        conn_id: u64,
        status: u16,
        extra: &[(&str, &str)],
        body: &[u8],
        ka: bool,
        leftover: Vec<u8>,
        deadline: Instant,
    ) {
        let Some(c) = self.conns.get(&conn_id) else {
            return;
        };
        let is_head = c.method.as_deref() == Some("HEAD");
        let hsts = self.listeners[c.listener_idx].hsts.as_deref();
        let wire = build_http_response(status, &c.request_id, extra, body, ka, is_head, hsts);
        self.start_response(conn_id, status, wire, ka, leftover, deadline);
    }

    pub(crate) fn respond_actor(&mut self, conn_id: u64, value_raw: &str, depth: usize) {
        let Some(w) = self.take_waiting(conn_id) else {
            return;
        };
        let (status, ka, bytes) = encode_actor_reply(
            value_raw,
            &w.request_id,
            depth,
            w.is_head,
            w.keep_alive && !self.draining,
            w.cors_origin.as_deref(),
            w.hsts.as_deref(),
        );
        self.start_response(
            conn_id,
            status,
            bytes,
            ka,
            w.leftover,
            Instant::now() + Duration::from_secs(2),
        );
    }

    pub(crate) fn respond_status(&mut self, conn_id: u64, status: u16) {
        if let Some(w) = self.take_waiting(conn_id) {
            self.start_response(
                conn_id,
                status,
                plain_response_cors(
                    status,
                    &w.request_id,
                    false,
                    w.cors_origin.as_deref(),
                    w.hsts.as_deref(),
                ),
                false,
                Vec::new(),
                Instant::now() + Duration::from_secs(2),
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
        let Some(w) = self.take_waiting(conn_id) else {
            return;
        };
        let ka = w.keep_alive && !self.draining && !status_forces_close(status);
        let bytes = build_http_response(
            status,
            &w.request_id,
            &[("Content-Type", content_type)],
            body,
            ka,
            false,
            w.hsts.as_deref(),
        );
        self.start_response(
            conn_id,
            status,
            bytes,
            ka,
            w.leftover,
            Instant::now() + Duration::from_secs(2),
        );
    }

    pub(super) fn fail_parse(&mut self, conn_id: u64, status: u16, now: Instant) {
        let cors_orig = self.cors_origin_for(conn_id);
        let (req_id, hsts) = if let Some(conn) = self.conns.get_mut(&conn_id) {
            if let ConnPhase::Reading { buf } = &conn.phase {
                if let Some((m, p)) = peek_request_line(buf) {
                    conn.method = Some(m);
                    conn.path = Some(p);
                }
                if let Some(id) = peek_raw_request_id(buf) {
                    conn.request_id = id;
                }
            }
            (
                conn.request_id.clone(),
                self.listeners[conn.listener_idx].hsts.clone(),
            )
        } else {
            return;
        };
        self.start_response(
            conn_id,
            status,
            plain_response_cors(
                status,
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

    pub(super) fn take_waiting(&mut self, conn_id: u64) -> Option<WaitingConn> {
        let conn = self.conns.get_mut(&conn_id)?;
        let hsts = self.listeners[conn.listener_idx].hsts.clone();
        match &mut conn.phase {
            ConnPhase::WaitingActor {
                is_head,
                keep_alive,
                leftover,
                ..
            } => Some(WaitingConn {
                request_id: conn.request_id.clone(),
                is_head: *is_head,
                keep_alive: *keep_alive,
                leftover: std::mem::take(leftover),
                cors_origin: conn.cors_origin.clone(),
                hsts,
            }),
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
        write_deadline: Instant,
    ) {
        if let Some(conn) = self.conns.get_mut(&conn_id) {
            if !conn.observed {
                conn.observed = true;
                self.http_duration
                    .observe(conn.req_started_at.elapsed().as_secs_f64());
            }
            if !conn.logged {
                conn.logged = true;
                let dur_ms =
                    u64::try_from(conn.req_started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                self.logger.log_http_request(
                    &self.listeners[conn.listener_idx].name,
                    conn.method.as_deref().unwrap_or("-"),
                    conn.path.as_deref().unwrap_or("-"),
                    status,
                    dur_ms,
                    &conn.request_id,
                    conn.traceparent.as_deref(),
                );
            }
        }
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        if conn.tls.is_some() {
            conn.deadline = write_deadline;
            conn.phase = ConnPhase::Writing {
                buf: bytes,
                pos: 0,
                keep_alive,
                close_notified: false,
                leftover,
            };
            let _ = self.advance_conn(conn_id, Instant::now());
            return;
        }
        match try_write_bytes(&conn.fd, &bytes) {
            Ok(written) if written < bytes.len() => {
                conn.deadline = write_deadline;
                conn.phase = ConnPhase::Writing {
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

    pub(super) fn finish_response(&mut self, conn_id: u64, keep_alive: bool, leftover: Vec<u8>) {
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
                let tls_buf = conn
                    .tls
                    .as_mut()
                    .is_some_and(super::tls::has_buffered_plaintext);
                conn.ready_buffered = !leftover.is_empty() || tls_buf;
                conn.phase = ConnPhase::Reading { buf: leftover };
                return;
            }
        }
        self.begin_drain(conn_id);
    }

    pub(super) fn begin_drain(&mut self, conn_id: u64) {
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
                conn.phase = ConnPhase::Draining;
                return;
            }
        }
        self.close_conn(conn_id);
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
        HttpDurationHistogram, extract_request_id, extract_traceparent, is_valid_request_id,
        is_valid_traceparent,
    };

    #[test]
    fn validates_and_extracts_single_request_id_and_w3c_traceparent() {
        assert!(is_valid_request_id("trace-abc_1.0"));
        assert!(is_valid_request_id(&"A".repeat(64)));
        assert!(!is_valid_request_id(""));
        assert!(!is_valid_request_id(&"A".repeat(65)));
        assert!(!is_valid_request_id("bad space"));
        assert!(!is_valid_request_id("bad/slash"));

        let ok = vec![("x-request-id".to_string(), "req_123.abc-XYZ".to_string())];
        assert_eq!(extract_request_id(&ok), Some("req_123.abc-XYZ"));

        let dup = vec![
            ("x-request-id".to_string(), "one".to_string()),
            ("x-request-id".to_string(), "two".to_string()),
        ];
        assert_eq!(extract_request_id(&dup), None);

        let invalid = vec![("x-request-id".to_string(), "bad$char".to_string())];
        assert_eq!(extract_request_id(&invalid), None);

        let good_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
        assert!(is_valid_traceparent(good_tp));
        for bad_tp in [
            "",
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902B7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0g",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-010",
        ] {
            assert!(!is_valid_traceparent(bad_tp), "expected {bad_tp} invalid");
        }
        assert_eq!(
            extract_traceparent(&[("Traceparent".to_string(), good_tp.to_string())]),
            Some(good_tp)
        );
        assert_eq!(
            extract_traceparent(&[
                ("traceparent".to_string(), good_tp.to_string()),
                ("traceparent".to_string(), good_tp.to_string()),
            ]),
            None
        );

        let mut hist = HttpDurationHistogram::default();
        hist.observe(0.002);
        hist.observe(0.08);
        hist.observe(7.5);
        hist.observe(f64::NAN);
        let mut prom = String::new();
        hist.write_prometheus(&mut prom);
        assert!(prom.contains("# TYPE tts_box_http_request_duration_seconds histogram\n"));
        assert!(prom.contains("tts_box_http_request_duration_seconds_bucket{le=\"0.005\"} 2\n"));
        assert!(prom.contains("tts_box_http_request_duration_seconds_bucket{le=\"0.1\"} 3\n"));
        assert!(prom.contains("tts_box_http_request_duration_seconds_bucket{le=\"5\"} 3\n"));
        assert!(prom.contains("tts_box_http_request_duration_seconds_bucket{le=\"+Inf\"} 4\n"));
        assert!(prom.contains("tts_box_http_request_duration_seconds_count 4\n"));
    }
}
