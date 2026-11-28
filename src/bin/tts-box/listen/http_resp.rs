//! HTTP/1.1 listener spec types, response serialization, `X-Request-Id` correlation, and histogram helpers (`contract/boxes.md` §5, §6.7, §7.2, §7.3).

use std::fmt::Write as _;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use super::super::json::{Json, Kind, quoted};
use super::super::net::http_util::{is_header_token, is_header_value, single_header_ci};
use super::super::net::tls_load::LoadedTls;
use super::auth::{InboundAuth, decode_base64_strict, encode_base64};
use super::cidr::{CidrNet, resolve_client_ip};
use super::cors::{CorsSpec, PreflightOutcome, append_cors_headers};
use super::rate_limit::{RateLimitSpec, RateLimiter};

pub(crate) struct ListenHubConfig<'a> {
    pub(crate) listeners: &'a [Listener],
    pub(crate) max_waiting: usize,
    pub(crate) max_line: usize,
    pub(crate) json_depth: usize,
    pub(crate) deadline: Duration,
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ListenParse {
    Text,
    Json,
    Base64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteOverride<T> {
    Inherit,
    Disabled,
    Override(T),
}

impl<T> RouteOverride<T> {
    pub(crate) fn resolve<'a>(&'a self, inherited: Option<&'a T>) -> Option<&'a T> {
        match self {
            Self::Override(v) => Some(v),
            Self::Disabled => None,
            Self::Inherit => inherited,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ListenRoute {
    pub(crate) prefix: String,
    pub(crate) to: usize,
    pub(crate) parse: ListenParse,
    pub(crate) auth: RouteOverride<InboundAuth>,
    pub(crate) rate_limit: RouteOverride<RateLimitSpec>,
}

pub(crate) enum ListenTarget {
    Http {
        fallback: Option<(usize, ListenParse)>,
        routes: Vec<ListenRoute>,
    },
    Mcp {
        path: String,
        allowed_origins: Vec<String>,
    },
    Admin,
}

pub struct Listener {
    pub name: String,
    pub bind: SocketAddr,
    pub(crate) target: ListenTarget,
    pub(crate) auth: Option<InboundAuth>,
    pub(crate) tls: Option<LoadedTls>,
    pub(crate) hsts: Option<HstsSpec>,
    pub(crate) allow_cidrs: Option<Vec<CidrNet>>,
    pub(crate) trusted_proxies: Option<Vec<CidrNet>>,
    pub(crate) cors: Option<CorsSpec>,
    pub(crate) rate_limit: Option<RateLimitSpec>,
    pub(crate) max_body_bytes: Option<usize>,
}

impl Listener {
    pub(crate) fn auth_entries(&self) -> impl Iterator<Item = &InboundAuth> {
        let routes = match &self.target {
            ListenTarget::Http { routes, .. } => routes.as_slice(),
            ListenTarget::Mcp { .. } | ListenTarget::Admin => &[],
        };
        self.auth
            .iter()
            .chain(routes.iter().filter_map(|r| r.auth.resolve(None)))
    }
}

pub(crate) type ListenerNetPolicy = (Option<Vec<CidrNet>>, Option<Vec<CidrNet>>);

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

pub(super) fn peek_raw_request_id(buf: &[u8]) -> Option<String> {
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

pub(super) fn peek_effective_ip(
    peer_ip: IpAddr,
    buf: &[u8],
    trusted_proxies: Option<&[CidrNet]>,
) -> IpAddr {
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

type ParsedActorReply = (u16, Vec<(String, String)>, Vec<u8>);

fn parse_actor_reply(value_raw: &str, depth: usize) -> Option<ParsedActorReply> {
    let json = Json::parse(value_raw, depth)?;
    if !matches!(json.kind, Kind::Object(_))
        || json.entries().iter().any(|(k, _)| {
            !["status", "headers", "body", "json", "bodyBase64"].contains(&k.as_str())
        })
    {
        return None;
    }
    let status = json
        .get("status")
        .and_then(Json::whole)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&s| (100..=599).contains(&s))?;

    let mut headers = Vec::new();
    if let Some(hdrs) = json.get("headers") {
        for tuple in hdrs.items()? {
            let [k, v] = tuple.items()? else { return None };
            let (k_str, v_str) = (k.text()?, v.text()?);
            if !is_header_token(k_str)
                || !is_header_value(v_str)
                || is_forbidden_response_header(k_str)
            {
                return None;
            }
            headers.push((k_str.to_string(), v_str.to_string()));
        }
    }

    let (body_bytes, add_json_ct) =
        match (json.get("body"), json.get("json"), json.get("bodyBase64")) {
            (Some(b), None, None) => (b.text()?.as_bytes().to_vec(), false),
            (None, Some(j), None) => (j.raw.as_bytes().to_vec(), true),
            (None, None, Some(b64)) => (decode_base64_strict(b64.text()?)?, false),
            (None, None, None) => (Vec::new(), false),
            _ => return None,
        };
    if add_json_ct
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("content-type".to_string(), "application/json".to_string()));
    }
    Some((status, headers, body_bytes))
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
    let Some((status, mut headers, body_bytes)) = parse_actor_reply(value_raw, depth) else {
        return (
            502,
            false,
            plain_response_cors(502, request_id, false, cors_origin, hsts),
        );
    };
    append_cors_headers(&mut headers, cors_origin);
    let keep_alive = allow_keep_alive && !status_forces_close(status);
    let hdr_refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let wire = build_http_response(
        status,
        request_id,
        &hdr_refs,
        &body_bytes,
        keep_alive,
        is_head,
        hsts,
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

pub(super) fn build_preflight_response(
    cors: &CorsSpec,
    headers: &[(String, String)],
    req_id: &str,
    allow_ka: bool,
    hsts: Option<&str>,
) -> (u16, bool, Vec<u8>) {
    match cors.evaluate_preflight(headers) {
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
            let w = build_http_response(204, req_id, &extra, &[], allow_ka, false, hsts);
            (204, allow_ka, w)
        }
        PreflightOutcome::Forbidden => (
            403,
            false,
            build_http_response(403, req_id, &[("Vary", "Origin")], &[], false, false, hsts),
        ),
    }
}

pub(super) fn encode_http_body(
    parse_mode: ListenParse,
    body: &[u8],
    json_depth: usize,
) -> Result<String, u16> {
    match parse_mode {
        ListenParse::Base64 => Ok(quoted(&encode_base64(body))),
        ListenParse::Text => std::str::from_utf8(body).map(quoted).map_err(|_| 400u16),
        ListenParse::Json if body.is_empty() => Ok("null".to_string()),
        ListenParse::Json => std::str::from_utf8(body)
            .ok()
            .and_then(|s| Json::parse(s, json_depth))
            .map(|p| compact_validated_json(p.raw))
            .ok_or(400u16),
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

#[cfg(test)]
mod tests {
    use super::{
        HttpDurationHistogram, ListenParse, build_http_response, encode_http_body,
        extract_request_id, extract_traceparent, is_valid_request_id, is_valid_traceparent,
        parse_actor_reply,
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

        // Binary HTTP parse:base64, bodyBase64, mutual exclusion, and repeated Set-Cookie headers
        let png = [0x89u8, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe];
        assert_eq!(
            encode_http_body(ListenParse::Base64, &png, 16),
            Ok("\"iVBORwD//g==\"".to_string())
        );
        assert_eq!(encode_http_body(ListenParse::Text, &png, 16), Err(400));
        assert_eq!(
            encode_http_body(ListenParse::Json, b"", 16),
            Ok("null".to_string())
        );
        assert_eq!(encode_http_body(ListenParse::Json, &png, 16), Err(400));

        let (st, hdrs, body) = parse_actor_reply(
            r#"{"status":200,"headers":[["set-cookie","a=1"],["set-cookie","b=2"]],"bodyBase64":"iVBORwD//g=="}"#,
            16,
        )
        .unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, png);
        assert_eq!(hdrs.len(), 2);
        let refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let wire = String::from_utf8_lossy(&build_http_response(
            st, "req-1", &refs, &body, true, false, None,
        ))
        .into_owned();
        assert!(wire.contains("set-cookie: a=1\r\nset-cookie: b=2\r\n"));

        for bad_reply in [
            r#"{"status":200,"bodyBase64":"!!!bad!!!"}"#,
            r#"{"status":200,"body":"hi","bodyBase64":"aGk="}"#,
            r#"{"status":200,"json":1,"bodyBase64":"aGk="}"#,
            r#"{"status":200,"bodyBase64":123}"#,
        ] {
            assert!(
                parse_actor_reply(bad_reply, 16).is_none(),
                "expected refusal for {bad_reply}"
            );
        }
    }
}
