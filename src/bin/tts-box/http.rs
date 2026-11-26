//! Host-brokered HTTP client with edge secret injection and post-DNS IP blocking (`contract/boxes.md` §6.5).

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;

use super::http_cb::CircuitBreakerSpec;
use super::http_pool::{HttpPool, KeepAliveSpec, PooledStream};
use super::listen::tls::LoadedOutboundTls;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RetrySpec {
    pub(crate) max_attempts: u8,
    pub(crate) initial_backoff_ms: u64,
    pub(crate) max_backoff_ms: u64,
    pub(crate) statuses: [u16; 6],
    pub(crate) statuses_len: u8,
}

impl RetrySpec {
    pub(crate) fn contains_status(&self, status: u16) -> bool {
        self.statuses[..usize::from(self.statuses_len)].contains(&status)
    }

    pub(crate) fn backoff_for_attempt(&self, attempt: u8) -> Duration {
        let shift = u32::from(attempt.saturating_sub(1));
        let mult = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let ms = self
            .initial_backoff_ms
            .saturating_mul(mult)
            .min(self.max_backoff_ms);
        Duration::from_millis(ms)
    }
}

pub struct HttpOrigin {
    pub name: String,
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub allow_private: bool,
    pub timeout: Option<Duration>,
    pub(crate) keep_alive: Option<KeepAliveSpec>,
    pub(crate) retry: Option<RetrySpec>,
    pub(crate) circuit_breaker: Option<CircuitBreakerSpec>,
    pub(crate) tls: Option<LoadedOutboundTls>,
    pub secret_headers: Vec<(String, String)>,
    pub secret_envs: Vec<String>,
    #[allow(dead_code)]
    pub allow_labels: Vec<String>,
}

pub struct HttpSpec {
    pub(crate) origin_idx: usize,
    pub(crate) tls_gen: u64,
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub allow_private: bool,
    pub(crate) keep_alive: Option<KeepAliveSpec>,
    pub(crate) retry: Option<RetrySpec>,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub secret_headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub default_json_ct: bool,
    pub deadline: Instant,
    pub max_body: usize,
}

pub type HeaderPairs = Vec<(String, String)>;

pub enum HttpResult {
    Ok {
        status: u16,
        headers: HeaderPairs,
        body: String,
    },
    Err(&'static str),
}

pub(crate) struct HttpOutcome {
    pub(crate) result: HttpResult,
    pub(crate) pool_reuses: u64,
    pub(crate) retries: u64,
}

const RESERVED_HEADERS: [&str; 4] = ["host", "content-length", "transfer-encoding", "connection"];

pub fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub fn is_header_value(value: &str) -> bool {
    !value.bytes().any(|b| (b < b' ' && b != b'\t') || b == 0x7f)
}

pub fn is_reserved_header(name: &str) -> bool {
    RESERVED_HEADERS
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

pub fn parse_origin_url(
    origin: &str,
    allow_private: bool,
) -> Result<(bool, String, u16, String), String> {
    let (https, rest) = if let Some(rest) = origin.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        if !allow_private {
            return Err("http:// origin requires allowPrivate: true".to_string());
        }
        (false, rest)
    } else {
        return Err("origin must start with https:// (or http:// with allowPrivate)".to_string());
    };
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || matches!(b, b'?' | b'#' | b'@' | b'\\' | b'/'))
    {
        return Err(format!("invalid origin URL {origin}"));
    }
    let default_port = if https { 443 } else { 80 };
    let (bare_host, bracketed_host, port) = if let Some(v6_rest) = rest.strip_prefix('[') {
        let Some((v6_str, after)) = v6_rest.split_once(']') else {
            return Err(format!("invalid IPv6 host in origin {origin}"));
        };
        if v6_str.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 address in origin {origin}"));
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str).ok_or_else(|| format!("invalid port in origin {origin}"))?
        } else {
            return Err(format!("invalid authority in origin {origin}"));
        };
        (v6_str.to_string(), format!("[{v6_str}]"), port)
    } else if let Some((h, port_str)) = rest.rsplit_once(':') {
        let port =
            parse_port(port_str).ok_or_else(|| format!("invalid port in origin {origin}"))?;
        if h.is_empty() || h.contains(':') || h.contains('[') || h.contains(']') {
            return Err(format!("invalid host in origin {origin}"));
        }
        (h.to_string(), h.to_string(), port)
    } else {
        if rest.contains('[') || rest.contains(']') {
            return Err(format!("invalid host in origin {origin}"));
        }
        (rest.to_string(), rest.to_string(), default_port)
    };
    if bare_host.contains('*') || ServerName::try_from(bare_host.clone()).is_err() {
        return Err(format!("invalid host name in origin {origin}"));
    }
    let host_header = if port == default_port {
        bracketed_host
    } else {
        format!("{bracketed_host}:{port}")
    };
    Ok((https, bare_host, port, host_header))
}

fn parse_port(text: &str) -> Option<u16> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse::<u16>().ok())
        .flatten()
        .filter(|p| *p > 0)
}

pub fn valid_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    if path.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'#')
        || path.chars().any(char::is_whitespace)
    {
        return false;
    }
    let route = path.split('?').next().unwrap_or(path);
    !route[1..].split('/').any(|seg| seg == "." || seg == "..")
}

fn blocked_v4(ip: Ipv4Addr, allow_private: bool) -> bool {
    let [a, b, c, _] = ip.octets();
    let always = a == 0 || (a == 169 && b == 254) || a >= 224;
    if always {
        return true;
    }
    if !allow_private {
        let private_or_local = a == 127
            || a == 10
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 100 && (64..=127).contains(&b))
            || (a == 192 && b == 0 && c == 0)
            || (a == 198 && (b == 18 || b == 19));
        if private_or_local {
            return true;
        }
    }
    false
}

pub fn is_blocked_ip(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4, allow_private),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return blocked_v4(v4, allow_private);
            }
            let segs = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 embedding IPv4
            if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
                return blocked_v4(v4, allow_private);
            }
            // Deprecated IPv4-compatible ::a.b.c.d
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
                return true;
            }
            let always = v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80
                || segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            if always {
                return true;
            }
            if !allow_private && (v6.is_loopback() || (segs[0] & 0xfe00) == 0xfc00) {
                return true;
            }
            false
        }
    }
}

pub fn check_resolved_ips(addrs: &[SocketAddr], allow_private: bool) -> Option<&[SocketAddr]> {
    if addrs.is_empty()
        || addrs
            .iter()
            .any(|addr| is_blocked_ip(addr.ip(), allow_private))
    {
        return None;
    }
    Some(addrs)
}

pub(crate) fn load_default_roots() -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty()
        && let Some(err) = loaded.errors.first()
    {
        return Err(format!("TLS root certificates: {err}"));
    }
    Ok(roots)
}

pub fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let roots = load_default_roots()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| err.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let left = deadline.checked_duration_since(Instant::now())?;
    (!left.is_zero()).then_some(left)
}

fn classify_io(error: &io::Error, deadline: Instant) -> &'static str {
    if Instant::now() >= deadline
        || matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        )
    {
        "timeout"
    } else {
        "network_error"
    }
}

fn build_request_wire(spec: &HttpSpec) -> Vec<u8> {
    let mut wire = Vec::with_capacity(256 + spec.body.as_ref().map_or(0, Vec::len));
    let conn_hdr = if spec.keep_alive.is_some() {
        "keep-alive"
    } else {
        "close"
    };
    let _ = write!(
        wire,
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: {conn_hdr}\r\n",
        spec.method, spec.path, spec.host_header
    );
    let has_header = |target: &str| {
        spec.headers
            .iter()
            .chain(spec.secret_headers.iter())
            .any(|(k, _)| k.eq_ignore_ascii_case(target))
    };
    if !has_header("accept-encoding") {
        wire.extend_from_slice(b"Accept-Encoding: identity\r\n");
    }
    if spec.default_json_ct && !has_header("content-type") {
        wire.extend_from_slice(b"Content-Type: application/json\r\n");
    }
    for (k, v) in &spec.headers {
        let _ = write!(wire, "{k}: {v}\r\n");
    }
    for (k, v) in &spec.secret_headers {
        let _ = write!(wire, "{k}: {v}\r\n");
    }
    if let Some(body) = &spec.body {
        let _ = write!(wire, "Content-Length: {}\r\n", body.len());
    } else if matches!(spec.method.as_str(), "POST" | "PUT" | "PATCH") {
        wire.extend_from_slice(b"Content-Length: 0\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    if let Some(body) = &spec.body {
        wire.extend_from_slice(body);
    }
    wire
}

enum ExchangeErr {
    PreStatus(&'static str),
    AfterStart(&'static str),
}

struct ExchangeOk {
    status: u16,
    headers: HeaderPairs,
    body: String,
    can_pool: bool,
}

fn response_allows_reuse(
    version: &str,
    headers: &[(String, String)],
    explicit_framing: bool,
    leftover_empty: bool,
) -> bool {
    if !explicit_framing || !leftover_empty {
        return false;
    }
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
    version == "HTTP/1.1" || (version == "HTTP/1.0" && saw_keep_alive)
}

fn is_idempotent_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "PUT" | "DELETE")
}

struct Reader<'r> {
    stream: &'r mut dyn Read,
    buf: Vec<u8>,
    deadline: Instant,
}

impl Reader<'_> {
    fn fill_until_initial(&mut self, needle: &[u8], cap: usize) -> Result<usize, ExchangeErr> {
        let mut scratch = [0u8; 4096];
        loop {
            if let Some(pos) = self.buf.windows(needle.len()).position(|w| w == needle) {
                return Ok(pos);
            }
            if self.buf.len() >= cap {
                return Err(ExchangeErr::AfterStart("too_large"));
            }
            let was_empty = self.buf.is_empty();
            let mk_err = |code| {
                if was_empty {
                    ExchangeErr::PreStatus(code)
                } else {
                    ExchangeErr::AfterStart(code)
                }
            };
            let n = self
                .stream
                .read(&mut scratch)
                .map_err(|e| mk_err(classify_io(&e, self.deadline)))?;
            if n == 0 {
                return Err(mk_err("network_error"));
            }
            self.buf.extend_from_slice(&scratch[..n]);
        }
    }

    fn fill_until(&mut self, needle: &[u8], cap: usize) -> Result<usize, &'static str> {
        self.fill_until_initial(needle, cap)
            .map_err(|(ExchangeErr::PreStatus(c) | ExchangeErr::AfterStart(c))| c)
    }

    fn read_exact_capped(&mut self, needed: usize, cap: usize) -> Result<Vec<u8>, &'static str> {
        if needed > cap {
            return Err("too_large");
        }
        let mut scratch = [0u8; 8192];
        while self.buf.len() < needed {
            let n = self
                .stream
                .read(&mut scratch)
                .map_err(|e| classify_io(&e, self.deadline))?;
            if n == 0 {
                return Err("network_error");
            }
            self.buf.extend_from_slice(&scratch[..n]);
        }
        Ok(self.buf.drain(..needed).collect())
    }

    fn read_to_eof_capped(&mut self, cap: usize) -> Result<Vec<u8>, &'static str> {
        if self.buf.len() > cap {
            return Err("too_large");
        }
        let mut scratch = [0u8; 8192];
        loop {
            let n = self
                .stream
                .read(&mut scratch)
                .map_err(|e| classify_io(&e, self.deadline))?;
            if n == 0 {
                return Ok(std::mem::take(&mut self.buf));
            }
            if self.buf.len() + n > cap {
                return Err("too_large");
            }
            self.buf.extend_from_slice(&scratch[..n]);
        }
    }

    fn read_chunked(&mut self, cap: usize) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();
        loop {
            let line_end = self.fill_until(b"\r\n", 4096)?;
            let line_bytes: Vec<u8> = self.buf.drain(..line_end + 2).collect();
            let line = std::str::from_utf8(&line_bytes[..line_end]).map_err(|_| "network_error")?;
            let size_hex = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16).map_err(|_| "network_error")?;
            if size == 0 {
                let mut trailer_bytes = 0usize;
                loop {
                    let trailer_end = self.fill_until(b"\r\n", 16384)?;
                    trailer_bytes = trailer_bytes.saturating_add(trailer_end + 2);
                    if trailer_bytes > 16384 {
                        return Err("too_large");
                    }
                    self.buf.drain(..trailer_end + 2);
                    if trailer_end == 0 {
                        return Ok(out);
                    }
                }
            }
            if out.len().saturating_add(size) > cap {
                return Err("too_large");
            }
            let chunk_and_crlf = self.read_exact_capped(size + 2, cap + 2)?;
            if &chunk_and_crlf[size..] != b"\r\n" {
                return Err("network_error");
            }
            out.extend_from_slice(&chunk_and_crlf[..size]);
        }
    }
}

fn exchange(
    stream: &mut (impl Read + Write),
    spec: &HttpSpec,
    wire: &[u8],
) -> Result<ExchangeOk, ExchangeErr> {
    stream
        .write_all(wire)
        .and_then(|()| stream.flush())
        .map_err(|e| ExchangeErr::PreStatus(classify_io(&e, spec.deadline)))?;

    let mut reader = Reader {
        stream,
        buf: Vec::new(),
        deadline: spec.deadline,
    };
    let header_end = reader.fill_until_initial(b"\r\n\r\n", 65536)?;
    let header_block: Vec<u8> = reader.buf.drain(..header_end + 4).collect();
    let header_text = std::str::from_utf8(&header_block[..header_end])
        .map_err(|_| ExchangeErr::AfterStart("network_error"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(ExchangeErr::AfterStart("network_error"))?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or(ExchangeErr::AfterStart("network_error"))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ExchangeErr::AfterStart("network_error"));
    }
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or(ExchangeErr::AfterStart("network_error"))?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((raw_name, raw_value)) = line.split_once(':') else {
            return Err(ExchangeErr::AfterStart("network_error"));
        };
        let name = raw_name.to_ascii_lowercase();
        if !is_header_token(&name) {
            return Err(ExchangeErr::AfterStart("network_error"));
        }
        let value = raw_value.trim_matches([' ', '\t']).to_string();
        if !is_header_value(&value) {
            return Err(ExchangeErr::AfterStart("network_error"));
        }
        if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        } else if name == "content-length" {
            let parsed_len: usize = value
                .parse()
                .map_err(|_| ExchangeErr::AfterStart("network_error"))?;
            if let Some(prev) = content_length
                && prev != parsed_len
            {
                return Err(ExchangeErr::AfterStart("network_error"));
            }
            content_length = Some(parsed_len);
        }
        headers.push((name, value));
    }

    let bodyless =
        spec.method == "HEAD" || (100..200).contains(&status) || status == 204 || status == 304;
    let explicit_framing = bodyless || chunked || content_length.is_some();
    let body_bytes = if bodyless {
        Vec::new()
    } else if chunked {
        reader
            .read_chunked(spec.max_body)
            .map_err(ExchangeErr::AfterStart)?
    } else if let Some(len) = content_length {
        reader
            .read_exact_capped(len, spec.max_body)
            .map_err(ExchangeErr::AfterStart)?
    } else {
        reader
            .read_to_eof_capped(spec.max_body)
            .map_err(ExchangeErr::AfterStart)?
    };
    let can_pool =
        response_allows_reuse(version, &headers, explicit_framing, reader.buf.is_empty());
    let body = String::from_utf8(body_bytes).map_err(|_| ExchangeErr::AfterStart("too_large"))?;
    Ok(ExchangeOk {
        status,
        headers,
        body,
        can_pool,
    })
}

fn connect_fresh(
    spec: &HttpSpec,
    tls: Option<&Arc<rustls::ClientConfig>>,
) -> Result<PooledStream, &'static str> {
    let Ok(addrs_iter) = (spec.host.as_str(), spec.port).to_socket_addrs() else {
        return Err("blocked_address");
    };
    let addrs: Vec<SocketAddr> = addrs_iter.collect();
    let Some(targets) = check_resolved_ips(&addrs, spec.allow_private) else {
        return Err("blocked_address");
    };
    let mut connected: Option<TcpStream> = None;
    let mut last_err: Option<io::Error> = None;
    for target in targets {
        let Some(connect_wait) = remaining(spec.deadline) else {
            return Err("timeout");
        };
        match TcpStream::connect_timeout(target, connect_wait) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(error) => {
                if Instant::now() >= spec.deadline {
                    return Err("timeout");
                }
                last_err = Some(error);
            }
        }
    }
    let Some(tcp) = connected else {
        let code = last_err
            .as_ref()
            .map_or("network_error", |err| classify_io(err, spec.deadline));
        return Err(code);
    };
    let Some(io_wait) = remaining(spec.deadline) else {
        return Err("timeout");
    };
    let _ = tcp.set_read_timeout(Some(io_wait));
    let _ = tcp.set_write_timeout(Some(io_wait));
    if spec.https {
        let Some(tls_cfg) = tls else {
            return Err("network_error");
        };
        let Ok(server_name) = ServerName::try_from(spec.host.clone()) else {
            return Err("network_error");
        };
        let Ok(conn) = rustls::ClientConnection::new(Arc::clone(tls_cfg), server_name) else {
            return Err("network_error");
        };
        Ok(PooledStream::Tls(Box::new(rustls::StreamOwned::new(
            conn, tcp,
        ))))
    } else {
        Ok(PooledStream::Plain(tcp))
    }
}

fn execute_attempt(
    spec: &HttpSpec,
    wire: &[u8],
    tls: Option<&Arc<rustls::ClientConfig>>,
    pool: &HttpPool,
) -> (HttpResult, bool) {
    if Instant::now() >= spec.deadline {
        return (HttpResult::Err("timeout"), false);
    }
    if let Some(ka) = spec.keep_alive
        && let (start_gen, Some(mut pooled)) = pool.take(spec.origin_idx, ka, Instant::now())
    {
        let Some(io_wait) = remaining(spec.deadline) else {
            return (HttpResult::Err("timeout"), false);
        };
        pooled.set_timeouts(io_wait);
        match exchange(&mut pooled, spec, wire) {
            Ok(ok) => {
                if ok.can_pool {
                    pool.put(spec.origin_idx, start_gen, ka, pooled, Instant::now());
                }
                return (
                    HttpResult::Ok {
                        status: ok.status,
                        headers: ok.headers,
                        body: ok.body,
                    },
                    true,
                );
            }
            Err(ExchangeErr::PreStatus(_))
                if is_idempotent_method(&spec.method) && Instant::now() < spec.deadline =>
            {
                drop(pooled);
            }
            Err(ExchangeErr::PreStatus(code) | ExchangeErr::AfterStart(code)) => {
                return (HttpResult::Err(code), false);
            }
        }
    }

    let mut fresh = match connect_fresh(spec, tls) {
        Ok(s) => s,
        Err(code) => return (HttpResult::Err(code), false),
    };
    match exchange(&mut fresh, spec, wire) {
        Ok(ok) => {
            if let Some(ka) = spec.keep_alive
                && ok.can_pool
            {
                pool.put(spec.origin_idx, spec.tls_gen, ka, fresh, Instant::now());
            }
            (
                HttpResult::Ok {
                    status: ok.status,
                    headers: ok.headers,
                    body: ok.body,
                },
                false,
            )
        }
        Err(ExchangeErr::PreStatus(code) | ExchangeErr::AfterStart(code)) => {
            (HttpResult::Err(code), false)
        }
    }
}

pub(crate) fn execute(
    spec: HttpSpec,
    tls: Option<&Arc<rustls::ClientConfig>>,
    pool: &HttpPool,
) -> HttpOutcome {
    if Instant::now() >= spec.deadline {
        return HttpOutcome {
            result: HttpResult::Err("timeout"),
            pool_reuses: 0,
            retries: 0,
        };
    }
    let wire = build_request_wire(&spec);
    let retry_cfg = spec.retry.filter(|_| is_idempotent_method(&spec.method));
    let max_attempts = retry_cfg.map_or(1, |r| r.max_attempts);
    let mut pool_reuses = 0u64;
    let mut retries = 0u64;
    let mut attempt = 1u8;

    loop {
        let (result, reused) = execute_attempt(&spec, &wire, tls, pool);
        if reused {
            pool_reuses += 1;
        }
        let should_retry = attempt < max_attempts
            && retry_cfg.is_some_and(|rcfg| match &result {
                HttpResult::Err("network_error") => true,
                HttpResult::Ok { status, .. } => rcfg.contains_status(*status),
                HttpResult::Err(_) => false,
            });
        if !should_retry {
            return HttpOutcome {
                result,
                pool_reuses,
                retries,
            };
        }
        let backoff = retry_cfg
            .expect("retry_cfg checked above")
            .backoff_for_attempt(attempt);
        let timed_out = match remaining(spec.deadline) {
            None => true,
            Some(rem) if backoff >= rem => {
                std::thread::sleep(rem);
                true
            }
            Some(_) => {
                std::thread::sleep(backoff);
                Instant::now() >= spec.deadline
            }
        };
        if timed_out {
            return HttpOutcome {
                result: HttpResult::Err("timeout"),
                pool_reuses,
                retries,
            };
        }
        retries += 1;
        attempt += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use super::{check_resolved_ips, is_blocked_ip, valid_path};

    #[test]
    fn post_dns_policy_blocks_imds_always_and_private_by_default() {
        let check =
            |s: &str, allow_priv: bool| is_blocked_ip(s.parse::<IpAddr>().unwrap(), allow_priv);
        for imds in [
            "169.254.169.254",
            "169.254.0.1",
            "::ffff:169.254.169.254",
            "fe80::1",
            "fd00:ec2::254",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "64:ff9b::169.254.169.254",
        ] {
            assert!(check(imds, false), "{imds} allow_private=false");
            assert!(check(imds, true), "{imds} allow_private=true");
        }
        for local in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "fc00::1",
            "fd12:3456::1",
        ] {
            assert!(check(local, false), "{local} allow_private=false");
            assert!(!check(local, true), "{local} allow_private=true");
        }
        assert!(!check("93.184.216.34", false));
        assert!(!check("2606:2800:220:1:248:1893:25c8:1946", false));

        // Dual-stack: one public + one private must still be blocked when allow_private=false.
        let mixed: [SocketAddr; 2] = [
            "93.184.216.34:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        ];
        assert!(check_resolved_ips(&mixed, false).is_none());
        assert!(check_resolved_ips(&mixed, true).is_some());
    }

    #[test]
    fn path_validation_prevents_traversal_and_authority_override() {
        assert!(valid_path("/"));
        assert!(valid_path("/v1/items?cursor=..&limit=10"));
        for bad in [
            "",
            "v1/items",
            "//evil.example/x",
            "/a/../b",
            "/..",
            "/.",
            "/a/.",
            "/a#frag",
            "/a b",
            "/a\r\nX:1",
        ] {
            assert!(!valid_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn retry_after_sighup_pool_flush_does_not_pool_pre_reload_tls_generation() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        use super::{HttpPool, HttpResult, HttpSpec, KeepAliveSpec, RetrySpec, execute};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let pool = Arc::new(HttpPool::new());
        let pool_srv = Arc::clone(&pool);

        let srv = std::thread::spawn(move || {
            let (mut c1, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = c1.read(&mut buf);
            c1.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            drop(c1);
            // Simulate SIGHUP reload flushing pool while worker sleeps in retry backoff.
            pool_srv.clear_all();

            let (mut c2, _) = listener.accept().unwrap();
            let _ = c2.read(&mut buf);
            c2.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
            )
            .unwrap();
            std::thread::sleep(Duration::from_millis(25));
        });

        let ka = KeepAliveSpec {
            max_idle: 4,
            idle_timeout: Duration::from_secs(30),
        };
        let spec = HttpSpec {
            origin_idx: 0,
            tls_gen: pool.generation(),
            https: false,
            host: "127.0.0.1".to_string(),
            port,
            host_header: format!("127.0.0.1:{port}"),
            allow_private: true,
            keep_alive: Some(ka),
            retry: Some(RetrySpec {
                max_attempts: 2,
                initial_backoff_ms: 15,
                max_backoff_ms: 30,
                statuses: [503, 0, 0, 0, 0, 0],
                statuses_len: 1,
            }),
            method: "GET".to_string(),
            path: "/probe".to_string(),
            headers: Vec::new(),
            secret_headers: Vec::new(),
            body: None,
            default_json_ct: false,
            deadline: Instant::now() + Duration::from_secs(3),
            max_body: 4096,
        };

        let out = execute(spec, None, &pool);
        srv.join().unwrap();
        assert_eq!(out.retries, 1);
        assert!(matches!(out.result, HttpResult::Ok { status: 200, .. }));
        assert_eq!(pool.generation(), 1);
        let (_, pooled) = pool.take(0, ka, Instant::now());
        assert!(
            pooled.is_none(),
            "worker dispatched under pre-SIGHUP tls_gen must not insert socket into post-SIGHUP pool"
        );
    }
}
