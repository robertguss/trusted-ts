//! Host-brokered HTTP client with edge secret injection and post-DNS IP blocking (`contract/boxes.md` §6.5).

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;

use super::http_cb::{CircuitBreakerSpec, CircuitOutcome};
use super::http_pool::{HttpPool, KeepAliveSpec, PooledStream};
use super::http_util::{
    connection_allows_keep_alive, is_header_token, is_header_value, load_default_roots,
};
use super::tls_load::LoadedOutboundTls;

const MAX_INTERIM_RESPONSES: usize = 8;

pub(crate) struct LiveWorkerPermit(Arc<AtomicUsize>);

impl LiveWorkerPermit {
    pub(crate) fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for LiveWorkerPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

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
    pub max_response_bytes: Option<usize>,
    pub(crate) keep_alive: Option<KeepAliveSpec>,
    pub(crate) retry: Option<RetrySpec>,
    pub(crate) circuit_breaker: Option<CircuitBreakerSpec>,
    pub(crate) tls: Option<LoadedOutboundTls>,
    pub secret_headers: Vec<(String, String)>,
    pub secret_envs: Vec<String>,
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
    pub require_utf8: bool,
}

pub type HeaderPairs = Vec<(String, String)>;

pub(crate) enum HttpResult {
    Ok {
        status: u16,
        headers: HeaderPairs,
        body: Vec<u8>,
    },
    Err(&'static str),
}

impl HttpResult {
    pub(crate) fn circuit_outcome(&self) -> CircuitOutcome {
        match self {
            Self::Err("network_error" | "timeout") => CircuitOutcome::Failure,
            Self::Ok { status, .. } if (500..=599).contains(status) => CircuitOutcome::Failure,
            Self::Ok { .. } => CircuitOutcome::Success,
            Self::Err(_) => CircuitOutcome::Neutral,
        }
    }
}

pub(crate) struct HttpOutcome {
    pub(crate) result: HttpResult,
    pub(crate) pool_reuses: u64,
    pub(crate) retries: u64,
}

fn blocked_v4(ip: Ipv4Addr, allow_private: bool) -> bool {
    let [a, b, c, _] = ip.octets();
    if a == 0 || (a == 169 && b == 254) || a >= 224 {
        return true;
    }
    !allow_private
        && (matches!(a, 10 | 127)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 100 && (64..=127).contains(&b))
            || (a == 192 && b == 0 && c == 0)
            || (a == 198 && matches!(b, 18 | 19)))
}

pub fn is_blocked_ip(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4, allow_private),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return blocked_v4(v4, allow_private);
            }
            let s = v6.segments();
            if s[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                return blocked_v4(
                    Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32)),
                    allow_private,
                );
            }
            (s[0..6] == [0; 6] && !v6.is_unspecified() && !v6.is_loopback())
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                || (!allow_private && (v6.is_loopback() || (s[0] & 0xfe00) == 0xfc00))
        }
    }
}

pub fn check_resolved_ips(addrs: &[SocketAddr], allow_private: bool) -> Option<&[SocketAddr]> {
    (!addrs.is_empty() && !addrs.iter().any(|a| is_blocked_ip(a.ip(), allow_private)))
        .then_some(addrs)
}

pub(crate) fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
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
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

fn classify_io(e: &io::Error, deadline: Instant) -> &'static str {
    if Instant::now() >= deadline
        || matches!(
            e.kind(),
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
    let conn = if spec.keep_alive.is_some() {
        "keep-alive"
    } else {
        "close"
    };
    let _ = write!(
        wire,
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: {conn}\r\n",
        spec.method, spec.path, spec.host_header
    );
    let has = |t: &str| {
        spec.headers
            .iter()
            .chain(&spec.secret_headers)
            .any(|(k, _)| k.eq_ignore_ascii_case(t))
    };
    if !has("accept-encoding") {
        wire.extend_from_slice(b"Accept-Encoding: identity\r\n");
    }
    if spec.default_json_ct && !has("content-type") {
        wire.extend_from_slice(b"Content-Type: application/json\r\n");
    }
    for (k, v) in spec.headers.iter().chain(&spec.secret_headers) {
        let _ = write!(wire, "{k}: {v}\r\n");
    }
    if let Some(b) = &spec.body {
        let _ = write!(wire, "Content-Length: {}\r\n", b.len());
    } else if matches!(spec.method.as_str(), "POST" | "PUT" | "PATCH") {
        wire.extend_from_slice(b"Content-Length: 0\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    if let Some(b) = &spec.body {
        wire.extend_from_slice(b);
    }
    wire
}

type ExchangeErr = (bool, &'static str);
type ExchangeOk = (HttpResult, bool);

fn is_idempotent(m: &str) -> bool {
    matches!(m, "GET" | "HEAD" | "PUT" | "DELETE")
}

struct Reader<'r> {
    stream: &'r mut PooledStream,
    buf: Vec<u8>,
    deadline: Instant,
}

impl Reader<'_> {
    fn pull(&mut self, scratch: &mut [u8]) -> Result<usize, &'static str> {
        let wait = remaining(self.deadline).ok_or("timeout")?;
        self.stream.set_timeouts(wait);
        self.stream
            .read(scratch)
            .map_err(|e| classify_io(&e, self.deadline))
    }

    fn fill_until(
        &mut self,
        needle: &[u8],
        cap: usize,
        over_cap_err: &'static str,
        allow_pre_retry: bool,
    ) -> Result<usize, ExchangeErr> {
        let mut scratch = [0u8; 4096];
        loop {
            let search_end = self.buf.len().min(cap);
            if let Some(pos) = self.buf[..search_end]
                .windows(needle.len())
                .position(|w| w == needle)
            {
                return Ok(pos);
            }
            if self.buf.len() >= cap {
                return Err((false, over_cap_err));
            }
            let pre = allow_pre_retry && self.buf.is_empty();
            let n = self.pull(&mut scratch).map_err(|c| (pre, c))?;
            if n == 0 {
                return Err((pre, "network_error"));
            }
            self.buf.extend_from_slice(&scratch[..n]);
        }
    }

    fn read_exact_capped(&mut self, needed: usize, cap: usize) -> Result<Vec<u8>, &'static str> {
        if needed > cap {
            return Err("too_large");
        }
        let mut scratch = [0u8; 8192];
        while self.buf.len() < needed {
            let n = self.pull(&mut scratch)?;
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
            let n = self.pull(&mut scratch)?;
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
            let end = self
                .fill_until(b"\r\n", 4096, "network_error", false)
                .map_err(|e| e.1)?;
            let raw: Vec<u8> = self.buf.drain(..end + 2).collect();
            let line = std::str::from_utf8(&raw[..end]).map_err(|_| "network_error")?;
            let (sz, ext) = line
                .split_once(';')
                .map_or((line, None), |(s, e)| (s, Some(e)));
            let hex = sz.trim_end_matches([' ', '\t']);
            if ext.is_some_and(|e| !is_header_value(e))
                || hex.is_empty()
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("network_error");
            }
            let size = usize::from_str_radix(hex, 16).map_err(|_| "network_error")?;
            if size == 0 {
                let mut trailer = 0usize;
                loop {
                    let tend = self
                        .fill_until(b"\r\n", 16384, "network_error", false)
                        .map_err(|e| e.1)?;
                    trailer = trailer.saturating_add(tend + 2);
                    if trailer > 16384 {
                        return Err("network_error");
                    }
                    self.buf.drain(..tend + 2);
                    if tend == 0 {
                        return Ok(out);
                    }
                }
            }
            if out.len().saturating_add(size) > cap {
                return Err("too_large");
            }
            let chunk = self.read_exact_capped(size + 2, cap + 2)?;
            if &chunk[size..] != b"\r\n" {
                return Err("network_error");
            }
            out.extend_from_slice(&chunk[..size]);
        }
    }
}

fn parse_response_head(
    header_bytes: &[u8],
) -> Result<(u16, &'static str, HeaderPairs, Option<usize>, bool), &'static str> {
    let mut lines = std::str::from_utf8(header_bytes)
        .map_err(|_| "network_error")?
        .split("\r\n");
    let mut parts = lines.next().ok_or("network_error")?.split_whitespace();
    let version = match parts.next() {
        Some("HTTP/1.1") => "HTTP/1.1",
        Some("HTTP/1.0") => "HTTP/1.0",
        _ => return Err("network_error"),
    };
    let status: u16 = parts
        .next()
        .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|c| c.parse().ok())
        .filter(|c| (100..=599).contains(c))
        .ok_or("network_error")?;
    let (mut headers, mut content_length, mut chunked, mut saw_te) =
        (Vec::new(), None, false, false);
    for line in lines {
        let (rk, rv) = line.split_once(':').ok_or("network_error")?;
        let (name, value) = (
            rk.to_ascii_lowercase(),
            rv.trim_matches([' ', '\t']).to_string(),
        );
        if !is_header_token(&name) || !is_header_value(&value) {
            return Err("network_error");
        }
        if name == "transfer-encoding" {
            if saw_te || content_length.is_some() {
                return Err("network_error");
            }
            let mut tokens = value.split(',').map(|t| t.trim_matches([' ', '\t']));
            let Some(tok) = tokens.next() else {
                return Err("network_error");
            };
            if !tok.eq_ignore_ascii_case("chunked") || tokens.next().is_some() {
                return Err("network_error");
            }
            saw_te = true;
            chunked = true;
        } else if name == "content-length" {
            if saw_te || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err("network_error");
            }
            let len: usize = value.parse().map_err(|_| "network_error")?;
            if content_length.is_some_and(|p| p != len) {
                return Err("network_error");
            }
            content_length = Some(len);
        }
        headers.push((name, value));
    }
    Ok((status, version, headers, content_length, chunked))
}

fn exchange(
    stream: &mut PooledStream,
    spec: &HttpSpec,
    wire: &[u8],
) -> Result<ExchangeOk, ExchangeErr> {
    let wait = remaining(spec.deadline).ok_or((true, "timeout"))?;
    stream.set_timeouts(wait);
    stream
        .write_all(wire)
        .and_then(|()| stream.flush())
        .map_err(|e| (true, classify_io(&e, spec.deadline)))?;
    let mut reader = Reader {
        stream,
        buf: Vec::new(),
        deadline: spec.deadline,
    };
    let (status, ver, headers, cl, chunked) = {
        let mut interim = 0usize;
        loop {
            let head_end = reader.fill_until(b"\r\n\r\n", 65536, "too_large", interim == 0)?;
            let head_blk: Vec<u8> = reader.buf.drain(..head_end + 4).collect();
            let parsed = parse_response_head(&head_blk[..head_end]).map_err(|c| (false, c))?;
            if (100..200).contains(&parsed.0) {
                if parsed.0 == 101 || parsed.4 || parsed.3.is_some_and(|n| n > 0) {
                    return Err((false, "network_error"));
                }
                interim += 1;
                if interim > MAX_INTERIM_RESPONSES {
                    return Err((false, "network_error"));
                }
                continue;
            }
            break parsed;
        }
    };
    let bodyless = spec.method == "HEAD" || status == 204 || status == 304;
    let body_bytes = if bodyless {
        Ok(Vec::new())
    } else if chunked {
        reader.read_chunked(spec.max_body)
    } else if let Some(len) = cl {
        reader.read_exact_capped(len, spec.max_body)
    } else {
        reader.read_to_eof_capped(spec.max_body)
    }
    .map_err(|c| (false, c))?;
    if spec.require_utf8 && std::str::from_utf8(&body_bytes).is_err() {
        return Err((false, "too_large"));
    }
    let can_pool = (bodyless || chunked || cl.is_some())
        && reader.buf.is_empty()
        && connection_allows_keep_alive(ver, &headers, true);
    Ok((
        HttpResult::Ok {
            status,
            headers,
            body: body_bytes,
        },
        can_pool,
    ))
}

fn connect_fresh(
    spec: &HttpSpec,
    tls: Option<&Arc<rustls::ClientConfig>>,
) -> Result<PooledStream, &'static str> {
    let addrs: Vec<SocketAddr> = (spec.host.as_str(), spec.port)
        .to_socket_addrs()
        .map_err(|_| "blocked_address")?
        .collect();
    let targets = check_resolved_ips(&addrs, spec.allow_private).ok_or("blocked_address")?;
    let (mut connected, mut last_err) = (None, None);
    for t in targets {
        let wait = remaining(spec.deadline).ok_or("timeout")?;
        match TcpStream::connect_timeout(t, wait) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(_) if Instant::now() >= spec.deadline => return Err("timeout"),
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = connected.ok_or_else(|| {
        last_err
            .as_ref()
            .map_or("network_error", |e| classify_io(e, spec.deadline))
    })?;
    let wait = remaining(spec.deadline).ok_or("timeout")?;
    let _ = (
        tcp.set_read_timeout(Some(wait)),
        tcp.set_write_timeout(Some(wait)),
    );
    if !spec.https {
        return Ok(PooledStream::Plain(tcp));
    }
    let name = ServerName::try_from(spec.host.clone()).map_err(|_| "network_error")?;
    let conn = rustls::ClientConnection::new(Arc::clone(tls.ok_or("network_error")?), name)
        .map_err(|_| "network_error")?;
    Ok(PooledStream::Tls(Box::new(rustls::StreamOwned::new(
        conn, tcp,
    ))))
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
        && let (sgen, Some(mut pooled)) = pool.take(spec.origin_idx, ka, Instant::now())
    {
        let Some(wait) = remaining(spec.deadline) else {
            return (HttpResult::Err("timeout"), false);
        };
        pooled.set_timeouts(wait);
        match exchange(&mut pooled, spec, wire) {
            Ok((res, can_pool)) => {
                if can_pool {
                    pool.put(spec.origin_idx, sgen, ka, pooled, Instant::now());
                }
                return (res, true);
            }
            Err((true, _)) if is_idempotent(&spec.method) && Instant::now() < spec.deadline => {
                drop(pooled)
            }
            Err((_, c)) => return (HttpResult::Err(c), false),
        }
    }
    let mut fresh = match connect_fresh(spec, tls) {
        Ok(s) => s,
        Err(c) => return (HttpResult::Err(c), false),
    };
    match exchange(&mut fresh, spec, wire) {
        Ok((res, can_pool)) => {
            if let Some(ka) = spec.keep_alive
                && can_pool
            {
                pool.put(spec.origin_idx, spec.tls_gen, ka, fresh, Instant::now());
            }
            (res, false)
        }
        Err((_, c)) => (HttpResult::Err(c), false),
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
    let rcfg = spec.retry.filter(|_| is_idempotent(&spec.method));
    let (max_attempts, mut pool_reuses, mut retries, mut attempt) =
        (rcfg.map_or(1, |r| r.max_attempts), 0u64, 0u64, 1u8);
    loop {
        let (result, reused) = execute_attempt(&spec, &wire, tls, pool);
        pool_reuses += u64::from(reused);
        let retry = attempt < max_attempts
            && rcfg.is_some_and(|r| match &result {
                HttpResult::Err("network_error") => true,
                HttpResult::Ok { status, .. } => r.contains_status(*status),
                HttpResult::Err(_) => false,
            });
        if !retry {
            return HttpOutcome {
                result,
                pool_reuses,
                retries,
            };
        }
        let backoff = rcfg.expect("checked").backoff_for_attempt(attempt);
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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::http_util::valid_path;
    use super::{LiveWorkerPermit, check_resolved_ips, is_blocked_ip};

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
            require_utf8: true,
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

    #[test]
    fn live_worker_permit_caps_at_limit_and_releases_on_drop() {
        let count = Arc::new(AtomicUsize::new(0));
        let p1 = LiveWorkerPermit::try_acquire(&count, 2).expect("first permit");
        let p2 = LiveWorkerPermit::try_acquire(&count, 2).expect("second permit");
        assert!(
            LiveWorkerPermit::try_acquire(&count, 2).is_none(),
            "third permit must be refused while cap=2 is saturated"
        );
        assert_eq!(count.load(Ordering::Acquire), 2);
        drop(p1);
        assert_eq!(count.load(Ordering::Acquire), 1);
        let p3 = LiveWorkerPermit::try_acquire(&count, 2).expect("permit released on Drop");
        assert_eq!(count.load(Ordering::Acquire), 2);
        drop((p2, p3));
        assert_eq!(count.load(Ordering::Acquire), 0);
    }
}
