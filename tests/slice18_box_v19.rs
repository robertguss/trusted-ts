//! Integration tests for `v0.18.0` (Slice 18) Box Contract v19:
//! - Outbound `http[].circuitBreaker` (manifest validation & refusals, Closed -> Open on `5xx`,
//!   `network_error`, and `timeout`, `2xx`/`4xx` failure-count reset, fast-fail `circuit_open`
//!   with zero upstream network hits, `halfOpenMaxCalls` concurrent probe cap, Half-Open probe
//!   failure re-opening, Half-Open probe success closing, logical-call-boundary composition with
//!   `http[].retry`, `"circuit_open"` / `"circuit_closed"` JSON logs, and Prometheus metrics)
//! - Bounded per-IP `listen[].rateLimit` (`key: "global" | "ip"`, `maxKeys: 16..=65536` refused
//!   without `key: "ip"`, live `serve` burst/429 enforcement, `X-Forwarded-For` spoof resistance,
//!   and independent per-source-IP buckets)
//! - Host-edge `listen[].allowCidrs` (manifest validation & refusals `1..=64` IPv4/IPv6 CIDRs,
//!   enforcement across `"http"`, `"mcp"`, and `"admin"` listeners BEFORE `cors`, `auth`, and
//!   `rateLimit`, `403` `{"error":"ip_denied"}` + `X-Request-Id` + TLS HSTS + `HEAD` framing,
//!   `"ip_denied"` JSON logs, and `tts_box_http_ip_denied_total`)
//! - 21-metric Prometheus `GET /metrics` & `tts sim` / `tts prove` / `tts-box doctor --json`

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, SocketAddrV4};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

const EXPECTED_21_METRICS: [(&str, &str); 21] = [
    ("tts_box_http_requests_total", "counter"),
    ("tts_box_http_auth_failures_total", "counter"),
    ("tts_box_http_ip_denied_total", "counter"),
    ("tts_box_http_rate_limited_total", "counter"),
    ("tts_box_http_outbound_requests_total", "counter"),
    ("tts_box_http_outbound_errors_total", "counter"),
    ("tts_box_http_outbound_pool_reuses_total", "counter"),
    ("tts_box_http_outbound_retries_total", "counter"),
    ("tts_box_http_outbound_circuit_open_total", "counter"),
    ("tts_box_http_outbound_circuits_open", "gauge"),
    ("tts_box_mcp_calls_total", "counter"),
    ("tts_box_actors_live", "gauge"),
    ("tts_box_actors_ended", "gauge"),
    ("tts_box_box_restarts_total", "counter"),
    ("tts_box_pending_workflows", "gauge"),
    ("tts_box_wal_turns", "gauge"),
    ("tts_box_wal_snapshots", "gauge"),
    ("tts_box_wal_bytes", "gauge"),
    ("tts_box_wal_compactions_total", "counter"),
    ("tts_box_reloads_total", "counter"),
    ("tts_box_reload_failures_total", "counter"),
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s18-v19-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn finish_sigterm(mut self) -> (Option<i32>, Vec<u8>, String) {
        let mut child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is our live child process; `SIGTERM` initiates graceful drain.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let mut out = Vec::new();
        let mut err = String::new();
        if let Some(mut s) = child.stdout.take() {
            s.read_to_end(&mut out).expect("read stdout");
        }
        if let Some(mut s) = child.stderr.take() {
            s.read_to_string(&mut err).expect("read stderr");
        }
        (child.wait().expect("wait child").code(), out, err)
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Certs {
    ca_cert: PathBuf,
    srv_cert: PathBuf,
    srv_key: PathBuf,
}

fn gen_certs(dir: &Path, prefix: &str) -> Certs {
    let run_ssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("run openssl");
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let ca_key = dir.join(format!("{prefix}_ca.key"));
    let ca_cert = dir.join(format!("{prefix}_ca.crt"));
    let srv_key = dir.join(format!("{prefix}_srv.key"));
    let srv_csr = dir.join(format!("{prefix}_srv.csr"));
    let srv_cert = dir.join(format!("{prefix}_srv.crt"));
    let srv_ext = dir.join(format!("{prefix}_srv.ext"));

    run_ssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert.to_str().unwrap(),
        "-days",
        "2",
        "-subj",
        &format!("/CN={prefix}-ca"),
    ]);
    fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    run_ssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-subj",
        "/CN=localhost",
    ]);
    run_ssl(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        srv_cert.to_str().unwrap(),
        "-days",
        "2",
        "-extfile",
        srv_ext.to_str().unwrap(),
    ]);
    fs::set_permissions(&srv_key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&ca_key, fs::Permissions::from_mode(0o600)).unwrap();
    Certs {
        ca_cert,
        srv_cert,
        srv_key,
    }
}

fn tls_client_config(ca_cert: &Path) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca_cert).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

#[derive(Debug)]
struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

fn parse_raw_http_response(raw: &[u8]) -> HttpResp {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = String::from_utf8_lossy(&raw[split + 4..]).to_string();
    HttpResp {
        status,
        headers,
        body,
    }
}

fn plain_request(addr: SocketAddr, wire: &[u8]) -> HttpResp {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(wire).unwrap();
    stream.flush().unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    parse_raw_http_response(&out)
}

#[cfg(target_os = "linux")]
fn plain_request_from_v4(src_ip: Ipv4Addr, dst: SocketAddrV4, wire: &[u8]) -> Option<HttpResp> {
    // SAFETY: `socket`, `bind`, and `connect` use valid `sockaddr_in` stack structs; on success
    // ownership of `fd` transfers immediately to `TcpStream::from_raw_fd`.
    let mut stream = unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return None;
        }
        let src_sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(src_ip.octets()),
            },
            sin_zero: [0; 8],
        };
        if libc::bind(
            fd,
            (&raw const src_sin).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            libc::close(fd);
            return None;
        }
        let dst_sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: dst.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(dst.ip().octets()),
            },
            sin_zero: [0; 8],
        };
        if libc::connect(
            fd,
            (&raw const dst_sin).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            libc::close(fd);
            return None;
        }
        TcpStream::from_raw_fd(fd)
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(wire).unwrap();
    stream.flush().unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    Some(parse_raw_http_response(&out))
}

fn tls_request(addr: SocketAddr, cfg: &Arc<rustls::ClientConfig>, wire: &[u8]) -> HttpResp {
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let sname = ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(Arc::clone(cfg), sname).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(wire).unwrap();
    tls.flush().unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out);
    parse_raw_http_response(&out)
}

fn wait_for_listen_file(path: &Path) -> HashMap<String, SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(path) {
            let trimmed = text.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                let inner = &trimmed[1..trimmed.len() - 1];
                let mut map = HashMap::new();
                for part in inner.split(',') {
                    if let Some((k, v)) = part.split_once(':') {
                        let name = k.trim().trim_matches('"').to_string();
                        let addr_str = v.trim().trim_matches('"');
                        if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                            map.insert(name, addr);
                        }
                    }
                }
                if !map.is_empty() {
                    return map;
                }
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for listen file {}", path.display());
}

fn parse_prometheus_metrics(text: &str) -> (HashMap<String, String>, HashMap<String, u64>) {
    let mut types = HashMap::new();
    let mut vals = HashMap::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(kind)) = (parts.next(), parts.next()) {
                types.insert(name.to_string(), kind.to_string());
            }
        } else if !line.starts_with('#') {
            let mut parts = line.split_whitespace();
            if let (Some(name), Some(val_str)) = (parts.next(), parts.next())
                && let Ok(v) = val_str.parse::<u64>()
            {
                vals.insert(name.to_string(), v);
            }
        }
    }
    (types, vals)
}

fn abort_close(stream: TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `stream` is a live `TcpStream` and `linger` is a valid stack `libc::linger`.
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        );
    }
    drop(stream);
}

fn minimal_actor_ts() -> &'static str {
    r#"
type Msg = { readonly from: "caller"; readonly msg: { readonly x?: number } }
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string }
  | { readonly from: "http"; readonly tag: number; readonly ok?: { readonly status: number; readonly headers: [string, string][]; readonly body: string }; readonly error?: string };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, _msg: Msg): [number, { readonly reply: { readonly status: number; readonly body: string } }] {
  return [state + 1, { reply: { status: 200, body: "ok" } }];
}
"#
}

#[test]
fn manifest_refuses_invalid_v19_fields_and_accepts_v19_in_sim_prove_and_doctor() {
    let tmp = TempDir::new("manifest-v19");
    fs::write(tmp.0.join("actor.ts"), minimal_actor_ts()).unwrap();

    let assert_refused = |label: &str, manifest_json: &str| {
        let mpath = tmp.0.join("bad.json");
        fs::write(&mpath, manifest_json).unwrap();
        let out = Command::new(TTS_BOX)
            .args(["serve", mpath.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{label}: expected tts-box serve exit 2, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let sim_out = Command::new(TTS)
            .args(["sim", "--seeds=1..2", mpath.to_str().unwrap()])
            .output()
            .unwrap();
        assert_ne!(
            sim_out.status.code(),
            Some(0),
            "{label}: expected tts sim refusal"
        );
        let doc_out = Command::new(TTS_BOX)
            .args(["doctor", "--json", mpath.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            doc_out.status.code(),
            Some(1),
            "{label}: expected doctor failure on invalid manifest"
        );
    };

    // 1. `http[].circuitBreaker` refusals
    for (label, bad_cb) in [
        ("cb-bool", "true"),
        ("cb-empty", "{}"),
        ("cb-missing-reset", r#"{"failureThreshold":3}"#),
        ("cb-missing-threshold", r#"{"resetTimeoutMs":1000}"#),
        (
            "cb-threshold-0",
            r#"{"failureThreshold":0,"resetTimeoutMs":250}"#,
        ),
        (
            "cb-threshold-101",
            r#"{"failureThreshold":101,"resetTimeoutMs":250}"#,
        ),
        (
            "cb-threshold-frac",
            r#"{"failureThreshold":1.5,"resetTimeoutMs":250}"#,
        ),
        (
            "cb-reset-99",
            r#"{"failureThreshold":2,"resetTimeoutMs":99}"#,
        ),
        (
            "cb-reset-300001",
            r#"{"failureThreshold":2,"resetTimeoutMs":300001}"#,
        ),
        (
            "cb-halfopen-0",
            r#"{"failureThreshold":2,"resetTimeoutMs":250,"halfOpenMaxCalls":0}"#,
        ),
        (
            "cb-halfopen-11",
            r#"{"failureThreshold":2,"resetTimeoutMs":250,"halfOpenMaxCalls":11}"#,
        ),
        (
            "cb-unknown-key",
            r#"{"failureThreshold":2,"resetTimeoutMs":250,"extra":1}"#,
        ),
    ] {
        let doc = format!(
            r#"{{"processes":[{{"name":"a","program":"actor.ts"}}],"listen":[{{"name":"w","bind":"127.0.0.1:0","to":"a"}}],"http":[{{"name":"u","origin":"http://127.0.0.1:9","allowPrivate":true,"circuitBreaker":{bad_cb}}}],"limits":{{"deadline":1000}}}}"#
        );
        assert_refused(label, &doc);
    }

    // 2. `listen[].rateLimit` (`key` & `maxKeys`) refusals
    for (label, bad_rl) in [
        (
            "rl-key-bogus",
            r#"{"requestsPerSecond":1,"burst":2,"key":"bogus"}"#,
        ),
        (
            "rl-maxkeys-omitted-key",
            r#"{"requestsPerSecond":1,"burst":2,"maxKeys":64}"#,
        ),
        (
            "rl-maxkeys-global-key",
            r#"{"requestsPerSecond":1,"burst":2,"key":"global","maxKeys":64}"#,
        ),
        (
            "rl-maxkeys-15",
            r#"{"requestsPerSecond":1,"burst":2,"key":"ip","maxKeys":15}"#,
        ),
        (
            "rl-maxkeys-65537",
            r#"{"requestsPerSecond":1,"burst":2,"key":"ip","maxKeys":65537}"#,
        ),
        (
            "rl-maxkeys-frac",
            r#"{"requestsPerSecond":1,"burst":2,"key":"ip","maxKeys":32.5}"#,
        ),
        (
            "rl-unknown-key",
            r#"{"requestsPerSecond":1,"burst":2,"key":"ip","windowMs":1000}"#,
        ),
    ] {
        let doc = format!(
            r#"{{"processes":[{{"name":"a","program":"actor.ts"}}],"listen":[{{"name":"w","bind":"127.0.0.1:0","to":"a","rateLimit":{bad_rl}}}],"limits":{{"deadline":1000}}}}"#
        );
        assert_refused(label, &doc);
    }

    // 3. `listen[].allowCidrs` refusals
    let over_64_cidrs = format!(
        "[{}]",
        (0..65)
            .map(|i| format!(r#""10.0.0.{}/32""#, i % 250))
            .collect::<Vec<_>>()
            .join(",")
    );
    for (label, bad_cidrs) in [
        ("cidrs-empty", "[]"),
        ("cidrs-over-64", over_64_cidrs.as_str()),
        ("cidrs-bad-v4", r#"["999.0.0.1/24"]"#),
        ("cidrs-v4-prefix-33", r#"["127.0.0.1/33"]"#),
        ("cidrs-v6-prefix-129", r#"["::1/129"]"#),
        ("cidrs-missing-slash", r#"["127.0.0.1"]"#),
        ("cidrs-brackets", r#"["[::1]/128"]"#),
        ("cidrs-not-array", r#""127.0.0.1/32""#),
        ("cidrs-non-string", "[123]"),
    ] {
        let doc = format!(
            r#"{{"processes":[{{"name":"a","program":"actor.ts"}}],"listen":[{{"name":"w","bind":"127.0.0.1:0","to":"a","allowCidrs":{bad_cidrs}}}],"limits":{{"deadline":1000}}}}"#
        );
        assert_refused(label, &doc);
    }

    // 4. Valid Box Contract v19 manifest passes `tts sim`, `tts prove --json`, and `tts-box doctor --json`!
    let valid_v19 = tmp.0.join("valid_v19.json");
    fs::write(
        &valid_v19,
        r#"{
  "processes": [{ "name": "a", "program": "actor.ts", "http": ["u"] }],
  "boxes": [],
  "listen": [
    {
      "name": "http_edge",
      "bind": "127.0.0.1:0",
      "to": "a",
      "allowCidrs": ["127.0.0.1/32", "10.0.0.0/8", "0.0.0.0/0"],
      "rateLimit": { "requestsPerSecond": 10, "burst": 20, "key": "ip", "maxKeys": 128 }
    },
    {
      "name": "mcp_edge",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "allowCidrs": ["127.0.0.1/32", "::1/128"],
      "rateLimit": { "requestsPerSecond": 5, "burst": 10, "key": "ip" }
    },
    {
      "name": "admin_edge",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "allowCidrs": ["127.0.0.1/32", "::1/128", "::/0"]
    }
  ],
  "http": [
    {
      "name": "u",
      "origin": "http://127.0.0.1:9",
      "allowPrivate": true,
      "retry": { "maxAttempts": 3, "initialBackoffMs": 10, "maxBackoffMs": 100 },
      "circuitBreaker": { "failureThreshold": 3, "resetTimeoutMs": 500, "halfOpenMaxCalls": 2 }
    }
  ],
  "limits": { "deadline": 2000, "waiting": 16 }
}"#,
    )
    .unwrap();

    let sim_ok = Command::new(TTS)
        .args(["sim", "--seeds=1..15", valid_v19.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        sim_ok.status.success(),
        "tts sim failed: {}",
        String::from_utf8_lossy(&sim_ok.stderr)
    );

    let prove_ok = Command::new(TTS)
        .args(["prove", "--json", valid_v19.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        prove_ok.status.success(),
        "tts prove failed: {} {}",
        String::from_utf8_lossy(&prove_ok.stdout),
        String::from_utf8_lossy(&prove_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&prove_ok.stdout).contains(r#""ok":true"#));

    let doc_ok = Command::new(TTS_BOX)
        .args(["doctor", "--json", valid_v19.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        doc_ok.status.code(),
        Some(0),
        "tts-box doctor failed: {} {}",
        String::from_utf8_lossy(&doc_ok.stdout),
        String::from_utf8_lossy(&doc_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&doc_ok.stdout).contains(r#""ok":true"#));
}

#[test]
fn outbound_circuit_breaker_covers_5xx_network_error_half_open_retry_boundary_logs_and_metrics() {
    let tmp = TempDir::new("cb-live");
    let stop = Arc::new(AtomicBool::new(false));

    // Upstream 1 (`svc`): programmable status / RST / slow probe for state-machine & halfOpenMaxCalls tests.
    let svc_mode = Arc::new(AtomicU16::new(503)); // 503, 404, 200, 999=RST, 998=slow-200
    let svc_hits = Arc::new(AtomicUsize::new(0));
    let svc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    svc_listener.set_nonblocking(true).unwrap();
    let svc_port = svc_listener.local_addr().unwrap().port();

    // Upstream 2 (`retried`): tests logical call boundary when combined with `http[].retry`!
    // Mode 1: fails first attempt with 503, succeeds 2nd attempt with 200 (transient recovery).
    // Mode 2: always returns 503 (exhausts maxAttempts=3 -> counts as 1 logical failure).
    let retry_mode = Arc::new(AtomicU16::new(1));
    let retry_hits = Arc::new(AtomicUsize::new(0));
    let retry_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    retry_listener.set_nonblocking(true).unwrap();
    let retry_port = retry_listener.local_addr().unwrap().port();

    let svc_thread = {
        let stop = Arc::clone(&stop);
        let svc_mode = Arc::clone(&svc_mode);
        let svc_hits = Arc::clone(&svc_hits);
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match svc_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 2048];
                        if stream.read(&mut buf).unwrap_or(0) == 0 {
                            continue;
                        }
                        let h = svc_hits.fetch_add(1, Ordering::SeqCst) + 1;
                        let mode = svc_mode.load(Ordering::SeqCst);
                        if mode == 999 {
                            abort_close(stream);
                            continue;
                        }
                        if mode == 998 {
                            thread::sleep(Duration::from_millis(1500));
                            let body = format!(r#"{{"hits":{h}}}"#);
                            let _ = write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            continue;
                        }
                        let body = format!(r#"{{"status":{mode},"hits":{h}}}"#);
                        let reason = match mode {
                            200 => "OK",
                            404 => "Not Found",
                            _ => "Service Unavailable",
                        };
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {mode} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })
    };

    let retry_thread = {
        let stop = Arc::clone(&stop);
        let retry_mode = Arc::clone(&retry_mode);
        let retry_hits = Arc::clone(&retry_hits);
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match retry_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 2048];
                        if stream.read(&mut buf).unwrap_or(0) == 0 {
                            continue;
                        }
                        let h = retry_hits.fetch_add(1, Ordering::SeqCst) + 1;
                        let mode = retry_mode.load(Ordering::SeqCst);
                        let status = if mode == 1 && h.is_multiple_of(2) {
                            200
                        } else {
                            503
                        };
                        let body = format!(r#"{{"hits":{h}}}"#);
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status} Resp\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })
    };

    fs::write(
        tmp.0.join("gw.ts"),
        r#"
interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
interface HttpMsg {
  readonly from: "http";
  readonly tag: number;
  readonly ok?: { readonly status: number; readonly headers: [string, string][]; readonly body: string };
  readonly error?: string;
}
type Msg = ListenMsg | HttpMsg;
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.from === "listen") {
    const t = state + 1;
    const orig = msg.path === "/retry" ? "retried" : "svc";
    return [t, { http: { origin: orig, method: "GET", path: "/op", tag: t } }];
  }
  if (msg.ok !== undefined) {
    return [state, { reply: { status: msg.ok.status, body: msg.ok.body, headers: [["content-type", "application/json"]] } }];
  }
  return [state, { reply: { status: 502, json: { err: msg.error ?? "unknown" } } }];
}
"#,
    )
    .unwrap();

    let manifest_path = tmp.0.join("manifest.json");
    fs::write(
        &manifest_path,
        format!(
            r#"{{
  "processes": [{{ "name": "gw", "program": "gw.ts", "http": ["svc", "retried"] }}],
  "boxes": [],
  "listen": [
    {{ "name": "api", "bind": "127.0.0.1:0", "to": "gw" }},
    {{ "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }}
  ],
  "http": [
    {{
      "name": "svc",
      "origin": "http://127.0.0.1:{svc_port}",
      "allowPrivate": true,
      "circuitBreaker": {{ "failureThreshold": 2, "resetTimeoutMs": 220, "halfOpenMaxCalls": 1 }}
    }},
    {{
      "name": "retried",
      "origin": "http://127.0.0.1:{retry_port}",
      "allowPrivate": true,
      "retry": {{ "maxAttempts": 3, "initialBackoffMs": 10, "maxBackoffMs": 20 }},
      "circuitBreaker": {{ "failureThreshold": 2, "resetTimeoutMs": 220, "halfOpenMaxCalls": 1 }}
    }}
  ],
  "limits": {{ "deadline": 5000, "waiting": 32 }}
}}"#
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                "--log-format=json",
                manifest_path.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let bound = wait_for_listen_file(&listen_file);
    let api_addr = bound["api"];
    let admin_addr = bound["admin"];

    // 1. `503` followed by `404` resets consecutive_failures to 0, so a single next `503` does NOT trip!
    assert_eq!(
        plain_request(
            api_addr,
            b"GET /svc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .status,
        503
    );
    svc_mode.store(404, Ordering::SeqCst);
    assert_eq!(
        plain_request(
            api_addr,
            b"GET /svc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .status,
        404
    );
    svc_mode.store(503, Ordering::SeqCst);
    assert_eq!(
        plain_request(
            api_addr,
            b"GET /svc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .status,
        503
    );
    assert_eq!(svc_hits.load(Ordering::SeqCst), 3);

    // 2. Next failure via TCP RST (`network_error`) reaches failureThreshold=2 -> trips Open!
    svc_mode.store(999, Ordering::SeqCst);
    let rst_resp = plain_request(
        api_addr,
        b"GET /svc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(rst_resp.status, 502);
    assert_eq!(rst_resp.body, r#"{"err":"network_error"}"#);
    assert_eq!(svc_hits.load(Ordering::SeqCst), 4);

    // 3. While Open, call fast-fails with `circuit_open` and ZERO new upstream hits!
    let fast_fail = plain_request(
        api_addr,
        b"GET /svc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(fast_fail.status, 502);
    assert_eq!(fast_fail.body, r#"{"err":"circuit_open"}"#);
    assert_eq!(svc_hits.load(Ordering::SeqCst), 4);

    let met1 = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(met1.status, 200);
    let (m_types, m_vals) = parse_prometheus_metrics(&met1.body);
    for (name, kind) in EXPECTED_21_METRICS {
        assert_eq!(
            m_types.get(name).map(String::as_str),
            Some(kind),
            "missing metric {name} ({kind})"
        );
    }
    assert_eq!(m_vals.get("tts_box_http_outbound_circuits_open"), Some(&1));
    assert_eq!(
        m_vals.get("tts_box_http_outbound_circuit_open_total"),
        Some(&1)
    );

    // 4. Wait past resetTimeoutMs (220ms); Half-Open probe fails (`503`) -> immediately re-opens!
    svc_mode.store(503, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(260));
    let probe_fail = plain_request(
        api_addr,
        b"GET /svc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(probe_fail.status, 503);
    assert_eq!(svc_hits.load(Ordering::SeqCst), 5);

    let reopened_fast = plain_request(
        api_addr,
        b"GET /svc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(reopened_fast.status, 502);
    assert_eq!(reopened_fast.body, r#"{"err":"circuit_open"}"#);
    assert_eq!(svc_hits.load(Ordering::SeqCst), 5);

    // 5. Wait past resetTimeoutMs again; slow 200 probe (`998`: 1500ms) tests `halfOpenMaxCalls: 1`
    //    (excess concurrent probe gets `circuit_open`), then closes circuit when probe finishes!
    svc_mode.store(998, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(260));
    let probe_handle = thread::spawn(move || {
        plain_request(
            api_addr,
            b"GET /svc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
    });
    thread::sleep(Duration::from_millis(300));
    let excess_probe = plain_request(
        api_addr,
        b"GET /svc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(excess_probe.status, 502);
    assert_eq!(excess_probe.body, r#"{"err":"circuit_open"}"#);
    let probe_ok = probe_handle.join().unwrap();
    assert_eq!(probe_ok.status, 200);
    assert_eq!(svc_hits.load(Ordering::SeqCst), 6);

    let met2 = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let (_, m_vals2) = parse_prometheus_metrics(&met2.body);
    assert_eq!(m_vals2.get("tts_box_http_outbound_circuits_open"), Some(&0));
    assert_eq!(
        m_vals2.get("tts_box_http_outbound_circuit_open_total"),
        Some(&3)
    );

    // 6. Interaction with `http[].retry`:
    //    - Retried calls that recover on attempt 2 (`503` -> `200`) do NOT trip the breaker!
    retry_mode.store(1, Ordering::SeqCst);
    for _ in 0..3 {
        let r = plain_request(
            api_addr,
            b"GET /retry HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(r.status, 200);
    }
    assert_eq!(retry_hits.load(Ordering::SeqCst), 6);

    //    - Exhausted retry (`503` x 3 attempts) counts as 1 logical failure, so after 1 exhausted call
    //      breaker (`failureThreshold: 2`) is STILL Closed!
    retry_mode.store(2, Ordering::SeqCst);
    let ex1 = plain_request(
        api_addr,
        b"GET /retry HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(ex1.status, 503);
    assert_eq!(retry_hits.load(Ordering::SeqCst), 9);
    let met3 = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let (_, m_vals3) = parse_prometheus_metrics(&met3.body);
    assert_eq!(m_vals3.get("tts_box_http_outbound_circuits_open"), Some(&0));

    //    - 2nd exhausted retry call trips `retried` circuit Open, and 3rd call fast-fails with 0 upstream hits!
    let ex2 = plain_request(
        api_addr,
        b"GET /retry HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(ex2.status, 503);
    assert_eq!(retry_hits.load(Ordering::SeqCst), 12);

    let ex3_fast = plain_request(
        api_addr,
        b"GET /retry HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(ex3_fast.status, 502);
    assert_eq!(ex3_fast.body, r#"{"err":"circuit_open"}"#);
    assert_eq!(retry_hits.load(Ordering::SeqCst), 12);

    let (code, _stdout, stderr) = child.finish_sigterm();
    stop.store(true, Ordering::Relaxed);
    let _ = svc_thread.join();
    let _ = retry_thread.join();
    assert_eq!(code, Some(0), "serve exited non-zero: {stderr}");

    assert!(
        stderr
            .lines()
            .any(|l| l.contains(r#""event":"circuit_open""#) && l.contains(r#""origin":"svc""#)),
        "missing circuit_open log for svc: {stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(r#""event":"circuit_closed""#) && l.contains(r#""origin":"svc""#)),
        "missing circuit_closed log for svc: {stderr}"
    );
    assert!(
        stderr.lines().any(
            |l| l.contains(r#""event":"circuit_open""#) && l.contains(r#""origin":"retried""#)
        ),
        "missing circuit_open log for retried: {stderr}"
    );
}

#[test]
fn allow_cidrs_and_per_ip_rate_limit_enforce_before_auth_and_cors_across_http_mcp_and_admin() {
    let tmp = TempDir::new("edge-cidr-rl");
    let certs = gen_certs(&tmp.0, "edge19");
    let cert_name = certs.srv_cert.file_name().unwrap().to_str().unwrap();
    let key_name = certs.srv_key.file_name().unwrap().to_str().unwrap();

    fs::write(
        tmp.0.join("echo.ts"),
        r#"
type Msg =
  | { readonly from: "caller"; readonly msg: { readonly ping?: string } }
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  const next = state + 1;
  if (msg.from === "caller") {
    return [next, { reply: { n: next, echo: msg.msg.ping ?? "mcp" } }];
  }
  return [next, { reply: { status: 200, json: { n: next, path: msg.path } } }];
}
"#,
    )
    .unwrap();

    let manifest_path = tmp.0.join("manifest.json");
    fs::write(
        &manifest_path,
        format!(
            r#"{{
  "processes": [{{ "name": "echo", "program": "echo.ts" }}],
  "boxes": [],
  "listen": [
    {{
      "name": "http_allowed",
      "bind": "127.0.0.1:0",
      "to": "echo",
      "allowCidrs": ["127.0.0.0/8"],
      "rateLimit": {{ "requestsPerSecond": 1, "burst": 2, "key": "ip", "maxKeys": 32 }}
    }},
    {{
      "name": "http_denied_tls",
      "bind": "127.0.0.1:0",
      "to": "echo",
      "allowCidrs": ["10.0.0.0/8"],
      "auth": {{ "type": "bearer", "env": "EDGE_SECRET_19" }},
      "cors": {{ "allowedOrigins": ["https://app.example.com"] }},
      "tls": {{ "cert": "{cert_name}", "key": "{key_name}" }},
      "hsts": true,
      "rateLimit": {{ "requestsPerSecond": 10, "burst": 10, "key": "ip" }}
    }},
    {{
      "name": "mcp_denied",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "allowCidrs": ["192.168.0.0/16"],
      "auth": {{ "type": "bearer", "env": "EDGE_SECRET_19" }}
    }},
    {{
      "name": "admin_denied",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "allowCidrs": ["172.16.0.0/12"],
      "auth": {{ "type": "bearer", "env": "EDGE_SECRET_19" }}
    }},
    {{
      "name": "admin_allowed",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "allowCidrs": ["127.0.0.1/32", "::1/128"]
    }}
  ],
  "limits": {{ "deadline": 5000, "waiting": 32 }}
}}"#
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                "--log-format=json",
                manifest_path.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .env("EDGE_SECRET_19", "top-secret-token")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let bound = wait_for_listen_file(&listen_file);
    let tls_cfg = tls_client_config(&certs.ca_cert);

    // 1. Per-IP rateLimit on `http_allowed` (`burst: 2`): 200, 200, then 429 even when spoofing `X-Forwarded-For`!
    let r1 = plain_request(
        bound["http_allowed"],
        b"GET /one HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let r2 = plain_request(
        bound["http_allowed"],
        b"GET /two HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let r3_spoof = plain_request(
        bound["http_allowed"],
        b"GET /three HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.77\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r1.status, 200);
    assert_eq!(r2.status, 200);
    assert_eq!(r3_spoof.status, 429);
    assert_eq!(r3_spoof.body, r#"{"error":"rate_limited"}"#);

    // On Linux, `127.0.0.2` has its own kernel-verified loopback IP and gets its own independent burst!
    #[cfg(target_os = "linux")]
    if let SocketAddr::V4(dst_v4) = bound["http_allowed"]
        && let Some(other_ip_resp) = plain_request_from_v4(
            Ipv4Addr::new(127, 0, 0, 2),
            dst_v4,
            b"GET /from-127-0-0-2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
    {
        assert_eq!(other_ip_resp.status, 200);
    }

    // 2. `http_denied_tls`: rejects BEFORE `cors` preflight and BEFORE `auth` (even with missing/bad Bearer token and spoofed XFF)!
    let denied_get = tls_request(
        bound["http_denied_tls"],
        &tls_cfg,
        b"GET /secret HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: custom-deny-1\r\nX-Forwarded-For: 10.0.0.5\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(denied_get.status, 403);
    assert_eq!(denied_get.body, r#"{"error":"ip_denied"}"#);
    assert_eq!(
        denied_get.headers.get("x-request-id").map(String::as_str),
        Some("custom-deny-1")
    );
    assert_eq!(
        denied_get
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some("max-age=31536000")
    );
    assert_eq!(
        denied_get.headers.get("connection").map(String::as_str),
        Some("close")
    );

    let denied_head = tls_request(
        bound["http_denied_tls"],
        &tls_cfg,
        b"HEAD /secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(denied_head.status, 403);
    assert_eq!(denied_head.body, "");
    assert_eq!(
        denied_head
            .headers
            .get("content-length")
            .map(String::as_str),
        Some("21")
    );

    let denied_preflight = tls_request(
        bound["http_denied_tls"],
        &tls_cfg,
        b"OPTIONS /secret HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(denied_preflight.status, 403);
    assert_eq!(denied_preflight.body, r#"{"error":"ip_denied"}"#);

    // 3. `mcp_denied` and `admin_denied` ALSO enforce `allowCidrs` before `auth`!
    let mcp_den = plain_request(
        bound["mcp_denied"],
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(mcp_den.status, 403);
    assert_eq!(mcp_den.body, r#"{"error":"ip_denied"}"#);

    let adm_den = plain_request(
        bound["admin_denied"],
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(adm_den.status, 403);
    assert_eq!(adm_den.body, r#"{"error":"ip_denied"}"#);

    // 4. `admin_allowed` permits loopback and reports zero `auth_failures_total` + accurate `ip_denied_total`!
    let met = plain_request(
        bound["admin_allowed"],
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(met.status, 200);
    let (types, vals) = parse_prometheus_metrics(&met.body);
    for (name, kind) in EXPECTED_21_METRICS {
        assert_eq!(types.get(name).map(String::as_str), Some(kind));
    }
    assert_eq!(vals.get("tts_box_http_auth_failures_total"), Some(&0));
    assert_eq!(vals.get("tts_box_http_ip_denied_total"), Some(&5));
    assert_eq!(vals.get("tts_box_http_rate_limited_total"), Some(&1));

    let (code, _stdout, stderr) = child.finish_sigterm();
    assert_eq!(code, Some(0), "serve exited non-zero: {stderr}");

    let ip_denied_logs: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains(r#""event":"ip_denied""#))
        .collect();
    assert_eq!(
        ip_denied_logs.len(),
        5,
        "expected 5 ip_denied logs, got: {stderr}"
    );
    assert!(
        ip_denied_logs
            .iter()
            .any(|l| l.contains(r#""requestId":"custom-deny-1""#)
                && l.contains(r#""status":403"#)
                && l.contains(r#""listener":"http_denied_tls""#))
    );
    assert!(
        ip_denied_logs
            .iter()
            .any(|l| l.contains(r#""listener":"mcp_denied""#))
    );
    assert!(
        ip_denied_logs
            .iter()
            .any(|l| l.contains(r#""listener":"admin_denied""#))
    );
}

#[test]
fn allow_cidrs_precedes_max_body_bytes_and_suppresses_cors_while_preserving_hsts_and_vary_merge() {
    let tmp = TempDir::new("edge-precedence-191");
    let certs = gen_certs(&tmp.0, "edge191");
    let cert_name = certs.srv_cert.file_name().unwrap().to_str().unwrap();
    let key_name = certs.srv_key.file_name().unwrap().to_str().unwrap();

    fs::write(
        tmp.0.join("hdr.ts"),
        r#"
interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, _msg: ListenMsg): [number, unknown] {
  return [state + 1, {
    reply: {
      status: 200,
      headers: [
        ["Strict-Transport-Security", "max-age=1"],
        ["Vary", "Accept-Encoding"],
        ["content-type", "application/json"]
      ],
      body: "{\"ok\":true}"
    }
  }];
}
"#,
    )
    .unwrap();

    let manifest_path = tmp.0.join("manifest.json");
    fs::write(
        &manifest_path,
        format!(
            r#"{{
  "processes": [{{ "name": "hdr", "program": "hdr.ts" }}],
  "boxes": [],
  "listen": [
    {{
      "name": "denied_cap",
      "bind": "127.0.0.1:0",
      "to": "hdr",
      "allowCidrs": ["10.0.0.0/8"],
      "maxBodyBytes": 16,
      "cors": {{ "allowedOrigins": ["https://app.example.com"] }},
      "tls": {{ "cert": "{cert_name}", "key": "{key_name}" }},
      "hsts": true
    }},
    {{
      "name": "allowed_hdr",
      "bind": "127.0.0.1:0",
      "to": "hdr",
      "allowCidrs": ["127.0.0.0/8"],
      "cors": {{ "allowedOrigins": ["https://app.example.com"] }},
      "tls": {{ "cert": "{cert_name}", "key": "{key_name}" }},
      "hsts": true
    }},
    {{
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin"
    }}
  ],
  "limits": {{ "deadline": 5000, "waiting": 32 }}
}}"#
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                "--log-format=json",
                manifest_path.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let bound = wait_for_listen_file(&listen_file);
    let tls_cfg = tls_client_config(&certs.ca_cert);

    // 1. Oversized POST (64B > maxBodyBytes=16) from CIDR-denied IP gets 403 ip_denied (NOT 413),
    //    with HSTS preserved and ZERO CORS headers leaked!
    let big_body = "x".repeat(64);
    let oversized_denied = tls_request(
        bound["denied_cap"],
        &tls_cfg,
        format!(
            "POST /big HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{big_body}"
        )
        .as_bytes(),
    );
    assert_eq!(oversized_denied.status, 403);
    assert_eq!(oversized_denied.body, r#"{"error":"ip_denied"}"#);
    assert_eq!(
        oversized_denied
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some("max-age=31536000")
    );
    assert!(
        !oversized_denied
            .headers
            .contains_key("access-control-allow-origin")
    );
    assert!(!oversized_denied.headers.contains_key("vary"));

    // 2. Malformed HTTP version (400) from CIDR-denied IP also suppresses CORS headers while keeping HSTS!
    let bad_ver_denied = tls_request(
        bound["denied_cap"],
        &tls_cfg,
        b"GET /bad HTTP/2.0\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(bad_ver_denied.status, 400);
    assert_eq!(
        bad_ver_denied
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some("max-age=31536000")
    );
    assert!(
        !bad_ver_denied
            .headers
            .contains_key("access-control-allow-origin")
    );
    assert!(!bad_ver_denied.headers.contains_key("vary"));

    // 3. Allowed peer: host-edge HSTS overrides duplicate actor HSTS, and Vary merges with Origin!
    let ok_resp = tls_request(
        bound["allowed_hdr"],
        &tls_cfg,
        b"GET /ok HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(ok_resp.status, 200);
    assert_eq!(
        ok_resp
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some("max-age=31536000")
    );
    assert_eq!(
        ok_resp
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://app.example.com")
    );
    assert_eq!(
        ok_resp.headers.get("vary").map(String::as_str),
        Some("Accept-Encoding, Origin")
    );

    let met = plain_request(
        bound["admin"],
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let (_, vals) = parse_prometheus_metrics(&met.body);
    assert_eq!(vals.get("tts_box_http_ip_denied_total"), Some(&1));

    let (code, _, stderr) = child.finish_sigterm();
    assert_eq!(code, Some(0), "serve exited non-zero: {stderr}");
}

#[test]
fn wal_verify_and_recovery_handle_unpruned_turns_after_interrupted_online_compaction() {
    let tmp = TempDir::new("wal-mid-prune-191");
    fs::write(
        tmp.0.join("cnt.ts"),
        r#"
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: { readonly from: "caller"; readonly msg: number }): [number, unknown] {
  const next = state + msg.msg;
  return [next, { reply: next }];
}
"#,
    )
    .unwrap();

    // `snapshotEvery: 2` without `compactEvery` leaves snapshots at seq 2 and seq 4 in `wal_snapshots`
    // while retaining turns 1..=5 in `wal_turns` — matching the exact SQLite state if SIGKILL interrupts
    // `prune_online` after `save_snapshot` commits and before `prune_online`'s transaction commits.
    let manifest_path = tmp.0.join("manifest.json");
    let db_path = tmp.0.join("state.db");
    let db_flag = format!("--db={}", db_path.display());
    fs::write(
        &manifest_path,
        r#"{
  "processes": [{ "name": "cnt", "program": "cnt.ts" }],
  "boxes": [],
  "limits": { "snapshotEvery": 2 }
}"#,
    )
    .unwrap();

    let run_host_turns = |reqs: &[&str]| -> Vec<String> {
        use std::io::{BufRead, BufReader};
        let mut child = Command::new(TTS_BOX)
            .args(["host", &db_flag, manifest_path.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut replies = Vec::new();
        {
            let stdin = child.stdin.as_mut().unwrap();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            for req in reqs {
                writeln!(stdin, "{req}").unwrap();
                stdin.flush().unwrap();
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                replies.push(line);
            }
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "host stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        replies
    };

    let replies1 = run_host_turns(&[
        r#"{"id":1,"op":"send","to":"cnt","msg":1}"#,
        r#"{"id":2,"op":"send","to":"cnt","msg":1}"#,
        r#"{"id":3,"op":"send","to":"cnt","msg":1}"#,
        r#"{"id":4,"op":"send","to":"cnt","msg":1}"#,
        r#"{"id":5,"op":"send","to":"cnt","msg":1}"#,
    ]);
    assert!(
        replies1.last().unwrap().contains(r#"{"id":5,"reply":5}"#),
        "replies1: {replies1:?}"
    );

    let verify = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest_path.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "wal verify failed: {} / {}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_out = String::from_utf8_lossy(&verify.stdout);
    assert!(verify_out.contains(r#""ok":true"#), "{verify_out}");
    assert!(verify_out.contains(r#""turns":5"#), "{verify_out}");
    assert!(verify_out.contains(r#""snapshots":2"#), "{verify_out}");

    let replay = Command::new(TTS_BOX)
        .args([
            "replay",
            manifest_path.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        replay.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay_out = String::from_utf8_lossy(&replay.stdout);
    assert!(replay_out.contains(r#""state":5"#), "{replay_out}");

    let replies2 = run_host_turns(&[r#"{"id":6,"op":"send","to":"cnt","msg":10}"#]);
    assert!(
        replies2[0].contains(r#"{"id":6,"reply":15}"#),
        "replies2: {replies2:?}"
    );
}
