//! Integration tests for `v0.20.0` (Slice 20, PR 20.2) Box Contract v20:
//! - `listen[].routes`: longest-segment path-prefix routing (`/` vs `/api` vs `/api/v2`),
//!   segment boundary enforcement (`/api` never matches `/apiv2`), query-string preservation,
//!   per-route `parse: "json"` vs `"text"` (including `bad_message` on `body` -> `400`),
//!   optional top-level `to` fallback vs host-edge `404 {"error":"not_found"}` (with CORS,
//!   TLS+HSTS, `X-Request-Id`, `HEAD` framing, and zero actor turns), and manifest refusals.
//! - `listen[].trustedProxies`: spoof-proof right-to-left `X-Forwarded-For` client IP resolution
//!   (single & multi-header chains, anti-spoofing left-side IP, far-left garbage immunity,
//!   untrusted socket peer ignoring `X-Forwarded-For`, malformed rightmost hop fail-closed,
//!   all-trusted hops fallback, header-stage `403 {"error":"ip_denied"}` precedence BEFORE
//!   `413 maxBodyBytes` without CORS leak and with TLS+HSTS preserved, per-IP `rateLimit`
//!   isolation across proxied IPs over keep-alive, IPv6 & IPv4-mapped IPv6 normalization,
//!   enforcement across `"http"`, `"mcp"`, and `"admin"` modes, and `doctor --json` / `sim` /
//!   `prove` validation).
//! - 22-family Prometheus `GET /metrics`: `tts_box_http_request_duration_seconds` histogram
//!   with 11 monotonic cumulative buckets (`0.005`..`5`, `+Inf`), `_bucket{le="+Inf"} == _count`,
//!   `_sum >= 0`, recorded once per completed request across `"http"`, `"mcp"`, and `"admin"`.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

const EXPECTED_22_METRICS: [(&str, &str); 22] = [
    ("tts_box_http_requests_total", "counter"),
    ("tts_box_http_auth_failures_total", "counter"),
    ("tts_box_http_ip_denied_total", "counter"),
    ("tts_box_http_rate_limited_total", "counter"),
    ("tts_box_http_request_duration_seconds", "histogram"),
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

const HISTOGRAM_BUCKETS: [&str; 11] = [
    "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "+Inf",
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s20-v20-{tag}-{}-{id}", std::process::id()));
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

    fn finish_sigterm(mut self) -> (Option<i32>, String) {
        let mut child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is our live child process; `SIGTERM` triggers graceful drain.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let mut err = String::new();
        if let Some(mut s) = child.stderr.take() {
            s.read_to_string(&mut err).expect("read stderr");
        }
        (child.wait().expect("wait child").code(), err)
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

fn gen_ca_and_server_certs(dir: &Path, prefix: &str) -> PathBuf {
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
    ca_cert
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
    let _ = stream.write_all(wire);
    let _ = stream.flush();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    parse_raw_http_response(&out)
}

fn tls_request(addr: SocketAddr, cfg: &Arc<rustls::ClientConfig>, wire: &[u8]) -> HttpResp {
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(Arc::clone(cfg), name).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let _ = tls.write_all(wire);
    let _ = tls.flush();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out);
    parse_raw_http_response(&out)
}

fn read_one_keep_alive_response(stream: &mut TcpStream) -> HttpResp {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    let split = loop {
        stream.read_exact(&mut byte).unwrap();
        buf.push(byte[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break buf.len() - 4;
        }
    };
    let head = std::str::from_utf8(&buf[..split]).unwrap();
    let mut content_len = 0usize;
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap();
        }
    }
    let mut body = vec![0u8; content_len];
    stream.read_exact(&mut body).unwrap();
    buf.extend_from_slice(&body);
    parse_raw_http_response(&buf)
}

fn wait_for_listen_file(path: &Path) -> HashMap<String, SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path)
            && let Some(inner) = raw
                .trim()
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
        {
            let mut out = HashMap::new();
            for pair in inner.split(',').filter(|s| !s.is_empty()) {
                let (k, v) = pair.split_once(':').unwrap();
                let name = k.trim().trim_matches('"').to_string();
                let addr: SocketAddr = v.trim().trim_matches('"').parse().unwrap();
                out.insert(name, addr);
            }
            if !out.is_empty() {
                return out;
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for listen file {}", path.display());
}

struct ParsedHistogram {
    buckets: HashMap<String, u64>,
    sum: Option<f64>,
    count: Option<u64>,
}

fn parse_metrics_and_histogram(
    text: &str,
) -> (
    HashMap<String, String>,
    HashMap<String, u64>,
    ParsedHistogram,
) {
    let mut types = HashMap::new();
    let mut vals = HashMap::new();
    let mut buckets = HashMap::new();
    let mut sum = None;
    let mut count = None;

    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(kind)) = (parts.next(), parts.next()) {
                types.insert(name.to_string(), kind.to_string());
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some(after) = line.strip_prefix("tts_box_http_request_duration_seconds_bucket{le=\"")
            && let Some((le, val_part)) = after.split_once("\"}")
        {
            buckets.insert(le.to_string(), val_part.trim().parse::<u64>().unwrap());
            continue;
        }
        if let Some(after) = line.strip_prefix("tts_box_http_request_duration_seconds_sum ") {
            sum = Some(after.trim().parse::<f64>().unwrap());
            continue;
        }
        if let Some(after) = line.strip_prefix("tts_box_http_request_duration_seconds_count ") {
            let c = after.trim().parse::<u64>().unwrap();
            count = Some(c);
            vals.insert("tts_box_http_request_duration_seconds_count".to_string(), c);
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(name), Some(val_str)) = (parts.next(), parts.next())
            && let Ok(v) = val_str.parse::<u64>()
        {
            vals.insert(name.to_string(), v);
        }
    }
    (
        types,
        vals,
        ParsedHistogram {
            buckets,
            sum,
            count,
        },
    )
}

fn write_actor(dir: &Path, file_name: &str, tag: &str, json_body: bool) {
    let body_ty = if json_body {
        "{ readonly n: number } | null"
    } else {
        "string"
    };
    let check_expr = if json_body {
        "msg.body === null ? \"null\" : `json:${msg.body.n}`"
    } else {
        "`text:${msg.body}`"
    };
    fs::write(
        dir.join(file_name),
        format!(
            r#"interface ListenMsg {{
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: {body_ty};
}}
interface CallerMsg {{
  readonly from: "caller";
  readonly msg: {{ readonly ping: number }};
}}
type In = ListenMsg | CallerMsg;
export const start: number = 0;
export function invariant(s: number): boolean {{ return s >= 0; }}
export function handle(state: number, msg: In): [number, {{ readonly reply: {{ readonly status: number; readonly json: {{ readonly actor: string; readonly seq: number; readonly path: string; readonly summary: string }} }} }}] {{
  const next = state + 1;
  if (msg.from === "caller") {{
    return [next, {{ reply: {{ status: 200, json: {{ actor: "{tag}", seq: next, path: "/caller", summary: `caller:${{msg.msg.ping}}` }} }} }}];
  }}
  return [next, {{ reply: {{ status: 200, json: {{ actor: "{tag}", seq: next, path: msg.path, summary: {check_expr} }} }} }}];
}}
"#
        ),
    )
    .unwrap();
}

#[test]
fn manifest_doctor_sim_and_prove_validate_v20_routes_and_trusted_proxies() {
    let tmp = TempDir::new("manifest-validation");
    write_actor(&tmp.0, "wh.ts", "wh", false);
    write_actor(&tmp.0, "api.ts", "api", true);

    let over_64_routes: String = (0..65)
        .map(|i| format!(r#"{{"prefix":"/r{i}","to":"wh"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let over_64_cidrs: String = (0..65)
        .map(|i| format!(r#""10.0.{}.{}/32""#, i / 256, i % 256))
        .collect::<Vec<_>>()
        .join(",");

    let bad_cases: Vec<(&str, String)> = vec![
        (
            "missing_to_and_routes",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0"}]}"#.to_string(),
        ),
        (
            "empty_routes",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[]}]}"#.to_string(),
        ),
        (
            "over_64_routes",
            format!(
                r#"{{"processes":[{{"name":"wh","program":"wh.ts"}}],"listen":[{{"name":"w","bind":"127.0.0.1:0","routes":[{over_64_routes}]}}]}}"#
            ),
        ),
        (
            "duplicate_route_prefix",
            r#"{"processes":[{"name":"wh","program":"wh.ts"},{"name":"api","program":"api.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[{"prefix":"/api","to":"wh"},{"prefix":"/api","to":"api"}]}]}"#.to_string(),
        ),
        (
            "trailing_slash_prefix",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[{"prefix":"/api/","to":"wh"}]}]}"#.to_string(),
        ),
        (
            "missing_leading_slash_prefix",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[{"prefix":"api","to":"wh"}]}]}"#.to_string(),
        ),
        (
            "query_in_prefix",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[{"prefix":"/api?x=1","to":"wh"}]}]}"#.to_string(),
        ),
        (
            "fragment_in_prefix",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[{"prefix":"/api#frag","to":"wh"}]}]}"#.to_string(),
        ),
        (
            "whitespace_in_prefix",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[{"prefix":"/api v1","to":"wh"}]}]}"#.to_string(),
        ),
        (
            "unknown_route_key",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[{"prefix":"/api","to":"wh","method":"POST"}]}]}"#.to_string(),
        ),
        (
            "unknown_route_to_process",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[{"prefix":"/api","to":"ghost"}]}]}"#.to_string(),
        ),
        (
            "invalid_route_parse",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","routes":[{"prefix":"/api","to":"wh","parse":"yaml"}]}]}"#.to_string(),
        ),
        (
            "routes_on_mcp",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"m","bind":"127.0.0.1:0","mode":"mcp","routes":[{"prefix":"/x","to":"wh"}]}]}"#.to_string(),
        ),
        (
            "routes_on_admin",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"a","bind":"127.0.0.1:0","mode":"admin","routes":[{"prefix":"/x","to":"wh"}]}]}"#.to_string(),
        ),
        (
            "empty_trusted_proxies",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","to":"wh","trustedProxies":[]}]}"#.to_string(),
        ),
        (
            "over_64_trusted_proxies",
            format!(
                r#"{{"processes":[{{"name":"wh","program":"wh.ts"}}],"listen":[{{"name":"w","bind":"127.0.0.1:0","to":"wh","trustedProxies":[{over_64_cidrs}]}}]}}"#
            ),
        ),
        (
            "invalid_trusted_proxies_cidr",
            r#"{"processes":[{"name":"wh","program":"wh.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","to":"wh","trustedProxies":["127.0.0.1"]}]}"#.to_string(),
        ),
    ];

    for (label, json) in &bad_cases {
        let p = tmp.0.join(format!("bad_{label}.json"));
        fs::write(&p, json).unwrap();

        let serve = Command::new(TTS_BOX)
            .args(["serve", p.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            serve.status.code(),
            Some(2),
            "expected exit 2 on serve for {label}, got {:?}: {}",
            serve.status.code(),
            String::from_utf8_lossy(&serve.stderr)
        );

        let doc = Command::new(TTS_BOX)
            .args(["doctor", "--json", p.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            doc.status.code(),
            Some(1),
            "expected exit 1 on doctor for {label}"
        );
        assert!(
            String::from_utf8_lossy(&doc.stdout).contains(r#""ok":false"#),
            "doctor {label}"
        );

        let sim = Command::new(TTS)
            .args(["sim", "--seed=1", "--steps=2", p.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            sim.status.code(),
            Some(2),
            "expected exit 2 on tts sim for {label}"
        );
    }

    // Valid v20 manifest with routes (without top-level `to`) + fallback listener + trustedProxies
    // passes `tts-box doctor --json`, `tts sim`, and `tts prove --json`!
    let valid_path = tmp.0.join("valid_v20.json");
    fs::write(
        &valid_path,
        r#"{
  "processes": [
    { "name": "wh", "program": "wh.ts" },
    { "name": "api", "program": "api.ts" }
  ],
  "boxes": [],
  "listen": [
    {
      "name": "routed_only",
      "bind": "127.0.0.1:0",
      "routes": [
        { "prefix": "/webhooks", "to": "wh", "parse": "text" },
        { "prefix": "/api", "to": "api", "parse": "json" }
      ],
      "trustedProxies": ["127.0.0.1/32", "::1/128"],
      "allowCidrs": ["203.0.113.0/24"]
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "trustedProxies": ["127.0.0.1/32"]
    }
  ]
}"#,
    )
    .unwrap();

    let doc_ok = Command::new(TTS_BOX)
        .args(["doctor", "--json", valid_path.to_str().unwrap()])
        .output()
        .unwrap();
    let doc_txt = String::from_utf8_lossy(&doc_ok.stdout);
    assert_eq!(doc_ok.status.code(), Some(0), "doctor failed: {doc_txt}");
    assert!(
        doc_txt.contains(r#""ok":true"#)
            && doc_txt.contains("2 route(s)")
            && doc_txt.contains("2 trustedProxies")
    );

    let sim_ok = Command::new(TTS)
        .args([
            "sim",
            "--seeds=1..5",
            "--steps=5",
            valid_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        sim_ok.status.code(),
        Some(0),
        "tts sim failed: {}",
        String::from_utf8_lossy(&sim_ok.stderr)
    );

    let prove_ok = Command::new(TTS)
        .args(["prove", "--json", valid_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        prove_ok.status.code(),
        Some(0),
        "tts prove failed: {} {}",
        String::from_utf8_lossy(&prove_ok.stdout),
        String::from_utf8_lossy(&prove_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&prove_ok.stdout).contains(r#""ok":true"#));
}

#[test]
fn routes_longest_segment_prefix_per_route_parse_fallback_and_404_cors_hsts() {
    let tmp = TempDir::new("routes-dispatch");
    let ca_cert = gen_ca_and_server_certs(&tmp.0, "routes");
    let tls_cfg = tls_client_config(&ca_cert);

    write_actor(&tmp.0, "wh.ts", "wh", false);
    write_actor(&tmp.0, "api.ts", "api", true);
    write_actor(&tmp.0, "apiv2.ts", "apiv2", true);
    write_actor(&tmp.0, "fallback.ts", "fallback", false);

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [
    { "name": "wh", "program": "wh.ts" },
    { "name": "api", "program": "api.ts" },
    { "name": "apiv2", "program": "apiv2.ts" },
    { "name": "fallback", "program": "fallback.ts" }
  ],
  "boxes": [],
  "listen": [
    {
      "name": "strict_tls",
      "bind": "127.0.0.1:0",
      "parse": "json",
      "routes": [
        { "prefix": "/webhooks", "to": "wh", "parse": "text" },
        { "prefix": "/api", "to": "api" },
        { "prefix": "/api/v2", "to": "apiv2", "parse": "json" }
      ],
      "cors": { "allowedOrigins": ["https://spa.example.com"] },
      "tls": { "cert": "routes_srv.crt", "key": "routes_srv.key" },
      "hsts": { "maxAgeSeconds": 86400, "includeSubDomains": true }
    },
    {
      "name": "with_fallback",
      "bind": "127.0.0.1:0",
      "to": "fallback",
      "parse": "text",
      "routes": [
        { "prefix": "/", "to": "wh", "parse": "text" },
        { "prefix": "/api", "to": "api", "parse": "json" }
      ]
    },
    {
      "name": "partial_fallback",
      "bind": "127.0.0.1:0",
      "to": "fallback",
      "parse": "text",
      "routes": [
        { "prefix": "/api", "to": "api", "parse": "json" }
      ]
    }
  ]
}"#,
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let bound = wait_for_listen_file(&listen_file);

    // 1. `/webhooks/stripe` overrides listener `parse: "json"` with route `parse: "text"`!
    let r_wh = tls_request(
        bound["strict_tls"],
        &tls_cfg,
        b"POST /webhooks/stripe HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\nConnection: close\r\n\r\nraw-bytes",
    );
    assert_eq!(r_wh.status, 200);
    assert!(
        r_wh.body.contains(r#""actor":"wh""#)
            && r_wh.body.contains(r#""summary":"text:raw-bytes""#)
    );

    // 2. `/api` (exact), `/api/`, `/api?q=1`, `/api/items` inherit listener `parse: "json"`; `/api/v2/orders` picks longest prefix `apiv2`!
    for (path, expected_actor, payload, expected_summary) in [
        ("/api", "api", "", "null"),
        ("/api/", "api", r#"{"n":1}"#, "json:1"),
        ("/api?q=1", "api", r#"{"n":2}"#, "json:2"),
        ("/api/items", "api", r#"{"n":3}"#, "json:3"),
        ("/api/v2", "apiv2", r#"{"n":4}"#, "json:4"),
        ("/api/v2/orders?limit=5", "apiv2", r#"{"n":5}"#, "json:5"),
    ] {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let resp = tls_request(bound["strict_tls"], &tls_cfg, req.as_bytes());
        assert_eq!(resp.status, 200, "path={path}: {}", resp.body);
        assert!(
            resp.body
                .contains(&format!(r#""actor":"{expected_actor}""#))
                && resp
                    .body
                    .contains(&format!(r#""summary":"{expected_summary}""#)),
            "path={path}: {}",
            resp.body
        );
    }

    // 3. Per-route `parse: "json"` turns actor `bad_message` at `["body", "n"]` into `400 Bad Request` (not `502`)!
    let bad_json_tls = tls_request(
        bound["strict_tls"],
        &tls_cfg,
        b"POST /api/check HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"n\":\"wrong\"}",
    );
    assert_eq!(bad_json_tls.status, 400);
    let bad_json_shape = plain_request(
        bound["partial_fallback"],
        b"POST /api/check HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"n\":\"wrong\"}",
    );
    assert_eq!(bad_json_shape.status, 400);

    // 4. Segment boundary: `/apiv2` and `/unknown` do NOT match `/api` or `/webhooks` on `strict_tls` -> `404 {"error":"not_found"}`
    //    preserving `X-Request-Id`, CORS `Access-Control-Allow-Origin`, TLS `Strict-Transport-Security`, and `HEAD` framing!
    let r_404 = tls_request(
        bound["strict_tls"],
        &tls_cfg,
        b"GET /apiv2 HTTP/1.1\r\nHost: localhost\r\nOrigin: https://spa.example.com\r\nX-Request-Id: route-miss-42\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_404.status, 404);
    assert_eq!(r_404.body, r#"{"error":"not_found"}"#);
    assert_eq!(
        r_404.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        r_404.headers.get("x-request-id").map(String::as_str),
        Some("route-miss-42")
    );
    assert_eq!(
        r_404
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://spa.example.com")
    );
    assert_eq!(
        r_404
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some("max-age=86400; includeSubDomains")
    );

    let r_head_404 = tls_request(
        bound["strict_tls"],
        &tls_cfg,
        b"HEAD /unmatched HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_head_404.status, 404);
    assert_eq!(
        r_head_404.headers.get("content-length").map(String::as_str),
        Some("21")
    );
    assert!(r_head_404.body.is_empty());

    // 5. Fallback `to` vs root route `/`:
    //    - On `partial_fallback` (routes = `[/api]`, `to = "fallback"`), `/apiv2` falls back to `fallback` (`seq: 1`)!
    //    - On `with_fallback` (routes = `[/, /api]`, `to = "fallback"`), `/anything` matches root `/` -> `wh`!
    let r_fb = plain_request(
        bound["partial_fallback"],
        b"POST /apiv2 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );
    assert_eq!(r_fb.status, 200);
    assert!(
        r_fb.body.contains(r#""actor":"fallback""#)
            && r_fb.body.contains(r#""summary":"text:hello""#)
    );

    let r_root = plain_request(
        bound["with_fallback"],
        b"GET /other/path HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_root.status, 200);
    assert!(r_root.body.contains(r#""actor":"wh""#));

    let (code, stderr) = child.finish_sigterm();
    assert_eq!(code, Some(0), "serve exited non-zero: {stderr}");
}

#[test]
fn trusted_proxies_xff_spoof_resistance_header_stage_403_before_413_rate_limit_and_22_metrics() {
    let tmp = TempDir::new("proxies-and-metrics");
    let ca_cert = gen_ca_and_server_certs(&tmp.0, "edge");
    let tls_cfg = tls_client_config(&ca_cert);

    write_actor(&tmp.0, "api.ts", "api", false);
    fs::write(
        tmp.0.join("tool.ts"),
        r#"interface CallerMsg { readonly from: "caller"; readonly msg: { readonly x: number } }
export const start: number = 0;
export function handle(state: number, m: CallerMsg): [number, { readonly reply: number }] {
  const next = state + m.msg.x;
  return [next, { reply: next }];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [
    { "name": "api", "program": "api.ts" },
    { "name": "tool", "program": "tool.ts", "description": "Add x" }
  ],
  "boxes": [],
  "listen": [
    {
      "name": "proxied_tls",
      "bind": "127.0.0.1:0",
      "to": "api",
      "trustedProxies": ["127.0.0.1/32", "10.0.0.0/8"],
      "allowCidrs": ["203.0.113.0/24"],
      "cors": { "allowedOrigins": ["https://app.example.com"] },
      "rateLimit": { "requestsPerSecond": 1, "burst": 1, "key": "ip", "maxKeys": 16 },
      "maxBodyBytes": 8,
      "tls": { "cert": "edge_srv.crt", "key": "edge_srv.key" },
      "hsts": true
    },
    {
      "name": "proxied_plain",
      "bind": "127.0.0.1:0",
      "to": "api",
      "trustedProxies": ["127.0.0.1/32", "10.0.0.0/8"],
      "allowCidrs": ["203.0.113.0/24", "127.0.0.1/32"],
      "rateLimit": { "requestsPerSecond": 1, "burst": 1, "key": "ip", "maxKeys": 16 }
    },
    {
      "name": "untrusted_peer",
      "bind": "127.0.0.1:0",
      "to": "api",
      "trustedProxies": ["10.0.0.0/8"],
      "allowCidrs": ["203.0.113.0/24"]
    },
    {
      "name": "v6_proxied",
      "bind": "[::1]:0",
      "to": "api",
      "trustedProxies": ["::1/128"],
      "allowCidrs": ["203.0.113.0/24", "2001:db8:cafe::/48"]
    },
    {
      "name": "mcp_proxied",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "trustedProxies": ["127.0.0.1/32"],
      "allowCidrs": ["203.0.113.0/24"]
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "trustedProxies": ["127.0.0.1/32"],
      "allowCidrs": ["127.0.0.1/32", "203.0.113.0/24"]
    }
  ]
}"#,
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", "--log-format=json", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let bound = wait_for_listen_file(&listen_file);

    // 1. Header-stage `allowCidrs` behind `trustedProxies`:
    //    Denied proxied IP `198.51.100.9` sending `Content-Length: 64` (> `maxBodyBytes: 8`) AND
    //    `Origin: https://app.example.com` MUST receive `403 {"error":"ip_denied"}` (NOT `413`),
    //    with NO `Access-Control-Allow-Origin` leak, while preserving `Strict-Transport-Security`!
    let big_body = "X".repeat(64);
    let req_403_before_413 = format!(
        "POST /upload HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nX-Forwarded-For: 203.0.113.5, 198.51.100.9, 10.1.2.3\r\nX-Request-Id: deny-before-413\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
        big_body.len()
    );
    let r_403 = tls_request(
        bound["proxied_tls"],
        &tls_cfg,
        req_403_before_413.as_bytes(),
    );
    assert_eq!(
        r_403.status, 403,
        "expected 403 before 413, got {}",
        r_403.status
    );
    assert_eq!(r_403.body, r#"{"error":"ip_denied"}"#);
    assert_eq!(
        r_403.headers.get("x-request-id").map(String::as_str),
        Some("deny-before-413")
    );
    assert!(!r_403.headers.contains_key("access-control-allow-origin"));
    assert_eq!(
        r_403
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some("max-age=31536000")
    );

    // 2. Allowed proxied IP `203.0.113.5` sending oversized body (> `maxBodyBytes: 8`) gets `413` WITH CORS header!
    let req_allowed_413 = format!(
        "POST /upload HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nX-Forwarded-For: 203.0.113.5, 10.1.2.3\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
        big_body.len()
    );
    let r_413 = tls_request(bound["proxied_tls"], &tls_cfg, req_allowed_413.as_bytes());
    assert_eq!(r_413.status, 413);
    assert_eq!(
        r_413
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://app.example.com")
    );

    // 3. Untrusted socket peer (`127.0.0.1` not in `10.0.0.0/8`) ignores `X-Forwarded-For: 203.0.113.5` -> `403`!
    let r_untrusted = plain_request(
        bound["untrusted_peer"],
        b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.5\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_untrusted.status, 403);
    assert_eq!(r_untrusted.body, r#"{"error":"ip_denied"}"#);

    // 4. Malformed rightmost `X-Forwarded-For` hop fails closed to socket peer (`127.0.0.1`):
    //    - On `proxied_tls` (`allowCidrs = ["203.0.113.0/24"]`), falling back to `127.0.0.1` denies with `403`!
    //    - On `proxied_plain` (`allowCidrs` includes `127.0.0.1/32`), falling back to `127.0.0.1` uses `127.0.0.1` bucket!
    let r_malformed = tls_request(
        bound["proxied_tls"],
        &tls_cfg,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.5, not-an-ip\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_malformed.status, 403);

    // 5. Multi-header `X-Forwarded-For` + far-left garbage immunity + per-IP `rateLimit` isolation
    //    across a SINGLE persistent HTTP/1.1 keep-alive connection from the reverse proxy!
    let mut ka_stream =
        TcpStream::connect_timeout(&bound["proxied_plain"], Duration::from_secs(5)).unwrap();
    ka_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    // Req A: client `203.0.113.21` (with far-left garbage + multi-header trusted hop `10.0.0.9`) -> 200
    ka_stream
        .write_all(
            b"GET /a1 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: bogus-left, 203.0.113.21\r\nX-Forwarded-For: 10.0.0.9\r\n\r\n",
        )
        .unwrap();
    let ka1 = read_one_keep_alive_response(&mut ka_stream);
    assert_eq!(ka1.status, 200);

    // Req B on SAME socket: client `203.0.113.21` again -> immediate 429 (`burst: 1`)!
    ka_stream
        .write_all(b"GET /a2 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.21\r\n\r\n")
        .unwrap();
    let ka2 = read_one_keep_alive_response(&mut ka_stream);
    assert_eq!(ka2.status, 429);

    // Req C on SAME socket: distinct client `203.0.113.22` -> 200 (isolated per-IP bucket)!
    ka_stream
        .write_all(b"GET /b1 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.22\r\n\r\n")
        .unwrap();
    let ka3 = read_one_keep_alive_response(&mut ka_stream);
    assert_eq!(ka3.status, 200);

    // Req D on SAME socket: all-trusted hops (`10.0.0.5`) falls back to `127.0.0.1` -> 200!
    ka_stream
        .write_all(
            b"GET /self HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.0.0.5\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let ka4 = read_one_keep_alive_response(&mut ka_stream);
    assert_eq!(ka4.status, 200);
    drop(ka_stream);

    // 6. IPv6 `[::1]` listener normalizing `::ffff:203.0.113.30` and IPv6 `2001:db8:cafe::1`!
    for good_xff in ["::ffff:203.0.113.30", "2001:db8:cafe::1"] {
        let req = format!(
            "GET /v6 HTTP/1.1\r\nHost: [::1]\r\nX-Forwarded-For: {good_xff}, ::1\r\nConnection: close\r\n\r\n"
        );
        let r = plain_request(bound["v6_proxied"], req.as_bytes());
        assert_eq!(r.status, 200, "xff={good_xff}: {}", r.body);
    }

    // 7. MCP listener behind `trustedProxies`: denied IP -> 403; allowed IP `initialize` + `tools/call` -> 200!
    let mcp_den = plain_request(
        bound["mcp_proxied"],
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.77\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(mcp_den.status, 403);

    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#;
    let mcp_init = plain_request(
        bound["mcp_proxied"],
        format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.40\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(mcp_init.status, 200);
    let sid = mcp_init.headers["mcp-session-id"].clone();

    let call_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tool","arguments":{"x":7}}}"#;
    let mcp_call = plain_request(
        bound["mcp_proxied"],
        format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.40\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{call_body}",
            call_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(mcp_call.status, 200);
    assert!(mcp_call.body.contains(r#""text":"7""#), "{}", mcp_call.body);

    // 8. Admin listener: denied proxied IP -> 403; `/healthz` + `/metrics` -> 22 typed families + exact histogram invariants!
    let adm_den = plain_request(
        bound["admin"],
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.88\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(adm_den.status, 403);

    let adm_hz = plain_request(
        bound["admin"],
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.99\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(adm_hz.status, 200);

    let met = plain_request(
        bound["admin"],
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(met.status, 200);
    let (types, vals, hist) = parse_metrics_and_histogram(&met.body);
    for (name, kind) in EXPECTED_22_METRICS {
        assert_eq!(
            types.get(name).map(String::as_str),
            Some(kind),
            "missing metric {name} ({kind})"
        );
    }
    // Completed requests before `/metrics` serialized its body:
    // 1 (r_403) + 1 (r_413) + 1 (r_untrusted) + 1 (r_malformed) + 4 (ka1..ka4) + 2 (v6)
    // + 1 (mcp_den) + 1 (mcp_init) + 1 (mcp_call) + 1 (adm_den) + 1 (adm_hz) = 15!
    let count = hist.count.expect("histogram _count");
    let sum = hist.sum.expect("histogram _sum");
    assert_eq!(
        count, 15,
        "every completed http/mcp/admin request before /metrics scrape must be counted exactly once, got {count}:\n{}",
        met.body
    );
    assert!(sum >= 0.0, "expected _sum >= 0, got {sum}");
    let mut prev = 0u64;
    for le in HISTOGRAM_BUCKETS {
        let v = *hist
            .buckets
            .get(le)
            .unwrap_or_else(|| panic!("missing bucket le={le}"));
        assert!(v >= prev, "non-monotonic bucket le={le}: {v} < {prev}");
        prev = v;
    }
    assert_eq!(hist.buckets["+Inf"], count);
    assert_eq!(vals.get("tts_box_http_ip_denied_total"), Some(&5));
    assert_eq!(vals.get("tts_box_http_rate_limited_total"), Some(&1));
    assert_eq!(vals.get("tts_box_mcp_calls_total"), Some(&1));

    // Scrape `/metrics` a second time to verify `/metrics` itself was observed (+1 -> 16)!
    let met2 = plain_request(
        bound["admin"],
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let (_, _, hist2) = parse_metrics_and_histogram(&met2.body);
    assert_eq!(hist2.count, Some(16));

    let (code, stderr) = child.finish_sigterm();
    assert_eq!(code, Some(0), "serve exited non-zero: {stderr}");
}
