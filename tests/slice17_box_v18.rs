//! Integration tests for `v0.17.0` (Slice 17) Box Contract v18:
//! - Outbound `http[].retry` (manifest validation & refusals, idempotent `GET`/`HEAD`/`PUT`/`DELETE`
//!   retries across `503`/`429`/TCP reset, non-retried `POST`/`PATCH`, non-retried local/framing
//!   errors, deadline bounding, compatibility with `http[].keepAlive`, and
//!   `tts_box_http_outbound_retries_total`)
//! - Online WAL auto-compaction (`limits.compactEvery`: manifest validation & refusals, online
//!   compaction with & without `snapshotEvery`, `wal_compact` JSON log events,
//!   `tts_box_wal_compactions_total`, `tts-box wal verify --json` + `tts-box replay`, preservation
//!   of `Map`-state actor turns and open pending workflow turns across crash recovery)
//! - Host-edge HSTS (`listen[].hsts`: TLS-only enforcement, `true`/`false`/object forms, emission
//!   across `"http"`, `"mcp"`, and `"admin"` listeners including CORS and host-edge errors)
//! - 18-metric Prometheus `GET /metrics` & `tts sim` / `tts prove` / `tts-box doctor --json`

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

const EXPECTED_18_METRICS: [(&str, &str); 18] = [
    ("tts_box_http_requests_total", "counter"),
    ("tts_box_http_auth_failures_total", "counter"),
    ("tts_box_http_rate_limited_total", "counter"),
    ("tts_box_http_outbound_requests_total", "counter"),
    ("tts_box_http_outbound_errors_total", "counter"),
    ("tts_box_http_outbound_pool_reuses_total", "counter"),
    ("tts_box_http_outbound_retries_total", "counter"),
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
            std::env::temp_dir().join(format!("tts-s17-v18-{tag}-{}-{id}", std::process::id()));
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

    fn kill_sigkill(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn finish_sigterm(mut self) -> (Option<i32>, Vec<u8>, String) {
        let mut child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is our live child process; `SIGTERM` initiates clean drain.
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

fn minimal_actor_ts() -> &'static str {
    r#"
type Msg = { readonly from: "caller"; readonly msg: number }
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, _msg: Msg): [number, { readonly reply: { readonly status: number; readonly body: string } }] {
  return [state + 1, { reply: { status: 200, body: "ok" } }];
}
"#
}

#[test]
fn manifest_refuses_invalid_retry_compact_every_and_hsts_and_accepts_v18_in_sim_prove_doctor() {
    let tmp = TempDir::new("manifest-v18");
    let actor = tmp.0.join("actor.ts");
    fs::write(&actor, minimal_actor_ts()).unwrap();
    let certs = gen_certs(&tmp.0, "m18");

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
            "{label}: expected exit 2, got {:?}, stderr={}",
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
    };

    // 1. `http[].retry` refusals
    for (label, bad_retry) in [
        ("retry-bool", "true"),
        ("retry-empty-obj", "{}"),
        ("retry-attempts-1", r#"{"maxAttempts":1}"#),
        ("retry-attempts-6", r#"{"maxAttempts":6}"#),
        ("retry-attempts-frac", r#"{"maxAttempts":2.5}"#),
        (
            "retry-init-low",
            r#"{"maxAttempts":3,"initialBackoffMs":9}"#,
        ),
        (
            "retry-init-high",
            r#"{"maxAttempts":3,"initialBackoffMs":5001}"#,
        ),
        ("retry-max-low", r#"{"maxAttempts":3,"maxBackoffMs":9}"#),
        (
            "retry-max-high",
            r#"{"maxAttempts":3,"maxBackoffMs":30001}"#,
        ),
        (
            "retry-init-gt-max-explicit",
            r#"{"maxAttempts":3,"initialBackoffMs":200,"maxBackoffMs":100}"#,
        ),
        (
            "retry-default-init-gt-max",
            r#"{"maxAttempts":3,"maxBackoffMs":20}"#,
        ),
        (
            "retry-statuses-empty",
            r#"{"maxAttempts":3,"retryStatuses":[]}"#,
        ),
        (
            "retry-statuses-200",
            r#"{"maxAttempts":3,"retryStatuses":[200]}"#,
        ),
        (
            "retry-statuses-dup",
            r#"{"maxAttempts":3,"retryStatuses":[503,503]}"#,
        ),
        ("retry-unknown-key", r#"{"maxAttempts":3,"jitter":true}"#),
    ] {
        let doc = format!(
            r#"{{"processes":[{{"name":"a","program":"actor.ts"}}],"listen":[{{"name":"w","bind":"127.0.0.1:0","to":"a"}}],"http":[{{"name":"u","origin":"http://127.0.0.1:9","allowPrivate":true,"retry":{bad_retry}}}],"limits":{{"deadline":1000}}}}"#
        );
        assert_refused(label, &doc);
    }

    // 2. `limits.compactEvery` refusals
    for (label, bad_ce) in [
        ("ce-zero", "0"),
        ("ce-nine", "9"),
        ("ce-over", "1000001"),
        ("ce-frac", "10.5"),
        ("ce-str", r#""10""#),
        ("ce-bool", "true"),
    ] {
        let doc = format!(
            r#"{{"processes":[{{"name":"a","program":"actor.ts"}}],"listen":[{{"name":"w","bind":"127.0.0.1:0","to":"a"}}],"limits":{{"compactEvery":{bad_ce}}}}}"#
        );
        assert_refused(label, &doc);
    }

    // 3. `listen[].hsts` refusals (including `hsts: false` when `tls` is absent!)
    for (label, bad_hsts_no_tls) in [
        ("hsts-true-no-tls", "true"),
        ("hsts-false-no-tls", "false"),
        ("hsts-obj-no-tls", r#"{"maxAgeSeconds":3600}"#),
    ] {
        let doc = format!(
            r#"{{"processes":[{{"name":"a","program":"actor.ts"}}],"listen":[{{"name":"w","bind":"127.0.0.1:0","to":"a","hsts":{bad_hsts_no_tls}}}]}}"#
        );
        assert_refused(label, &doc);
    }

    let cert_name = certs.srv_cert.file_name().unwrap().to_str().unwrap();
    let key_name = certs.srv_key.file_name().unwrap().to_str().unwrap();
    for (label, bad_hsts_with_tls) in [
        ("hsts-empty-obj", "{}"),
        ("hsts-over-max-age", r#"{"maxAgeSeconds":63072001}"#),
        ("hsts-neg-max-age", r#"{"maxAgeSeconds":-1}"#),
        ("hsts-frac-max-age", r#"{"maxAgeSeconds":1.5}"#),
        (
            "hsts-bad-subdomains",
            r#"{"maxAgeSeconds":100,"includeSubDomains":"yes"}"#,
        ),
        (
            "hsts-unknown-key",
            r#"{"maxAgeSeconds":100,"preload":true}"#,
        ),
        ("hsts-string", r#""max-age=100""#),
    ] {
        let doc = format!(
            r#"{{"processes":[{{"name":"a","program":"actor.ts"}}],"listen":[{{"name":"w","bind":"127.0.0.1:0","to":"a","tls":{{"cert":"{cert_name}","key":"{key_name}"}},"hsts":{bad_hsts_with_tls}}}]}}"#
        );
        assert_refused(label, &doc);
    }

    // 4. Valid Box Contract v18 manifest passes `tts sim`, `tts prove --json`, and `tts-box doctor --json`!
    let valid_manifest = tmp.0.join("valid_v18.json");
    fs::write(
        &valid_manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "a", "program": "actor.ts", "http": ["u"] }}],
  "boxes": [],
  "listen": [
    {{
      "name": "https_api",
      "bind": "127.0.0.1:0",
      "to": "a",
      "tls": {{ "cert": "{cert_name}", "key": "{key_name}" }},
      "hsts": {{ "maxAgeSeconds": 31536000, "includeSubDomains": true }}
    }},
    {{
      "name": "https_admin",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "tls": {{ "cert": "{cert_name}", "key": "{key_name}" }},
      "hsts": true
    }}
  ],
  "http": [
    {{
      "name": "u",
      "origin": "http://127.0.0.1:9",
      "allowPrivate": true,
      "keepAlive": true,
      "retry": {{
        "maxAttempts": 4,
        "initialBackoffMs": 10,
        "maxBackoffMs": 200,
        "retryStatuses": [408, 429, 500, 502, 503, 504]
      }}
    }}
  ],
  "limits": {{ "deadline": 2000, "waiting": 16, "snapshotEvery": 5, "compactEvery": 10 }}
}}"#
        ),
    )
    .unwrap();

    let sim_ok = Command::new(TTS)
        .args(["sim", "--seeds=1..15", valid_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        sim_ok.status.success(),
        "tts sim failed: {}",
        String::from_utf8_lossy(&sim_ok.stderr)
    );

    let prove_ok = Command::new(TTS)
        .args(["prove", "--json", valid_manifest.to_str().unwrap()])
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
        .args(["doctor", "--json", valid_manifest.to_str().unwrap()])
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

#[test]
fn outbound_http_retry_handles_idempotent_methods_non_retried_post_patch_keepalive_and_deadlines() {
    let tmp = TempDir::new("http-retry");

    let get_hits = Arc::new(AtomicUsize::new(0));
    let head_hits = Arc::new(AtomicUsize::new(0));
    let put_hits = Arc::new(AtomicUsize::new(0));
    let delete_hits = Arc::new(AtomicUsize::new(0));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let patch_hits = Arc::new(AtomicUsize::new(0));
    let bad_json_hits = Arc::new(AtomicUsize::new(0));
    let deadline_hits = Arc::new(AtomicUsize::new(0));
    let ka_conns = Arc::new(AtomicUsize::new(0));
    let ka_reqs = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    up_listener.set_nonblocking(true).unwrap();
    let up_port = up_listener.local_addr().unwrap().port();

    let ka_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    ka_listener.set_nonblocking(true).unwrap();
    let ka_port = ka_listener.local_addr().unwrap().port();

    let up_thread = {
        let get_hits = Arc::clone(&get_hits);
        let head_hits = Arc::clone(&head_hits);
        let put_hits = Arc::clone(&put_hits);
        let delete_hits = Arc::clone(&delete_hits);
        let post_hits = Arc::clone(&post_hits);
        let patch_hits = Arc::clone(&patch_hits);
        let bad_json_hits = Arc::clone(&bad_json_hits);
        let deadline_hits = Arc::clone(&deadline_hits);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match up_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        let head = String::from_utf8_lossy(&buf[..n]);
                        let first = head.lines().next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        match (method, path) {
                            ("GET", "/flaky-get") => {
                                let h = get_hits.fetch_add(1, Ordering::SeqCst) + 1;
                                if h == 1 {
                                    abort_close(stream);
                                } else if h == 2 {
                                    let _ = stream.write_all(
                                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                                    );
                                } else {
                                    let body = format!(r#"{{"method":"GET","hits":{h}}}"#);
                                    let _ = write!(
                                        stream,
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                }
                            }
                            ("HEAD", "/flaky-head") => {
                                let h = head_hits.fetch_add(1, Ordering::SeqCst) + 1;
                                if h < 2 {
                                    let _ = stream.write_all(
                                        b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    );
                                } else {
                                    let _ = stream.write_all(
                                        b"HTTP/1.1 200 OK\r\nX-Hits: 2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    );
                                }
                            }
                            ("PUT", "/flaky-put") => {
                                let h = put_hits.fetch_add(1, Ordering::SeqCst) + 1;
                                if h < 2 {
                                    let _ = stream.write_all(
                                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
                                    );
                                } else {
                                    let body = format!(r#"{{"method":"PUT","hits":{h}}}"#);
                                    let _ = write!(
                                        stream,
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                }
                            }
                            ("DELETE", "/flaky-del") => {
                                let h = delete_hits.fetch_add(1, Ordering::SeqCst) + 1;
                                if h < 2 {
                                    let _ = stream.write_all(
                                        b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                                    );
                                } else {
                                    let body = format!(r#"{{"method":"DELETE","hits":{h}}}"#);
                                    let _ = write!(
                                        stream,
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    );
                                }
                            }
                            ("POST", "/never-retry") => {
                                let h = post_hits.fetch_add(1, Ordering::SeqCst) + 1;
                                let body = format!(r#"{{"postHits":{h}}}"#);
                                let _ = write!(
                                    stream,
                                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                            }
                            ("PATCH", "/never-retry-rst") => {
                                patch_hits.fetch_add(1, Ordering::SeqCst);
                                abort_close(stream);
                            }
                            ("GET", "/bad-json") => {
                                bad_json_hits.fetch_add(1, Ordering::SeqCst);
                                let _ = stream.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot-json",
                                );
                            }
                            ("GET", "/always-503") => {
                                deadline_hits.fetch_add(1, Ordering::SeqCst);
                                let _ = stream.write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                                );
                            }
                            _ => {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })
    };

    let ka_thread = {
        let ka_conns = Arc::clone(&ka_conns);
        let ka_reqs = Arc::clone(&ka_reqs);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match ka_listener.accept() {
                    Ok((mut stream, _)) => {
                        ka_conns.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        while !stop.load(Ordering::Relaxed) {
                            let mut buf = [0u8; 2048];
                            match stream.read(&mut buf) {
                                Ok(0) => break,
                                Ok(_) => {
                                    let r = ka_reqs.fetch_add(1, Ordering::SeqCst) + 1;
                                    if r < 3 {
                                        let _ = stream.write_all(
                                            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nwait",
                                        );
                                    } else {
                                        let body = format!(r#"{{"kaHits":{r}}}"#);
                                        let _ = write!(
                                            stream,
                                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                            body.len()
                                        );
                                    }
                                    let _ = stream.flush();
                                }
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })
    };

    let actor_path = tmp.0.join("gw.ts");
    fs::write(
        &actor_path,
        r#"
interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
type BodyVal = string | { readonly method?: string; readonly hits?: number; readonly kaHits?: number; readonly postHits?: number };
interface HttpReply {
  readonly from: "http";
  readonly tag: number;
  readonly ok?: { readonly status: number; readonly headers: [string, string][]; readonly body: BodyVal };
  readonly error?: string;
}
type Msg = ListenMsg | HttpReply;
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.from === "listen") {
    const t = state + 1;
    if (msg.path === "/get") return [t, { http: { origin: "up", method: "GET", path: "/flaky-get", tag: t } }];
    if (msg.path === "/head") return [t, { http: { origin: "up", method: "HEAD", path: "/flaky-head", tag: t } }];
    if (msg.path === "/put") return [t, { http: { origin: "up", method: "PUT", path: "/flaky-put", body: "x", tag: t } }];
    if (msg.path === "/del") return [t, { http: { origin: "up", method: "DELETE", path: "/flaky-del", tag: t } }];
    if (msg.path === "/post") return [t, { http: { origin: "up", method: "POST", path: "/never-retry", json: { a: 1 }, tag: t } }];
    if (msg.path === "/patch") return [t, { http: { origin: "up", method: "PATCH", path: "/never-retry-rst", body: "p", tag: t } }];
    if (msg.path === "/bad-path") return [t, { http: { origin: "up", method: "GET", path: "/../secret", tag: t } }];
    if (msg.path === "/bad-json") return [t, { http: { origin: "up", method: "GET", path: "/bad-json", parse: "json", tag: t } }];
    if (msg.path === "/deadline") return [t, { http: { origin: "tight", method: "GET", path: "/always-503", tag: t } }];
    return [t, { http: { origin: "ka", method: "GET", path: "/ka", tag: t } }];
  }
  if (msg.ok !== undefined) {
    return [state, { reply: { status: msg.ok.status, json: { body: msg.ok.body } } }];
  }
  return [state, { reply: { status: 502, json: { error: msg.error === undefined ? "unknown" : msg.error } } }];
}
"#,
    )
    .unwrap();

    let manifest_path = tmp.0.join("manifest.json");
    fs::write(
        &manifest_path,
        format!(
            r#"{{
  "processes": [{{ "name": "gw", "program": "gw.ts", "http": ["up", "tight", "ka"] }}],
  "boxes": [],
  "listen": [
    {{ "name": "api", "bind": "127.0.0.1:0", "to": "gw" }},
    {{ "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }}
  ],
  "http": [
    {{
      "name": "up",
      "origin": "http://127.0.0.1:{up_port}",
      "allowPrivate": true,
      "retry": {{ "maxAttempts": 4, "initialBackoffMs": 10, "maxBackoffMs": 40 }}
    }},
    {{
      "name": "tight",
      "origin": "http://127.0.0.1:{up_port}",
      "allowPrivate": true,
      "timeoutMs": 130,
      "retry": {{ "maxAttempts": 5, "initialBackoffMs": 70, "maxBackoffMs": 500, "retryStatuses": [503] }}
    }},
    {{
      "name": "ka",
      "origin": "http://127.0.0.1:{ka_port}",
      "allowPrivate": true,
      "keepAlive": true,
      "retry": {{ "maxAttempts": 4, "initialBackoffMs": 10, "maxBackoffMs": 40, "retryStatuses": [429] }}
    }}
  ],
  "limits": {{ "deadline": 4000, "waiting": 32 }}
}}"#
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest_path.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_for_listen_file(&listen_file);
    let api = addrs["api"];
    let admin = addrs["admin"];

    // 1. Idempotent GET retries across TCP RST (1) + 503 (2) -> 200 on attempt 3 (2 retries)
    let r_get = plain_request(
        api,
        b"GET /get HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_get.status, 200, "{}", r_get.body);
    assert_eq!(get_hits.load(Ordering::SeqCst), 3);

    // 2. Idempotent HEAD, PUT, DELETE each retry once -> 200 on attempt 2 (+3 retries = 5)
    for (p, counter) in [
        ("/head", &head_hits),
        ("/put", &put_hits),
        ("/del", &delete_hits),
    ] {
        let r = plain_request(
            api,
            format!("GET {p} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
        );
        assert_eq!(r.status, 200, "{p}: {}", r.body);
        assert_eq!(counter.load(Ordering::SeqCst), 2, "{p}");
    }

    // 3. Non-idempotent POST and PATCH are NEVER retried automatically!
    let r_post = plain_request(
        api,
        b"GET /post HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_post.status, 503);
    assert_eq!(post_hits.load(Ordering::SeqCst), 1);

    let r_patch = plain_request(
        api,
        b"GET /patch HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_patch.status, 502);
    assert!(r_patch.body.contains("network_error"));
    assert_eq!(patch_hits.load(Ordering::SeqCst), 1);

    // 4. Non-retryable `bad_path` and `bad_json` (on 200) are NEVER retried!
    let r_bp = plain_request(
        api,
        b"GET /bad-path HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_bp.status, 502);
    assert!(r_bp.body.contains("bad_path"));

    let r_bj = plain_request(
        api,
        b"GET /bad-json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_bj.status, 502);
    assert!(r_bj.body.contains("bad_json"));
    assert_eq!(bad_json_hits.load(Ordering::SeqCst), 1);

    // 5. `keepAlive: true` + `retry`: 3 requests over 1 pooled TCP socket (2 retries + 2 pool reuses!)
    let r_ka = plain_request(
        api,
        b"GET /ka HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_ka.status, 200, "{}", r_ka.body);
    assert_eq!(
        ka_conns.load(Ordering::SeqCst),
        1,
        "expected single pooled socket"
    );
    assert_eq!(ka_reqs.load(Ordering::SeqCst), 3);

    // 6. Deadline bounding (`timeoutMs: 130`, `initialBackoffMs: 70`, `maxAttempts: 5`):
    // Attempt 1 @ 0ms -> sleep 70ms -> Attempt 2 @ ~75ms -> next backoff 140ms > remaining ~55ms -> timeout!
    let t0 = Instant::now();
    let r_dl = plain_request(
        api,
        b"GET /deadline HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let elapsed = t0.elapsed();
    assert_eq!(r_dl.status, 502, "{}", r_dl.body);
    assert!(r_dl.body.contains("timeout"), "{}", r_dl.body);
    assert!(
        elapsed < Duration::from_millis(600),
        "retry backoff must be bounded by timeoutMs=130ms, took {elapsed:?}"
    );
    assert!(
        deadline_hits.load(Ordering::SeqCst) <= 2,
        "expected <= 2 hits within 130ms deadline, got {}",
        deadline_hits.load(Ordering::SeqCst)
    );

    // 7. Check `/metrics` 18 metrics: retries = 2(get)+1(head)+1(put)+1(del)+2(ka)+1(deadline) >= 7, pool_reuses >= 2
    let met = plain_request(
        admin,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(met.status, 200);
    let (mtypes, mvals) = parse_prometheus_metrics(&met.body);
    assert!(mtypes.len() >= 18);
    for (name, kind) in EXPECTED_18_METRICS {
        assert_eq!(mtypes.get(name).map(String::as_str), Some(kind), "{name}");
    }
    assert!(
        mvals["tts_box_http_outbound_retries_total"] >= 7,
        "got retries={}",
        mvals["tts_box_http_outbound_retries_total"]
    );
    assert!(
        mvals["tts_box_http_outbound_pool_reuses_total"] >= 2,
        "got pool_reuses={}",
        mvals["tts_box_http_outbound_pool_reuses_total"]
    );

    let (code, _, _) = child.finish_sigterm();
    assert_eq!(code, Some(0));
    stop.store(true, Ordering::Relaxed);
    let _ = up_thread.join();
    let _ = ka_thread.join();
}

#[test]
fn online_wal_auto_compaction_prunes_turns_preserves_map_and_pending_workflows_and_passes_verify_replay()
 {
    let tmp = TempDir::new("wal-compact-online");

    // Actor 1: plain JSON counter (snapshottable even when `snapshotEvery: 500 > compactEvery: 10`!)
    fs::write(
        tmp.0.join("cnt.ts"),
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
export function handle(state: number, _msg: ListenMsg): [number, { readonly reply: { readonly status: number; readonly json: { readonly n: number } } }] {
  const next = state + 1;
  return [next, { reply: { status: 200, json: { n: next } } }];
}
"#,
    )
    .unwrap();

    // Actor 2: `Map<string, number>` state (`snapshot` returns `bad_reply`, so all turns MUST be retained!)
    fs::write(
        tmp.0.join("kv.ts"),
        r#"
interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export const start: Map<string, number> = new Map<string, number>();
export function invariant(s: Map<string, number>): boolean { return s.size >= 0; }
export function handle(state: Map<string, number>, msg: ListenMsg): [Map<string, number>, { readonly reply: { readonly status: number; readonly json: { readonly size: number; readonly v: number } } }] {
  if (msg.method === "POST") {
    state.set(msg.path, state.size + 1);
  }
  const got = state.get(msg.path);
  return [state, { reply: { status: 200, json: { size: state.size, v: got === undefined ? 0 : got } } }];
}
"#,
    )
    .unwrap();

    // Actor 3: slow timer workflow actor to test pending-workflow retention across online compaction + SIGKILL recovery
    fs::write(
        tmp.0.join("slow.ts"),
        r#"
type Msg =
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string }
  | { readonly from: "timer"; readonly tag: number };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.from === "listen") {
    if (msg.path === "/slow") {
      return [state + 10, { timer: { afterMs: 400, tag: 1 } }];
    }
    return [state + 1, { reply: { status: 200, json: { s: state + 1 } } }];
  }
  return [state + 100, { reply: { status: 200, json: { s: state + 100 } } }];
}
"#,
    )
    .unwrap();

    let manifest_path = tmp.0.join("manifest.json");
    fs::write(
        &manifest_path,
        r#"{
  "processes": [
    { "name": "cnt", "program": "cnt.ts" },
    { "name": "kv", "program": "kv.ts" },
    { "name": "slow", "program": "slow.ts", "timer": true }
  ],
  "boxes": [],
  "listen": [
    { "name": "cnt_api", "bind": "127.0.0.1:0", "to": "cnt" },
    { "name": "kv_api", "bind": "127.0.0.1:0", "to": "kv" },
    { "name": "slow_api", "bind": "127.0.0.1:0", "to": "slow" },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ],
  "limits": { "deadline": 5000, "waiting": 32, "snapshotEvery": 500, "compactEvery": 10 }
}"#,
    )
    .unwrap();

    let db_path = tmp.0.join("wal.db");
    let listen_file = tmp.0.join("listen1.json");
    let mut child1 = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                "--log-format=json",
                manifest_path.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_for_listen_file(&listen_file);

    // 4 Map mutations on `kv` (non-snapshottable) + 2 baseline turns on `slow` + 20 turns on `cnt` = 26 turns (> 2 compactions!)
    for i in 1..=4 {
        let r = plain_request(
            addrs["kv_api"],
            format!("POST /k{i} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
        );
        assert_eq!(r.status, 200);
    }
    for _ in 1..=2 {
        let r = plain_request(
            addrs["slow_api"],
            b"POST /fast HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(r.status, 200);
    }
    for i in 1..=20 {
        let r = plain_request(
            addrs["cnt_api"],
            b"POST /inc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(r.status, 200);
        assert!(r.body.contains(&format!(r#""n":{i}"#)), "{}", r.body);
    }

    // Start an open pending workflow on `slow` (400ms timer), then trigger another online compaction via `cnt`!
    let slow_addr = addrs["slow_api"];
    let bg_slow = thread::spawn(move || {
        let _ = TcpStream::connect(slow_addr).and_then(|mut s| {
            s.write_all(b"POST /slow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
            Ok(())
        });
    });
    thread::sleep(Duration::from_millis(50));

    // Push `turns_since_compact` past 10 while `slow` has its open timer workflow!
    for _ in 1..=6 {
        let r = plain_request(
            addrs["cnt_api"],
            b"POST /inc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(r.status, 200);
    }

    let met = plain_request(
        addrs["admin"],
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(met.status, 200);
    let (_, mvals) = parse_prometheus_metrics(&met.body);
    assert!(
        mvals["tts_box_wal_compactions_total"] >= 3,
        "expected >= 3 compactions, got {}",
        mvals["tts_box_wal_compactions_total"]
    );
    assert!(
        mvals["tts_box_wal_turns"] < 15,
        "expected cnt turns pruned (< 15 retained), got {}",
        mvals["tts_box_wal_turns"]
    );

    // Grab stderr logs before SIGKILL? Wait: kill with SIGKILL mid-pending-workflow to prove crash recovery!
    let mut stderr_pipe = child1.0.as_mut().unwrap().stderr.take().unwrap();
    child1.kill_sigkill();
    let _ = bg_slow.join();
    let mut stderr1 = String::new();
    stderr_pipe.read_to_string(&mut stderr1).unwrap();
    assert!(
        stderr1
            .lines()
            .any(|l| l.contains(r#""event":"wal_compact""#) && l.contains(r#""compactedTurns":"#)),
        "expected wal_compact JSON log event in stderr: {stderr1}"
    );

    // Verify `tts-box wal verify --json` passes on the post-SIGKILL online-compacted DB (with Map + pending workflow)!
    let verify1 = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest_path.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        verify1.status.code(),
        Some(0),
        "wal verify failed after online compaction + SIGKILL: {} {}",
        String::from_utf8_lossy(&verify1.stdout),
        String::from_utf8_lossy(&verify1.stderr)
    );
    assert!(String::from_utf8_lossy(&verify1.stdout).contains(r#""ok":true"#));

    // Restart `tts-box serve --db=...`: recovers `cnt` (26), `kv` Map (4 keys), AND re-drives `slow`'s pending timer (2 + 10 + 100 = 112)!
    let listen_file2 = tmp.0.join("listen2.json");
    let child2 = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                manifest_path.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file2)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs2 = wait_for_listen_file(&listen_file2);
    // Wait for `slow`'s re-driven 400ms timer to finish (+100 -> 112)
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let met2 = plain_request(
            addrs2["admin"],
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let (_, v2) = parse_prometheus_metrics(&met2.body);
        if v2.get("tts_box_pending_workflows").copied() == Some(0) {
            break;
        }
        assert!(Instant::now() < deadline, "pending workflow did not finish");
        thread::sleep(Duration::from_millis(30));
    }

    // Check `cnt` recovered to 26 -> next increment is 27
    let r_cnt = plain_request(
        addrs2["cnt_api"],
        b"POST /inc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(r_cnt.body.contains(r#""n":27"#), "{}", r_cnt.body);

    // Check `kv` Map recovered all 4 keys (`k1`..`k4`)!
    let r_kv = plain_request(
        addrs2["kv_api"],
        b"GET /k4 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_kv.body.contains(r#""size":4"#) && r_kv.body.contains(r#""v":4"#),
        "Map actor lost state across online compaction: {}",
        r_kv.body
    );

    // Check `slow` recovered 2 + 10 + 100 = 112 -> next `/fast` is 113!
    let r_slow = plain_request(
        addrs2["slow_api"],
        b"POST /fast HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(r_slow.body.contains(r#""s":113"#), "{}", r_slow.body);

    let (code2, _, _) = child2.finish_sigterm();
    assert_eq!(code2, Some(0));

    // Final `wal verify` and `replay --process=cnt` / `--process=slow`
    let verify2 = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest_path.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(verify2.status.code(), Some(0));

    let replay_cnt = Command::new(TTS_BOX)
        .args([
            "replay",
            "--process=cnt",
            manifest_path.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(replay_cnt.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&replay_cnt.stdout).contains(r#""state":27"#),
        "{}",
        String::from_utf8_lossy(&replay_cnt.stdout)
    );
}

#[test]
fn listen_hsts_emits_header_across_https_http_mcp_admin_and_all_edge_errors() {
    let tmp = TempDir::new("hsts-edge");
    let certs = gen_certs(&tmp.0, "edge18");
    let tls_cfg = tls_client_config(&certs.ca_cert);

    fs::write(
        tmp.0.join("api.ts"),
        r#"
type Msg =
  | { readonly from: "caller"; readonly msg: { readonly x: number } }
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: { readonly x: number } | string | null };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, _msg: Msg): [number, { readonly reply: { readonly status: number; readonly json: { readonly ok: boolean } } }] {
  return [state + 1, { reply: { status: 200, json: { ok: true } } }];
}
"#,
    )
    .unwrap();

    let cert_name = certs.srv_cert.file_name().unwrap().to_str().unwrap();
    let key_name = certs.srv_key.file_name().unwrap().to_str().unwrap();
    let manifest_path = tmp.0.join("manifest.json");
    fs::write(
        &manifest_path,
        format!(
            r#"{{
  "processes": [{{ "name": "api", "program": "api.ts" }}],
  "boxes": [],
  "listen": [
    {{
      "name": "http_custom",
      "bind": "127.0.0.1:0",
      "to": "api",
      "parse": "json",
      "maxBodyBytes": 64,
      "auth": {{ "type": "bearer", "env": "S17_HSTS_TOKEN" }},
      "cors": {{ "allowedOrigins": ["https://app.example.com"] }},
      "rateLimit": {{ "requestsPerSecond": 1, "burst": 2 }},
      "tls": {{ "cert": "{cert_name}", "key": "{key_name}" }},
      "hsts": {{ "maxAgeSeconds": 86400, "includeSubDomains": true }}
    }},
    {{
      "name": "http_disabled",
      "bind": "127.0.0.1:0",
      "to": "api",
      "tls": {{ "cert": "{cert_name}", "key": "{key_name}" }},
      "hsts": false
    }},
    {{
      "name": "mcp_https",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "tls": {{ "cert": "{cert_name}", "key": "{key_name}" }},
      "hsts": true
    }},
    {{
      "name": "admin_https",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "auth": {{ "type": "bearer", "env": "S17_HSTS_TOKEN" }},
      "tls": {{ "cert": "{cert_name}", "key": "{key_name}" }},
      "hsts": {{ "maxAgeSeconds": 0, "includeSubDomains": false }}
    }}
  ],
  "limits": {{ "deadline": 3000, "waiting": 16 }}
}}"#
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest_path.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .env("S17_HSTS_TOKEN", "top-secret-hsts")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_for_listen_file(&listen_file);

    // 1. `"http"` listener with `{ maxAgeSeconds: 86400, includeSubDomains: true }`:
    let want_custom = "max-age=86400; includeSubDomains";
    // 1a. CORS 204 preflight
    let r_cors_ok = tls_request(
        addrs["http_custom"],
        &tls_cfg,
        b"OPTIONS /v1 HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_cors_ok.status, 204);
    assert_eq!(
        r_cors_ok
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_custom)
    );

    // 1b. CORS 403 forbidden preflight
    let r_cors_403 = tls_request(
        addrs["http_custom"],
        &tls_cfg,
        b"OPTIONS /v1 HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example.com\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_cors_403.status, 403);
    assert_eq!(
        r_cors_403
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_custom)
    );

    // 1c. 401 Unauthorized
    let r_401 = tls_request(
        addrs["http_custom"],
        &tls_cfg,
        b"GET /v1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_401.status, 401);
    assert_eq!(
        r_401
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_custom)
    );

    // 1d. 413 Payload Too Large (`maxBodyBytes: 64`)
    let big = "a".repeat(80);
    let r_413 = tls_request(
        addrs["http_custom"],
        &tls_cfg,
        format!(
            "POST /v1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-hsts\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
            big.len()
        )
        .as_bytes(),
    );
    assert_eq!(r_413.status, 413);
    assert_eq!(
        r_413
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_custom)
    );

    // 1e. 400 Bad JSON body (consumes burst token 1)
    let r_400 = tls_request(
        addrs["http_custom"],
        &tls_cfg,
        b"POST /v1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-hsts\r\nContent-Length: 3\r\nConnection: close\r\n\r\n{x}",
    );
    assert_eq!(r_400.status, 400);
    assert_eq!(
        r_400
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_custom)
    );

    // 1f. 200 Actor reply (consumes burst token 2)
    let r_200 = tls_request(
        addrs["http_custom"],
        &tls_cfg,
        b"POST /v1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-hsts\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"x\":1}",
    );
    assert_eq!(r_200.status, 200);
    assert_eq!(
        r_200
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_custom)
    );

    // 1g. 429 Rate Limited
    let r_429 = tls_request(
        addrs["http_custom"],
        &tls_cfg,
        b"POST /v1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-hsts\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"x\":2}",
    );
    assert_eq!(r_429.status, 429);
    assert_eq!(
        r_429
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_custom)
    );

    // 2. `"http"` listener with `hsts: false`: NO `Strict-Transport-Security` header!
    let r_disabled = tls_request(
        addrs["http_disabled"],
        &tls_cfg,
        b"GET /v1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_disabled.status, 200);
    assert!(!r_disabled.headers.contains_key("strict-transport-security"));

    // 3. `"mcp"` listener with `hsts: true` (`max-age=31536000`):
    let want_default = "max-age=31536000";
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#;
    let r_mcp_init = tls_request(
        addrs["mcp_https"],
        &tls_cfg,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(r_mcp_init.status, 200);
    assert_eq!(
        r_mcp_init
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_default)
    );

    let call_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"api","arguments":{"x":9}}}"#;
    let r_mcp_call = tls_request(
        addrs["mcp_https"],
        &tls_cfg,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{call_body}",
            call_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(r_mcp_call.status, 200);
    assert_eq!(
        r_mcp_call
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_default)
    );

    let r_mcp_404 = tls_request(
        addrs["mcp_https"],
        &tls_cfg,
        b"GET /wrong HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_mcp_404.status, 404);
    assert_eq!(
        r_mcp_404
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_default)
    );

    // 4. `"admin"` listener with `{ maxAgeSeconds: 0, includeSubDomains: false }`:
    let want_zero = "max-age=0";
    let r_adm_401 = tls_request(
        addrs["admin_https"],
        &tls_cfg,
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_adm_401.status, 401);
    assert_eq!(
        r_adm_401
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some(want_zero)
    );

    for (req_line, exp_status) in [
        ("GET /healthz HTTP/1.1", 200u16),
        ("GET /readyz HTTP/1.1", 200u16),
        ("GET /metrics HTTP/1.1", 200u16),
        ("GET /nope HTTP/1.1", 404u16),
        ("POST /healthz HTTP/1.1", 405u16),
    ] {
        let r = tls_request(
            addrs["admin_https"],
            &tls_cfg,
            format!(
                "{req_line}\r\nHost: localhost\r\nAuthorization: Bearer top-secret-hsts\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(r.status, exp_status, "{req_line}");
        assert_eq!(
            r.headers
                .get("strict-transport-security")
                .map(String::as_str),
            Some(want_zero),
            "{req_line}"
        );
    }

    let (code, _, _) = child.finish_sigterm();
    assert_eq!(code, Some(0));
}
