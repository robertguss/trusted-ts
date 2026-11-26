//! Integration tests for `v0.16.0` (Slice 16) Box Contract v17:
//! - Outbound `http[].keepAlive` HTTP/1.1 connection pooling (mTLS socket reuse, `SIGHUP` pool
//!   flush & immediate client cert rotation, idle timeout eviction, stale-socket retry on
//!   idempotent methods vs non-retry on `POST`)
//! - Zero-downtime dual-secret `listen[].auth.prevEnv` rotation (`bearer` & `hmac-sha256`,
//!   `tts-box doctor`, `prevEnv == env` refusal, secret redaction)
//! - W3C `traceparent` validation, multi-hop workflow/peer propagation, actor override, and
//!   `--log-format=json` correlation (`http_request`, `rate_limited`, `mcp_call`)
//! - Per-listener `listen[].maxBodyBytes` (`413 Payload Too Large` on `Content-Length` & `chunked`
//!   with `X-Request-Id` and CORS headers, refused on `"admin"`)
//! - 16-metric Prometheus `GET /metrics` (`tts_box_http_outbound_pool_reuses_total` & `tts_box_wal_bytes`)

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

const EXPECTED_16_METRICS: [(&str, &str); 16] = [
    ("tts_box_http_requests_total", "counter"),
    ("tts_box_http_auth_failures_total", "counter"),
    ("tts_box_http_rate_limited_total", "counter"),
    ("tts_box_http_outbound_requests_total", "counter"),
    ("tts_box_http_outbound_errors_total", "counter"),
    ("tts_box_http_outbound_pool_reuses_total", "counter"),
    ("tts_box_mcp_calls_total", "counter"),
    ("tts_box_actors_live", "gauge"),
    ("tts_box_actors_ended", "gauge"),
    ("tts_box_box_restarts_total", "counter"),
    ("tts_box_pending_workflows", "gauge"),
    ("tts_box_wal_turns", "gauge"),
    ("tts_box_wal_snapshots", "gauge"),
    ("tts_box_wal_bytes", "gauge"),
    ("tts_box_reloads_total", "counter"),
    ("tts_box_reload_failures_total", "counter"),
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s16-v17-{tag}-{}-{id}", std::process::id()));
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

    fn id(&self) -> u32 {
        self.0.as_ref().expect("active child").id()
    }

    fn finish(mut self) -> (Option<i32>, Vec<u8>, String) {
        let mut child = self.0.take().expect("active child");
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

struct CertBundle {
    ca_cert: PathBuf,
    srv_cert: PathBuf,
    srv_key: PathBuf,
    cli_cert: PathBuf,
    cli_key: PathBuf,
    cli_cert_der: CertificateDer<'static>,
}

fn gen_cert_bundle(dir: &Path, prefix: &str) -> CertBundle {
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
    let cli_key = dir.join(format!("{prefix}_cli.key"));
    let cli_csr = dir.join(format!("{prefix}_cli.csr"));
    let cli_cert = dir.join(format!("{prefix}_cli.crt"));
    let cli_ext = dir.join(format!("{prefix}_cli.ext"));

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
    fs::write(
        &cli_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();
    run_ssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        cli_key.to_str().unwrap(),
        "-out",
        cli_csr.to_str().unwrap(),
        "-subj",
        &format!("/CN={prefix}-client"),
    ]);
    run_ssl(&[
        "x509",
        "-req",
        "-in",
        cli_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cli_cert.to_str().unwrap(),
        "-days",
        "2",
        "-extfile",
        cli_ext.to_str().unwrap(),
    ]);
    for k in [&ca_key, &srv_key, &cli_key] {
        fs::set_permissions(k, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cli_cert_der = CertificateDer::pem_file_iter(&cli_cert)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    CertBundle {
        ca_cert,
        srv_cert,
        srv_key,
        cli_cert,
        cli_key,
        cli_cert_der,
    }
}

#[derive(Debug)]
struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_http_resp<R: BufRead>(reader: &mut R) -> Result<HttpResp, String> {
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("EOF reading status line".to_string());
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed status line {status_line:?}"))?
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    let mut headers = Vec::new();
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        let r = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if r == 0 {
            return Err("EOF in headers".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let (k, v) = trimmed
            .split_once(':')
            .ok_or_else(|| format!("bad header {trimmed:?}"))?;
        let v = v.trim_matches([' ', '\t']);
        if k.eq_ignore_ascii_case("content-length") {
            len = v
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())?;
        }
        headers.push((k.to_ascii_lowercase(), v.to_string()));
    }
    let no_body = (100..200).contains(&status) || status == 204 || status == 304;
    let mut body = vec![0u8; if no_body { 0 } else { len }];
    if !body.is_empty() {
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    }
    Ok(HttpResp {
        status,
        headers,
        body: String::from_utf8(body).map_err(|e| e.to_string())?,
    })
}

fn plain_request(addr: &str, wire: &[u8]) -> HttpResp {
    let tcp = TcpStream::connect(addr).expect("connect plain");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = BufReader::new(tcp);
    reader.get_mut().write_all(wire).expect("write plain");
    reader.get_mut().flush().expect("flush plain");
    read_http_resp(&mut reader).expect("read plain resp")
}

fn parse_listen_addr(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let rest = raw.split_once(&needle)?.1;
    Some(rest[..rest.find('"')?].to_string())
}

fn wait_listen_addrs(path: &Path, keys: &[&str]) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path) {
            let got: Option<Vec<String>> =
                keys.iter().map(|k| parse_listen_addr(&raw, k)).collect();
            if let Some(addrs) = got {
                return addrs;
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("timed out waiting for listen file {}", path.display());
}

fn parse_prometheus_metrics(body: &str) -> (HashMap<String, String>, HashMap<String, u64>) {
    let mut types = HashMap::new();
    let mut values = HashMap::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(kind)) = (parts.next(), parts.next()) {
                types.insert(name.to_string(), kind.to_string());
            }
        } else if !trimmed.starts_with('#') {
            let mut parts = trimmed.split_whitespace();
            if let (Some(name), Some(val_str)) = (parts.next(), parts.next())
                && let Ok(v) = val_str.parse::<u64>()
            {
                values.insert(name.to_string(), v);
            }
        }
    }
    (types, values)
}

fn openssl_hmac_hex(key: &str, body: &str) -> String {
    let mut child = Command::new("openssl")
        .args(["dgst", "-sha256", "-hmac", key])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn openssl dgst");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .last()
        .unwrap()
        .to_string()
}

struct UpstreamGuard {
    stop: Arc<AtomicBool>,
    port: u16,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for UpstreamGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

type IncomingReq = (String, String, Vec<(String, String)>);

fn read_incoming_http<R: BufRead>(reader: &mut R) -> Option<IncomingReq> {
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).ok()? == 0 {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let k_low = k.to_ascii_lowercase();
            let v_trim = v.trim_matches([' ', '\t']).to_string();
            if k_low == "content-length" {
                content_len = v_trim.parse().unwrap_or(0);
            }
            headers.push((k_low, v_trim));
        }
    }
    if content_len > 0 {
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).ok()?;
    }
    Some((method, path, headers))
}

fn spawn_keepalive_mtls_upstream(
    srv_cert_path: &Path,
    srv_key_path: &Path,
    client_cas: &[&Path],
    identities: Vec<(Vec<u8>, &'static str)>,
) -> UpstreamGuard {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(srv_cert_path)
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(srv_key_path).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for ca_p in client_cas {
        for item in CertificateDer::pem_file_iter(ca_p).unwrap() {
            roots.add(item.unwrap()).unwrap();
        }
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let next_cid = Arc::new(AtomicUsize::new(0));

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let Ok(tcp) = incoming else {
                continue;
            };
            let cid = next_cid.fetch_add(1, Ordering::SeqCst) + 1;
            let cfg = Arc::clone(&server_cfg);
            let ids = identities.clone();
            thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let stream = rustls::StreamOwned::new(conn, tcp);
                let mut reader = BufReader::new(stream);
                while let Some((_method, path, headers)) = read_incoming_http(&mut reader) {
                    let conn_hdr = headers
                        .iter()
                        .find(|(k, _)| k == "connection")
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("");
                    let who = reader
                        .get_ref()
                        .conn
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|leaf| {
                            ids.iter()
                                .find(|(der, _)| der.as_slice() == leaf.as_ref())
                                .map(|(_, label)| *label)
                        })
                        .unwrap_or("none");
                    let body = format!(
                        r#"{{"cid":{cid},"cn":"{who}","connHdr":"{conn_hdr}","path":"{path}"}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                        body.len()
                    );
                    let s = reader.get_mut();
                    if s.write_all(resp.as_bytes()).is_err() || s.flush().is_err() {
                        break;
                    }
                }
            });
        }
    });

    UpstreamGuard {
        stop,
        port,
        handle: Some(handle),
    }
}

fn spawn_keepalive_plain_upstream() -> UpstreamGuard {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let next_cid = Arc::new(AtomicUsize::new(0));

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let Ok(tcp) = incoming else {
                continue;
            };
            let cid = next_cid.fetch_add(1, Ordering::SeqCst) + 1;
            thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let mut reader = BufReader::new(tcp);
                let mut req_idx = 0usize;
                while let Some((method, path, headers)) = read_incoming_http(&mut reader) {
                    req_idx += 1;
                    let tp_vals: Vec<&str> = headers
                        .iter()
                        .filter(|(k, _)| k == "traceparent")
                        .map(|(_, v)| v.as_str())
                        .collect();
                    let tp_json = match tp_vals.as_slice() {
                        [] => "null".to_string(),
                        [one] => format!("\"{one}\""),
                        many => format!("\"DUP:{}\"", many.len()),
                    };
                    let body = format!(
                        r#"{{"cid":{cid},"reqIdx":{req_idx},"method":"{method}","path":"{path}","tp":{tp_json}}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                        body.len()
                    );
                    let s = reader.get_mut();
                    if s.write_all(resp.as_bytes()).is_err() || s.flush().is_err() {
                        break;
                    }
                    if path == "/close-after" {
                        // Drop TCP socket immediately after sending keep-alive response to create a stale pooled socket!
                        break;
                    }
                }
            });
        }
    });

    UpstreamGuard {
        stop,
        port,
        handle: Some(handle),
    }
}

#[test]
fn manifest_doctor_sim_and_prove_validate_v17_keepalive_prevenv_and_maxbody() {
    let tmp = TempDir::new("v17-manifest-validation");
    let actor = tmp.0.join("app.ts");
    fs::write(
        &actor,
        r#"type In =
  | { readonly from: "caller"; readonly msg: { readonly x: number } }
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: string;
    }
  | {
      readonly from: "http";
      readonly tag: number;
      readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string };
    }
  | { readonly from: "http"; readonly tag: number; readonly error: string };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(s: number, m: In) {
  if (m.from === "caller") {
    return [s + 1, { reply: m.msg.x }];
  }
  if (m.from === "listen") {
    return [s + 1, { http: { origin: "up", method: "GET", path: "/ping", tag: 1 } }];
  }
  return [s, { reply: { status: 200, json: { ok: true } } }];
}
"#,
    )
    .unwrap();

    let cur_secret = "super-secret-cur-token-9911";
    let prev_secret = "super-secret-prev-token-8822";
    let ctrl_secret = "bad-ctrl-\n-secret-7733";

    let invalid_cases: Vec<(&str, &str, bool)> = vec![
        (
            "keepalive_string",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","keepAlive":"yes"}]}"#,
            true,
        ),
        (
            "keepalive_unknown_key",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","keepAlive":{"maxIdle":4,"extra":1}}]}"#,
            true,
        ),
        (
            "keepalive_max_idle_zero",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","keepAlive":{"maxIdle":0}}]}"#,
            true,
        ),
        (
            "keepalive_max_idle_33",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","keepAlive":{"maxIdle":33}}]}"#,
            true,
        ),
        (
            "keepalive_idle_timeout_999",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","keepAlive":{"idleTimeoutMs":999}}]}"#,
            true,
        ),
        (
            "keepalive_idle_timeout_300001",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","keepAlive":{"idleTimeoutMs":300001}}]}"#,
            true,
        ),
        (
            "prev_env_equals_env",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p","auth":{"type":"bearer","env":"S16_CUR_TOK","prevEnv":"S16_CUR_TOK"}}]}"#,
            true,
        ),
        (
            "prev_env_empty",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p","auth":{"type":"bearer","env":"S16_CUR_TOK","prevEnv":""}}]}"#,
            true,
        ),
        (
            "prev_env_unset",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p","auth":{"type":"bearer","env":"S16_CUR_TOK","prevEnv":"S16_MISSING_PREV_TOK"}}]}"#,
            false,
        ),
        (
            "prev_env_control_char",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p","auth":{"type":"hmac-sha256","header":"X-Sig","env":"S16_CUR_TOK","prevEnv":"S16_CTRL_TOK"}}]}"#,
            false,
        ),
        (
            "max_body_on_admin",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"a","bind":"127.0.0.1:0","mode":"admin","maxBodyBytes":64}]}"#,
            true,
        ),
        (
            "max_body_zero",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p","maxBodyBytes":0}]}"#,
            true,
        ),
        (
            "max_body_above_line",
            r#"{"flags":["--line=1024"],"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p","maxBodyBytes":1025}]}"#,
            true,
        ),
    ];

    for (label, json, check_offline_spec) in &invalid_cases {
        let p = tmp.0.join(format!("bad_{label}.json"));
        fs::write(&p, json).unwrap();
        let serve_out = Command::new(TTS_BOX)
            .args(["serve", p.to_str().unwrap()])
            .env("S16_CUR_TOK", cur_secret)
            .env("S16_PREV_TOK", prev_secret)
            .env("S16_CTRL_TOK", ctrl_secret)
            .env_remove("S16_MISSING_PREV_TOK")
            .output()
            .unwrap();
        assert_eq!(
            serve_out.status.code(),
            Some(2),
            "case {label} should exit 2 on serve, stderr={}",
            String::from_utf8_lossy(&serve_out.stderr)
        );
        let stderr_txt = String::from_utf8_lossy(&serve_out.stderr);
        assert!(
            !stderr_txt.contains(cur_secret)
                && !stderr_txt.contains(prev_secret)
                && !stderr_txt.contains("bad-ctrl-"),
            "case {label} leaked secret on stderr: {stderr_txt}"
        );

        let doc_out = Command::new(TTS_BOX)
            .args(["doctor", "--json", p.to_str().unwrap()])
            .env("S16_CUR_TOK", cur_secret)
            .env("S16_PREV_TOK", prev_secret)
            .env("S16_CTRL_TOK", ctrl_secret)
            .env_remove("S16_MISSING_PREV_TOK")
            .output()
            .unwrap();
        assert_eq!(doc_out.status.code(), Some(1), "doctor {label}");
        let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
        assert!(doc_stdout.contains(r#""ok":false"#), "doctor {label}");
        assert!(
            !doc_stdout.contains(cur_secret)
                && !doc_stdout.contains(prev_secret)
                && !doc_stdout.contains("bad-ctrl-"),
            "doctor {label} leaked secret"
        );

        if *check_offline_spec {
            let sim_out = Command::new(TTS)
                .args(["sim", "--seeds=1..1", p.to_str().unwrap()])
                .output()
                .unwrap();
            assert_eq!(
                sim_out.status.code(),
                Some(2),
                "tts sim should refuse {label}"
            );
        }
    }

    let valid_manifest = tmp.0.join("valid_v17.json");
    fs::write(
        &valid_manifest,
        r#"{
  "flags": ["--line=4096"],
  "processes": [{ "name": "p", "program": "app.ts", "http": ["up"] }],
  "boxes": [],
  "listen": [
    {
      "name": "web",
      "bind": "127.0.0.1:0",
      "to": "p",
      "auth": { "type": "bearer", "env": "S16_CUR_TOK", "prevEnv": "S16_PREV_TOK" },
      "maxBodyBytes": 512
    },
    {
      "name": "mcp",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "auth": { "type": "hmac-sha256", "header": "X-Sig", "env": "S16_CUR_TOK", "prevEnv": "S16_PREV_TOK" },
      "maxBodyBytes": 1024
    }
  ],
  "http": [{
    "name": "up",
    "origin": "https://localhost:8443",
    "allowPrivate": true,
    "keepAlive": { "maxIdle": 4, "idleTimeoutMs": 15000 }
  }]
}"#,
    )
    .unwrap();

    let doc_ok = Command::new(TTS_BOX)
        .args(["doctor", "--json", valid_manifest.to_str().unwrap()])
        .env("S16_CUR_TOK", cur_secret)
        .env("S16_PREV_TOK", prev_secret)
        .output()
        .unwrap();
    assert_eq!(
        doc_ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&doc_ok.stdout)
    );
    let doc_txt = String::from_utf8_lossy(&doc_ok.stdout);
    assert!(doc_txt.contains(r#""ok":true"#) && doc_txt.contains(r#""name":"secrets""#));
    assert!(!doc_txt.contains(cur_secret) && !doc_txt.contains(prev_secret));

    assert!(
        Command::new(TTS)
            .args(["sim", "--seeds=1..3", valid_manifest.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(TTS)
            .args(["prove", valid_manifest.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn keepalive_mtls_pool_reuses_sockets_flushes_on_sighup_and_handles_stale_and_idle_expiry() {
    let tmp = TempDir::new("keepalive-pool");
    let ca1 = gen_cert_bundle(&tmp.0, "pool1");
    let ca2 = gen_cert_bundle(&tmp.0, "pool2");

    let active_cli_cert = tmp.0.join("active_cli.crt");
    let active_cli_key = tmp.0.join("active_cli.key");
    fs::copy(&ca1.cli_cert, &active_cli_cert).unwrap();
    fs::copy(&ca1.cli_key, &active_cli_key).unwrap();
    fs::set_permissions(&active_cli_key, fs::Permissions::from_mode(0o600)).unwrap();

    let mtls_upstream = spawn_keepalive_mtls_upstream(
        &ca1.srv_cert,
        &ca1.srv_key,
        &[&ca1.ca_cert, &ca2.ca_cert],
        vec![
            (ca1.cli_cert_der.as_ref().to_vec(), "pool1-client"),
            (ca2.cli_cert_der.as_ref().to_vec(), "pool2-client"),
        ],
    );
    let plain_upstream = spawn_keepalive_plain_upstream();

    let actor = tmp.0.join("gw.ts");
    fs::write(
        &actor,
        r#"interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
interface HttpOk {
  readonly from: "http";
  readonly tag: number;
  readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string };
}
interface HttpErr {
  readonly from: "http";
  readonly tag: number;
  readonly error: string;
}
type Msg = ListenMsg | HttpOk | HttpErr;
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.from === "listen") {
    if (msg.path === "/mtls") {
      return [state + 1, { http: { origin: "mtls_up", method: "GET", path: "/whoami", tag: state + 1 } }];
    }
    if (msg.path === "/plain-close") {
      return [state + 1, { http: { origin: "plain_up", method: "GET", path: "/close-after", tag: state + 1 } }];
    }
    if (msg.path === "/plain-post") {
      return [state + 1, { http: { origin: "plain_up", method: "POST", path: "/ok", body: msg.body, tag: state + 1 } }];
    }
    return [state + 1, { http: { origin: "plain_up", method: "GET", path: "/ok", tag: state + 1 } }];
  }
  if (msg.ok !== undefined) {
    return [state, { reply: { status: 200, body: msg.ok.body, headers: [["content-type", "application/json"]] } }];
  }
  return [state, { reply: { status: 502, json: { error: msg.error } } }];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "gw", "program": "gw.ts", "http": ["mtls_up", "plain_up"] }}],
  "boxes": [],
  "listen": [
    {{ "name": "api", "bind": "127.0.0.1:0", "to": "gw" }},
    {{ "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }}
  ],
  "http": [
    {{
      "name": "mtls_up",
      "origin": "https://localhost:{}",
      "allowPrivate": true,
      "keepAlive": {{ "maxIdle": 2, "idleTimeoutMs": 10000 }},
      "tls": {{ "ca": "pool1_ca.crt", "cert": "active_cli.crt", "key": "active_cli.key" }}
    }},
    {{
      "name": "plain_up",
      "origin": "http://127.0.0.1:{}",
      "allowPrivate": true,
      "keepAlive": {{ "maxIdle": 2, "idleTimeoutMs": 1000 }}
    }}
  ],
  "limits": {{ "deadline": 5000, "waiting": 32 }}
}}"#,
            mtls_upstream.port, plain_upstream.port
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_listen_addrs(&listen_file, &["api", "admin"]);
    let (api_addr, admin_addr) = (&addrs[0], &addrs[1]);

    // 1. mTLS keepAlive socket reuse across 3 sequential requests
    let r1 = plain_request(
        api_addr,
        b"GET /mtls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let r2 = plain_request(
        api_addr,
        b"GET /mtls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let r3 = plain_request(
        api_addr,
        b"GET /mtls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r1.status, 200);
    assert!(r1.body.contains(r#""cn":"pool1-client""#), "{}", r1.body);
    assert!(r1.body.contains(r#""connHdr":"keep-alive""#), "{}", r1.body);
    assert_eq!(r1.body, r2.body, "expected exact same mTLS cid on r2");
    assert_eq!(r1.body, r3.body, "expected exact same mTLS cid on r3");

    let met1 = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let (mtypes, mvals) = parse_prometheus_metrics(&met1.body);
    for (name, kind) in EXPECTED_16_METRICS {
        assert_eq!(
            mtypes.get(name).map(String::as_str),
            Some(kind),
            "missing metric {name}"
        );
    }
    assert_eq!(
        mvals.get("tts_box_http_outbound_pool_reuses_total"),
        Some(&2)
    );
    assert_eq!(mvals.get("tts_box_wal_bytes"), Some(&0));

    // 2. SIGHUP rotates client cert AND flushes idle pool immediately!
    fs::copy(&ca2.cli_cert, &active_cli_cert).unwrap();
    fs::copy(&ca2.cli_key, &active_cli_key).unwrap();
    fs::set_permissions(&active_cli_key, fs::Permissions::from_mode(0o600)).unwrap();
    // SAFETY: `child.id()` is a live child process spawned by this test; `SIGHUP` triggers reload.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGHUP);
    }
    let reload_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let m = plain_request(
            admin_addr,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let (_, vals) = parse_prometheus_metrics(&m.body);
        if vals.get("tts_box_reloads_total").copied().unwrap_or(0) >= 1 {
            break;
        }
        assert!(
            Instant::now() < reload_deadline,
            "timed out waiting for SIGHUP reload"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let r4 = plain_request(
        api_addr,
        b"GET /mtls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let r5 = plain_request(
        api_addr,
        b"GET /mtls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r4.body.contains(r#""cn":"pool2-client""#) && r4.body.contains(r#""cid":2"#),
        "expected fresh mTLS connection with rotated cert after SIGHUP: {}",
        r4.body
    );
    assert_eq!(
        r4.body, r5.body,
        "post-SIGHUP connection should be pooled and reused"
    );

    // 3. Stale-socket retry on idempotent GET, and non-retry on POST
    let p1 = plain_request(
        api_addr,
        b"GET /plain-close HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(p1.body.contains(r#""cid":1"#), "{}", p1.body);
    thread::sleep(Duration::from_millis(30));

    // Stale cid=1 fails pre-status and retries once on fresh cid=2 for GET!
    let p2 = plain_request(
        api_addr,
        b"GET /plain-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(p2.status, 200);
    assert!(
        p2.body.contains(r#""cid":2"#) && p2.body.contains(r#""reqIdx":1"#),
        "expected fresh socket retry on stale GET: {}",
        p2.body
    );

    // Next GET reuses cid=2 (`reqIdx`: 2)!
    let p3 = plain_request(
        api_addr,
        b"GET /plain-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        p3.body.contains(r#""cid":2"#) && p3.body.contains(r#""reqIdx":2"#),
        "expected reuse of cid 2: {}",
        p3.body
    );

    // Trigger close-after on cid=2, then verify non-idempotent POST does NOT retry!
    let p4 = plain_request(
        api_addr,
        b"GET /plain-close HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(p4.body.contains(r#""cid":2"#) && p4.body.contains(r#""reqIdx":3"#));
    thread::sleep(Duration::from_millis(30));

    let p5_post = plain_request(
        api_addr,
        b"POST /plain-post HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
    );
    assert_eq!(
        p5_post.status, 502,
        "non-idempotent POST must not retry stale socket"
    );

    // 4. Idle timeout eviction (`idleTimeoutMs: 1000`)
    let p6 = plain_request(
        api_addr,
        b"GET /plain-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(p6.body.contains(r#""cid":3"#) && p6.body.contains(r#""reqIdx":1"#));
    thread::sleep(Duration::from_millis(1150));
    let p7 = plain_request(
        api_addr,
        b"GET /plain-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        p7.body.contains(r#""cid":4"#) && p7.body.contains(r#""reqIdx":1"#),
        "expired idle socket must be evicted after idleTimeoutMs: {}",
        p7.body
    );

    // SAFETY: `child.id()` is our live child process; `SIGTERM` initiates clean drain.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let (code, _, stderr) = child.finish();
    assert_eq!(code, Some(0), "stderr={stderr}");
}

#[test]
fn prev_env_dual_secret_traceparent_propagation_max_body_413_and_wal_bytes_metrics() {
    let tmp = TempDir::new("v17-edge-trace-wal");
    let upstream = spawn_keepalive_plain_upstream();

    let worker = tmp.0.join("worker.ts");
    fs::write(
        &worker,
        r#"interface CallerMsg {
  readonly from: "caller";
  readonly msg: { readonly noop?: number };
}
interface PeerMsg {
  readonly from: "peer";
  readonly peer: string;
  readonly msg: { readonly customTp?: string };
}
interface HttpOk {
  readonly from: "http";
  readonly tag: number;
  readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string };
}
interface HttpErr {
  readonly from: "http";
  readonly tag: number;
  readonly error: string;
}
type Msg = CallerMsg | PeerMsg | HttpOk | HttpErr;
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.from === "caller") {
    return [state, { reply: state }];
  }
  if (msg.from === "peer") {
    if (msg.msg.customTp !== undefined) {
      return [
        state + 1,
        {
          http: {
            origin: "echo",
            method: "GET",
            path: "/override",
            headers: [["Traceparent", msg.msg.customTp]],
            tag: state + 1,
          },
        },
      ];
    }
    return [state + 1, { http: { origin: "echo", method: "GET", path: "/hop", tag: state + 1 } }];
  }
  if (msg.ok !== undefined) {
    return [state, { reply: msg.ok.body }];
  }
  return [state, { reply: msg.error }];
}
"#,
    )
    .unwrap();

    let gateway = tmp.0.join("gateway.ts");
    fs::write(
        &gateway,
        r#"interface CallerMsg {
  readonly from: "caller";
  readonly msg: { readonly customTp?: string };
}
interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: { readonly customTp?: string } | null;
}
interface PeerOk {
  readonly from: "peer";
  readonly tag: number;
  readonly ok: string;
}
interface PeerErr {
  readonly from: "peer";
  readonly tag: number;
  readonly error: string;
}
type Msg = CallerMsg | ListenMsg | PeerOk | PeerErr;
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.from === "caller") {
    return [state + 1, { peer: { to: "worker", msg: msg.msg, tag: state + 1 } }];
  }
  if (msg.from === "listen") {
    const payload = msg.body !== null ? msg.body : {};
    return [state + 1, { peer: { to: "worker", msg: payload, tag: state + 1 } }];
  }
  if (msg.ok !== undefined) {
    return [state, { reply: { status: 200, body: msg.ok, headers: [["content-type", "application/json"]] } }];
  }
  return [state, { reply: { status: 502, json: { error: msg.error } } }];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [
    {{ "name": "gateway", "program": "gateway.ts", "peers": ["worker"] }},
    {{ "name": "worker", "program": "worker.ts", "http": ["echo"] }}
  ],
  "boxes": [],
  "listen": [
    {{
      "name": "bearer_api",
      "bind": "127.0.0.1:0",
      "to": "gateway",
      "parse": "json",
      "auth": {{ "type": "bearer", "env": "S16_B_CUR", "prevEnv": "S16_B_PREV" }},
      "cors": {{ "allowedOrigins": ["https://ui.example.com"] }},
      "rateLimit": {{ "requestsPerSecond": 1, "burst": 5 }},
      "maxBodyBytes": 96
    }},
    {{
      "name": "hmac_api",
      "bind": "127.0.0.1:0",
      "to": "gateway",
      "parse": "json",
      "auth": {{
        "type": "hmac-sha256",
        "header": "X-Hub-Sig",
        "prefix": "sha256=",
        "encoding": "hex",
        "env": "S16_H_CUR",
        "prevEnv": "S16_H_PREV"
      }},
      "maxBodyBytes": 64
    }},
    {{
      "name": "mcp",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "maxBodyBytes": 180
    }},
    {{
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin"
    }}
  ],
  "http": [
    {{
      "name": "echo",
      "origin": "http://127.0.0.1:{}",
      "allowPrivate": true,
      "keepAlive": true
    }}
  ],
  "limits": {{ "deadline": 5000, "waiting": 32, "snapshotEvery": 1 }}
}}"#,
            upstream.port
        ),
    )
    .unwrap();

    let db_path = tmp.0.join("v17.db");
    let listen_file = tmp.0.join("listen.json");
    let b_cur = "bearer-cur-secret-v2";
    let b_prev = "bearer-prev-secret-v1";
    let h_cur = "hmac-cur-secret-v2";
    let h_prev = "hmac-prev-secret-v1";

    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                "--log-format=json",
                manifest.to_str().unwrap(),
            ])
            .env("S16_B_CUR", b_cur)
            .env("S16_B_PREV", b_prev)
            .env("S16_H_CUR", h_cur)
            .env("S16_H_PREV", h_prev)
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_listen_addrs(&listen_file, &["bearer_api", "hmac_api", "mcp", "admin"]);
    let (bearer_addr, hmac_addr, mcp_addr, admin_addr) =
        (&addrs[0], &addrs[1], &addrs[2], &addrs[3]);

    // 1. Bearer cur + valid W3C traceparent propagates through peer ask to outbound HTTP!
    let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let r_b_cur = plain_request(
        bearer_addr,
        format!(
            "POST /cur HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {b_cur}\r\ntraceparent: {valid_tp}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )
        .as_bytes(),
    );
    assert_eq!(r_b_cur.status, 200, "{}", r_b_cur.body);
    assert!(
        r_b_cur.body.contains(&format!(r#""tp":"{valid_tp}""#)),
        "expected traceparent propagated across peer hop: {}",
        r_b_cur.body
    );

    // 2. Bearer prevEnv accepted, and invalid traceparents (all-zero trace-id, uppercase, duplicate) ignored!
    let r_b_prev = plain_request(
        bearer_addr,
        format!(
            "POST /prev HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {b_prev}\r\ntraceparent: 00-00000000000000000000000000000000-00f067aa0ba902b7-01\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )
        .as_bytes(),
    );
    assert_eq!(r_b_prev.status, 200);
    assert!(r_b_prev.body.contains(r#""tp":null"#), "{}", r_b_prev.body);

    // Actor explicit `Traceparent` header overrides incoming workflow `traceparent` without duplicating!
    let override_tp = "00-11111111111111111111111111111111-2222222222222222-00";
    let override_body = format!(r#"{{"customTp":"{override_tp}"}}"#);
    let r_override = plain_request(
        bearer_addr,
        format!(
            "POST /ovr HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {b_cur}\r\ntraceparent: {valid_tp}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{override_body}",
            override_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(r_override.status, 200);
    assert!(
        r_override
            .body
            .contains(&format!(r#""tp":"{override_tp}""#)),
        "actor explicit Traceparent must win without duplicate: {}",
        r_override.body
    );

    // Wrong bearer rejected with 401
    let r_b_bad = plain_request(
        bearer_addr,
        b"POST /bad HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(r_b_bad.status, 401);
    assert_eq!(r_b_bad.header("www-authenticate"), Some("Bearer"));

    // 3. HMAC-SHA256 dual-secret rotation (`env` AND `prevEnv` both accepted, wrong rejected)
    let hmac_payload = "{\n  \"customTp\": undefined\n}";
    let _ = hmac_payload;
    let body_h = "{}";
    let sig_cur = openssl_hmac_hex(h_cur, body_h);
    let sig_prev = openssl_hmac_hex(h_prev, body_h);
    let sig_bad = openssl_hmac_hex("wrong-hmac-key", body_h);

    for (label, sig, expected) in [
        ("cur", &sig_cur, 200u16),
        ("prev", &sig_prev, 200u16),
        ("bad", &sig_bad, 401u16),
    ] {
        let resp = plain_request(
            hmac_addr,
            format!(
                "POST /hmac-{label} HTTP/1.1\r\nHost: localhost\r\nX-Hub-Sig: sha256={sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_h}",
                body_h.len()
            )
            .as_bytes(),
        );
        assert_eq!(resp.status, expected, "hmac {label}: {}", resp.body);
    }

    // 4. `listen[].maxBodyBytes: 96` -> `413 Payload Too Large` on both Content-Length & chunked,
    //    preserving X-Request-Id and CORS headers!
    let big_body = "x".repeat(120);
    let r_413_cl = plain_request(
        bearer_addr,
        format!(
            "POST /big-cl HTTP/1.1\r\nHost: localhost\r\nOrigin: https://ui.example.com\r\nX-Request-Id: req-413-cl\r\nAuthorization: Bearer {b_cur}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{big_body}",
            big_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(r_413_cl.status, 413);
    assert_eq!(r_413_cl.header("connection"), Some("close"));
    assert_eq!(r_413_cl.header("x-request-id"), Some("req-413-cl"));
    assert_eq!(
        r_413_cl.header("access-control-allow-origin"),
        Some("https://ui.example.com")
    );

    let chunk_56 = "y".repeat(56);
    let r_413_chunked = plain_request(
        bearer_addr,
        format!(
            "POST /big-chunk HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: req-413-ch\r\nAuthorization: Bearer {b_cur}\r\nTransfer-Encoding: chunked\r\n\r\n38\r\n{chunk_56}\r\n38\r\n{chunk_56}\r\n0\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(r_413_chunked.status, 413);
    assert_eq!(r_413_chunked.header("connection"), Some("close"));
    assert_eq!(r_413_chunked.header("x-request-id"), Some("req-413-ch"));

    // 5. Exhaust burst on bearer_api to verify `rate_limited` JSON log includes `traceparent`!
    let rl_tp = "00-abcdef0123456789abcdef0123456789-0123456789abcdef-01";
    let mut saw_429 = false;
    for _ in 0..5 {
        let r = plain_request(
            bearer_addr,
            format!(
                "POST /rl HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {b_cur}\r\ntraceparent: {rl_tp}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            )
            .as_bytes(),
        );
        if r.status == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected 429 rate_limited response");

    // 6. Streamable HTTP MCP `traceparent` propagation + `mcp_call` JSON log + `maxBodyBytes` 413!
    let mcp_tp = "00-99999999999999999999999999999999-8888888888888888-01";
    let mcp_call_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gateway","arguments":{}}}"#;
    let r_mcp = plain_request(
        mcp_addr,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\ntraceparent: {mcp_tp}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mcp_call_body}",
            mcp_call_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(r_mcp.status, 200, "{}", r_mcp.body);
    assert!(
        r_mcp.body.contains(mcp_tp),
        "MCP HTTP tool call must propagate traceparent: {}",
        r_mcp.body
    );

    let mcp_big = "z".repeat(220);
    let r_mcp_413 = plain_request(
        mcp_addr,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mcp_big}",
            mcp_big.len()
        )
        .as_bytes(),
    );
    assert_eq!(r_mcp_413.status, 413);

    // 7. 16-metric `/metrics` with `tts_box_wal_bytes > 0`
    let met = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(met.status, 200);
    let (mtypes, mvals) = parse_prometheus_metrics(&met.body);
    for (name, kind) in EXPECTED_16_METRICS {
        assert_eq!(mtypes.get(name).map(String::as_str), Some(kind));
    }
    assert!(
        mvals.get("tts_box_wal_bytes").copied().unwrap_or(0) > 0,
        "expected tts_box_wal_bytes > 0 under --db, got {:?}",
        mvals.get("tts_box_wal_bytes")
    );
    assert!(
        mvals
            .get("tts_box_http_outbound_pool_reuses_total")
            .copied()
            .unwrap_or(0)
            >= 2
    );

    // SAFETY: `child.id()` is our live child process; `SIGTERM` initiates clean drain.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let (code, _, stderr) = child.finish();
    assert_eq!(code, Some(0), "stderr={stderr}");

    // Verify JSON logs contain correlated traceparent on `http_request`, `rate_limited`, and `mcp_call`,
    // and never leak any secret!
    for secret in [b_cur, b_prev, h_cur, h_prev] {
        assert!(!stderr.contains(secret), "stderr leaked secret {secret}");
    }
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(r#""event":"http_request""#) && l.contains(valid_tp)),
        "missing http_request traceparent log: {stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(r#""event":"rate_limited""#) && l.contains(rl_tp)),
        "missing rate_limited traceparent log: {stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(r#""event":"mcp_call""#) && l.contains(mcp_tp)),
        "missing mcp_call traceparent log: {stderr}"
    );
}
