//! Integration tests for `v0.15.0` (Slice 15) Box Contract v16:
//! - Host-edge `listen[].cors` (`"http"` mode only; preflight `OPTIONS` before `auth` & `rateLimit`;
//!   `Access-Control-Allow-Origin` and `Vary: Origin` on normal responses and host-edge errors;
//!   keep-alive isolation across requests)
//! - Outbound `http[].tls` (`ca`, `cert`+`key` mTLS, untrusted CA rejection, `O_NOFOLLOW` symlink
//!   refusal, `key` `mode & 0o004 == 0` guard without leaking key bytes, `tts-box doctor`,
//!   workspace write-path guard, and atomic fail-closed `SIGHUP` reload across `listen[].tls` + `http[].tls`)
//! - Per-origin `http[].timeoutMs` (`100..=300000`) overriding `limits.deadline`
//! - 14-metric Prometheus `GET /metrics` (`tts_box_http_outbound_requests_total` & `tts_box_http_outbound_errors_total`)

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

const EXPECTED_14_METRICS: [(&str, &str); 14] = [
    ("tts_box_http_requests_total", "counter"),
    ("tts_box_http_auth_failures_total", "counter"),
    ("tts_box_http_rate_limited_total", "counter"),
    ("tts_box_http_outbound_requests_total", "counter"),
    ("tts_box_http_outbound_errors_total", "counter"),
    ("tts_box_mcp_calls_total", "counter"),
    ("tts_box_actors_live", "gauge"),
    ("tts_box_actors_ended", "gauge"),
    ("tts_box_box_restarts_total", "counter"),
    ("tts_box_pending_workflows", "gauge"),
    ("tts_box_wal_turns", "gauge"),
    ("tts_box_wal_snapshots", "gauge"),
    ("tts_box_reloads_total", "counter"),
    ("tts_box_reload_failures_total", "counter"),
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s15-v16-{tag}-{}-{id}", std::process::id()));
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

fn try_tls_peer_cert(
    addr: &str,
    ca_pem: &Path,
) -> Result<(HttpResp, CertificateDer<'static>), String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_file_iter(ca_pem).unwrap() {
        roots.add(item.unwrap()).unwrap();
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    let cfg = Arc::new(cfg);

    let mut tcp = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let sname = ServerName::try_from("localhost").unwrap();
    let mut conn = rustls::ClientConnection::new(cfg, sname).map_err(|e| e.to_string())?;
    {
        let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
    }
    let peer_leaf = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| "missing peer server cert".to_string())?
        .clone();
    let stream = rustls::Stream::new(&mut conn, &mut tcp);
    let mut reader = BufReader::new(stream);
    let resp = read_http_resp(&mut reader)?;
    Ok((resp, peer_leaf))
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

struct TlsUpstreamGuard {
    stop: Arc<AtomicBool>,
    port: u16,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for TlsUpstreamGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_https_upstream(
    srv_cert_path: &Path,
    srv_key_path: &Path,
    client_cas: &[&Path],
    identities: Vec<(Vec<u8>, &'static str)>,
) -> TlsUpstreamGuard {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(srv_cert_path)
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_file(srv_key_path).unwrap();
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap();
    let server_cfg = if client_cas.is_empty() {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        for ca_p in client_cas {
            for item in CertificateDer::pem_file_iter(ca_p).unwrap() {
                roots.add(item.unwrap()).unwrap();
            }
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .unwrap()
    };
    let server_cfg = Arc::new(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut tcp) = incoming else {
                continue;
            };
            let cfg = Arc::clone(&server_cfg);
            let ids = identities.clone();
            thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
                let Ok(mut conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut req_line = String::new();
                {
                    let stream = rustls::Stream::new(&mut conn, &mut tcp);
                    let mut reader = BufReader::new(stream);
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0
                            || h.trim_end_matches(['\r', '\n']).is_empty()
                        {
                            break;
                        }
                    }
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                if path == "/slow" {
                    thread::sleep(Duration::from_millis(650));
                }
                let who = conn
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .and_then(|leaf| {
                        ids.iter()
                            .find(|(der, _)| der.as_slice() == leaf.as_ref())
                            .map(|(_, label)| *label)
                    })
                    .unwrap_or("none");
                let body = format!(r#"{{"ok":true,"cn":"{who}","path":"{path}"}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                conn.send_close_notify();
                let _ = conn.complete_io(&mut tcp);
            });
        }
    });

    TlsUpstreamGuard {
        stop,
        port,
        handle: Some(handle),
    }
}

#[test]
fn manifest_doctor_sim_and_prove_validate_v16_cors_outbound_tls_and_timeout() {
    let tmp = TempDir::new("manifest-validation");
    let ca1 = gen_cert_bundle(&tmp.0, "c1");
    let _ca2 = gen_cert_bundle(&tmp.0, "c2");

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

    let symlink_ca = tmp.0.join("sym_ca.crt");
    symlink(&ca1.ca_cert, &symlink_ca).unwrap();

    let world_key = tmp.0.join("world_cli.key");
    fs::copy(&ca1.cli_key, &world_key).unwrap();
    fs::set_permissions(&world_key, fs::Permissions::from_mode(0o644)).unwrap();
    let key_secret_line = fs::read_to_string(&world_key)
        .unwrap()
        .lines()
        .nth(1)
        .unwrap()
        .to_string();

    let empty_pem = tmp.0.join("empty.pem");
    fs::write(&empty_pem, "# comment only\n").unwrap();

    let invalid_manifests: Vec<(&str, String)> = vec![
        (
            "cors_on_mcp",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"m","bind":"127.0.0.1:0","mode":"mcp","cors":{"allowedOrigins":["https://a.example.com"]}}]}"#.to_string(),
        ),
        (
            "cors_on_admin",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"a","bind":"127.0.0.1:0","mode":"admin","cors":{"allowedOrigins":["https://a.example.com"]}}]}"#.to_string(),
        ),
        (
            "cors_wildcard",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p","cors":{"allowedOrigins":["*"]}}]}"#.to_string(),
        ),
        (
            "cors_bad_max_age",
            r#"{"processes":[{"name":"p","program":"app.ts"}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p","cors":{"allowedOrigins":["https://a.example.com"],"maxAgeSeconds":86401}}]}"#.to_string(),
        ),
        (
            "timeout_below_100",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","timeoutMs":99}]}"#.to_string(),
        ),
        (
            "timeout_above_300000",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","timeoutMs":300001}]}"#.to_string(),
        ),
        (
            "tls_on_http_origin",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"http://localhost:8080","allowPrivate":true,"tls":{"ca":"c1_ca.crt"}}]}"#.to_string(),
        ),
        (
            "tls_empty_obj",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","tls":{}}]}"#.to_string(),
        ),
        (
            "tls_cert_without_key",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","tls":{"cert":"c1_cli.crt"}}]}"#.to_string(),
        ),
        (
            "tls_key_without_cert",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","tls":{"key":"c1_cli.key"}}]}"#.to_string(),
        ),
        (
            "tls_unknown_key",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","tls":{"ca":"c1_ca.crt","extra":true}}]}"#.to_string(),
        ),
        (
            "tls_symlink_ca",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","tls":{"ca":"sym_ca.crt"}}]}"#.to_string(),
        ),
        (
            "tls_world_readable_key",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","tls":{"cert":"c1_cli.crt","key":"world_cli.key"}}]}"#.to_string(),
        ),
        (
            "tls_mismatched_cert_and_key",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","tls":{"cert":"c1_cli.crt","key":"c2_cli.key"}}]}"#.to_string(),
        ),
        (
            "tls_empty_ca_bundle",
            r#"{"processes":[{"name":"p","program":"app.ts","http":["up"]}],"boxes":[],"listen":[{"name":"h","bind":"127.0.0.1:0","to":"p"}],"http":[{"name":"up","origin":"https://localhost:8443","tls":{"ca":"empty.pem"}}]}"#.to_string(),
        ),
    ];

    for (label, json) in &invalid_manifests {
        let p = tmp.0.join(format!("bad_{label}.json"));
        fs::write(&p, json).unwrap();
        let serve_out = Command::new(TTS_BOX)
            .args(["serve", p.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            serve_out.status.code(),
            Some(2),
            "case {label} should exit 2 on serve, stderr={}",
            String::from_utf8_lossy(&serve_out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&serve_out.stderr).contains(&key_secret_line),
            "case {label} leaked private key bytes on stderr"
        );

        let doc_out = Command::new(TTS_BOX)
            .args(["doctor", "--json", p.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(doc_out.status.code(), Some(1), "doctor {label}");
        let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
        assert!(doc_stdout.contains(r#""ok":false"#), "doctor {label}");
        assert!(
            !doc_stdout.contains(&key_secret_line),
            "doctor {label} leaked private key bytes"
        );
    }

    // Valid Box v16 manifest passes `doctor --json`, `tts sim`, and `tts prove`.
    let valid_manifest = tmp.0.join("valid_v16.json");
    fs::write(
        &valid_manifest,
        r#"{
  "processes": [{ "name": "p", "program": "app.ts", "http": ["up"] }],
  "boxes": [],
  "listen": [{
    "name": "web",
    "bind": "127.0.0.1:0",
    "to": "p",
    "cors": {
      "allowedOrigins": ["https://app.example.com", "http://localhost:5173"],
      "allowedMethods": ["GET", "POST"],
      "allowedHeaders": ["content-type", "authorization"],
      "maxAgeSeconds": 86400
    }
  }],
  "http": [{
    "name": "up",
    "origin": "https://localhost:8443",
    "allowPrivate": true,
    "timeoutMs": 100,
    "tls": { "ca": "c1_ca.crt", "cert": "c1_cli.crt", "key": "c1_cli.key" }
  }]
}"#,
    )
    .unwrap();

    let doc_ok = Command::new(TTS_BOX)
        .args(["doctor", "--json", valid_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(doc_ok.status.code(), Some(0));
    let doc_text = String::from_utf8_lossy(&doc_ok.stdout);
    assert!(doc_text.contains(r#""ok":true"#) && doc_text.contains("outbound TLS origin"));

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
fn cors_preflight_bypasses_auth_and_rate_limit_and_normal_responses_carry_cors() {
    let tmp = TempDir::new("cors-edge");
    let actor = tmp.0.join("cors_actor.ts");
    fs::write(
        &actor,
        r#"interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: { readonly mode?: string } | null;
}
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: ListenMsg): [number, unknown] {
  if (msg.path === "/bad-actor") {
    return [state, { reply: { status: 999 } }];
  }
  if (msg.path === "/with-vary") {
    return [
      state + 1,
      {
        reply: {
          status: 200,
          headers: [["Vary", "Accept-Encoding"]],
          json: { n: state + 1 },
        },
      },
    ];
  }
  return [state + 1, { reply: { status: 200, json: { method: msg.method, n: state + 1 } } }];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "api", "program": "cors_actor.ts" }],
  "boxes": [],
  "listen": [
    {
      "name": "web",
      "bind": "127.0.0.1:0",
      "to": "api",
      "parse": "json",
      "auth": { "type": "bearer", "env": "S15_CORS_TOKEN" },
      "rateLimit": { "requestsPerSecond": 1, "burst": 2 },
      "cors": {
        "allowedOrigins": ["https://app.example.com"],
        "allowedMethods": ["GET", "POST"],
        "allowedHeaders": ["content-type", "authorization"],
        "maxAgeSeconds": 600
      }
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin"
    }
  ],
  "limits": { "deadline": 5000, "waiting": 32 }
}"#,
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", "--log-format=json", manifest.to_str().unwrap()])
            .env("S15_CORS_TOKEN", "top-secret")
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );

    let addrs = wait_listen_addrs(&listen_file, &["web", "admin"]);
    let (web_addr, admin_addr) = (&addrs[0], &addrs[1]);

    // 1. Send 5 CORS preflight OPTIONS requests WITHOUT Authorization despite `burst: 2`:
    //    All 5 must return 204 without consuming auth or rate-limit tokens!
    for i in 0..5 {
        let req = format!(
            "OPTIONS /items HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: authorization, content-type\r\nX-Request-Id: pre-{i}\r\nConnection: close\r\n\r\n"
        );
        let resp = plain_request(web_addr, req.as_bytes());
        assert_eq!(resp.status, 204);
        assert_eq!(
            resp.header("access-control-allow-origin"),
            Some("https://app.example.com")
        );
        assert_eq!(
            resp.header("access-control-allow-methods"),
            Some("GET, POST")
        );
        assert_eq!(
            resp.header("access-control-allow-headers"),
            Some("content-type, authorization")
        );
        assert_eq!(resp.header("access-control-max-age"), Some("600"));
        assert_eq!(resp.header("vary"), Some("Origin"));
        assert_eq!(
            resp.header("x-request-id"),
            Some(format!("pre-{i}").as_str())
        );
        assert_eq!(resp.header("content-length"), Some("0"));
    }

    // 2. Preflight with disallowed Origin or disallowed method returns 403 + Vary: Origin + Connection: close, no ACAO.
    for bad_pre in [
        &b"OPTIONS /items HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example.com\r\nAccess-Control-Request-Method: POST\r\n\r\n"[..],
        &b"OPTIONS /items HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAccess-Control-Request-Method: DELETE\r\n\r\n"[..],
        &b"OPTIONS /items HTTP/1.1\r\nHost: localhost\r\nAccess-Control-Request-Method: POST\r\n\r\n"[..],
    ] {
        let resp = plain_request(web_addr, bad_pre);
        assert_eq!(resp.status, 403);
        assert_eq!(resp.header("access-control-allow-origin"), None);
        assert_eq!(resp.header("vary"), Some("Origin"));
        assert_eq!(resp.header("connection"), Some("close"));
    }

    // 3. Non-preflight OPTIONS (no Access-Control-Request-Method) goes through auth -> 401 WITH ACAO + Vary: Origin!
    let non_pre_401 = plain_request(
        web_addr,
        b"OPTIONS /items HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(non_pre_401.status, 401);
    assert_eq!(
        non_pre_401.header("access-control-allow-origin"),
        Some("https://app.example.com")
    );
    assert_eq!(non_pre_401.header("vary"), Some("Origin"));

    // 4. Keep-alive isolation: Request 1 with matching Origin gets ACAO (merges Vary), Request 2 without Origin on SAME socket gets NO ACAO!
    {
        let tcp = TcpStream::connect(web_addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(tcp);

        reader
            .get_mut()
            .write_all(
                b"GET /with-vary HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAuthorization: Bearer top-secret\r\n\r\n",
            )
            .unwrap();
        let r1 = read_http_resp(&mut reader).unwrap();
        assert_eq!(r1.status, 200);
        assert_eq!(
            r1.header("access-control-allow-origin"),
            Some("https://app.example.com")
        );
        assert_eq!(r1.header("vary"), Some("Accept-Encoding, Origin"));

        reader
            .get_mut()
            .write_all(
                b"GET /second HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        let r2 = read_http_resp(&mut reader).unwrap();
        assert_eq!(r2.status, 200);
        assert_eq!(r2.header("access-control-allow-origin"), None);
    }

    // 5. Burst of 2 is now exhausted -> 3rd authenticated request with matching Origin gets 429 WITH ACAO + Vary: Origin!
    let r429 = plain_request(
        web_addr,
        b"GET /third HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAuthorization: Bearer top-secret\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r429.status, 429);
    assert_eq!(
        r429.header("access-control-allow-origin"),
        Some("https://app.example.com")
    );
    assert_eq!(r429.header("vary"), Some("Origin"));

    // Wait for 2 rate-limit tokens to refill, then check 400 (malformed JSON) and 502 (bad actor reply) both include ACAO + Vary: Origin!
    thread::sleep(Duration::from_millis(2_100));

    let r400 = plain_request(
        web_addr,
        b"POST /bad-json HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAuthorization: Bearer top-secret\r\nContent-Length: 3\r\nConnection: close\r\n\r\n{x!",
    );
    assert_eq!(r400.status, 400);
    assert_eq!(
        r400.header("access-control-allow-origin"),
        Some("https://app.example.com")
    );
    assert_eq!(r400.header("vary"), Some("Origin"));

    let r502 = plain_request(
        web_addr,
        b"GET /bad-actor HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAuthorization: Bearer top-secret\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r502.status, 502);
    assert_eq!(
        r502.header("access-control-allow-origin"),
        Some("https://app.example.com")
    );
    assert_eq!(r502.header("vary"), Some("Origin"));

    let met = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let (types, values) = parse_prometheus_metrics(&met.body);
    for (name, kind) in EXPECTED_14_METRICS {
        assert_eq!(types.get(name).map(String::as_str), Some(kind), "{name}");
    }
    assert_eq!(values.get("tts_box_http_auth_failures_total"), Some(&1));
    assert_eq!(values.get("tts_box_http_rate_limited_total"), Some(&1));

    // SAFETY: `child.id()` is the live `tts-box serve` PID; `SIGTERM` initiates clean shutdown.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let (code, _, stderr) = child.finish();
    assert_eq!(code, Some(0), "stderr: {stderr}");
}

#[test]
fn outbound_http_tls_mtls_timeout_sighup_atomic_fail_closed_and_14_metrics() {
    let tmp = TempDir::new("outbound-mtls");
    let up1 = gen_cert_bundle(&tmp.0, "up1");
    let up2 = gen_cert_bundle(&tmp.0, "up2");
    let rogue = gen_cert_bundle(&tmp.0, "rogue");
    let inbound1 = gen_cert_bundle(&tmp.0, "in1");
    let inbound2 = gen_cert_bundle(&tmp.0, "in2");

    // Start mTLS upstream trusting up1_ca and up2_ca client certificates, and a rogue server signed by rogue_ca.
    let mtls_upstream = spawn_https_upstream(
        &up1.srv_cert,
        &up1.srv_key,
        &[&up1.ca_cert, &up2.ca_cert],
        vec![
            (up1.cli_cert_der.as_ref().to_vec(), "up1-client"),
            (up2.cli_cert_der.as_ref().to_vec(), "up2-client"),
        ],
    );
    let ca_only_upstream = spawn_https_upstream(&up1.srv_cert, &up1.srv_key, &[], vec![]);
    let rogue_upstream = spawn_https_upstream(&rogue.srv_cert, &rogue.srv_key, &[], vec![]);

    let active_cli_cert = tmp.0.join("active_cli.crt");
    let active_cli_key = tmp.0.join("active_cli.key");
    fs::copy(&up1.cli_cert, &active_cli_cert).unwrap();
    fs::copy(&up1.cli_key, &active_cli_key).unwrap();
    fs::set_permissions(&active_cli_key, fs::Permissions::from_mode(0o600)).unwrap();

    let active_in_cert = tmp.0.join("active_in.crt");
    let active_in_key = tmp.0.join("active_in.key");
    fs::copy(&inbound1.srv_cert, &active_in_cert).unwrap();
    fs::copy(&inbound1.srv_key, &active_in_key).unwrap();
    fs::set_permissions(&active_in_key, fs::Permissions::from_mode(0o600)).unwrap();
    let in1_srv_der = CertificateDer::pem_file_iter(&inbound1.srv_cert)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let in2_srv_der = CertificateDer::pem_file_iter(&inbound2.srv_cert)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();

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
    const orig = msg.path === "/ca-only" ? "caonly" : msg.path === "/untrusted" ? "untrusted" : "mtls";
    const p = msg.path === "/slow" ? "/slow" : "/whoami";
    return [state + 1, { http: { origin: orig, method: "GET", path: p, tag: state + 1 } }];
  }
  if (msg.error !== undefined) {
    return [state, { reply: { status: 200, json: { err: msg.error } } }];
  }
  return [
    state,
    { reply: { status: 200, headers: [["content-type", "application/json"]], body: msg.ok.body } },
  ];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "gw", "program": "gw.ts", "http": ["mtls", "caonly", "untrusted"] }}],
  "boxes": [],
  "listen": [
    {{
      "name": "api",
      "bind": "127.0.0.1:0",
      "to": "gw"
    }},
    {{
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin"
    }},
    {{
      "name": "admin_tls",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "tls": {{ "cert": "active_in.crt", "key": "active_in.key" }}
    }}
  ],
  "http": [
    {{
      "name": "mtls",
      "origin": "https://localhost:{}",
      "allowPrivate": true,
      "timeoutMs": 200,
      "tls": {{ "ca": "up1_ca.crt", "cert": "active_cli.crt", "key": "active_cli.key" }}
    }},
    {{
      "name": "caonly",
      "origin": "https://localhost:{}",
      "allowPrivate": true,
      "tls": {{ "ca": "up1_ca.crt" }}
    }},
    {{
      "name": "untrusted",
      "origin": "https://localhost:{}",
      "allowPrivate": true,
      "tls": {{ "ca": "up1_ca.crt" }}
    }}
  ],
  "limits": {{ "deadline": 5000, "waiting": 32 }}
}}"#,
            mtls_upstream.port, ca_only_upstream.port, rogue_upstream.port,
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", "--log-format=json", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );

    let addrs = wait_listen_addrs(&listen_file, &["api", "admin", "admin_tls"]);
    let (api_addr, admin_addr, admin_tls_addr) = (&addrs[0], &addrs[1], &addrs[2]);

    // 1. Outbound mTLS presents `up1-client` and verifies custom `up1_ca.crt`.
    let r1 = plain_request(
        api_addr,
        b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r1.status, 200);
    assert!(r1.body.contains(r#""cn":"up1-client""#), "got {}", r1.body);

    // 2. Custom-CA-only outbound HTTPS succeeds (`cn: "none"`), while untrusted CA fails with `network_error`.
    let r_ca = plain_request(
        api_addr,
        b"GET /ca-only HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_ca.status, 200);
    assert!(r_ca.body.contains(r#""cn":"none""#), "got {}", r_ca.body);

    let r_untrusted = plain_request(
        api_addr,
        b"GET /untrusted HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_untrusted.status, 200);
    assert_eq!(r_untrusted.body, r#"{"err":"network_error"}"#);

    // 3. Per-origin `timeoutMs: 200` times out well below `limits.deadline: 5000`.
    let t0 = Instant::now();
    let r_slow = plain_request(
        api_addr,
        b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let elapsed = t0.elapsed();
    assert_eq!(r_slow.status, 200);
    assert_eq!(r_slow.body, r#"{"err":"timeout"}"#);
    assert!(
        elapsed < Duration::from_millis(2_500),
        "expected timeoutMs ~200ms, took {elapsed:?}"
    );

    // 4. `SIGHUP` atomically reloads BOTH inbound `admin_tls` (`in1` -> `in2`) AND outbound `mtls` (`up1-client` -> `up2-client`).
    let (_, pre_in_der) = try_tls_peer_cert(admin_tls_addr, &inbound1.ca_cert).unwrap();
    assert_eq!(pre_in_der, in1_srv_der);

    fs::copy(&inbound2.srv_cert, &active_in_cert).unwrap();
    fs::copy(&inbound2.srv_key, &active_in_key).unwrap();
    fs::set_permissions(&active_in_key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::copy(&up2.cli_cert, &active_cli_cert).unwrap();
    fs::copy(&up2.cli_key, &active_cli_key).unwrap();
    fs::set_permissions(&active_cli_key, fs::Permissions::from_mode(0o600)).unwrap();

    // SAFETY: `child.id()` is the live `tts-box serve` PID; `SIGHUP` triggers atomic TLS reload.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGHUP) };
    let reload_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < reload_deadline {
        let m = plain_request(
            admin_addr,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        if m.body.contains("tts_box_reloads_total 1\n") {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    let (_, post_in_der) = try_tls_peer_cert(admin_tls_addr, &inbound2.ca_cert).unwrap();
    assert_eq!(post_in_der, in2_srv_der);
    let r_rot = plain_request(
        api_addr,
        b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_rot.body.contains(r#""cn":"up2-client""#),
        "got {}",
        r_rot.body
    );

    // 5. Atomic fail-closed `SIGHUP`: swap inbound `admin_tls` back to `in1`, BUT make outbound `active_cli.key` world-readable (0o644)!
    //    Because reload is atomic across inbound + outbound, BOTH `admin_tls` (`in2`) and `mtls` (`up2-client`) MUST remain unchanged!
    fs::copy(&inbound1.srv_cert, &active_in_cert).unwrap();
    fs::copy(&inbound1.srv_key, &active_in_key).unwrap();
    fs::set_permissions(&active_in_key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&active_cli_key, fs::Permissions::from_mode(0o644)).unwrap();
    let cli_key_secret = fs::read_to_string(&active_cli_key)
        .unwrap()
        .lines()
        .nth(1)
        .unwrap()
        .to_string();

    // SAFETY: `child.id()` is the live `tts-box serve` PID; `SIGHUP` exercises atomic fail-closed rollback.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGHUP) };
    let fail_deadline = Instant::now() + Duration::from_secs(3);
    let mut final_metrics = String::new();
    while Instant::now() < fail_deadline {
        let m = plain_request(
            admin_addr,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        if m.body.contains("tts_box_reload_failures_total 1\n") {
            final_metrics = m.body;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !final_metrics.is_empty(),
        "expected reload_failures_total 1"
    );

    // Verify inbound `admin_tls` did NOT partially swap to `in1` (`in2` is still active!), and outbound `mtls` still uses `up2-client`!
    let (_, still_in2_der) = try_tls_peer_cert(admin_tls_addr, &inbound2.ca_cert)
        .expect("inbound TLS must retain in2 after outbound TLS reload failure");
    assert_eq!(still_in2_der, in2_srv_der);
    let r_still = plain_request(
        api_addr,
        b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        r_still.body.contains(r#""cn":"up2-client""#),
        "got {}",
        r_still.body
    );

    // 6. Verify all 14 Prometheus metrics and exact outbound request/error counts (6 requests: 4 ok, 2 errors).
    let met = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let (types, values) = parse_prometheus_metrics(&met.body);
    assert_eq!(types.len(), 14);
    for (name, kind) in EXPECTED_14_METRICS {
        assert_eq!(types.get(name).map(String::as_str), Some(kind), "{name}");
    }
    assert_eq!(values.get("tts_box_http_outbound_requests_total"), Some(&6));
    assert_eq!(values.get("tts_box_http_outbound_errors_total"), Some(&2));
    assert_eq!(values.get("tts_box_reloads_total"), Some(&1));
    assert_eq!(values.get("tts_box_reload_failures_total"), Some(&1));

    // SAFETY: `child.id()` is the live `tts-box serve` PID; `SIGTERM` initiates clean shutdown.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let (code, _, stderr) = child.finish();
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert!(
        stderr.lines().any(|l| l.contains(r#""event":"reload""#)),
        "missing reload event in:\n{stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(r#""event":"reload_error""#)),
        "missing reload_error event in:\n{stderr}"
    );
    assert!(
        !stderr.contains(&cli_key_secret),
        "stderr leaked private key bytes on reload_error"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn workspace_guard_refuses_box_write_grant_reaching_http_tls_files() {
    let tmp = TempDir::new("guard-http-tls");
    let bundle = gen_cert_bundle(&tmp.0, "hg");
    let ca_dir = tmp.0.join("out_ca");
    let cert_dir = tmp.0.join("out_cert");
    let key_dir = tmp.0.join("out_key");
    for d in [&ca_dir, &cert_dir, &key_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::copy(&bundle.ca_cert, ca_dir.join("ca.crt")).unwrap();
    fs::copy(&bundle.cli_cert, cert_dir.join("cli.crt")).unwrap();
    let key_dst = key_dir.join("cli.key");
    fs::copy(&bundle.cli_key, &key_dst).unwrap();
    fs::set_permissions(&key_dst, fs::Permissions::from_mode(0o600)).unwrap();

    let box_folder = tmp.0.join("fake_box");
    fs::create_dir_all(&box_folder).unwrap();
    let stamp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    fs::write(tmp.0.join("fake_box.stamp"), format!("{stamp}\n")).unwrap();

    let actor = tmp.0.join("noop.ts");
    fs::write(
        &actor,
        "interface Msg { readonly x: number }\nexport const start: number = 0;\nexport function handle(s: number, m: Msg): [number, number] { return [s, m.x]; }\n",
    )
    .unwrap();

    for (role, guarded_dir) in [("ca", &ca_dir), ("cert", &cert_dir), ("key", &key_dir)] {
        let manifest = tmp.0.join(format!("guard_{role}.json"));
        fs::write(
            &manifest,
            format!(
                r#"{{
  "processes": [{{ "name": "p", "program": "noop.ts", "boxes": ["b"] }}],
  "boxes": [{{
    "name": "b",
    "folder": "{}",
    "lockfile": "{stamp}",
    "grant": {{
      "read": [],
      "write": ["{}"],
      "env": [],
      "net": false
    }}
  }}],
  "listen": [{{ "name": "web", "bind": "127.0.0.1:0", "to": "p" }}],
  "http": [{{
    "name": "up",
    "origin": "https://localhost:8443",
    "tls": {{
      "ca": "out_ca/ca.crt",
      "cert": "out_cert/cli.crt",
      "key": "out_key/cli.key"
    }}
  }}]
}}"#,
                box_folder.display(),
                guarded_dir.display(),
            ),
        )
        .unwrap();

        let out = Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "role={role}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("the write path") && stderr.contains("reaches"),
            "expected write-path guard refusal for http[].tls.{role}, got: {stderr}"
        );
    }
}
