//! Integration tests for `v0.12.0` (Slice 12) Box Contract v14: native inbound TLS 1.2/1.3,
//! fail-closed `SIGHUP` certificate hot-reload, `"admin"` `GET /readyz` & graceful drain,
//! 11-metric `/metrics`, secret-redacted `--log-format=json` (`TTS_BOX_LOG_JSON=1`),
//! cross-platform `tts-box doctor`, and online atomic `tts-box wal backup`.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s12-ops-{tag}-{}-{id}", std::process::id()));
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

#[derive(Debug)]
struct AcceptAnyServerCert;

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn test_tls_client_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    Arc::new(cfg)
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    leaf_der: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct TlsConn {
    reader: BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>,
}

impl TlsConn {
    fn connect(addr: &str, cfg: &Arc<rustls::ClientConfig>) -> Self {
        let tcp = TcpStream::connect(addr).expect("connect tls tcp");
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        tcp.set_write_timeout(Some(Duration::from_secs(5)))
            .expect("write timeout");
        let name = ServerName::try_from("localhost").expect("server name");
        let client = rustls::ClientConnection::new(Arc::clone(cfg), name).expect("client conn");
        let stream = rustls::StreamOwned::new(client, tcp);
        Self {
            reader: BufReader::new(stream),
        }
    }

    fn send(&mut self, wire: &[u8]) -> HttpResp {
        self.reader.get_mut().write_all(wire).expect("tls write");
        self.reader.get_mut().flush().expect("tls flush");
        let leaf_der = self
            .reader
            .get_ref()
            .conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| c.as_ref().to_vec())
            .unwrap_or_default();
        read_http_from_bufread(&mut self.reader, leaf_der)
    }
}

fn read_http_from_bufread<R: BufRead>(reader: &mut R, leaf_der: Vec<u8>) -> HttpResp {
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).expect("status line");
    assert!(n > 0, "unexpected EOF reading status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16 status");
    let mut headers = Vec::new();
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("header line");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let (k, v) = trimmed.split_once(':').expect("header colon");
        let v = v.trim_matches([' ', '\t']);
        if k.eq_ignore_ascii_case("content-length") {
            len = v.parse().expect("content-length");
        }
        headers.push((k.to_ascii_lowercase(), v.to_string()));
    }
    let no_body = (100..200).contains(&status) || status == 204 || status == 304;
    let mut body = vec![0u8; if no_body { 0 } else { len }];
    if !body.is_empty() {
        reader.read_exact(&mut body).expect("read body");
    }
    HttpResp {
        status,
        headers,
        body: String::from_utf8(body).expect("utf8 body"),
        leaf_der,
    }
}

fn generate_self_signed_pem(cert_path: &Path, key_path: &Path, cn: &str) -> Vec<u8> {
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_path.to_str().expect("key path"),
            "-out",
            cert_path.to_str().expect("cert path"),
            "-days",
            "1",
            "-subj",
            &format!("/CN={cn}"),
        ])
        .stderr(Stdio::null())
        .status()
        .expect("run openssl");
    assert!(status.success(), "openssl cert generation failed");
    fs::set_permissions(key_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    CertificateDer::from_pem_file(cert_path)
        .expect("parse generated cert")
        .as_ref()
        .to_vec()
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

fn tls_oneshot(addr: &str, cfg: &Arc<rustls::ClientConfig>, wire: &[u8]) -> HttpResp {
    let mut conn = TlsConn::connect(addr, cfg);
    conn.reader.get_mut().write_all(wire).expect("tls write");
    conn.reader.get_mut().flush().expect("tls flush");
    let mut resp = read_http_from_bufread(&mut conn.reader, Vec::new());
    resp.leaf_der = conn
        .reader
        .get_ref()
        .conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .unwrap_or_default();
    resp
}

#[test]
fn tls_https_mcp_admin_sighup_rotation_and_fail_closed_reload() {
    let tmp = TempDir::new("tls-sighup-readyz");
    let cert1 = tmp.0.join("cert1.pem");
    let key1 = tmp.0.join("key1.pem");
    let cert2 = tmp.0.join("cert2.pem");
    let key2 = tmp.0.join("key2.pem");
    let cert3 = tmp.0.join("cert3.pem");
    let key3 = tmp.0.join("key3.pem");
    let der1 = generate_self_signed_pem(&cert1, &key1, "one.local");
    let der2 = generate_self_signed_pem(&cert2, &key2, "two.local");
    let _ = generate_self_signed_pem(&cert3, &key3, "three.local");
    assert_ne!(der1, der2);

    let active_cert = tmp.0.join("active-cert.pem");
    let active_key = tmp.0.join("active-key.pem");
    fs::copy(&cert1, &active_cert).expect("copy cert1");
    fs::copy(&key1, &active_key).expect("copy key1");
    fs::set_permissions(&active_key, fs::Permissions::from_mode(0o600)).expect("chmod key");

    let actor = tmp.0.join("gateway.ts");
    fs::write(
        &actor,
        r#"interface State { events: number; lastTag: string }
interface Body { readonly tagName: string; readonly delayMs?: number }
interface Caps {
  timer(afterMs: number): Promise<{ ok: true } | { error: string }>;
}
type CallerMsg = { readonly tagName: string };
type In =
  | { readonly from: "caller"; readonly msg: CallerMsg }
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: Body | null;
    };
export const start: State = { events: 0, lastTag: "init" };
export function invariant(state: State): boolean {
  return Number.isInteger(state.events) && state.events >= 0;
}
export async function handle(state: State, msg: In, caps: Caps) {
  if (msg.from === "caller") {
    const next: State = { events: state.events + 1, lastTag: msg.msg.tagName };
    return [next, { reply: next }];
  }
  if (msg.body !== null && msg.body.delayMs !== undefined && msg.body.delayMs > 0) {
    await caps.timer(msg.body.delayMs);
  }
  const tag = msg.body !== null ? msg.body.tagName : "none";
  const next: State = { events: state.events + 1, lastTag: tag };
  return [next, { reply: { status: 200, json: next } }];
}
"#,
    )
    .expect("write actor");

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "flags": ["--cap=1048576"],
  "processes": [{ "name": "gateway", "program": "gateway.ts", "timer": true }],
  "listen": [
    {
      "name": "hook",
      "bind": "127.0.0.1:0",
      "mode": "http",
      "to": "gateway",
      "parse": "json",
      "auth": { "type": "bearer", "env": "S12_TEST_BEARER", "stripHeader": true },
      "tls": { "cert": "active-cert.pem", "key": "active-key.pem" }
    },
    {
      "name": "mcp",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "path": "/mcp",
      "auth": { "type": "bearer", "env": "S12_TEST_BEARER", "stripHeader": true },
      "tls": { "cert": "active-cert.pem", "key": "active-key.pem" }
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "auth": { "type": "bearer", "env": "S12_TEST_BEARER", "stripHeader": true },
      "tls": { "cert": "active-cert.pem", "key": "active-key.pem" }
    }
  ],
  "boxes": [],
  "limits": { "deadline": 5000, "waiting": 32, "snapshotEvery": 50 }
}
"#,
    )
    .expect("write manifest");

    // Verify `tts sim` and `tts prove` accept manifests containing `listen[].tls`.
    let sim_out = Command::new(TTS)
        .args(["sim", "--seeds=1..5", manifest.to_str().expect("m")])
        .output()
        .expect("tts sim");
    assert!(
        sim_out.status.success(),
        "tts sim failed: {}",
        String::from_utf8_lossy(&sim_out.stderr)
    );
    let prove_out = Command::new(TTS)
        .args(["prove", manifest.to_str().expect("m")])
        .output()
        .expect("tts prove");
    assert!(
        prove_out.status.success(),
        "tts prove failed: {}",
        String::from_utf8_lossy(&prove_out.stderr)
    );

    let secret = "top-secret-bearer-token-9911";

    // 1. World-readable private key (0o644) refuses with exit 2 and never leaks PEM contents.
    fs::set_permissions(&active_key, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let bad_perm = Command::new(TTS_BOX)
        .args(["serve", manifest.to_str().expect("m")])
        .env("S12_TEST_BEARER", secret)
        .output()
        .expect("serve 0644");
    assert_eq!(bad_perm.status.code(), Some(2));
    assert!(bad_perm.stdout.is_empty());
    let bad_err = String::from_utf8_lossy(&bad_perm.stderr);
    assert!(bad_err.starts_with("tts-box:"), "{bad_err}");
    assert!(!bad_err.contains("-----BEGIN"), "leaked PEM: {bad_err}");
    assert!(!bad_err.contains(secret), "leaked secret: {bad_err}");

    // 2. Symlink private key refuses with exit 2.
    fs::remove_file(&active_key).expect("rm key");
    std::os::unix::fs::symlink(&key1, &active_key).expect("symlink key");
    let bad_sym = Command::new(TTS_BOX)
        .args(["serve", manifest.to_str().expect("m")])
        .env("S12_TEST_BEARER", secret)
        .output()
        .expect("serve symlink");
    assert_eq!(bad_sym.status.code(), Some(2));
    fs::remove_file(&active_key).expect("rm symlink");

    // 3. Mismatched key3 with cert1 refuses with exit 2.
    fs::copy(&key3, &active_key).expect("copy key3");
    fs::set_permissions(&active_key, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let bad_match = Command::new(TTS_BOX)
        .args(["serve", manifest.to_str().expect("m")])
        .env("S12_TEST_BEARER", secret)
        .output()
        .expect("serve mismatch");
    assert_eq!(bad_match.status.code(), Some(2));

    // Restore valid key1 (0o600) and launch live HTTPS serve with --log-format=json.
    fs::copy(&key1, &active_key).expect("copy key1");
    fs::set_permissions(&active_key, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    let listen_file = tmp.0.join("listen.json");
    let db_file = tmp.0.join("tls.db");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                "--log-format=json",
                &format!("--db={}", db_file.display()),
                manifest.to_str().expect("m"),
            ])
            .env("S12_TEST_BEARER", secret)
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );

    let addrs = wait_listen_addrs(&listen_file, &["hook", "mcp", "admin"]);
    let (hook_addr, mcp_addr, admin_addr) = (&addrs[0], &addrs[1], &addrs[2]);
    let tls_cfg = test_tls_client_config();

    // Persistent TLS HTTP/1.1 keep-alive connection sending two sequential POSTs.
    let mut ka_conn = TlsConn::connect(hook_addr, &tls_cfg);
    for (idx, tag) in [(1, "body-secret-alpha"), (2, "body-secret-beta")] {
        let payload = format!(r#"{{"tagName":"{tag}"}}"#);
        let req = format!(
            "POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let resp = ka_conn.send(req.as_bytes());
        assert_eq!(resp.status, 200, "{}", resp.body);
        assert_eq!(resp.header("connection"), Some("keep-alive"));
        assert!(resp.body.contains(&format!(r#""events":{idx}"#)));
    }
    drop(ka_conn);

    // HTTPS Streamable MCP with https://localhost Origin header.
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#;
    let init_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost:8443\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{init_body}",
        init_body.len()
    );
    let init_resp = tls_oneshot(mcp_addr, &tls_cfg, init_req.as_bytes());
    assert_eq!(init_resp.status, 200, "{}", init_resp.body);
    assert_eq!(init_resp.leaf_der, der1);
    let sid = init_resp
        .header("mcp-session-id")
        .expect("session")
        .to_string();

    let call_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gateway","arguments":{"tagName":"mcp-tls-gamma"}}}"#;
    let call_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{call_body}",
        call_body.len()
    );
    let call_resp = tls_oneshot(mcp_addr, &tls_cfg, call_req.as_bytes());
    assert_eq!(call_resp.status, 200);
    assert!(call_resp.body.contains("mcp-tls-gamma"));

    // HTTPS Admin /readyz (200 OK) -> SIGHUP rotation to cert2 -> fail-closed corrupt SIGHUP -> SIGTERM drain (503).
    finish_tls_rotation_and_drain_assertions(
        &tmp.0,
        child,
        hook_addr,
        admin_addr,
        &tls_cfg,
        secret,
        &cert2,
        &key2,
        &active_cert,
        &active_key,
        &der1,
        &der2,
    );
}

#[allow(clippy::too_many_arguments)]
fn finish_tls_rotation_and_drain_assertions(
    dir: &Path,
    child: ChildGuard,
    hook_addr: &str,
    admin_addr: &str,
    tls_cfg: &Arc<rustls::ClientConfig>,
    secret: &str,
    cert2: &Path,
    key2: &Path,
    active_cert: &Path,
    active_key: &Path,
    der1: &[u8],
    der2: &[u8],
) {
    let admin_get = |path: &str| -> HttpResp {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
        );
        tls_oneshot(admin_addr, tls_cfg, req.as_bytes())
    };

    let ready0 = admin_get("/readyz");
    assert_eq!(ready0.status, 200, "{}", ready0.body);
    assert_eq!(ready0.leaf_der, der1);
    assert_eq!(
        ready0.body,
        r#"{"ready":true,"draining":false,"liveActors":1,"liveBoxes":0,"expectedBoxes":0}"#
    );

    // Atomically swap cert2 + key2 (0o600) and send SIGHUP.
    let tmp_cert = dir.join("next-cert.tmp");
    let tmp_key = dir.join("next-key.tmp");
    fs::copy(cert2, &tmp_cert).expect("copy cert2");
    fs::copy(key2, &tmp_key).expect("copy key2");
    fs::set_permissions(&tmp_key, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    fs::rename(&tmp_cert, active_cert).expect("rename cert2");
    fs::rename(&tmp_key, active_key).expect("rename key2");

    // SAFETY: `child.id()` is the live spawned `tts-box serve` PID; `SIGHUP` triggers reload.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGHUP);
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut rotated = false;
    while Instant::now() < deadline {
        let m = admin_get("/metrics");
        if m.body.contains("tts_box_reloads_total 1\n") {
            assert_eq!(m.leaf_der, der2);
            assert!(m.body.contains("# TYPE tts_box_reloads_total counter\n"));
            assert!(
                m.body
                    .contains("# TYPE tts_box_reload_failures_total counter\n")
            );
            assert!(m.body.contains("tts_box_reload_failures_total 0\n"));
            rotated = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(rotated, "timed out waiting for SIGHUP TLS cert rotation");

    // Corrupt active-key.pem and send SIGHUP -> fail-closed (retains der2, increments reload_failures_total).
    let bad_tmp = dir.join("corrupt-key.tmp");
    fs::write(
        &bad_tmp,
        "-----BEGIN PRIVATE KEY-----\nnot-valid-base64-key\n-----END PRIVATE KEY-----\n",
    )
    .expect("write corrupt key");
    fs::set_permissions(&bad_tmp, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    fs::rename(&bad_tmp, active_key).expect("rename corrupt key");

    // SAFETY: `child.id()` is the live `tts-box serve` PID; `SIGHUP` exercises fail-closed reload.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGHUP);
    }

    let fail_deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_fail = false;
    while Instant::now() < fail_deadline {
        let m = admin_get("/metrics");
        if m.body.contains("tts_box_reload_failures_total 1\n") {
            assert_eq!(
                m.leaf_der, der2,
                "active cert must stay der2 on failed reload"
            );
            assert!(m.body.contains("tts_box_reloads_total 1\n"));
            saw_fail = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        saw_fail,
        "timed out waiting for failed SIGHUP reload metric"
    );

    // Start a 350ms in-flight HTTPS request, send SIGTERM, verify /readyz answers 503 draining:true.
    let hook_owned = hook_addr.to_string();
    let cfg_clone = Arc::clone(tls_cfg);
    let secret_owned = secret.to_string();
    let slow_handle = thread::spawn(move || {
        let body = r#"{"tagName":"drain-flight","delayMs":350}"#;
        let req = format!(
            "POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret_owned}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        tls_oneshot(&hook_owned, &cfg_clone, req.as_bytes())
    });

    let wf_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < wf_deadline {
        let h = admin_get("/healthz");
        if h.body.contains(r#""pendingWorkflows":1"#) {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    // SAFETY: `child.id()` is the live `tts-box serve` PID; `SIGTERM` initiates graceful drain.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    thread::sleep(Duration::from_millis(25));

    let drain_ready = admin_get("/readyz");
    assert_eq!(drain_ready.status, 503, "{}", drain_ready.body);
    assert_eq!(drain_ready.header("connection"), Some("close"));
    assert!(drain_ready.body.contains(r#""ready":false"#));
    assert!(drain_ready.body.contains(r#""draining":true"#));

    let slow_resp = slow_handle.join().expect("join slow request");
    assert_eq!(slow_resp.status, 200, "{}", slow_resp.body);
    assert!(slow_resp.body.contains("drain-flight"));

    let (code, stdout, stderr) = child.finish();
    assert_eq!(code, Some(0), "serve exit code: {stderr}");
    assert!(stdout.is_empty());

    // Strict redaction and JSON-lines schema validation on stderr.
    assert!(!stderr.contains(secret), "stderr leaked secret: {stderr}");
    assert!(
        !stderr.contains("body-secret-alpha") && !stderr.contains("not-valid-base64-key"),
        "stderr leaked body or key: {stderr}"
    );
    assert!(
        !stderr.contains("-----BEGIN"),
        "stderr leaked PEM: {stderr}"
    );

    let lines: Vec<&str> = stderr.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(!lines.is_empty(), "expected JSON log lines on stderr");
    for ev in [
        r#""event":"http_request""#,
        r#""event":"mcp_call""#,
        r#""event":"reload""#,
        r#""event":"reload_error""#,
        r#""event":"drain""#,
        r#""event":"shutdown""#,
    ] {
        assert!(stderr.contains(ev), "missing {ev} in stderr:\n{stderr}");
    }
    for line in lines {
        assert!(
            line.starts_with('{') && line.ends_with('}'),
            "non-JSON line: {line}"
        );
        assert!(
            line.contains(r#""ts":""#) && line.contains(r#""level":""#),
            "{line}"
        );
        if line.contains(r#""event":"http_request""#) {
            for field in [
                r#""listener":""#,
                r#""method":""#,
                r#""path":""#,
                r#""status":"#,
                r#""durationMs":"#,
                r#""requestId":"req-"#,
            ] {
                assert!(line.contains(field), "missing {field} in {line}");
            }
        }
    }
}

#[test]
fn doctor_cli_standalone_valid_invalid_manifest_and_secret_redaction() {
    let tmp = TempDir::new("doctor");

    // Invalid flags / duplicate --json / >1 manifest -> exit 2, empty stdout.
    for bad_args in [
        &["doctor", "--unknown"][..],
        &["doctor", "--json", "--json"][..],
        &["doctor", "a.json", "b.json"][..],
    ] {
        let out = Command::new(TTS_BOX)
            .args(bad_args)
            .output()
            .expect("doctor bad");
        assert_eq!(out.status.code(), Some(2), "args={bad_args:?}");
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).starts_with("tts-box:"));
    }

    // Standalone plain and --json exit 0 with empty stderr.
    let plain = Command::new(TTS_BOX)
        .arg("doctor")
        .output()
        .expect("doctor plain");
    assert_eq!(
        plain.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
    assert!(plain.stderr.is_empty());
    assert!(String::from_utf8_lossy(&plain.stdout).contains("tts-box doctor"));

    let json_host = Command::new(TTS_BOX)
        .args(["doctor", "--json"])
        .output()
        .expect("doctor --json");
    assert_eq!(json_host.status.code(), Some(0));
    assert!(json_host.stderr.is_empty());
    let host_txt = String::from_utf8_lossy(&json_host.stdout);
    assert_eq!(host_txt.trim().lines().count(), 1);
    assert!(host_txt.contains(r#""ok":true"#));
    for chk in ["platform", "tts_binary", "node", "tsc", "z3", "sandbox"] {
        assert!(
            host_txt.contains(&format!(r#""name":"{chk}""#)),
            "missing {chk}: {host_txt}"
        );
    }

    // Valid manifest with TLS + secret env -> exit 0, zero secret/PEM leakage.
    let cert = tmp.0.join("doc-cert.pem");
    let key = tmp.0.join("doc-key.pem");
    let _ = generate_self_signed_pem(&cert, &key, "doctor.local");
    let actor = tmp.0.join("actor.ts");
    fs::write(
        &actor,
        r#"type In = { readonly from: "caller"; readonly msg: number };
export const start = 0;
export function handle(state: number, msg: In) {
  return [state + msg.msg, { reply: state + msg.msg }];
}
"#,
    )
    .expect("write actor");
    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "a", "program": "actor.ts" }],
  "listen": [{
    "name": "admin",
    "bind": "127.0.0.1:0",
    "mode": "admin",
    "auth": { "type": "bearer", "env": "DOC_SECRET_99" },
    "tls": { "cert": "doc-cert.pem", "key": "doc-key.pem" }
  }],
  "boxes": []
}
"#,
    )
    .expect("write manifest");

    let secret_val = "never-leak-doc-secret-7733";
    let ok_doc = Command::new(TTS_BOX)
        .args(["doctor", "--json", manifest.to_str().expect("m")])
        .env("DOC_SECRET_99", secret_val)
        .output()
        .expect("doctor valid");
    assert_eq!(
        ok_doc.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_doc.stdout)
    );
    assert!(ok_doc.stderr.is_empty());
    let ok_txt = String::from_utf8_lossy(&ok_doc.stdout);
    assert!(ok_txt.contains(r#""ok":true"#) && ok_txt.contains(r#""name":"tls""#));
    assert!(!ok_txt.contains(secret_val) && !ok_txt.contains("-----BEGIN"));

    // Missing secret env -> exit 1, ok: false.
    let miss_doc = Command::new(TTS_BOX)
        .args(["doctor", "--json", manifest.to_str().expect("m")])
        .env_remove("DOC_SECRET_99")
        .output()
        .expect("doctor missing env");
    assert_eq!(miss_doc.status.code(), Some(1));
    assert!(miss_doc.stderr.is_empty());
    assert!(String::from_utf8_lossy(&miss_doc.stdout).contains(r#""ok":false"#));

    // World-readable key (0o644) -> exit 1, ok: false, zero PEM leakage.
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let perm_doc = Command::new(TTS_BOX)
        .args(["doctor", "--json", manifest.to_str().expect("m")])
        .env("DOC_SECRET_99", secret_val)
        .output()
        .expect("doctor 0644");
    assert_eq!(perm_doc.status.code(), Some(1));
    let perm_txt = String::from_utf8_lossy(&perm_doc.stdout);
    assert!(perm_txt.contains(r#""ok":false"#) && !perm_txt.contains("-----BEGIN"));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    // Syntax error in actor.ts -> exit 1, actors check ok: false.
    fs::write(&actor, "export const start = ;\n").expect("corrupt actor");
    let bad_actor_doc = Command::new(TTS_BOX)
        .args(["doctor", "--json", manifest.to_str().expect("m")])
        .env("DOC_SECRET_99", secret_val)
        .output()
        .expect("doctor bad actor");
    assert_eq!(bad_actor_doc.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_actor_doc.stdout).contains(r#""ok":false"#));
}

fn plain_http_oneshot(addr: &str, wire: &[u8]) -> HttpResp {
    let mut tcp = TcpStream::connect(addr).expect("connect plain tcp");
    tcp.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    tcp.write_all(wire).expect("write plain");
    tcp.flush().expect("flush plain");
    let mut reader = BufReader::new(tcp);
    read_http_from_bufread(&mut reader, Vec::new())
}

#[test]
fn online_wal_backup_under_live_serve_refusals_and_exact_replay() {
    let tmp = TempDir::new("wal-backup");
    let actor = tmp.0.join("counter.ts");
    fs::write(
        &actor,
        r#"interface State { count: number }
type In = {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: { readonly add: number } | null;
};
export const start: State = { count: 0 };
export function handle(state: State, msg: In) {
  const delta = msg.body !== null ? msg.body.add : 0;
  const next: State = { count: state.count + delta };
  return [next, { reply: { status: 200, json: next } }];
}
"#,
    )
    .expect("write actor");

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "counter", "program": "counter.ts" }],
  "listen": [{ "name": "api", "bind": "127.0.0.1:0", "mode": "http", "to": "counter", "parse": "json" }],
  "boxes": [],
  "limits": { "deadline": 5000, "waiting": 32, "snapshotEvery": 3 }
}
"#,
    )
    .expect("write manifest");

    // Bad CLI args / missing source / non-WAL file -> exit 2, empty stdout.
    let not_wal = tmp.0.join("not-wal.sqlite");
    fs::write(&not_wal, b"plain text not sqlite").expect("write non-wal");
    let missing_db = tmp.0.join("does-not-exist.db");
    let out_dest = tmp.0.join("dest.db");
    for bad in [
        vec!["wal", "backup"],
        vec!["wal", "backup", missing_db.to_str().expect("p")],
        vec![
            "wal",
            "backup",
            missing_db.to_str().expect("p"),
            out_dest.to_str().expect("d"),
        ],
        vec![
            "wal",
            "backup",
            not_wal.to_str().expect("p"),
            out_dest.to_str().expect("d"),
        ],
        vec![
            "wal",
            "backup",
            "--bogus",
            not_wal.to_str().expect("p"),
            out_dest.to_str().expect("d"),
        ],
    ] {
        let res = Command::new(TTS_BOX)
            .args(&bad)
            .output()
            .expect("wal backup bad");
        assert_eq!(res.status.code(), Some(2), "args={bad:?}");
        assert!(res.stdout.is_empty());
        assert!(String::from_utf8_lossy(&res.stderr).starts_with("tts-box:"));
    }

    // Invalid --log-format and duplicate --log-format refuse with exit 2.
    for bad_host in [
        &["serve", "--log-format=xml", manifest.to_str().expect("m")][..],
        &[
            "serve",
            "--log-format=json",
            "--log-format=plain",
            manifest.to_str().expect("m"),
        ][..],
    ] {
        let res = Command::new(TTS_BOX)
            .args(bad_host)
            .output()
            .expect("bad log-format");
        assert_eq!(res.status.code(), Some(2));
        assert!(res.stdout.is_empty());
    }

    // Start live serve with TTS_BOX_LOG_JSON=1 (omitting --log-format) and --db.
    let db_path = tmp.0.join("live.db");
    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                manifest.to_str().expect("m"),
            ])
            .env("TTS_BOX_LOG_JSON", "1")
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );

    let api_addr = wait_listen_addrs(&listen_file, &["api"]).remove(0);
    for add in [10, 20, 12, 8] {
        let body = format!(r#"{{"add":{add}}}"#);
        let req = format!(
            "POST /inc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let resp = plain_http_oneshot(&api_addr, req.as_bytes());
        assert_eq!(resp.status, 200);
    }

    // Online atomic backup while `tts-box serve` is actively running on `live.db`.
    let backup_path = tmp.0.join("online-backup.db");
    let bkp = Command::new(TTS_BOX)
        .args([
            "wal",
            "backup",
            db_path.to_str().expect("db"),
            backup_path.to_str().expect("dest"),
        ])
        .output()
        .expect("wal backup online");
    assert_eq!(
        bkp.status.code(),
        Some(0),
        "online backup failed: {}",
        String::from_utf8_lossy(&bkp.stderr)
    );
    assert!(bkp.stderr.is_empty());
    let bkp_txt = String::from_utf8_lossy(&bkp.stdout);
    assert!(bkp_txt.contains(r#""turns":4"#), "{bkp_txt}");
    assert!(bkp_txt.contains(r#""snapshots":1"#), "{bkp_txt}");

    // Existing destination file, broken symlink, missing parent dir, and same-path all refuse with exit 2.
    let broken_link = tmp.0.join("broken-link.db");
    std::os::unix::fs::symlink(tmp.0.join("nowhere"), &broken_link).expect("symlink");
    let no_parent = tmp.0.join("missing-dir").join("dest.db");
    for bad_dest in [&backup_path, &broken_link, &no_parent, &db_path] {
        let dup = Command::new(TTS_BOX)
            .args([
                "wal",
                "backup",
                db_path.to_str().expect("db"),
                bad_dest.to_str().expect("dest"),
            ])
            .output()
            .expect("dup backup");
        assert_eq!(dup.status.code(), Some(2), "dest={}", bad_dest.display());
        assert!(dup.stdout.is_empty());
    }

    // Replay and wal status against the online backup reproduce exact committed state (count == 50).
    let st = Command::new(TTS_BOX)
        .args(["wal", "status", backup_path.to_str().expect("dest")])
        .output()
        .expect("wal status backup");
    assert_eq!(st.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&st.stdout).contains(r#""turns":4"#));

    let rep = Command::new(TTS_BOX)
        .args([
            "replay",
            manifest.to_str().expect("m"),
            backup_path.to_str().expect("dest"),
        ])
        .output()
        .expect("replay backup");
    assert_eq!(
        rep.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rep.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&rep.stdout).trim(),
        r#"{"process":"counter","seq":4,"state":{"count":50}}"#
    );

    // SAFETY: `child.id()` is the live `tts-box serve` PID; `SIGTERM` stops it cleanly.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let (code, _, stderr) = child.finish();
    assert_eq!(code, Some(0));
    for line in stderr.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.starts_with('{') && line.ends_with('}'),
            "TTS_BOX_LOG_JSON line: {line}"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn readyz_reports_503_when_box_dies() {
    let tmp = TempDir::new("dead-box-readyz");
    let box_dir = tmp.0.join("crashbox");
    fs::create_dir_all(&box_dir).expect("mkdir crashbox");
    fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/src/bin/tts-box/entry.mjs"),
        box_dir.join("entry.mjs"),
    )
    .expect("copy entry.mjs");
    fs::write(
        box_dir.join("adapter.mjs"),
        "export function crash() { process.exit(1); }\n",
    )
    .expect("write adapter.mjs");
    let stamp_hex = "a".repeat(64);
    fs::write(tmp.0.join("crashbox.stamp"), format!("{stamp_hex}\n")).expect("write stamp");

    let actor = tmp.0.join("driver.ts");
    fs::write(
        &actor,
        r#"type In =
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: string;
    }
  | { readonly from: "box"; readonly tag: number; readonly ok?: number; readonly error?: string; readonly code?: string; readonly text?: string };
export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.from === "listen") {
    return [state + 1, { ask: { box: "crashbox", fn: "crash", args: [], tag: 1 } }];
  }
  const outcome = msg.error !== undefined ? msg.error : "ok";
  return [state, { reply: { status: 200, json: { outcome } } }];
}
"#,
    )
    .expect("write clean driver.ts");

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "driver", "program": "driver.ts", "boxes": ["crashbox"] }}],
  "listen": [
    {{ "name": "web", "bind": "127.0.0.1:0", "mode": "http", "to": "driver" }},
    {{ "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }}
  ],
  "boxes": [{{
    "name": "crashbox",
    "folder": "crashbox",
    "lockfile": "{stamp_hex}",
    "restart": "never",
    "grant": {{ "read": [], "write": [], "env": [], "net": false }}
  }}],
  "limits": {{ "addressSpace": 4294967296, "descriptors": 64 }}
}}
"#
        ),
    )
    .expect("write manifest");

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().expect("m")])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve with box"),
    );

    let addrs = wait_listen_addrs(&listen_file, &["web", "admin"]);
    let (web_addr, admin_addr) = (&addrs[0], &addrs[1]);

    // Initially liveBoxes == 1 == expectedBoxes -> 200 OK.
    let r_ok = plain_http_oneshot(
        admin_addr,
        b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_ok.status, 200, "{}", r_ok.body);
    assert_eq!(
        r_ok.body,
        r#"{"ready":true,"draining":false,"liveActors":1,"liveBoxes":1,"expectedBoxes":1}"#
    );

    // Crash the box via `/die` -> box exits and stays dead (`restart: "never"`).
    let r_crash = plain_http_oneshot(
        web_addr,
        b"POST /die HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(r_crash.status, 200);
    assert!(r_crash.body.contains("box_dead"), "{}", r_crash.body);

    // Now liveBoxes == 0 < expectedBoxes == 1 -> /readyz returns 503 Service Unavailable!
    let r_unready = plain_http_oneshot(
        admin_addr,
        b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_unready.status, 503, "{}", r_unready.body);
    assert_eq!(r_unready.header("connection"), Some("close"));
    assert_eq!(
        r_unready.body,
        r#"{"ready":false,"draining":false,"liveActors":1,"liveBoxes":0,"expectedBoxes":1}"#
    );

    // SAFETY: `child.id()` is the live `tts-box serve` PID; `SIGTERM` stops it cleanly.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let (code, _, _) = child.finish();
    assert_eq!(code, Some(0));
}
