//! Integration tests for `v0.14.0` (Slice 14) Box Contract v15:
//! - Mutual TLS (`listen[].tls.clientCa`) with `SIGHUP` CA rotation, fail-closed reload,
//!   `tts-box doctor` validation, and workspace write-path guard
//! - Per-listener token-bucket `listen[].rateLimit` (`429`, `Retry-After`, 12-metric `/metrics`,
//!   `"rate_limited"` JSON log event, `"admin"` refusal)
//! - End-to-end `X-Request-Id` header & JSON log correlation across `"http"`, `"mcp"`, and `"admin"`
//! - Cross-platform `tts-box wal verify [--json] <manifest> <db>` (healthy, tampered, corrupt, compacted)

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s14-v15-{tag}-{}-{id}", std::process::id()));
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
    cli_cert: PathBuf,
    cli_key: PathBuf,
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
    CertBundle {
        ca_cert,
        cli_cert,
        cli_key,
    }
}

fn build_client_config(
    srv_ca_pem: &Path,
    client_identity: Option<(&Path, &Path)>,
) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_file_iter(srv_ca_pem).unwrap() {
        roots.add(item.unwrap()).unwrap();
    }
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut cfg = match client_identity {
        Some((cert_path, key_path)) => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
                .unwrap()
                .map(|c| c.unwrap())
                .collect();
            let key = PrivateKeyDer::from_pem_file(key_path).unwrap();
            builder.with_client_auth_cert(certs, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    cfg.resumption = rustls::client::Resumption::disabled();
    Arc::new(cfg)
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

fn try_tls_request(
    addr: &str,
    cfg: &Arc<rustls::ClientConfig>,
    wire: &[u8],
) -> Result<HttpResp, String> {
    let mut tcp = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let sname = ServerName::try_from("localhost").unwrap();
    let mut conn =
        rustls::ClientConnection::new(Arc::clone(cfg), sname).map_err(|e| e.to_string())?;
    let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
    stream.write_all(wire).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    read_http_resp(&mut reader)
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

#[test]
fn mtls_client_ca_sighup_rotation_fail_closed_rate_limit_and_request_id() {
    let tmp = TempDir::new("mtls-rl-reqid");
    let ca1 = gen_cert_bundle(&tmp.0, "ca1");
    let ca2 = gen_cert_bundle(&tmp.0, "ca2");
    let active_ca = tmp.0.join("active_ca.pem");
    fs::copy(&ca1.ca_cert, &active_ca).unwrap();

    let actor = tmp.0.join("edge.ts");
    fs::write(
        &actor,
        r#"interface CallerMsg { readonly delta: number }
type In =
  | { readonly from: "caller"; readonly msg: CallerMsg }
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: string;
    };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: In) {
  if (msg.from === "caller") {
    const next = state + (msg.msg.delta >= 0 ? msg.msg.delta : 0);
    return [next, { reply: { count: next } }];
  }
  const next = state + 1;
  return [next, { reply: { status: 200, json: { count: next } } }];
}
"#,
    )
    .unwrap();

    // Refuse `rateLimit` on `"admin"` mode and invalid `rateLimit` / `clientCa` shapes.
    let bad_admin_rl = tmp.0.join("bad_admin_rl.json");
    fs::write(
        &bad_admin_rl,
        r#"{
  "processes": [{ "name": "edge", "program": "edge.ts" }],
  "boxes": [],
  "listen": [{
    "name": "adm",
    "bind": "127.0.0.1:0",
    "mode": "admin",
    "rateLimit": { "requestsPerSecond": 10, "burst": 10 }
  }]
}"#,
    )
    .unwrap();
    let bad_out = Command::new(TTS_BOX)
        .args(["serve", bad_admin_rl.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("rateLimit"));

    let symlink_ca = tmp.0.join("symlink_ca.pem");
    symlink(&ca1.ca_cert, &symlink_ca).unwrap();
    let bad_sym_manifest = tmp.0.join("bad_sym.json");
    fs::write(
        &bad_sym_manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "edge", "program": "edge.ts" }}],
  "boxes": [],
  "listen": [{{
    "name": "web",
    "bind": "127.0.0.1:0",
    "to": "edge",
    "tls": {{ "cert": "ca1_srv.crt", "key": "ca1_srv.key", "clientCa": "{}" }}
  }}]
}}"#,
            symlink_ca.file_name().unwrap().to_str().unwrap()
        ),
    )
    .unwrap();
    let doc_sym = Command::new(TTS_BOX)
        .args(["doctor", "--json", bad_sym_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(doc_sym.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&doc_sym.stdout).contains(r#""ok":false"#));

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "edge", "program": "edge.ts" }],
  "boxes": [],
  "listen": [
    {
      "name": "mtls",
      "bind": "127.0.0.1:0",
      "to": "edge",
      "tls": { "cert": "ca1_srv.crt", "key": "ca1_srv.key", "clientCa": "active_ca.pem" },
      "rateLimit": { "requestsPerSecond": 1, "burst": 2 }
    },
    {
      "name": "mcp",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "rateLimit": { "requestsPerSecond": 1, "burst": 2 }
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin"
    }
  ],
  "limits": { "deadline": 5000, "waiting": 32, "snapshotEvery": 1 }
}"#,
    )
    .unwrap();

    // Verify `tts-box doctor --json`, `tts sim`, and `tts prove` accept mTLS + rateLimit manifests.
    let doc_ok = Command::new(TTS_BOX)
        .args(["doctor", "--json", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        doc_ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&doc_ok.stdout)
    );
    let doc_stdout = String::from_utf8_lossy(&doc_ok.stdout);
    assert!(doc_stdout.contains(r#""ok":true"#) && doc_stdout.contains("1 mTLS"));

    assert!(
        Command::new(TTS)
            .args(["sim", "--seeds=1..3", manifest.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(TTS)
            .args(["prove", manifest.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );

    let db_path = tmp.0.join("state.db");
    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                "--log-format=json",
                manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );

    let addrs = wait_listen_addrs(&listen_file, &["mtls", "mcp", "admin"]);
    let (mtls_addr, mcp_addr, admin_addr) = (&addrs[0], &addrs[1], &addrs[2]);

    let cfg_no_cli = build_client_config(&ca1.ca_cert, None);
    let cfg_ca1_cli = build_client_config(&ca1.ca_cert, Some((&ca1.cli_cert, &ca1.cli_key)));
    let cfg_ca2_cli = build_client_config(&ca1.ca_cert, Some((&ca2.cli_cert, &ca2.cli_key)));

    // 1. Missing client certificate and untrusted CA2 client certificate must fail TLS handshake.
    assert!(
        try_tls_request(
            mtls_addr,
            &cfg_no_cli,
            b"GET /no-cert HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .is_err()
    );
    assert!(
        try_tls_request(
            mtls_addr,
            &cfg_ca2_cli,
            b"GET /wrong-ca HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .is_err()
    );

    // 2. Valid CA1 client cert succeeds, echoes valid X-Request-Id, falls back on invalid X-Request-Id, and 3rd hits 429!
    let r1 = try_tls_request(
        mtls_addr,
        &cfg_ca1_cli,
        b"GET /one HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: trace-abc_1.0\r\nConnection: close\r\n\r\n",
    )
    .expect("mTLS req1");
    assert_eq!(r1.status, 200);
    assert_eq!(r1.header("x-request-id"), Some("trace-abc_1.0"));
    assert_eq!(r1.body, r#"{"count":1}"#);

    let r2 = try_tls_request(
        mtls_addr,
        &cfg_ca1_cli,
        b"GET /two HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: invalid/slash!\r\nConnection: close\r\n\r\n",
    )
    .expect("mTLS req2");
    assert_eq!(r2.status, 200);
    assert!(
        r2.header("x-request-id")
            .is_some_and(|v| v.starts_with("req-"))
    );
    assert_eq!(r2.body, r#"{"count":2}"#);

    let r3 = try_tls_request(
        mtls_addr,
        &cfg_ca1_cli,
        b"GET /three HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: burst-hit-http\r\nConnection: close\r\n\r\n",
    )
    .expect("mTLS req3 429");
    assert_eq!(r3.status, 429);
    assert_eq!(r3.header("x-request-id"), Some("burst-hit-http"));
    assert!(
        r3.header("retry-after")
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|s| s >= 1)
    );
    assert_eq!(r3.body, r#"{"error":"rate_limited"}"#);

    // 3. Streamable HTTP MCP listener X-Request-Id correlation + rateLimit burst exhaustion.
    let mcp_call_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"edge","arguments":{"delta":5}}}"#;
    let mcp_req = |req_id: &str| -> HttpResp {
        let wire = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mcp_call_body}",
            mcp_call_body.len()
        );
        plain_request(mcp_addr, wire.as_bytes())
    };
    let m1 = mcp_req("mcp-trace-1");
    assert_eq!(m1.status, 200);
    assert_eq!(m1.header("x-request-id"), Some("mcp-trace-1"));
    assert!(m1.body.contains(r#"\"count\":7"#));

    let m2 = mcp_req("mcp-trace-2");
    assert_eq!(m2.status, 200);
    assert_eq!(m2.header("x-request-id"), Some("mcp-trace-2"));

    let m3 = mcp_req("mcp-burst-3");
    assert_eq!(m3.status, 429);
    assert_eq!(m3.header("x-request-id"), Some("mcp-burst-3"));
    assert_eq!(m3.body, r#"{"error":"rate_limited"}"#);

    // 4. Keep-alive X-Request-Id isolation on admin + 12-metric `/metrics` check.
    {
        let tcp = TcpStream::connect(admin_addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(tcp);
        reader
            .get_mut()
            .write_all(
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: admin-custom-1\r\n\r\n",
            )
            .unwrap();
        let a1 = read_http_resp(&mut reader).unwrap();
        assert_eq!(a1.status, 200);
        assert_eq!(a1.header("x-request-id"), Some("admin-custom-1"));

        // Second request on same keep-alive socket omits X-Request-Id -> must mint fresh `req-<n>`.
        reader
            .get_mut()
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let a2 = read_http_resp(&mut reader).unwrap();
        assert_eq!(a2.status, 200);
        assert!(
            a2.header("x-request-id")
                .is_some_and(|v| v.starts_with("req-"))
        );
        for (metric, kind) in [
            ("tts_box_http_requests_total", "counter"),
            ("tts_box_http_auth_failures_total", "counter"),
            ("tts_box_http_rate_limited_total", "counter"),
            ("tts_box_mcp_calls_total", "counter"),
            ("tts_box_actors_live", "gauge"),
            ("tts_box_actors_ended", "gauge"),
            ("tts_box_box_restarts_total", "counter"),
            ("tts_box_pending_workflows", "gauge"),
            ("tts_box_wal_turns", "gauge"),
            ("tts_box_wal_snapshots", "gauge"),
            ("tts_box_reloads_total", "counter"),
            ("tts_box_reload_failures_total", "counter"),
        ] {
            assert!(
                a2.body.contains(&format!("# TYPE {metric} {kind}\n")),
                "missing {metric} ({kind}) in:\n{}",
                a2.body
            );
        }
        assert!(a2.body.contains("tts_box_http_rate_limited_total 2\n"));
    }

    // 5. `SIGHUP` CA rotation from CA1 -> CA2 + token refill recovery.
    let next_ca_tmp = tmp.0.join("next_ca.tmp");
    fs::copy(&ca2.ca_cert, &next_ca_tmp).unwrap();
    fs::rename(&next_ca_tmp, &active_ca).unwrap();
    // SAFETY: `child.id()` is the live spawned `tts-box serve` PID; `SIGHUP` triggers reload.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGHUP) };
    thread::sleep(Duration::from_millis(1_150));

    let r4 = try_tls_request(
        mtls_addr,
        &cfg_ca2_cli,
        b"GET /rotated HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .expect("CA2 accepted after SIGHUP");
    assert_eq!(r4.status, 200);
    assert_eq!(r4.body, r#"{"count":13}"#);

    assert!(
        try_tls_request(
            mtls_addr,
            &cfg_ca1_cli,
            b"GET /old-ca HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .is_err(),
        "old CA1 must be rejected after SIGHUP rotation"
    );

    // 6. Fail-closed `SIGHUP` on corrupt `clientCa` retains CA2 and increments `reload_failures_total`.
    fs::write(&active_ca, "not valid pem data\n").unwrap();
    // SAFETY: `child.id()` is the live spawned `tts-box serve` PID; `SIGHUP` exercises fail-closed reload.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGHUP) };
    let fail_deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_reload_failure = false;
    while Instant::now() < fail_deadline {
        let met = plain_request(
            admin_addr,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        if met.body.contains("tts_box_reload_failures_total 1\n") {
            saw_reload_failure = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(saw_reload_failure, "expected reload_failures_total == 1");
    thread::sleep(Duration::from_millis(1_050));
    let r5 = try_tls_request(
        mtls_addr,
        &cfg_ca2_cli,
        b"GET /still-ca2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .expect("CA2 still active after fail-closed SIGHUP");
    assert_eq!(r5.status, 200);

    // SAFETY: `child.id()` is the live `tts-box serve` PID; `SIGTERM` initiates clean shutdown.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let (code, _, stderr) = child.finish();
    assert_eq!(code, Some(0), "serve stderr: {stderr}");
    assert!(
        stderr.lines().any(|l| {
            l.contains(r#""event":"http_request""#) && l.contains(r#""requestId":"trace-abc_1.0""#)
        }),
        "missing http_request trace-abc_1.0 in:\n{stderr}"
    );
    assert!(
        stderr.lines().any(|l| {
            l.contains(r#""event":"rate_limited""#)
                && l.contains(r#""level":"warn""#)
                && l.contains(r#""status":429"#)
                && l.contains(r#""requestId":"burst-hit-http""#)
        }),
        "missing rate_limited burst-hit-http in:\n{stderr}"
    );
    assert!(
        stderr.lines().any(|l| {
            l.contains(r#""event":"mcp_call""#) && l.contains(r#""requestId":"mcp-trace-1""#)
        }),
        "missing mcp_call mcp-trace-1 in:\n{stderr}"
    );

    // Restore valid `active_ca.pem` so `manifest.json` passes preflight in `wal verify` & `wal compact`.
    fs::copy(&ca2.ca_cert, &active_ca).unwrap();

    // 7. `tts-box wal verify` on healthy DB, compacted DB, tampered snapshot DB, and corrupt SQLite files.
    for args in [
        vec![
            "wal",
            "verify",
            "--json",
            manifest.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ],
        vec![
            "wal",
            "verify",
            manifest.to_str().unwrap(),
            "--json",
            db_path.to_str().unwrap(),
        ],
        vec![
            "wal",
            "verify",
            manifest.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ],
    ] {
        let out = Command::new(TTS_BOX).args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "wal verify {args:?} failed: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let tampered_db = tmp.0.join("tampered.db");
    assert!(
        Command::new(TTS_BOX)
            .args([
                "wal",
                "backup",
                db_path.to_str().unwrap(),
                tampered_db.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    {
        let conn = Connection::open(&tampered_db).unwrap();
        conn.execute("UPDATE wal_snapshots SET state_json = '777777'", [])
            .unwrap();
    }
    let bad_ver = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            manifest.to_str().unwrap(),
            tampered_db.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_ver.status.code(), Some(1));
    let bad_stdout = String::from_utf8_lossy(&bad_ver.stdout);
    assert!(bad_stdout.contains(r#""ok":false"#) && bad_stdout.contains("snapshot mismatch"));

    let compacted_db = tmp.0.join("compacted.db");
    assert!(
        Command::new(TTS_BOX)
            .args([
                "wal",
                "backup",
                db_path.to_str().unwrap(),
                compacted_db.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(TTS_BOX)
            .args([
                "wal",
                "compact",
                manifest.to_str().unwrap(),
                compacted_db.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let comp_ver = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest.to_str().unwrap(),
            compacted_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        comp_ver.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&comp_ver.stdout)
    );
    assert!(String::from_utf8_lossy(&comp_ver.stdout).contains(r#""ok":true"#));

    // Non-SQLite file refuses with exit 2; missing DB refuses with exit 2.
    let garbage_db = tmp.0.join("garbage.db");
    fs::write(&garbage_db, b"not a sqlite file at all").unwrap();
    assert_eq!(
        Command::new(TTS_BOX)
            .args([
                "wal",
                "verify",
                "--json",
                manifest.to_str().unwrap(),
                garbage_db.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
    assert_eq!(
        Command::new(TTS_BOX)
            .args([
                "wal",
                "verify",
                "--json",
                manifest.to_str().unwrap(),
                tmp.0.join("missing.db").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code(),
        Some(2)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn workspace_guard_refuses_box_write_grant_reaching_tls_client_ca() {
    let tmp = TempDir::new("guard-client-ca");
    let bundle = gen_cert_bundle(&tmp.0, "g");
    let ca_dir = tmp.0.join("certs");
    fs::create_dir_all(&ca_dir).unwrap();
    let guarded_ca = ca_dir.join("client_ca.pem");
    fs::copy(&bundle.ca_cert, &guarded_ca).unwrap();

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

    let manifest = tmp.0.join("manifest.json");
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
  "listen": [{{
    "name": "mtls",
    "bind": "127.0.0.1:0",
    "to": "p",
    "tls": {{
      "cert": "g_srv.crt",
      "key": "g_srv.key",
      "clientCa": "certs/client_ca.pem"
    }}
  }}]
}}"#,
            box_folder.display(),
            ca_dir.display(),
        ),
    )
    .unwrap();

    let out = Command::new(TTS_BOX)
        .args(["serve", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("the write path") && stderr.contains("reaches"),
        "expected write-path guard refusal on clientCa, got: {stderr}"
    );
}

#[test]
fn wal_verify_handles_post_compaction_turns_and_corrupt_sqlite_pages() {
    let tmp = TempDir::new("wal-verify-deep");
    let actor = tmp.0.join("acc.ts");
    fs::write(
        &actor,
        r#"interface CallerMsg { readonly add: number }
type In = { readonly from: "caller"; readonly msg: CallerMsg };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(s: number, m: In) {
  const next = s + (m.msg.add >= 0 ? m.msg.add : 0);
  return [next, { reply: next }];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "acc", "program": "acc.ts" }],
  "boxes": [],
  "limits": { "snapshotEvery": 2 }
}"#,
    )
    .unwrap();

    let db = tmp.0.join("acc.db");
    let run_host = |lines: &[&str]| {
        let mut child = Command::new(TTS_BOX)
            .args([
                "host",
                &format!("--db={}", db.display()),
                manifest.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut child_in = child.stdin.take().unwrap();
        let mut child_out = BufReader::new(child.stdout.take().unwrap());
        for line in lines {
            writeln!(child_in, "{line}").unwrap();
            child_in.flush().unwrap();
            let mut reply = String::new();
            let n = child_out.read_line(&mut reply).unwrap();
            assert!(n > 0 && reply.contains(r#""reply":"#), "bad reply: {reply}");
        }
        drop(child_in);
        drop(child_out);
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // Run 3 turns -> compact -> run 2 more turns -> verify compacted + post-compact turns!
    run_host(&[
        r#"{"id":1,"op":"send","to":"acc","msg":{"add":10}}"#,
        r#"{"id":2,"op":"send","to":"acc","msg":{"add":20}}"#,
        r#"{"id":3,"op":"send","to":"acc","msg":{"add":5}}"#,
    ]);
    assert!(
        Command::new(TTS_BOX)
            .args([
                "wal",
                "compact",
                manifest.to_str().unwrap(),
                db.to_str().unwrap()
            ])
            .status()
            .unwrap()
            .success()
    );
    run_host(&[
        r#"{"id":4,"op":"send","to":"acc","msg":{"add":7}}"#,
        r#"{"id":5,"op":"send","to":"acc","msg":{"add":3}}"#,
        r#"{"id":6,"op":"send","to":"acc","msg":{"add":1}}"#,
    ]);

    let ok_ver = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest.to_str().unwrap(),
            db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_ver.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_ver.stdout)
    );
    let ok_str = String::from_utf8_lossy(&ok_ver.stdout);
    assert!(
        ok_str.contains(r#""ok":true"#)
            && ok_str.contains(r#""turns":3"#)
            && ok_str.contains(r#""verifiedSnapshots":2"#),
        "unexpected post-compact verify output: {ok_str}"
    );

    // Corrupt a later B-tree page of a standalone SQLite DB so header opens but integrity_check fails (exit 1).
    let corrupt_db = tmp.0.join("page_corrupt.db");
    {
        let conn = Connection::open(&corrupt_db).unwrap();
        conn.pragma_update(None, "page_size", 1024).unwrap();
        conn.execute_batch(
            "CREATE TABLE wal_turns (seq INTEGER PRIMARY KEY, workflow_id INTEGER, process TEXT, kind TEXT, cap INTEGER, envelope_json TEXT, effect_kind TEXT, effect_json TEXT);
             CREATE TABLE wal_snapshots (process TEXT, snap_seq INTEGER, kind TEXT, cap INTEGER, state_json TEXT, PRIMARY KEY (process, snap_seq));",
        )
        .unwrap();
        for i in 1..=60 {
            conn.execute(
                "INSERT INTO wal_turns VALUES (?1, 1, 'acc', 'acc', NULL, ?2, 'reply', '1')",
                rusqlite::params![
                    i,
                    format!("{{\"from\":\"caller\",\"msg\":{{\"add\":{i}}}}}")
                ],
            )
            .unwrap();
        }
    }
    let mut raw = fs::read(&corrupt_db).unwrap();
    assert!(raw.len() >= 3072);
    for b in &mut raw[2048..3072] {
        *b = 0xFF;
    }
    fs::write(&corrupt_db, &raw).unwrap();

    let page_bad = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest.to_str().unwrap(),
            corrupt_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        matches!(page_bad.status.code(), Some(1 | 2)),
        "expected exit 1 or 2 on page-corrupted SQLite file, got {:?}",
        page_bad.status.code()
    );
    if page_bad.status.code() == Some(1) {
        assert!(String::from_utf8_lossy(&page_bad.stdout).contains(r#""ok":false"#));
    }
}
