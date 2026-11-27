//! Integration tests for `v0.21.0` (Slice 21, PR 21.1) Box Contract v21 Part 1:
//! - Per-route `auth` & `rateLimit` overrides on `listen[].routes[]`:
//!   - `hmac-sha256` + `bearer` + `null` public bypass + `Inherit` (including `prevEnv` dual-secret rotation),
//!   - exact evaluation order: `trustedProxies`/`allowCidrs` (`403`) -> `cors` preflight (`204`/`403`)
//!     -> route lookup -> effective `auth` (`401` + `WWW-Authenticate` + CORS + HSTS + `stripHeader`,
//!     including `401` before `404` on unmatched path when listener `auth` is set, and direct `404`
//!     with `HEAD` support when listener `auth` is unset, without consuming rate-limit tokens)
//!     -> effective `rateLimit` (independent global and per-IP buckets + `null` disable + `Inherit`)
//!     -> JSON body parse & actor dispatch,
//!   - secret environment isolation (`env`/`prevEnv` stripped from `tts` and never leaked on stderr/stdout),
//!   - invalid route override manifest refusals & `tts-box doctor --json` / `tts sim` / `tts prove` validation.
//! - Fail-closed `SIGHUP` live reload of `listen[].allowCidrs` & `listen[].trustedProxies`:
//!   - live `SIGHUP` signal handling on plain HTTP/MCP/admin listeners without TLS,
//!   - dynamic `allowCidrs` (`403 -> 200 -> 403`) and `trustedProxies` updates across new and
//!     already-open persistent HTTP/1.1 `keep-alive` connections,
//!   - fail-closed rollback on invalid CIDR, corrupt JSON, missing active listener, and unknown-key typos,
//!   - Prometheus `tts_box_reloads_total` & `tts_box_reload_failures_total` counters and structured
//!     `"reload"` & `"reload_error"` JSON operational logs.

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

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s21-v21-{tag}-{}-{id}", std::process::id()));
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

fn hmac_sha256_hex(key: &str, payload: &str) -> String {
    let out = Command::new("openssl")
        .args(["dgst", "-sha256", "-hmac", key, "-hex"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().unwrap().write_all(payload.as_bytes())?;
            c.wait_with_output()
        })
        .expect("openssl hmac");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .last()
        .unwrap()
        .to_ascii_lowercase()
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
            && !inner.is_empty()
        {
            let mut map = HashMap::new();
            for entry in inner.split(',') {
                if let Some((k, v)) = entry.split_once(':') {
                    let key = k.trim().trim_matches('"').to_string();
                    let addr: SocketAddr = v.trim().trim_matches('"').parse().unwrap();
                    map.insert(key, addr);
                }
            }
            if !map.is_empty() {
                return map;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for listen file {}", path.display());
}

fn metric_value(metrics_body: &str, name: &str) -> Option<u64> {
    let prefix = format!("{name} ");
    metrics_body
        .lines()
        .find_map(|l| l.strip_prefix(&prefix)?.trim().parse::<u64>().ok())
}

fn write_route_actor(dir: &Path, file_name: &str, tag: &str, json_mode: bool) {
    let body_ty = if json_mode {
        "{ readonly evt: string } | null"
    } else {
        "string"
    };
    let src = format!(
        r#"interface ListenMsg {{
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: {body_ty};
}}
export const start: number = 0;
export function invariant(state: number): boolean {{
  return Number.isInteger(state) && state >= 0;
}}
export function handle(state: number, msg: ListenMsg) {{
  let sawAuthHdr = false;
  for (const pair of msg.headers) {{
    if (pair[0] === "authorization" || pair[0] === "x-sig" || pair[0] === "x-route-token") {{
      sawAuthHdr = true;
    }}
  }}
  return [
    state + 1,
    {{
      reply: {{
        status: 200,
        json: {{ route: "{tag}", path: msg.path, turn: state + 1, sawAuthHdr: sawAuthHdr }}
      }}
    }}
  ];
}}
"#
    );
    fs::write(dir.join(file_name), src).unwrap();
}

#[test]
fn per_route_auth_and_rate_limit_overrides_enforce_precedence_cors_hsts_and_isolation() {
    let tmp = TempDir::new("route-overrides");
    let ca_cert = gen_ca_and_server_certs(&tmp.0, "s21");
    let tls_cfg = tls_client_config(&ca_cert);

    write_route_actor(&tmp.0, "wh.ts", "webhooks", true);
    write_route_actor(&tmp.0, "api.ts", "api", false);
    write_route_actor(&tmp.0, "pub.ts", "public", false);
    write_route_actor(&tmp.0, "inh.ts", "inherit_rl", false);
    write_route_actor(&tmp.0, "rt.ts", "route_bearer", false);

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [
    { "name": "wh", "program": "wh.ts" },
    { "name": "api", "program": "api.ts" },
    { "name": "pub", "program": "pub.ts" },
    { "name": "inh", "program": "inh.ts" },
    { "name": "rt", "program": "rt.ts" }
  ],
  "boxes": [],
  "listen": [
    {
      "name": "edge",
      "bind": "127.0.0.1:0",
      "tls": { "cert": "s21_srv.crt", "key": "s21_srv.key" },
      "hsts": { "maxAgeSeconds": 3600, "includeSubDomains": true },
      "trustedProxies": ["127.0.0.1/32"],
      "cors": {
        "allowedOrigins": ["https://portal.example.com"],
        "allowedMethods": ["GET", "POST", "OPTIONS"],
        "allowedHeaders": ["content-type", "authorization", "x-sig", "x-route-token"]
      },
      "auth": {
        "type": "bearer",
        "env": "S21_EDGE_TOK",
        "prevEnv": "S21_EDGE_PREV"
      },
      "rateLimit": { "requestsPerSecond": 1, "burst": 2 },
      "routes": [
        {
          "prefix": "/webhooks",
          "to": "wh",
          "parse": "json",
          "auth": {
            "type": "hmac-sha256",
            "header": "x-sig",
            "env": "S21_WH_SEC",
            "prefix": "sha256="
          },
          "rateLimit": { "requestsPerSecond": 1, "burst": 1 }
        },
        {
          "prefix": "/api",
          "to": "api",
          "rateLimit": null
        },
        {
          "prefix": "/public",
          "to": "pub",
          "auth": null,
          "rateLimit": { "requestsPerSecond": 1, "burst": 2, "key": "ip", "maxKeys": 16 }
        },
        {
          "prefix": "/inherit-rl",
          "to": "inh",
          "auth": null
        },
        {
          "prefix": "/partner",
          "to": "rt",
          "auth": {
            "type": "bearer",
            "header": "x-route-token",
            "prefix": "Token ",
            "env": "S21_PARTNER_TOK"
          },
          "rateLimit": null
        }
      ]
    },
    {
      "name": "open_edge",
      "bind": "127.0.0.1:0",
      "rateLimit": { "requestsPerSecond": 1, "burst": 1 },
      "routes": [
        { "prefix": "/pub", "to": "pub" }
      ]
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin"
    }
  ],
  "limits": { "deadline": 5000, "waiting": 32 }
}
"#,
    )
    .unwrap();

    let edge_tok = "edge-primary-secret-21";
    let edge_prev = "edge-prev-secret-21";
    let wh_sec = "wh-hmac-secret-21";
    let partner_tok = "partner-route-secret-21";

    // Validate `tts sim`, `tts prove`, and `tts-box doctor --json` on route overrides.
    let sim_out = Command::new(TTS)
        .args(["sim", "--seeds=1..5", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        sim_out.status.success(),
        "tts sim failed: {}",
        String::from_utf8_lossy(&sim_out.stderr)
    );
    let prove_out = Command::new(TTS)
        .args(["prove", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        prove_out.status.success(),
        "tts prove failed: {}",
        String::from_utf8_lossy(&prove_out.stderr)
    );
    let doc_out = Command::new(TTS_BOX)
        .args(["doctor", "--json", manifest.to_str().unwrap()])
        .env("S21_EDGE_TOK", edge_tok)
        .env("S21_EDGE_PREV", edge_prev)
        .env("S21_WH_SEC", wh_sec)
        .env("S21_PARTNER_TOK", partner_tok)
        .output()
        .unwrap();
    assert_eq!(doc_out.status.code(), Some(0));
    let doc_txt = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_txt.contains(r#""ok":true"#), "{doc_txt}");
    assert!(
        doc_txt.contains("validated 4 secret environment variable(s)"),
        "{doc_txt}"
    );
    for sec in [edge_tok, edge_prev, wh_sec, partner_tok] {
        assert!(!doc_txt.contains(sec), "doctor leaked secret: {doc_txt}");
    }

    let listen_file = tmp.0.join("listen.json");
    let guard = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", "--log-format=json", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .env("S21_EDGE_TOK", edge_tok)
            .env("S21_EDGE_PREV", edge_prev)
            .env("S21_WH_SEC", wh_sec)
            .env("S21_PARTNER_TOK", partner_tok)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_for_listen_file(&listen_file);
    let edge_addr = addrs["edge"];
    let open_addr = addrs["open_edge"];
    let admin_addr = addrs["admin"];

    // 1. CORS preflight OPTIONS on `/webhooks/pay` runs BEFORE auth & rateLimit (204, consumes 0 tokens).
    let preflight = tls_request(
        edge_addr,
        &tls_cfg,
        b"OPTIONS /webhooks/pay HTTP/1.1\r\nHost: localhost\r\nOrigin: https://portal.example.com\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(preflight.status, 204);
    assert_eq!(
        preflight
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://portal.example.com")
    );
    assert_eq!(
        preflight
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some("max-age=3600; includeSubDomains")
    );

    // 2. `/webhooks` uses route HMAC-SHA256: rejects listener Bearer -> 401 (with CORS+HSTS, without WWW-Authenticate, 0 rate-limit tokens consumed).
    let pretty_json = "{\n  \"evt\": \"charge.succeeded\"\n}";
    let bad_wh = tls_request(
        edge_addr,
        &tls_cfg,
        format!(
            "POST /webhooks/pay HTTP/1.1\r\nHost: localhost\r\nOrigin: https://portal.example.com\r\nAuthorization: Bearer {edge_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pretty_json}",
            pretty_json.len()
        )
        .as_bytes(),
    );
    assert_eq!(bad_wh.status, 401);
    assert!(!bad_wh.headers.contains_key("www-authenticate"));
    assert_eq!(
        bad_wh
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://portal.example.com")
    );
    assert!(bad_wh.headers.contains_key("strict-transport-security"));

    // Valid HMAC succeeds (burst 1 was NOT consumed by preflight or 401!), strips `x-sig`, and 2nd request gets 429!
    let sig = format!("sha256={}", hmac_sha256_hex(wh_sec, pretty_json));
    let ok_wh = tls_request(
        edge_addr,
        &tls_cfg,
        format!(
            "POST /webhooks/pay HTTP/1.1\r\nHost: localhost\r\nX-Sig: {sig}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pretty_json}",
            pretty_json.len()
        )
        .as_bytes(),
    );
    assert_eq!(ok_wh.status, 200, "{}", ok_wh.body);
    assert!(ok_wh.body.contains(r#""route":"webhooks""#));
    assert!(ok_wh.body.contains(r#""sawAuthHdr":false"#));

    let rl_wh = tls_request(
        edge_addr,
        &tls_cfg,
        format!(
            "POST /webhooks/pay HTTP/1.1\r\nHost: localhost\r\nOrigin: https://portal.example.com\r\nX-Sig: {sig}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pretty_json}",
            pretty_json.len()
        )
        .as_bytes(),
    );
    assert_eq!(rl_wh.status, 429);
    assert_eq!(rl_wh.body, r#"{"error":"rate_limited"}"#);
    assert!(rl_wh.headers.contains_key("retry-after"));
    assert_eq!(
        rl_wh
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://portal.example.com")
    );

    // 3. `/api` inherits listener Bearer (accepting primary & prevEnv) and disables rateLimit (`null`).
    let api_unauth = tls_request(
        edge_addr,
        &tls_cfg,
        b"GET /api/orders HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(api_unauth.status, 401);
    assert_eq!(
        api_unauth
            .headers
            .get("www-authenticate")
            .map(String::as_str),
        Some("Bearer")
    );
    for (i, tok) in [edge_tok, edge_prev, edge_tok, edge_prev, edge_tok]
        .into_iter()
        .enumerate()
    {
        let r = tls_request(
            edge_addr,
            &tls_cfg,
            format!(
                "GET /api/orders/{i} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(r.status, 200, "req {i}: {}", r.body);
        assert!(r.body.contains(r#""route":"api""#));
        assert!(r.body.contains(r#""sawAuthHdr":false"#));
    }

    // 4. `/partner` overrides Bearer auth with custom header `x-route-token` and disables rateLimit.
    let p_bad = tls_request(
        edge_addr,
        &tls_cfg,
        format!(
            "GET /partner/ping HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {edge_tok}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(p_bad.status, 401);
    let p_ok = tls_request(
        edge_addr,
        &tls_cfg,
        format!(
            "GET /partner/ping HTTP/1.1\r\nHost: localhost\r\nX-Route-Token: Token {partner_tok}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(p_ok.status, 200);
    assert!(p_ok.body.contains(r#""route":"route_bearer""#));
    assert!(p_ok.body.contains(r#""sawAuthHdr":false"#));

    // 5. `/public` sets `auth: null` and per-IP `rateLimit` (burst 2) over `trustedProxies`.
    for client_ip in ["203.0.113.10", "203.0.113.20"] {
        for expected in [200u16, 200, 429] {
            let r = tls_request(
                edge_addr,
                &tls_cfg,
                format!(
                    "GET /public/docs HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: {client_ip}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            );
            assert_eq!(r.status, expected, "ip {client_ip}: {}", r.body);
        }
    }

    // 6. Unmatched path on `edge` (listener auth set): 401 without auth; 404 with auth (without consuming listener rateLimit!).
    let u_401 = tls_request(
        edge_addr,
        &tls_cfg,
        b"GET /no-such-route HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(u_401.status, 401);
    for _ in 0..4 {
        let u_404 = tls_request(
            edge_addr,
            &tls_cfg,
            format!(
                "GET /no-such-route HTTP/1.1\r\nHost: localhost\r\nOrigin: https://portal.example.com\r\nAuthorization: Bearer {edge_tok}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(u_404.status, 404);
        assert_eq!(u_404.body, r#"{"error":"not_found"}"#);
        assert_eq!(
            u_404
                .headers
                .get("access-control-allow-origin")
                .map(String::as_str),
            Some("https://portal.example.com")
        );
        assert!(u_404.headers.contains_key("strict-transport-security"));
    }

    // Listener rateLimit (burst 2) is completely untouched, so `/inherit-rl` gets 2x 200 then 429!
    for expected in [200u16, 200, 429] {
        let r = tls_request(
            edge_addr,
            &tls_cfg,
            b"GET /inherit-rl/step HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(r.status, expected, "inherit-rl: {}", r.body);
    }

    // 7. Listener `open_edge` (no listener auth, burst 1): unmatched GET & HEAD return 404 directly without consuming burst 1!
    let open_404 = plain_request(
        open_addr,
        b"GET /unmatched HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: custom-404-id\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(open_404.status, 404);
    assert_eq!(open_404.body, r#"{"error":"not_found"}"#);
    assert_eq!(
        open_404.headers.get("x-request-id").map(String::as_str),
        Some("custom-404-id")
    );
    let open_head = plain_request(
        open_addr,
        b"HEAD /unmatched HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(open_head.status, 404);
    assert!(open_head.body.is_empty());
    assert_eq!(
        open_head.headers.get("content-length").map(String::as_str),
        Some("21")
    );
    let open_ok = plain_request(
        open_addr,
        b"GET /pub/item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(open_ok.status, 200);
    let open_rl = plain_request(
        open_addr,
        b"GET /pub/item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(open_rl.status, 429);

    let metrics = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(metrics.status, 200);
    assert_eq!(
        metric_value(&metrics.body, "tts_box_http_auth_failures_total"),
        Some(4)
    );
    assert_eq!(
        metric_value(&metrics.body, "tts_box_http_rate_limited_total"),
        Some(5)
    );

    let (code, stderr) = guard.finish_sigterm();
    assert_eq!(code, Some(0), "serve exit: {stderr}");
    for sec in [edge_tok, edge_prev, wh_sec, partner_tok] {
        assert!(!stderr.contains(sec), "stderr leaked secret: {stderr}");
    }
}

#[test]
fn invalid_route_overrides_are_refused_by_serve_doctor_and_sim_without_secret_leaks() {
    let tmp = TempDir::new("route-refusals");
    write_route_actor(&tmp.0, "app.ts", "app", false);

    // Route-only auth (top-level auth omitted) validates secrets in `doctor --json` when set, and fails when unset.
    let route_only_manifest = tmp.0.join("route_only.json");
    fs::write(
        &route_only_manifest,
        r#"{
  "processes": [{ "name": "app", "program": "app.ts" }],
  "boxes": [],
  "listen": [{
    "name": "edge",
    "bind": "127.0.0.1:0",
    "routes": [{
      "prefix": "/hook",
      "to": "app",
      "auth": {
        "type": "hmac-sha256",
        "header": "x-sig",
        "env": "S21_ONLY_CUR",
        "prevEnv": "S21_ONLY_PREV"
      }
    }]
  }]
}"#,
    )
    .unwrap();

    let doc_ok = Command::new(TTS_BOX)
        .args(["doctor", "--json", route_only_manifest.to_str().unwrap()])
        .env("S21_ONLY_CUR", "super-secret-cur")
        .env("S21_ONLY_PREV", "super-secret-prev")
        .output()
        .unwrap();
    assert_eq!(doc_ok.status.code(), Some(0));
    let doc_ok_str = String::from_utf8_lossy(&doc_ok.stdout);
    assert!(doc_ok_str.contains("validated 2 secret environment variable(s)"));
    assert!(!doc_ok_str.contains("super-secret"));

    let doc_unset = Command::new(TTS_BOX)
        .args(["doctor", "--json", route_only_manifest.to_str().unwrap()])
        .env_remove("S21_ONLY_CUR")
        .env_remove("S21_ONLY_PREV")
        .output()
        .unwrap();
    assert_eq!(doc_unset.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&doc_unset.stdout).contains(r#""name":"manifest","ok":false"#));

    // Control-char secret refusal must never print secret bytes.
    let bad_ctrl_sec = "bad-secret-value\x07leak-canary";
    let ctrl_serve = Command::new(TTS_BOX)
        .args(["serve", route_only_manifest.to_str().unwrap()])
        .env("S21_ONLY_CUR", bad_ctrl_sec)
        .env("S21_ONLY_PREV", "valid-prev")
        .output()
        .unwrap();
    assert_eq!(ctrl_serve.status.code(), Some(2));
    let ctrl_err = String::from_utf8_lossy(&ctrl_serve.stderr);
    assert!(ctrl_err.contains("S21_ONLY_CUR"));
    assert!(!ctrl_err.contains("leak-canary"));

    let bad_routes = [
        r#"[{"prefix":"/a","to":"app","extra":1}]"#,
        r#"[{"prefix":"/a","to":"app","auth":true}]"#,
        r#"[{"prefix":"/a","to":"app","auth":{"type":"basic","env":"S21_ONLY_CUR"}}]"#,
        r#"[{"prefix":"/a","to":"app","auth":{"type":"bearer","env":"S21_ONLY_CUR","prevEnv":"S21_ONLY_CUR"}}]"#,
        r#"[{"prefix":"/a","to":"app","rateLimit":"none"}]"#,
        r#"[{"prefix":"/a","to":"app","rateLimit":{"requestsPerSecond":0,"burst":1}}]"#,
        r#"[{"prefix":"/a","to":"app","rateLimit":{"requestsPerSecond":1,"burst":2,"maxKeys":32}}]"#,
        r#"[{"prefix":"/a","to":"app","rateLimit":{"requestsPerSecond":1,"burst":2,"unknown":1}}]"#,
    ];
    for (idx, routes_raw) in bad_routes.iter().enumerate() {
        let mpath = tmp.0.join(format!("bad_{idx}.json"));
        fs::write(
            &mpath,
            format!(
                r#"{{"processes":[{{"name":"app","program":"app.ts"}}],"boxes":[],"listen":[{{"name":"edge","bind":"127.0.0.1:0","routes":{routes_raw}}}]}}"#
            ),
        )
        .unwrap();
        let srv = Command::new(TTS_BOX)
            .args(["serve", mpath.to_str().unwrap()])
            .env("S21_ONLY_CUR", "ok-secret")
            .output()
            .unwrap();
        assert_eq!(srv.status.code(), Some(2), "case {idx}: {routes_raw}");
        let doc = Command::new(TTS_BOX)
            .args(["doctor", "--json", mpath.to_str().unwrap()])
            .env("S21_ONLY_CUR", "ok-secret")
            .output()
            .unwrap();
        assert_eq!(
            doc.status.code(),
            Some(1),
            "doctor case {idx}: {routes_raw}"
        );
        let sim = Command::new(TTS)
            .args(["sim", "--seeds=1..2", mpath.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!sim.status.success(), "sim case {idx}: {routes_raw}");
    }
}

#[test]
fn sighup_live_reload_updates_allow_cidrs_and_trusted_proxies_and_fails_closed_on_errors() {
    let tmp = TempDir::new("sighup-cidrs");
    write_route_actor(&tmp.0, "app.ts", "app", false);

    let manifest = tmp.0.join("manifest.json");
    let write_manifest = |api_extra: &str| {
        let comma = if api_extra.is_empty() { "" } else { "," };
        fs::write(
            &manifest,
            format!(
                r#"{{
  "processes": [{{ "name": "app", "program": "app.ts" }}],
  "boxes": [],
  "listen": [
    {{ "name": "api", "bind": "127.0.0.1:0", "to": "app"{comma}{api_extra} }},
    {{ "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }}
  ],
  "limits": {{ "deadline": 5000, "waiting": 32 }}
}}"#
            ),
        )
        .unwrap();
    };

    // Start with `10.0.0.0/8` -> `127.0.0.1` denied with 403 `{"error":"ip_denied"}`.
    write_manifest(r#""allowCidrs": ["10.0.0.0/8"]"#);

    let listen_file = tmp.0.join("listen.json");
    let guard = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", "--log-format=json", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_for_listen_file(&listen_file);
    let api_addr = addrs["api"];
    let admin_addr = addrs["admin"];

    let send_sighup_and_wait = |metric_name: &str, want: u64| {
        // SAFETY: `guard.id()` is the live `tts-box serve` child process.
        unsafe {
            libc::kill(guard.id() as libc::pid_t, libc::SIGHUP);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let m = plain_request(
                admin_addr,
                b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            if metric_value(&m.body, metric_name) == Some(want) {
                return m.body;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out waiting for {metric_name} == {want}");
    };

    let r0 = plain_request(
        api_addr,
        b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r0.status, 403);
    assert_eq!(r0.body, r#"{"error":"ip_denied"}"#);

    // 1. Live SIGHUP reload #1: allow `127.0.0.1/32` -> 403 becomes 200!
    write_manifest(r#""allowCidrs": ["127.0.0.1/32"]"#);
    let _ = send_sighup_and_wait("tts_box_reloads_total", 1);

    let mut ka_stream = TcpStream::connect_timeout(&api_addr, Duration::from_secs(5)).unwrap();
    ka_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    ka_stream
        .write_all(b"GET /ka-1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let ka1 = read_one_keep_alive_response(&mut ka_stream);
    assert_eq!(ka1.status, 200, "{}", ka1.body);

    // 2. Live SIGHUP reload #2 while `ka_stream` stays open: enable `trustedProxies: ["127.0.0.1/32"]` + `allowCidrs: ["203.0.113.0/24"]`.
    write_manifest(r#""trustedProxies": ["127.0.0.1/32"], "allowCidrs": ["203.0.113.0/24"]"#);
    let _ = send_sighup_and_wait("tts_box_reloads_total", 2);

    // Next request on already-open keep-alive connection with untrusted XFF `198.51.100.9` -> 403!
    ka_stream
        .write_all(
            b"GET /ka-2 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.9\r\n\r\n",
        )
        .unwrap();
    let ka2 = read_one_keep_alive_response(&mut ka_stream);
    assert_eq!(ka2.status, 403);
    assert_eq!(ka2.body, r#"{"error":"ip_denied"}"#);
    drop(ka_stream);

    // Trusted proxy forwarding allowed client `203.0.113.77` -> 200; spoofed left-side IP -> 403.
    let xff_ok = plain_request(
        api_addr,
        b"GET /proxied HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.77\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(xff_ok.status, 200);
    let xff_spoof = plain_request(
        api_addr,
        b"GET /proxied HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.77, 198.51.100.9\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(xff_spoof.status, 403);

    // 3. Fail-closed checks: invalid CIDR, corrupt JSON, missing active listener, and unknown-key typo.
    let bad_snapshots = [
        r#"{"processes":[{"name":"app","program":"app.ts"}],"listen":[{"name":"api","bind":"127.0.0.1:0","to":"app","allowCidrs":["not-a-cidr"]},{"name":"admin","bind":"127.0.0.1:0","mode":"admin"}]}"#,
        "{ corrupt json !!!",
        r#"{"processes":[{"name":"app","program":"app.ts"}],"listen":[{"name":"admin","bind":"127.0.0.1:0","mode":"admin"}]}"#,
        r#"{"processes":[{"name":"app","program":"app.ts"}],"listen":[{"name":"api","bind":"127.0.0.1:0","to":"app","allowCidr":["0.0.0.0/0"]},{"name":"admin","bind":"127.0.0.1:0","mode":"admin"}]}"#,
    ];
    for (i, bad_raw) in bad_snapshots.iter().enumerate() {
        fs::write(&manifest, bad_raw).unwrap();
        let m_body = send_sighup_and_wait("tts_box_reload_failures_total", (i + 1) as u64);
        assert_eq!(metric_value(&m_body, "tts_box_reloads_total"), Some(2));

        // Previous `trustedProxies` + `allowCidrs` remain active!
        let still_ok = plain_request(
            api_addr,
            b"GET /still-ok HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.77\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(still_ok.status, 200, "fail-closed case {i}");
        let still_denied = plain_request(
            api_addr,
            b"GET /still-denied HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(still_denied.status, 403, "fail-closed deny case {i}");
    }

    // 4. Live SIGHUP reload #3 (remove CIDRs -> unrestricted 200) and #4 (re-lock to `10.0.0.0/8` -> 403).
    write_manifest("");
    let _ = send_sighup_and_wait("tts_box_reloads_total", 3);
    assert_eq!(
        plain_request(
            api_addr,
            b"GET /open HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .status,
        200
    );

    write_manifest(r#""allowCidrs": ["10.0.0.0/8"]"#);
    let final_metrics = send_sighup_and_wait("tts_box_reloads_total", 4);
    assert_eq!(
        metric_value(&final_metrics, "tts_box_reload_failures_total"),
        Some(4)
    );
    assert_eq!(
        plain_request(
            api_addr,
            b"GET /locked HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .status,
        403
    );

    let (code, stderr) = guard.finish_sigterm();
    assert_eq!(code, Some(0), "serve exit: {stderr}");
    assert!(
        stderr.lines().any(|l| l.contains(r#""event":"reload""#)),
        "missing reload event: {stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l.contains(r#""event":"reload_error""#)),
        "missing reload_error event: {stderr}"
    );
    assert!(
        stderr.lines().any(|l| l.contains(r#""event":"ip_denied""#)),
        "missing ip_denied event: {stderr}"
    );
}
