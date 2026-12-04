//! Slice 19 (`v0.19.0`, PR 19.3) End-to-End Production Reference Services Suite:
//! Exercises all three cross-platform (`boxes: []`) production reference services in `examples/`
//! through `tts check --json`, `tts test --jobs=4 --compare-node`, `tts sim`,
//! `tts prove --jobs=2 --sarif --cert`, `tts-box doctor --json`, and live `tts-box serve --db`
//! traffic:
//! 1. `examples/payments-webhook/`: HMAC (`env` + `prevEnv`) dual-secret rotation, `Map`
//!    idempotent event deduplication, async `try`/`catch`/`finally` across `await caps.http(...)`,
//!    outbound `keepAlive` + `retry` + `circuitBreaker` fast-fail & half-open recovery, online
//!    `limits.compactEvery` WAL compaction, `wal verify --json`, and `replay` equivalence.
//! 2. `examples/tenant-mcp-hub/`: Bearer (`env` + `prevEnv`) Streamable HTTP MCP (`2025-03-26`)
//!    `initialize` + `tools/list` + `tools/call` across multiple tenants spawning isolated
//!    `tenant:*` pool actors, proven `__label` (`tenant_raw`) taint crossing + explicit sanitizer,
//!    bounded per-IP `rateLimit` (`429`), host-edge `allowCidrs` (`403 ip_denied`), and `/metrics`.
//! 3. `examples/edge-tls-gateway/`: Symmetric inbound & outbound mutual TLS (`clientCa` + client
//!    cert), TLS-only `hsts`, host-edge `cors` preflight, W3C `traceparent` + `X-Request-Id`
//!    propagation, `Object.is` / `codePointAt` / `Math.clz32`, outbound `keepAlive` + `retry` +
//!    `circuitBreaker`, zero-downtime `SIGHUP` certificate/CA rotation, and `/readyz` graceful
//!    `SIGTERM` drain.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tts::sim::manifest_spec::{JsonVal, parse_json};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");
const REPO_ROOT: &str = env!("CARGO_MANIFEST_DIR");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s19-ref-{tag}-{}-{id}", std::process::id()));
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

    fn send_signal(&self, sig: libc::c_int) {
        // SAFETY: `self.id()` is our live unwaited child process; delivering `SIGHUP` or `SIGTERM`
        // invokes `tts-box`'s signal handler pipe without mutating caller memory.
        unsafe {
            libc::kill(self.id() as libc::pid_t, sig);
        }
    }

    fn wait_clean_exit(mut self) -> (Option<i32>, String) {
        let mut child = self.0.take().expect("active child");
        let mut err = String::new();
        if let Some(mut s) = child.stderr.take() {
            s.read_to_string(&mut err).expect("read stderr");
        }
        (child.wait().expect("wait child").code(), err)
    }

    fn finish_sigterm(self) -> (Option<i32>, String) {
        self.send_signal(libc::SIGTERM);
        self.wait_clean_exit()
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
struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

fn read_http_resp<R: BufRead>(reader: &mut R) -> Result<HttpResp, String> {
    let mut status_line = String::new();
    if reader
        .read_line(&mut status_line)
        .map_err(|e| e.to_string())?
        == 0
    {
        return Err("EOF reading status line".to_string());
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed status line {status_line:?}"))?
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err("EOF in headers".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let low = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if low == "content-length" {
                content_len = val.parse().unwrap_or(0);
            } else if low == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            headers.insert(low, val);
        }
    }
    let no_body = (100..200).contains(&status) || status == 204 || status == 304;
    let mut raw_body = Vec::new();
    if !no_body {
        if chunked {
            loop {
                let mut sz_line = String::new();
                reader.read_line(&mut sz_line).map_err(|e| e.to_string())?;
                let hex = sz_line
                    .trim_end_matches(['\r', '\n'])
                    .split(';')
                    .next()
                    .unwrap_or("0")
                    .trim();
                let n = usize::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                if n == 0 {
                    let mut tr = String::new();
                    let _ = reader.read_line(&mut tr);
                    break;
                }
                let start = raw_body.len();
                raw_body.resize(start + n, 0);
                reader
                    .read_exact(&mut raw_body[start..])
                    .map_err(|e| e.to_string())?;
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).map_err(|e| e.to_string())?;
            }
        } else if content_len > 0 {
            raw_body.resize(content_len, 0);
            reader
                .read_exact(&mut raw_body)
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(HttpResp {
        status,
        headers,
        body: String::from_utf8_lossy(&raw_body).to_string(),
    })
}

fn plain_request(addr: SocketAddr, wire: &[u8]) -> HttpResp {
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect tcp");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = BufReader::new(tcp);
    reader.get_mut().write_all(wire).expect("write wire");
    reader.get_mut().flush().expect("flush wire");
    read_http_resp(&mut reader).expect("read http resp")
}

fn tls_request(
    addr: SocketAddr,
    cfg: &Arc<rustls::ClientConfig>,
    wire: &[u8],
) -> Result<(HttpResp, Vec<u8>), String> {
    let tcp =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let sname = ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(Arc::clone(cfg), sname).map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(wire).map_err(|e| e.to_string())?;
    tls.flush().map_err(|e| e.to_string())?;
    let peer_der = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .unwrap_or_default();
    let mut reader = BufReader::new(tls);
    let resp = read_http_resp(&mut reader)?;
    Ok((resp, peer_der))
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
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for listen file {}", path.display());
}

fn parse_prometheus_metrics(text: &str) -> HashMap<String, u64> {
    let mut vals = HashMap::new();
    for line in text.lines().map(str::trim) {
        if !line.is_empty() && !line.starts_with('#') {
            let mut parts = line.split_whitespace();
            if let (Some(name), Some(val_str)) = (parts.next(), parts.next())
                && let Ok(v) = val_str.parse::<u64>()
            {
                vals.insert(name.to_string(), v);
            }
        }
    }
    vals
}

fn openssl_hmac_hex(secret: &str, body: &str) -> String {
    let mut child = Command::new("openssl")
        .args(["dgst", "-sha256", "-hmac", secret])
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
    assert!(out.status.success(), "openssl hmac failed");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .last()
        .unwrap()
        .to_string()
}

type RawHttpIn = (String, String, HashMap<String, String>, String);

fn read_incoming_req<R: BufRead>(reader: &mut R) -> Option<RawHttpIn> {
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).ok()? == 0 {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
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
            let low = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if low == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(low, val);
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some((
        method,
        path,
        headers,
        String::from_utf8_lossy(&body).to_string(),
    ))
}

fn verify_static_gates(
    files_for_check: &[&str],
    test_file: &str,
    manifest_rel: &str,
    tmp: &Path,
    tag: &str,
) -> (JsonVal, String) {
    let root = Path::new(REPO_ROOT);

    let mut check_cmd = Command::new(TTS);
    check_cmd.arg("check").arg("--json");
    for rel in files_for_check {
        check_cmd.arg(root.join(rel));
    }
    let check_out = check_cmd.output().expect("run tts check --json");
    assert!(
        check_out.status.success(),
        "tts check --json failed on {tag}: stdout={} stderr={}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_json = parse_json(std::str::from_utf8(&check_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(check_json.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(
        check_json
            .get("diagnostics")
            .and_then(JsonVal::as_arr)
            .map(<[JsonVal]>::len),
        Some(0)
    );

    let test_out = Command::new(TTS)
        .args([
            "test",
            "--jobs=4",
            "--compare-node",
            "--json",
            root.join(test_file).to_str().unwrap(),
        ])
        .output()
        .expect("run tts test");
    assert!(
        test_out.status.success(),
        "tts test failed on {tag}: stdout={} stderr={}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
    let test_json = parse_json(std::str::from_utf8(&test_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(test_json.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(test_json.get("failed").and_then(JsonVal::as_u64), Some(0));
    assert!(
        test_json
            .get("passed")
            .and_then(JsonVal::as_u64)
            .unwrap_or(0)
            >= 4
    );

    let manifest_path = root.join(manifest_rel);
    let sim_out = Command::new(TTS)
        .args(["sim", "--seeds=1..25", manifest_path.to_str().unwrap()])
        .output()
        .expect("run tts sim");
    assert!(
        sim_out.status.success(),
        "tts sim failed on {tag}: stdout={} stderr={}",
        String::from_utf8_lossy(&sim_out.stdout),
        String::from_utf8_lossy(&sim_out.stderr)
    );
    assert!(String::from_utf8_lossy(&sim_out.stdout).contains("PASS"));

    let sarif_path = tmp.join(format!("{tag}.sarif"));
    let cert_path = tmp.join(format!("{tag}-cert.md"));
    let prove_out = Command::new(TTS)
        .args([
            "prove",
            "--jobs=2",
            "--json",
            &format!("--sarif={}", sarif_path.display()),
            &format!("--cert={}", cert_path.display()),
            manifest_path.to_str().unwrap(),
        ])
        .output()
        .expect("run tts prove");
    assert!(
        prove_out.status.success(),
        "tts prove failed on {tag}: stdout={} stderr={}",
        String::from_utf8_lossy(&prove_out.stdout),
        String::from_utf8_lossy(&prove_out.stderr)
    );
    let prove_json = parse_json(std::str::from_utf8(&prove_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(prove_json.get("ok").and_then(JsonVal::as_bool), Some(true));

    let sarif_raw = fs::read_to_string(&sarif_path).expect("read sarif");
    let sarif_json = parse_json(&sarif_raw).expect("parse sarif");
    assert_eq!(
        sarif_json.get("version").and_then(JsonVal::as_str),
        Some("2.1.0")
    );
    let runs = sarif_json.get("runs").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(runs.len(), 1);
    let results = runs[0].get("results").and_then(JsonVal::as_arr).unwrap();
    assert!(results.is_empty(), "expected 0 SARIF errors on {tag}");

    let cert_md = fs::read_to_string(&cert_path).expect("read cert");
    assert!(cert_md.contains("# Trusted-TS Proof & Capability Certificate"));
    assert!(cert_md.contains("VERIFIED"));
    (prove_json, cert_md)
}

#[test]
fn payments_webhook_reference_service_end_to_end() {
    let tmp = TempDir::new("payments");
    let (_, cert_md) = verify_static_gates(
        &[
            "examples/payments-webhook/actor.ts",
            "examples/payments-webhook/actor.test.ts",
        ],
        "examples/payments-webhook/actor.test.ts",
        "examples/payments-webhook/manifest.json",
        &tmp.0,
        "payments",
    );
    assert!(cert_md.contains("sanitizePciHint"));

    let cur_secret = "whsec_live_current_secret_19";
    let prev_secret = "whsec_live_prev_secret_18";
    let ledger_token = "ledger_bearer_secret_19";

    let root = Path::new(REPO_ROOT);
    let doc_out = Command::new(TTS_BOX)
        .args([
            "doctor",
            "--json",
            root.join("examples/payments-webhook/manifest.json")
                .to_str()
                .unwrap(),
        ])
        .env("STRIPE_WEBHOOK_SECRET", cur_secret)
        .env("STRIPE_WEBHOOK_PREV_SECRET", prev_secret)
        .env("LEDGER_API_TOKEN", ledger_token)
        .output()
        .expect("run doctor on payments-webhook");
    assert!(
        doc_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stdout)
    );
    let doc_json = parse_json(std::str::from_utf8(&doc_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(doc_json.get("ok").and_then(JsonVal::as_bool), Some(true));

    // Programmable mock HTTP/1.1 keep-alive ledger upstream:
    // mode 0 => 200 OK; mode 1 => first hit 503 then 200 OK; mode 2 => always 503.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let ledger_port = listener.local_addr().unwrap().port();
    let mode = Arc::new(AtomicU8::new(0));
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let flake_step = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let mode_srv = Arc::clone(&mode);
    let hits_srv = Arc::clone(&upstream_hits);
    let flake_srv = Arc::clone(&flake_step);
    let stop_srv = Arc::clone(&stop);
    let expected_auth = format!("Bearer {ledger_token}");
    let srv_thread = thread::spawn(move || {
        while !stop_srv.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let mode_c = Arc::clone(&mode_srv);
                    let hits_c = Arc::clone(&hits_srv);
                    let flake_c = Arc::clone(&flake_srv);
                    let auth_c = expected_auth.clone();
                    thread::spawn(move || {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut reader = BufReader::new(tcp);
                        while let Some((method, path, hdrs, _body)) = read_incoming_req(&mut reader)
                        {
                            let seq = hits_c.fetch_add(1, Ordering::SeqCst) + 1;
                            assert_eq!(method, "PUT");
                            assert_eq!(path, "/v1/settlements");
                            assert_eq!(
                                hdrs.get("authorization").map(String::as_str),
                                Some(auth_c.as_str())
                            );
                            let cur_mode = mode_c.load(Ordering::SeqCst);
                            let fail_503 = match cur_mode {
                                0 => false,
                                1 => flake_c.fetch_add(1, Ordering::SeqCst) == 0,
                                _ => true,
                            };
                            if fail_503 {
                                let err_body = r#"{"accepted":false}"#;
                                let wire = format!(
                                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{err_body}",
                                    err_body.len()
                                );
                                if reader.get_mut().write_all(wire.as_bytes()).is_err() {
                                    break;
                                }
                            } else {
                                let resp_json =
                                    format!(r#"{{"accepted":true,"receiptId":"rcpt_{seq}"}}"#);
                                let wire = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_json}",
                                    resp_json.len()
                                );
                                if reader.get_mut().write_all(wire.as_bytes()).is_err() {
                                    break;
                                }
                            }
                            let _ = reader.get_mut().flush();
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let app_dir = tmp.0.join("app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::copy(
        root.join("examples/payments-webhook/actor.ts"),
        app_dir.join("actor.ts"),
    )
    .unwrap();
    fs::create_dir_all(app_dir.join(".tts")).unwrap();
    fs::copy(
        root.join("examples/payments-webhook/.tts/caps.ts"),
        app_dir.join(".tts/caps.ts"),
    )
    .unwrap();
    let orig_manifest =
        fs::read_to_string(root.join("examples/payments-webhook/manifest.json")).unwrap();
    let local_manifest = orig_manifest
        .replace("127.0.0.1:8800", "127.0.0.1:0")
        .replace("127.0.0.1:8801", "127.0.0.1:0")
        .replace(
            "https://ledger.payments.example.com",
            &format!("http://127.0.0.1:{ledger_port}"),
        )
        .replace("\"allowPrivate\": false", "\"allowPrivate\": true")
        .replace("\"resetTimeoutMs\": 500", "\"resetTimeoutMs\": 800");
    let manifest_path = app_dir.join("manifest.json");
    fs::write(&manifest_path, local_manifest).unwrap();

    let db_path = tmp.0.join("payments.db");
    let listen_file = tmp.0.join("listen.json");
    let daemon = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                "--log-format=json",
                manifest_path.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .env("STRIPE_WEBHOOK_SECRET", cur_secret)
            .env("STRIPE_WEBHOOK_PREV_SECRET", prev_secret)
            .env("LEDGER_API_TOKEN", ledger_token)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn payments tts-box serve"),
    );
    let addrs = wait_for_listen_file(&listen_file);
    let stripe_addr = addrs["stripe"];
    let admin_addr = addrs["admin"];

    let send_signed = |method: &str, path: &str, body: &str, secret: &str| -> HttpResp {
        let sig = openssl_hmac_hex(secret, body);
        let wire = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Stripe-Signature-256: sha256={sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        plain_request(stripe_addr, wire.as_bytes())
    };

    // 1. Bad signature rejected with 401.
    let bad = send_signed("POST", "/webhooks/stripe", "{}", "wrong_secret");
    assert_eq!(bad.status, 401);

    // 2. Signed with primary `env` secret -> 200 OK, settled 4500 cents.
    let evt1 = r#"{"eventId":"evt_pay_1","eventType":"payment_intent.succeeded","accountId":"acct_1","amountCents":4500,"currency":"USD","lineAmounts":[3000,1500],"rawMeta":"{\"orderId\":\"ord_1\"}","pciHint":"4242-xxxx-4242"}"#;
    let r1 = send_signed("POST", "/webhooks/stripe", evt1, cur_secret);
    assert_eq!(r1.status, 200, "r1 body: {}", r1.body);
    let j1 = parse_json(&r1.body).unwrap();
    assert_eq!(
        j1.get("deduplicated").and_then(JsonVal::as_bool),
        Some(false)
    );
    assert_eq!(j1.get("settledCents").and_then(JsonVal::as_u64), Some(4500));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 3. Signed with `prevEnv` rotated secret -> 200 OK, refund 1200 cents, reuses pooled socket!
    let evt2 = r#"{"eventId":"evt_ref_2","eventType":"charge.refunded","accountId":"acct_1","amountCents":1200,"currency":"USD","lineAmounts":[1200]}"#;
    let r2 = send_signed("POST", "/webhooks/stripe", evt2, prev_secret);
    assert_eq!(r2.status, 200, "r2 body: {}", r2.body);
    let j2 = parse_json(&r2.body).unwrap();
    assert_eq!(
        j2.get("refundedCents").and_then(JsonVal::as_u64),
        Some(1200)
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    // 4. Duplicate replay of `evt_pay_1` -> 200 OK, deduplicated: true, ZERO upstream HTTP calls!
    let r_dup = send_signed("POST", "/webhooks/stripe", evt1, cur_secret);
    assert_eq!(r_dup.status, 200);
    let j_dup = parse_json(&r_dup.body).unwrap();
    assert_eq!(
        j_dup.get("deduplicated").and_then(JsonVal::as_bool),
        Some(true)
    );
    assert_eq!(
        j_dup.get("duplicateCount").and_then(JsonVal::as_u64),
        Some(1)
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        2,
        "KV deduplication must skip upstream HTTP call"
    );

    // 5. Transient upstream 503 -> `http[].retry` recovers cleanly on attempt 2!
    flake_step.store(0, Ordering::SeqCst);
    mode.store(1, Ordering::SeqCst);
    let evt3 = r#"{"eventId":"evt_pay_3","eventType":"payment_intent.succeeded","accountId":"acct_1","amountCents":800,"currency":"USD","lineAmounts":[800]}"#;
    let r3 = send_signed("POST", "/webhooks/stripe", evt3, cur_secret);
    assert_eq!(r3.status, 200, "retry should recover: {}", r3.body);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 4);

    // 6. Sustained 503 outage -> 2 logical failures (3 attempts each = 6 hits) trip circuitBreaker Open;
    //    subsequent event fast-fails with 503 `circuit_open` and ZERO upstream hits!
    mode.store(2, Ordering::SeqCst);
    for k in 1..=2 {
        let body = format!(
            r#"{{"eventId":"evt_outage_{k}","eventType":"payment_intent.succeeded","accountId":"acct_1","amountCents":100,"currency":"USD","lineAmounts":[100]}}"#
        );
        let rf = send_signed("POST", "/webhooks/stripe", &body, cur_secret);
        assert_eq!(rf.status, 502, "outage call {k}: {}", rf.body);
    }
    let hits_before_open = upstream_hits.load(Ordering::SeqCst);
    let evt_open = r#"{"eventId":"evt_open_fast","eventType":"payment_intent.succeeded","accountId":"acct_1","amountCents":100,"currency":"USD","lineAmounts":[100]}"#;
    let r_open = send_signed("POST", "/webhooks/stripe", evt_open, cur_secret);
    assert_eq!(
        r_open.status, 503,
        "expected 503 circuit_open: {}",
        r_open.body
    );
    assert!(r_open.body.contains(r#""error":"circuit_open""#));
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        hits_before_open,
        "open circuit breaker must fast-fail with zero upstream hits"
    );

    // 7. Restore upstream & wait for `resetTimeoutMs` (800ms) -> half-open probe closes breaker,
    //    and extra status turns cross `limits.compactEvery: 10`!
    mode.store(0, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(850));
    let evt4 = r#"{"eventId":"evt_pay_4","eventType":"payment_intent.succeeded","accountId":"acct_1","amountCents":700,"currency":"USD","lineAmounts":[700]}"#;
    let r4 = send_signed("POST", "/webhooks/stripe", evt4, cur_secret);
    assert_eq!(r4.status, 200, "half-open recovery failed: {}", r4.body);

    let upstream_before = upstream_hits.load(Ordering::SeqCst);
    let old_duplicate = send_signed("POST", "/webhooks/stripe", evt1, cur_secret);
    assert_eq!(old_duplicate.status, 200, "{}", old_duplicate.body);
    assert!(old_duplicate.body.contains(r#""deduplicated":true"#));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), upstream_before);

    for _ in 0..8 {
        let st = send_signed("GET", "/ledger", "", cur_secret);
        assert_eq!(st.status, 200);
    }
    let live_status = send_signed("GET", "/ledger", "", cur_secret);
    assert_eq!(live_status.status, 200);
    let live_json = parse_json(&live_status.body).unwrap();
    assert_eq!(
        live_json.get("settledCents").and_then(JsonVal::as_u64),
        Some(6000)
    );
    assert_eq!(
        live_json.get("refundedCents").and_then(JsonVal::as_u64),
        Some(1200)
    );
    assert_eq!(
        live_json.get("processedCount").and_then(JsonVal::as_u64),
        Some(4)
    );
    assert_eq!(
        live_json.get("duplicateCount").and_then(JsonVal::as_u64),
        Some(2)
    );
    assert_eq!(
        live_json.get("failedCount").and_then(JsonVal::as_u64),
        Some(3)
    );
    assert_eq!(
        live_json.get("auditTurns").and_then(JsonVal::as_u64),
        Some(9)
    );

    let met = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(met.status, 200);
    let mvals = parse_prometheus_metrics(&met.body);
    assert!(mvals["tts_box_http_auth_failures_total"] >= 1);
    assert!(mvals["tts_box_http_outbound_pool_reuses_total"] >= 1);
    assert!(mvals["tts_box_http_outbound_retries_total"] >= 1);
    assert!(mvals["tts_box_http_outbound_circuit_open_total"] >= 1);
    assert_eq!(mvals["tts_box_http_outbound_circuits_open"], 0);
    assert!(mvals["tts_box_wal_compactions_total"] >= 1);

    let (code, stderr_logs) = daemon.finish_sigterm();
    assert_eq!(code, Some(0));
    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(("127.0.0.1", ledger_port));
    let _ = srv_thread.join();

    assert!(!stderr_logs.contains(cur_secret));
    assert!(!stderr_logs.contains(prev_secret));
    assert!(!stderr_logs.contains(ledger_token));
    assert!(stderr_logs.contains(r#""event":"circuit_open""#));
    assert!(stderr_logs.contains(r#""event":"circuit_closed""#));
    assert!(stderr_logs.contains(r#""event":"wal_compact""#));

    // 8. `wal verify --json` and `replay` state equivalence.
    let verify_out = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest_path.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .env("STRIPE_WEBHOOK_SECRET", "x")
        .env("STRIPE_WEBHOOK_PREV_SECRET", "y")
        .env("LEDGER_API_TOKEN", "z")
        .output()
        .expect("run wal verify");
    assert!(
        verify_out.status.success(),
        "wal verify failed: {}",
        String::from_utf8_lossy(&verify_out.stdout)
    );
    let verify_json = parse_json(std::str::from_utf8(&verify_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(verify_json.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(
        verify_json.get("integrity").and_then(JsonVal::as_str),
        Some("ok")
    );

    let replay_out = Command::new(TTS_BOX)
        .args([
            "replay",
            manifest_path.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .env("STRIPE_WEBHOOK_SECRET", "x")
        .env("STRIPE_WEBHOOK_PREV_SECRET", "y")
        .env("LEDGER_API_TOKEN", "z")
        .output()
        .expect("run replay");
    assert!(
        replay_out.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replayed = parse_json(std::str::from_utf8(&replay_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        replayed.get("process").and_then(JsonVal::as_str),
        Some("webhook")
    );
    let st = replayed.get("state").unwrap();
    assert_eq!(st.get("settledCents").and_then(JsonVal::as_u64), Some(6000));
    assert_eq!(
        st.get("refundedCents").and_then(JsonVal::as_u64),
        Some(1200)
    );
    assert_eq!(st.get("processedCount").and_then(JsonVal::as_u64), Some(4));
    assert_eq!(st.get("duplicateCount").and_then(JsonVal::as_u64), Some(2));
    assert_eq!(st.get("failedCount").and_then(JsonVal::as_u64), Some(3));
    assert_eq!(st.get("auditTurns").and_then(JsonVal::as_u64), Some(9));
}

#[test]
fn tenant_mcp_hub_reference_service_end_to_end() {
    let tmp = TempDir::new("mcp-hub");
    let (_, cert_md) = verify_static_gates(
        &[
            "examples/tenant-mcp-hub/router.ts",
            "examples/tenant-mcp-hub/tenant.ts",
            "examples/tenant-mcp-hub/hub.test.ts",
        ],
        "examples/tenant-mcp-hub/hub.test.ts",
        "examples/tenant-mcp-hub/manifest.json",
        &tmp.0,
        "mcp-hub",
    );
    assert!(cert_md.contains("tenant_raw"));
    assert!(cert_md.contains("sanitizeTenantSecret"));

    let cur_tok = "mcp_hub_live_tok_current";
    let prev_tok = "mcp_hub_live_tok_previous";
    let root = Path::new(REPO_ROOT);

    let doc_out = Command::new(TTS_BOX)
        .args([
            "doctor",
            "--json",
            root.join("examples/tenant-mcp-hub/manifest.json")
                .to_str()
                .unwrap(),
        ])
        .env("MCP_HUB_TOKEN", cur_tok)
        .env("MCP_HUB_PREV_TOKEN", prev_tok)
        .output()
        .expect("run doctor on tenant-mcp-hub");
    assert!(doc_out.status.success());
    let doc_json = parse_json(std::str::from_utf8(&doc_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(doc_json.get("ok").and_then(JsonVal::as_bool), Some(true));

    let app_dir = tmp.0.join("hub-app");
    fs::create_dir_all(&app_dir).unwrap();
    for file in ["router.ts", "tenant.ts"] {
        fs::copy(
            root.join("examples/tenant-mcp-hub").join(file),
            app_dir.join(file),
        )
        .unwrap();
    }
    // Use tight per-IP burst (8, 1 rps) + an extra CIDR-locked listener so both `429 rate_limited`
    // and `403 ip_denied` are exercised cross-platform alongside live multi-tenant MCP calls!
    let manifest_path = app_dir.join("manifest.json");
    fs::write(
        &manifest_path,
        r#"{
  "flags": ["--cap=1048576"],
  "processes": [
    {
      "name": "hub",
      "program": "router.ts",
      "description": "Multi-tenant AI tool-calling router dispatching to isolated tenant:* pool actors.",
      "peers": ["tenant:*"],
      "kv": ["hub_tenants"]
    }
  ],
  "kv": [{"name": "hub_tenants"}, {"name": "tenant_docs"}],
  "pools": [
    {
      "name": "tenant",
      "program": "tenant.ts",
      "cap": 524288,
      "allowLabels": ["tenant_raw"],
      "kv": ["tenant_docs"]
    }
  ],
  "listen": [
    {
      "name": "mcp",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "path": "/mcp",
      "allowCidrs": ["127.0.0.0/8", "::1/128"],
      "maxBodyBytes": 65536,
      "rateLimit": {
        "requestsPerSecond": 1,
        "burst": 11,
        "key": "ip",
        "maxKeys": 1024
      },
      "auth": {
        "type": "bearer",
        "env": "MCP_HUB_TOKEN",
        "prevEnv": "MCP_HUB_PREV_TOKEN",
        "stripHeader": true
      }
    },
    {
      "name": "mcp_corp_cidr",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "path": "/mcp",
      "allowCidrs": ["198.51.100.0/24"],
      "auth": {
        "type": "bearer",
        "env": "MCP_HUB_TOKEN",
        "stripHeader": true
      }
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "allowCidrs": ["127.0.0.0/8", "::1/128"]
    }
  ],
  "boxes": [],
  "limits": {
    "deadline": 5000,
    "waiting": 64,
    "snapshotEvery": 10,
    "compactEvery": 20
  }
}"#,
    )
    .unwrap();

    let db_path = tmp.0.join("hub.db");
    let listen_file = tmp.0.join("listen.json");
    let daemon = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                "--log-format=json",
                manifest_path.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .env("MCP_HUB_TOKEN", cur_tok)
            .env("MCP_HUB_PREV_TOKEN", prev_tok)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hub tts-box serve"),
    );
    let addrs = wait_for_listen_file(&listen_file);
    let mcp_addr = addrs["mcp"];
    let corp_addr = addrs["mcp_corp_cidr"];
    let admin_addr = addrs["admin"];

    let mcp_post = |addr: SocketAddr,
                    tok: &str,
                    sid: Option<&str>,
                    xff: Option<&str>,
                    body: &str| {
        let mut extra = String::new();
        if let Some(s) = sid {
            extra.push_str(&format!("Mcp-Session-Id: {s}\r\n"));
        }
        if let Some(ip) = xff {
            extra.push_str(&format!("X-Forwarded-For: {ip}\r\n"));
        }
        let wire = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer {tok}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        plain_request(addr, wire.as_bytes())
    };

    // 1. `allowCidrs` blocks loopback peer on `mcp_corp_cidr` (`198.51.100.0/24`) even with spoofed XFF!
    let cidr_denied = mcp_post(
        corp_addr,
        cur_tok,
        None,
        Some("198.51.100.42"),
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
    );
    assert_eq!(cidr_denied.status, 403);
    assert!(cidr_denied.body.contains(r#""error":"ip_denied""#));

    // 2. Bad bearer token rejected with 401 (does not drain rateLimit tokens).
    let unauth = mcp_post(mcp_addr, "bad_token", None, None, "{}");
    assert_eq!(unauth.status, 401);

    // 3. `initialize` using primary `env` token -> 200 OK + `mcp-session-id` (token #1 of 7).
    let init_res = mcp_post(
        mcp_addr,
        cur_tok,
        None,
        None,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"ref-test","version":"0.19.0"}}}"#,
    );
    assert_eq!(init_res.status, 200, "init failed: {}", init_res.body);
    let sid = init_res
        .headers
        .get("mcp-session-id")
        .expect("Mcp-Session-Id header")
        .clone();

    // 4. `tools/list` using rotated `prevEnv` token -> 200 OK listing `hub` (token #2 of 7).
    let list_res = mcp_post(
        mcp_addr,
        prev_tok,
        Some(&sid),
        None,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    );
    assert_eq!(list_res.status, 200);
    assert!(list_res.body.contains(r#""name":"hub""#));

    // 5. `tools/call` across two distinct tenants (`acme` and `globex`), spawning 2 pool actors!
    let secret_acme = "sk_acme_raw_secret_material_777";
    let call_acme = mcp_post(
        mcp_addr,
        cur_tok,
        Some(&sid),
        None,
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"hub","arguments":{{"op":"upsert_doc","tenant":"acme","title":"Acme SOC2 Policy","tags":["Security","Compliance"],"rawSecret":"{secret_acme}"}}}}}}"#
        ),
    );
    assert_eq!(call_acme.status, 200, "acme upsert: {}", call_acme.body);
    assert!(!call_acme.body.contains(secret_acme));
    assert!(call_acme.body.contains("redacted:acme:31c"));

    let call_globex = mcp_post(
        mcp_addr,
        prev_tok,
        Some(&sid),
        None,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hub","arguments":{"op":"upsert_doc","tenant":"globex","title":"Globex Roadmap","tags":["Product"]}}}"#,
    );
    assert_eq!(call_globex.status, 200);

    for (id, tenant, title) in [
        (10, "north", "North Runbook"),
        (11, "south", "South Runbook"),
        (12, "acme", "Acme Playbook"),
        (13, "acme", "Acme Checklist"),
    ] {
        let result = mcp_post(
            mcp_addr,
            cur_tok,
            Some(&sid),
            None,
            &format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"hub","arguments":{{"op":"upsert_doc","tenant":"{tenant}","title":"{title}","tags":["Security"]}}}}}}"#
            ),
        );
        assert_eq!(result.status, 200, "{}", result.body);
        assert!(result.body.contains(title), "{}", result.body);
    }

    let search_globex = mcp_post(
        mcp_addr,
        cur_tok,
        Some(&sid),
        None,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"hub","arguments":{"op":"search_docs","tenant":"globex","queryTag":"security"}}}"#,
    );
    assert_eq!(search_globex.status, 200);
    assert!(search_globex.body.contains(r#"\"matches\":[]"#));

    let search_acme = mcp_post(
        mcp_addr,
        cur_tok,
        Some(&sid),
        None,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"hub","arguments":{"op":"search_docs","tenant":"acme","queryTag":"security"}}}"#,
    );
    assert_eq!(search_acme.status, 200);
    for title in ["Acme SOC2 Policy", "Acme Playbook", "Acme Checklist"] {
        assert!(search_acme.body.contains(title), "{}", search_acme.body);
    }

    let hub_stat = mcp_post(
        mcp_addr,
        cur_tok,
        Some(&sid),
        None,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"hub","arguments":{"op":"hub_status"}}}"#,
    );
    assert_eq!(hub_stat.status, 200);
    assert!(hub_stat.body.contains(r#"\"activeTenantCount\":4"#));

    let limited = mcp_post(
        mcp_addr,
        cur_tok,
        Some(&sid),
        Some("203.0.113.99"),
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/list","params":{}}"#,
    );
    assert_eq!(limited.status, 429, "expected 429: {}", limited.body);
    assert!(limited.body.contains(r#""error":"rate_limited""#));

    let met = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(met.status, 200);
    let mvals = parse_prometheus_metrics(&met.body);
    assert_eq!(
        mvals["tts_box_actors_live"], 5,
        "expected the hub and four tenant actors"
    );
    assert!(mvals["tts_box_mcp_calls_total"] >= 5);
    assert!(mvals["tts_box_http_ip_denied_total"] >= 1);
    assert!(mvals["tts_box_http_auth_failures_total"] >= 1);
    assert!(mvals["tts_box_http_rate_limited_total"] >= 1);

    let (code, stderr_logs) = daemon.finish_sigterm();
    assert_eq!(code, Some(0));
    assert!(!stderr_logs.contains(cur_tok));
    assert!(!stderr_logs.contains(prev_tok));
    assert!(!stderr_logs.contains(secret_acme));
}

struct MtlsPki {
    client_ca: PathBuf,
    upstream_ca: PathBuf,
    gw_cert_v1: PathBuf,
    gw_key_v1: PathBuf,
    gw_cert_v2: PathBuf,
    gw_key_v2: PathBuf,
    gw_cli_cert_v1: PathBuf,
    gw_cli_key_v1: PathBuf,
    gw_cli_der_v1: Vec<u8>,
    gw_cli_cert_v2: PathBuf,
    gw_cli_key_v2: PathBuf,
    gw_cli_der_v2: Vec<u8>,
    ext_cli_cert: PathBuf,
    ext_cli_key: PathBuf,
    up_srv_cert: PathBuf,
    up_srv_key: PathBuf,
}

fn generate_gateway_pki(dir: &Path) -> MtlsPki {
    fs::create_dir_all(dir).unwrap();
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
    let make_ca = |name: &str| -> (PathBuf, PathBuf) {
        let key = dir.join(format!("{name}.key"));
        let crt = dir.join(format!("{name}.crt"));
        run_ssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            crt.to_str().unwrap(),
            "-days",
            "2",
            "-subj",
            &format!("/CN={name}"),
        ]);
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        (crt, key)
    };
    let srv_ext = dir.join("srv.ext");
    fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    let cli_ext = dir.join("cli.ext");
    fs::write(
        &cli_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();

    let sign_leaf = |name: &str, subj: &str, ca_crt: &Path, ca_key: &Path, ext: &Path| {
        let key = dir.join(format!("{name}.key"));
        let csr = dir.join(format!("{name}.csr"));
        let crt = dir.join(format!("{name}.crt"));
        run_ssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
            "-subj",
            subj,
        ]);
        run_ssl(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            crt.to_str().unwrap(),
            "-days",
            "2",
            "-extfile",
            ext.to_str().unwrap(),
        ]);
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let der = CertificateDer::pem_file_iter(&crt)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .as_ref()
            .to_vec();
        (crt, key, der)
    };

    let (client_ca, client_ca_key) = make_ca("client-ca");
    let (upstream_ca, upstream_ca_key) = make_ca("upstream-ca");

    let (gw_cert_v1, gw_key_v1, _) = sign_leaf(
        "gw-srv-v1",
        "/CN=localhost",
        &client_ca,
        &client_ca_key,
        &srv_ext,
    );
    let (gw_cert_v2, gw_key_v2, _) = sign_leaf(
        "gw-srv-v2",
        "/CN=localhost",
        &client_ca,
        &client_ca_key,
        &srv_ext,
    );
    let (ext_cli_cert, ext_cli_key, _) = sign_leaf(
        "ext-cli",
        "/CN=console-client",
        &client_ca,
        &client_ca_key,
        &cli_ext,
    );

    let (up_srv_cert, up_srv_key, _) = sign_leaf(
        "up-srv",
        "/CN=localhost",
        &upstream_ca,
        &upstream_ca_key,
        &srv_ext,
    );
    let (gw_cli_cert_v1, gw_cli_key_v1, gw_cli_der_v1) = sign_leaf(
        "gw-cli-v1",
        "/CN=gw-client-v1",
        &upstream_ca,
        &upstream_ca_key,
        &cli_ext,
    );
    let (gw_cli_cert_v2, gw_cli_key_v2, gw_cli_der_v2) = sign_leaf(
        "gw-cli-v2",
        "/CN=gw-client-v2",
        &upstream_ca,
        &upstream_ca_key,
        &cli_ext,
    );

    MtlsPki {
        client_ca,
        upstream_ca,
        gw_cert_v1,
        gw_key_v1,
        gw_cert_v2,
        gw_key_v2,
        gw_cli_cert_v1,
        gw_cli_key_v1,
        gw_cli_der_v1,
        gw_cli_cert_v2,
        gw_cli_key_v2,
        gw_cli_der_v2,
        ext_cli_cert,
        ext_cli_key,
        up_srv_cert,
        up_srv_key,
    }
}

fn build_rustls_client(ca: &Path, cli_cert: Option<(&Path, &Path)>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(item.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let cfg = match cli_cert {
        Some((c_path, k_path)) => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(c_path)
                .unwrap()
                .map(|c| c.unwrap())
                .collect();
            let key = PrivateKeyDer::from_pem_file(k_path).unwrap();
            builder.with_client_auth_cert(certs, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    Arc::new(cfg)
}

#[test]
fn edge_tls_gateway_reference_service_end_to_end() {
    let tmp = TempDir::new("edge-tls");
    verify_static_gates(
        &[
            "examples/edge-tls-gateway/gateway.ts",
            "examples/edge-tls-gateway/gateway.test.ts",
        ],
        "examples/edge-tls-gateway/gateway.test.ts",
        "examples/edge-tls-gateway/manifest.json",
        &tmp.0,
        "edge-gateway",
    );

    let pki = generate_gateway_pki(&tmp.0.join("pki"));

    // Spawn mock mTLS HTTP/1.1 keep-alive backend server verifying gateway client certs!
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut up_roots = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_file_iter(&pki.upstream_ca).unwrap() {
        up_roots.add(item.unwrap()).unwrap();
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(up_roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let up_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&pki.up_srv_cert)
        .unwrap()
        .map(|c| c.unwrap())
        .collect();
    let up_key = PrivateKeyDer::from_pem_file(&pki.up_srv_key).unwrap();
    let up_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(up_certs, up_key)
            .unwrap(),
    );

    let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    up_listener.set_nonblocking(true).unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let up_mode = Arc::new(AtomicU8::new(0));
    let up_flake = Arc::new(AtomicUsize::new(0));
    let up_conns = Arc::new(AtomicUsize::new(0));
    let up_stop = Arc::new(AtomicBool::new(false));
    let in_drain_probe = Arc::new(AtomicBool::new(false));
    let last_traceparent = Arc::new(Mutex::new(String::new()));

    let up_cfg_srv = Arc::clone(&up_cfg);
    let up_mode_srv = Arc::clone(&up_mode);
    let up_flake_srv = Arc::clone(&up_flake);
    let up_conns_srv = Arc::clone(&up_conns);
    let up_stop_srv = Arc::clone(&up_stop);
    let drain_srv = Arc::clone(&in_drain_probe);
    let trace_srv = Arc::clone(&last_traceparent);
    let v2_der = pki.gw_cli_der_v2.clone();
    let up_thread = thread::spawn(move || {
        while !up_stop_srv.load(Ordering::SeqCst) {
            match up_listener.accept() {
                Ok((tcp, _)) => {
                    let cfg = Arc::clone(&up_cfg_srv);
                    let mode_c = Arc::clone(&up_mode_srv);
                    let flake_c = Arc::clone(&up_flake_srv);
                    let conns_c = Arc::clone(&up_conns_srv);
                    let drain_c = Arc::clone(&drain_srv);
                    let tp_c = Arc::clone(&trace_srv);
                    let v2_c = v2_der.clone();
                    thread::spawn(move || {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                            return;
                        };
                        let mut tls = rustls::StreamOwned::new(conn, tcp);
                        let mut counted = false;
                        let mut reader = BufReader::new(&mut tls);
                        while let Some((_method, _path, hdrs, body)) =
                            read_incoming_req(&mut reader)
                        {
                            if !counted {
                                conns_c.fetch_add(1, Ordering::SeqCst);
                                counted = true;
                            }
                            if body.contains("drain-probe") {
                                drain_c.store(true, Ordering::SeqCst);
                                thread::sleep(Duration::from_millis(600));
                            }
                            let tp = hdrs.get("traceparent").cloned().unwrap_or_default();
                            *tp_c.lock().unwrap() = tp.clone();
                            let peer_is_v2 = reader
                                .get_ref()
                                .conn
                                .peer_certificates()
                                .and_then(|cs| cs.first())
                                .is_some_and(|c| c.as_ref() == v2_c.as_slice());
                            let node_tag = if peer_is_v2 {
                                "backend-mtls-v2"
                            } else {
                                "backend-mtls-v1"
                            };
                            let m = mode_c.load(Ordering::SeqCst);
                            let fail = match m {
                                0 => false,
                                1 => flake_c.fetch_add(1, Ordering::SeqCst) == 0,
                                _ => true,
                            };
                            if fail {
                                let wire = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\n{\"ok\":false}\n";
                                if reader.get_mut().write_all(wire).is_err() {
                                    break;
                                }
                            } else {
                                let json = format!(
                                    r#"{{"ok":true,"upstreamNode":"{node_tag}","echoedTraceparent":"{tp}"}}"#
                                );
                                let wire = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{json}",
                                    json.len()
                                );
                                if reader.get_mut().write_all(wire.as_bytes()).is_err() {
                                    break;
                                }
                            }
                            let _ = reader.get_mut().flush();
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // Stage reference app with v1 certs in `certs/` and run `tts-box doctor --json`!
    let root = Path::new(REPO_ROOT);
    let app_dir = tmp.0.join("gw-app");
    let cert_dir = app_dir.join("certs");
    fs::create_dir_all(&cert_dir).unwrap();
    fs::copy(
        root.join("examples/edge-tls-gateway/gateway.ts"),
        app_dir.join("gateway.ts"),
    )
    .unwrap();
    let install_cert = |src: &Path, dst_name: &str, is_key: bool| {
        let dst = cert_dir.join(dst_name);
        fs::copy(src, &dst).unwrap();
        if is_key {
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap();
        }
    };
    install_cert(&pki.client_ca, "client-ca.crt", false);
    install_cert(&pki.upstream_ca, "upstream-ca.crt", false);
    install_cert(&pki.gw_cert_v1, "gateway.crt", false);
    install_cert(&pki.gw_key_v1, "gateway.key", true);
    install_cert(&pki.gw_cli_cert_v1, "gateway-client.crt", false);
    install_cert(&pki.gw_cli_key_v1, "gateway-client.key", true);

    let orig_manifest =
        fs::read_to_string(root.join("examples/edge-tls-gateway/manifest.json")).unwrap();
    let local_manifest = orig_manifest
        .replace("127.0.0.1:8820", "127.0.0.1:0")
        .replace("127.0.0.1:8821", "127.0.0.1:0")
        .replace(
            "https://backend.internal.example.com:8443",
            &format!("https://localhost:{up_port}"),
        )
        .replace("\"allowPrivate\": false", "\"allowPrivate\": true")
        .replace("\"resetTimeoutMs\": 400", "\"resetTimeoutMs\": 800");
    let manifest_path = app_dir.join("manifest.json");
    fs::write(&manifest_path, local_manifest).unwrap();

    let doc_out = Command::new(TTS_BOX)
        .args(["doctor", "--json", manifest_path.to_str().unwrap()])
        .output()
        .expect("run doctor on edge-tls-gateway");
    assert!(
        doc_out.status.success(),
        "edge-tls-gateway doctor failed: {}",
        String::from_utf8_lossy(&doc_out.stdout)
    );
    let doc_str = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_str.contains(r#""ok":true"#));
    assert!(doc_str.contains("validated 2 TLS listener(s) and 1 outbound TLS origin(s)"));

    let db_path = tmp.0.join("gw.db");
    let listen_file = tmp.0.join("listen.json");
    let daemon = ChildGuard::new(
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
            .expect("spawn edge-tls-gateway"),
    );
    let addrs = wait_for_listen_file(&listen_file);
    let edge_addr = addrs["https_edge"];
    let admin_addr = addrs["admin"];

    let unauth_tls = build_rustls_client(&pki.client_ca, None);
    let mtls_client =
        build_rustls_client(&pki.client_ca, Some((&pki.ext_cli_cert, &pki.ext_cli_key)));

    // 1. Unauthenticated TLS client (no client cert) rejected on `https_edge` mTLS listener!
    let unauth_attempt = tls_request(
        edge_addr,
        &unauth_tls,
        b"GET /gateway/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        unauth_attempt.is_err(),
        "mTLS listener must reject client without certificate"
    );

    // 2. Authenticated mTLS CORS `OPTIONS` preflight -> 204 No Content + HSTS + CORS headers!
    let (preflight, srv_der_v1) = tls_request(
        edge_addr,
        &mtls_client,
        b"OPTIONS /v1/gateway/dispatch HTTP/1.1\r\nHost: localhost\r\nOrigin: https://console.example.com\r\nAccess-Control-Request-Method: PUT\r\nAccess-Control-Request-Headers: Content-Type, X-Request-Id, traceparent\r\nConnection: close\r\n\r\n",
    )
    .expect("mTLS preflight");
    assert_eq!(preflight.status, 204);
    assert_eq!(
        preflight
            .headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://console.example.com")
    );
    assert_eq!(
        preflight
            .headers
            .get("strict-transport-security")
            .map(String::as_str),
        Some("max-age=63072000; includeSubDomains")
    );

    // 3. End-to-end mTLS dispatch with astral UTF-8 (`🚀`), `Math.clz32` bucket, `X-Request-Id`, and W3C `traceparent`!
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let body1 = "{\"resource\":\"\u{1F680}-orders\",\"weight\":42,\"payloadBytes\":1024}";
    let req1 = format!(
        "PUT /v1/gateway/dispatch HTTP/1.1\r\nHost: localhost\r\nOrigin: https://console.example.com\r\nContent-Type: application/json\r\nX-Request-Id: gw-req-101\r\ntraceparent: {tp}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body1}",
        body1.len()
    );
    let (r1, _) = tls_request(edge_addr, &mtls_client, req1.as_bytes()).expect("mTLS dispatch 1");
    assert_eq!(r1.status, 200, "r1 body: {}", r1.body);
    assert_eq!(
        r1.headers.get("x-request-id").map(String::as_str),
        Some("gw-req-101")
    );
    assert_eq!(
        r1.headers
            .get("access-control-allow-origin")
            .map(String::as_str),
        Some("https://console.example.com")
    );
    assert!(r1.body.contains(r#""upstreamNode":"backend-mtls-v1""#));
    assert!(r1.body.contains(r#""sizeBucket":11"#));
    assert_eq!(last_traceparent.lock().unwrap().as_str(), tp);
    assert_eq!(up_conns.load(Ordering::SeqCst), 1);
    let _ = &pki.gw_cli_der_v1;

    // Second call reuses pooled outbound mTLS socket (`up_conns` stays 1!).
    let (r2, _) = tls_request(edge_addr, &mtls_client, req1.as_bytes()).expect("mTLS dispatch 2");
    assert_eq!(r2.status, 200);
    assert_eq!(up_conns.load(Ordering::SeqCst), 1);

    // 4. Outbound `retry` on transient 503 + `circuitBreaker` fast-fail on sustained 503 + recovery!
    up_flake.store(0, Ordering::SeqCst);
    up_mode.store(1, Ordering::SeqCst);
    let (r_retry, _) = tls_request(edge_addr, &mtls_client, req1.as_bytes()).unwrap();
    assert_eq!(r_retry.status, 200);

    up_mode.store(2, Ordering::SeqCst);
    for _ in 0..2 {
        let (rf, _) = tls_request(edge_addr, &mtls_client, req1.as_bytes()).unwrap();
        assert_eq!(rf.status, 502);
    }
    let (r_cb, _) = tls_request(edge_addr, &mtls_client, req1.as_bytes()).unwrap();
    assert_eq!(r_cb.status, 503);
    assert!(r_cb.body.contains(r#""error":"circuit_open""#));

    up_mode.store(0, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(850));

    // 5. Live `SIGHUP` inbound + outbound mTLS certificate rotation!
    install_cert(&pki.gw_cert_v2, "gateway.crt", false);
    install_cert(&pki.gw_key_v2, "gateway.key", true);
    install_cert(&pki.gw_cli_cert_v2, "gateway-client.crt", false);
    install_cert(&pki.gw_cli_key_v2, "gateway-client.key", true);
    daemon.send_signal(libc::SIGHUP);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut rotated_ok = false;
    while Instant::now() < deadline {
        let (adm, _) = tls_request(
            admin_addr,
            &unauth_tls,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mvals = parse_prometheus_metrics(&adm.body);
        if mvals.get("tts_box_reloads_total").copied().unwrap_or(0) >= 1 {
            assert_eq!(mvals["tts_box_reload_failures_total"], 0);
            rotated_ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(rotated_ok, "SIGHUP reload did not complete in time");

    let (r_post_hup, srv_der_v2) =
        tls_request(edge_addr, &mtls_client, req1.as_bytes()).expect("post-SIGHUP mTLS call");
    assert_eq!(
        r_post_hup.status, 200,
        "post-SIGHUP body: {}",
        r_post_hup.body
    );
    assert_ne!(
        srv_der_v1, srv_der_v2,
        "inbound TLS server certificate must rotate on SIGHUP"
    );
    assert!(
        r_post_hup
            .body
            .contains(r#""upstreamNode":"backend-mtls-v2""#),
        "outbound keepAlive pool must flush on SIGHUP and present v2 client cert: {}",
        r_post_hup.body
    );

    // 6. `/readyz` returns 200 before drain, then 503 during graceful `SIGTERM` drain while an
    //    in-flight request (`drainHoldMs: 450`) finishes cleanly with 200 OK!
    let (ready_ok, _) = tls_request(
        admin_addr,
        &unauth_tls,
        b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    assert_eq!(ready_ok.status, 200);

    let mtls_inflight = Arc::clone(&mtls_client);
    let slow_body = "{\"resource\":\"drain-probe\",\"weight\":1}";
    let slow_wire = format!(
        "POST /v1/gateway/dispatch HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{slow_body}",
        slow_body.len()
    );
    let inflight = thread::spawn(move || {
        tls_request(edge_addr, &mtls_inflight, slow_wire.as_bytes())
            .expect("in-flight request during SIGTERM drain")
    });

    let wait_probe_dl = Instant::now() + Duration::from_secs(3);
    while !in_drain_probe.load(Ordering::SeqCst) && Instant::now() < wait_probe_dl {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        in_drain_probe.load(Ordering::SeqCst),
        "drain-probe request never reached upstream"
    );
    daemon.send_signal(libc::SIGTERM);

    let mut saw_draining_503 = false;
    let drain_check_dl = Instant::now() + Duration::from_millis(500);
    while Instant::now() < drain_check_dl {
        if let Ok((rd, _)) = tls_request(
            admin_addr,
            &unauth_tls,
            b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        ) && rd.status == 503
        {
            saw_draining_503 = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        saw_draining_503,
        "expected /readyz on admin listener to report 503 while draining in-flight request"
    );

    let (inflight_resp, _) = inflight.join().unwrap();
    assert_eq!(inflight_resp.status, 200);

    let (exit_code, stderr_logs) = daemon.wait_clean_exit();
    assert_eq!(exit_code, Some(0));
    assert!(stderr_logs.contains(r#""event":"reload""#));

    up_stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(("127.0.0.1", up_port));
    let _ = up_thread.join();
}
