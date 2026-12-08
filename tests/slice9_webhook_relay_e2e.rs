use std::fs;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(target_os = "linux")]
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(target_os = "linux")]
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex, atomic::AtomicBool};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tts-slice9-relay-{tag}-{}-{id}",
            std::process::id()
        ));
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

#[cfg(target_os = "linux")]
struct ChildGuard(Option<Child>);

#[cfg(target_os = "linux")]
impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().unwrap().id()
    }

    fn finish(mut self) -> (Option<i32>, Vec<u8>, String) {
        let mut child = self.0.take().unwrap();
        let mut out = Vec::new();
        let mut err = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            stdout.read_to_end(&mut out).unwrap();
        }
        if let Some(mut stderr) = child.stderr.take() {
            stderr.read_to_string(&mut err).unwrap();
        }
        let status = child.wait().unwrap();
        (status.code(), out, err)
    }
}

#[cfg(target_os = "linux")]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(target_os = "linux")]
struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

#[cfg(target_os = "linux")]
impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(target_os = "linux")]
struct KeepAliveConn {
    reader: BufReader<TcpStream>,
}

#[cfg(target_os = "linux")]
impl KeepAliveConn {
    fn connect(addr: &str) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        Self {
            reader: BufReader::new(stream),
        }
    }

    fn send_raw(&mut self, wire: &[u8]) -> HttpResp {
        self.reader.get_mut().write_all(wire).unwrap();
        self.reader.get_mut().flush().unwrap();
        let mut status_line = String::new();
        let n = self.reader.read_line(&mut status_line).unwrap();
        assert!(n > 0, "unexpected EOF reading HTTP status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = Vec::new();
        let mut content_len: usize = 0;
        loop {
            let mut line = String::new();
            self.reader.read_line(&mut line).unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            let (k, v) = trimmed.split_once(':').unwrap();
            let v = v.trim_matches([' ', '\t']);
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse().unwrap();
            }
            headers.push((k.to_string(), v.to_string()));
        }
        let no_body = (100..200).contains(&status) || status == 204 || status == 304;
        let mut body_bytes = vec![0u8; if no_body { 0 } else { content_len }];
        if !body_bytes.is_empty() {
            self.reader.read_exact(&mut body_bytes).unwrap();
        }
        HttpResp {
            status,
            headers,
            body: String::from_utf8(body_bytes).unwrap(),
        }
    }

    fn at_eof(&mut self) -> bool {
        let mut b = [0u8; 1];
        matches!(self.reader.read(&mut b), Ok(0))
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
struct CapturedNotify {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

#[cfg(target_os = "linux")]
struct NotifyStub {
    addr: String,
    stop: Arc<AtomicBool>,
    received: Arc<Mutex<Vec<CapturedNotify>>>,
    join: thread::JoinHandle<()>,
}

#[cfg(target_os = "linux")]
fn start_notify_stub() -> NotifyStub {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let stop_bg = Arc::clone(&stop);
    let recv_bg = Arc::clone(&received);
    let handle = thread::spawn(move || {
        let mut seq = 0usize;
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let hdr_end = loop {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break 0;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    if hdr_end == 0 {
                        continue;
                    }
                    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                    let mut lines = hdr_str.lines();
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut headers = Vec::new();
                    let mut cl = 0usize;
                    for line in lines {
                        let trimmed = line.trim_end_matches('\r');
                        if trimmed.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = trimmed.split_once(':') {
                            let val = v.trim().to_string();
                            if k.eq_ignore_ascii_case("content-length") {
                                cl = val.parse().unwrap_or(0);
                            }
                            headers.push((k.trim().to_string(), val));
                        }
                    }
                    while buf.len() < hdr_end + cl {
                        let n = stream.read(&mut chunk).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let body =
                        String::from_utf8_lossy(&buf[hdr_end..(hdr_end + cl).min(buf.len())])
                            .to_string();
                    seq += 1;
                    recv_bg.lock().unwrap().push(CapturedNotify {
                        method,
                        path,
                        headers,
                        body,
                    });
                    let resp_body = format!(r#"{{"accepted":true,"deliveryId":"deliv-{seq}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
    });
    NotifyStub {
        addr,
        stop,
        received,
        join: handle,
    }
}

#[cfg(target_os = "linux")]
fn runtime_dir() -> String {
    // SAFETY: `getuid()` is an infallible thread-safe read of the real UID.
    let uid = unsafe { libc::getuid() };
    let own = format!("/run/user/{uid}");
    std::env::var("XDG_RUNTIME_DIR").unwrap_or(own)
}

#[cfg(target_os = "linux")]
fn beside(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

#[cfg(target_os = "linux")]
fn wait_listen_addr(file: &Path, listener_name: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(file)
            && text.ends_with('\n')
        {
            let needle = format!(r#""{listener_name}":""#);
            if let Some(start) = text.find(&needle) {
                let rest = &text[start + needle.len()..];
                if let Some(end) = rest.find('"') {
                    return rest[..end].to_string();
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "listener {listener_name} did not publish address to {}",
        file.display()
    );
}

#[cfg(target_os = "linux")]
fn hmac_hex(secret: &str, raw_body: &str) -> String {
    let out = Command::new("node")
        .args([
            "-e",
            "const c=require('node:crypto');process.stdout.write(c.createHmac('sha256',process.argv[1]).update(process.argv[2],'utf8').digest('hex'));",
            secret,
            raw_body,
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

#[cfg(target_os = "linux")]
fn parse_u64_field(json_line: &str, key: &str) -> u64 {
    let needle = format!(r#""{key}":"#);
    let start = json_line
        .find(&needle)
        .unwrap_or_else(|| panic!("missing {key} in {json_line}"))
        + needle.len();
    let rest = &json_line[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().unwrap()
}

#[test]
fn slice9_webhook_relay_dogfood_end_to_end() {
    let dir = TempDir::new("e2e");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. `tts check`, `tts sim --seeds=1..100`, and `tts prove --cert=...` on `examples/webhook-relay/`
    let check_out = Command::new(TTS)
        .current_dir(repo_root)
        .args(["check", "examples/webhook-relay/relay.ts"])
        .output()
        .unwrap();
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "tts check failed:\n{}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    let sim_out = Command::new(TTS)
        .current_dir(repo_root)
        .args([
            "sim",
            "--seeds=1..100",
            "examples/webhook-relay/manifest.json",
        ])
        .output()
        .unwrap();
    let sim_stdout = String::from_utf8_lossy(&sim_out.stdout);
    assert_eq!(
        sim_out.status.code(),
        Some(0),
        "tts sim failed:\n{}",
        String::from_utf8_lossy(&sim_out.stderr)
    );
    assert!(
        sim_stdout.contains("tts sim: PASS (100 seeds,") && sim_stdout.contains("0 violations)"),
        "unexpected sim output: {sim_stdout}"
    );

    let cert_path = dir.0.join("relay-cert.md");
    let prove_out = Command::new(TTS)
        .current_dir(repo_root)
        .args([
            "prove",
            &format!("--cert={}", cert_path.display()),
            "examples/webhook-relay/manifest.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        prove_out.status.code(),
        Some(0),
        "tts prove failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&prove_out.stdout),
        String::from_utf8_lossy(&prove_out.stderr)
    );
    assert!(prove_out.stderr.is_empty());

    let cert_md = fs::read_to_string(&cert_path).unwrap();
    assert!(cert_md.contains("- **Verdict**: **VERIFIED**"), "{cert_md}");
    assert!(
        cert_md.contains("### Inductive Loop Invariants (Floyd-Hoare)")
            && cert_md.contains("explicit (@invariant)")
            && cert_md.contains("| **PROVED** |"),
        "missing proved loop invariant in certificate:\n{cert_md}"
    );
    assert!(
        cert_md.contains("sanitizePayload@") && cert_md.contains("| **PASS** |"),
        "missing sanitizer audit in certificate:\n{cert_md}"
    );
    let repo_abs = repo_root.to_string_lossy();
    let tmp_abs = dir.0.to_string_lossy();
    assert!(
        !cert_md.contains(repo_abs.as_ref()) && !cert_md.contains(tmp_abs.as_ref()),
        "certificate leaked host absolute path:\n{cert_md}"
    );
    for rel in [
        "`examples/webhook-relay/manifest.json`",
        "`examples/webhook-relay/relay.ts`",
        "`examples/webhook-relay/lib/types.ts`",
    ] {
        assert!(cert_md.contains(rel), "missing portable {rel}:\n{cert_md}");
    }

    // 2. Negative Control (Taint Leak): pass `InternalPayload` into `await caps.http(...)` unsanitized -> `tts prove` refuses!
    let neg_dir = dir.0.join("neg-taint");
    fs::create_dir_all(neg_dir.join("lib")).unwrap();
    fs::copy(
        repo_root.join("examples/webhook-relay/lib/types.ts"),
        neg_dir.join("lib/types.ts"),
    )
    .unwrap();
    fs::copy(
        repo_root.join("examples/webhook-relay/manifest.json"),
        neg_dir.join("manifest.json"),
    )
    .unwrap();
    let orig_relay = fs::read_to_string(repo_root.join("examples/webhook-relay/relay.ts")).unwrap();
    let leaked_relay = orig_relay.replace(
        "sanitizePayload(webhook.internalPayload)",
        "webhook.internalPayload",
    );
    assert_ne!(orig_relay, leaked_relay);
    fs::write(neg_dir.join("relay.ts"), leaked_relay).unwrap();

    let neg_prove = Command::new(TTS)
        .args(["prove", neg_dir.join("manifest.json").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(neg_prove.status.code(), Some(1));
    let neg_stderr = String::from_utf8_lossy(&neg_prove.stderr);
    assert!(
        neg_stderr.contains("TAINT VIOLATION")
            && neg_stderr.contains("\"internal\"")
            && neg_stderr.contains("http:notify"),
        "expected planted taint violation on http:notify, got:\n{neg_stderr}"
    );

    #[cfg(target_os = "macos")]
    {
        let status = Command::new(TTS_BOX).arg("status").output().unwrap();
        assert!(status.status.success() && status.stderr.is_empty());
        assert!(status.stdout.starts_with(b"sandbox macos-seatbelt\n"));
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let non_linux = Command::new(TTS_BOX).arg("status").output().unwrap();
        assert_eq!(non_linux.status.code(), Some(2));
    }

    #[cfg(target_os = "linux")]
    run_linux_webhook_relay_e2e(&dir.0, repo_root);
}

#[cfg(target_os = "linux")]
fn run_linux_webhook_relay_e2e(tmp: &Path, repo_root: &Path) {
    // 3. `tts-box audit --offline` and `tts-box install` (stamp matches `examples/webhook-relay/manifest.json`)
    let box_src = repo_root.join("examples/webhook-relay/boxes/formatter/box");
    let audit_out = Command::new(TTS_BOX)
        .args(["audit", "--offline", box_src.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        audit_out.status.code(),
        Some(0),
        "audit stderr: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&audit_out.stdout).trim(),
        r#"{"packages":1,"advisories":0,"offline":true}"#
    );
    assert!(audit_out.stderr.is_empty());

    let installed_box = tmp.join("formatter-installed");
    let install_out = Command::new(TTS_BOX)
        .args([
            "install",
            box_src.to_str().unwrap(),
            installed_box.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        install_out.status.code(),
        Some(0),
        "install stderr: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    let stamp = fs::read_to_string(beside(&installed_box, ".stamp")).unwrap();
    let orig_manifest =
        fs::read_to_string(repo_root.join("examples/webhook-relay/manifest.json")).unwrap();
    assert!(
        orig_manifest.contains(&format!(r#""lockfile": "{}""#, stamp.trim())),
        "installed box .stamp {} did not match examples/webhook-relay/manifest.json:\n{orig_manifest}",
        stamp.trim()
    );

    // 4. Start local loopback notify HTTP stub + prepare temp manifest copy
    let NotifyStub {
        addr: notify_addr,
        stop: stop_stub,
        received: notify_log,
        join: stub_join,
    } = start_notify_stub();
    let app_dir = tmp.join("app");
    fs::create_dir_all(app_dir.join("lib")).unwrap();
    for rel in ["relay.ts", "lib/types.ts"] {
        fs::copy(
            repo_root.join("examples/webhook-relay").join(rel),
            app_dir.join(rel),
        )
        .unwrap();
    }
    let temp_manifest_text = orig_manifest
        .replace(
            r#""boxes/formatter/installed""#,
            &format!("{installed_box:?}"),
        )
        .replace("127.0.0.1:8788", "127.0.0.1:0")
        .replace("127.0.0.1:8789", "127.0.0.1:0")
        .replace(
            "https://notify.example.com",
            &format!("http://{notify_addr}"),
        )
        .replace(r#""allowPrivate": false"#, r#""allowPrivate": true"#);
    let temp_manifest = app_dir.join("manifest.json");
    fs::write(&temp_manifest, temp_manifest_text).unwrap();

    let db_path = tmp.join("relay.sqlite");
    let webhook_secret = "whsec_canary_secret_904";
    let mcp_token = "mcp_bearer_canary_904";
    let notify_token = "notify_edge_canary_904";
    let secret_payload = "TOP_SECRET_INTERNAL_PAYLOAD_777";

    let spawn_serve = |listen_file: &Path| -> ChildGuard {
        let mut cmd = Command::new(TTS_BOX);
        cmd.args([
            "serve",
            &format!("--db={}", db_path.display()),
            temp_manifest.to_str().unwrap(),
        ])
        .env("TTS_BOX_LISTEN_FILE", listen_file)
        .env("TTS_BOX_LOG_HTTP", "1")
        .env("WEBHOOK_SECRET", webhook_secret)
        .env("MCP_TOKEN", mcp_token)
        .env("NOTIFY_TOKEN", notify_token)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            cmd.env("XDG_RUNTIME_DIR", runtime_dir());
        }
        ChildGuard::new(cmd.spawn().expect("spawn tts-box serve"))
    };

    let listen_1 = tmp.join("listen-1.json");
    let serve1 = spawn_serve(&listen_1);
    let wh_addr1 = wait_listen_addr(&listen_1, "webhook");
    let mcp_addr1 = wait_listen_addr(&listen_1, "mcp");

    // 5a. Reject unsigned and bad-HMAC webhooks with 401 (never reaching `tts` or notify stub)
    let pretty_wh1 = format!(
        "{{\n  \"event\": \"incident.opened\",\n  \"title\": \"  Prod DB Failover  \",\n  \"labels\": [\"sev1\", \"security\", \"db\"],\n  \"internalPayload\": \"{secret_payload}\"\n}}"
    );
    let bad_mac = hmac_hex("wrong-secret", &pretty_wh1);
    for hdr in ["", &format!("X-Hub-Signature-256: sha256={bad_mac}\r\n")] {
        let mut c = KeepAliveConn::connect(&wh_addr1);
        let req = format!(
            "POST /webhooks HTTP/1.1\r\nHost: localhost\r\n{hdr}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{pretty_wh1}",
            pretty_wh1.len()
        );
        let r = c.send_raw(req.as_bytes());
        assert_eq!(r.status, 401);
        assert_eq!(r.header("Connection"), Some("close"));
        assert!(c.at_eof());
    }
    assert_eq!(notify_log.lock().unwrap().len(), 0);

    // 5b. Valid HMAC-SHA256 chunked pretty-printed JSON webhook -> 200, boxed formatter + sanitized notify!
    let mac1 = hmac_hex(webhook_secret, &pretty_wh1).to_ascii_uppercase();
    {
        let mut c = KeepAliveConn::connect(&wh_addr1);
        let (p1, p2) = pretty_wh1.split_at(pretty_wh1.len() / 2);
        let req1 = format!(
            "POST /webhooks HTTP/1.1\r\nHost: localhost\r\nX-Hub-Signature-256: sha256={mac1}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{p1}\r\n{:x}\r\n{p2}\r\n0\r\n\r\n",
            p1.len(),
            p2.len()
        );
        let r1 = c.send_raw(req1.as_bytes());
        assert_eq!(r1.status, 200, "body: {}", r1.body);
        assert_eq!(r1.header("Connection"), Some("keep-alive"));
        assert!(
            r1.body
                .contains(r#""card":"[CRITICAL] Prod DB Failover [sev1, security, db]""#)
                && r1.body.contains(r#""priorityHits":2"#)
                && r1.body.contains(r#""redactedPayload":"redacted:31c""#)
                && r1.body.contains(r#""deliveryId":"deliv-1""#),
            "unexpected webhook #1 reply: {}",
            r1.body
        );
        assert!(!r1.body.contains(secret_payload));

        // Second valid HMAC webhook over the SAME persistent keep-alive socket (`snapshotEvery: 2`)
        let wh2 = r#"{"event":"deploy.done","title":"Canary rollout","labels":["release"]}"#;
        let mac2 = hmac_hex(webhook_secret, wh2);
        let req2 = format!(
            "POST /webhooks HTTP/1.1\r\nHost: localhost\r\nX-Hub-Signature-256: sha256={mac2}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{wh2}",
            wh2.len()
        );
        let r2 = c.send_raw(req2.as_bytes());
        assert_eq!(r2.status, 200, "body: {}", r2.body);
        assert!(
            r2.body
                .contains(r#""card":"[ELEVATED] Canary rollout [release]""#)
        );
    }

    // Verify notify stub received exact `Bearer <NOTIFY_TOKEN>` and zero secret/taint leaks!
    {
        let calls = notify_log.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            (calls[0].method.as_str(), calls[0].path.as_str()),
            ("POST", "/alerts")
        );
        let auth_hdr = calls[0]
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str());
        assert_eq!(auth_hdr, Some(format!("Bearer {notify_token}").as_str()));
        assert!(
            calls[0]
                .body
                .contains(r#""card":"[CRITICAL] Prod DB Failover [sev1, security, db]""#)
                && calls[0]
                    .body
                    .contains(r#""redactedPayload":"redacted:31c""#)
        );
        for call in calls.iter() {
            for forbidden in [webhook_secret, mcp_token, secret_payload] {
                assert!(
                    !call.body.contains(forbidden)
                        && !call.headers.iter().any(|(_, v)| v.contains(forbidden)),
                    "leaked {forbidden} in outbound notify request: {call:?}"
                );
            }
        }
    }

    // Verify `X-Hub-Signature-256` & secrets were stripped from SQLite WAL on disk!
    {
        let mut raw_db = fs::read(&db_path).unwrap();
        if let Ok(wal_bytes) = fs::read(beside(&db_path, "-wal")) {
            raw_db.extend_from_slice(&wal_bytes);
        }
        let db_text = String::from_utf8_lossy(&raw_db);
        for stripped in [
            webhook_secret,
            &mac1,
            "x-hub-signature-256",
            mcp_token,
            notify_token,
        ] {
            assert!(
                !db_text.contains(stripped),
                "SQLite WAL leaked stripped credential/signature {stripped}"
            );
        }
    }

    // 5c. Streamable HTTP MCP 2025-03-26 over Bearer-authenticated `listen[1]` (`/mcp`)
    for bad_auth in ["", "Authorization: Bearer wrong-token\r\n"] {
        let mut c = KeepAliveConn::connect(&mcp_addr1);
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\n{bad_auth}Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let r = c.send_raw(req.as_bytes());
        assert_eq!(r.status, 401);
        assert_eq!(r.header("WWW-Authenticate"), Some("Bearer"));
    }

    {
        let mut ka = KeepAliveConn::connect(&mcp_addr1);
        let mcp_post = |ka: &mut KeepAliveConn, extra: &str, body: &str| -> HttpResp {
            let wire = format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {mcp_token}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}",
                body.len()
            );
            ka.send_raw(wire.as_bytes())
        };
        let r_init = mcp_post(
            &mut ka,
            "",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e","version":"0.9.0"}}}"#,
        );
        assert_eq!(r_init.status, 200);
        let sid = r_init.header("Mcp-Session-Id").unwrap().to_string();
        let sid_hdr = format!("Mcp-Session-Id: {sid}\r\n");

        let r_notif = mcp_post(
            &mut ka,
            &sid_hdr,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert_eq!((r_notif.status, r_notif.body.as_str()), (202, ""));

        let r_list = mcp_post(
            &mut ka,
            &sid_hdr,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        );
        assert_eq!(r_list.status, 200);
        assert!(
            r_list.body.contains(r#""name":"relay""#) && r_list.body.contains(r#""type":"object""#),
            "tools/list: {}",
            r_list.body
        );

        let r_call = mcp_post(
            &mut ka,
            &sid_hdr,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"relay","arguments":{"op":"history"}}}"#,
        );
        assert_eq!(r_call.status, 200);
        assert!(
            r_call.body.contains(r#""isError":false"#)
                && r_call.body.contains("Prod DB Failover")
                && r_call.body.contains("Canary rollout")
                && r_call.body.contains(r#"\"totalRelayed\":2"#)
                && !r_call.body.contains(secret_payload),
            "tools/call history: {}",
            r_call.body
        );

        let del_wire = format!(
            "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {mcp_token}\r\n{sid_hdr}Content-Length: 0\r\n\r\n"
        );
        assert_eq!(ka.send_raw(del_wire.as_bytes()).status, 204);
        assert_eq!(
            mcp_post(
                &mut ka,
                &sid_hdr,
                r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#
            )
            .status,
            404
        );
    }

    // 5d. SIGKILL crash + restart recovery on `--db`, graceful SIGTERM drain, `wal status`, `wal compact`, and `replay`
    // SAFETY: `serve1` is a live un-waited child process owned by `ChildGuard`.
    unsafe {
        libc::kill(serve1.id() as i32, libc::SIGKILL);
    }
    let (kill_code, out1, _err1) = serve1.finish();
    assert_eq!(kill_code, None);
    assert!(out1.is_empty());

    let listen_2 = tmp.join("listen-2.json");
    let serve2 = spawn_serve(&listen_2);
    let wh_addr2 = wait_listen_addr(&listen_2, "webhook");
    assert_eq!(
        notify_log.lock().unwrap().len(),
        2,
        "already-answered outbound HTTP turns must not re-fire during crash recovery"
    );

    // Send 3rd valid webhook after recovery so WAL holds both snapshots and post-snapshot turns
    {
        let mut c = KeepAliveConn::connect(&wh_addr2);
        let wh3 = r#"{"event":"alert.urgent","title":"Queue lag","labels":["p0"]}"#;
        let mac3 = hmac_hex(webhook_secret, wh3);
        let req3 = format!(
            "POST /webhooks HTTP/1.1\r\nHost: localhost\r\nX-Hub-Signature-256: sha256={mac3}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{wh3}",
            wh3.len()
        );
        let r3 = c.send_raw(req3.as_bytes());
        assert_eq!(r3.status, 200);
        assert!(r3.body.contains(r#""id":3"#));
    }
    assert_eq!(notify_log.lock().unwrap().len(), 3);

    // SAFETY: `serve2` is a live un-waited child process owned by `ChildGuard`.
    unsafe {
        libc::kill(serve2.id() as i32, libc::SIGTERM);
    }
    let (term_code, out2, err2) = serve2.finish();
    assert_eq!(term_code, Some(0), "serve2 stderr:\n{err2}");
    assert!(out2.is_empty());

    stop_stub.store(true, Ordering::SeqCst);
    let _ = stub_join.join();

    let run_box = |args: &[&str]| -> String {
        let out = Command::new(TTS_BOX)
            .args(args)
            .env("WEBHOOK_SECRET", webhook_secret)
            .env("MCP_TOKEN", mcp_token)
            .env("NOTIFY_TOKEN", notify_token)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "tts-box {args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let mf_s = temp_manifest.to_str().unwrap();
    let db_s = db_path.to_str().unwrap();

    let wal_st1 = run_box(&["wal", "status", db_s]);
    assert_eq!(
        parse_u64_field(&wal_st1, "pendingWorkflows"),
        0,
        "{wal_st1}"
    );
    assert!(
        parse_u64_field(&wal_st1, "turns") >= 9
            && parse_u64_field(&wal_st1, "snapshots") >= 2
            && parse_u64_field(&wal_st1, "bytes") > 0,
        "unexpected wal status: {wal_st1}"
    );

    let replay_before = run_box(&["replay", mf_s, db_s]);
    assert!(
        replay_before.contains(r#""totalRelayed":3"#)
            && replay_before.contains(r#""priorityTotal":3"#)
            && replay_before.contains("Queue lag"),
        "unexpected replay before compaction: {replay_before}"
    );

    let compact_out = run_box(&["wal", "compact", mf_s, db_s]);
    assert!(
        parse_u64_field(&compact_out, "compactedTurns") >= 9
            && parse_u64_field(&compact_out, "retainedSnapshots") == 1,
        "unexpected wal compact output: {compact_out}"
    );

    let replay_after = run_box(&["replay", mf_s, db_s]);
    assert_eq!(replay_after, replay_before);
}
