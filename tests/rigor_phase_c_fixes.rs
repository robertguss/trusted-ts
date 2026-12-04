//! Regression tests for Rigor Campaign Phase C fixes:
//! 1. `tts-engine` manifest spec parity (`manifest_spec.rs`): `limits.maxLine` is accepted by
//!    `tts prove` / `tts sim`, and defaults to `1_048_576` (matching `tts-box`) so `maxBodyBytes`
//!    up to `524_288` validates without requiring a manual `--line` flag.
//! 2. `tts-box` inbound TLS large-body drain (`listen/tls.rs`): `pump_tls_read` drains `rustls`'s
//!    64 KiB plaintext buffer inside the read loop before calling `read_tls()` so HTTPS POST/PUT
//!    bodies > 64 KiB (e.g., 256 KiB) do not misinterpret `Ok(0)` (buffer-full) as TCP EOF.
//! 3. `tts-box` online WAL compaction & `wal status` (`wal.rs`): metadata-only scan of
//!    `(seq, workflow_id, process, effect_kind)` prunes compacted turns without loading large
//!    `envelope_json` / `effect_json` blobs into host RAM.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
#[cfg(target_os = "linux")]
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-rigor-c-{tag}-{}-{id}", std::process::id()));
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

#[test]
fn manifest_spec_accepts_max_line_and_large_max_body_bytes() {
    let tmp = TempDir::new("manifest-maxline");
    let actor = tmp.0.join("echo.ts");
    fs::write(
        &actor,
        r#"
interface State { readonly count: number; }
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export const start: State = { count: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.count) && s.count >= 0;
}
export function handle(s: State, msg: HttpIn): [State, { readonly reply: { readonly status: number; readonly body: string } }] {
  return [{ count: s.count + 1 }, { reply: { status: 200, body: JSON.stringify(msg.body.length) } }];
}
"#,
    )
    .expect("write actor");

    // Case 1: explicit limits.maxLine + maxBodyBytes > 65536
    let manifest1 = tmp.0.join("manifest-explicit.json");
    fs::write(
        &manifest1,
        r#"{
  "processes": [{ "name": "edge", "program": "echo.ts" }],
  "listen": [{ "name": "http", "bind": "127.0.0.1:0", "mode": "http", "to": "edge", "maxBodyBytes": 524288 }],
  "limits": { "maxLine": 1048576 }
}"#,
    )
    .expect("write manifest1");

    let out1 = Command::new(TTS)
        .args(["prove", manifest1.to_str().unwrap()])
        .output()
        .expect("run tts prove explicit");
    assert!(
        out1.status.success(),
        "tts prove with limits.maxLine failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );

    // Case 2: omitted limits.maxLine defaults to 1_048_576 (matching tts-box)
    let manifest2 = tmp.0.join("manifest-default.json");
    fs::write(
        &manifest2,
        r#"{
  "processes": [{ "name": "edge", "program": "echo.ts" }],
  "listen": [{ "name": "http", "bind": "127.0.0.1:0", "mode": "http", "to": "edge", "maxBodyBytes": 524288 }]
}"#,
    )
    .expect("write manifest2");

    let out2 = Command::new(TTS)
        .args(["prove", manifest2.to_str().unwrap()])
        .output()
        .expect("run tts prove default");
    assert!(
        out2.status.success(),
        "tts prove with default maxLine + 512 KiB maxBodyBytes failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
}

#[cfg(target_os = "linux")]
mod linux_box_tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Child, Stdio};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use rustls::DigitallySignedStruct;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

    struct ChildGuard(Option<Child>);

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

    fn tls_client_config() -> Arc<rustls::ClientConfig> {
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

    fn generate_cert(cert_path: &Path, key_path: &Path) {
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                cert_path.to_str().unwrap(),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run openssl");
        assert!(status.success(), "openssl cert generation failed");
        fs::set_permissions(key_path, fs::Permissions::from_mode(0o600)).expect("chmod key");
    }

    fn wait_listen_addr(path: &Path, key: &str) -> String {
        let needle = format!("\"{key}\":\"");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(raw) = fs::read_to_string(path)
                && let Some((_, rest)) = raw.split_once(&needle)
                && let Some(end) = rest.find('"')
            {
                return rest[..end].to_string();
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out waiting for listen file {}", path.display());
    }

    fn read_http_resp<R: Read>(reader: &mut BufReader<R>) -> (u16, String) {
        let mut status_line = String::new();
        reader.read_line(&mut status_line).expect("read status");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("parse status");
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("read header");
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().expect("parse content-length");
            }
        }
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).expect("read body");
        (status, String::from_utf8(body).expect("utf8 body"))
    }

    fn plain_get(addr: SocketAddr, path: &str) -> (u16, String) {
        let wire = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(5)) else {
            return (0, String::new());
        };
        if stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(5))))
            .and_then(|()| stream.write_all(wire.as_bytes()))
            .is_err()
        {
            return (0, String::new());
        }
        let mut raw = Vec::new();
        if stream.read_to_end(&mut raw).is_err() {
            return (0, String::new());
        }
        let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return (0, String::new());
        };
        let head = String::from_utf8_lossy(&raw[..split]);
        let status = head
            .split("\r\n")
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|part| part.parse::<u16>().ok())
            .unwrap_or(0);
        (
            status,
            String::from_utf8_lossy(&raw[split + 4..]).to_string(),
        )
    }

    fn metric_values(body: &str) -> HashMap<String, u64> {
        body.lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                Some((
                    parts.next()?.to_string(),
                    parts.next()?.parse::<u64>().ok()?,
                ))
            })
            .collect()
    }

    #[test]
    fn https_tls_large_request_body_over_64kib_and_online_wal_prune() {
        let tmp = TempDir::new("tls-large-body-wal");
        let cert = tmp.0.join("cert.pem");
        let key = tmp.0.join("key.pem");
        generate_cert(&cert, &key);

        fs::write(
            tmp.0.join("echo.ts"),
            r#"
interface State { readonly count: number; readonly totalBytes: number; }
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export const start: State = { count: 0, totalBytes: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.count) && Number.isInteger(s.totalBytes) && s.count >= 0 && s.totalBytes >= 0;
}
export function handle(s: State, msg: HttpIn): [State, { readonly reply: { readonly status: number; readonly body: string } }] {
  const next = { count: s.count + 1, totalBytes: s.totalBytes + msg.body.length };
  return [next, { reply: { status: 200, body: JSON.stringify({ len: msg.body.length, count: next.count }) } }];
}
"#,
        )
        .expect("write actor");

        let manifest = tmp.0.join("manifest.json");
        let db = tmp.0.join("soak.db");
        let listen_file = tmp.0.join("listen.json");
        fs::write(
            &manifest,
            format!(
                r#"{{
  "flags": ["--cap=4194304"],
  "processes": [{{ "name": "edge", "program": "echo.ts" }}],
  "listen": [{{
    "name": "https",
    "bind": "127.0.0.1:0",
    "mode": "http",
    "to": "edge",
    "maxBodyBytes": 524288,
    "tls": {{ "cert": "{}", "key": "{}" }}
  }}],
  "limits": {{ "maxLine": 1048576, "snapshotEvery": 5, "compactEvery": 10 }}
}}"#,
                cert.display(),
                key.display()
            ),
        )
        .expect("write manifest");

        let child = Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db.display()),
                manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn tts-box serve");
        let mut guard = ChildGuard(Some(child));

        let addr = wait_listen_addr(&listen_file, "https");
        let cfg = tls_client_config();

        // 1. Send a 256 KiB HTTPS POST body (4x rustls's 64 KiB internal plaintext buffer!)
        let payload_256k = "A".repeat(256 * 1024);
        let wire_256k = format!(
            "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload_256k.len(),
            payload_256k
        );
        {
            let tcp = TcpStream::connect(&addr).expect("connect https");
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let client = rustls::ClientConnection::new(
                Arc::clone(&cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut stream = rustls::StreamOwned::new(client, tcp);
            stream.write_all(wire_256k.as_bytes()).expect("write 256k");
            stream.flush().expect("flush 256k");
            let mut reader = BufReader::new(stream);
            let (status, body) = read_http_resp(&mut reader);
            assert_eq!(status, 200, "256 KiB HTTPS POST failed: {body}");
            assert!(
                body.contains(r#""len":262144"#),
                "unexpected 256 KiB echo body: {body}"
            );
        }

        // 2. Send 14 more 64 KiB HTTPS POSTs to trigger snapshotEvery=5 and compactEvery=10
        let payload_64k = "B".repeat(65 * 1024);
        let wire_64k = format!(
            "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload_64k.len(),
            payload_64k
        );
        for i in 2..=15 {
            let tcp = TcpStream::connect(&addr).expect("connect https");
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            tcp.set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let client = rustls::ClientConnection::new(
                Arc::clone(&cfg),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let mut stream = rustls::StreamOwned::new(client, tcp);
            stream.write_all(wire_64k.as_bytes()).expect("write 64k");
            stream.flush().expect("flush 64k");
            let mut reader = BufReader::new(stream);
            let (status, body) = read_http_resp(&mut reader);
            assert_eq!(status, 200, "req #{i} failed: {body}");
            assert!(
                body.contains(&format!(r#""count":{i}"#)),
                "bad count: {body}"
            );
        }

        // Stop server cleanly before offline wal status / verify checks
        if let Some(mut c) = guard.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }

        // 3. Verify metadata-only wal status & online compaction pruned turns cleanly
        let st = Command::new(TTS_BOX)
            .args(["wal", "status", db.to_str().unwrap()])
            .output()
            .expect("wal status");
        assert!(
            st.status.success(),
            "wal status failed: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        let st_out = String::from_utf8_lossy(&st.stdout);
        assert!(
            st_out.contains(r#""pendingWorkflows":0"#),
            "unexpected wal status: {st_out}"
        );

        let ver = Command::new(TTS_BOX)
            .args([
                "wal",
                "verify",
                "--json",
                manifest.to_str().unwrap(),
                db.to_str().unwrap(),
            ])
            .output()
            .expect("wal verify");
        let ver_out = String::from_utf8_lossy(&ver.stdout);
        assert!(
            ver.status.success() && ver_out.contains(r#""integrity":"ok""#),
            "wal verify failed: {ver_out} {}",
            String::from_utf8_lossy(&ver.stderr)
        );
        // Online compaction (compactEvery=10) must have pruned the first 10 turns!
        assert!(
            !ver_out.contains(r#""turns":15"#),
            "expected online compaction to prune old turns, got: {ver_out}"
        );
    }

    #[test]
    fn concurrent_async_wal_snapshots_compact_and_survive_offline_keep_one_compaction() {
        let tmp = TempDir::new("async-wal-snapshot-starvation");
        fs::write(
            tmp.0.join("edge.ts"),
            r#"
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
type TimerAns = { readonly ok: true } | { readonly error: string };
type PeerAns = { readonly ok: { readonly count: number } } | { readonly error: string };
interface Caps {
  timer(afterMs: number): Promise<TimerAns>;
  peer(to: "tot", msg: { readonly bump: number }): Promise<PeerAns>;
}
export const start: number = 0;
export function invariant(s: number): boolean {
  return s === 0;
}
export async function handle(state: number, msg: HttpIn, caps: Caps) {
  let delay = 10;
  if (msg.path === "/hold") {
    delay = 150;
  }
  if (msg.path === "/long") {
    delay = 2000;
  }
  await caps.timer(delay);
  const counted = await caps.peer("tot", { bump: 1 });
  const status = "error" in counted ? 500 : 200;
  return [state, { reply: { status, json: { counted: status === 200 } } }];
}
"#,
        )
        .expect("write edge actor");
        fs::write(
            tmp.0.join("tot.ts"),
            r#"
interface State { readonly count: number; }
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
type PeerIn = { readonly from: "peer"; readonly peer: string; readonly msg: { readonly bump: number } };
type Msg = PeerIn | HttpIn;
export const start: State = { count: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.count) && s.count >= 0;
}
export function handle(state: State, msg: Msg) {
  if (msg.from === "peer") {
    const next = state.count + msg.msg.bump;
    return [{ count: next }, { reply: { count: next } }];
  }
  return [state, { reply: { status: 200, json: { count: state.count } } }];
}
"#,
        )
        .expect("write counter actor");

        let manifest = tmp.0.join("manifest.json");
        let db = tmp.0.join("async.db");
        fs::write(
            &manifest,
            r#"{
  "processes": [
    { "name": "edge", "program": "edge.ts", "timer": true, "peers": ["tot"] },
    { "name": "burst", "program": "edge.ts", "timer": true, "peers": ["tot"] },
    { "name": "tot", "program": "tot.ts" }
  ],
  "listen": [
    { "name": "http", "bind": "127.0.0.1:0", "mode": "http", "to": "edge" },
    { "name": "burst", "bind": "127.0.0.1:0", "mode": "http", "to": "burst" },
    { "name": "totapi", "bind": "127.0.0.1:0", "mode": "http", "to": "tot" },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ],
  "limits": { "deadline": 5000, "waiting": 64, "snapshotEvery": 5, "compactEvery": 10 }
}"#,
        )
        .expect("write manifest");

        let spawn_serve = |listen_file: &Path| -> Child {
            Command::new(TTS_BOX)
                .args([
                    "serve",
                    &format!("--db={}", db.display()),
                    manifest.to_str().unwrap(),
                ])
                .env("TTS_BOX_LISTEN_FILE", listen_file)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn tts-box serve")
        };

        let listen_file = tmp.0.join("listen.json");
        let mut guard = ChildGuard(Some(spawn_serve(&listen_file)));
        let edge_addr: SocketAddr = wait_listen_addr(&listen_file, "http").parse().unwrap();
        let burst_addr: SocketAddr = wait_listen_addr(&listen_file, "burst").parse().unwrap();
        let admin_addr: SocketAddr = wait_listen_addr(&listen_file, "admin").parse().unwrap();
        let tot_addr: SocketAddr = wait_listen_addr(&listen_file, "totapi").parse().unwrap();

        let mut holds = Vec::new();
        for _ in 0..2 {
            holds.push(thread::spawn(move || plain_get(edge_addr, "/hold")));
        }
        thread::sleep(Duration::from_millis(30));
        let mut bursts = Vec::new();
        for _ in 0..30 {
            bursts.push(thread::spawn(move || plain_get(edge_addr, "/burst")));
        }
        for burst in bursts {
            assert_eq!(burst.join().unwrap().0, 200);
        }
        for hold in holds {
            assert_eq!(hold.join().unwrap().0, 200);
        }
        for _ in 0..10 {
            assert_eq!(plain_get(tot_addr, "/count").0, 200);
        }

        let metrics_deadline = Instant::now() + Duration::from_secs(5);
        let (compactions, retained_turns) = loop {
            let (status, body) = plain_get(admin_addr, "/metrics");
            assert_eq!(status, 200);
            let vals = metric_values(&body);
            let compactions = vals
                .get("tts_box_wal_compactions_total")
                .copied()
                .unwrap_or(0);
            let turns = vals.get("tts_box_wal_turns").copied().unwrap_or(u64::MAX);
            if compactions >= 3 && turns < 25 {
                break (compactions, turns);
            }
            assert!(
                Instant::now() < metrics_deadline,
                "compactions={compactions} wal_turns={turns} metrics={body}"
            );
            thread::sleep(Duration::from_millis(30));
        };
        assert!(compactions >= 3 && retained_turns < 25);

        let long = thread::spawn(move || plain_get(edge_addr, "/long"));
        let pending_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (_, health) = plain_get(admin_addr, "/healthz");
            if health.contains(r#""pendingWorkflows":1"#) {
                break;
            }
            assert!(
                Instant::now() < pending_deadline,
                "timed out waiting for pending long workflow: {health}"
            );
            thread::sleep(Duration::from_millis(10));
        }
        for _ in 0..6 {
            assert_eq!(plain_get(burst_addr, "/burst").0, 200);
        }
        let (_, health_before_kill) = plain_get(admin_addr, "/healthz");
        assert!(
            health_before_kill.contains(r#""pendingWorkflows":1"#),
            "long workflow finished before SIGKILL: {health_before_kill}"
        );
        let (count_before_status, count_before_body) = plain_get(tot_addr, "/count");
        assert_eq!(count_before_status, 200);
        assert!(
            count_before_body.contains(r#""count":38"#),
            "pre-kill count mismatch: {count_before_body}"
        );
        if let Some(mut child) = guard.0.take() {
            child.kill().expect("sigkill serve");
            let _ = child.wait();
        }
        let _ = long.join();

        let mf = manifest.to_str().unwrap();
        let db_arg = db.to_str().unwrap();
        let verify_before = Command::new(TTS_BOX)
            .args(["wal", "verify", "--json", mf, db_arg])
            .output()
            .expect("wal verify before compact");
        let verify_before_out = String::from_utf8_lossy(&verify_before.stdout);
        assert!(
            verify_before.status.success()
                && verify_before_out.contains(r#""ok":true"#)
                && verify_before_out.contains(r#""integrity":"ok"#),
            "wal verify before compact failed: {verify_before_out} {}",
            String::from_utf8_lossy(&verify_before.stderr)
        );

        let compact = Command::new(TTS_BOX)
            .args(["wal", "compact", "--keep-snapshots=1", mf, db_arg])
            .output()
            .expect("wal compact");
        assert!(
            compact.status.success(),
            "wal compact failed: {} {}",
            String::from_utf8_lossy(&compact.stdout),
            String::from_utf8_lossy(&compact.stderr)
        );
        let verify_after = Command::new(TTS_BOX)
            .args(["wal", "verify", "--json", mf, db_arg])
            .output()
            .expect("wal verify after compact");
        let verify_after_out = String::from_utf8_lossy(&verify_after.stdout);
        assert!(
            verify_after.status.success()
                && verify_after_out.contains(r#""ok":true"#)
                && verify_after_out.contains(r#""integrity":"ok"#),
            "wal verify after compact failed: {verify_after_out} {}",
            String::from_utf8_lossy(&verify_after.stderr)
        );

        let listen_file2 = tmp.0.join("listen2.json");
        let mut guard2 = ChildGuard(Some(spawn_serve(&listen_file2)));
        let admin_addr2: SocketAddr = wait_listen_addr(&listen_file2, "admin").parse().unwrap();
        let tot_addr2: SocketAddr = wait_listen_addr(&listen_file2, "totapi").parse().unwrap();
        let recovered_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (count_status, count_body) = plain_get(tot_addr2, "/count");
            let (_, health) = plain_get(admin_addr2, "/healthz");
            if count_status == 200
                && count_body.contains(r#""count":39"#)
                && health.contains(r#""pendingWorkflows":0"#)
            {
                break;
            }
            assert!(
                Instant::now() < recovered_deadline,
                "recovery mismatch: count={count_body} health={health}"
            );
            thread::sleep(Duration::from_millis(30));
        }
        if let Some(mut child) = guard2.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    #[test]
    fn wal_group_commit_concurrent_kv_sigkill_recovery_and_c1_promptness() {
        let tmp = TempDir::new("wal-group-commit");
        fs::write(
            tmp.0.join("kv_edge.ts"),
            r#"
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
type KvAns =
  | { readonly ok: { readonly value?: string | null; readonly existed?: boolean } }
  | { readonly error: string };
type TimerAns = { readonly ok: true } | { readonly error: string };
interface Caps {
  kv(req:
    | { readonly store: string; readonly op: "get"; readonly key: string }
    | { readonly store: string; readonly op: "put"; readonly key: string; readonly value: string }
  ): Promise<KvAns>;
  timer(afterMs: number): Promise<TimerAns>;
}
export const start: number = 0;
export function invariant(s: number): boolean {
  return Number.isInteger(s) && s >= 0;
}
export async function handle(state: number, msg: HttpIn, caps: Caps) {
  if (msg.path === "/read") {
    const got = await caps.kv({ store: "main", op: "get", key: "recovery" });
    if ("error" in got) {
      return [state, { reply: { status: 500, json: { error: got.error } } }];
    }
    return [state, { reply: { status: 200, json: { value: got.ok.value ?? "" } } }];
  }
  if (msg.path === "/mark") {
    const fired = await caps.timer(250);
    if ("error" in fired) {
      return [state, { reply: { status: 500, json: { error: fired.error } } }];
    }
  }
  const n = state + 1;
  let key = "k" + JSON.stringify(n);
  if (msg.path === "/mark") {
    key = "recovery";
  }
  const stored = await caps.kv({ store: "main", op: "put", key, value: JSON.stringify(n) });
  if ("error" in stored) {
    return [state, { reply: { status: 500, json: { error: stored.error } } }];
  }
  const got = await caps.kv({ store: "main", op: "get", key });
  if ("error" in got) {
    return [state, { reply: { status: 500, json: { error: got.error } } }];
  }
  return [n, { reply: { status: 200, json: { n, value: got.ok.value ?? "" } } }];
}
"#,
        )
        .expect("write actor");
        let manifest = tmp.0.join("manifest.json");
        let db = tmp.0.join("group.db");
        fs::write(
            &manifest,
            r#"{
  "kv": [{ "name": "main", "maxKeys": 1000, "maxValueBytes": 1024, "maxTotalBytes": 1048576 }],
  "processes": [{ "name": "edge", "program": "kv_edge.ts", "kv": ["main"], "timer": true }],
  "listen": [
    { "name": "http", "bind": "127.0.0.1:0", "mode": "http", "to": "edge" },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ],
  "limits": { "deadline": 5000, "waiting": 64, "snapshotEvery": 20, "compactEvery": 100 }
}"#,
        )
        .expect("write manifest");
        let spawn_serve = |listen_file: &Path| -> Child {
            Command::new(TTS_BOX)
                .args([
                    "serve",
                    &format!("--db={}", db.display()),
                    manifest.to_str().unwrap(),
                ])
                .env("TTS_BOX_LISTEN_FILE", listen_file)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn tts-box serve")
        };
        let listen_file = tmp.0.join("listen.json");
        let mut guard = ChildGuard(Some(spawn_serve(&listen_file)));
        let edge_addr: SocketAddr = wait_listen_addr(&listen_file, "http").parse().unwrap();
        let admin_addr: SocketAddr = wait_listen_addr(&listen_file, "admin").parse().unwrap();

        let seq_start = Instant::now();
        for _ in 0..10 {
            let (status, body) = plain_get(edge_addr, "/write");
            assert_eq!(status, 200, "sequential write failed: {body}");
            assert!(body.contains(r#""value""#), "bad sequential body: {body}");
        }
        assert!(
            seq_start.elapsed() < Duration::from_secs(5),
            "c=1 sequential requests stalled: {:?}",
            seq_start.elapsed()
        );

        let mut workers = Vec::new();
        for _ in 0..8 {
            workers.push(thread::spawn(move || {
                for _ in 0..8 {
                    let (status, body) = plain_get(edge_addr, "/write");
                    assert_eq!(status, 200, "concurrent write failed: {body}");
                    assert!(body.contains(r#""value""#), "bad concurrent body: {body}");
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }

        let before = {
            let (status, body) = plain_get(admin_addr, "/metrics");
            assert_eq!(status, 200);
            metric_values(&body)
                .get("tts_box_wal_turns")
                .copied()
                .unwrap_or(0)
        };
        let marker = thread::spawn(move || plain_get(edge_addr, "/mark"));
        let committed_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (status, body) = plain_get(admin_addr, "/metrics");
            assert_eq!(status, 200);
            let turns = metric_values(&body)
                .get("tts_box_wal_turns")
                .copied()
                .unwrap_or(0);
            if turns > before {
                break;
            }
            assert!(
                Instant::now() < committed_deadline,
                "mark turn was not committed"
            );
            thread::sleep(Duration::from_millis(10));
        }
        if let Some(mut child) = guard.0.take() {
            child.kill().expect("SIGKILL host");
            child.wait().expect("wait killed host");
        }
        let _ = marker.join();

        let listen_file2 = tmp.0.join("listen2.json");
        let mut guard2 = ChildGuard(Some(spawn_serve(&listen_file2)));
        let edge_addr2: SocketAddr = wait_listen_addr(&listen_file2, "http").parse().unwrap();
        thread::sleep(Duration::from_millis(600));
        let (status, body) = plain_get(edge_addr2, "/read");
        assert_eq!(status, 200, "recovery read failed: {body}");
        assert!(
            body.contains("\"value\":\"") && !body.ends_with("\"\"}"),
            "recovered timer workflow did not reach KV: {body}"
        );
        if let Some(mut child) = guard2.0.take() {
            child.kill().expect("stop recovered host");
            child.wait().expect("wait recovered host");
        }

        let verify = Command::new(TTS_BOX)
            .args([
                "wal",
                "verify",
                "--json",
                manifest.to_str().unwrap(),
                db.to_str().unwrap(),
            ])
            .output()
            .expect("wal verify");
        let out = String::from_utf8_lossy(&verify.stdout);
        assert!(
            verify.status.success() && out.contains(r#""integrity":"ok""#),
            "wal verify failed: {out} {}",
            String::from_utf8_lossy(&verify.stderr)
        );
        let status = Command::new(TTS_BOX)
            .args(["wal", "status", db.to_str().unwrap()])
            .output()
            .expect("wal status");
        let status_out = String::from_utf8_lossy(&status.stdout);
        assert!(
            status.status.success() && status_out.contains(r#""pendingWorkflows":0"#),
            "bad wal status: {status_out} {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }
}
