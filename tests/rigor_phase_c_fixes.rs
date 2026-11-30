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
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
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
}
