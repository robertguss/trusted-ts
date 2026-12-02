#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-p0-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&p, content).expect("write file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct KillGuard(Option<Child>);

impl KillGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }
}

impl Drop for KillGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct HostSession {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl HostSession {
    fn start(cmd: &mut Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn tts-box host");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().expect("host stdout"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send_raw(&mut self, line: &str) {
        let w = self.stdin.as_mut().expect("host stdin open");
        writeln!(w, "{line}").expect("write host stdin");
        w.flush().expect("flush host stdin");
    }

    fn read_reply(&mut self) -> String {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read host stdout");
        assert!(n > 0, "host closed stdout unexpectedly");
        line
    }

    fn ask(&mut self, id: u64, to: &str, msg_json: &str) -> String {
        self.send_raw(&format!(
            r#"{{"id":{id},"op":"send","to":"{to}","msg":{msg_json}}}"#
        ));
        self.read_reply()
    }

    fn close_stdin(&mut self) {
        self.stdin.take();
        let status = self.child.wait().expect("wait host exit");
        assert!(status.success(), "host exited with {status}");
    }
}

impl Drop for HostSession {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_serve(manifest: &Path, listen_file: &Path, keys: &[&str]) -> (KillGuard, Vec<SocketAddr>) {
    let child = Command::new(TTS_BOX)
        .args(["serve", manifest.to_str().expect("manifest utf8")])
        .env("TTS_BOX_LISTEN_FILE", listen_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts-box serve");
    let guard = KillGuard::new(child);
    let addrs = wait_listen_addrs(listen_file, keys);
    (guard, addrs)
}

fn wait_listen_addrs(path: &Path, keys: &[&str]) -> Vec<SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path)
            && raw.ends_with('\n')
        {
            let parsed: Option<Vec<SocketAddr>> = keys
                .iter()
                .map(|k| {
                    let needle = format!(r#""{k}":""#);
                    let rest = raw.split_once(&needle)?.1;
                    let s = &rest[..rest.find('"')?];
                    s.parse::<SocketAddr>().ok()
                })
                .collect();
            if let Some(addrs) = parsed {
                return addrs;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for listener file {}", path.display());
}

#[derive(Debug)]
struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body_str(&self) -> &str {
        std::str::from_utf8(&self.body).expect("utf8 response body")
    }
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line).expect("read chunk size");
        if n == 0 {
            break;
        }
        let hex = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .expect("chunk hex");
        let sz = usize::from_str_radix(hex.trim(), 16).expect("valid chunk hex");
        if sz == 0 {
            loop {
                let mut tr = String::new();
                if reader.read_line(&mut tr).unwrap_or(0) == 0 {
                    break;
                }
                if tr == "\r\n" || tr == "\n" {
                    break;
                }
            }
            break;
        }
        let mut chunk = vec![0u8; sz + 2];
        reader.read_exact(&mut chunk).expect("read chunk bytes");
        out.extend_from_slice(&chunk[..sz]);
    }
    out
}

fn read_http_message<R: BufRead>(reader: &mut R) -> Option<HttpResp> {
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).ok()? == 0 {
        return None;
    }
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    let mut cl: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read header line");
        assert!(n > 0, "unexpected EOF inside headers");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let (k, v) = trimmed.split_once(':').expect("header colon");
        let k = k.to_ascii_lowercase();
        let v = v.trim_matches([' ', '\t']).to_string();
        if k == "content-length" {
            cl = Some(v.parse().expect("content-length"));
        } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
        headers.push((k, v));
    }
    let body = if (100..200).contains(&status) || status == 204 || status == 304 {
        Vec::new()
    } else if chunked {
        read_chunked_body(reader)
    } else if let Some(len) = cl {
        let mut b = vec![0u8; len];
        reader.read_exact(&mut b).expect("read fixed body");
        b
    } else {
        let mut b = Vec::new();
        reader.read_to_end(&mut b).expect("read EOF body");
        b
    };
    Some(HttpResp {
        status,
        headers,
        body,
    })
}

fn http_oneshot(addr: SocketAddr, wire: &[u8]) -> HttpResp {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");
    stream.write_all(wire).expect("write wire");
    stream.flush().expect("flush wire");
    let mut reader = BufReader::new(stream);
    read_http_message(&mut reader).expect("http response")
}

fn read_until_double_crlf(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut b).expect("read mock server request");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&b[..n]);
    }
    buf
}

fn parse_req_path(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    s.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string()
}

fn metric_value(metrics_body: &str, name: &str) -> f64 {
    metrics_body
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix(name)?;
            if !rest.starts_with(' ') && !rest.starts_with('{') {
                return None;
            }
            line.split_whitespace().nth(1)?.parse::<f64>().ok()
        })
        .unwrap_or(0.0)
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

fn tls_oneshot(addr: SocketAddr, cfg: &Arc<rustls::ClientConfig>, wire: &[u8]) -> HttpResp {
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect tls tcp");
    tcp.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set tls read timeout");
    tcp.set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set tls write timeout");
    let name = ServerName::try_from("localhost").expect("server name");
    let conn = rustls::ClientConnection::new(Arc::clone(cfg), name).expect("tls conn");
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(wire).expect("write tls wire");
    tls.flush().expect("flush tls wire");
    let mut reader = BufReader::new(tls);
    read_http_message(&mut reader).expect("read tls response")
}

fn generate_self_signed_pem(cert_path: &Path, key_path: &Path, cn: &str) {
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
}

#[test]
fn p0_two_binaries_and_inprocess_runtime_without_child_tts() {
    let box_bin = Path::new(TTS_BOX);
    let tts_bin = Path::new(TTS);
    assert!(tts_bin.exists(), "tts binary must exist");
    assert!(box_bin.exists(), "tts-box binary must exist");
    let bin_dir = box_bin.parent().expect("bin dir");
    for removed in ["tts-dx", "tts-studio"] {
        assert!(
            !bin_dir.join(removed).exists(),
            "{removed} standalone binary must not be built"
        );
    }

    let help = Command::new(TTS_BOX).arg("--help").output().expect("help");
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    for cmd in ["sync", "shadow", "bisect", "repro", "studio"] {
        assert!(help_txt.contains(cmd), "missing `{cmd}` in help");
    }
    let studio_help = Command::new(TTS_BOX)
        .args(["studio", "--help"])
        .output()
        .expect("studio help");
    assert!(studio_help.status.success());

    let dir = TempDir::new("inproc");
    dir.write(
        "spinner.ts",
        r#"export const start = 0;
export function handle(state: number, msg: { from: "caller"; msg: string }): [number, { reply: number }] {
  if (msg.msg === "spin") {
    let n = 0;
    while (n >= 0) {
      n = (n + 1) | 0;
    }
    return [state, { reply: n }];
  }
  return [state + 1, { reply: state + 1 }];
}
"#,
    );
    dir.write(
        "neighbor.ts",
        r#"export const start = 0;
export function handle(state: number, msg: { from: "caller"; msg: string }): [number, { reply: number }] {
  return [state + 1, { reply: state + 1 }];
}
"#,
    );
    let mf = dir.write(
        "manifest.json",
        r#"{
  "processes": [
    { "name": "spinner", "program": "spinner.ts" },
    { "name": "neighbor", "program": "neighbor.ts" }
  ],
  "flags": ["--fuel=17", "--poll-lines=1"],
  "limits": { "deadline": 1500, "waiting": 8 }
}"#,
    );
    let db = dir.0.join("host.db");

    let mut warm = HostSession::start(Command::new(TTS_BOX).args([
        "host",
        &format!("--db={}", db.display()),
        mf.to_str().expect("mf"),
    ]));
    let r0 = warm.ask(1, "neighbor", r#""ping""#);
    assert!(r0.contains(r#""reply":1"#), "{r0}");
    warm.close_stdin();

    let mut host =
        HostSession::start(Command::new(TTS_BOX).args(["host", mf.to_str().expect("mf")]));

    #[cfg(target_os = "linux")]
    {
        let pid = host.child.id();
        let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
            .expect("read proc children");
        assert!(
            children.trim().is_empty(),
            "tts-box host must embed engine in-process without child processes, found: {children}"
        );
    }

    host.send_raw(r#"{"id":1,"op":"send","to":"spinner","msg":"spin"}"#);
    for id in 2..=6u64 {
        host.send_raw(&format!(
            r#"{{"id":{id},"op":"send","to":"neighbor","msg":"ping"}}"#
        ));
    }

    let t0 = Instant::now();
    for expected in 1..=5usize {
        let line = host.read_reply();
        assert!(
            !line.contains(r#""id":1,"#),
            "infinite spinner should stay yielding under --fuel=17: {line}"
        );
        assert!(
            line.contains(&format!(r#""reply":{expected}"#)),
            "unexpected neighbor reply: {line}"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(800),
            "neighbor reply arrived too slowly (starvation!): {line}"
        );
    }

    #[cfg(target_os = "linux")]
    {
        let pid = host.child.id();
        let status = fs::read_to_string(format!("/proc/{pid}/status")).expect("proc status");
        let hwm_kb: usize = status
            .lines()
            .find_map(|l| l.strip_prefix("VmHWM:"))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .expect("VmHWM kB");
        assert!(
            hwm_kb < 32 * 1024,
            "in-process tts-box VmHWM {hwm_kb} KiB exceeded 32 MiB"
        );
    }

    drop(host);

    let sync = Command::new(TTS_BOX)
        .args(["sync", mf.to_str().expect("mf")])
        .output()
        .expect("tts-box sync");
    assert!(
        sync.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    assert!(dir.0.join(".tts/caps.ts").is_file());

    let shadow = Command::new(TTS_BOX)
        .args([
            "shadow",
            "--process=neighbor",
            "--json",
            mf.to_str().expect("mf"),
            db.to_str().expect("db"),
        ])
        .output()
        .expect("tts-box shadow");
    assert!(
        shadow.status.success(),
        "shadow failed: {}",
        String::from_utf8_lossy(&shadow.stderr)
    );

    let bisect = Command::new(TTS_BOX)
        .args([
            "bisect",
            "--process=neighbor",
            "--effect=reply",
            "--json",
            mf.to_str().expect("mf"),
            db.to_str().expect("db"),
        ])
        .output()
        .expect("tts-box bisect");
    assert!(
        bisect.status.success(),
        "bisect failed: {}",
        String::from_utf8_lossy(&bisect.stderr)
    );

    let repro_out = dir.0.join("repro.test.ts");
    let repro = Command::new(TTS_BOX)
        .args([
            "repro",
            "--seq=1",
            &format!("--out={}", repro_out.display()),
            mf.to_str().expect("mf"),
            db.to_str().expect("db"),
        ])
        .output()
        .expect("tts-box repro");
    assert!(
        repro.status.success(),
        "repro failed: {}",
        String::from_utf8_lossy(&repro.stderr)
    );
    assert!(repro_out.is_file());
}

fn spawn_outbound_client_host(
    dir: &TempDir,
    origin_url: &str,
    extra_origin_fields: &str,
    listen_file: Option<&Path>,
) -> (HostSession, Option<SocketAddr>) {
    dir.write(
        "client.ts",
        r#"type HttpRes = { status: number; headers: [string, string][]; body: string };
type In =
  | { from: "caller"; msg: string }
  | { from: "http"; tag: number; ok: HttpRes }
  | { from: "http"; tag: number; error: string };
export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.from === "caller") {
    return [state + 1, { http: { origin: "srv", method: "GET", path: msg.msg, tag: state } }];
  }
  return [state, { reply: msg }];
}
"#,
    );
    let admin_block = if listen_file.is_some() {
        r#","listen":[{"name":"adm","bind":"127.0.0.1:0","mode":"admin"}]"#
    } else {
        ""
    };
    let comma_extra = if extra_origin_fields.is_empty() {
        String::new()
    } else {
        format!(",{extra_origin_fields}")
    };
    let mf = dir.write(
        "manifest.json",
        &format!(
            r#"{{
  "processes": [{{ "name": "client", "program": "client.ts", "http": ["srv"] }}],
  "http": [{{ "name": "srv", "origin": "{origin_url}", "allowPrivate": true{comma_extra} }}]{admin_block},
  "limits": {{ "deadline": 3000, "waiting": 8 }}
}}"#
        ),
    );
    let mut cmd = Command::new(TTS_BOX);
    cmd.args(["host", mf.to_str().expect("mf")]);
    if let Some(lf) = listen_file {
        cmd.env("TTS_BOX_LISTEN_FILE", lf);
    }
    let host = HostSession::start(&mut cmd);
    let admin = listen_file.map(|lf| wait_listen_addrs(lf, &["adm"])[0]);
    (host, admin)
}

#[test]
fn p0_outbound_http_1xx_early_hints_pool_reuse_and_101_refusal() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let srv = thread::spawn(move || {
        let (mut s1, _) = listener.accept().expect("accept 1");
        accepts_srv.fetch_add(1, Ordering::Relaxed);
        s1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        let r1 = read_until_double_crlf(&mut s1);
        assert_eq!(parse_req_path(&r1), "/hints");
        s1.write_all(
            b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: keep-alive\r\n\r\nhint-body",
        )
        .unwrap();
        s1.flush().unwrap();

        let r2 = read_until_double_crlf(&mut s1);
        assert_eq!(parse_req_path(&r2), "/second");
        s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecond")
            .unwrap();
        s1.flush().unwrap();
        drop(s1);

        let (mut s2, _) = listener.accept().expect("accept 2");
        accepts_srv.fetch_add(1, Ordering::Relaxed);
        let r3 = read_until_double_crlf(&mut s2);
        assert_eq!(parse_req_path(&r3), "/upgrade");
        s2.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .unwrap();
        s2.flush().unwrap();
        drop(s2);

        let (mut s3, _) = listener.accept().expect("accept 3");
        accepts_srv.fetch_add(1, Ordering::Relaxed);
        let r4 = read_until_double_crlf(&mut s3);
        assert_eq!(parse_req_path(&r4), "/nine-1xx");
        for _ in 0..9 {
            let _ = s3.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        let _ = s3.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let _ = s3.flush();
    });

    let dir = TempDir::new("out-1xx");
    let lf = dir.0.join("listen.json");
    let (mut host, admin) = spawn_outbound_client_host(
        &dir,
        &format!("http://127.0.0.1:{port}"),
        r#""keepAlive":{"idleTimeoutMs":5000,"maxIdle":4}"#,
        Some(&lf),
    );

    let r1 = host.ask(1, "client", r#""/hints""#);
    assert!(
        r1.contains(r#""status":200"#) && r1.contains(r#""body":"hint-body""#),
        "{r1}"
    );
    let r2 = host.ask(2, "client", r#""/second""#);
    assert!(
        r2.contains(r#""status":200"#) && r2.contains(r#""body":"second""#),
        "{r2}"
    );

    let m = http_oneshot(
        admin.unwrap(),
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        metric_value(m.body_str(), "tts_box_http_outbound_pool_reuses_total") >= 1.0,
        "expected outbound pool reuse across 103+200 response:\n{}",
        m.body_str()
    );

    let r3 = host.ask(3, "client", r#""/upgrade""#);
    assert!(r3.contains(r#""error":"network_error""#), "{r3}");

    let r4 = host.ask(4, "client", r#""/nine-1xx""#);
    assert!(r4.contains(r#""error":"network_error""#), "{r4}");

    srv.join().expect("mock server");
    assert_eq!(accepts.load(Ordering::Relaxed), 3);
    host.close_stdin();
}

#[test]
fn p0_outbound_http_smuggling_and_plus_sign_framing_refused() {
    let cases: [(&str, &[u8]); 5] = [
        (
            "/te-cl",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n4\r\nbody\r\n0\r\n\r\n",
        ),
        (
            "/te-gzip",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 4\r\n\r\nbody",
        ),
        (
            "/plus-status",
            b"HTTP/1.1 +200 OK\r\nContent-Length: 2\r\n\r\nok",
        ),
        (
            "/plus-cl",
            b"HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\nbody",
        ),
        (
            "/plus-chunk",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+4\r\nbody\r\n0\r\n\r\n",
        ),
    ];

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind smuggling mock");
    let port = listener.local_addr().unwrap().port();
    let srv = thread::spawn(move || {
        for (idx, (_, wire)) in cases.iter().enumerate() {
            let (mut s, _) = listener.accept().expect("accept");
            let req = read_until_double_crlf(&mut s);
            let path = parse_req_path(&req);
            assert_eq!(path, cases[idx].0);
            let _ = s.write_all(wire);
            let _ = s.flush();
        }
    });

    let dir = TempDir::new("out-smuggle");
    let (mut host, _) =
        spawn_outbound_client_host(&dir, &format!("http://127.0.0.1:{port}"), "", None);
    for (idx, (path, _)) in cases.iter().enumerate() {
        let reply = host.ask((idx + 1) as u64, "client", &format!("\"{path}\""));
        assert!(
            reply.contains(r#""error":"network_error""#),
            "path {path} was not refused: {reply}"
        );
    }
    srv.join().expect("smuggling mock");
    host.close_stdin();
}

#[test]
fn p0_outbound_http_slowloris_per_syscall_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind slowloris");
    let port = listener.local_addr().unwrap().port();
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept slowloris");
        let _ = read_until_double_crlf(&mut s);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\n");
        let _ = s.flush();
        for i in 0..15 {
            thread::sleep(Duration::from_millis(60));
            if s.write_all(format!("X-Trickle-{i}: a\r\n").as_bytes())
                .is_err()
                || s.flush().is_err()
            {
                return;
            }
        }
        let _ = s.write_all(b"Content-Length: 2\r\n\r\nok");
        let _ = s.flush();
    });

    let dir = TempDir::new("slowloris");
    let (mut host, _) = spawn_outbound_client_host(
        &dir,
        &format!("http://127.0.0.1:{port}"),
        r#""timeoutMs":250"#,
        None,
    );

    let t0 = Instant::now();
    let reply = host.ask(1, "client", r#""/slow""#);
    let elapsed = t0.elapsed();
    assert!(
        reply.contains(r#""error":"timeout""#),
        "expected slowloris timeout, got: {reply}"
    );
    assert!(
        elapsed < Duration::from_millis(900),
        "slowloris took {elapsed:?} instead of respecting 250ms cumulative deadline"
    );

    host.close_stdin();
    srv.join().expect("slowloris server");
}

#[test]
fn p0_inbound_tls_503_handshake_and_uncounted_flood_cap() {
    let dir = TempDir::new("tls-503");
    let cert = dir.0.join("srv.crt");
    let key = dir.0.join("srv.key");
    generate_self_signed_pem(&cert, &key, "localhost");

    dir.write(
        "echo.ts",
        r#"export const start = 0;
export function handle(state: number, _msg: { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string }) {
  return [state + 1, { reply: { status: 200, body: "ok:" + (state + 1) } }];
}
"#,
    );
    let mf = dir.write(
        "manifest.json",
        &format!(
            r#"{{
  "processes": [{{ "name": "echo", "program": "echo.ts" }}],
  "listen": [
    {{
      "name": "tls_edge",
      "bind": "127.0.0.1:0",
      "mode": "http",
      "to": "echo",
      "tls": {{ "cert": "{}", "key": "{}" }}
    }},
    {{ "name": "adm", "bind": "127.0.0.1:0", "mode": "admin" }}
  ],
  "limits": {{ "deadline": 3000, "waiting": 2 }}
}}"#,
            cert.display(),
            key.display()
        ),
    );
    let lf = dir.0.join("listen.json");
    let (_guard, addrs) = spawn_serve(&mf, &lf, &["tls_edge", "adm"]);
    let (tls_addr, admin_addr) = (addrs[0], addrs[1]);
    let tls_cfg = test_tls_client_config();

    let metrics_before = http_oneshot(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let count_before = metric_value(metrics_before.body_str(), "tts_box_http_requests_total");

    let held1 = TcpStream::connect_timeout(&tls_addr, Duration::from_secs(5)).expect("hold 1");
    let held2 = TcpStream::connect_timeout(&tls_addr, Duration::from_secs(5)).expect("hold 2");
    thread::sleep(Duration::from_millis(60));

    let r503 = tls_oneshot(
        tls_addr,
        &tls_cfg,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(
        r503.status, 503,
        "expected TLS 503 under waiting saturation"
    );

    let flood: Vec<TcpStream> = (0..70)
        .filter_map(|_| TcpStream::connect_timeout(&tls_addr, Duration::from_secs(2)).ok())
        .collect();
    assert!(!flood.is_empty());
    drop(flood);

    let metrics_mid = http_oneshot(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let count_mid = metric_value(metrics_mid.body_str(), "tts_box_http_requests_total");
    assert_eq!(
        count_mid - count_before,
        1.0,
        "uncounted 503/flood connections inflated tts_box_http_requests_total"
    );

    drop((held1, held2));
    thread::sleep(Duration::from_millis(60));
    let r200 = tls_oneshot(
        tls_addr,
        &tls_cfg,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r200.status, 200);
    assert_eq!(r200.body_str(), "ok:1");
    let metrics_after = http_oneshot(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let count_after = metric_value(metrics_after.body_str(), "tts_box_http_requests_total");
    assert_eq!(count_after - count_mid, 2.0);
}

#[test]
fn p0_inbound_expect_100_continue_and_large_chunked_upload() {
    let dir = TempDir::new("expect-chunk");
    dir.write(
        "json_actor.ts",
        r#"export const start = 0;
type In = { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: { ok: number } };
export function handle(state: number, msg: In) {
  return [state + 1, { reply: { status: 200, body: "ok:" + msg.body.ok } }];
}
"#,
    );
    dir.write(
        "text_actor.ts",
        r#"export const start = 0;
type In = { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string };
export function handle(state: number, msg: In) {
  return [state + 1, { reply: { status: 200, body: "len:" + msg.body.length } }];
}
"#,
    );
    let mf = dir.write(
        "manifest.json",
        r#"{
  "processes": [
    { "name": "json_actor", "program": "json_actor.ts" },
    { "name": "text_actor", "program": "text_actor.ts" }
  ],
  "listen": [{
    "name": "api",
    "bind": "127.0.0.1:0",
    "mode": "http",
    "routes": [
      { "prefix": "/json", "to": "json_actor", "parse": "json" },
      { "prefix": "/text", "to": "text_actor", "parse": "text" }
    ]
  }],
  "limits": { "deadline": 5000, "waiting": 8, "maxLine": 16777216 }
}"#,
    );
    let lf = dir.0.join("listen.json");
    let (_guard, addrs) = spawn_serve(&mf, &lf, &["api"]);
    let api = addrs[0];

    {
        let mut s = TcpStream::connect_timeout(&api, Duration::from_secs(5)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let body = r#"{"ok":123}"#;
        let head = format!(
            "POST /json HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(head.as_bytes()).unwrap();
        s.flush().unwrap();

        let mut writer = s.try_clone().expect("clone tcp");
        let mut reader = BufReader::new(s);
        let interim = read_http_message(&mut reader).expect("100 Continue");
        assert_eq!(interim.status, 100);

        writer.write_all(body.as_bytes()).unwrap();
        writer.flush().unwrap();
        let final_resp = read_http_message(&mut reader).expect("final 200");
        assert_eq!(final_resp.status, 200);
        assert_eq!(final_resp.body_str(), "ok:123");
    }

    {
        let mut s = TcpStream::connect_timeout(&api, Duration::from_secs(5)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(
            b"POST /text HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let chunk_payload = vec![b'a'; 4096];
        let t0 = Instant::now();
        for _ in 0..2048 {
            s.write_all(b"1000\r\n").unwrap();
            s.write_all(&chunk_payload).unwrap();
            s.write_all(b"\r\n").unwrap();
        }
        s.write_all(b"0\r\n\r\n").unwrap();
        s.flush().unwrap();

        let mut reader = BufReader::new(s);
        let resp = read_http_message(&mut reader).expect("8 MiB chunked response");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body_str(), "len:8388608");
        assert!(
            t0.elapsed() < Duration::from_secs(4),
            "8 MiB chunked upload took {:?} (expected O(N) < 4s)",
            t0.elapsed()
        );
    }
}

struct KeepAliveClient {
    addr: SocketAddr,
    writer: Option<TcpStream>,
    reader: Option<BufReader<TcpStream>>,
}

impl KeepAliveClient {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            writer: None,
            reader: None,
        }
    }

    fn post_mcp(&mut self, sid: Option<&str>, body: &str) -> HttpResp {
        let mut wire = String::from(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Type: application/json\r\n",
        );
        if let Some(id) = sid {
            wire.push_str(&format!("Mcp-Session-Id: {id}\r\n"));
        }
        wire.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));

        for _ in 0..2 {
            if self.writer.is_none() {
                let tcp = TcpStream::connect_timeout(&self.addr, Duration::from_secs(5))
                    .expect("connect mcp");
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let rd = tcp.try_clone().expect("clone mcp tcp");
                self.writer = Some(tcp);
                self.reader = Some(BufReader::new(rd));
            }
            let wr = self.writer.as_mut().unwrap();
            if wr.write_all(wire.as_bytes()).is_ok()
                && wr.flush().is_ok()
                && let Some(resp) = read_http_message(self.reader.as_mut().unwrap())
            {
                if resp
                    .header("connection")
                    .is_some_and(|c| c.eq_ignore_ascii_case("close"))
                {
                    self.writer = None;
                    self.reader = None;
                }
                return resp;
            }
            self.writer = None;
            self.reader = None;
        }
        panic!("failed to exchange MCP keep-alive request");
    }
}

#[test]
fn p0_mcp_mru_session_preservation_under_initialize_burst() {
    let dir = TempDir::new("mcp-mru");
    dir.write(
        "tool.ts",
        r#"export const start = 0;
export function handle(state: number, _msg: { from: "caller"; msg: { x: number } }) {
  return [state + 1, { reply: state + 1 }];
}
"#,
    );
    let mf = dir.write(
        "manifest.json",
        r#"{
  "processes": [{ "name": "tool", "program": "tool.ts" }],
  "listen": [{
    "name": "mcp",
    "bind": "127.0.0.1:0",
    "mode": "mcp",
    "path": "/mcp",
    "allowedOrigins": ["http://localhost"]
  }],
  "limits": { "deadline": 3000, "waiting": 64 }
}"#,
    );
    let lf = dir.0.join("listen.json");
    let (_guard, addrs) = spawn_serve(&mf, &lf, &["mcp"]);
    let mut client = KeepAliveClient::new(addrs[0]);

    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"p0","version":"1"}}}"#;
    let init_a = client.post_mcp(None, init_body);
    assert_eq!(init_a.status, 200);
    let sid_a = init_a
        .header("mcp-session-id")
        .expect("sid_a header")
        .to_string();

    let init_idle = client.post_mcp(None, init_body);
    assert_eq!(init_idle.status, 200);
    let sid_idle = init_idle
        .header("mcp-session-id")
        .expect("sid_idle header")
        .to_string();

    let ping_body = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
    for i in 1..=300usize {
        let r = client.post_mcp(None, init_body);
        assert_eq!(r.status, 200);
        if i % 100 == 0 {
            let keep = client.post_mcp(Some(&sid_a), ping_body);
            assert_eq!(keep.status, 200, "sid_a lost early at iteration {i}");
        }
    }

    let check_a = client.post_mcp(Some(&sid_a), ping_body);
    assert_eq!(check_a.status, 200, "active MRU session was evicted");
    let check_idle = client.post_mcp(Some(&sid_idle), ping_body);
    assert_eq!(check_idle.status, 404, "idle session should be evicted");
}

#[cfg(target_os = "linux")]
#[test]
fn p0_stream_box_validation_and_sse_buffer_cap() {
    let dir = TempDir::new("stream-cap");
    let box_src = dir.0.join("box-src");
    let box_inst = dir.0.join("box-inst");
    let stage = dir.0.join("pkg-stage");
    fs::create_dir_all(&box_src).unwrap();
    fs::create_dir_all(&stage).unwrap();
    fs::write(
        stage.join("package.json"),
        r#"{"name":"p0stream","version":"1.0.0","main":"index.js"}"#,
    )
    .unwrap();
    fs::write(stage.join("index.js"), "exports.ok = 1;\n").unwrap();
    let _tgz_name = "p0stream-1.0.0.tgz";
    let tgz = box_src.join(_tgz_name);
    let tar = Command::new("tar")
        .args([
            "-czf",
            tgz.to_str().unwrap(),
            "-C",
            stage.to_str().unwrap(),
            ".",
        ])
        .status()
        .expect("tar");
    assert!(tar.success());

    let adapter = dir.write(
        "adapter.mjs",
        r#"export function ping() { return "pong"; }
export async function* badExtraKeyGen() {
  yield { event: "ok", data: "first" };
  yield { data: "bad", extra: 1 };
}
export async function* badCtrlEventGen() {
  yield { event: "bad\r\ninject", data: "x" };
}
export async function hugeUndelimitedSse() {
  const enc = new TextEncoder();
  const body = new ReadableStream({
    start(ctrl) {
      for (let i = 0; i < 16; i++) {
        ctrl.enqueue(enc.encode("x".repeat(70000)));
      }
      ctrl.close();
    },
  });
  return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
}
export async function* holdStream() {
  yield { data: "held" };
  await new Promise((r) => setTimeout(r, 600));
}
"#,
    );

    let add = Command::new(TTS_BOX)
        .args([
            "add",
            box_src.to_str().unwrap(),
            &format!("file:{_tgz_name}"),
            &format!("--adapter={}", adapter.display()),
        ])
        .output()
        .expect("tts-box add");
    assert!(
        add.status.success(),
        "{}",
        String::from_utf8_lossy(&add.stderr)
    );
    let stamp = String::from_utf8_lossy(&add.stdout).trim().to_string();

    let inst = Command::new(TTS_BOX)
        .args([
            "install",
            box_src.to_str().unwrap(),
            box_inst.to_str().unwrap(),
        ])
        .output()
        .expect("tts-box install");
    assert!(inst.status.success());

    dir.write(
        "actor.ts",
        r#"export interface State { readonly n: number; }
export const start: State = { n: 0 };
type Msg =
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string }
  | { readonly from: "box"; readonly tag: string; readonly ok?: string; readonly error?: string };
export function handle(state: State, msg: Msg): [State, unknown] {
  if (msg.from === "box") {
    if (msg.ok !== undefined) return [state, { reply: { status: 200, body: msg.ok } }];
    return [state, { reply: { status: 502, body: msg.error ?? "err" } }];
  }
  const next: State = { n: state.n + 1 };
  if (msg.path === "/ping") return [next, { ask: { box: "s", fn: "ping", args: [], tag: "p" } }];
  if (msg.path === "/bad-extra") return [next, { reply: { status: 200, streamBox: { box: "s", fn: "badExtraKeyGen", args: [] } } }];
  if (msg.path === "/bad-ctrl") return [next, { reply: { status: 200, streamBox: { box: "s", fn: "badCtrlEventGen", args: [] } } }];
  if (msg.path === "/huge-sse") return [next, { reply: { status: 200, streamBox: { box: "s", fn: "hugeUndelimitedSse", args: [] } } }];
  if (msg.path === "/hold") return [next, { reply: { status: 200, streamBox: { box: "s", fn: "holdStream", args: [] } } }];
  return [next, { reply: { status: 404, body: "nope" } }];
}
"#,
    );
    let mf = dir.write(
        "manifest.json",
        &format!(
            r#"{{
  "processes": [{{ "name": "a", "program": "actor.ts", "boxes": ["s"] }}],
  "boxes": [{{ "name": "s", "folder": "{}", "lockfile": "{stamp}", "grant": {{"read":[],"write":[],"env":[],"net":false}} }}],
  "listen": [
    {{ "name": "api", "bind": "127.0.0.1:0", "mode": "http", "to": "a" }},
    {{ "name": "api2", "bind": "127.0.0.1:0", "mode": "http", "to": "a" }},
    {{ "name": "adm", "bind": "127.0.0.1:0", "mode": "admin" }}
  ],
  "limits": {{ "deadline": 6000, "waiting": 2, "addressSpace": 2147483648 }}
}}"#,
            box_inst.display()
        ),
    );
    let lf = dir.0.join("listen.json");
    let (_guard, addrs) = spawn_serve(&mf, &lf, &["api", "api2", "adm"]);
    let (api, api2, adm) = (addrs[0], addrs[1], addrs[2]);

    let r_extra = http_oneshot(
        api,
        b"GET /bad-extra HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_extra.status, 200);
    assert_eq!(r_extra.body_str(), "event: ok\ndata: first\n\n");

    let r_ctrl = http_oneshot(
        api,
        b"GET /bad-ctrl HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_ctrl.status, 200);
    assert_eq!(r_ctrl.body_str(), "");

    let r_huge = http_oneshot(
        api,
        b"GET /huge-sse HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_huge.status, 200);
    assert_eq!(r_huge.body_str(), "");

    let mut s1 = TcpStream::connect_timeout(&api, Duration::from_secs(5)).unwrap();
    let mut s2 = TcpStream::connect_timeout(&api, Duration::from_secs(5)).unwrap();
    for s in [&mut s1, &mut s2] {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        while r.read_line(&mut line).unwrap_or(0) > 0 && !line.contains("data: held") {
            line.clear();
        }
    }
    let busy = http_oneshot(
        api2,
        b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(busy.status, 502);
    assert_eq!(busy.body_str(), "box_busy");
    drop((s1, s2));

    let dl = Instant::now() + Duration::from_secs(3);
    loop {
        let ping = http_oneshot(
            api,
            b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        if ping.status == 200 {
            assert_eq!(ping.body_str(), "pong");
            let m = http_oneshot(
                adm,
                b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let parsed: HashMap<&str, f64> = m
                .body_str()
                .lines()
                .filter_map(|l| {
                    let mut p = l.split_whitespace();
                    Some((p.next()?, p.next()?.parse().ok()?))
                })
                .collect();
            assert_eq!(parsed.get("tts_box_sse_streams_active"), Some(&0.0));
            break;
        }
        assert!(
            Instant::now() < dl,
            "timed out waiting for box streams to finish: {}",
            ping.status
        );
        thread::sleep(Duration::from_millis(40));
    }
}
