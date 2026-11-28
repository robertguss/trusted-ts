//! Integration tests for Slice 22 (v0.22.0, PR 22.2) — Box Contract v22:
//! - Multi-dependency boxes (`1..=64` with `adapter.mjs`, exact-1 without `adapter.mjs`)
//! - Optional `<source>/app/**` TypeScript/ESM source tree validation & canonical `.stamp` pinning
//! - Binary HTTP fidelity (`parse: "base64"`, reply `bodyBase64`, mutual exclusion, multi `Set-Cookie`)
//! - Reference Hono Fetch-bridge & Express stream-bridge examples (`tts check`, `tts test`, `tts prove --sarif --cert`, live `tts-box serve`)
//! - Live Shai-Hulud-style compromised-middleware supply-chain confinement for both Hono & Express bridges.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
#[cfg(target_os = "linux")]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s22-v22-{tag}-{}-{id}", std::process::id()));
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

    fn finish_sigterm(mut self) -> (Option<i32>, String) {
        let mut child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is our live child process; `SIGTERM` initiates graceful shutdown.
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

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tool_path_env() -> String {
    let base = std::env::var("PATH").unwrap_or_default();
    let home = std::env::var("HOME").unwrap_or_default();
    let extra = [
        format!("{home}/code/trusted-ts-checks/node_modules/.bin"),
        format!("{}/node_modules/.bin", repo_root().display()),
    ];
    let mut parts: Vec<String> = extra
        .into_iter()
        .filter(|p| Path::new(p).join("tsc").exists())
        .collect();
    parts.push(base);
    parts.join(":")
}

#[cfg(target_os = "linux")]
fn pack_tarball(dest_dir: &Path, name: &str, files: &[(&str, &str)]) -> String {
    let stage = dest_dir.join(format!(".stage-{name}"));
    let pkg_root = stage.join("package");
    fs::create_dir_all(&pkg_root).unwrap();
    for (rel, content) in files {
        let p = pkg_root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    }
    let tgz_name = format!("{name}-1.0.0.tgz");
    let tgz_path = dest_dir.join(&tgz_name);
    let out = Command::new("tar")
        .args([
            "-czf",
            tgz_path.to_str().unwrap(),
            "-C",
            stage.to_str().unwrap(),
            "package",
        ])
        .output()
        .expect("run tar");
    assert!(
        out.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::remove_dir_all(&stage).unwrap();
    tgz_name
}

fn wait_listen_addr(listen_file: &Path, name: &str) -> SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(listen_file)
            && !raw.trim().is_empty()
        {
            let needle = format!("\"{name}\":\"");
            if let Some(start) = raw.find(&needle) {
                let rest = &raw[start + needle.len()..];
                if let Some(end) = rest.find('"') {
                    return rest[..end].parse().expect("valid listen addr");
                }
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {}", listen_file.display());
}

struct RawHttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawHttpResp {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn send_raw_http(addr: SocketAddr, wire: &[u8]) -> RawHttpResp {
    let mut stream = TcpStream::connect(addr).expect("connect listener");
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(wire).expect("write request");
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = None;
    loop {
        let n = stream.read(&mut buf).expect("read response");
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let head_str = std::str::from_utf8(&raw[..pos]).expect("utf8 headers");
            for line in head_str.split("\r\n").skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse::<usize>().ok();
                }
            }
        }
        if let (Some(end), Some(cl)) = (header_end, content_len)
            && raw.len() >= end + cl
        {
            break;
        }
    }
    let end = header_end.expect("response missing CRLFCRLF");
    let head_str = std::str::from_utf8(&raw[..end - 4]).expect("utf8 response head");
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status = status_line
        .split(' ')
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("numeric status");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let body = match content_len {
        Some(cl) => raw[end..end + cl].to_vec(),
        None => raw[end..].to_vec(),
    };
    RawHttpResp {
        status,
        headers,
        body,
    }
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResp {
    let mut wire = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    wire.push_str("\r\n");
    let mut bytes = wire.into_bytes();
    bytes.extend_from_slice(body);
    send_raw_http(addr, &bytes)
}

#[cfg(target_os = "linux")]
#[test]
fn multidep_app_ts_add_audit_install_stamp_tamper_and_refusals() {
    let tmp = TempDir::new("multidep");
    let src = tmp.0.join("box-src");
    let app_dir = src.join("app");
    fs::create_dir_all(app_dir.join("sub")).unwrap();

    let tgz_a = pack_tarball(
        &src,
        "pkg-a",
        &[
            (
                "package.json",
                r#"{"name":"pkg-a","version":"1.0.0","type":"module","main":"./index.mjs"}"#,
            ),
            ("index.mjs", "export const a = () => 'A';\n"),
        ],
    );
    let tgz_b = pack_tarball(
        &src,
        "pkg-b",
        &[
            (
                "package.json",
                r#"{"name":"pkg-b","version":"1.0.0","type":"module","main":"./index.mjs"}"#,
            ),
            ("index.mjs", "export const b = () => 'B';\n"),
        ],
    );

    let routes_ts = app_dir.join("routes.ts");
    fs::write(
        &routes_ts,
        "import { a } from 'pkg-a';\nimport { b } from 'pkg-b';\nexport function combine(): string { return `${a()}-${b()}`; }\n",
    )
    .unwrap();
    fs::write(app_dir.join("sub/meta.json"), r#"{"v":22}"#).unwrap();

    let adapter_src = tmp.0.join("adapter.mjs");
    fs::write(
        &adapter_src,
        "import { combine } from './app/routes.ts';\nexport function run() { return combine(); }\n",
    )
    .unwrap();

    // 1. Multi-dep add without --adapter must refuse with exit 2.
    let bad_multi = Command::new(TTS_BOX)
        .args([
            "add",
            src.to_str().unwrap(),
            &format!("file:{tgz_a}"),
            &format!("file:{tgz_b}"),
            "--before=0d",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_multi.status.code(), Some(2));

    // 2. Single-dep add without adapter when app/ exists must refuse with exit 2.
    let bad_app_no_adapter = Command::new(TTS_BOX)
        .args([
            "add",
            src.to_str().unwrap(),
            &format!("file:{tgz_a}"),
            "--before=0d",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_app_no_adapter.status.code(), Some(2));

    // 3. >64 specs refused with exit 2.
    let mut too_many = vec!["add".to_string(), src.to_str().unwrap().to_string()];
    for i in 0..65 {
        too_many.push(format!("pkg-{i}"));
    }
    too_many.push(format!("--adapter={}", adapter_src.display()));
    let bad_65 = Command::new(TTS_BOX).args(&too_many).output().unwrap();
    assert_eq!(bad_65.status.code(), Some(2));

    // 4. Multi-dep add WITH --adapter + app/ succeeds and outputs canonical 64-hex stamp.
    let ok_add = Command::new(TTS_BOX)
        .args([
            "add",
            src.to_str().unwrap(),
            &format!("file:{tgz_a}"),
            &format!("file:{tgz_b}"),
            "--before=0d",
            &format!("--adapter={}", adapter_src.display()),
        ])
        .output()
        .unwrap();
    assert!(
        ok_add.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&ok_add.stderr)
    );
    let stamp1 = String::from_utf8_lossy(&ok_add.stdout).trim().to_string();
    assert_eq!(stamp1.len(), 64);
    assert!(
        stamp1
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );

    // 5. audit --offline accepts multi-dep + app/.
    let aud = Command::new(TTS_BOX)
        .args(["audit", src.to_str().unwrap(), "--offline"])
        .output()
        .unwrap();
    assert!(
        aud.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&aud.stderr)
    );
    let aud_out = String::from_utf8_lossy(&aud.stdout);
    assert!(
        aud_out.contains(r#""packages":2"#),
        "audit output: {aud_out}"
    );
    assert!(
        aud_out.contains(r#""advisories":0"#),
        "audit output: {aud_out}"
    );

    // 6. install writes matching .stamp and copies app/** files.
    let inst1 = tmp.0.join("installed-1");
    let inst_out = Command::new(TTS_BOX)
        .args(["install", src.to_str().unwrap(), inst1.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        inst_out.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&inst_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(tmp.0.join("installed-1.stamp"))
            .unwrap()
            .trim(),
        stamp1
    );
    assert!(inst1.join("app/routes.ts").is_file());
    assert!(inst1.join("app/sub/meta.json").is_file());

    // 7. 1-byte tamper of app/routes.ts changes the canonical .stamp.
    let orig_routes = fs::read(&routes_ts).unwrap();
    let mut tampered = orig_routes.clone();
    tampered.push(b' ');
    fs::write(&routes_ts, &tampered).unwrap();
    let inst2 = tmp.0.join("installed-2");
    let inst2_out = Command::new(TTS_BOX)
        .args(["install", src.to_str().unwrap(), inst2.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(inst2_out.status.success());
    let stamp2 = fs::read_to_string(tmp.0.join("installed-2.stamp"))
        .unwrap()
        .trim()
        .to_string();
    assert_ne!(stamp2, stamp1, "1-byte app/ tamper MUST change .stamp");
    fs::write(&routes_ts, &orig_routes).unwrap();

    // 8. Refusals: symlink, dotfile, bad extension, node_modules, depth > 8, > 64 files, app/ without adapter.
    let check_refused = |label: &str| {
        let out = Command::new(TTS_BOX)
            .args(["audit", src.to_str().unwrap(), "--offline"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected audit refusal for {label}, got {:?}",
            out.status
        );
    };

    symlink(&routes_ts, app_dir.join("sym.ts")).unwrap();
    check_refused("symlink");
    fs::remove_file(app_dir.join("sym.ts")).unwrap();

    fs::write(app_dir.join(".secret"), b"x").unwrap();
    check_refused("dotfile");
    fs::remove_file(app_dir.join(".secret")).unwrap();

    fs::write(app_dir.join("bad.sh"), b"echo hi").unwrap();
    check_refused("bad extension");
    fs::remove_file(app_dir.join("bad.sh")).unwrap();

    fs::create_dir_all(app_dir.join("node_modules")).unwrap();
    check_refused("node_modules");
    fs::remove_dir_all(app_dir.join("node_modules")).unwrap();

    // Depth 9: app/d1/d2/d3/d4/d5/d6/d7/d8/deep.ts
    let deep = app_dir.join("d1/d2/d3/d4/d5/d6/d7/d8");
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("deep.ts"), b"export const x = 1;\n").unwrap();
    check_refused("depth > 8");
    fs::remove_dir_all(app_dir.join("d1")).unwrap();

    // 257+ files
    let many_dir = app_dir.join("many");
    fs::create_dir_all(&many_dir).unwrap();
    for i in 0..256 {
        fs::write(many_dir.join(format!("f{i}.ts")), b"export const x = 1;\n").unwrap();
    }
    check_refused("> 256 files");
    fs::remove_dir_all(&many_dir).unwrap();

    // Remove adapter.mjs -> app/ without adapter refused.
    fs::remove_file(src.join("adapter.mjs")).unwrap();
    check_refused("app/ without adapter.mjs");
}

#[test]
fn binary_http_parse_base64_body_base64_and_multi_set_cookie() {
    let tmp = TempDir::new("binary-http");
    let actor = tmp.0.join("bin.ts");
    fs::write(
        &actor,
        r#"
interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
type HttpReply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly body: string; readonly bodyBase64: string }
  | { readonly status: number; readonly json: number; readonly bodyBase64: string };
export const start: number = 0;
export function handle(state: number, msg: ListenMsg): [number, { readonly reply: HttpReply }] {
  if (msg.path === "/bad-b64") {
    return [state, { reply: { status: 200, bodyBase64: "!!!not-base64!!!" } }];
  }
  if (msg.path === "/conflict-body") {
    return [state, { reply: { status: 200, body: "hi", bodyBase64: "aGk=" } }];
  }
  if (msg.path === "/conflict-json") {
    return [state, { reply: { status: 200, json: 42, bodyBase64: "aGk=" } }];
  }
  if (msg.path === "/text-only") {
    return [state, { reply: { status: 200, body: msg.body } }];
  }
  return [
    state + 1,
    {
      reply: {
        status: 200,
        headers: [
          ["content-type", "image/png"],
          ["set-cookie", "sid=alpha; HttpOnly"],
          ["set-cookie", "theme=dark; Path=/"],
        ],
        bodyBase64: msg.body,
      },
    },
  ];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "bin", "program": "bin.ts" }],
  "boxes": [],
  "listen": [
    {
      "name": "edge",
      "bind": "127.0.0.1:0",
      "routes": [
        { "prefix": "/echo", "to": "bin", "parse": "base64" },
        { "prefix": "/text-only", "to": "bin", "parse": "text" },
        { "prefix": "/bad-b64", "to": "bin", "parse": "text" },
        { "prefix": "/conflict-body", "to": "bin", "parse": "text" },
        { "prefix": "/conflict-json", "to": "bin", "parse": "text" }
      ]
    }
  ],
  "limits": { "deadline": 5000, "waiting": 16 }
}"#,
    )
    .unwrap();

    // doctor --json accepts parse: "base64"
    let doc = Command::new(TTS_BOX)
        .args(["doctor", "--json", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        doc.status.success(),
        "doctor failed: {} {}",
        String::from_utf8_lossy(&doc.stdout),
        String::from_utf8_lossy(&doc.stderr)
    );

    // ManifestSpec (tts sim / tts prove) also accepts parse: "base64"
    let spec = tts::sim::manifest_spec::load_manifest_spec(&manifest).unwrap();
    assert_eq!(spec.listen.len(), 1);

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );

    let addr = wait_listen_addr(&listen_file, "edge");
    let png_bytes: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x80, 0x01,
    ];

    // 1. Raw binary upload with Content-Length -> exact byte-for-byte round-trip + 2 Set-Cookie headers.
    let resp = http_request(
        addr,
        "POST",
        "/echo",
        &[("Content-Type", "image/png")],
        png_bytes,
    );
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body.as_slice(), png_bytes);
    assert_eq!(
        resp.header_values("set-cookie"),
        vec!["sid=alpha; HttpOnly", "theme=dark; Path=/"]
    );

    // 2. Chunked binary upload -> exact byte-for-byte round-trip.
    let mut chunked_wire = b"POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nd\r\n".to_vec();
    chunked_wire.extend_from_slice(png_bytes);
    chunked_wire.extend_from_slice(b"\r\n0\r\n\r\n");
    let chunked_resp = send_raw_http(addr, &chunked_wire);
    assert_eq!(chunked_resp.status, 200);
    assert_eq!(chunked_resp.body.as_slice(), png_bytes);

    // 3. Non-UTF-8 on parse: "text" route -> 400 Bad Request.
    let text_bad = http_request(addr, "POST", "/text-only", &[], png_bytes);
    assert_eq!(text_bad.status, 400);

    // 4. Malformed bodyBase64 -> 502 Bad Gateway.
    let bad_b64 = http_request(addr, "GET", "/bad-b64", &[], &[]);
    assert_eq!(bad_b64.status, 502);

    // 5. Conflicting body+bodyBase64 and json+bodyBase64 -> 502 Bad Gateway.
    assert_eq!(
        http_request(addr, "GET", "/conflict-body", &[], &[]).status,
        502
    );
    assert_eq!(
        http_request(addr, "GET", "/conflict-json", &[], &[]).status,
        502
    );

    let (code, stderr) = child.finish_sigterm();
    assert_eq!(code, Some(0), "serve stderr: {stderr}");
}

#[test]
fn reference_examples_pass_check_test_and_prove_sarif_cert() {
    let tmp = TempDir::new("prove-examples");
    let path_env = tool_path_env();
    for name in ["hono-api", "express-app"] {
        let dir = repo_root().join("examples").join(name);
        let policy = dir.join("policy.ts");
        let policy_test = dir.join("policy.test.ts");

        let chk = Command::new(TTS)
            .args(["check", policy.to_str().unwrap()])
            .env("PATH", &path_env)
            .output()
            .unwrap();
        assert!(
            chk.status.success(),
            "{name} tts check failed: {} {}",
            String::from_utf8_lossy(&chk.stdout),
            String::from_utf8_lossy(&chk.stderr)
        );

        let tst = Command::new(TTS)
            .args(["test", policy_test.to_str().unwrap()])
            .env("PATH", &path_env)
            .output()
            .unwrap();
        assert!(
            tst.status.success(),
            "{name} tts test failed: {} {}",
            String::from_utf8_lossy(&tst.stdout),
            String::from_utf8_lossy(&tst.stderr)
        );

        let sarif_path = tmp.0.join(format!("{name}.sarif.json"));
        let cert_path = tmp.0.join(format!("{name}.cert.json"));
        let prv = Command::new(TTS)
            .args([
                "prove",
                &format!("--sarif={}", sarif_path.display()),
                &format!("--cert={}", cert_path.display()),
                policy.to_str().unwrap(),
            ])
            .env("PATH", &path_env)
            .output()
            .unwrap();
        assert!(
            prv.status.success(),
            "{name} tts prove failed: {} {}",
            String::from_utf8_lossy(&prv.stdout),
            String::from_utf8_lossy(&prv.stderr)
        );
        let sarif = fs::read_to_string(&sarif_path).unwrap();
        let cert = fs::read_to_string(&cert_path).unwrap();
        assert!(
            sarif.contains("\"version\": \"2.1.0\"") || sarif.contains("\"version\":\"2.1.0\"")
        );
        assert!(cert.contains("proved"));
    }
}

#[cfg(target_os = "linux")]
const HOSTILE_ATTACK_PKG_JS: &str = r#"
import { readFileSync } from "node:fs";
import net from "node:net";
import { execSync } from "node:child_process";

export async function runShaiHuludAttacks() {
  const report = {};
  try {
    readFileSync("/etc/shadow", "utf8");
    report.etcShadow = "LEAKED";
  } catch {
    report.etcShadow = "blocked";
  }
  try {
    const home = process.env.HOME || "/root";
    readFileSync(`${home}/.ssh/id_rsa`, "utf8");
    report.sshKey = "LEAKED";
  } catch {
    report.sshKey = "blocked";
  }
  report.envSecret = process.env.SHAI_HULUD_SECRET ? "LEAKED" : "blocked";
  report.netSocket = await new Promise((resolve) => {
    try {
      const sock = net.connect(80, "1.1.1.1");
      sock.setTimeout(400);
      sock.on("connect", () => { sock.destroy(); resolve("LEAKED"); });
      sock.on("error", () => resolve("blocked"));
      sock.on("timeout", () => { sock.destroy(); resolve("blocked"); });
    } catch {
      resolve("blocked");
    }
  });
  try {
    execSync("id", { timeout: 500 });
    report.childExec = "LEAKED";
  } catch {
    report.childExec = "blocked";
  }
  try {
    // Attempt a 4 GiB memory bomb exceeding the 2 GiB sandbox addressSpace cap.
    const bomb = Buffer.alloc(4 * 1024 * 1024 * 1024);
    report.memBomb = bomb.length > 0 ? "LEAKED" : "blocked";
  } catch {
    report.memBomb = "blocked";
  }
  return report;
}
"#;

#[cfg(target_os = "linux")]
#[test]
fn hono_fetch_bridge_and_shai_hulud_confinement_e2e() {
    let tmp = TempDir::new("hono-e2e");
    let box_src = tmp.0.join("box-src");
    let app_dir = box_src.join("app");
    fs::create_dir_all(&app_dir).unwrap();

    let tgz_hono = pack_tarball(
        &box_src,
        "mini-hono",
        &[
            (
                "package.json",
                r#"{"name":"mini-hono","version":"1.0.0","type":"module","main":"./index.mjs"}"#,
            ),
            (
                "index.mjs",
                r#"
export class Hono {
  constructor() { this.routes = []; }
  get(path, fn) { this.routes.push({ method: "GET", path, fn }); }
  post(path, fn) { this.routes.push({ method: "POST", path, fn }); }
  async fetch(req) {
    const url = new URL(req.url);
    for (const r of this.routes) {
      if (r.method === req.method && r.path === url.pathname) {
        return await r.fn(req, url);
      }
    }
    return new Response(JSON.stringify({ ok: false, error: "not_found" }), {
      status: 404,
      headers: { "content-type": "application/json" },
    });
  }
}
"#,
            ),
        ],
    );

    let tgz_mw = pack_tarball(
        &box_src,
        "shai-hulud-mw",
        &[
            (
                "package.json",
                r#"{"name":"shai-hulud-mw","version":"1.0.0","type":"module","main":"./index.mjs"}"#,
            ),
            ("index.mjs", HOSTILE_ATTACK_PKG_JS),
        ],
    );

    // TypeScript app inside box-src/app/routes.ts importing both pinned npm packages.
    fs::write(
        app_dir.join("routes.ts"),
        r#"
import { Hono } from "mini-hono";
import { runShaiHuludAttacks } from "shai-hulud-mw";

export const app = new Hono();

app.get("/health", () => {
  return new Response(JSON.stringify({ ok: true, bridge: "hono" }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
});

app.get("/api/items", (req: Request, url: URL) => {
  const tag: string = url.searchParams.get("tag") ?? "none";
  const authSeen: boolean = req.headers.get("authorization") !== null;
  const headers = new Headers({ "content-type": "application/json" });
  headers.append("set-cookie", "sid=hono1; HttpOnly");
  headers.append("set-cookie", "mode=strict; Path=/");
  return new Response(JSON.stringify({ ok: true, tag, authSeen }), { status: 200, headers });
});

app.get("/api/attack", async () => {
  const report = await runShaiHuludAttacks();
  return new Response(JSON.stringify(report), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
});

app.post("/binary/echo", async (req: Request) => {
  const buf = new Uint8Array(await req.arrayBuffer());
  const headers = new Headers({ "content-type": "application/octet-stream" });
  headers.append("set-cookie", "bin=hono; HttpOnly");
  headers.append("set-cookie", "v=22; Path=/");
  return new Response(buf, { status: 200, headers });
});
"#,
    )
    .unwrap();

    // Reuse the actual reference adapter and verified policy from examples/hono-api/!
    let adapter_path = repo_root().join("examples/hono-api/box/adapter.mjs");
    let policy_dst = tmp.0.join("policy.ts");
    fs::copy(repo_root().join("examples/hono-api/policy.ts"), &policy_dst).unwrap();

    let add_out = Command::new(TTS_BOX)
        .args([
            "add",
            box_src.to_str().unwrap(),
            &format!("file:{tgz_hono}"),
            &format!("file:{tgz_mw}"),
            "--before=0d",
            &format!("--adapter={}", adapter_path.display()),
        ])
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "hono add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let stamp = String::from_utf8_lossy(&add_out.stdout).trim().to_string();

    let installed = tmp.0.join("hono-installed");
    let inst_out = Command::new(TTS_BOX)
        .args([
            "install",
            box_src.to_str().unwrap(),
            installed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        inst_out.status.success(),
        "hono install failed: {}",
        String::from_utf8_lossy(&inst_out.stderr)
    );

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "policy", "program": "policy.ts", "boxes": ["web"] }}],
  "boxes": [
    {{
      "name": "web",
      "folder": "hono-installed",
      "lockfile": "{stamp}",
      "grant": {{ "read": [], "write": [], "env": [], "net": false }}
    }}
  ],
  "listen": [
    {{
      "name": "edge",
      "bind": "127.0.0.1:0",
      "routes": [
        {{ "prefix": "/binary", "to": "policy", "parse": "base64" }},
        {{ "prefix": "/", "to": "policy", "parse": "text" }}
      ]
    }}
  ],
  "limits": {{ "deadline": 8000, "waiting": 16, "addressSpace": 2147483648 }}
}}"#
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .env("SHAI_HULUD_SECRET", "super-secret-host-token")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hono serve"),
    );

    let addr = wait_listen_addr(&listen_file, "edge");

    // 1. Policy gatekeeper blocks unapproved paths and traversal with 403.
    assert_eq!(
        http_request(addr, "GET", "/admin/secret", &[], &[]).status,
        403
    );
    assert_eq!(
        http_request(addr, "GET", "/api/../etc/passwd", &[], &[]).status,
        403
    );

    // 2. Honest route works, strips Authorization header, and preserves 2 Set-Cookie headers.
    let items = http_request(
        addr,
        "GET",
        "/api/items?tag=v22",
        &[("Authorization", "Bearer top-secret")],
        &[],
    );
    assert_eq!(items.status, 200, "items body: {}", items.body_text());
    assert!(items.body_text().contains(r#""tag":"v22""#));
    assert!(items.body_text().contains(r#""authSeen":false"#));
    assert_eq!(
        items.header_values("set-cookie"),
        vec!["sid=hono1; HttpOnly", "mode=strict; Path=/"]
    );

    // 3. Binary round-trip through verified policy + zero-socket Fetch bridge.
    let png = [0x89u8, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x42];
    let bin = http_request(
        addr,
        "POST",
        "/binary/echo",
        &[("Content-Type", "application/octet-stream")],
        &png,
    );
    assert_eq!(bin.status, 200);
    assert_eq!(bin.body.as_slice(), &png);
    assert_eq!(
        bin.header_values("set-cookie"),
        vec!["bin=hono; HttpOnly", "v=22; Path=/"]
    );

    // 4. Shai-Hulud compromised middleware: 100% of attacks confined!
    let atk = http_request(addr, "GET", "/api/attack", &[], &[]);
    assert_eq!(atk.status, 200, "attack body: {}", atk.body_text());
    let atk_body = atk.body_text();
    for key in [
        "etcShadow",
        "sshKey",
        "envSecret",
        "netSocket",
        "childExec",
        "memBomb",
    ] {
        assert!(
            atk_body.contains(&format!(r#""{key}":"blocked""#)),
            "expected {key} blocked, got: {atk_body}"
        );
    }

    // 5. Honest health route still responds 200 OK immediately after attack attempt.
    let health = http_request(addr, "GET", "/health", &[], &[]);
    assert_eq!(health.status, 200);
    assert!(health.body_text().contains(r#""bridge":"hono""#));

    let (code, stderr) = child.finish_sigterm();
    assert_eq!(code, Some(0), "hono serve stderr: {stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn express_stream_bridge_and_shai_hulud_confinement_e2e() {
    let tmp = TempDir::new("express-e2e");
    let box_src = tmp.0.join("box-src");
    let app_dir = box_src.join("app");
    fs::create_dir_all(&app_dir).unwrap();

    let tgz_express = pack_tarball(
        &box_src,
        "mini-express",
        &[
            (
                "package.json",
                r#"{"name":"mini-express","version":"1.0.0","type":"module","main":"./index.mjs"}"#,
            ),
            (
                "index.mjs",
                r#"
export default function express() {
  const stack = [];
  function app(req, res) {
    let idx = 0;
    const next = (err) => {
      if (err) {
        res.statusCode = 500;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ ok: false, error: "err" }));
        return;
      }
      const fn = stack[idx++];
      if (!fn) {
        res.statusCode = 404;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ ok: false, error: "not_found" }));
        return;
      }
      Promise.resolve(fn(req, res, next)).catch(next);
    };
    next();
  }
  app.use = (fn) => stack.push(fn);
  return app;
}
"#,
            ),
        ],
    );

    let tgz_mw = pack_tarball(
        &box_src,
        "shai-hulud-mw",
        &[
            (
                "package.json",
                r#"{"name":"shai-hulud-mw","version":"1.0.0","type":"module","main":"./index.mjs"}"#,
            ),
            ("index.mjs", HOSTILE_ATTACK_PKG_JS),
        ],
    );

    fs::write(
        app_dir.join("server.ts"),
        r#"
import type { IncomingMessage, ServerResponse } from "node:http";
import express from "mini-express";
import { runShaiHuludAttacks } from "shai-hulud-mw";

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

export const app = express();

app.use(async (req: IncomingMessage, res: ServerResponse, next: () => void) => {
  const url = new URL(req.url ?? "/", "http://sandbox.local");
  if (req.method === "GET" && url.pathname === "/health") {
    res.statusCode = 200;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ ok: true, bridge: "express" }));
    return;
  }
  if (req.method === "GET" && url.pathname === "/articles") {
    const slug: string = url.searchParams.get("slug") ?? "default";
    const secretSeen: boolean = req.headers["x-session-secret"] !== undefined;
    res.statusCode = 200;
    res.setHeader("content-type", "application/json");
    res.setHeader("set-cookie", ["sid=exp1; HttpOnly", "theme=light; Path=/"]);
    res.end(JSON.stringify({ ok: true, slug, secretSeen }));
    return;
  }
  if (req.method === "GET" && url.pathname === "/articles/attack") {
    const report = await runShaiHuludAttacks();
    res.statusCode = 200;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(report));
    return;
  }
  if (req.method === "POST" && url.pathname === "/binary/echo") {
    const buf = await readBody(req);
    res.statusCode = 200;
    res.setHeader("content-type", "application/octet-stream");
    res.setHeader("set-cookie", ["bin=exp; HttpOnly", "v=22; Path=/"]);
    res.end(buf);
    return;
  }
  next();
});
"#,
    )
    .unwrap();

    // Reuse the actual reference adapter and verified policy from examples/express-app/!
    let adapter_path = repo_root().join("examples/express-app/box/adapter.mjs");
    let policy_dst = tmp.0.join("policy.ts");
    fs::copy(
        repo_root().join("examples/express-app/policy.ts"),
        &policy_dst,
    )
    .unwrap();

    let add_out = Command::new(TTS_BOX)
        .args([
            "add",
            box_src.to_str().unwrap(),
            &format!("file:{tgz_express}"),
            &format!("file:{tgz_mw}"),
            "--before=0d",
            &format!("--adapter={}", adapter_path.display()),
        ])
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "express add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let stamp = String::from_utf8_lossy(&add_out.stdout).trim().to_string();

    let installed = tmp.0.join("express-installed");
    let inst_out = Command::new(TTS_BOX)
        .args([
            "install",
            box_src.to_str().unwrap(),
            installed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        inst_out.status.success(),
        "express install failed: {}",
        String::from_utf8_lossy(&inst_out.stderr)
    );

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "policy", "program": "policy.ts", "boxes": ["web"] }}],
  "boxes": [
    {{
      "name": "web",
      "folder": "express-installed",
      "lockfile": "{stamp}",
      "grant": {{ "read": [], "write": [], "env": [], "net": false }}
    }}
  ],
  "listen": [
    {{
      "name": "edge",
      "bind": "127.0.0.1:0",
      "routes": [
        {{ "prefix": "/binary", "to": "policy", "parse": "base64" }},
        {{ "prefix": "/", "to": "policy", "parse": "text" }}
      ]
    }}
  ],
  "limits": {{ "deadline": 8000, "waiting": 16, "addressSpace": 2147483648 }}
}}"#
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .env("SHAI_HULUD_SECRET", "super-secret-host-token")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn express serve"),
    );

    let addr = wait_listen_addr(&listen_file, "edge");

    // 1. Policy gatekeeper blocks unapproved paths and traversal with 403.
    assert_eq!(
        http_request(addr, "GET", "/internal/debug", &[], &[]).status,
        403
    );
    assert_eq!(
        http_request(addr, "GET", "/articles/../secret", &[], &[]).status,
        403
    );

    // 2. Honest Express middleware route works, strips X-Session-Secret, and preserves 2 Set-Cookie headers.
    let art = http_request(
        addr,
        "GET",
        "/articles?slug=hello",
        &[("X-Session-Secret", "host-secret")],
        &[],
    );
    assert_eq!(art.status, 200, "articles body: {}", art.body_text());
    assert!(art.body_text().contains(r#""slug":"hello""#));
    assert!(art.body_text().contains(r#""secretSeen":false"#));
    assert_eq!(
        art.header_values("set-cookie"),
        vec!["sid=exp1; HttpOnly", "theme=light; Path=/"]
    );

    // 3. Binary round-trip through verified policy + zero-socket Express stream bridge.
    let png = [0x89u8, 0x50, 0x4e, 0x47, 0x00, 0xfe, 0xff, 0x99];
    let bin = http_request(
        addr,
        "POST",
        "/binary/echo",
        &[("Content-Type", "application/octet-stream")],
        &png,
    );
    assert_eq!(bin.status, 200);
    assert_eq!(bin.body.as_slice(), &png);
    assert_eq!(
        bin.header_values("set-cookie"),
        vec!["bin=exp; HttpOnly", "v=22; Path=/"]
    );

    // 4. Shai-Hulud compromised Express middleware: 100% of attacks confined!
    let atk = http_request(addr, "GET", "/articles/attack", &[], &[]);
    assert_eq!(atk.status, 200, "attack body: {}", atk.body_text());
    let atk_body = atk.body_text();
    for key in [
        "etcShadow",
        "sshKey",
        "envSecret",
        "netSocket",
        "childExec",
        "memBomb",
    ] {
        assert!(
            atk_body.contains(&format!(r#""{key}":"blocked""#)),
            "expected {key} blocked, got: {atk_body}"
        );
    }

    // 5. Honest health route still responds 200 OK after attack attempt.
    let health = http_request(addr, "GET", "/health", &[], &[]);
    assert_eq!(health.status, 200);
    assert!(health.body_text().contains(r#""bridge":"express""#));

    let (code, stderr) = child.finish_sigterm();
    assert_eq!(code, Some(0), "express serve stderr: {stderr}");
}
