//! Regression tests for Wave 1 real-world ecosystem gauntlet fixes:
//! 1. `limits.maxLine` (1 MiB default in `tts-box`, range `1024..=16_777_216`, mutual exclusion
//!    with `flags` `--line=...`, and actionable JSON hint on `413 Payload Too Large`).
//! 2. Expanded `box/app/` static/asset/CJS extensions and refusal of unsafe extensions.
//! 3. Linux seccomp POSIX advisory `fcntl` locks enabling file-backed `node:sqlite` inside a
//!    Landlock `grant.write` directory without weakening confinement.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn tts_box_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts-box"))
}

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tts-wave1-fix-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }
    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wait_listen(file: &Path, key: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(file) {
            let needle = format!(r#""{key}":""#);
            if let Some(start) = raw.find(&needle) {
                let rest = &raw[start + needle.len()..];
                if let Some(end) = rest.find('"') {
                    return rest[..end].to_string();
                }
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for listen file {}", file.display());
}

fn raw_http(addr: &str, req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(req).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

const ECHO_ACTOR: &str = r#"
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
export function handle(
  state: State,
  msg: HttpIn,
): [State, { readonly reply: { readonly status: number; readonly body: string } }] {
  return [
    { count: state.count + 1 },
    { reply: { status: 200, body: `len=${msg.body.length}` } },
  ];
}
"#;

#[test]
fn manifest_max_line_default_1mib_explicit_override_refusals_and_413_hint() {
    let dir = fresh_dir("maxline");
    fs::write(dir.join("actor.ts"), ECHO_ACTOR).unwrap();

    // 1. Out-of-range and conflicting maxLine manifests are refused with exit 2
    for (name, manifest, expect_err) in [
        (
            "low.json",
            r#"{"processes":[{"name":"p","program":"actor.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","to":"p"}],"limits":{"maxLine":1023}}"#,
            "limits.maxLine must be from 1024 to 16777216",
        ),
        (
            "high.json",
            r#"{"processes":[{"name":"p","program":"actor.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","to":"p"}],"limits":{"maxLine":16777217}}"#,
            "limits.maxLine must be from 1024 to 16777216",
        ),
        (
            "both.json",
            r#"{"flags":["--line=4096"],"processes":[{"name":"p","program":"actor.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","to":"p"}],"limits":{"maxLine":4096}}"#,
            "manifest sets both flags --line and limits.maxLine",
        ),
    ] {
        let mp = dir.join(name);
        fs::write(&mp, manifest).unwrap();
        let out = Command::new(tts_box_bin())
            .args(["serve", mp.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{name}: {:?}", out.stderr);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expect_err), "{name}: got {stderr}");
    }

    // 2. Default manifest (no flags, no limits.maxLine) accepts a 200 KiB POST (> old 64 KiB cliff!)
    let def_manifest = dir.join("default.json");
    let def_listen = dir.join("default.listen.json");
    fs::write(
        &def_manifest,
        r#"{"processes":[{"name":"p","program":"actor.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","to":"p"}]}"#,
    )
    .unwrap();
    let mut guard = ChildGuard::new(
        Command::new(tts_box_bin())
            .args(["serve", def_manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &def_listen)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let addr = wait_listen(&def_listen, "w");
    let big = "A".repeat(200 * 1024);
    let req = format!(
        "POST /big HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
        big.len()
    );
    let resp = raw_http(&addr, req.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.ends_with("len=204800"), "{resp}");
    guard.stop();

    // 3. Explicit limits.maxLine: 2048 enforces 413 with actionable JSON hint
    let small_manifest = dir.join("small.json");
    let small_listen = dir.join("small.listen.json");
    fs::write(
        &small_manifest,
        r#"{"processes":[{"name":"p","program":"actor.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","to":"p"}],"limits":{"maxLine":2048}}"#,
    )
    .unwrap();
    let mut guard2 = ChildGuard::new(
        Command::new(tts_box_bin())
            .args(["serve", small_manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &small_listen)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let addr2 = wait_listen(&small_listen, "w");
    let over = "B".repeat(4096);
    let req2 = format!(
        "POST /over HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{over}",
        over.len()
    );
    let resp2 = raw_http(&addr2, req2.as_bytes());
    assert!(
        resp2.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{resp2}"
    );
    assert!(
        resp2.contains(r#""error":"payload_too_large""#) && resp2.contains("limits.maxLine"),
        "expected JSON 413 hint, got: {resp2}"
    );
    guard2.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn app_folder_allows_static_assets_and_cjs_while_refusing_unsafe_extensions() {
    let dir = fresh_dir("app-exts");
    let src = dir.join("box");
    fs::create_dir_all(src.join("app")).unwrap();
    fs::write(
        src.join("package.json"),
        r#"{"dependencies":{"demo":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        src.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/demo":{"version":"1.0.0","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==","resolved":"https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"}}}"#,
    )
    .unwrap();
    fs::write(
        src.join("adapter.mjs"),
        "export function ping() { return 'ok'; }\n",
    )
    .unwrap();

    for ext in [
        "cjs", "html", "css", "sql", "svg", "txt", "md", "wasm", "ejs", "hbs",
    ] {
        let p = src.join("app").join(format!("asset.{ext}"));
        fs::write(&p, b"sample\n").unwrap();
    }
    let ok = Command::new(tts_box_bin())
        .args(["audit", "--offline", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "expected safe app asset extensions to pass audit: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    for bad in ["sh", "exe", "py"] {
        let p = src.join("app").join(format!("bad.{bad}"));
        fs::write(&p, b"nope\n").unwrap();
        let res = Command::new(tts_box_bin())
            .args(["audit", "--offline", src.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected .{bad} to be refused in app/"
        );
        fs::remove_file(&p).unwrap();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn file_backed_node_sqlite_succeeds_under_landlock_write_and_seccomp() {
    let dir = fresh_dir("node-sqlite");
    let data = dir.join("data");
    fs::create_dir_all(&data).unwrap();
    let script = dir.join("sqlite_probe.mjs");
    fs::write(
        &script,
        r#"
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";

const dbPath = path.join(process.env.PROBE_DIR, "test.sqlite");
const db = new DatabaseSync(dbPath);
db.exec("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, v TEXT NOT NULL)");
db.prepare("INSERT INTO items (id, v) VALUES (?, ?)").run(1, "locked-ok");
const row = db.prepare("SELECT id, v FROM items WHERE id = 1").get();
db.close();

let shadowBlocked = false;
try {
  fs.readFileSync("/etc/shadow", "utf8");
} catch (e) {
  shadowBlocked = e?.code === "EACCES" || e?.code === "EPERM";
}
console.log(JSON.stringify({ row, shadowBlocked }));
"#,
    )
    .unwrap();

    let node_path = Command::new("which")
        .arg("node")
        .output()
        .expect("which node");
    let node_bin = String::from_utf8_lossy(&node_path.stdout)
        .trim()
        .to_string();
    let out = Command::new(tts_box_bin())
        .args([
            "run",
            &std::process::id().to_string(),
            dir.to_str().unwrap(),
            &format!("--write={}", data.display()),
            "--env=PROBE_DIR",
            "--",
            &node_bin,
            script.to_str().unwrap(),
        ])
        .env("PROBE_DIR", &data)
        .output()
        .expect("run tts-box");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "file-backed node:sqlite failed under sandbox:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains(r#""v":"locked-ok""#) && stdout.contains(r#""shadowBlocked":true"#),
        "unexpected probe output: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}
