//! Slice 23 (v0.23.0) — Differential fuzzing & adversarial red-team hardening suite for v0.22.0 & tts-kernel::crypto:
//! - Seeded differential RegExp + URI/Base64 fuzzer comparing `tts run` vs `contract/node-driver.mjs`
//! - ReDoS fuel-boundedness across 5 classic catastrophic-backtracking patterns (`N = 30..120`)
//! - Adversarial binary HTTP (`parse: "base64"`, `bodyBase64`, non-canonical padding, conflicts, CRLF header injection, `maxBodyBytes`)
//! - Adversarial `<source>/app/**` security refusals (symlinks, dotfiles, `node_modules`, extensions, depth/count/size, `.stamp` tamper)
//! - `tts_kernel::crypto` FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, RFC 4648 Base64, and `ct_eq` verification.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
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
            std::env::temp_dir().join(format!("tts-s23-fuzz-{tag}-{}-{id}", std::process::id()));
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
        // SAFETY: `child.id()` is our live child process; `SIGTERM` initiates graceful drain.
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

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, max: usize) -> usize {
        (self.next_u64() as usize) % max
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn run_engine_schedule(
    cmd: &str,
    extra_args: &[&str],
    program: &Path,
    lines: &[String],
) -> Vec<String> {
    let mut c = Command::new(cmd);
    c.args(extra_args)
        .arg(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().expect("spawn engine");
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut replies = Vec::with_capacity(lines.len());
    for line in lines {
        writeln!(stdin, "{line}").expect("write request");
        stdin.flush().expect("flush");
        let mut resp = String::new();
        let n = reader.read_line(&mut resp).expect("read reply");
        assert!(n > 0, "engine closed stdout early on line: {line}");
        replies.push(resp.trim_end_matches(['\r', '\n']).to_string());
    }
    drop(stdin);
    let out = child.wait_with_output().expect("wait engine");
    assert!(
        out.status.success(),
        "{cmd} failed (status {:?}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    replies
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
    let mut req = wire.into_bytes();
    req.extend_from_slice(body);

    let mut stream = TcpStream::connect(addr).expect("connect listener");
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(&req).expect("write request");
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
    let status = lines
        .next()
        .expect("status line")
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

#[test]
fn fuzz_regex_uri_base64_differential_parity_vs_node() {
    let dir = TempDir::new("diff");
    let actor = dir.0.join("fuzz_s22.ts");
    fs::write(
        &actor,
        r#"export interface State { readonly turns: number; }
export const start: State = { turns: 0 };

export type Msg =
  | { readonly op: "regex"; readonly idx: number; readonly text: string; readonly repl: string }
  | { readonly op: "uri"; readonly text: string }
  | { readonly op: "b64"; readonly text: string };

const R0 = /^([a-z]+)[-_](\d{1,3})$/i;
const R1 = /([a-z]+)=(\d+)/g;
const R2 = /^\s*(foo|bar|baz)+\s*$/m;
const R3 = /a.b/s;
const R4 = /[^a-z0-9]+/ig;
const R5 = /(?:ab|cd)+?(x|y)?/g;
const R6 = /[,;:\s]+/;
const R7 = /(\w+)-(\w+)/g;
const R8 = /^$/m;
const R9 = /(\d{2,4})\/(\d{1,2})\/(\d{1,2})/;

function tryEncUri(s: string): string {
  try { return "ok:" + encodeURIComponent(s); } catch { return "err"; }
}
function tryDecUri(s: string): string {
  try { return "ok:" + decodeURIComponent(s); } catch { return "err"; }
}
function tryBtoa(s: string): string {
  try { return "ok:" + btoa(s); } catch { return "err"; }
}
function tryAtob(s: string): string {
  try { return "ok:" + atob(s); } catch { return "err"; }
}

export function handle(state: State, msg: Msg): [State, unknown] {
  const next: State = { turns: state.turns + 1 };
  if (msg.op === "uri") {
    const enc = tryEncUri(msg.text);
    const dec = tryDecUri(msg.text);
    const rt = enc.startsWith("ok:") ? tryDecUri(enc.slice(3)) : "skip";
    return [next, { enc, dec, rt }];
  }
  if (msg.op === "b64") {
    const enc = tryBtoa(msg.text);
    const dec = tryAtob(msg.text);
    const rt = enc.startsWith("ok:") ? tryAtob(enc.slice(3)) : "skip";
    return [next, { enc, dec, rt }];
  }
  const s = msg.text;
  const r = msg.repl;
  switch (msg.idx) {
    case 0: return [next, { t: R0.test(s), m: s.match(R0), rep: s.replace(R0, r), sp: s.split(R0) }];
    case 1: return [next, { m: s.match(R1), rep: s.replace(R1, r), sp: s.split(R1) }];
    case 2: return [next, { t: R2.test(s), m: s.match(R2), rep: s.replace(R2, r), sp: s.split(R2) }];
    case 3: return [next, { t: R3.test(s), m: s.match(R3), rep: s.replace(R3, r), sp: s.split(R3) }];
    case 4: return [next, { m: s.match(R4), rep: s.replace(R4, r), sp: s.split(R4) }];
    case 5: return [next, { m: s.match(R5), rep: s.replace(R5, r), sp: s.split(R5) }];
    case 6: return [next, { t: R6.test(s), m: s.match(R6), rep: s.replace(R6, r), sp: s.split(R6) }];
    case 7: return [next, { m: s.match(R7), rep: s.replace(R7, r), sp: s.split(R7) }];
    case 8: return [next, { t: R8.test(s), m: s.match(R8), rep: s.replace(R8, r), sp: s.split(R8) }];
    default: return [next, { t: R9.test(s), m: s.match(R9), rep: s.replace(R9, r), sp: s.split(R9) }];
  }
}
"#,
    )
    .unwrap();

    let mut rng = Rng(0x23_0220_CAFE_BABEu64);
    let tokens = [
        "",
        "a",
        "ab",
        "cd",
        "foo",
        "BAR",
        "baz",
        "12",
        "999",
        "2026/11/28",
        "x=1,y=2",
        "foo-42",
        "A_0",
        "\n",
        "\r\n",
        "a\nb",
        "a b",
        "hello_world-99",
        "a,b;c: d",
        "abxcdy",
    ];
    let repls = ["[$&]", "$1:$2", "$$-$`-$'", "$01/$02/$03", "X"];
    let mut lines = vec![r#"{"id":1,"op":"spawn","kind":"fuzz_s22","name":"f"}"#.to_string()];
    let mut id = 2u64;

    // 100 seeded regex differential turns across all 10 regexes
    for i in 0..100 {
        let idx = i % 10;
        let parts = 1 + rng.range(4);
        let mut text = String::new();
        for _ in 0..parts {
            text.push_str(tokens[rng.range(tokens.len())]);
        }
        let repl = repls[rng.range(repls.len())];
        lines.push(format!(
            r#"{{"id":{id},"op":"send","to":"f","msg":{{"op":"regex","idx":{idx},"text":{},"repl":{}}}}}"#,
            json_escape(&text),
            json_escape(repl),
        ));
        id += 1;
    }

    // 40 seeded URI differential turns (valid ASCII, UTF-8 multibyte, emoji, malformed % escapes)
    let uri_cases = [
        "",
        "hello world",
        "a-z_A.Z~0!9'()*",
        "caf\u{00e9}",
        "\u{1f680}\u{2603}",
        "%20%2F%3F",
        "%E2%9C%93",
        "%F0%9F%9A%80",
        "%",
        "%2",
        "%ZZ",
        "%C0%AF",
        "%ED%A0%80",
        "%E0%80%AF",
        "key=val&x=1+2/3?4#5",
        "100%25+ok",
        "\u{0000}\u{001f}\u{007f}",
    ];
    for case in uri_cases {
        lines.push(format!(
            r#"{{"id":{id},"op":"send","to":"f","msg":{{"op":"uri","text":{}}}}}"#,
            json_escape(case)
        ));
        id += 1;
    }
    let uri_alph: Vec<char> = "abcXYZ019-_.!~*'()%/+=?& \u{00e9}\u{1f680}"
        .chars()
        .collect();
    for _ in 0..25 {
        let len = rng.range(16);
        let s: String = (0..len)
            .map(|_| uri_alph[rng.range(uri_alph.len())])
            .collect();
        lines.push(format!(
            r#"{{"id":{id},"op":"send","to":"f","msg":{{"op":"uri","text":{}}}}}"#,
            json_escape(&s)
        ));
        id += 1;
    }

    // 40 seeded Base64 differential turns (Latin-1, edge padding, whitespace, invalid code units > 0xFF)
    let b64_cases = [
        "",
        "f",
        "fo",
        "foo",
        "foob",
        "fooba",
        "foobar",
        "\u{0000}\u{00ff}\u{0080}\u{00fe}",
        "Zm9v",
        "Zm9vYg==",
        " Zm9v \t\n\r ",
        "Zm9v=",
        "!!!",
        "A",
        "AB==",
        "AAB=",
        "hello\u{0100}world",
        "\u{1f680}",
        "SGVsbG8sIFdvcmxkIQ==",
    ];
    for case in b64_cases {
        lines.push(format!(
            r#"{{"id":{id},"op":"send","to":"f","msg":{{"op":"b64","text":{}}}}}"#,
            json_escape(case)
        ));
        id += 1;
    }
    for _ in 0..25 {
        let len = rng.range(14);
        let s: String = (0..len)
            .map(|_| char::from_u32((rng.next_u64() % 260) as u32).unwrap_or('a'))
            .collect();
        lines.push(format!(
            r#"{{"id":{id},"op":"send","to":"f","msg":{{"op":"b64","text":{}}}}}"#,
            json_escape(&s)
        ));
        id += 1;
    }

    let tts_replies = run_engine_schedule(TTS, &["run", "--fuel=50000"], &actor, &lines);
    let node_driver = repo_root().join("contract/node-driver.mjs");
    let node_replies =
        run_engine_schedule("node", &[node_driver.to_str().unwrap()], &actor, &lines);

    assert_eq!(tts_replies.len(), node_replies.len());
    for (i, (t, n)) in tts_replies.iter().zip(node_replies.iter()).enumerate() {
        assert_eq!(
            t, n,
            "differential mismatch at turn {i} (request: {})",
            lines[i]
        );
    }
}

#[test]
fn redteam_regex_redos_fuel_boundedness_across_evil_patterns() {
    let dir = TempDir::new("redos");
    let actor = dir.0.join("redos.ts");
    fs::write(
        &actor,
        r#"export interface State { readonly checked: number; }
export const start: State = { checked: 0 };
export interface Msg { readonly n: number; }

const E0 = /^(a+)+$/;
const E1 = /^(a|aa)+$/;
const E2 = /^([a-zA-Z]+)*$/;
const E3 = /^(a+)*b$/;
const E4 = /^(x+x+)+y$/;

export function handle(state: State, msg: Msg): [State, boolean[]] {
  const a = "a".repeat(msg.n) + "!";
  const x = "x".repeat(msg.n) + "!";
  const res = [E0.test(a), E1.test(a), E2.test(a), E3.test(a), E4.test(x)];
  return [{ checked: state.checked + 1 }, res];
}
"#,
    )
    .unwrap();

    let lines = vec![
        r#"{"id":1,"op":"spawn","kind":"redos","name":"r"}"#.to_string(),
        r#"{"id":2,"op":"send","to":"r","msg":{"n":30}}"#.to_string(),
        r#"{"id":3,"op":"send","to":"r","msg":{"n":60}}"#.to_string(),
        r#"{"id":4,"op":"send","to":"r","msg":{"n":120}}"#.to_string(),
    ];
    let started = Instant::now();
    let replies = run_engine_schedule(TTS, &["run", "--fuel=50000"], &actor, &lines);
    let elapsed = started.elapsed();
    assert_eq!(replies[0], r#"{"id":1,"ok":true}"#);
    for (idx, id) in [(1, 2), (2, 3), (3, 4)] {
        assert_eq!(
            replies[idx],
            format!(r#"{{"id":{id},"reply":[false,false,false,false,false]}}"#)
        );
    }
    assert!(
        elapsed < Duration::from_secs(5),
        "ReDoS suite took too long ({elapsed:?}); PikeVM must stay linear"
    );
}

#[test]
fn fuzz_binary_http_base64_wire_and_header_injection() {
    let dir = TempDir::new("b64wire");
    let actor = dir.0.join("bin.ts");
    fs::write(
        &actor,
        r#"export interface State { readonly count: number; }
export const start: State = { count: 0 };

export interface ListenIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}

export function handle(state: State, req: ListenIn): [State, { readonly reply: unknown }] {
  const next: State = { count: state.count + 1 };
  if (req.path === "/bad-chars") {
    return [next, { reply: { status: 200, bodyBase64: "!!!not-base64!!!" } }];
  }
  if (req.path === "/bad-pad") {
    return [next, { reply: { status: 200, bodyBase64: "YWJj=" } }];
  }
  if (req.path === "/bad-noncanon-2") {
    return [next, { reply: { status: 200, bodyBase64: "AB==" } }];
  }
  if (req.path === "/bad-noncanon-1") {
    return [next, { reply: { status: 200, bodyBase64: "AAB=" } }];
  }
  if (req.path === "/conflict") {
    return [next, { reply: { status: 200, body: "hi", bodyBase64: "aGk=" } }];
  }
  if (req.path === "/crlf-cookie") {
    return [next, { reply: {
      status: 200,
      headers: [["set-cookie", "a=1\r\nX-Injected: evil"]],
      bodyBase64: "aGk=",
    } }];
  }
  return [next, { reply: {
    status: 200,
    headers: [
      ["content-type", "application/octet-stream"],
      ["set-cookie", "sid=1; Path=/; HttpOnly"],
      ["set-cookie", "csrf=2; Path=/; SameSite=Strict"],
    ],
    bodyBase64: req.body,
  } }];
}
"#,
    )
    .unwrap();

    let manifest = dir.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "bin", "program": "bin.ts" }],
  "boxes": [],
  "listen": [{
    "name": "edge",
    "bind": "127.0.0.1:0",
    "mode": "http",
    "to": "bin",
    "parse": "base64",
    "maxBodyBytes": 8192
  }]
}
"#,
    )
    .unwrap();

    let listen_file = dir.0.join("listen.json");
    let child = Command::new(TTS_BOX)
        .args(["serve", manifest.to_str().unwrap()])
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts-box serve");
    let guard = ChildGuard::new(child);
    let addr = wait_listen_addr(&listen_file, "edge");

    // 1. Seeded binary round-trips across all byte values 0x00..=0xFF and lengths
    let mut rng = Rng(0x05EE_DB64_0023_u64);
    for len in [0usize, 1, 2, 3, 4, 17, 255, 256, 1024, 4096] {
        let payload: Vec<u8> = if len == 256 {
            (0u8..=255).collect()
        } else {
            (0..len).map(|_| (rng.next_u64() & 0xff) as u8).collect()
        };
        let resp = http_request(addr, "POST", "/echo", &[], &payload);
        assert_eq!(resp.status, 200, "binary len={len}");
        assert_eq!(resp.body, payload, "exact binary mismatch for len={len}");
        let cookies = resp.header_values("set-cookie");
        assert_eq!(
            cookies,
            vec!["sid=1; Path=/; HttpOnly", "csrf=2; Path=/; SameSite=Strict"]
        );
    }

    // 2. Host-edge rejection of malformed / conflicting / non-canonical bodyBase64 & CRLF headers
    for bad_path in [
        "/bad-chars",
        "/bad-pad",
        "/bad-noncanon-2",
        "/bad-noncanon-1",
        "/conflict",
        "/crlf-cookie",
    ] {
        let resp = http_request(addr, "POST", bad_path, &[], b"ok");
        assert_eq!(resp.status, 502, "expected 502 for {bad_path}");
    }

    // 3. Oversized binary upload rejected with 413 at host edge before actor dispatch
    let huge = vec![0xABu8; 9000];
    let resp = http_request(addr, "POST", "/echo", &[], &huge);
    assert_eq!(resp.status, 413);

    let (code, _stderr) = guard.finish_sigterm();
    assert_eq!(code, Some(0));
}

fn write_valid_multi_dep_source(src: &Path) {
    fs::create_dir_all(src).unwrap();
    let stage = src.join(".stage-pkg");
    let pkg_root = stage.join("package");
    fs::create_dir_all(&pkg_root).unwrap();
    fs::write(
        pkg_root.join("package.json"),
        r#"{"name":"mini-lib","version":"1.0.0","type":"module","main":"index.mjs"}"#,
    )
    .unwrap();
    fs::write(
        pkg_root.join("index.mjs"),
        "export function hi(name) { return 'hi:' + name; }\n",
    )
    .unwrap();
    let tgz = src.join("mini-lib-1.0.0.tgz");
    let out = Command::new("tar")
        .args([
            "-czf",
            tgz.to_str().unwrap(),
            "-C",
            stage.to_str().unwrap(),
            "package",
        ])
        .output()
        .expect("tar");
    assert!(out.status.success());
    fs::remove_dir_all(&stage).unwrap();

    fs::write(
        src.join("package.json"),
        r#"{"name":"s23-redteam-box","private":true,"dependencies":{"mini-lib":"file:mini-lib-1.0.0.tgz"}}"#,
    )
    .unwrap();
    let tgz_bytes = fs::read(&tgz).unwrap();
    let mut hasher_out = Command::new("node")
        .args([
            "-e",
            "const c=require('node:crypto'),fs=require('node:fs');process.stdout.write('sha512-'+c.createHash('sha512').update(fs.readFileSync(process.argv[1])).digest('base64'));",
            tgz.to_str().unwrap(),
        ])
        .output()
        .expect("sha512");
    assert!(hasher_out.status.success());
    let _ = tgz_bytes;
    let integrity = String::from_utf8(std::mem::take(&mut hasher_out.stdout)).unwrap();
    fs::write(
        src.join("package-lock.json"),
        format!(
            r#"{{
  "name": "s23-redteam-box",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {{
    "": {{ "name": "s23-redteam-box", "dependencies": {{ "mini-lib": "file:mini-lib-1.0.0.tgz" }} }},
    "node_modules/mini-lib": {{
      "version": "1.0.0",
      "resolved": "file:mini-lib-1.0.0.tgz",
      "integrity": "{integrity}"
    }}
  }}
}}
"#
        ),
    )
    .unwrap();
    fs::write(
        src.join("adapter.mjs"),
        "import { greet } from './app/routes.ts';\nexport default { greet };\n",
    )
    .unwrap();
}

#[test]
fn redteam_app_tree_traversal_symlinks_limits_and_stamp_tamper() {
    type CaseFn = fn(&Path);
    let cases: &[(&str, CaseFn)] = &[
        ("nested-symlink-escape", |src| {
            let sub = src.join("app/sub");
            fs::create_dir_all(&sub).unwrap();
            symlink("/etc/passwd", sub.join("evil.ts")).unwrap();
        }),
        ("dotfile-env", |src| {
            fs::create_dir_all(src.join("app")).unwrap();
            fs::write(src.join("app/.env"), "SECRET=1\n").unwrap();
        }),
        ("dotdir-git", |src| {
            fs::create_dir_all(src.join("app/.git")).unwrap();
            fs::write(src.join("app/.git/config.json"), "{}").unwrap();
        }),
        ("nested-node-modules", |src| {
            fs::create_dir_all(src.join("app/node_modules/evil")).unwrap();
            fs::write(src.join("app/node_modules/evil/index.js"), "export {};").unwrap();
        }),
        ("disallowed-extension", |src| {
            fs::create_dir_all(src.join("app")).unwrap();
            fs::write(src.join("app/evil.sh"), "#!/bin/sh\n").unwrap();
        }),
        ("empty-app-dir", |src| {
            fs::create_dir_all(src.join("app")).unwrap();
        }),
        ("app-without-adapter", |src| {
            fs::remove_file(src.join("adapter.mjs")).unwrap();
            fs::create_dir_all(src.join("app")).unwrap();
            fs::write(src.join("app/routes.ts"), "export const x = 1;\n").unwrap();
        }),
        ("depth-exceeds-8", |src| {
            let deep = src.join("app/d1/d2/d3/d4/d5/d6/d7/d8/d9");
            fs::create_dir_all(&deep).unwrap();
            fs::write(deep.join("x.ts"), "export const x = 1;\n").unwrap();
        }),
        ("count-exceeds-256", |src| {
            fs::create_dir_all(src.join("app")).unwrap();
            for i in 0..257 {
                fs::write(src.join(format!("app/f{i:03}.ts")), "export const x = 1;\n").unwrap();
            }
        }),
        ("size-exceeds-16mib", |src| {
            fs::create_dir_all(src.join("app")).unwrap();
            let big = vec![b'a'; 16 * 1024 * 1024 + 16];
            fs::write(src.join("app/big.ts"), big).unwrap();
        }),
    ];

    for (name, setup) in cases {
        let dir = TempDir::new(name);
        let src = dir.0.join("src");
        write_valid_multi_dep_source(&src);
        setup(&src);
        let out = Command::new(TTS_BOX)
            .args(["audit", "--offline", src.to_str().unwrap()])
            .output()
            .expect("run audit");
        assert_eq!(
            out.status.code(),
            Some(2),
            "audit --offline should refuse {name} with exit 2 (got {:?}, stderr: {})",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // On Linux, also verify valid install + post-install app/*.ts tamper triggers .stamp refusal
    #[cfg(target_os = "linux")]
    {
        let dir = TempDir::new("stamp-tamper");
        let src = dir.0.join("src");
        let installed = dir.0.join("installed");
        write_valid_multi_dep_source(&src);
        fs::create_dir_all(src.join("app")).unwrap();
        fs::write(
            src.join("app/routes.ts"),
            "import { hi } from 'mini-lib';\nexport function greet(s: string): string { return hi(s); }\n",
        )
        .unwrap();

        let inst = Command::new(TTS_BOX)
            .args([
                "install",
                src.to_str().unwrap(),
                installed.to_str().unwrap(),
            ])
            .output()
            .expect("install");
        assert!(
            inst.status.success(),
            "install failed: {}",
            String::from_utf8_lossy(&inst.stderr)
        );

        // Tamper 1 byte inside installed app/routes.ts
        let app_file = installed.join("app/routes.ts");
        let mut content = fs::read_to_string(&app_file).unwrap();
        content.push_str("// tampered\n");
        fs::write(&app_file, content).unwrap();

        let actor = dir.0.join("ask.ts");
        fs::write(
            &actor,
            r#"export interface State { readonly ok: boolean; }
export const start: State = { ok: true };
export function handle(s: State, m: { readonly from: "caller"; readonly msg: string }): [State, { readonly reply: string }] {
  return [s, { reply: m.msg }];
}
"#,
        )
        .unwrap();
        let manifest = dir.0.join("manifest.json");
        fs::write(
            &manifest,
            r#"{
  "processes": [{ "name": "a", "program": "ask.ts", "boxes": ["b"] }],
  "boxes": [{ "name": "b", "folder": "installed", "addressSpace": 1073741824 }]
}
"#,
        )
        .unwrap();
        let host = Command::new(TTS_BOX)
            .args(["host", manifest.to_str().unwrap()])
            .stdin(Stdio::null())
            .output()
            .expect("run host on tampered box");
        assert_eq!(
            host.status.code(),
            Some(2),
            "host must refuse tampered installed app/routes.ts (got {:?}, stderr: {})",
            host.status.code(),
            String::from_utf8_lossy(&host.stderr)
        );
    }
}

#[test]
fn crypto_kernel_rfc_vectors_and_properties() {
    use tts_kernel::crypto::{
        ct_eq, decode_base64_32, decode_base64_strict, decode_hex_32, encode_base64, hmac_sha256,
        sha256_hex, sha256_pair,
    };

    // NIST FIPS 180-4 SHA-256 vectors
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Split invariance across SHA-256 64-byte block & 56-byte padding boundaries
    let buf: Vec<u8> = (0..130u8).collect();
    for total in [0, 1, 55, 56, 57, 63, 64, 65, 128, 130] {
        let full = sha256_pair(&buf[..total], &[]);
        for split in [0, total / 3, total / 2, total] {
            assert_eq!(sha256_pair(&buf[..split], &buf[split..total]), full);
        }
    }

    // RFC 4231 HMAC-SHA256 Test Cases 1, 2, and 6 (131-byte key > 64 bytes)
    let tc1 = hmac_sha256(&[0x0bu8; 20], b"Hi There");
    assert_eq!(
        Some(tc1),
        decode_hex_32("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    let tc2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        Some(tc2),
        decode_hex_32("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    let tc6 = hmac_sha256(
        &[0xaau8; 131],
        b"Test Using Larger Than Block-Size Key - Hash Key First",
    );
    assert_eq!(
        Some(tc6),
        decode_hex_32("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
    assert_eq!(decode_base64_32(&encode_base64(&tc1)), Some(tc1));

    // RFC 4648 Base64 vectors + strict rejection of non-canonical trailing bits
    for (raw, b64) in [
        (&b""[..], ""),
        (&b"f"[..], "Zg=="),
        (&b"fo"[..], "Zm8="),
        (&b"foo"[..], "Zm9v"),
        (&b"foob"[..], "Zm9vYg=="),
        (&b"fooba"[..], "Zm9vYmE="),
        (&b"foobar"[..], "Zm9vYmFy"),
    ] {
        assert_eq!(encode_base64(raw), b64);
        assert_eq!(decode_base64_strict(b64).as_deref(), Some(raw));
    }
    for bad in ["A", "AB==", "AAB=", "Zm9v=", "====", "Zm9v\n", "Zm9*"] {
        assert_eq!(decode_base64_strict(bad), None, "must reject {bad:?}");
    }

    // Constant-time equality across lengths and single-bit flips
    for len in [0usize, 1, 16, 32, 65] {
        let a: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
        assert!(ct_eq(&a, &a));
        if len > 0 {
            let mut b = a.clone();
            b[len - 1] ^= 1;
            assert!(!ct_eq(&a, &b));
            assert!(!ct_eq(&a, &a[..len - 1]));
        }
    }
}
