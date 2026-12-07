//! Integration tests for Slice 25 (PR 25.2) — Box Contract v24:
//! - Declarative actor SSE (`sse: [...]`) with WHATWG `text/event-stream` framing,
//!   chunked transfer encoding, `HEAD`, CORS, `X-Request-Id`, and `502` on malformed replies.
//! - Live sandboxed box SSE relay (`streamBox`) for both `async function*` generators and
//!   Web `Response(ReadableStream, { headers: { "content-type": "text/event-stream" } })`
//!   under Landlock + seccomp `net: false`.
//! - Unauthorized `streamBox` rejection (`502`), early client disconnect cleanup without
//!   crashing box/host, mid-stream box error & crash cleanup, and 28-family `/metrics`.

use std::collections::HashMap;
use std::fs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::{BufRead, BufReader};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

const EXPECTED_28_METRICS: [(&str, &str); 28] = [
    ("tts_box_http_requests_total", "counter"),
    ("tts_box_http_auth_failures_total", "counter"),
    ("tts_box_http_ip_denied_total", "counter"),
    ("tts_box_http_rate_limited_total", "counter"),
    ("tts_box_http_request_duration_seconds", "histogram"),
    ("tts_box_http_outbound_requests_total", "counter"),
    ("tts_box_http_outbound_errors_total", "counter"),
    ("tts_box_http_outbound_pool_reuses_total", "counter"),
    ("tts_box_http_outbound_retries_total", "counter"),
    ("tts_box_http_outbound_circuit_open_total", "counter"),
    ("tts_box_http_outbound_circuits_open", "gauge"),
    ("tts_box_mcp_calls_total", "counter"),
    ("tts_box_schedule_ticks_total", "counter"),
    ("tts_box_kv_ops_total", "counter"),
    ("tts_box_kv_bytes", "gauge"),
    ("tts_box_crypto_ops_total", "counter"),
    ("tts_box_sse_streams_active", "gauge"),
    ("tts_box_sse_events_total", "counter"),
    ("tts_box_actors_live", "gauge"),
    ("tts_box_actors_ended", "gauge"),
    ("tts_box_box_restarts_total", "counter"),
    ("tts_box_pending_workflows", "gauge"),
    ("tts_box_wal_turns", "gauge"),
    ("tts_box_wal_snapshots", "gauge"),
    ("tts_box_wal_bytes", "gauge"),
    ("tts_box_wal_compactions_total", "counter"),
    ("tts_box_reloads_total", "counter"),
    ("tts_box_reload_failures_total", "counter"),
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s25-sse-{tag}-{}-{id}", std::process::id()));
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
        let child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is our live child process; `SIGTERM` initiates graceful shutdown.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let out = child.wait_with_output().expect("wait child");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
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

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    raw_body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn decoded_body(&self) -> String {
        if self
            .header("transfer-encoding")
            .is_some_and(|v| v.eq_ignore_ascii_case("chunked"))
        {
            String::from_utf8(decode_chunked(&self.raw_body)).expect("utf8 chunked body")
        } else {
            String::from_utf8_lossy(&self.raw_body).into_owned()
        }
    }
}

fn decode_chunked(mut wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let crlf = wire
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("chunk size terminator");
        let size_str = std::str::from_utf8(&wire[..crlf]).expect("utf8 chunk size");
        let size = usize::from_str_radix(size_str.trim(), 16).expect("hex chunk size");
        wire = &wire[crlf + 2..];
        if size == 0 {
            assert_eq!(&wire[..2], b"\r\n", "missing final chunk CRLF");
            break;
        }
        out.extend_from_slice(&wire[..size]);
        assert_eq!(&wire[size..size + 2], b"\r\n", "missing chunk data CRLF");
        wire = &wire[size + 2..];
    }
    out
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> HttpResp {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut wire = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for &(k, v) in extra_headers {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    wire.push_str("Connection: close\r\n\r\n");
    stream.write_all(wire.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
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
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    HttpResp {
        status,
        headers,
        raw_body: raw[split + 4..].to_vec(),
    }
}

fn parse_metrics(text: &str) -> (HashMap<String, String>, HashMap<String, f64>) {
    let mut types = HashMap::new();
    let mut values = HashMap::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(kind)) = (parts.next(), parts.next()) {
                types.insert(name.to_string(), kind.to_string());
            }
        } else if !line.starts_with('#') && !line.trim().is_empty() {
            let mut parts = line.split_whitespace();
            if let (Some(name), Some(val)) = (parts.next(), parts.next())
                && let Ok(num) = val.parse::<f64>()
            {
                values.insert(name.to_string(), num);
            }
        }
    }
    (types, values)
}

#[test]
fn declarative_actor_sse_headers_framing_validation_and_28_metrics() {
    let dir = TempDir::new("actor");
    let actor = dir.0.join("sse_actor.ts");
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
  if (req.path === "/sse/actor") {
    return [next, {
      reply: {
        status: 200,
        headers: [["x-stream-src", "actor"]],
        sse: [
          { event: "greeting", id: "1", retry: 2500, data: "hello\nworld" },
          { data: "done" },
        ],
      },
    }];
  }
  if (req.path === "/sse/empty") {
    return [next, { reply: { status: 200, sse: [] } }];
  }
  if (req.path === "/sse/custom-ct") {
    return [next, {
      reply: {
        status: 200,
        headers: [["content-type", "text/event-stream; version=1"]],
        sse: [{ data: "custom" }],
      },
    }];
  }
  if (req.path === "/sse/bad-key") {
    return [next, { reply: { status: 200, sse: [{ data: "x", bogus: 1 }] } }];
  }
  if (req.path === "/sse/bad-event") {
    return [next, { reply: { status: 200, sse: [{ event: "bad\nline", data: "x" }] } }];
  }
  if (req.path === "/sse/conflict") {
    return [next, { reply: { status: 200, body: "hi", sse: [{ data: "x" }] } }];
  }
  if (req.path === "/sse/unauth-box") {
    return [next, {
      reply: {
        status: 200,
        streamBox: { box: "nonexistent", fn: "streamEvents", args: [] },
      },
    }];
  }
  return [next, { reply: { status: 404, body: "nope" } }];
}
"#,
    )
    .unwrap();

    let manifest = dir.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "sse_actor", "program": "sse_actor.ts" }],
  "boxes": [],
  "listen": [
    {
      "name": "api",
      "bind": "127.0.0.1:0",
      "mode": "http",
      "to": "sse_actor",
      "cors": { "allowedOrigins": ["https://app.example"] }
    },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ],
  "limits": { "deadline": 5000, "waiting": 16, "addressSpace": 2147483648 }
}"#,
    )
    .unwrap();

    let listen_file = dir.0.join("listen.json");
    let child = Command::new(TTS_BOX)
        .args(["serve", manifest.to_str().unwrap()])
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts-box serve");
    let guard = ChildGuard::new(child);

    let api = wait_listen_addr(&listen_file, "api");
    let admin = wait_listen_addr(&listen_file, "admin");

    // 1. Declarative actor SSE with CORS and X-Request-Id
    let r = http_req(
        api,
        "GET",
        "/sse/actor",
        &[
            ("Origin", "https://app.example"),
            ("X-Request-Id", "req-sse-1"),
        ],
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("content-type"),
        Some("text/event-stream; charset=utf-8")
    );
    assert_eq!(r.header("cache-control"), Some("no-cache"));
    assert_eq!(r.header("transfer-encoding"), Some("chunked"));
    assert_eq!(r.header("connection"), Some("close"));
    assert_eq!(r.header("x-stream-src"), Some("actor"));
    assert_eq!(r.header("x-request-id"), Some("req-sse-1"));
    assert_eq!(
        r.header("access-control-allow-origin"),
        Some("https://app.example")
    );
    assert_eq!(
        r.decoded_body(),
        "event: greeting\nid: 1\nretry: 2500\ndata: hello\ndata: world\n\ndata: done\n\n"
    );

    // 2. Empty SSE array & HEAD request & custom content-type
    let empty = http_req(api, "GET", "/sse/empty", &[]);
    assert_eq!(empty.status, 200);
    assert_eq!(empty.header("transfer-encoding"), Some("chunked"));
    assert_eq!(empty.decoded_body(), "");

    let head = http_req(api, "HEAD", "/sse/actor", &[]);
    assert_eq!(head.status, 200);
    assert_eq!(
        head.header("content-type"),
        Some("text/event-stream; charset=utf-8")
    );
    assert_eq!(head.header("transfer-encoding"), Some("chunked"));
    assert_eq!(head.raw_body, b"0\r\n\r\n");

    let custom_ct = http_req(api, "GET", "/sse/custom-ct", &[]);
    assert_eq!(custom_ct.status, 200);
    assert_eq!(
        custom_ct.header("content-type"),
        Some("text/event-stream; version=1")
    );
    assert_eq!(custom_ct.decoded_body(), "data: custom\n\n");

    // 3. Malformed SSE replies and unauthorized streamBox -> 502 Bad Gateway
    for bad_path in [
        "/sse/bad-key",
        "/sse/bad-event",
        "/sse/conflict",
        "/sse/unauth-box",
    ] {
        let resp = http_req(api, "GET", bad_path, &[]);
        assert_eq!(resp.status, 502, "expected 502 for {bad_path}");
    }

    // 4. All 28 Prometheus /metrics families
    let m = http_req(admin, "GET", "/metrics", &[]);
    assert_eq!(m.status, 200);
    let (types, values) = parse_metrics(&m.decoded_body());
    for (name, kind) in EXPECTED_28_METRICS {
        assert_eq!(
            types.get(name).map(String::as_str),
            Some(kind),
            "missing/wrong # TYPE for {name}"
        );
    }
    assert_eq!(values.get("tts_box_sse_streams_active"), Some(&0.0));
    assert_eq!(values.get("tts_box_sse_events_total"), Some(&3.0));

    let (code, stderr) = guard.finish_sigterm();
    assert_eq!(code, Some(0), "unexpected exit: {stderr}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pack_tiny_tarball(dest: &Path) -> String {
    let stage = dest.join(".pkg-stage");
    let pkg = stage.join("package");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(
        pkg.join("package.json"),
        r#"{"name":"s25-sse-pkg","version":"1.0.0","type":"module","main":"index.mjs"}"#,
    )
    .unwrap();
    fs::write(pkg.join("index.mjs"), "export const tag = 's25';\n").unwrap();
    let name = "s25-sse-pkg-1.0.0.tgz";
    let tgz = dest.join(name);
    let out = Command::new("tar")
        .args([
            "-czf",
            tgz.to_str().unwrap(),
            "-C",
            stage.to_str().unwrap(),
            "package",
        ])
        .output()
        .expect("run tar");
    assert!(out.status.success(), "tar failed: {:?}", out.stderr);
    fs::remove_dir_all(&stage).unwrap();
    name.to_string()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn live_sandboxed_box_stream_box_async_iter_web_response_disconnect_and_crash() {
    let dir = TempDir::new("live");
    let box_src = dir.0.join("box-src");
    let box_installed = dir.0.join("box-installed");
    fs::create_dir_all(&box_src).unwrap();
    let tgz = pack_tiny_tarball(&box_src);

    let adapter = dir.0.join("adapter.mjs");
    fs::write(
        &adapter,
        r#"export function ping() {
  return "pong";
}

export async function* streamGen(count) {
  for (let i = 1; i <= count; i++) {
    await new Promise((r) => setTimeout(r, 10));
    yield { event: "tick", id: String(i), data: "live-" + i };
  }
  yield "plain-tail";
}

export async function streamWebResp() {
  const enc = new TextEncoder();
  const body = new ReadableStream({
    async start(controller) {
      controller.enqueue(enc.encode(": comment-keepalive\r\nevent: web\r\nid: w1\r\nretry: 1500\r\ndata: line1\r"));
      await new Promise((r) => setTimeout(r, 10));
      controller.enqueue(enc.encode("\ndata: line2\r\n\r\nraw fallback\r\n\r\n"));
      controller.close();
    },
  });
  return new Response(body, {
    status: 200,
    headers: { "content-type": "text/event-stream; charset=utf-8" },
  });
}

export async function* streamSlow() {
  yield { event: "slow", id: "1", data: "first" };
  for (let i = 2; i <= 8; i++) {
    await new Promise((r) => setTimeout(r, 80));
    yield { event: "slow", id: String(i), data: "item-" + i };
  }
}

export async function* streamThrow() {
  yield { event: "before", data: "ok" };
  throw new Error("mid-stream-boom");
}

export async function* streamCrash() {
  yield { event: "dying", data: "bye" };
  await new Promise((r) => setTimeout(r, 20));
  process.exit(1);
}
"#,
    )
    .unwrap();

    let add = Command::new(TTS_BOX)
        .args([
            "add",
            box_src.to_str().unwrap(),
            &format!("file:{tgz}"),
            &format!("--adapter={}", adapter.display()),
        ])
        .output()
        .expect("tts-box add");
    assert!(
        add.status.success(),
        "add failed: {} {}",
        String::from_utf8_lossy(&add.stdout),
        String::from_utf8_lossy(&add.stderr)
    );
    let stamp = String::from_utf8_lossy(&add.stdout).trim().to_string();

    let inst = Command::new(TTS_BOX)
        .args([
            "install",
            box_src.to_str().unwrap(),
            box_installed.to_str().unwrap(),
        ])
        .output()
        .expect("tts-box install");
    assert!(
        inst.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );

    let actor = dir.0.join("live_actor.ts");
    fs::write(
        &actor,
        r#"export interface State { readonly n: number; }
export const start: State = { n: 0 };
export type Msg =
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: string;
    }
  | { readonly from: "box"; readonly tag: string; readonly ok?: string; readonly error?: string };

export function handle(state: State, msg: Msg): [State, unknown] {
  if (msg.from === "box") {
    if (msg.ok !== undefined) {
      return [state, { reply: { status: 200, body: msg.ok } }];
    }
    return [state, { reply: { status: 502, body: "err" } }];
  }
  const next: State = { n: state.n + 1 };
  if (msg.path === "/ping") {
    return [next, { ask: { box: "streamer", fn: "ping", args: [], tag: "p" } }];
  }
  if (msg.path === "/sse/gen") {
    return [next, {
      reply: {
        status: 200,
        headers: [["x-stream-src", "gen"]],
        streamBox: { box: "streamer", fn: "streamGen", args: [2] },
      },
    }];
  }
  if (msg.path === "/sse/web") {
    return [next, {
      reply: {
        status: 200,
        headers: [["x-stream-src", "web"]],
        streamBox: { box: "streamer", fn: "streamWebResp", args: [] },
      },
    }];
  }
  if (msg.path === "/sse/slow") {
    return [next, {
      reply: {
        status: 200,
        streamBox: { box: "streamer", fn: "streamSlow", args: [] },
      },
    }];
  }
  if (msg.path === "/sse/throw") {
    return [next, {
      reply: {
        status: 200,
        streamBox: { box: "streamer", fn: "streamThrow", args: [] },
      },
    }];
  }
  if (msg.path === "/sse/crash") {
    return [next, {
      reply: {
        status: 200,
        streamBox: { box: "streamer", fn: "streamCrash", args: [] },
      },
    }];
  }
  return [next, { reply: { status: 404, body: "nope" } }];
}
"#,
    )
    .unwrap();

    // Unprivileged actor WITHOUT box grant for streamer
    let unauth = dir.0.join("unauth_actor.ts");
    fs::write(
        &unauth,
        r#"export interface State { readonly n: number; }
export const start: State = { n: 0 };
export interface ListenIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export function handle(state: State, _req: ListenIn): [State, { readonly reply: unknown }] {
  return [
    state,
    { reply: { status: 200, streamBox: { box: "streamer", fn: "streamGen", args: [1] } } },
  ];
}
"#,
    )
    .unwrap();

    let manifest = dir.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [
    {{ "name": "live_actor", "program": "live_actor.ts", "boxes": ["streamer"] }},
    {{ "name": "unauth_actor", "program": "unauth_actor.ts" }}
  ],
  "boxes": [
    {{
      "name": "streamer",
      "folder": "{}",
      "lockfile": "{stamp}",
      "grant": {{ "read": [], "write": [], "env": [], "net": false }}
    }}
  ],
  "listen": [
    {{
      "name": "api",
      "bind": "127.0.0.1:0",
      "mode": "http",
      "to": "live_actor",
      "routes": [{{ "prefix": "/unauth", "to": "unauth_actor" }}]
    }},
    {{ "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }}
  ],
  "limits": {{ "deadline": 8000, "waiting": 16, "addressSpace": 2147483648 }}
}}"#,
            box_installed.display()
        ),
    )
    .unwrap();

    let listen_file = dir.0.join("listen.json");
    let child = Command::new(TTS_BOX)
        .args(["serve", manifest.to_str().unwrap()])
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts-box serve");
    let guard = ChildGuard::new(child);

    let api = wait_listen_addr(&listen_file, "api");
    let admin = wait_listen_addr(&listen_file, "admin");

    // 1. Live async generator SSE
    let r_gen = http_req(api, "GET", "/sse/gen", &[]);
    assert_eq!(r_gen.status, 200);
    assert_eq!(
        r_gen.header("content-type"),
        Some("text/event-stream; charset=utf-8")
    );
    assert_eq!(r_gen.header("cache-control"), Some("no-cache"));
    assert_eq!(r_gen.header("transfer-encoding"), Some("chunked"));
    assert_eq!(r_gen.header("x-stream-src"), Some("gen"));
    assert_eq!(
        r_gen.decoded_body(),
        "event: tick\nid: 1\ndata: live-1\n\nevent: tick\nid: 2\ndata: live-2\n\ndata: plain-tail\n\n"
    );

    // 2. Live Web Response(ReadableStream) SSE
    let r_web = http_req(api, "GET", "/sse/web", &[]);
    assert_eq!(r_web.status, 200);
    assert_eq!(r_web.header("x-stream-src"), Some("web"));
    assert_eq!(
        r_web.decoded_body(),
        "event: web\nid: w1\nretry: 1500\ndata: line1\ndata: line2\n\ndata: raw fallback\n\n"
    );

    // 3. Unauthorized streamBox (box not in unauth_actor's boxes allowlist) -> 502
    let r_unauth = http_req(api, "GET", "/unauth", &[]);
    assert_eq!(r_unauth.status, 502);

    // 4. HEAD on streamBox returns SSE headers + final chunk without streaming body
    let r_head = http_req(api, "HEAD", "/sse/gen", &[]);
    assert_eq!(r_head.status, 200);
    assert_eq!(r_head.raw_body, b"0\r\n\r\n");

    // 5. Mid-stream generator throw terminates stream cleanly without killing box
    let r_throw = http_req(api, "GET", "/sse/throw", &[]);
    assert_eq!(r_throw.status, 200);
    assert_eq!(r_throw.decoded_body(), "event: before\ndata: ok\n\n");
    assert_eq!(http_req(api, "GET", "/ping", &[]).decoded_body(), "pong");

    // 6. Early client disconnect cleans up tts_box_sse_streams_active -> 0 without crashing box
    {
        let mut slow = TcpStream::connect_timeout(&api, Duration::from_secs(5)).unwrap();
        slow.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        slow.write_all(b"GET /sse/slow HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(slow);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF before first SSE event");
            if line.contains("data: first") {
                break;
            }
        }
        let (_, active_vals) =
            parse_metrics(&http_req(admin, "GET", "/metrics", &[]).decoded_body());
        assert_eq!(active_vals.get("tts_box_sse_streams_active"), Some(&1.0));
        // Drop reader/socket early!
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut cleaned = false;
    while Instant::now() < deadline {
        let (_, vals) = parse_metrics(&http_req(admin, "GET", "/metrics", &[]).decoded_body());
        if vals.get("tts_box_sse_streams_active") == Some(&0.0) {
            cleaned = true;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(
        cleaned,
        "tts_box_sse_streams_active did not return to 0 after client disconnect"
    );
    // Box and host are still healthy after early disconnect
    let ping = http_req(api, "GET", "/ping", &[]);
    assert_eq!(ping.status, 200);
    assert_eq!(ping.decoded_body(), "pong");

    // 7. Box crash mid-stream terminates HTTP stream cleanly without hanging
    let r_crash = http_req(api, "GET", "/sse/crash", &[]);
    assert_eq!(r_crash.status, 200);
    assert_eq!(r_crash.decoded_body(), "event: dying\ndata: bye\n\n");

    // 8. Verify all 28 /metrics families and final SSE counters
    let m = http_req(admin, "GET", "/metrics", &[]);
    assert_eq!(m.status, 200);
    let (types, values) = parse_metrics(&m.decoded_body());
    for (name, kind) in EXPECTED_28_METRICS {
        assert_eq!(
            types.get(name).map(String::as_str),
            Some(kind),
            "missing/wrong # TYPE for {name}"
        );
    }
    assert_eq!(values.get("tts_box_sse_streams_active"), Some(&0.0));
    assert!(
        values
            .get("tts_box_sse_events_total")
            .copied()
            .unwrap_or(0.0)
            >= 8.0,
        "expected >= 8 streamed SSE events, got {:?}",
        values.get("tts_box_sse_events_total")
    );

    let (code, stderr) = guard.finish_sigterm();
    assert_eq!(code, Some(0), "unexpected exit: {stderr}");
}
