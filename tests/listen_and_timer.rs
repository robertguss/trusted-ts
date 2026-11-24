#[path = "common/boxes.rs"]
mod boxes;
mod common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use boxes::{BOX, beside, installed, pack, runtime};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-slice6-p1-{}-{id}", std::process::id()));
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

fn write_file(dir: &Path, rel: &str, content: &str) -> PathBuf {
    let p = dir.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, content).unwrap();
    p
}

fn raw_http(addr: &str, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request).unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    String::from_utf8(resp).unwrap()
}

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
        "listener {listener_name} did not write address to {}",
        file.display()
    );
}

#[test]
fn engine_snapshot_and_spawn_state_handle_idle_busy_ended_map_and_limits() {
    let dir = TempDir::new();
    let prog = write_file(
        &dir.0,
        "actor.ts",
        r#"
type State = { n: number; tags: string[]; map?: Map<string, number> };
type Msg =
  | { op: "inc"; by: number; tag: string }
  | { op: "spin"; loops: number }
  | { op: "putMap" }
  | { op: "crash" };

export const start: State = { n: 1, tags: ["boot"] };

export function handle(state: State, msg: Msg) {
  if (msg.op === "inc") {
    state.n += msg.by;
    state.tags.push(msg.tag);
    return [state, state.n];
  }
  if (msg.op === "spin") {
    let i = 0;
    while (i < msg.loops) {
      i += 1;
    }
    return [state, i];
  }
  if (msg.op === "putMap") {
    const m = new Map<string, number>([["k", 7]]);
    return [{ n: state.n, tags: state.tags, map: m }, "mapped"];
  }
  const bad: { x: number } | null = null;
  return [state, (bad as unknown as { x: number }).x];
}
"#,
    );
    // Avoid `as` so strict `tts` accepts `actor.ts`:
    write_file(
        &dir.0,
        "actor.ts",
        r#"
type State = { n: number; tags: string[]; kv?: Map<string, number> };
type Msg =
  | { op: "inc"; by: number; tag: string }
  | { op: "spin"; loops: number }
  | { op: "putMap" }
  | { op: "crash" };

function boom(x) {
  return x.prop;
}

export const start: State = { n: 1, tags: ["boot"] };

export function handle(state: State, msg: Msg) {
  if (msg.op === "inc") {
    state.n += msg.by;
    state.tags.push(msg.tag);
    return [state, state.n];
  }
  if (msg.op === "spin") {
    let i = 0;
    while (i < msg.loops) {
      i += 1;
    }
    return [state, i];
  }
  if (msg.op === "putMap") {
    const m = new Map<string, number>([["k", 7]]);
    return [{ n: state.n, tags: state.tags, kv: m }, "mapped"];
  }
  return [state, boom(null)];
}
"#,
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_tts"))
        .args(["run", "--fuel=20", "--line=256", prog.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    fn ask(stdin: &mut impl Write, stdout: &mut impl BufRead, line: &str) -> String {
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut out = String::new();
        stdout.read_line(&mut out).unwrap();
        out.trim_end().to_string()
    }

    // 1. Spawn from custom state, inspect via snapshot, verify stats `handled` stays 0!
    assert_eq!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":1,"op":"spawn","kind":"actor","name":"a1","state":{"n":10,"tags":["from_snap"]}}"#
        ),
        r#"{"id":1,"ok":true}"#
    );
    assert_eq!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":2,"op":"snapshot","name":"a1"}"#
        ),
        r#"{"id":2,"state":{"n":10,"tags":["from_snap"]}}"#
    );
    assert!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":3,"op":"stats","name":"a1"}"#
        )
        .contains(r#""handled":0"#)
    );
    assert_eq!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":4,"op":"send","to":"a1","msg":{"op":"inc","by":5,"tag":"t1"}}"#
        ),
        r#"{"id":4,"reply":15}"#
    );
    assert_eq!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":5,"op":"snapshot","name":"a1"}"#
        ),
        r#"{"id":5,"state":{"n":15,"tags":["from_snap","t1"]}}"#
    );

    // 2. Snapshot while `a1` is paused mid-turn (`--fuel=20`) returns `busy`!
    writeln!(
        stdin,
        r#"{{"id":6,"op":"send","to":"a1","msg":{{"op":"spin","loops":50000}}}}"#
    )
    .unwrap();
    writeln!(stdin, r#"{{"id":7,"op":"snapshot","name":"a1"}}"#).unwrap();
    stdin.flush().unwrap();
    let mut r1 = String::new();
    let mut r2 = String::new();
    stdout.read_line(&mut r1).unwrap();
    stdout.read_line(&mut r2).unwrap();
    let pair = [r1.trim_end(), r2.trim_end()];
    assert!(
        pair.contains(&r#"{"id":7,"error":"busy"}"#),
        "expected busy snapshot while spinning, got: {pair:?}"
    );
    assert!(
        pair.contains(&r#"{"id":6,"reply":50000}"#),
        "expected spin completion, got: {pair:?}"
    );

    // 3. Snapshot of Map-holding state returns `bad_reply`.
    assert_eq!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":8,"op":"send","to":"a1","msg":{"op":"putMap"}}"#
        ),
        r#"{"id":8,"reply":"mapped"}"#
    );
    assert_eq!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":9,"op":"snapshot","name":"a1"}"#
        ),
        r#"{"id":9,"error":"bad_reply"}"#
    );

    // 4. Spawn whose initial `state` exceeds `cap` fails with `no_memory`.
    assert_eq!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":10,"op":"spawn","kind":"actor","name":"tiny","cap":64,"state":{"n":1,"tags":["a","b","c"]}}"#
        ),
        r#"{"id":10,"error":"no_memory"}"#
    );

    // 5. Snapshot of ended actor returns `ended`.
    assert_eq!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":11,"op":"send","to":"a1","msg":{"op":"crash"}}"#
        ),
        r#"{"id":11,"error":"ended","reason":"error"}"#
    );
    assert_eq!(
        ask(
            &mut stdin,
            &mut stdout,
            r#"{"id":12,"op":"snapshot","name":"a1"}"#
        ),
        r#"{"id":12,"error":"ended","reason":"error"}"#
    );

    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn host_serves_inbound_http_listen_with_timers_boxes_and_overload_deadlines() {
    let dir = TempDir::new();
    let adder_box = installed(&pack(
        "adder",
        r#","type":"module","exports":"./index.js""#,
        &[("index.js", "export const double = (n) => n * 2;\n")],
    ));
    let stamp = fs::read_to_string(beside(&adder_box, ".stamp")).unwrap();

    let router_prog = write_file(
        &dir.0,
        "web_router.ts",
        r#"
type In =
  | { from: "caller"; msg: string }
  | { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string }
  | { from: "timer"; tag: number; error?: string };

type State = { hits: number; pendingPath: string };

function readBoxOk(m: { ok?: number; error?: string }): number | undefined {
  return m.ok;
}

function readBoxErr(m: { ok?: number; error?: string }): string {
  return m.error ?? "unknown";
}

export const start: State = { hits: 0, pendingPath: "" };

export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg === "try_timer") {
      return [state, { timer: { afterMs: 5, tag: 99 } }];
    }
    return [state, { reply: state.hits }];
  }
  if (msg.from === "listen") {
    state.hits += 1;
    if (msg.path === "/json") {
      return [
        state,
        {
          reply: {
            status: 201,
            headers: [["x-listener", msg.listener]],
            json: { method: msg.method, body: msg.body, hits: state.hits },
          },
        },
      ];
    }
    if (msg.path === "/workflow") {
      state.pendingPath = msg.path;
      return [state, { timer: { afterMs: 15, tag: 1 } }];
    }
    if (msg.path === "/hang") {
      return [state, { timer: { afterMs: 2000, tag: 2 } }];
    }
    if (msg.path === "/bad_resp") {
      return [state, { reply: { status: 999 } }];
    }
    return [
      state,
      {
        reply: {
          status: 200,
          headers: [["content-type", "text/plain"]],
          body: `hello:${msg.method}:${msg.path}`,
        },
      },
    ];
  }
  if (msg.from === "timer") {
    if (msg.error !== undefined) {
      return [state, { reply: msg.error }];
    }
    if (msg.tag === 1) {
      return [state, { ask: { box: "adder", fn: "double", args: [21], tag: 10 } }];
    }
    return [state, { reply: "timer_done" }];
  }
  const ok = readBoxOk(msg);
  if (ok !== undefined) {
    return [
      state,
      {
        reply: {
          status: 200,
          json: { doubled: ok, via: state.pendingPath },
        },
      },
    ];
  }
  return [state, { reply: { status: 500, body: readBoxErr(msg) } }];
}
"#,
    );

    let ungranted_prog = write_file(
        &dir.0,
        "no_timer_proc.ts",
        r#"
type In =
  | { from: "caller"; msg: string }
  | { from: "timer"; tag: string; error?: string };

export const start: number = 0;

export function handle(state: number, msg: In) {
  if (msg.from === "caller") {
    return [state + 1, { timer: { afterMs: 0, tag: "denied" } }];
  }
  if (msg.error !== undefined) {
    return [state, { reply: `err:${msg.error}` }];
  }
  return [state, { reply: "unexpected_ok" }];
}
"#,
    );

    let timer_order_prog = write_file(
        &dir.0,
        "timer_seq.ts",
        r#"
type In =
  | { from: "caller"; msg: number }
  | { from: "timer"; tag: string; error?: string };

type State = { log: string[] };

export const start: State = { log: [] };

export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    return [state, { timer: { afterMs: msg.msg, tag: `t${msg.msg}` } }];
  }
  if (msg.error !== undefined) {
    return [state, { reply: msg.error }];
  }
  state.log.push(msg.tag);
  return [state, { reply: state.log }];
}
"#,
    );

    let listen_file = dir.0.join("listen_addrs.json");
    let manifest = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{
  "flags": ["--line=4096"],
  "processes": [
    {{ "name": "router", "program": {:?}, "boxes": ["adder"], "timer": true }},
    {{ "name": "ungranted", "program": {:?}, "timer": false }},
    {{ "name": "seq", "program": {:?}, "timer": true }}
  ],
  "listen": [
    {{ "name": "web", "bind": "127.0.0.1:0", "to": "router" }}
  ],
  "boxes": [
    {{ "name": "adder", "folder": {:?}, "lockfile": {:?}, "grant": {{"read":[],"write":[],"env":[],"net":false}} }}
  ],
  "limits": {{
    "deadline": 300,
    "waiting": 2
  }}
}}"#,
            router_prog,
            ungranted_prog,
            timer_order_prog,
            adder_box,
            stamp.trim_end()
        ),
    );

    let mut cmd = Command::new(BOX);
    cmd.args(["host", manifest.to_str().unwrap()]);
    cmd.env("TTS_BOX_LISTEN_FILE", &listen_file);
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd.env("XDG_RUNTIME_DIR", runtime());
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let web_addr = wait_listen_addr(&listen_file, "web");

    // 1. Plain GET and HEAD over HTTP/1.1
    let resp_get = raw_http(
        &web_addr,
        b"GET /hello?x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(resp_get.starts_with("HTTP/1.1 200 OK\r\n"), "{resp_get}");
    assert!(
        resp_get.ends_with("\r\n\r\nhello:GET:/hello?x=1"),
        "{resp_get}"
    );

    let resp_head = raw_http(
        &web_addr,
        b"HEAD /hello HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(resp_head.starts_with("HTTP/1.1 200 OK\r\n"), "{resp_head}");
    assert!(resp_head.contains("Content-Length: 17\r\n"), "{resp_head}");
    assert!(resp_head.ends_with("\r\n\r\n"), "{resp_head}");

    // 2. POST with body -> JSON response + custom header
    let resp_post = raw_http(
        &web_addr,
        b"POST /json HTTP/1.1\r\nHost: localhost\r\nContent-Length: 7\r\n\r\npayload",
    );
    assert!(
        resp_post.starts_with("HTTP/1.1 201 Created\r\n"),
        "{resp_post}"
    );
    assert!(resp_post.contains("x-listener: web\r\n"), "{resp_post}");
    assert!(
        resp_post.contains("content-type: application/json\r\n"),
        "{resp_post}"
    );
    assert!(
        resp_post.contains(r#"{"method":"POST","body":"payload","hits":3}"#),
        "{resp_post}"
    );

    // 3. Multi-step `listen` -> `timer` (15ms) -> `box` (`double(21)`) -> HTTP 200 JSON!
    let resp_wf = raw_http(
        &web_addr,
        b"GET /workflow HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(resp_wf.starts_with("HTTP/1.1 200 OK\r\n"), "{resp_wf}");
    assert!(
        resp_wf.contains(r#"{"doubled":42,"via":"/workflow"}"#),
        "{resp_wf}"
    );

    // 4. Error responses: 400 malformed / unsupported Transfer-Encoding, 413 oversized, 502 bad actor reply, 504 slowloris, 503 waiting cap!
    let resp_400 = raw_http(
        &web_addr,
        b"POST /json HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip\r\n\r\n",
    );
    assert!(
        resp_400.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "{resp_400}"
    );

    let huge = format!(
        "POST /json HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\n{}",
        "A".repeat(5000)
    );
    let resp_413 = raw_http(&web_addr, huge.as_bytes());
    assert!(
        resp_413.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{resp_413}"
    );

    let resp_502 = raw_http(
        &web_addr,
        b"GET /bad_resp HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        resp_502.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "{resp_502}"
    );

    // Hold 2 slowloris sockets (`limits.waiting = 2`) -> 3rd connection gets immediate 503, and the 2 slow sockets get 504 after 300ms!
    let mut slow1 = TcpStream::connect(&web_addr).unwrap();
    let mut slow2 = TcpStream::connect(&web_addr).unwrap();
    slow1.write_all(b"GET /partial ").unwrap();
    slow2.write_all(b"GET /partial ").unwrap();
    thread::sleep(Duration::from_millis(30));

    let resp_503 = raw_http(&web_addr, b"GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        resp_503.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{resp_503}"
    );

    let mut slow1_out = String::new();
    let mut slow2_out = String::new();
    slow1.read_to_string(&mut slow1_out).unwrap();
    slow2.read_to_string(&mut slow2_out).unwrap();
    assert!(
        slow1_out.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
        "{slow1_out}"
    );
    assert!(
        slow2_out.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
        "{slow2_out}"
    );

    // 5. Ungranted timer (`no_timer`), monotonic timer firing order (`60ms` vs `10ms`), and `timer_busy` (`waiting = 2`)!
    writeln!(
        stdin,
        r#"{{"id":1,"op":"send","to":"ungranted","msg":"go"}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line.trim_end(), r#"{"id":1,"reply":"err:no_timer"}"#);

    writeln!(stdin, r#"{{"id":2,"op":"send","to":"seq","msg":80}}"#).unwrap();
    writeln!(stdin, r#"{{"id":3,"op":"send","to":"seq","msg":10}}"#).unwrap();
    writeln!(stdin, r#"{{"id":4,"op":"send","to":"seq","msg":90}}"#).unwrap();
    stdin.flush().unwrap();
    let mut replies = Vec::new();
    for _ in 0..3 {
        let mut l = String::new();
        stdout.read_line(&mut l).unwrap();
        replies.push(l.trim_end().to_string());
    }
    // Request 4 hits `timer_busy` (`waiting = 2`), Request 3 (`10ms`) fires before Request 2 (`80ms`)!
    assert!(
        replies
            .iter()
            .any(|r| r == r#"{"id":4,"reply":"timer_busy"}"#),
        "expected timer_busy on id 4, got: {replies:?}"
    );
    assert!(
        replies
            .iter()
            .any(|r| r == r#"{"id":2,"reply":["t10","t80"]}"#),
        "expected monotonic timer order [t10, t80], got: {replies:?}"
    );

    // 6. Clean SIGTERM shutdown while `listen` is active!
    // SAFETY: `child` is a live un-waited child process spawned in this test.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "expected status 0 on SIGTERM, got {status}"
    );
}
