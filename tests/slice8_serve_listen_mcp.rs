#[path = "common/boxes.rs"]
mod boxes;
mod common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use boxes::{BOX, runtime};

const _: &str = env!("CARGO_BIN_EXE_tts");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-slice8-{tag}-{}-{id}", std::process::id()));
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

fn collect_child(mut child: Child) -> (Option<i32>, String, String) {
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_string(&mut out).unwrap();
    }
    if let Some(mut stderr) = child.stderr.take() {
        stderr.read_to_string(&mut err).unwrap();
    }
    let status = child.wait().unwrap();
    (status.code(), out, err)
}

#[test]
fn serve_refuses_empty_listen_survives_null_or_closed_stdin_drains_sigterm_and_persists_wal() {
    let dir = TempDir::new("serve");
    let prog = write_file(
        &dir.0,
        "svc.ts",
        r#"
type In =
  | { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: { by: number } | null }
  | { from: "timer"; tag: number }
  | { from: "timer"; tag: number; error: string };

type State = { count: number; nextTag: number };

export const start: State = { count: 0, nextTag: 1 };

export function handle(state: State, msg: In) {
  if (msg.from === "listen") {
    if (msg.path === "/inc") {
      const delta = msg.body !== null ? msg.body.by : 1;
      state.count += delta;
      return [state, { reply: { status: 200, json: { count: state.count } } }];
    }
    if (msg.path === "/count") {
      return [state, { reply: { status: 200, json: { count: state.count } } }];
    }
    if (msg.path === "/slow") {
      const tag = state.nextTag;
      state.nextTag += 1;
      return [state, { timer: { afterMs: 250, tag } }];
    }
    if (msg.path === "/hang") {
      const tag = state.nextTag;
      state.nextTag += 1;
      return [state, { timer: { afterMs: 4000, tag } }];
    }
    return [state, { reply: { status: 404, json: { error: "not_found" } } }];
  }
  if ("error" in msg) {
    return [state, { reply: { status: 500, json: { error: msg.error } } }];
  }
  state.count += 10;
  return [state, { reply: { status: 200, json: { drained: true, count: state.count } } }];
}
"#,
    );

    // 1. Refuse empty `listen` (exit 2, empty stdout) and bad CLI flags.
    let empty_mf = write_file(
        &dir.0,
        "empty.json",
        &format!(
            r#"{{"processes":[{{"name":"svc","program":{prog:?},"timer":true}}],"boxes":[]}}"#
        ),
    );
    let refused = Command::new(BOX)
        .args(["serve", empty_mf.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&refused.stderr).starts_with("tts-box: "),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    let bad_cli = Command::new(BOX)
        .args(["serve", "--bad-flag", empty_mf.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(bad_cli.status.code(), Some(2));
    assert!(bad_cli.stdout.is_empty());

    // 2. `tts-box serve --db=...` with `/dev/null` stdin AND closed fd 0, graceful drain on 1st SIGTERM, silent stdout.
    let db_path = dir.0.join("serve.sqlite");
    let listen_file = dir.0.join("listen1.json");
    let mf = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{
  "processes": [
    {{ "name": "svc", "program": {prog:?}, "timer": true }}
  ],
  "listen": [
    {{ "name": "http", "bind": "127.0.0.1:0", "to": "svc", "parse": "json" }}
  ],
  "boxes": [],
  "limits": {{ "deadline": 3000, "waiting": 16, "snapshotEvery": 2 }}
}}"#
        ),
    );

    let mut cmd1 = Command::new(BOX);
    cmd1.args([
        "serve",
        &format!("--db={}", db_path.display()),
        mf.to_str().unwrap(),
    ])
    .env("TTS_BOX_LISTEN_FILE", &listen_file)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd1.env("XDG_RUNTIME_DIR", runtime());
    }
    // Also close fd 0 completely in child pre_exec to prove closed-stdin daemon survival!
    // SAFETY: `libc::close(0)` is async-signal-safe between `fork` and `exec`.
    unsafe {
        cmd1.pre_exec(|| {
            libc::close(0);
            Ok(())
        });
    }
    let child1 = cmd1.spawn().unwrap();
    let addr1 = wait_listen_addr(&listen_file, "http");

    // Mutate state twice over HTTP while stdin is closed.
    let r1 = raw_http(
        &addr1,
        b"POST /inc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\n\r\n{\"by\":3}",
    );
    assert!(r1.contains(r#"{"count":3}"#), "{r1}");
    let r2 = raw_http(
        &addr1,
        b"POST /inc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\n\r\n{\"by\":4}",
    );
    assert!(r2.contains(r#"{"count":7}"#), "{r2}");

    // Start in-flight timer-backed request `/slow` (250ms), then send 1st SIGTERM!
    let mut inflight = TcpStream::connect(&addr1).unwrap();
    inflight
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    inflight
        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    thread::sleep(Duration::from_millis(50));

    // SAFETY: `child1` is a live un-waited child process spawned in this test.
    unsafe {
        libc::kill(child1.id() as i32, libc::SIGTERM);
    }

    // Listener socket must close immediately so new connections are refused while `/slow` is still draining!
    let mut refused_new = false;
    for _ in 0..20 {
        if TcpStream::connect(&addr1).is_err() {
            refused_new = true;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        refused_new,
        "expected new connections to be refused during drain"
    );

    // Meanwhile, the already-accepted `/slow` request completes with 200 OK (`count: 17`)!
    let mut slow_resp = String::new();
    inflight.read_to_string(&mut slow_resp).unwrap();
    drop(inflight);
    assert!(slow_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{slow_resp}");
    assert!(
        slow_resp.contains(r#"{"drained":true,"count":17}"#),
        "{slow_resp}"
    );

    let (code1, out1, err1) = collect_child(child1);
    assert_eq!(code1, Some(0), "stderr: {err1}");
    assert!(
        out1.is_empty(),
        "serve must never write to stdout: {out1:?}"
    );

    // 3. Restart `tts-box serve --db=...` (with `/dev/null` stdin), verify WAL state (`count == 17`),
    //    and verify 2nd SIGTERM aborts an in-flight `/hang` immediately!
    let listen_file2 = dir.0.join("listen2.json");
    let mut cmd2 = Command::new(BOX);
    cmd2.args([
        "serve",
        &format!("--db={}", db_path.display()),
        mf.to_str().unwrap(),
    ])
    .env("TTS_BOX_LISTEN_FILE", &listen_file2)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd2.env("XDG_RUNTIME_DIR", runtime());
    }
    let child2 = cmd2.spawn().unwrap();
    let addr2 = wait_listen_addr(&listen_file2, "http");

    let count_resp = raw_http(&addr2, b"GET /count HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(count_resp.contains(r#"{"count":17}"#), "{count_resp}");

    // Open `/hang` (4000ms timer, 3000ms deadline), send 1st SIGTERM then 2nd SIGTERM -> immediate exit 0!
    let mut hang = TcpStream::connect(&addr2).unwrap();
    hang.write_all(b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    thread::sleep(Duration::from_millis(40));
    let t_sig = Instant::now();
    // SAFETY: `child2` is a live un-waited child process spawned in this test.
    unsafe {
        libc::kill(child2.id() as i32, libc::SIGTERM);
    }
    thread::sleep(Duration::from_millis(30));
    // SAFETY: `child2` has not yet been waited on and remains a valid PID.
    unsafe {
        libc::kill(child2.id() as i32, libc::SIGTERM);
    }
    let (code2, out2, err2) = collect_child(child2);
    let stop_elapsed = t_sig.elapsed();
    assert_eq!(code2, Some(0), "stderr: {err2}");
    assert!(out2.is_empty());
    assert!(
        stop_elapsed < Duration::from_millis(1000),
        "second SIGTERM should exit immediately, took {stop_elapsed:?}"
    );

    // Also verify `tts-box replay` sees `count: 17`!
    let replay_out = Command::new(BOX)
        .args(["replay", mf.to_str().unwrap(), db_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(replay_out.status.code(), Some(0));
    let replay_txt = String::from_utf8(replay_out.stdout).unwrap();
    assert!(replay_txt.contains(r#""count":17"#), "{replay_txt}");
}

#[test]
fn chunked_transfer_encoding_json_parse_400_vs_502_and_log_http() {
    let dir = TempDir::new("chunked-json");

    // Process 1: `json_api` accepts `POST` or `GET` on `json_in`, expects `body: { name: string; tags?: string[] } | null`.
    // Notice `method: "GET" | "POST"` so `DELETE` fails `bad_message` at `["method"]` -> `502`!
    let json_prog = write_file(
        &dir.0,
        "json_api.ts",
        r#"
type Payload = { name: string; tags?: string[] };
type In = {
  from: "listen";
  listener: string;
  method: "GET" | "POST";
  path: string;
  headers: [string, string][];
  body: Payload | null;
};

export const start = 0;

export function handle(state: number, msg: In) {
  const next = state + 1;
  return [
    next,
    {
      reply: {
        status: 200,
        json: { calls: next, method: msg.method, body: msg.body },
      },
    },
  ];
}
"#,
    );

    // Process 2: `text_api` on `parse: "text"` listener expects `body: "ping" | string`?
    // Make `text_strict` expect `body: "ping"` so `"pong"` triggers `bad_message` at `["body"]` on `parse: "text"` -> `502`!
    let text_prog = write_file(
        &dir.0,
        "text_api.ts",
        r#"
type In = {
  from: "listen";
  listener: string;
  method: string;
  path: string;
  headers: [string, string][];
  body: "ping" | "hello world";
};

export const start = 0;

export function handle(state: number, msg: In) {
  return [state + 1, { reply: { status: 200, body: `ack:${msg.body}` } }];
}
"#,
    );

    let listen_file = dir.0.join("addrs.json");
    let mf = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{
  "flags": ["--line=1024", "--json-depth=7"],
  "processes": [
    {{ "name": "json_api", "program": {json_prog:?} }},
    {{ "name": "text_api", "program": {text_prog:?} }}
  ],
  "listen": [
    {{ "name": "json_in", "bind": "127.0.0.1:0", "to": "json_api", "parse": "json" }},
    {{ "name": "text_in", "bind": "127.0.0.1:0", "to": "text_api", "parse": "text" }}
  ],
  "boxes": [],
  "limits": {{ "deadline": 2000, "waiting": 8 }}
}}"#
        ),
    );

    let mut cmd = Command::new(BOX);
    cmd.args(["serve", mf.to_str().unwrap()])
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .env("TTS_BOX_LOG_HTTP", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd.env("XDG_RUNTIME_DIR", runtime());
    }
    let child = cmd.spawn().unwrap();
    let json_addr = wait_listen_addr(&listen_file, "json_in");
    let text_addr = wait_listen_addr(&listen_file, "text_in");

    // 1. Multi-chunk text body with chunk extension and trailer header -> 200 OK
    let r_txt = raw_http(
        &text_addr,
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=a\r\nhello\r\n6\r\n world\r\n0\r\nX-Trail: 1\r\n\r\n",
    );
    assert!(r_txt.starts_with("HTTP/1.1 200 OK\r\n"), "{r_txt}");
    assert!(r_txt.ends_with("\r\n\r\nack:hello world"), "{r_txt}");

    // 2. `parse: "text"` `bad_message` at `["body"]` ("pong" != "ping" | "hello world") -> 502 Bad Gateway!
    let r_txt_502 = raw_http(
        &text_addr,
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\npong",
    );
    assert!(
        r_txt_502.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "{r_txt_502}"
    );

    // 3. Multi-chunk pretty-printed multi-line JSON body on `parse: "json"` -> compacted single-line NDJSON -> 200 OK!
    let pretty_json =
        "{\n  \"name\": \"alice\\nbob\",\r\n  \"tags\": [\n    \"x\",\n    \"y\"\n  ]\n}";
    let split = pretty_json.len() / 2;
    let (c1, c2) = pretty_json.split_at(split);
    let chunked_pretty = format!(
        "POST /users HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: CHUNKED\r\n\r\n{:x};part=1\r\n{c1}\r\n{:x}\r\n{c2}\r\n0\r\n\r\n",
        c1.len(),
        c2.len()
    );
    let r_json_ok = raw_http(&json_addr, chunked_pretty.as_bytes());
    assert!(r_json_ok.starts_with("HTTP/1.1 200 OK\r\n"), "{r_json_ok}");
    assert!(
        r_json_ok.contains(
            r#"{"calls":1,"method":"POST","body":{"name":"alice\nbob","tags":["x","y"]}}"#
        ),
        "{r_json_ok}"
    );

    // 4. Empty 0-byte body on `parse: "json"` (`GET` and chunked `0\r\n\r\n`) -> `body: null`!
    let r_get_null = raw_http(
        &json_addr,
        b"GET /users HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        r_get_null.contains(r#"{"calls":2,"method":"GET","body":null}"#),
        "{r_get_null}"
    );
    let r_chunk_empty = raw_http(
        &json_addr,
        b"POST /users HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    assert!(
        r_chunk_empty.contains(r#"{"calls":3,"method":"POST","body":null}"#),
        "{r_chunk_empty}"
    );

    // 5. Invalid JSON, depth overflow (`> 5`), schema mismatch at `body` (object missing `name`, extra key, or scalar `42`),
    //    dual CL+TE, multiple TE, non-chunked TE, malformed chunk -> ALL 400 Bad Request, leaving `calls == 3`!
    for bad_req in [
        &b"POST /users HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n{bad!"[..],
        &b"POST /users HTTP/1.1\r\nHost: localhost\r\nContent-Length: 17\r\n\r\n[[[[[[[[1]]]]]]]]"[..],
        &b"POST /users HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\n\r\n{\"wrong\":1}"[..],
        &b"POST /users HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n42"[..],
        &b"POST /users HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
        &b"POST /users HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
        &b"POST /users HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: deflate\r\n\r\n"[..],
        &b"POST /users HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nGG\r\nxx\r\n0\r\n\r\n"[..],
    ] {
        let resp = raw_http(&json_addr, bad_req);
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "expected 400 for {:?}, got: {resp}",
            String::from_utf8_lossy(bad_req)
        );
    }

    // 6. Non-body `bad_message` on `parse: "json"` (`DELETE` fails `method: "GET" | "POST"`, so `at: ["method"]`) -> 502 Bad Gateway!
    let r_method_502 = raw_http(
        &json_addr,
        b"DELETE /users HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        r_method_502.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "{r_method_502}"
    );

    // 7. Oversize chunked request (`> --line=1024`) -> 413 Payload Too Large!
    let big_body = "x".repeat(1100);
    let big_chunked = format!(
        "POST /users HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{big_body}\r\n0\r\n\r\n",
        big_body.len()
    );
    let r_413 = raw_http(&json_addr, big_chunked.as_bytes());
    assert!(
        r_413.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{r_413}"
    );

    // Confirm actor state was untouched by all 400/413/502 rejections (`calls` moves cleanly from 3 to 4)!
    let r_after = raw_http(
        &json_addr,
        b"GET /check HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(
        r_after.contains(r#"{"calls":4,"method":"GET","body":null}"#),
        "{r_after}"
    );

    // SAFETY: `child` is a live un-waited child process spawned in this test.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let (code, stdout, stderr) = collect_child(child);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.is_empty(),
        "TTS_BOX_LOG_HTTP must never write to stdout: {stdout:?}"
    );
    assert!(
        stderr.contains("listen json_in POST /users -> 200 ")
            && stderr.contains("listen json_in POST /users -> 400 ")
            && stderr.contains("listen json_in DELETE /users -> 502 ")
            && stderr.contains("listen text_in POST /echo -> 200 "),
        "missing expected HTTP access logs in stderr:\n{stderr}"
    );
}

#[test]
fn mcp_descriptions_refusals_and_root_object_schemas_work_end_to_end() {
    let dir = TempDir::new("mcp-v8");

    // 1. Single `{ from: "caller"; msg: A | B }` with leading JSDoc on `export function handle`.
    let single_union_ts = write_file(
        &dir.0,
        "single_union.ts",
        r#"
type Cmd = { op: "add"; a: number; b: number } | { op: "reset" };
type In = { from: "caller"; msg: Cmd };

export const start = 0;

/**
 * Add two numbers or reset the accumulator.
 */
export function handle(state: number, msg: In) {
  if (msg.msg.op === "add") {
    const next = state + msg.msg.a + msg.msg.b;
    return [next, { reply: next }];
  }
  return [0, { reply: 0 }];
}
"#,
    );

    // 2. Nested union-of-objects caller schema (manifest `description` overrides JSDoc).
    let multi_caller_ts = write_file(
        &dir.0,
        "multi_caller.ts",
        r#"
type ReadCmd = { kind: "ping" } | { kind: "meta"; tags: string[] };
type WriteCmd = { kind: "echo"; text: string };
type In = { from: "caller"; msg: ReadCmd | WriteCmd };

export const start = 0;

/** Fallback JSDoc that should be overridden when manifest sets description */
export function handle(state: number, msg: In) {
  if (msg.msg.kind === "ping") {
    return [state + 1, { reply: "pong" }];
  }
  if (msg.msg.kind === "meta") {
    return [state + 1, { reply: msg.msg.tags.length }];
  }
  return [state + 1, { reply: msg.msg.text }];
}
"#,
    );

    // 3. Non-object primitive caller schema with no description and no JSDoc (backward-compatible).
    let scalar_ts = write_file(
        &dir.0,
        "scalar.ts",
        r#"
export const start = 0;
export function handle(state: number, msg: { from: "caller"; msg: number | string }) {
  return [state + 1, { reply: msg.msg }];
}
"#,
    );

    // Refusals: empty description (`""`) and `> 512` UTF-8 bytes exit 2 with empty stdout.
    for bad_desc in [r#""""#.to_string(), format!(r#""{}""#, "d".repeat(513))] {
        let bad_mf = write_file(
            &dir.0,
            "bad_desc.json",
            &format!(
                r#"{{"processes":[{{"name":"t","program":{single_union_ts:?},"description":{bad_desc}}}],"boxes":[]}}"#
            ),
        );
        let out = Command::new(BOX)
            .args(["mcp", bad_mf.to_str().unwrap()])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
    }

    let ok_mf = write_file(
        &dir.0,
        "ok_mcp.json",
        &format!(
            r#"{{
  "processes": [
    {{ "name": "calc", "program": {single_union_ts:?} }},
    {{ "name": "multi", "program": {multi_caller_ts:?}, "description": "Explicit manifest description" }},
    {{ "name": "scalar", "program": {scalar_ts:?} }}
  ],
  "boxes": []
}}"#
        ),
    );

    let mut child = Command::new(BOX)
        .args(["mcp", ok_mf.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}"#).unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let listed = line.trim_end();

    // `calc`: JSDoc description + root `"type":"object","anyOf":[`
    assert!(
        listed.contains(r#"{"name":"calc","description":"Add two numbers or reset the accumulator.","inputSchema":{"type":"object","anyOf":["#),
        "{listed}"
    );
    // `multi`: manifest description overrides JSDoc + root `"type":"object","anyOf":[`
    assert!(
        listed.contains(r#"{"name":"multi","description":"Explicit manifest description","inputSchema":{"type":"object","anyOf":["#),
        "{listed}"
    );
    // `scalar`: no `"description"` field, and non-object schema has NO `"type":"object"`
    assert!(
        listed.contains(
            r#"{"name":"scalar","inputSchema":{"anyOf":[{"type":"number"},{"type":"string"}]}}"#
        ),
        "{listed}"
    );

    drop(stdin);
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

#[test]
fn upgraded_ops_desk_runs_end_to_end_under_serve_and_mcp() {
    let dir = TempDir::new("ops-desk-e2e");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let desk_ts = repo_root.join("examples/ops-desk/desk.ts");
    let board_ts = repo_root.join("examples/ops-desk/board.ts");
    let db_path = dir.0.join("ops-desk.sqlite");
    let listen_file = dir.0.join("ops-listen.json");

    // Mirror `examples/ops-desk/manifest.json` with ephemeral port `127.0.0.1:0` so parallel tests never conflict.
    let mf = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{
  "flags": ["--cap=1048576"],
  "processes": [
    {{
      "name": "desk",
      "program": {desk_ts:?},
      "peers": ["board:*"],
      "timer": true
    }}
  ],
  "pools": [
    {{
      "name": "board",
      "program": {board_ts:?},
      "cap": 262144,
      "allowLabels": ["internal"],
      "kv": ["tickets"]
    }}
  ],
  "listen": [
    {{
      "name": "http",
      "bind": "127.0.0.1:0",
      "to": "desk",
      "parse": "json"
    }}
  ],
  "boxes": [],
  "kv": [{{"name": "tickets"}}],
  "limits": {{
    "deadline": 5000,
    "waiting": 64,
    "snapshotEvery": 50
  }}
}}"#
        ),
    );

    // Phase 1: Run `ops-desk` under `tts-box serve --db=...`
    let mut serve_cmd = Command::new(BOX);
    serve_cmd
        .args([
            "serve",
            &format!("--db={}", db_path.display()),
            mf.to_str().unwrap(),
        ])
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        serve_cmd.env("XDG_RUNTIME_DIR", runtime());
    }
    let serve_child = serve_cmd.spawn().unwrap();
    let addr = wait_listen_addr(&listen_file, "http");

    let health = raw_http(&addr, b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(health.starts_with("HTTP/1.1 200 OK\r\n"), "{health}");
    assert!(health.contains(r#""ok":true"#), "{health}");

    // JSON POST (pretty-printed & chunked) creates task #1 with redacted internal note!
    let create_body = "{\n  \"title\": \"Fix OOM in worker\",\n  \"severity\": 1,\n  \"note\": \"ops-secret-canary-xyz\"\n}";
    let create_req = format!(
        "POST /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{create_body}\r\n0\r\n\r\n",
        create_body.len()
    );
    let created = raw_http(&addr, create_req.as_bytes());
    assert!(created.starts_with("HTTP/1.1 200 OK\r\n"), "{created}");
    assert!(
        created.contains(r#""title":"Fix OOM in worker""#),
        "{created}"
    );
    assert!(
        created.contains(r#""auditNote":"[redacted:21c]""#),
        "{created}"
    );
    assert!(!created.contains("ops-secret-canary-xyz"), "{created}");

    // GET /projects/alpha/tasks lists the created ticket
    let listed = raw_http(
        &addr,
        b"GET /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(listed.starts_with("HTTP/1.1 200 OK\r\n"), "{listed}");
    assert!(listed.contains(r#""open":1"#), "{listed}");

    // Empty body on POST -> 400 (`missing_body`); malformed JSON -> 400; schema-invalid JSON -> 400!
    for bad in [
        &b"POST /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"[..],
        &b"POST /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n{oops"[..],
        &b"POST /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\n\r\n{\"title\":123}"[..],
        &b"POST /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\n\r\n{\"extra\":123}"[..],
    ] {
        let resp = raw_http(&addr, bad);
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "expected 400 for {:?}, got: {resp}",
            String::from_utf8_lossy(bad)
        );
    }

    // SAFETY: `serve_child` is a live un-waited child process spawned in this test.
    unsafe {
        libc::kill(serve_child.id() as i32, libc::SIGTERM);
    }
    let (serve_code, serve_out, serve_err) = collect_child(serve_child);
    assert_eq!(serve_code, Some(0), "{serve_err}");
    assert!(serve_out.is_empty());

    // Phase 2: Start `tts-box mcp --db=...` on the same SQLite WAL and exercise `initialize`, `tools/list`, and `tools/call`!
    let listen_file2 = dir.0.join("ops-listen-mcp.json");
    let mut mcp_cmd = Command::new(BOX);
    mcp_cmd
        .args([
            "mcp",
            &format!("--db={}", db_path.display()),
            mf.to_str().unwrap(),
        ])
        .env("TTS_BOX_LISTEN_FILE", &listen_file2)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        mcp_cmd.env("XDG_RUNTIME_DIR", runtime());
    }
    let mut mcp_child = mcp_cmd.spawn().unwrap();
    let mut stdin = mcp_child.stdin.take().unwrap();
    let mut stdout = BufReader::new(mcp_child.stdout.take().unwrap());

    let mut rpc = |req: &str| -> String {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut out = String::new();
        stdout.read_line(&mut out).unwrap();
        out.trim_end().to_string()
    };

    let init = rpc(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"ops","version":"1.0"}}}"#,
    );
    assert!(init.contains(r#""protocolVersion":"2025-03-26""#), "{init}");

    let tools = rpc(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    assert!(
        tools.contains(r#"{"name":"desk","description":"Triage incident and project tasks across MCP and HTTP, routing per-project tickets to isolated board actors and scheduling SLA timers.","inputSchema":{"type":"object","anyOf":["#),
        "{tools}"
    );

    // `list` via MCP sees ticket #1 persisted during the `tts-box serve` run!
    let list_call = rpc(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"desk","arguments":{"op":"list","project":"alpha"}}}"#,
    );
    assert!(
        list_call.contains(r#""isError":false"#) && list_call.contains("Fix OOM in worker"),
        "{list_call}"
    );

    // `advance` ticket #1 to `in_progress` and schedule an SLA timer via MCP!
    let adv_call = rpc(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"desk","arguments":{"op":"advance","project":"alpha","id":1,"to":"in_progress"}}}"#,
    );
    assert!(
        adv_call.contains(r#""isError":false"#) && adv_call.contains("inProgress"),
        "{adv_call}"
    );

    let sla_call = rpc(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"desk","arguments":{"op":"schedule_sla","project":"alpha","severity":1}}}"#,
    );
    assert!(
        sla_call.contains(r#""isError":false"#) && sla_call.contains(r#"slaTimersFired\":1"#),
        "{sla_call}"
    );

    drop(stdin);
    let (mcp_code, _, mcp_err) = collect_child(mcp_child);
    assert_eq!(mcp_code, Some(0), "{mcp_err}");
}
