#![cfg(any(target_os = "linux", target_os = "macos"))]

#[path = "common/boxes.rs"]
mod boxes;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use boxes::{BOX, beside, fresh, installed, node, pack};

const ACTOR: &str = r#"
type Msg =
  | { from: "caller"; msg: { fn: string; args: number[] } }
  | { from: "box"; tag: number; ok: string | number }
  | { from: "box"; tag: number; error: string; code?: string; text?: string }
  | { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string };
export const start = 0;
export function handle(state: number, msg: Msg) {
  if (msg.from === "caller") {
    return [state, { ask: { box: "ipc", fn: msg.msg.fn, args: msg.msg.args, tag: 0 } }];
  }
  if (msg.from === "listen") {
    const fn = msg.path === "/large" ? "largeChunk" : "stream";
    return [state, { reply: { status: 200, streamBox: { box: "ipc", fn, args: [] } } }];
  }
  return [state, { reply: msg }];
}
"#;

const ADAPTER: &str = r#"
import { writeSync } from 'node:fs';
export const pid = () => process.pid;
export const wait = (ms) => new Promise((resolve) => setTimeout(() => resolve('late'), ms));
export const large = (size) => 'x'.repeat(size);
export const hang = () => new Promise(() => {});
export const stall = () => { for (;;) {} };
export const corrupt = () => { writeSync(1, 'corrupt'); };
export const flood = () => { writeSync(1, Buffer.alloc(1048576, 120)); };
export const backpressure = () => {
  setTimeout(() => console.log('timer-ran'), 25);
  return 'x'.repeat(2097152);
};
let cleaned = 0;
export const cleanupCount = () => cleaned;
export async function* stream() {
  try {
    yield 'first';
    for (;;) {
      await new Promise((resolve) => setTimeout(resolve, 35));
      yield 'next';
    }
  } finally {
    cleaned++;
  }
}
export async function* largeChunk() {
  yield 'before-large';
  yield 'x'.repeat(8192);
  yield 'after-large';
}
"#;

const WAIT: Duration = Duration::from_secs(3);

fn fixture() -> &'static PathBuf {
    static FOLDER: OnceLock<PathBuf> = OnceLock::new();
    FOLDER.get_or_init(|| {
        installed(&pack(
            "framed-fixture",
            r#","type":"module","exports":"./index.js""#,
            &[("index.js", ADAPTER)],
        ))
    })
}

struct Session {
    child: Child,
    input: Option<ChildStdin>,
    output: Receiver<String>,
    reader: Option<JoinHandle<()>>,
    seen: HashMap<u64, String>,
    listen_file: PathBuf,
}

impl Session {
    fn start(line: usize, deadline_ms: u64) -> Self {
        let path = fresh("framed-host");
        let folder = fixture();
        let stamp = fs::read_to_string(beside(folder, ".stamp")).unwrap();
        let manifest = path.join("manifest.json");
        let listen_file = path.join("listen.json");
        fs::write(path.join("actor.ts"), ACTOR).unwrap();
        let linux = if cfg!(target_os = "linux") {
            r#","addressSpace":2147483648"#
        } else {
            ""
        };
        fs::write(
            &manifest,
            format!(
                r#"{{
                    "processes":[{{"name":"actor","program":"actor.ts","boxes":["ipc"]}}],
                    "boxes":[{{"name":"ipc","folder":"{}","lockfile":"{}","grant":{{"read":[],"write":[],"env":[],"net":false}}}}],
                    "listen":[{{"name":"api","bind":"127.0.0.1:0","mode":"http","to":"actor"}}],
                    "limits":{{"maxLine":{line},"deadline":{deadline_ms}{linux}}}
                }}"#,
                folder.display(),
                stamp.trim()
            ),
        )
        .unwrap();
        let mut child = Command::new(BOX)
            .arg("host")
            .arg(manifest)
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, output) = mpsc::channel();
        let pipe = child.stdout.take().unwrap();
        let reader = thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            input: child.stdin.take(),
            child,
            output,
            reader: Some(reader),
            seen: HashMap::new(),
            listen_file,
        }
    }

    fn send(&mut self, id: u64, function: &str, args: &str) {
        writeln!(
            self.input.as_mut().unwrap(),
            r#"{{"id":{id},"op":"send","to":"actor","msg":{{"fn":"{function}","args":{args}}}}}"#
        )
        .unwrap();
    }

    fn read(&mut self, id: u64) -> String {
        loop {
            if let Some(line) = self.seen.remove(&id) {
                return line;
            }
            let line = self.output.recv_timeout(WAIT).expect("host reply deadline");
            let received = line
                .strip_prefix(r#"{"id":"#)
                .and_then(|line| line.split_once(','))
                .and_then(|(id, _)| id.parse().ok())
                .unwrap_or_else(|| panic!("unexpected reply: {line}"));
            assert!(self.seen.insert(received, line).is_none());
        }
    }

    fn call(&mut self, id: u64, function: &str, args: &str) -> String {
        self.send(id, function, args);
        self.read(id)
    }

    fn pid(&mut self, id: u64) -> u32 {
        number(&self.call(id, "pid", "[]"))
    }

    fn connect(&self, path: &str) -> TcpStream {
        let addr = fs::read_to_string(&self.listen_file).unwrap();
        let addr = addr.split('"').nth(3).unwrap();
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        write!(stream, "GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
        stream
    }

    fn disconnect_after_first_event(&self) {
        let mut stream = BufReader::new(self.connect("/"));
        loop {
            let mut line = String::new();
            assert!(stream.read_line(&mut line).unwrap() > 0);
            if line.trim_end() == "data: first" {
                return;
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        drop(self.input.take());
        if thread::panicking() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            reader.join().unwrap();
        }
    }
}

fn number(line: &str) -> u32 {
    line.split_once(r#""ok":"#)
        .and_then(|(_, value)| value.split_once('}'))
        .and_then(|(value, _)| value.parse().ok())
        .unwrap_or_else(|| panic!("expected a numeric reply: {line}"))
}

fn expect_error(line: &str, code: &str) {
    assert!(line.contains(&format!(r#""error":"{code}""#)), "{line}");
}

fn wait_until(max: Duration, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + max;
    while !done() {
        assert!(Instant::now() < until, "condition did not become true");
        thread::sleep(Duration::from_millis(10));
    }
}

fn pid_is_gone(pid: u32) -> bool {
    !Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "pid="])
        .stdout(Stdio::null())
        .status()
        .unwrap()
        .success()
}

#[test]
fn slow_and_oversized_calls_leave_concurrent_calls_and_the_box_alive() {
    let mut host = Session::start(4096, 250);
    let pid = host.pid(1);
    host.send(2, "wait", "[420]");
    host.send(3, "pid", "[]");
    assert_eq!(number(&host.read(3)), pid);
    expect_error(&host.read(2), "timeout");
    host.send(4, "large", "[5000]");
    host.send(5, "pid", "[]");
    expect_error(&host.read(4), "too_large");
    assert_eq!(number(&host.read(5)), pid);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(host.pid(6), pid);
}

#[test]
fn a_large_framed_reply_completes_alongside_a_small_call() {
    let mut host = Session::start(1_048_576, 1500);
    let pid = host.pid(1);
    host.send(2, "large", "[524288]");
    host.send(3, "pid", "[]");
    assert_eq!(number(&host.read(3)), pid);
    let large = host.read(2);
    let (value, _) = large
        .split_once(r#""ok":""#)
        .unwrap()
        .1
        .split_once('"')
        .unwrap();
    assert_eq!(value.len(), 524_288);
    assert!(value.bytes().all(|byte| byte == b'x'));
}

#[test]
fn ndjson_backpressure_keeps_the_event_loop_alive_and_flushes_at_eof() {
    let mut child = Command::new(node())
        .arg(fixture().join("entry.mjs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, r#"{{"id":1,"fn":"backpressure","args":[]}}"#).unwrap();
    drop(input);
    let (tx, rx) = mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    let reader = thread::spawn(move || {
        let mut notice = String::new();
        BufReader::new(stderr).read_line(&mut notice).unwrap();
        tx.send(notice).unwrap();
    });
    let notice = rx.recv_timeout(WAIT);
    if notice.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert_eq!(notice.unwrap().trim(), "timer-ran");
    let out = child.wait_with_output().unwrap();
    reader.join().unwrap();
    assert!(out.status.success());
    let reply = out.stdout.strip_prefix(br#"{"id":1,"reply":""#).unwrap();
    let value = reply.strip_suffix(b"\"}\n").unwrap();
    assert_eq!(value.len(), 2_097_152);
    assert!(value.iter().all(|&byte| byte == b'x'));
}

#[test]
fn disconnect_cancels_the_generator_and_oversized_sse_chunks_end_only_their_stream() {
    let mut host = Session::start(4096, 3000);
    let pid = host.pid(1);
    host.disconnect_after_first_event();
    let mut id = 2;
    wait_until(Duration::from_secs(1), || {
        id += 1;
        number(&host.call(id, "cleanupCount", "[]")) == 1
    });
    let mut stream = host.connect("/large");
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.contains("data: before-large"), "{response}");
    assert!(!response.contains("data: after-large"));
    assert!(response.ends_with("0\r\n\r\n"));
    assert_eq!(host.pid(id + 1), pid);
}

#[test]
fn ten_sse_disconnects_clean_up_without_exhausting_the_orphan_budget() {
    let mut host = Session::start(4096, 3000);
    let pid = host.pid(1);
    let mut id = 1;
    for expected in 1..=10 {
        host.disconnect_after_first_event();
        wait_until(Duration::from_secs(1), || {
            id += 1;
            number(&host.call(id, "cleanupCount", "[]")) == expected
        });
        id += 1;
        assert_eq!(host.pid(id), pid);
    }
}

#[test]
fn ten_slow_calls_that_settle_after_timeout_release_the_orphan_budget() {
    let mut host = Session::start(4096, 250);
    let pid = host.pid(1);
    for id in (2..=20).step_by(2) {
        expect_error(&host.call(id, "wait", "[350]"), "timeout");
        assert_eq!(host.pid(id + 1), pid);
        thread::sleep(Duration::from_millis(150));
    }
    assert_eq!(host.pid(22), pid);
}

#[test]
fn a_cpu_stall_is_killed_when_the_pong_deadline_expires() {
    let mut host = Session::start(4096, 300);
    let pid = host.pid(1);
    let started = Instant::now();
    expect_error(&host.call(2, "stall", "[]"), "timeout");
    wait_until(Duration::from_millis(650), || pid_is_gone(pid));
    assert!(started.elapsed() < Duration::from_secs(1));
    expect_error(&host.call(3, "pid", "[]"), "box_dead");
}

#[test]
fn three_consecutive_hangs_kill_an_otherwise_responsive_box() {
    let mut host = Session::start(4096, 250);
    let pid = host.pid(1);
    for id in 2..=4 {
        expect_error(&host.call(id, "hang", "[]"), "timeout");
        if id < 4 {
            assert!(!pid_is_gone(pid));
        }
    }
    expect_error(&host.call(5, "pid", "[]"), "box_dead");
    wait_until(Duration::from_secs(1), || pid_is_gone(pid));
}

#[test]
fn orphan_budget_caps_hangs_even_when_healthy_replies_reset_the_timeout_streak() {
    let mut host = Session::start(4096, 250);
    let pid = host.pid(1);
    for id in (2..=18).step_by(2) {
        expect_error(&host.call(id, "hang", "[]"), "timeout");
        if id < 18 {
            assert_eq!(host.pid(id + 1), pid);
        }
    }
    expect_error(&host.call(19, "pid", "[]"), "box_dead");
    wait_until(Duration::from_secs(1), || pid_is_gone(pid));
}

#[test]
fn raw_corruption_and_flood_kill_the_box_before_any_request_deadline() {
    for fault in ["corrupt", "flood"] {
        let mut host = Session::start(4096, 3000);
        let pid = host.pid(1);
        let started = Instant::now();
        expect_error(&host.call(2, fault, "[]"), "box_dead");
        wait_until(Duration::from_millis(650), || pid_is_gone(pid));
        assert!(started.elapsed() < Duration::from_secs(1));
        expect_error(&host.call(3, "pid", "[]"), "box_dead");
    }
}
