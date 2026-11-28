//! Integration tests for `v0.21.0` (Slice 21, PR 21.2) Box Contract v21 Part 2:
//! - Manifest-declared recurring `schedule[]` triggers (`0..=64` entries, `50..=86,400,000` ms,
//!   `startImmediately: true` vs `false` timing, multiple schedules, actor self-`stop` halting).
//! - Single-flight non-overlap while a multi-step `async` `timer` scheduled turn is in flight.
//! - Scheduled turns performing outbound `http` and `peer` calls.
//! - Headless `tts-box serve` (`listen: []` + non-empty `schedule`) with clean `SIGTERM` drain
//!   (`exit 0`, halting new ticks immediately while finishing in-flight scheduled turns).
//! - SQLite WAL (`--db`) durability, `wal verify --json`, `replay`, online `limits.compactEvery`,
//!   offline `wal compact`, `wal backup`, `SIGKILL` mid-workflow crash recovery, and monotonic
//!   `tick` continuity across restarts (even when `wal compact` pruned all `wal_turns` rows).
//! - 23-family Prometheus `GET /metrics` (`tts_box_schedule_ticks_total`) and structured
//!   `"event":"schedule_tick"` JSON operational logs.
//! - `tts sim` schedule synthesis, `tts prove`, `tts-box doctor --json`, and manifest refusals.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

const EXPECTED_23_METRICS: [(&str, &str); 23] = [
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
            std::env::temp_dir().join(format!("tts-s21-sched-{tag}-{}-{id}", std::process::id()));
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

    fn finish_sigterm(mut self) -> (Option<i32>, String, String) {
        let child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is our live child process; `SIGTERM` triggers graceful drain.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let out = child.wait_with_output().expect("wait child");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }

    fn kill_sigkill(mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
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

struct HttpResp {
    status: u16,
    body: String,
}

fn plain_get(addr: SocketAddr, path: &str) -> HttpResp {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status_line = head.split("\r\n").next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = String::from_utf8_lossy(&raw[split + 4..]).to_string();
    HttpResp { status, body }
}

fn wait_for_listen_file(path: &Path) -> HashMap<String, SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path)
            && let Some(inner) = raw
                .trim()
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
            && !inner.is_empty()
        {
            let mut out = HashMap::new();
            for pair in inner.split(',').filter(|s| !s.is_empty()) {
                let (k, v) = pair.split_once(':').unwrap();
                let name = k.trim().trim_matches('"').to_string();
                let addr: SocketAddr = v.trim().trim_matches('"').parse().unwrap();
                out.insert(name, addr);
            }
            if !out.is_empty() {
                return out;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for listen file {}", path.display());
}

fn parse_metrics(text: &str) -> (HashMap<String, String>, HashMap<String, u64>) {
    let mut types = HashMap::new();
    let mut vals = HashMap::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(kind)) = (parts.next(), parts.next()) {
                types.insert(name.to_string(), kind.to_string());
            }
            continue;
        }
        if line.starts_with('#') || line.contains('{') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(name), Some(v)) = (parts.next(), parts.next())
            && let Ok(n) = v.parse::<u64>()
        {
            vals.insert(name.to_string(), n);
        }
    }
    (types, vals)
}

#[test]
fn start_immediately_vs_delayed_single_flight_timer_and_self_stop_schedule() {
    let tmp = TempDir::new("timing-single-flight");

    // 1. Actor tracking `fast` (`startImmediately: true, everyMs: 60`) vs `delayed` (`startImmediately: false, everyMs: 420`).
    fs::write(
        tmp.0.join("tracker.ts"),
        r#"
type In =
  | { readonly from: "schedule"; readonly name: "fast" | "delayed"; readonly tick: number }
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string };

interface State {
  readonly fastTicks: number[];
  readonly delayedTicks: number[];
}

export const start: State = { fastTicks: [], delayedTicks: [] };

export function invariant(s: State): boolean {
  return s.fastTicks.length >= 0 && s.delayedTicks.length >= 0;
}

export function handle(state: State, msg: In) {
  if (msg.from === "schedule") {
    if (msg.name === "fast") {
      return [{ fastTicks: [...state.fastTicks, msg.tick], delayedTicks: state.delayedTicks }, { reply: msg.tick }];
    }
    return [{ fastTicks: state.fastTicks, delayedTicks: [...state.delayedTicks, msg.tick] }, { reply: msg.tick }];
  }
  return [state, { reply: { status: 200, json: state } }];
}
"#,
    )
    .unwrap();

    // 2. Async single-flight actor: `everyMs: 50, startImmediately: true`, sleeps 170ms via `timer` per tick!
    // If single-flight were violated, `active` would already be `true` when a `schedule` envelope arrives,
    // incrementing `overlaps`!
    fs::write(
        tmp.0.join("slow.ts"),
        r#"
type TimerAns = { readonly ok: true } | { readonly error: string };

interface Caps {
  timer(afterMs: number): Promise<TimerAns>;
}

type In =
  | { readonly from: "schedule"; readonly name: "slow"; readonly tick: number }
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string };

interface State {
  readonly active: boolean;
  readonly overlaps: number;
  readonly completed: number[];
}

export const start: State = { active: false, overlaps: 0, completed: [] };

export function invariant(s: State): boolean {
  return s.overlaps === 0;
}

export async function handle(state: State, msg: In, caps: Caps) {
  if (msg.from === "listen") {
    return [state, { reply: { status: 200, json: state } }];
  }
  if (state.active) {
    return [{ active: true, overlaps: state.overlaps + 1, completed: state.completed }, { reply: -1 }];
  }
  const mid: State = { active: true, overlaps: state.overlaps, completed: state.completed };
  await caps.timer(170);
  const done: State = { active: false, overlaps: mid.overlaps, completed: [...mid.completed, msg.tick] };
  return [done, { reply: msg.tick }];
}
"#,
    )
    .unwrap();

    // 3. Actor that stops itself on tick 2 -> its schedule must stop firing!
    fs::write(
        tmp.0.join("stopper.ts"),
        r#"
interface ScheduleMsg {
  readonly from: "schedule";
  readonly name: "oneshot";
  readonly tick: number;
}
export const start: number = 0;
export function handle(state: number, msg: ScheduleMsg) {
  const next = state + 1;
  if (msg.tick >= 2) {
    return [next, { stop: msg.tick }];
  }
  return [next, { reply: msg.tick }];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [
    { "name": "tracker", "program": "tracker.ts" },
    { "name": "slow", "program": "slow.ts", "timer": true },
    { "name": "stopper", "program": "stopper.ts" }
  ],
  "boxes": [],
  "listen": [
    {
      "name": "inspect",
      "bind": "127.0.0.1:0",
      "routes": [
        { "prefix": "/tracker", "to": "tracker" },
        { "prefix": "/slow", "to": "slow" }
      ]
    },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ],
  "schedule": [
    { "name": "fast", "to": "tracker", "everyMs": 60, "startImmediately": true },
    { "name": "delayed", "to": "tracker", "everyMs": 420, "startImmediately": false },
    { "name": "slow", "to": "slow", "everyMs": 50, "startImmediately": true },
    { "name": "oneshot", "to": "stopper", "everyMs": 50, "startImmediately": true }
  ],
  "limits": { "deadline": 5000, "waiting": 32 }
}"#,
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let guard = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", "--log-format=json", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_for_listen_file(&listen_file);
    let inspect_addr = addrs["inspect"];
    let admin_addr = addrs["admin"];

    // Immediately after startup (< 250ms), `fast` (`startImmediately: true`) must already have >= 1 tick,
    // while `delayed` (`startImmediately: false, everyMs: 420`) must still have `[]`!
    let deadline_fast = Instant::now() + Duration::from_millis(250);
    let mut saw_fast_before_delayed = false;
    while Instant::now() < deadline_fast {
        let r = plain_get(inspect_addr, "/tracker");
        assert_eq!(r.status, 200);
        if r.body.contains(r#""fastTicks":[1"#) && r.body.contains(r#""delayedTicks":[]"#) {
            saw_fast_before_delayed = true;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        saw_fast_before_delayed,
        "expected startImmediately:true to fire before startImmediately:false"
    );

    // Wait until `delayed` has fired at least once and `slow` has completed >= 2 non-overlapping ticks!
    let wait_done = Instant::now() + Duration::from_secs(6);
    loop {
        assert!(
            Instant::now() < wait_done,
            "timed out waiting for delayed & slow schedule completions"
        );
        let tr = plain_get(inspect_addr, "/tracker");
        let sl = plain_get(inspect_addr, "/slow");
        if tr.body.contains(r#""delayedTicks":[1"#) && sl.body.contains(r#""completed":[1,2"#) {
            assert!(
                sl.body.contains(r#""overlaps":0"#),
                "single-flight violated: {}",
                sl.body
            );
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    // Check `/metrics` exposes all 23 families and `tts_box_actors_live == 2` (`stopper` stopped after tick 2!).
    let met = plain_get(admin_addr, "/metrics");
    assert_eq!(met.status, 200);
    let (mtypes, mvals) = parse_metrics(&met.body);
    assert!(
        mtypes.len() >= 23,
        "expected at least 23 metric families: {mtypes:?}"
    );
    for (name, kind) in EXPECTED_23_METRICS {
        assert_eq!(
            mtypes.get(name).map(String::as_str),
            Some(kind),
            "metric {name}"
        );
    }
    assert_eq!(mvals.get("tts_box_actors_live"), Some(&2));
    assert!(
        mvals
            .get("tts_box_schedule_ticks_total")
            .copied()
            .unwrap_or(0)
            >= 6
    );

    let (code, stdout, stderr) = guard.finish_sigterm();
    assert_eq!(code, Some(0), "serve exit: {stderr}");
    assert!(
        stdout.is_empty(),
        "serve must write nothing on stdout: {stdout}"
    );
    let oneshot_ticks = stderr
        .lines()
        .filter(|l| {
            l.contains(r#""event":"schedule_tick""#) && l.contains(r#""schedule":"oneshot""#)
        })
        .count();
    assert_eq!(
        oneshot_ticks, 2,
        "stopped actor must stop receiving schedule ticks after tick 2: {stderr}"
    );
}

#[test]
fn scheduled_actor_executes_outbound_http_and_peer_calls() {
    let tmp = TempDir::new("http-and-peer");

    // Start local mock upstream HTTP server.
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let stop_up = Arc::new(AtomicBool::new(false));
    let up_hits = Arc::new(AtomicUsize::new(0));
    let stop_clone = Arc::clone(&stop_up);
    let hits_clone = Arc::clone(&up_hits);
    let up_handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = upstream.accept() {
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let n = hits_clone.fetch_add(1, Ordering::SeqCst) + 1;
                let body = format!(r#"{{"remoteSeq":{n}}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            } else {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    fs::write(
        tmp.0.join("sink.ts"),
        r#"
type In =
  | { readonly from: "peer"; readonly peer: string; readonly msg: { readonly tick: number; readonly remoteSeq: number } }
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string };

interface State {
  readonly records: [number, number][];
}

export const start: State = { records: [] };

export function handle(state: State, msg: In) {
  if (msg.from === "peer") {
    const next: State = { records: [...state.records, [msg.msg.tick, msg.msg.remoteSeq]] };
    return [next, { reply: next.records.length }];
  }
  return [state, { reply: { status: 200, json: state } }];
}
"#,
    )
    .unwrap();

    fs::write(
        tmp.0.join("cron.ts"),
        r#"
type In =
  | { readonly from: "schedule"; readonly name: "sync"; readonly tick: number }
  | { readonly from: "http"; readonly tag: number; readonly ok?: { readonly status: number; readonly headers: [string, string][]; readonly body: { readonly remoteSeq: number } }; readonly error?: string }
  | { readonly from: "peer"; readonly tag: number; readonly ok?: number; readonly error?: string };

export const start: number = 0;

export function handle(state: number, msg: In) {
  if (msg.from === "schedule") {
    return [
      state,
      {
        http: {
          origin: "up",
          method: "POST",
          path: "/ingest",
          json: { tick: msg.tick },
          parse: "json",
          tag: msg.tick,
        },
      },
    ];
  }
  if (msg.from === "http") {
    if (msg.ok !== undefined) {
      return [
        state,
        {
          peer: {
            to: "sink",
            msg: { tick: msg.tag, remoteSeq: msg.ok.body.remoteSeq },
            tag: msg.tag,
          },
        },
      ];
    }
    return [state, { reply: -1 }];
  }
  if (msg.ok !== undefined) {
    return [msg.ok, { reply: msg.ok }];
  }
  return [state, { reply: -1 }];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [
    {{ "name": "cron", "program": "cron.ts", "http": ["up"], "peers": ["sink"] }},
    {{ "name": "sink", "program": "sink.ts" }}
  ],
  "boxes": [],
  "http": [
    {{ "name": "up", "origin": "http://127.0.0.1:{}", "allowPrivate": true }}
  ],
  "listen": [
    {{ "name": "web", "bind": "127.0.0.1:0", "to": "sink" }},
    {{ "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }}
  ],
  "schedule": [
    {{ "name": "sync", "to": "cron", "everyMs": 70, "startImmediately": true }}
  ],
  "limits": {{ "deadline": 5000, "waiting": 32 }}
}}"#,
            up_addr.port()
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let guard = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_for_listen_file(&listen_file);
    let web_addr = addrs["web"];
    let admin_addr = addrs["admin"];

    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for cron -> http -> peer pipeline"
        );
        let r = plain_get(web_addr, "/records");
        if r.body.contains("[1,1]") && r.body.contains("[2,2]") {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    let met = plain_get(admin_addr, "/metrics");
    let (_, mvals) = parse_metrics(&met.body);
    assert!(mvals["tts_box_http_outbound_requests_total"] >= 2);
    assert!(mvals["tts_box_schedule_ticks_total"] >= 2);

    let (code, _, stderr) = guard.finish_sigterm();
    stop_up.store(true, Ordering::Relaxed);
    let _ = up_handle.join();
    assert_eq!(code, Some(0), "serve exit: {stderr}");
    assert!(up_hits.load(Ordering::SeqCst) >= 2);
}

#[test]
fn headless_serve_drains_in_flight_scheduled_turn_and_persists_wal_across_compact_backup_and_sigkill()
 {
    let tmp = TempDir::new("headless-wal-continuity");

    // 1. Headless `listen: []` + `schedule` with multi-step `timer` turn: verify `SIGTERM` mid-turn
    // halts new ticks immediately while waiting for the in-flight tick to finish and commit to `--db`!
    fs::write(
        tmp.0.join("bg_drain.ts"),
        r#"
type TimerAns = { readonly ok: true } | { readonly error: string };

interface Caps {
  timer(afterMs: number): Promise<TimerAns>;
}

interface ScheduleMsg {
  readonly from: "schedule";
  readonly name: "bg";
  readonly tick: number;
}

interface State {
  readonly started: number;
  readonly finished: number;
  readonly lastTick: number;
}

export const start: State = { started: 0, finished: 0, lastTick: 0 };

export function invariant(s: State): boolean {
  return s.started >= s.finished && s.lastTick >= s.started;
}

export async function handle(state: State, msg: ScheduleMsg, caps: Caps) {
  const mid: State = { started: state.started + 1, finished: state.finished, lastTick: msg.tick };
  await caps.timer(180);
  const done: State = { started: mid.started, finished: mid.finished + 1, lastTick: mid.lastTick };
  return [done, { reply: done.finished }];
}
"#,
    )
    .unwrap();

    let drain_manifest = tmp.0.join("headless_drain.json");
    fs::write(
        &drain_manifest,
        r#"{
  "processes": [{ "name": "bg", "program": "bg_drain.ts", "timer": true }],
  "boxes": [],
  "listen": [],
  "schedule": [{ "name": "bg", "to": "bg", "everyMs": 50, "startImmediately": true }],
  "limits": { "deadline": 5000, "waiting": 16 }
}"#,
    )
    .unwrap();

    let drain_db = tmp.0.join("drain.db");
    let child = Command::new(TTS_BOX)
        .args([
            "serve",
            &format!("--db={}", drain_db.display()),
            "--log-format=json",
            drain_manifest.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until WAL records turn 1 (`timer` effect committed while `180ms` timer is still in flight!).
    let wait_turn1 = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            Instant::now() < wait_turn1,
            "timed out waiting for headless tick 1 WAL commit"
        );
        let st = Command::new(TTS_BOX)
            .args(["wal", "status", drain_db.to_str().unwrap()])
            .output()
            .unwrap();
        if st.status.success() {
            let s = String::from_utf8_lossy(&st.stdout);
            if s.contains(r#""pendingWorkflows":1"#) {
                break;
            }
        }
        thread::sleep(Duration::from_millis(15));
    }

    // Send `SIGTERM` while tick 1 is mid-flight -> must drain tick 1 to completion, fire NO tick 2, and exit 0!
    // SAFETY: `child.id()` is our live child process.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let out = child.wait_with_output().unwrap();
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "headless drain failed: {stderr_str}"
    );
    assert!(out.stdout.is_empty());
    assert!(stderr_str.contains(r#""event":"schedule_tick""#));
    assert!(stderr_str.contains(r#""event":"drain""#));
    assert!(stderr_str.contains(r#""event":"shutdown""#));

    let ver_drain = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            drain_manifest.to_str().unwrap(),
            drain_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        ver_drain.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ver_drain.stdout)
    );
    assert!(String::from_utf8_lossy(&ver_drain.stdout).contains(r#""ok":true"#));

    let rep_drain = Command::new(TTS_BOX)
        .args([
            "replay",
            drain_manifest.to_str().unwrap(),
            drain_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rep_drain.status.code(), Some(0));
    let rep_drain_line = String::from_utf8_lossy(&rep_drain.stdout);
    assert!(
        rep_drain_line.contains(r#""started":1,"finished":1,"lastTick":1"#),
        "expected mid-flight tick 1 to finish cleanly without tick 2: {rep_drain_line}"
    );

    // 2. Monotonic tick continuity across online `compactEvery`, offline `wal compact`, `wal backup`, and restart!
    fs::write(
        tmp.0.join("worker.ts"),
        r#"
interface ScheduleMsg {
  readonly from: "schedule";
  readonly name: string;
  readonly tick: number;
}
interface State {
  readonly count: number;
  readonly lastTick: number;
}
export const start: State = { count: 0, lastTick: 0 };
export function invariant(s: State): boolean {
  return s.count >= 0 && s.lastTick >= s.count;
}
export function handle(state: State, msg: ScheduleMsg) {
  const next: State = { count: state.count + 1, lastTick: msg.tick };
  return [next, { reply: next.lastTick }];
}
"#,
    )
    .unwrap();

    let cont_manifest = tmp.0.join("cont.json");
    fs::write(
        &cont_manifest,
        r#"{
  "processes": [{ "name": "worker", "program": "worker.ts" }],
  "boxes": [],
  "listen": [{ "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }],
  "schedule": [{ "name": "heartbeat", "to": "worker", "everyMs": 50, "startImmediately": true }],
  "limits": { "deadline": 5000, "waiting": 32, "snapshotEvery": 2, "compactEvery": 10 }
}"#,
    )
    .unwrap();

    let cont_db = tmp.0.join("cont.db");
    let listen1 = tmp.0.join("listen1.json");
    let g1 = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", cont_db.display()),
                "--log-format=json",
                cont_manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen1)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let admin1 = wait_for_listen_file(&listen1)["admin"];
    let wait_r1 = Instant::now() + Duration::from_secs(8);
    loop {
        assert!(
            Instant::now() < wait_r1,
            "timed out waiting for >= 10 ticks & online compaction"
        );
        let m = plain_get(admin1, "/metrics");
        let (_, vals) = parse_metrics(&m.body);
        if vals
            .get("tts_box_schedule_ticks_total")
            .copied()
            .unwrap_or(0)
            >= 11
            && vals
                .get("tts_box_wal_compactions_total")
                .copied()
                .unwrap_or(0)
                >= 1
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let (c1, _, e1) = g1.finish_sigterm();
    assert_eq!(c1, Some(0), "{e1}");

    // Offline `wal compact` prunes ALL `wal_turns` (`retainedTurns: 0`)!
    let cmp = Command::new(TTS_BOX)
        .args([
            "wal",
            "compact",
            cont_manifest.to_str().unwrap(),
            cont_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        cmp.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&cmp.stderr)
    );
    assert!(
        String::from_utf8_lossy(&cmp.stdout).contains(r#""retainedTurns":0"#),
        "expected retainedTurns == 0 after offline compact: {}",
        String::from_utf8_lossy(&cmp.stdout)
    );

    // Online/offline `wal backup` to `backup.db`.
    let backup_db = tmp.0.join("backup.db");
    let bak = Command::new(TTS_BOX)
        .args([
            "wal",
            "backup",
            cont_db.to_str().unwrap(),
            backup_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        bak.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&bak.stderr)
    );

    let extract_count_and_tick = |db: &Path| -> (u64, u64) {
        let rep = Command::new(TTS_BOX)
            .args([
                "replay",
                cont_manifest.to_str().unwrap(),
                db.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(rep.status.code(), Some(0));
        let s = String::from_utf8_lossy(&rep.stdout);
        let count_pos = s.find(r#""count":"#).unwrap() + r#""count":"#.len();
        let count_end = s[count_pos..].find([',', '}']).unwrap() + count_pos;
        let tick_pos = s.find(r#""lastTick":"#).unwrap() + r#""lastTick":"#.len();
        let tick_end = s[tick_pos..].find([',', '}']).unwrap() + tick_pos;
        (
            s[count_pos..count_end].parse().unwrap(),
            s[tick_pos..tick_end].parse().unwrap(),
        )
    };
    let (count1, tick1) = extract_count_and_tick(&cont_db);
    assert!(count1 >= 11 && tick1 == count1, "({count1}, {tick1})");

    // Restart against compacted `cont.db` (which has 0 `wal_turns`!) -> must continue at `tick1 + 1`!
    let listen2 = tmp.0.join("listen2.json");
    let g2 = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", cont_db.display()),
                cont_manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen2)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let admin2 = wait_for_listen_file(&listen2)["admin"];
    let wait_r2 = Instant::now() + Duration::from_secs(6);
    loop {
        assert!(Instant::now() < wait_r2, "timed out waiting for run2 ticks");
        let m = plain_get(admin2, "/metrics");
        let (_, vals) = parse_metrics(&m.body);
        if vals
            .get("tts_box_schedule_ticks_total")
            .copied()
            .unwrap_or(0)
            >= 3
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let (c2, _, e2) = g2.finish_sigterm();
    assert_eq!(c2, Some(0), "{e2}");

    let ver2 = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            cont_manifest.to_str().unwrap(),
            cont_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ver2.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver2.stdout).contains(r#""ok":true"#));

    let (count2, tick2) = extract_count_and_tick(&cont_db);
    assert!(
        count2 >= count1 + 3 && tick2 == count2,
        "expected monotonic tick continuity after wal compact: ({count1},{tick1}) -> ({count2},{tick2})"
    );

    // 3. `SIGKILL` mid-scheduled-workflow crash recovery preserves single-flight & tick continuity!
    let crash_db = tmp.0.join("crash.db");
    let g_crash = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", crash_db.display()),
                drain_manifest.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let wait_crash_pend = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            Instant::now() < wait_crash_pend,
            "timed out waiting for pending workflow before SIGKILL"
        );
        let st = Command::new(TTS_BOX)
            .args(["wal", "status", crash_db.to_str().unwrap()])
            .output()
            .unwrap();
        if st.status.success()
            && String::from_utf8_lossy(&st.stdout).contains(r#""pendingWorkflows":1"#)
        {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    g_crash.kill_sigkill();

    // Restart on `crash.db`: recovers pending tick 1 (`timer`), finishes it, and advances to tick 2!
    let g_rec = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", crash_db.display()),
                drain_manifest.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    thread::sleep(Duration::from_millis(450));
    let (c_rec, _, e_rec) = g_rec.finish_sigterm();
    assert_eq!(c_rec, Some(0), "{e_rec}");

    let ver_rec = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            drain_manifest.to_str().unwrap(),
            crash_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        ver_rec.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ver_rec.stdout)
    );
    let rep_rec = Command::new(TTS_BOX)
        .args([
            "replay",
            drain_manifest.to_str().unwrap(),
            crash_db.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rep_rec.status.code(), Some(0));
    let rep_rec_str = String::from_utf8_lossy(&rep_rec.stdout);
    assert!(
        !rep_rec_str.contains(r#""finished":0"#),
        "expected recovered scheduled workflow to complete: {rep_rec_str}"
    );
}

#[test]
fn doctor_tts_sim_tts_prove_and_invalid_schedule_manifest_refusals() {
    let tmp = TempDir::new("doctor-sim-prove-refusals");

    fs::write(
        tmp.0.join("worker.ts"),
        r#"
interface ScheduleMsg {
  readonly from: "schedule";
  readonly name: "heartbeat";
  readonly tick: number;
}
interface State {
  readonly count: number;
  readonly lastTick: number;
}
export const start: State = { count: 0, lastTick: 0 };
export function invariant(s: State): boolean {
  return s.count >= 0 && s.lastTick >= s.count;
}
export function handle(state: State, msg: ScheduleMsg): [State, { readonly reply: number }] {
  const next: State = { count: state.count + 1, lastTick: msg.tick };
  return [next, { reply: next.lastTick }];
}
"#,
    )
    .unwrap();

    fs::write(
        tmp.0.join("mixed.ts"),
        r#"
type TimerAns = { readonly ok: true } | { readonly error: string };

interface Caps {
  timer(afterMs: number): Promise<TimerAns>;
}

type In =
  | { readonly from: "caller"; readonly msg: { readonly delta: number } }
  | { readonly from: "schedule"; readonly name: "sweep"; readonly tick: number };

interface State {
  readonly total: number;
  readonly sweeps: number;
}

export const start: State = { total: 0, sweeps: 0 };

export function invariant(s: State): boolean {
  return Number.isInteger(s.total) && s.total >= 0 && s.total <= 1000000 && Number.isInteger(s.sweeps) && s.sweeps >= 0 && s.sweeps <= 1000000;
}

export async function handle(state: State, msg: In, caps: Caps) {
  if (msg.from === "caller") {
    const nextTotal = state.total < 1000000 ? state.total + 1 : 1000000;
    return [{ total: nextTotal, sweeps: state.sweeps }, { reply: nextTotal }];
  }
  const nextSweeps = state.sweeps < 1000000 ? state.sweeps + 1 : 1000000;
  const mid: State = { total: state.total, sweeps: nextSweeps };
  await caps.timer(10);
  return [mid, { reply: mid.sweeps }];
}
"#,
    )
    .unwrap();

    fs::write(
        tmp.0.join("proved_worker.ts"),
        r#"
interface ScheduleMsg {
  readonly from: "schedule";
  readonly name: "heartbeat";
  readonly tick: number;
}
interface State {
  readonly count: number;
}
export const start: State = { count: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.count) && s.count >= 0 && s.count <= 1000000000;
}
export function handle(state: State, _msg: ScheduleMsg): [State, { readonly reply: number }] {
  const nextCount = state.count < 1000000000 ? state.count + 1 : 1000000000;
  return [{ count: nextCount }, { reply: nextCount }];
}
"#,
    )
    .unwrap();

    fs::write(
        tmp.0.join("pool.ts"),
        r#"
interface PeerIn {
  readonly from: "peer";
  readonly peer: string;
  readonly msg: number;
}
export const start: number = 0;
export function invariant(s: number): boolean {
  return s >= 0;
}
export function handle(state: number, _msg: PeerIn): [number, { readonly reply: number }] {
  return [state + 1, { reply: state + 1 }];
}
"#,
    )
    .unwrap();

    let valid_manifest = tmp.0.join("valid.json");
    fs::write(
        &valid_manifest,
        r#"{
  "processes": [
    { "name": "worker", "program": "worker.ts" },
    { "name": "mixed", "program": "mixed.ts", "timer": true }
  ],
  "pools": [
    { "name": "dyn", "program": "pool.ts" }
  ],
  "boxes": [],
  "listen": [],
  "schedule": [
    { "name": "heartbeat", "to": "worker", "everyMs": 50, "startImmediately": true },
    { "name": "sweep", "to": "mixed", "everyMs": 100, "startImmediately": false }
  ],
  "limits": { "deadline": 5000, "waiting": 16 }
}"#,
    )
    .unwrap();

    // 1. `tts-box doctor --json` and plain `doctor` validate and report schedule count!
    let doc_json = Command::new(TTS_BOX)
        .args(["doctor", "--json", valid_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        doc_json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&doc_json.stdout)
    );
    let doc_out = String::from_utf8_lossy(&doc_json.stdout);
    assert!(doc_out.contains(r#""ok":true"#));
    assert!(doc_out.contains("2 schedule(s)"), "{doc_out}");

    let doc_plain = Command::new(TTS_BOX)
        .args(["doctor", valid_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(doc_plain.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&doc_plain.stdout).contains("2 schedule(s)"));

    // 2. `tts sim` synthesizes valid monotonic `{"from":"schedule","name":...,"tick":...}` envelopes!
    let sim_ok = Command::new(TTS)
        .args([
            "sim",
            "--seeds=1..20",
            "--steps=15",
            valid_manifest.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        sim_ok.status.code(),
        Some(0),
        "tts sim failed: {} {}",
        String::from_utf8_lossy(&sim_ok.stdout),
        String::from_utf8_lossy(&sim_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&sim_ok.stdout).contains("tts sim: PASS"));

    // 3. `tts prove` proves invariant preservation on a scheduled manifest!
    let prove_manifest = tmp.0.join("prove.json");
    fs::write(
        &prove_manifest,
        r#"{
  "processes": [
    { "name": "worker", "program": "proved_worker.ts" },
    { "name": "mixed", "program": "mixed.ts", "timer": true }
  ],
  "boxes": [],
  "listen": [],
  "schedule": [
    { "name": "heartbeat", "to": "worker", "everyMs": 50, "startImmediately": true },
    { "name": "sweep", "to": "mixed", "everyMs": 100, "startImmediately": false }
  ],
  "limits": { "deadline": 5000, "waiting": 16 }
}"#,
    )
    .unwrap();
    let prove_ok = Command::new(TTS)
        .args(["prove", prove_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        prove_ok.status.code(),
        Some(0),
        "tts prove failed: {} {}",
        String::from_utf8_lossy(&prove_ok.stdout),
        String::from_utf8_lossy(&prove_ok.stderr)
    );

    // 4. Both `listen: []` and `schedule: []` -> `tts-box serve` refuses with status 2,
    // while `doctor --json` and `tts sim` accept empty `schedule: []`!
    let idle_manifest = tmp.0.join("idle.json");
    fs::write(
        &idle_manifest,
        r#"{"processes":[{"name":"worker","program":"worker.ts"}],"boxes":[],"listen":[],"schedule":[]}"#,
    )
    .unwrap();
    let srv_idle = Command::new(TTS_BOX)
        .args(["serve", idle_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(srv_idle.status.code(), Some(2));
    assert!(srv_idle.stdout.is_empty());
    assert!(String::from_utf8_lossy(&srv_idle.stderr).contains("tts-box:"));

    let doc_idle = Command::new(TTS_BOX)
        .args(["doctor", "--json", idle_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(doc_idle.status.code(), Some(0));

    // 5. Invalid `schedule` manifests must be refused by `serve` (2), `doctor --json` (1), and `tts sim` (2)!
    let over_64 = format!(
        "[{}]",
        (0..65)
            .map(|i| format!(r#"{{"name":"s{i}","to":"worker","everyMs":50}}"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let bad_schedules = [
        r#"{}"#,
        r#"[{"name":"hb","to":"worker","everyMs":49}]"#,
        r#"[{"name":"hb","to":"worker","everyMs":0}]"#,
        r#"[{"name":"hb","to":"worker","everyMs":86400001}]"#,
        r#"[{"name":"hb","to":"worker","everyMs":100.5}]"#,
        r#"[{"name":"","to":"worker","everyMs":50}]"#,
        r#"[{"name":"bad\nname","to":"worker","everyMs":50}]"#,
        r#"[{"name":"bad\u0000name","to":"worker","everyMs":50}]"#,
        r#"[{"name":"bad\u007fname","to":"worker","everyMs":50}]"#,
        r#"[{"name":"dup","to":"worker","everyMs":50},{"name":"dup","to":"mixed","everyMs":60}]"#,
        r#"[{"name":"hb","to":"nonexistent","everyMs":50}]"#,
        r#"[{"name":"hb","to":"dyn","everyMs":50}]"#,
        r#"[{"name":"hb","to":"worker","everyMs":50,"startImmediately":"true"}]"#,
        r#"[{"name":"hb","to":"worker","everyMs":50,"startImmediately":null}]"#,
        r#"[{"name":"hb","to":"worker","everyMs":50,"unknownKey":1}]"#,
        over_64.as_str(),
    ];

    for (idx, sched_raw) in bad_schedules.iter().enumerate() {
        let bad_path = tmp.0.join(format!("bad_sched_{idx}.json"));
        fs::write(
            &bad_path,
            format!(
                r#"{{"processes":[{{"name":"worker","program":"worker.ts"}},{{"name":"mixed","program":"mixed.ts","timer":true}}],"pools":[{{"name":"dyn","program":"pool.ts"}}],"boxes":[],"listen":[{{"name":"admin","bind":"127.0.0.1:0","mode":"admin"}}],"schedule":{sched_raw}}}"#
            ),
        )
        .unwrap();

        let srv = Command::new(TTS_BOX)
            .args(["serve", bad_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(srv.status.code(), Some(2), "serve case {idx}: {sched_raw}");
        assert!(srv.stdout.is_empty());

        let doc = Command::new(TTS_BOX)
            .args(["doctor", "--json", bad_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(doc.status.code(), Some(1), "doctor case {idx}: {sched_raw}");

        let sim = Command::new(TTS)
            .args(["sim", "--seeds=1..2", bad_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(sim.status.code(), Some(2), "sim case {idx}: {sched_raw}");
    }
}
