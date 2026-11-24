#[path = "common/boxes.rs"]
mod boxes;
mod common;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use boxes::{BOX, beside, installed, pack, runtime};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-durable-{}-{id}", std::process::id()));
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

struct MockHttpServer {
    addr: String,
    stop: Arc<AtomicBool>,
    hits: Arc<Mutex<HashMap<String, usize>>>,
    hold_wf: Arc<Mutex<Option<String>>>,
    held_entered: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let hits: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let hold_wf: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let held_entered = Arc::new(AtomicBool::new(false));

        let stop2 = Arc::clone(&stop);
        let hits2 = Arc::clone(&hits);
        let hold2 = Arc::clone(&hold_wf);
        let entered2 = Arc::clone(&held_entered);

        let join = thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let hits_c = Arc::clone(&hits2);
                        let hold_c = Arc::clone(&hold2);
                        let entered_c = Arc::clone(&entered2);
                        let stop_c = Arc::clone(&stop2);
                        thread::spawn(move || {
                            stream
                                .set_read_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            let mut buf = [0u8; 4096];
                            let mut raw = Vec::new();
                            loop {
                                match stream.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        raw.extend_from_slice(&buf[..n]);
                                        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                            break;
                                        }
                                    }
                                }
                            }
                            let text = String::from_utf8_lossy(&raw);
                            let path = text
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let wf = path
                                .strip_prefix("/charge/")
                                .unwrap_or("unknown")
                                .to_string();

                            if hold_c.lock().unwrap().as_deref() == Some(wf.as_str()) {
                                entered_c.store(true, Ordering::SeqCst);
                                // Hold until released or server stops (simulating in-flight crash window!)
                                while hold_c.lock().unwrap().as_deref() == Some(wf.as_str())
                                    && !stop_c.load(Ordering::Relaxed)
                                {
                                    thread::sleep(Duration::from_millis(10));
                                }
                            }

                            let count = {
                                let mut map = hits_c.lock().unwrap();
                                let entry = map.entry(wf.clone()).or_insert(0);
                                *entry += 1;
                                *entry
                            };
                            let body = format!(r#"{{"wf":"{wf}","chargeHit":{count}}}"#);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        });
                    }
                    Err(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });

        MockHttpServer {
            addr,
            stop,
            hits,
            hold_wf,
            held_entered,
            join: Some(join),
        }
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn spawn_durable_host(manifest: &Path, db: &Path, extra_env: &[(&str, &Path)]) -> Child {
    let mut cmd = Command::new(BOX);
    cmd.arg("host")
        .arg(format!("--db={}", db.display()))
        .arg(manifest);
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd.env("XDG_RUNTIME_DIR", runtime());
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn sqlite_wal_survives_50_workflow_sigkills_without_duplicate_answered_effects_and_replays() {
    let dir = TempDir::new();
    let mut http_srv = MockHttpServer::start();

    let box_log_dir = dir.0.join("box_data");
    fs::create_dir_all(&box_log_dir).unwrap();
    let box_log_file = box_log_dir.join("fulfilled.log");
    fs::write(&box_log_file, "").unwrap();

    // Locked npm box that appends each fulfilled workflow id to `fulfilled.log` (and optionally pauses when `hold.flag` matches `wf`)!
    let fulfill_box = installed(&pack(
        "fulfill",
        r#","type":"module","exports":"./index.js""#,
        &[(
            "index.js",
            &format!(
                r#"import {{ appendFileSync, existsSync, readFileSync }} from "node:fs";
const LOG = {:?};
const HOLD = {:?};
export const ship = async (wf) => {{
  if (existsSync(HOLD) && readFileSync(HOLD, "utf8").trim() === wf) {{
    appendFileSync({:?}, wf + "\n");
    await new Promise((r) => setTimeout(r, 30000));
  }}
  appendFileSync(LOG, wf + "\n");
  return `shipped:${{wf}}`;
}};
"#,
                box_log_file,
                box_log_dir.join("hold.txt"),
                box_log_dir.join("entered_hold.txt"),
            ),
        )],
    ));
    let stamp = fs::read_to_string(beside(&fulfill_box, ".stamp")).unwrap();

    // Durable orchestrator: `caller` -> `http` (`/charge/<wf>`) -> `timer` (`2ms`) -> `box` (`ship(wf)`) -> `{ reply }`!
    let orch_prog = write_file(
        &dir.0,
        "orchestrator.ts",
        r#"
type Cmd = { op: "run"; wf: string } | { op: "status" };
type In =
  | { from: "caller"; msg: Cmd }
  | { from: "http"; tag: string; ok: { status: number; headers: [string, string][]; body: string } }
  | { from: "http"; tag: string; error: string }
  | { from: "timer"; tag: string; error?: string }
  | { from: "box"; tag: string; ok: string }
  | { from: "box"; tag: string; error: string };

type State = {
  completed: string[];
  charged: string[];
  inFlight: string;
};

export const start: State = {
  completed: [],
  charged: [],
  inFlight: "",
};

function httpOk(m: { ok?: { status: number; headers: [string, string][]; body: string }; error?: string }) {
  return m.ok;
}

function boxOk(m: { ok?: string; error?: string }): string | undefined {
  return m.ok;
}

export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg.op === "status") {
      return [state, { reply: { count: state.completed.length, completed: state.completed, charged: state.charged } }];
    }
    const wf = msg.msg.wf;
    state.inFlight = wf;
    return [
      state,
      {
        http: {
          origin: "pay",
          method: "POST",
          path: `/charge/${wf}`,
          json: { wf },
          tag: wf,
        },
      },
    ];
  }
  if (msg.from === "http") {
    const ok = httpOk(msg);
    if (ok === undefined) {
      return [state, { reply: { error: "http_failed" } }];
    }
    state.charged.push(msg.tag);
    return [state, { timer: { afterMs: 2, tag: msg.tag } }];
  }
  if (msg.from === "timer") {
    return [state, { ask: { box: "fulfill", fn: "ship", args: [msg.tag], tag: msg.tag } }];
  }
  const shipped = boxOk(msg);
  if (shipped !== undefined) {
    state.completed.push(msg.tag);
    state.inFlight = "";
    return [state, { reply: { ok: shipped, total: state.completed.length } }];
  }
  return [state, { reply: { error: "box_failed" } }];
}
"#,
    );

    let db_path = dir.0.join("actors.sqlite");

    // 1. Security check: box write grant reaching `<db>` or `<db>-wal` MUST be refused with status 2!
    let bad_manifest = write_file(
        &dir.0,
        "bad_manifest.json",
        &format!(
            r#"{{
  "processes": [
    {{ "name": "orchestrator", "program": {:?}, "boxes": ["fulfill"], "http": ["pay"], "timer": true }}
  ],
  "boxes": [
    {{ "name": "fulfill", "folder": {:?}, "lockfile": {:?}, "grant": {{"read":[],"write":[{:?}],"env":[],"net":false}} }}
  ],
  "http": [
    {{ "name": "pay", "origin": "http://{}", "allowPrivate": true }}
  ]
}}"#,
            orch_prog,
            fulfill_box,
            stamp.trim_end(),
            dir.0,
            http_srv.addr
        ),
    );
    let refused = Command::new(BOX)
        .args([
            "host",
            &format!("--db={}", db_path.display()),
            bad_manifest.to_str().unwrap(),
        ])
        .env("XDG_RUNTIME_DIR", runtime())
        .output()
        .unwrap();
    assert_eq!(
        refused.status.code(),
        Some(2),
        "expected status 2 when box write grant covers --db folder, stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );

    let manifest = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{
  "processes": [
    {{ "name": "orchestrator", "program": {:?}, "boxes": ["fulfill"], "http": ["pay"], "timer": true }}
  ],
  "boxes": [
    {{ "name": "fulfill", "folder": {:?}, "lockfile": {:?}, "grant": {{"read":[{:?}],"write":[{:?}],"env":[],"net":false}} }}
  ],
  "http": [
    {{ "name": "pay", "origin": "http://{}", "allowPrivate": true }}
  ],
  "limits": {{
    "snapshotEvery": 5,
    "deadline": 5000
  }}
}}"#,
            orch_prog,
            fulfill_box,
            stamp.trim_end(),
            box_log_dir,
            box_log_dir,
            http_srv.addr
        ),
    );

    // 2. Drive 50 multi-step workflows across 4 `SIGKILL` (`kill -9`) epochs, including mid-HTTP and mid-BOX kills!
    // Epoch 1: Run w1..w15 cleanly, then start w16 and SIGKILL while w16 is mid-BOX (AFTER HTTP `/charge/w16` already answered and committed to WAL!!).
    let mut child = spawn_durable_host(&manifest, &db_path, &[]);
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        for i in 1..=15 {
            writeln!(
                stdin,
                r#"{{"id":{i},"op":"send","to":"orchestrator","msg":{{"op":"run","wf":"w{i}"}}}}"#
            )
            .unwrap();
            stdin.flush().unwrap();
            let mut reply = String::new();
            stdout.read_line(&mut reply).unwrap();
            assert!(reply.contains(&format!("shipped:w{i}")), "got: {reply}");
        }
        // Hold w16 inside `fulfill` box AFTER HTTP `/charge/w16` and `timer` have already committed to SQLite WAL!
        fs::write(box_log_dir.join("hold.txt"), "w16").unwrap();
        writeln!(
            stdin,
            r#"{{"id":16,"op":"send","to":"orchestrator","msg":{{"op":"run","wf":"w16"}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if box_log_dir.join("entered_hold.txt").exists() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(box_log_dir.join("entered_hold.txt").exists());

        // SIGKILL (`kill -9`) mid-workflow!
        // SAFETY: `child` is a live un-waited child process spawned in this test.
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.wait();
    }
    fs::remove_file(box_log_dir.join("hold.txt")).unwrap();
    // Wait briefly so locked box process also dies from parent-death signal.
    thread::sleep(Duration::from_millis(80));

    // Epoch 2: Restart `tts-box host --db=actors.sqlite`!
    // Recovery MUST restore from snapshot + WAL, NOT re-call `/charge/w16` (already answered in WAL!), re-drive `ship("w16")` to completion, and then run w17..w35!
    let mut child = spawn_durable_host(&manifest, &db_path, &[]);
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        // Wait for background recovered `w16` tail effect to finish before sending w17..w35:
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            writeln!(
                stdin,
                r#"{{"id":900,"op":"send","to":"orchestrator","msg":{{"op":"status"}}}}"#
            )
            .unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            if line.contains(r#""w16""#) {
                break;
            }
            assert!(Instant::now() < deadline, "w16 did not recover: {line}");
            thread::sleep(Duration::from_millis(20));
        }

        for i in 17..=35 {
            writeln!(
                stdin,
                r#"{{"id":{i},"op":"send","to":"orchestrator","msg":{{"op":"run","wf":"w{i}"}}}}"#
            )
            .unwrap();
            stdin.flush().unwrap();
            let mut reply = String::new();
            stdout.read_line(&mut reply).unwrap();
            assert!(reply.contains(&format!("shipped:w{i}")), "got: {reply}");
        }

        // Hold w36 mid-HTTP and SIGKILL!
        *http_srv.hold_wf.lock().unwrap() = Some("w36".to_string());
        writeln!(
            stdin,
            r#"{{"id":36,"op":"send","to":"orchestrator","msg":{{"op":"run","wf":"w36"}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !http_srv.held_entered.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(http_srv.held_entered.load(Ordering::SeqCst));

        // SAFETY: `child` is a live un-waited child process spawned in this test.
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.wait();
    }
    *http_srv.hold_wf.lock().unwrap() = None;
    thread::sleep(Duration::from_millis(80));

    // Epoch 3: Restart, let w36 finish recovery, run w37..w50, SIGKILL after w50 commits, and restart Epoch 4!
    let mut child = spawn_durable_host(&manifest, &db_path, &[]);
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            writeln!(
                stdin,
                r#"{{"id":901,"op":"send","to":"orchestrator","msg":{{"op":"status"}}}}"#
            )
            .unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            if line.contains(r#""w36""#) {
                break;
            }
            assert!(Instant::now() < deadline, "w36 did not recover: {line}");
            thread::sleep(Duration::from_millis(20));
        }
        for i in 37..=50 {
            writeln!(
                stdin,
                r#"{{"id":{i},"op":"send","to":"orchestrator","msg":{{"op":"run","wf":"w{i}"}}}}"#
            )
            .unwrap();
            stdin.flush().unwrap();
            let mut reply = String::new();
            stdout.read_line(&mut reply).unwrap();
            assert!(reply.contains(&format!("shipped:w{i}")), "got: {reply}");
        }
        // SAFETY: `child` is a live un-waited child process spawned in this test.
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.wait();
    }
    thread::sleep(Duration::from_millis(80));

    // Epoch 4: Final restart — verify all 50 workflows (`w1..w50`) are present in state AND zero already-answered HTTP/box calls ever re-ran!
    let mut child = spawn_durable_host(&manifest, &db_path, &[]);
    let final_status = {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        writeln!(
            stdin,
            r#"{{"id":999,"op":"send","to":"orchestrator","msg":{{"op":"status"}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        drop(stdin);
        line
    };
    assert!(child.wait().unwrap().success());
    assert!(
        final_status.contains(r#""count":50"#),
        "expected all 50 workflows durable, got: {final_status}"
    );

    // Check external HTTP hits: w1..w35 and w37..w50 (including w16, whose HTTP outcome WAS committed before Epoch 1 SIGKILL!) MUST have hit count == 1!
    {
        let hits = http_srv.hits.lock().unwrap();
        for i in 1..=50 {
            let wf = format!("w{i}");
            let count = hits.get(&wf).copied().unwrap_or(0);
            if i == 36 {
                // w36 was killed BEFORE its HTTP outcome arrived, so at-least-once tail redrive ran it twice (1 aborted + 1 recovered).
                assert_eq!(count, 2, "expected uncommitted w36 HTTP redrive == 2");
            } else {
                assert_eq!(
                    count, 1,
                    "workflow {wf} had answered HTTP re-executed ({count} != 1)!"
                );
            }
        }
    }
    // Check external box side effects (`fulfilled.log`): every single workflow `w1..w50` (including `w16`, killed before writing to `fulfilled.log`) wrote `fulfilled.log` AT MOST ONCE (`== 1`)!
    let fulfilled_lines: Vec<String> = fs::read_to_string(&box_log_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(fulfilled_lines.len(), 50, "got: {fulfilled_lines:?}");
    for i in 1..=50 {
        let wf = format!("w{i}");
        assert_eq!(
            fulfilled_lines.iter().filter(|&x| x == &wf).count(),
            1,
            "duplicate box execution for {wf}"
        );
    }

    // 3. Shut down HTTP server completely to prove `tts-box replay` runs 100% offline with zero network / boxes!
    http_srv.shutdown();

    // Replay at `--to-seq=4` (1st completed workflow `w1`: 4 turns = caller, http, timer, box), `--to-seq=20` (5 workflows `w1..w5`, across snapshot boundary `snapshotEvery = 5`!), and latest!
    let replay_s4 = Command::new(BOX)
        .args([
            "replay",
            manifest.to_str().unwrap(),
            db_path.to_str().unwrap(),
            "--process=orchestrator",
            "--to-seq=4",
        ])
        .output()
        .unwrap();
    assert!(
        replay_s4.status.success(),
        "replay s4 failed: {}",
        String::from_utf8_lossy(&replay_s4.stderr)
    );
    let s4_out = String::from_utf8(replay_s4.stdout).unwrap();
    assert!(
        s4_out.contains(r#""process":"orchestrator""#)
            && s4_out.contains(r#""seq":4"#)
            && s4_out.contains(r#""completed":["w1"]"#),
        "unexpected replay --to-seq=4 output: {s4_out}"
    );

    let replay_s20 = Command::new(BOX)
        .args([
            "replay",
            manifest.to_str().unwrap(),
            db_path.to_str().unwrap(),
            "--process=orchestrator",
            "--to-seq=20",
        ])
        .output()
        .unwrap();
    assert!(replay_s20.status.success());
    let s20_out = String::from_utf8(replay_s20.stdout).unwrap();
    assert!(
        s20_out.contains(r#""completed":["w1","w2","w3","w4","w5"]"#),
        "unexpected replay --to-seq=20 output: {s20_out}"
    );

    let replay_latest = Command::new(BOX)
        .args([
            "replay",
            manifest.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(replay_latest.status.success());
    let latest_out = String::from_utf8(replay_latest.stdout).unwrap();
    assert!(
        latest_out.contains(r#""w50""#) && latest_out.contains(r#""w16""#),
        "unexpected latest replay output: {latest_out}"
    );
}

#[test]
fn live_durability_crash_recovery_trace_passes_tsmodel_conform() {
    let dir = TempDir::new();
    let mut http_srv = MockHttpServer::start();
    let box_dir = dir.0.join("cbox_data");
    fs::create_dir_all(&box_dir).unwrap();
    let hold_file = box_dir.join("hold.txt");
    let entered_file = box_dir.join("entered.txt");

    let cbox = installed(&pack(
        "cbox",
        r#","type":"module","exports":"./index.js""#,
        &[(
            "index.js",
            &format!(
                r#"import {{ existsSync, readFileSync, writeFileSync }} from "node:fs";
export const step2 = async (wf) => {{
  if (existsSync({:?}) && readFileSync({:?}, "utf8").trim() === wf) {{
    writeFileSync({:?}, wf);
    await new Promise((r) => setTimeout(r, 30000));
  }}
  return `done:${{wf}}`;
}};
"#,
                hold_file, hold_file, entered_file
            ),
        )],
    ));
    let stamp = fs::read_to_string(beside(&cbox, ".stamp")).unwrap();

    // Exact 2-step workflow (`http` -> `box` -> `reply`) matching `specs/durability.ts` (`snapshotEvery: 2`)!
    let prog = write_file(
        &dir.0,
        "wf_actor.ts",
        r#"
type In =
  | { from: "caller"; msg: { wf: string } | "check" }
  | { from: "http"; tag: string; ok: { status: number; headers: [string, string][]; body: string } }
  | { from: "http"; tag: string; error: string }
  | { from: "box"; tag: string; ok: string }
  | { from: "box"; tag: string; error: string };

export const start = { done: [] as string[] };
"#,
    );
    // Strict `tts` syntax (no `as`):
    write_file(
        &dir.0,
        "wf_actor.ts",
        r#"
type In =
  | { from: "caller"; msg: { wf: string } | "check" }
  | { from: "http"; tag: string; ok: { status: number; headers: [string, string][]; body: string } }
  | { from: "http"; tag: string; error: string }
  | { from: "box"; tag: string; ok: string }
  | { from: "box"; tag: string; error: string };

type State = { done: string[] };

export const start: State = { done: [] };

export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg === "check") {
      return [state, { reply: state.done }];
    }
    const wf = msg.msg.wf;
    return [
      state,
      {
        http: {
          origin: "pay",
          method: "POST",
          path: `/charge/${wf}`,
          json: { wf },
          tag: wf,
        },
      },
    ];
  }
  if (msg.from === "http") {
    return [state, { ask: { box: "cbox", fn: "step2", args: [msg.tag], tag: msg.tag } }];
  }
  state.done.push(msg.tag);
  return [state, { reply: state.done }];
}
"#,
    );

    let db_path = dir.0.join("conform.sqlite");
    let conform_log = dir.0.join("durability_trace.jsonl");
    let manifest = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{
  "processes": [
    {{ "name": "wf", "program": {:?}, "boxes": ["cbox"], "http": ["pay"] }}
  ],
  "boxes": [
    {{ "name": "cbox", "folder": {:?}, "lockfile": {:?}, "grant": {{"read":[{:?}],"write":[{:?}],"env":[],"net":false}} }}
  ],
  "http": [
    {{ "name": "pay", "origin": "http://{}", "allowPrivate": true }}
  ],
  "limits": {{
    "snapshotEvery": 2,
    "deadline": 5000
  }}
}}"#,
            prog,
            cbox,
            stamp.trim_end(),
            box_dir,
            box_dir,
            http_srv.addr
        ),
    );

    fs::write(&hold_file, "w1").unwrap();
    let mut child = spawn_durable_host(
        &manifest,
        &db_path,
        &[("TTS_CONFORM_DURABILITY_LOG", &conform_log)],
    );
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"id":1,"op":"send","to":"wf","msg":{{"wf":"w1"}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !entered_file.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(entered_file.exists());
        // SAFETY: `child` is a live un-waited child process spawned in this test.
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.wait();
        let mut f = OpenOptions::new().append(true).open(&conform_log).unwrap();
        writeln!(f, r#"{{"instance":"Host","key":"sigkill"}}"#).unwrap();
    }
    fs::remove_file(&hold_file).unwrap();
    thread::sleep(Duration::from_millis(80));

    let mut child = spawn_durable_host(
        &manifest,
        &db_path,
        &[("TTS_CONFORM_DURABILITY_LOG", &conform_log)],
    );
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            writeln!(stdin, r#"{{"id":2,"op":"send","to":"wf","msg":"check"}}"#).unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            if line.contains(r#""w1""#) {
                break;
            }
            assert!(Instant::now() < deadline, "w1 did not finish: {line}");
            thread::sleep(Duration::from_millis(20));
        }
        drop(stdin);
    }
    assert!(child.wait().unwrap().success());
    http_srv.shutdown();

    let conform = Command::new("./specs/node_modules/.bin/tsmodel")
        .args([
            "conform",
            "specs/durability.ts",
            conform_log.to_str().unwrap(),
            "--unlogged",
            "Caller,External",
            "--logs-faults",
        ])
        .output()
        .unwrap();
    assert!(
        conform.status.success(),
        "tsmodel conform failed:\nstdout: {}\nstderr: {}\ntrace:\n{}",
        String::from_utf8_lossy(&conform.stdout),
        String::from_utf8_lossy(&conform.stderr),
        fs::read_to_string(&conform_log).unwrap_or_default()
    );

    // Negative control: appending an illegal `recover` while already `up` MUST fail `tsmodel conform`!
    let bad_log = dir.0.join("bad_durability_trace.jsonl");
    let mut bad_content = fs::read_to_string(&conform_log).unwrap();
    bad_content.push_str("{\"instance\":\"Host\",\"key\":\"recover\"}\n");
    fs::write(&bad_log, bad_content).unwrap();
    let bad_res = Command::new("./specs/node_modules/.bin/tsmodel")
        .args([
            "conform",
            "specs/durability.ts",
            bad_log.to_str().unwrap(),
            "--unlogged",
            "Caller,External",
            "--logs-faults",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_res.status.success(),
        "corrupted durability trace unexpectedly passed tsmodel conform!"
    );
}
