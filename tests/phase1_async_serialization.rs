#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use common::Session;

const BOX: &str = env!("CARGO_BIN_EXE_tts-box");

#[test]
fn resume_slot_drains_a_full_trigger_mailbox_in_fifo_order() {
    let mut session = Session::of(
        &["--mailbox=4"],
        r#"
interface Caps { timer(ms: number): Promise<{ ok: true }>; }
export const start = 0;
export async function handle(state: number, msg: number, caps: Caps): Promise<[number, number]> {
  const next = state + msg;
  if (msg === 1) await caps.timer(1);
  return [next, next];
}
"#,
    );
    assert_eq!(
        session.send("1"),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    session.write(
        &(2..=6)
            .map(|id| format!(r#"{{"id":{id},"op":"send","to":"p","msg":{id}}}"#))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    assert_eq!(session.read(), r#"{"id":6,"error":"mailbox_full"}"#);
    assert_eq!(
        session.ask(r#"{"id":7,"op":"send","to":"p","msg":{"from":"timer","tag":"__k1"}}"#),
        r#"{"id":7,"reply":1}"#
    );
    for (id, counter) in [(2, 3), (3, 6), (4, 10), (5, 15)] {
        assert_eq!(
            session.read(),
            format!(r#"{{"id":{id},"reply":{counter}}}"#)
        );
    }
}

#[test]
fn pipelined_async_answers_drain_across_default_and_preemptive_fuel() {
    let source = r#"
type TimerAns = { readonly ok: true } | { readonly error: string };
interface Caps { timer(ms: number): Promise<TimerAns>; }
interface State { readonly total: number; readonly log: string[]; }
interface Req { readonly tag: string; readonly n: number; readonly fail: boolean; }
interface EnvMsg { readonly from: "caller"; readonly msg: Req; }
export const start: State = { total: 0, log: [] };
export async function handle(
  s: State,
  env: EnvMsg,
  caps: Caps,
): Promise<[State, { readonly reply: { readonly tag: string; readonly total: number; readonly caught: string } }]> {
  const m = env.msg;
  let acc = m.n;
  let caught = "none";
  try {
    await caps.timer(1);
    acc += 3;
    if (m.fail) throw `err:${m.tag}`;
  } catch (e) {
    caught = `caught:${e}`;
    await caps.timer(1);
    acc += 10;
  }
  await caps.timer(1);
  const total = s.total + acc;
  return [
    { total, log: [...s.log, `${m.tag}:${total}`] },
    { reply: { tag: m.tag, total, caught } },
  ];
}
"#;
    let batch = [
        r#"{"id":1,"op":"send","to":"p","msg":{"from":"caller","msg":{"tag":"A","n":1,"fail":true}}}"#,
        r#"{"id":2,"op":"send","to":"p","msg":{"from":"caller","msg":{"tag":"B","n":2,"fail":false}}}"#,
        r#"{"id":3,"op":"send","to":"p","msg":{"from":"timer","tag":"__k1"}}"#,
        r#"{"id":4,"op":"send","to":"p","msg":{"from":"timer","tag":"__k2"}}"#,
        r#"{"id":5,"op":"send","to":"p","msg":{"from":"timer","tag":"__k3"}}"#,
        r#"{"id":6,"op":"send","to":"p","msg":{"from":"timer","tag":"__k1"}}"#,
        r#"{"id":7,"op":"send","to":"p","msg":{"from":"timer","tag":"__k2"}}"#,
    ]
    .join("\n");
    let expected = [
        r#"{"id":1,"reply":{"timer":{"afterMs":1,"tag":"__k1"}}}"#,
        r#"{"id":3,"reply":{"timer":{"afterMs":1,"tag":"__k2"}}}"#,
        r#"{"id":4,"reply":{"timer":{"afterMs":1,"tag":"__k3"}}}"#,
        r#"{"id":5,"reply":{"reply":{"tag":"A","total":14,"caught":"caught:err:A"}}}"#,
        r#"{"id":2,"reply":{"timer":{"afterMs":1,"tag":"__k1"}}}"#,
        r#"{"id":6,"reply":{"timer":{"afterMs":1,"tag":"__k2"}}}"#,
        r#"{"id":7,"reply":{"reply":{"tag":"B","total":19,"caught":"none"}}}"#,
    ];
    for flags in [&[][..], &["--fuel=13"][..]] {
        let mut session = Session::of(flags, source);
        session.write(&batch);
        for line in expected {
            assert_eq!(session.read(), line, "flags={flags:?}");
        }
    }
}

#[test]
fn full_trigger_mailbox_accepts_pipelined_answers_and_stop_orders_checked_answer() {
    let source = r#"
interface Caps { timer(ms: number): Promise<{ ok: true }>; }
export const start = 0;
export async function handle(state: number, msg: number, caps: Caps): Promise<[number, number]> {
  const next = state + msg;
  if (msg === 1) {
    await caps.timer(1);
    await caps.timer(1);
  }
  return [next, next];
}
"#;
    let mut session = Session::of(&["--mailbox=4"], source);
    assert_eq!(
        session.send("1"),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    session.write(
        &(2..=6)
            .map(|id| format!(r#"{{"id":{id},"op":"send","to":"p","msg":{id}}}"#))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    assert_eq!(session.read(), r#"{"id":6,"error":"mailbox_full"}"#);
    session.write(
        &[
            r#"{"id":7,"op":"send","to":"p","msg":{"from":"timer","tag":"__k1"}}"#,
            r#"{"id":8,"op":"send","to":"p","msg":{"from":"timer","tag":"__k2"}}"#,
        ]
        .join("\n"),
    );
    for line in [
        r#"{"id":7,"reply":{"timer":{"afterMs":1,"tag":"__k2"}}}"#,
        r#"{"id":8,"reply":1}"#,
        r#"{"id":2,"reply":3}"#,
        r#"{"id":3,"reply":6}"#,
        r#"{"id":4,"reply":10}"#,
        r#"{"id":5,"reply":15}"#,
    ] {
        assert_eq!(session.read(), line);
    }

    let mut names = tts_kernel::names::Names::default();
    let program = tts::compiler::compile(source, &mut names).unwrap();
    let config = tts::runtime::Config {
        mailbox: 4,
        fuel: 1,
        ..tts::runtime::Config::default()
    };
    let mut runtime = tts::runtime::Runtime::headless(
        config,
        vec![tts::runtime::Kind {
            name: "p".encode_utf16().collect(),
            program,
        }],
        names,
    );
    assert_eq!(
        runtime.run_line_until_idle(br#"{"id":0,"op":"spawn","kind":"p","name":"p"}"#),
        vec![r#"{"id":0,"ok":true}"#]
    );
    assert_eq!(
        runtime.run_line_until_idle(br#"{"id":1,"op":"send","to":"p","msg":1}"#),
        vec![r#"{"id":1,"reply":{"timer":{"afterMs":1,"tag":"__k1"}}}"#]
    );
    for id in 2..=6 {
        runtime.ingest_line(format!(r#"{{"id":{id},"op":"send","to":"p","msg":{id}}}"#).as_bytes());
    }
    let trigger_replies: Vec<String> = runtime
        .take_replies()
        .into_iter()
        .map(|bytes| String::from_utf8(bytes).unwrap())
        .collect();
    assert_eq!(trigger_replies, vec![r#"{"id":6,"error":"mailbox_full"}"#]);
    for id in 7..=11 {
        runtime.ingest_line(
            format!(r#"{{"id":{id},"op":"send","to":"p","msg":{{"from":"timer","tag":"__k1"}}}}"#)
                .as_bytes(),
        );
    }
    let answer_replies: Vec<String> = runtime
        .take_replies()
        .into_iter()
        .map(|bytes| String::from_utf8(bytes).unwrap())
        .collect();
    assert_eq!(answer_replies, vec![r#"{"id":11,"error":"mailbox_full"}"#]);
    runtime.step_slice();
    assert!(runtime.take_replies().is_empty());
    runtime.ingest_line(br#"{"id":99,"op":"stop","name":"p"}"#);
    let stop_replies: Vec<String> = runtime
        .take_replies()
        .into_iter()
        .map(|bytes| String::from_utf8(bytes).unwrap())
        .collect();
    assert_eq!(
        stop_replies,
        vec![
            r#"{"id":7,"error":"ended","reason":"stopped"}"#,
            r#"{"id":2,"error":"ended","reason":"stopped"}"#,
            r#"{"id":3,"error":"ended","reason":"stopped"}"#,
            r#"{"id":4,"error":"ended","reason":"stopped"}"#,
            r#"{"id":5,"error":"ended","reason":"stopped"}"#,
            r#"{"id":8,"error":"ended","reason":"stopped"}"#,
            r#"{"id":9,"error":"ended","reason":"stopped"}"#,
            r#"{"id":10,"error":"ended","reason":"stopped"}"#,
            r#"{"id":99,"ok":true}"#,
        ]
    );

    assert_eq!(
        runtime.run_line_until_idle(br#"{"id":10,"op":"spawn","kind":"p","name":"q"}"#),
        vec![r#"{"id":10,"ok":true}"#]
    );
    assert_eq!(
        runtime.run_line_until_idle(br#"{"id":11,"op":"send","to":"q","msg":1}"#),
        vec![r#"{"id":11,"reply":{"timer":{"afterMs":1,"tag":"__k1"}}}"#]
    );
    runtime.ingest_line(br#"{"id":20,"op":"send","to":"q","msg":2}"#);
    runtime.ingest_line(br#"{"id":21,"op":"send","to":"q","msg":{"from":"timer","tag":"__k1"}}"#);
    runtime.ingest_line(br#"{"id":22,"op":"send","to":"q","msg":3}"#);
    runtime.ingest_line(br#"{"id":100,"op":"stop","name":"q"}"#);
    let idle_stop_replies: Vec<String> = runtime
        .take_replies()
        .into_iter()
        .map(|bytes| String::from_utf8(bytes).unwrap())
        .collect();
    assert_eq!(
        idle_stop_replies,
        vec![
            r#"{"id":20,"error":"ended","reason":"stopped"}"#,
            r#"{"id":21,"error":"ended","reason":"stopped"}"#,
            r#"{"id":22,"error":"ended","reason":"stopped"}"#,
            r#"{"id":100,"ok":true}"#,
        ]
    );
}

#[test]
fn readonly_invariant_runs_with_state_over_one_third_of_cap() {
    let mut session = Session::of(
        &["--cap=1048576"],
        r#"
type State = { text: string; turns: number };
export const start: State = { text: "", turns: 0 };
function valid(s: State): boolean { return s.turns === 0 || s.text.length === 215040; }
export function invariant(s: State): boolean { return valid(s); }
export function handle(s: State, msg: number): [State, number] {
  if (s.turns === 0) s.text = "x".repeat(215040);
  s.turns += msg;
  return [s, s.turns];
}
"#,
    );
    for count in 1..=4 {
        assert_eq!(session.send("1"), format!(r#""reply":{count}"#));
    }
}

#[test]
fn mutating_invariant_helper_is_isolated() {
    let mut session = Session::of(
        &[],
        r#"
type State = { ledger: Map<string, number> };
export const start: State = { ledger: new Map([["settled", 0]]) };
function check(s: State): boolean {
  const value = s.ledger.get("settled") ?? 0;
  s.ledger.set("settled", 100);
  return value >= 0;
}
export function invariant(s: State): boolean { return check(s); }
export function handle(s: State, delta: number): [State, number] {
  const value = (s.ledger.get("settled") ?? 0) + delta;
  s.ledger.set("settled", value);
  return [s, value];
}
"#,
    );
    assert_eq!(session.send("1"), r#""reply":1"#);
    assert_eq!(session.send("-3"), r#""error":"invariant_violated""#);
    assert_eq!(session.send("1"), r#""reply":2"#);
}

struct Server {
    child: Child,
    dir: PathBuf,
}

impl Server {
    fn start(processes: &str, files: &[(&str, &str)], db: bool) -> (Self, SocketAddr) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "phase1-async-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        for (name, body) in files {
            fs::write(dir.join(name), body).unwrap();
        }
        fs::write(
            dir.join("manifest.json"),
            format!(
                r#"{{"processes":{processes},"boxes":[],"listen":[{{"name":"web","bind":"127.0.0.1:0","to":"a"}}],"limits":{{"waiting":32,"deadline":5000}}}}"#
            ),
        )
        .unwrap();
        let child = Self::launch(&dir, db);
        let server = Self { child, dir };
        let addr = server.address();
        (server, addr)
    }

    fn launch(dir: &Path, db: bool) -> Child {
        let mut command = Command::new(BOX);
        command
            .arg("serve")
            .current_dir(dir)
            .env("TTS_BOX_LISTEN_FILE", dir.join("listen.json"));
        if db {
            command.arg("--db=wal.db");
        }
        command
            .arg("manifest.json")
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn address(&self) -> SocketAddr {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Ok(raw) = fs::read_to_string(self.dir.join("listen.json"))
                && let Some(addr) = raw.split('"').nth(3).and_then(|value| value.parse().ok())
            {
                return addr;
            }
            assert!(Instant::now() < deadline, "server did not bind");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        self.child.wait().unwrap();
    }

    fn restart(&mut self) -> SocketAddr {
        self.stop();
        fs::remove_file(self.dir.join("listen.json")).unwrap();
        self.child = Self::launch(&self.dir, true);
        self.address()
    }

    fn verify_wal(&mut self) {
        self.stop();
        let output = Command::new(BOX)
            .args(["wal", "verify", "--json", "manifest.json", "wal.db"])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success() && stdout.contains(r#""ok":true"#),
            "{stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn request(addr: SocketAddr, path: &str) -> TcpStream {
    let timeout = Duration::from_secs(5);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    stream
}

fn post(addr: SocketAddr, path: &str, body: &str) -> (u16, String) {
    let timeout = Duration::from_secs(5);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    reply(stream)
}

fn reply(mut stream: TcpStream) -> (u16, String) {
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    (
        head.split_whitespace().nth(1).unwrap().parse().unwrap(),
        body.to_owned(),
    )
}

const TIMER_ACTOR: &str = r#"[{"name":"a","program":"a.ts","timer":true}]"#;

#[test]
fn twenty_concurrent_http_settlements_compose_and_verify_in_wal() {
    let (mut server, addr) = Server::start(
        TIMER_ACTOR,
        &[(
            "a.ts",
            r#"
type Msg = { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string };
type State = { settledCount: number; ledger: Map<string, number>; seen: Set<string> };
interface Caps { timer(ms: number): Promise<{ ok: true }>; }
export const start: State = { settledCount: 0, ledger: new Map(), seen: new Set() };
export async function handle(s: State, msg: Msg, caps: Caps) {
  if (msg.path === "/status") {
    return [s, { reply: { status: 200, body: `${s.settledCount}:${s.ledger.size}:${s.seen.size}` } }];
  }
  const settledCount = s.settledCount + 1;
  await caps.timer(15);
  s.settledCount = settledCount;
  s.ledger.set(msg.path, settledCount);
  s.seen.add(msg.path);
  return [s, { reply: { status: 200, body: `${settledCount}` } }];
}
"#,
        )],
        true,
    );
    let start = Barrier::new(20);
    thread::scope(|scope| {
        let mut workers = Vec::new();
        for id in 0..20 {
            let start = &start;
            workers.push(scope.spawn(move || {
                start.wait();
                let (status, body) = reply(request(addr, &format!("/settle/{id}")));
                assert_eq!(status, 200);
                body.parse::<u32>().unwrap()
            }));
        }
        let mut counts: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        counts.sort_unstable();
        assert_eq!(counts, (1..=20).collect::<Vec<_>>());
    });
    assert_eq!(reply(request(addr, "/status")), (200, "20:20:20".into()));
    server.verify_wal();
}

#[test]
fn async_peer_cycles_reject_and_sequential_peer_calls_succeed() {
    let (_server, addr) = Server::start(
        r#"[{"name":"a","program":"a.ts","peers":["a","b"]},{"name":"b","program":"b.ts","peers":["a"]}]"#,
        &[
            (
                "a.ts",
                r#"
type Listen = { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string };
type Peer = { from: "peer"; peer: string; msg: string };
interface Caps { peer(to: string, msg: string): Promise<{ ok: string } | { error: string }>; }
export const start = 0;
function result(a: {ok: string; error?: string} | {error: string; ok?: string}): string {
  return a.ok ?? a.error ?? "missing";
}
export async function handle(s: number, msg: Listen | Peer, caps: Caps) {
  if (msg.from === "peer") return [s, { reply: "unexpected" }];
  let body = "";
  if (msg.path === "/self") {
    const ans = await caps.peer("a", "call");
    body = result(ans);
  } else if (msg.path === "/cycle") {
    const ans = await caps.peer("b", "cycle");
    body = result(ans);
  } else {
    const first = await caps.peer("b", "call");
    const second = await caps.peer("b", "call");
    body = result(first) + ":" + result(second);
  }
  return [s, { reply: { status: 200, body } }];
}
"#,
            ),
            (
                "b.ts",
                r#"
type Msg = { from: "peer"; peer: string; msg: string };
interface Caps { peer(to: string, msg: string): Promise<{ ok: string } | { error: string }>; }
export const start = 0;
export async function handle(s: number, msg: Msg, caps: Caps) {
  if (msg.msg === "cycle") {
    const ans = await caps.peer("a", "back");
    return [s, { reply: "error" in ans ? ans.error : ans.ok }];
  }
  return [s + 1, { reply: `${s + 1}` }];
}
"#,
            ),
        ],
        false,
    );
    assert_eq!(reply(request(addr, "/cycle")), (200, "peer_busy".into()));
    assert_eq!(reply(request(addr, "/self")), (200, "peer_busy".into()));
    assert_eq!(reply(request(addr, "/twice")), (200, "1:2".into()));
}

#[test]
fn failed_resume_unwedges_the_next_http_trigger() {
    let (mut server, addr) = Server::start(
        TIMER_ACTOR,
        &[(
            "a.ts",
            r#"
type Msg = { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string };
interface Caps { timer(ms: number): Promise<{ ok: true }>; }
export const start = 0;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(s: number, msg: Msg, caps: Caps) {
  if (msg.path === "/fail") {
    await caps.timer(500);
    return [-1, { reply: { status: 200, body: "unexpected" } }];
  }
  return [s + 1, { reply: { status: 200, body: `${s + 1}` } }];
}
"#,
        )],
        true,
    );
    let failed = request(addr, "/fail");
    let wal = tts_wal::WalReader::open(&server.dir.join("wal.db")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let turns = wal.load_turns(Some("a"), None).unwrap();
        if let Some(turn) = turns.first() {
            assert_eq!(turn.effect_kind, "timer");
            break;
        }
        assert!(Instant::now() < deadline, "actor did not suspend");
        thread::sleep(Duration::from_millis(5));
    }
    let next = request(addr, "/next");
    assert_eq!(reply(failed).0, 502);
    assert_eq!(reply(next), (200, "1".into()));
    assert_eq!(reply(request(addr, "/next")), (200, "2".into()));
    let turns = wal.load_turns(Some("a"), None).unwrap();
    assert_eq!(turns[1].effect_kind, "abort");
    assert_eq!(turns[1].workflow_id, turns[0].workflow_id);
    assert!(tts_wal::PendingWorkflow::collect(&turns).is_empty());
    let abort_seq = turns[1].seq;
    drop(wal);
    let addr = server.restart();
    assert_eq!(reply(request(addr, "/next")), (200, "3".into()));
    server.verify_wal();

    let mut studio = Command::new(BOX)
        .args(["studio", "--listen=127.0.0.1:0", "manifest.json", "wal.db"])
        .current_dir(&server.dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(studio.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let studio_addr: SocketAddr = line
        .trim()
        .strip_prefix("tts-studio listening on http://")
        .unwrap_or_else(|| panic!("unexpected studio line {line:?}"))
        .parse()
        .unwrap();
    let abort_state = reply(request(studio_addr, &format!("/api/state?seq={abort_seq}")));
    let abort_fork = post(
        studio_addr,
        "/api/fork",
        &format!(
            r#"{{"seq":{abort_seq},"msg":{{"from":"listen","listener":"web","method":"GET","path":"/next","headers":[],"body":""}}}}"#
        ),
    );
    let abort_repro = reply(request(studio_addr, &format!("/api/repro?seq={abort_seq}")));
    let _ = studio.kill();
    let _ = studio.wait();
    assert_eq!(abort_state.0, 200, "{}", abort_state.1);
    assert!(
        abort_state.1.contains(r#""abort":"invariant_violated""#),
        "{}",
        abort_state.1
    );
    assert_eq!(abort_fork.0, 400, "{}", abort_fork.1);
    assert_eq!(abort_repro.0, 200, "{}", abort_repro.1);
    let reproducer = server.dir.join("abort.test.ts");
    fs::write(&reproducer, &abort_repro.1).unwrap();
    let tts = env!("CARGO_BIN_EXE_tts");
    let failed_test = Command::new(tts)
        .arg("test")
        .arg(&reproducer)
        .output()
        .unwrap();
    assert_eq!(
        failed_test.status.code(),
        Some(1),
        "{} {}",
        abort_repro.1,
        String::from_utf8_lossy(&failed_test.stderr)
    );

    let fixed_dir = server.dir.join("fixed");
    fs::create_dir_all(&fixed_dir).unwrap();
    let actor = fs::read_to_string(server.dir.join("a.ts")).unwrap();
    fs::write(
        fixed_dir.join("a.ts"),
        actor.replace("return [-1,", "return [s,"),
    )
    .unwrap();
    let fixed_test = fixed_dir.join("abort.test.ts");
    fs::write(&fixed_test, &abort_repro.1).unwrap();
    let passed_test = Command::new(tts)
        .args(["test", "--compare-node"])
        .arg(fixed_test)
        .output()
        .unwrap();
    assert!(
        passed_test.status.success(),
        "{} {}",
        String::from_utf8_lossy(&passed_test.stdout),
        String::from_utf8_lossy(&passed_test.stderr)
    );

    let candidate_dir = server.dir.join("candidate");
    fs::create_dir_all(&candidate_dir).unwrap();
    fs::write(
        candidate_dir.join("a.ts"),
        r#"
type Msg = { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string };
interface Caps { timer(ms: number): Promise<{ ok: true }>; }
export const start = 0;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(s: number, msg: Msg, _caps: Caps) {
  if (msg.path === "/fail") {
    return [s, { reply: { status: 200, body: "ok" } }];
  }
  return [s + 1, { reply: { status: 200, body: `${s + 1}` } }];
}
"#,
    )
    .unwrap();
    fs::write(
        candidate_dir.join("manifest.json"),
        r#"{"processes":[{"name":"a","program":"a.ts","timer":true}],"boxes":[],"listen":[{"name":"web","bind":"127.0.0.1:0","to":"a"}]}"#,
    )
    .unwrap();
    let shadow = Command::new(BOX)
        .args(["shadow", "--json", "candidate/manifest.json", "wal.db"])
        .current_dir(&server.dir)
        .output()
        .unwrap();
    let shadow_out = String::from_utf8(shadow.stdout).unwrap();
    assert!(
        shadow.status.success()
            && shadow_out.contains(r#""ok":true"#)
            && shadow_out.contains(r#""diffs":1"#)
            && shadow_out.contains(r#""skippedDivergedAnswers":1"#),
        "{shadow_out} {}",
        String::from_utf8_lossy(&shadow.stderr)
    );
}
