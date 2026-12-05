use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rusqlite::{Connection, params};
use tts_wal::{GENESIS_HASH, TurnHashView, WalStore};

const BOX: &str = env!("CARGO_BIN_EXE_tts-box");
const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TURN_COUNT: u64 = 1_000_000;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "phase2-3-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Running(Child);

#[test]
fn reopening_wal_reuses_the_existing_process_sequence_index() {
    let fixture = Fixture::new();
    let path = fixture.0.join("upgrade.db");
    drop(WalStore::open(&path).unwrap());
    let conn = Connection::open(&path).unwrap();
    // An already-deployed database has the process/sequence index under this name.
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_wal_turns_proc_seq ON wal_turns(process, seq)",
    )
    .unwrap();
    drop(WalStore::open(&path).unwrap());
    let indexes: i64 = conn.query_row(
        "SELECT COUNT(*) FROM pragma_index_list('wal_turns') AS i WHERE (SELECT group_concat(name, ',') FROM pragma_index_info(i.name) ORDER BY seqno) = 'process,seq'",
        [], |row| row.get(0)
    ).unwrap();
    assert_eq!(indexes, 1);
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn expect_status(output: Output, expected: i32) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
    stdout.into_owned()
}

const ASYNC_ACTOR: &str = r#"
interface Caps {
  timer(afterMs: number): Promise<{ ok: true } | { error: string }>;
  peer(to: "worker", msg: string): Promise<{ ok: string } | { error: string }>;
}
export const start = 0;
export function invariant(state: number): boolean { return state >= 0; }
export async function handle(state: number, input: { from: "caller"; msg: string }, caps: Caps): Promise<[number, { reply: { status: number; ok: boolean } }]> {
  const tick = await caps.timer(1);
  if ("error" in tick) return [state, { reply: { status: 502, ok: false } }];
  const record = await caps.peer("worker", input.msg);
  if ("error" in record) return [state, { reply: { status: 502, ok: false } }];
  return [state + 1, { reply: { status: 503, ok: false } }];
}
"#;

#[test]
fn async_repro_fails_on_recorded_incident_and_passes_after_fix() {
    let fixture = Fixture::new();
    let actor = fixture.write("actor.ts", ASYNC_ACTOR);
    fixture.write("worker.ts", r#"
export const start = 0;
export function handle(state: number, input: { from: "peer"; peer: "actor"; msg: string }): [number, { reply: string }] {
  return [state + 1, { reply: input.msg + " processed" }];
}
"#);
    let manifest = fixture.write(
        "manifest.json",
        r#"{"processes":[{"name":"actor","program":"actor.ts","timer":true,"peers":["worker"]},{"name":"worker","program":"worker.ts"}],"boxes":[]}"#,
    );
    let db = fixture.0.join("incident.db");
    let mut host = Running(
        Command::new(BOX)
            .args(["host", &format!("--db={}", db.display())])
            .arg(&manifest)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut responses = BufReader::new(host.0.stdout.take().unwrap());
    writeln!(
        host.0.stdin.as_mut().unwrap(),
        r#"{{"id":1,"op":"send","to":"actor","msg":"key"}}"#
    )
    .unwrap();
    let mut answer = String::new();
    responses.read_line(&mut answer).unwrap();
    assert!(answer.contains(r#""status":503"#), "{answer}");
    drop(host.0.stdin.take());
    assert!(host.0.wait().unwrap().success());

    let studio_addr = socket();
    let studio = Running(
        Command::new(BOX)
            .args(["studio", &format!("--listen={studio_addr}")])
            .arg(&manifest)
            .arg(&db)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(studio_addr, "<title>tts studio</title>");
    let state = request(studio_addr, "GET", "/api/state?seq=2", "").unwrap();
    assert!(
        state.contains(r#""suspended":true,"step":1,"pendingEffect":{"timer":"#),
        "{state}"
    );
    assert!(
        state.contains(r#""suspended":true,"step":2,"pendingEffect":{"peer":"#),
        "{state}"
    );
    let workflow = request(studio_addr, "GET", "/api/workflow?seq=4", "").unwrap();
    assert!(
        workflow.contains(r#""seq":3,"workflowId":1,"process":"worker""#),
        "{workflow}"
    );
    assert_eq!(
        workflow,
        request(studio_addr, "GET", "/api/workflow?workflow_id=1", "").unwrap()
    );
    assert!(
        request(studio_addr, "GET", "/api/workflow?workflow_id=0", "")
            .unwrap()
            .starts_with("HTTP/1.1 404")
    );
    assert!(
        request(studio_addr, "GET", "/api/workflow?seq=999", "")
            .unwrap()
            .starts_with("HTTP/1.1 404")
    );
    let pending = request(studio_addr, "GET", "/api/repro?seq=2", "").unwrap();
    assert!(pending.starts_with("HTTP/1.1 200"), "{pending}");
    let (_, pending_source) = pending.split_once("\r\n\r\n").unwrap();
    let pending_test = fixture.write("pending.test.ts", pending_source);
    expect_status(
        Command::new(TTS)
            .args(["test", "--compare-node"])
            .arg(pending_test)
            .output()
            .unwrap(),
        0,
    );
    drop(studio);

    let source = fixture.0.join("incident.test.ts");
    expect_status(
        Command::new(BOX)
            .args([
                "repro",
                "--seq=4",
                "--workflow",
                &format!("--out={}", source.display()),
            ])
            .arg(&manifest)
            .arg(&db)
            .output()
            .unwrap(),
        0,
    );
    let generated = fs::read_to_string(&source).unwrap();
    assert!(
        generated.contains("Promise.resolve")
            && generated.contains("reproHealthy")
            && generated.contains("worker.ts"),
        "{generated}"
    );
    expect_status(
        Command::new(TTS).arg("test").arg(&source).output().unwrap(),
        1,
    );
    fs::write(
        actor,
        ASYNC_ACTOR.replace("status: 503, ok: false", "status: 200, ok: true"),
    )
    .unwrap();
    expect_status(
        Command::new(TTS)
            .args(["test", "--compare-node"])
            .arg(source)
            .output()
            .unwrap(),
        0,
    );
}

fn check_reproducer(test: &Path, expected: i32) {
    for flags in [vec!["test"], vec!["test", "--compare-node"]] {
        let output = Command::new(TTS).args(flags).arg(test).output().unwrap();
        let result = format!(
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!result.contains("parity mismatch"), "{result}");
        expect_status(output, expected);
    }
}

#[test]
fn workflow_repro_uses_live_nested_peer_answer_after_invariant_abort() {
    let fixture = Fixture::new();
    let root = r#"
interface Caps { peer(to: "middle", msg: number): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export function invariant(state: number): boolean { return state >= 0; }
export async function handle(state: number, input: { from: "caller"; msg: number }, caps: Caps): Promise<[number, { reply: number }]> {
  try {
    const answer = await caps.peer("middle", input.msg);
    if ("ok" in answer) return [answer.ok, { reply: answer.ok }];
  } catch { return [state, { reply: 0 }]; }
  return [state, { reply: 0 }];
}
"#;
    let leaf = r#"
export const start = 0;
export function handle(state: number, input: { from: "peer"; peer: string; msg: number }): [number, { reply: number }] {
  return [state, { reply: -input.msg }];
}
"#;
    fixture.write("actor.ts", root);
    fixture.write("middle.ts", r#"
interface Caps { peer(to: "leaf", msg: number): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export async function handle(state: number, input: { from: "peer"; peer: string; msg: number }, caps: Caps): Promise<[number, { reply: number }]> {
  const answer = await caps.peer("leaf", input.msg);
  if ("error" in answer) return [state, { reply: 0 }];
  return [state + 1, { reply: answer.ok + 1 }];
}
"#);
    fixture.write("leaf.ts", leaf);
    let manifest = fixture.write("manifest.json", r#"{"processes":[{"name":"actor","program":"actor.ts","peers":["middle"]},{"name":"middle","program":"middle.ts","peers":["leaf"]},{"name":"leaf","program":"leaf.ts"}],"boxes":[]}"#);
    let db = fixture.0.join("incident.db");
    let mut host = Running(
        Command::new(BOX)
            .args(["host", &format!("--db={}", db.display())])
            .arg(&manifest)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdout = BufReader::new(host.0.stdout.take().unwrap());
    writeln!(
        host.0.stdin.as_mut().unwrap(),
        r#"{{"id":1,"op":"send","to":"actor","msg":7}}"#
    )
    .unwrap();
    let mut answer = String::new();
    stdout.read_line(&mut answer).unwrap();
    assert!(
        answer.contains(r#""error":"invariant_violated""#),
        "{answer}"
    );
    drop(host.0.stdin.take());
    assert!(host.0.wait().unwrap().success());

    let wal = tts_wal::WalReader::open(&db).unwrap();
    let abort = wal.turn_by_seq(5).unwrap().unwrap();
    assert_eq!(abort.effect_kind, "abort");
    assert!(
        abort.envelope_json.contains(r#""from":"peer""#)
            && abort.envelope_json.contains(r#""ok":-6"#),
        "{abort:?}"
    );
    expect_status(
        Command::new(BOX)
            .args(["wal", "verify", "--json"])
            .arg(&manifest)
            .arg(&db)
            .output()
            .unwrap(),
        0,
    );

    // Rebuild two internally consistent hash chains. Old WALs contain no
    // continuation; a new-style row claiming a healthy resume failed is invalid.
    for (name, envelope, expected) in [
        ("legacy.db", "null".to_owned(), 0),
        ("false-abort.db", abort.envelope_json.replace("-6", "6"), 1),
    ] {
        let copy = fixture.0.join(name);
        let mut store = WalStore::open(&copy).unwrap();
        for turn in wal.workflow_turns(abort.workflow_id).unwrap() {
            let env = if turn.seq == abort.seq {
                &envelope
            } else {
                &turn.envelope_json
            };
            store
                .record_turn(
                    turn.workflow_id,
                    &turn.process,
                    &turn.kind,
                    turn.cap,
                    env,
                    &turn.effect_kind,
                    &turn.effect_json,
                )
                .unwrap();
        }
        drop(store);
        let report = expect_status(
            Command::new(BOX)
                .args(["wal", "verify", "--json"])
                .arg(&manifest)
                .arg(&copy)
                .output()
                .unwrap(),
            expected,
        );
        assert!(report.contains(r#""chain":"verified""#), "{report}");
        if expected != 0 {
            assert!(
                report.contains("recorded resume did not violate invariant"),
                "{report}"
            );
        }
    }

    let generate = |seq: usize, workflow: bool| {
        let path = fixture.0.join(format!("incident-{seq}-{workflow}.test.ts"));
        let mut cmd = Command::new(BOX);
        cmd.args([
            "repro",
            &format!("--seq={seq}"),
            &format!("--out={}", path.display()),
        ]);
        if workflow {
            cmd.arg("--workflow");
        }
        expect_status(cmd.arg(&manifest).arg(&db).output().unwrap(), 0);
        path
    };
    // The root catches the mock's prefix sentinel; the call still happened.
    check_reproducer(&generate(1, false), 0);
    let solo = generate(5, false);
    let chain = generate(5, true);
    check_reproducer(&solo, 1);
    check_reproducer(&chain, 1);

    // Do not regenerate either file. The solo mock still contains -6; the
    // workflow must carry the leaf's changed result through *both* peer hops.
    fixture.write("leaf.ts", &leaf.replace("-input.msg", "input.msg"));
    check_reproducer(&chain, 0);
    check_reproducer(&solo, 1);
    fixture.write(
        "actor.ts",
        &root.replace("[answer.ok,", "[Math.abs(answer.ok),"),
    );
    check_reproducer(&solo, 0);
}

#[test]
fn async_test_mocks_receive_box_and_crypto_arguments() {
    let fixture = Fixture::new();
    fixture.write("actor.ts", r#"
interface Caps {
  ask(box: string, fnName: string, args: string[]): Promise<{ ok: string } | { error: string; code?: string }>;
  crypto(req: { op: "sha256"; data: string }): Promise<{ ok: { hex: string } } | { error: string }>;
}
export const start = 0;
export async function handle(state: number, input: string, caps: Caps): Promise<[number, { reply: string }]> {
  const box = await caps.ask("worker", "transform", [input]);
  if ("error" in box) return [state, { reply: box.code ?? box.error }];
  const digest = await caps.crypto({ op: "sha256", data: box.ok });
  if ("error" in digest) return [state, { reply: digest.error }];
  return [state + 1, { reply: digest.ok.hex }];
}
"#);
    let test = fixture.write("caps.test.ts", r#"
import { handle } from "./actor.ts";

export async function test_inline_mocks(): Promise<boolean> {
  const [state, out] = await handle(7, "input", {
    ask: (box: string, fnName: string, args: string[]) => {
      if (box !== "worker" || fnName !== "transform" || args[0] !== "input") throw "wrong box call";
      return Promise.resolve({ ok: "transformed" });
    },
    crypto(req: { op: "sha256"; data: string }) {
      if (req.op !== "sha256" || req.data !== "transformed" || Object.keys(req).length !== 2) throw "wrong crypto request";
      return Promise.resolve({ ok: { hex: "mock digest" } });
    },
  });
  return state === 8 && out.reply === "mock digest";
}

export async function test_resolved_value(): Promise<boolean> {
  return (await Promise.resolve("ready")) === "ready";
}

export async function test_box_error_fields(): Promise<boolean> {
  const mockCaps = {
    ask: () => Promise.resolve({ error: "threw", code: "BOX_FAILED" }),
    crypto(): Promise<never> { throw "crypto ran after a box error"; },
  };
  const [state, out] = await handle(7, "input", mockCaps);
  return state === 7 && out.reply === "BOX_FAILED";
}
"#);
    expect_status(
        Command::new(TTS)
            .args(["test", "--compare-node"])
            .arg(test)
            .output()
            .unwrap(),
        0,
    );
    for (call, diagnostic) in [
        (
            r#"await handle(7, "input")"#,
            "awaited handle takes exactly 3 arguments",
        ),
        (
            r#"await handle(7, "input", missing)"#,
            "literal capability mock object",
        ),
        (
            r#"await handle(...args, "input", { ask() { throw "unused"; } })"#,
            "spread arguments are not allowed",
        ),
    ] {
        let invalid = fixture.write(
            "invalid.test.ts",
            &format!(
                r#"import {{ handle }} from "./actor.ts";
export async function test_invalid(): Promise<boolean> {{
  const missing = {{}};
  const args = [7];
  {call};
  return true;
}}
"#
            ),
        );
        let output = Command::new(TTS)
            .args(["test", "--no-typecheck"])
            .arg(invalid)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&output.stderr).contains(diagnostic));
        expect_status(output, 2);
    }
    let unexpected = fixture.write(
        "unexpected.test.ts",
        r#"
import { handle } from "./actor.ts";
export async function test_unexpected_capability(): Promise<boolean> {
  await handle(7, "input", { crypto() { throw "unexpected"; } });
  return true;
}
"#,
    );
    expect_status(
        Command::new(TTS)
            .args(["test", "--no-typecheck"])
            .arg(unexpected)
            .output()
            .unwrap(),
        1,
    );
}

#[test]
fn typed_peer_signatures_keep_crossing_labels() {
    let fixture = Fixture::new();
    fixture.write("peer.ts", r#"
type Secret = string & { readonly __label?: "private" };
type Msg = { readonly from: "peer"; readonly peer: string; readonly tag: string; readonly msg: { readonly value: Secret } };
export const start = 0;
export function handle(state: number, envelope: Msg): [number, { readonly reply: { readonly value: Secret } }] {
  return [state, { reply: { value: envelope.msg.value } }];
}
"#);
    fixture.write(
        "counts.ts",
        r#"
type Msg = { from: "peer"; peer: "sender"; msg: { count: number } };
export const start = 0;
export function handle(state: number, input: Msg): [number, { reply: { count: number } }] {
  return [state, { reply: { count: input.msg.count } }];
}
"#,
    );
    let manifest = fixture.write("manifest.json", r#"{"processes":[{"name":"sender","program":"sender.ts","peers":["peer","counts:*"]},{"name":"peer","program":"peer.ts","allowLabels":["private"],"replyLabels":["private"]}],"pools":[{"name":"counts","program":"counts.ts"}],"boxes":[]}"#);
    let valid = r#"
import type { SenderCaps } from "./.tts/caps.ts";
type Secret = string & { readonly __label?: "private" };
export const start = 0;
/** @sanitizer */
function redact(value: Secret): string { return value.length > 0 ? "redacted" : ""; }
export async function handle(state: number, msg: { from: "caller"; msg: Secret }, caps: SenderCaps): Promise<[number, { reply: string }]> {
  if (msg.msg === "count") {
    const count = await caps.peer("counts:one", { count: 1 });
    if ("error" in count || !("count" in count.ok)) return [state, { reply: "unavailable" }];
    return [state, { reply: count.ok.count === 1 ? "one" : "other" }];
  }
  const answer = await caps.peer("peer", { value: msg.msg });
  if ("error" in answer || !("value" in answer.ok)) return [state, { reply: "unavailable" }];
  return [state, { reply: redact(answer.ok.value) }];
}
"#;
    let sender = fixture.write("sender.ts", valid);
    expect_status(
        Command::new(BOX)
            .arg("sync")
            .arg(&manifest)
            .output()
            .unwrap(),
        0,
    );
    let caps = fs::read_to_string(fixture.0.join(".tts/caps.ts")).unwrap();
    expect_status(
        Command::new(TTS)
            .arg("check")
            .arg(&sender)
            .output()
            .unwrap(),
        0,
    );
    expect_status(
        Command::new(TTS)
            .arg("prove")
            .arg(&manifest)
            .output()
            .unwrap(),
        0,
    );
    fs::write(
        &sender,
        valid.replace("redact(answer.ok.value)", "answer.ok.value"),
    )
    .unwrap();
    let unsafe_proof = Command::new(TTS)
        .arg("prove")
        .arg(manifest)
        .output()
        .unwrap();
    let diagnostic = format!(
        "{} {}",
        String::from_utf8_lossy(&unsafe_proof.stdout),
        String::from_utf8_lossy(&unsafe_proof.stderr)
    );
    assert!(
        !unsafe_proof.status.success() && diagnostic.contains("private"),
        "{diagnostic}"
    );
    assert_eq!(caps.matches(r#"__label?: "private""#).count(), 2, "{caps}");
    assert!(caps.contains("`counts:${string}`"), "{caps}");
    let db = fixture.0.join("labels.db");
    drop(WalStore::open(&db).unwrap());
    let addr = socket();
    let studio = Running(
        Command::new(BOX)
            .args(["studio", &format!("--listen={addr}")])
            .arg(fixture.0.join("manifest.json"))
            .arg(db)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(addr, "<title>tts studio</title>");
    let meta = request(addr, "GET", "/api/meta", "").unwrap();
    assert!(
        meta.contains(r#""labels":{"state":[],"message":["private"],"output":["private"]}"#),
        "{meta}"
    );
    drop(studio);
}

fn seed(fixture: &Fixture) -> PathBuf {
    let path = fixture.0.join("million.db");
    drop(WalStore::open(&path).unwrap());
    let mut connection = Connection::open(&path).unwrap();
    let tx = connection.transaction().unwrap();
    let mut previous = GENESIS_HASH.to_string();
    {
        let mut turns = tx.prepare("INSERT INTO wal_turns VALUES (?1, ?1, 'counter', 'counter', NULL, ?2, 'reply', ?3, ?4, ?5)").unwrap();
        let mut snapshots = tx
            .prepare(
                "INSERT INTO wal_snapshots VALUES ('counter', ?1, 'counter', NULL, ?2, ?3, '')",
            )
            .unwrap();
        let envelope = r#"{"from":"caller","msg":1}"#;
        for seq in 1..=TURN_COUNT {
            let reply = seq.to_string();
            let hash = TurnHashView {
                seq,
                workflow_id: seq,
                process: "counter",
                kind: "counter",
                cap: None,
                envelope_json: envelope,
                effect_kind: "reply",
                effect_json: &reply,
                prev_hash: &previous,
                row_hash: "",
            }
            .compute_row_hash();
            turns
                .execute(params![seq as i64, envelope, reply, previous, hash])
                .unwrap();
            if seq % 1000 == 0 {
                snapshots
                    .execute(params![seq as i64, format!(r#"{{"count":{seq}}}"#), hash])
                    .unwrap();
            }
            previous = hash;
        }
    }
    tx.execute(
        "INSERT INTO wal_meta VALUES ('chain_head:counter', ?1)",
        [previous],
    )
    .unwrap();
    tx.commit().unwrap();
    path
}

fn socket() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn request(addr: SocketAddr, method: &str, target: &str, body: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(200))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

fn wait_for(addr: SocketAddr, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        if request(addr, "GET", "/", "").is_ok_and(|reply| reply.contains(expected)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("expected {expected:?} from {addr}");
}

#[cfg(target_os = "linux")]
fn process_counter(pid: u32, file: &str, key: &str) -> u64 {
    fs::read_to_string(format!("/proc/{pid}/{file}"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn wal_command(command: &mut Command) -> Output {
    #[cfg(not(target_os = "linux"))]
    {
        command.output().unwrap()
    }
    #[cfg(target_os = "linux")]
    {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut baseline = None;
        let mut peak = 0;
        while child.try_wait().unwrap().is_none() {
            let rss = fs::read_to_string(format!("/proc/{}/status", child.id()))
                .ok()
                .and_then(|status| {
                    status.lines().find_map(|line| {
                        line.strip_prefix("RssAnon:")
                            .and_then(|value| value.split_whitespace().next())
                            .and_then(|value| value.parse::<u64>().ok())
                    })
                });
            if let Some(rss) = rss {
                baseline.get_or_insert(rss);
                peak = peak.max(rss);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let output = child.wait_with_output().unwrap();
        let delta = peak - baseline.expect("WAL command ran long enough to sample RssAnon");
        eprintln!("{:?} RssAnon delta: {delta} KiB", command.get_args().next());
        assert!(delta < 64 * 1024);
        output
    }
}

#[test]
fn studio_and_offline_tools_query_a_million_chained_turns() {
    let fixture = Fixture::new();
    fixture.write("counter.ts", r#"
type State = { count: number };
export const start: State = { count: 0 };
export function handle(state: State, envelope: { from: "caller"; msg: number }): [State, { reply: number }] {
  const count = state.count + envelope.msg;
  return [{ count }, { reply: count }];
}
"#);
    let manifest = fixture.write(
        "manifest.json",
        r#"{"processes":[{"name":"counter","program":"counter.ts"}],"boxes":[]}"#,
    );
    let db = seed(&fixture);
    let addr = socket();
    let studio = Running(
        Command::new(BOX)
            .args(["studio", &format!("--listen={addr}")])
            .arg(&manifest)
            .arg(&db)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(addr, "<title>tts studio</title>");
    #[cfg(target_os = "linux")]
    let before = process_counter(studio.0.id(), "status", "RssAnon:");
    for (method, path, body, expected) in [
        ("GET", "/api/meta", "", r#""turns":1000000"#),
        (
            "GET",
            "/api/turns?process=counter&offset=999997&limit=2",
            "",
            r#""seq":999998"#,
        ),
        (
            "GET",
            "/api/turns?after_seq=999997&limit=2",
            "",
            r#""seq":999998"#,
        ),
        (
            "GET",
            "/api/state?seq=1000000",
            "",
            r#""postState":{"count":1000000}"#,
        ),
        (
            "GET",
            "/api/workflow?seq=1000000",
            "",
            r#""workflowId":1000000"#,
        ),
        (
            "POST",
            "/api/fork",
            r#"{"seq":1000000,"msg":{"from":"caller","msg":2}}"#,
            r#""postState":{"count":1000001}"#,
        ),
    ] {
        let start = Instant::now();
        let response = request(addr, method, path, body).unwrap();
        let elapsed = start.elapsed();
        assert!(
            response.starts_with("HTTP/1.1 200") && response.contains(expected),
            "{response}"
        );
        eprintln!("{path}: {elapsed:?}");
        assert!(elapsed < Duration::from_millis(250), "{path}: {elapsed:?}");
    }
    #[cfg(target_os = "linux")]
    {
        let delta = process_counter(studio.0.id(), "status", "RssAnon:").saturating_sub(before);
        eprintln!("Studio RssAnon delta: {delta} KiB");
        assert!(delta < 64 * 1024);
    }
    drop(studio);

    let bisect = expect_status(
        wal_command(
            Command::new(BOX)
                .args([
                    "bisect",
                    "--json",
                    "--from-seq=999001",
                    "--state-path=count>=999995",
                ])
                .arg(&manifest)
                .arg(&db),
        ),
        0,
    );
    assert!(bisect.contains(r#""seq":999995"#), "{bisect}");
    let shadow = expect_status(
        wal_command(
            Command::new(BOX)
                .args(["shadow", "--json", "--from-seq=990001", "--fail-on-diff"])
                .arg(&manifest)
                .arg(&db),
        ),
        0,
    );
    assert!(shadow.contains(r#""turnsReplayed":10000"#), "{shadow}");
}

#[cfg(target_os = "linux")]
#[test]
fn dev_is_idle_and_recovers_from_atomic_import_edits() {
    let fixture = Fixture::new();
    let dep = fixture.write(
        "answer.ts",
        r#"export function answer(): string { return "original"; }"#,
    );
    fixture.write("actor.ts", r#"
import { answer } from "./answer.ts";
export const start = 0;
export function handle(state: number, msg: { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string }): [number, { reply: { status: number; body: string } }] {
  return [state, { reply: { status: 200, body: answer() } }];
}
"#);
    let addr = socket();
    let manifest = fixture.write("manifest.json", &format!(
        r#"{{"processes":[{{"name":"actor","program":"actor.ts"}}],"boxes":[],"listen":[{{"name":"web","bind":"{addr}","to":"actor"}}]}}"#
    ));
    let dev = Running(
        Command::new(BOX)
            .arg("dev")
            .arg(manifest)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(addr, "original");
    let pid = dev.0.id();
    let before = process_counter(pid, "io", "read_bytes:");
    std::thread::sleep(Duration::from_millis(750));
    assert_eq!(process_counter(pid, "io", "read_bytes:"), before);
    let broken = fixture.write("answer.ts.tmp", "export function answer(");
    fs::rename(broken, &dep).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    wait_for(addr, "original");
    let fixed = fixture.write(
        "answer.ts.tmp",
        r#"export function answer(): string { return "reloaded"; }"#,
    );
    fs::rename(fixed, dep).unwrap();
    wait_for(addr, "reloaded");
    // SAFETY: kill receives an owned child PID and a valid signal.
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGTERM) }, 0);
    let mut dev = dev;
    assert!(dev.0.wait().unwrap().success());
}
