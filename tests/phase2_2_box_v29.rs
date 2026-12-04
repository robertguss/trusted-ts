use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use tts_wal::{
    KvCondition, KvOperation, KvRequest, KvWrite, PendingKvOp, PendingWalTurn, WalStore,
};

const BOX: &str = env!("CARGO_BIN_EXE_tts-box");
const TTS: &str = env!("CARGO_BIN_EXE_tts");
const KV_ACTOR: &str = r#"
type Req =
  | {store: "kv"; op: "get" | "delete"; key: string}
  | {store: "kv"; op: "put" | "putIfAbsent"; key: string; value: string; ttlMs?: number}
  | {store: "kv"; op: "cas"; key: string; expected: string | null; value: string; ttlMs?: number}
  | {store: "kv"; op: "list"; prefix?: string; limit?: number; includeValues?: boolean};
type Ok = {value: string | null} | {existed: boolean}
  | {inserted: boolean; current: string} | {swapped: boolean; current: string | null}
  | {keys: string[]; entries?: [string, string][]};
interface Caps { kv(req: Req): Promise<{ok: Ok} | {error: string}> }
type In = {from: "caller"; msg: Req};
export const start = 0;
export async function handle(state: number, message: In, caps: Caps) {
  const ans = await caps.kv(message.msg);
  return [state, {reply: ans}];
}
"#;

struct Project(PathBuf);

impl Project {
    fn new(actor: &str, grants: &str, config: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "box-v29-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("actor.ts"), actor).unwrap();
        fs::write(
            path.join("manifest.json"),
            format!(r#"{{"processes":[{{"name":"actor","program":"actor.ts"{grants}}}]{config}}}"#),
        )
        .unwrap();
        Self(path)
    }

    fn manifest(&self) -> PathBuf {
        self.0.join("manifest.json")
    }

    fn db(&self) -> PathBuf {
        self.0.join("wal.db")
    }

    fn start(&self, mode: &str, durable: bool) -> Host {
        let mut cmd = Command::new(BOX);
        cmd.arg(mode);
        if durable {
            cmd.arg(format!("--db={}", self.db().display()));
        }
        Host::start(cmd.arg(self.manifest()))
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Host {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Host {
    fn start(cmd: &mut Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
        }
    }

    fn ask(&mut self, form: &str) -> String {
        writeln!(self.input, "{form}").unwrap();
        let mut out = String::new();
        assert_ne!(self.output.read_line(&mut out).unwrap(), 0);
        out
    }

    fn send(&mut self, req: &str, expected: &str) {
        let out = self.ask(&format!(
            r#"{{"id":1,"op":"send","to":"actor","msg":{req}}}"#
        ));
        assert!(out.contains(expected), "{out} lacks {expected}");
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn expired_keys_are_absent_for_atomic_writes_and_live_quota() {
    for durable in [false, true] {
        let p = Project::new(
            KV_ACTOR,
            r#","kv":["kv"]"#,
            r#","kv":[{"name":"kv","maxKeys":2,"maxReadBytesPerTurn":3}]"#,
        );
        let mut host = p.start("host", durable);
        host.send(
            r#"{"store":"kv","op":"put","key":"z","value":"old","ttlMs":1}"#,
            r#""existed":false"#,
        );
        host.send(
            r#"{"store":"kv","op":"put","key":"a","value":"old","ttlMs":1}"#,
            r#""existed":false"#,
        );
        thread::sleep(Duration::from_millis(20));
        host.send(
            r#"{"store":"kv","op":"cas","key":"z","expected":null,"value":"x"}"#,
            r#""swapped":true,"current":"x""#,
        );
        host.send(
            r#"{"store":"kv","op":"putIfAbsent","key":"a","value":"yy"}"#,
            r#""inserted":true,"current":"yy""#,
        );
        host.send(
            r#"{"store":"kv","op":"putIfAbsent","key":"a","value":"new","ttlMs":1}"#,
            r#""inserted":false,"current":"yy""#,
        );
        host.send(
            r#"{"store":"kv","op":"cas","key":"z","expected":"mismatch","value":"new"}"#,
            r#""swapped":false,"current":"x""#,
        );
        host.send(
            r#"{"store":"kv","op":"list","includeValues":true}"#,
            r#""keys":["a","z"],"entries":[["a","yy"],["z","x"]]"#,
        );
        host.send(
            r#"{"store":"kv","op":"put","key":"a","value":"extra"}"#,
            r#""existed":true"#,
        );
        host.send(
            r#"{"store":"kv","op":"list","includeValues":true}"#,
            r#""error":"quota_exceeded""#,
        );
        host.send(
            r#"{"store":"kv","op":"put","key":"a","value":"bad","ttlMs":0.5}"#,
            r#""error":"invalid_request""#,
        );
        host.send(
            r#"{"store":"kv","op":"put","key":"a","value":"gone","ttlMs":1}"#,
            r#""existed":true"#,
        );
        thread::sleep(Duration::from_millis(20));
        host.send(
            r#"{"store":"kv","op":"delete","key":"a"}"#,
            r#""existed":false"#,
        );
        host.send(
            r#"{"store":"kv","op":"putIfAbsent","key":"é","value":"n"}"#,
            r#""inserted":true"#,
        );
        host.send(
            r#"{"store":"kv","op":"list"}"#,
            r#""ok":{"keys":["z","é"]}"#,
        );
    }
}

fn await_consumed(db: &Path) -> String {
    let conn = Connection::open(db).unwrap();
    conn.busy_timeout(Duration::from_secs(2)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(answer) = conn.query_row(
            "SELECT envelope_json FROM wal_turns WHERE seq = 2",
            [],
            |row| row.get(0),
        ) {
            return answer;
        }
        assert!(
            Instant::now() < deadline,
            "redrive never committed the next turn"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn recovery_reuses_mutation_answer_instead_of_running_it_twice() {
    let actor = r#"
type In = {from: "caller"; msg: string}
  | {from: "kv"; tag: number; ok: {inserted: boolean; current: string}}
  | {from: "kv"; tag: number; error: string};
export const start = false;
export function handle(state: boolean, input: In) {
  if (input.from === "caller") {
    return [state, {kv: {store: "kv", op: "putIfAbsent", key: "k", value: input.msg, tag: 7}}];
  }
  return ["ok" in input && input.ok.inserted, {reply: input}];
}
"#;
    let p = Project::new(actor, r#","kv":["kv"]"#, r#","kv":[{"name":"kv"}]"#);
    let mut wal = WalStore::open(&p.db()).unwrap();
    let turn = PendingWalTurn {
        workflow_id: 1,
        process: "actor".into(),
        kind: "actor".into(),
        cap: None,
        envelope_json: r#"{"from":"caller","msg":"first"}"#.into(),
        effect_kind: "kv".into(),
        effect_json: r#"{"store":"kv","op":"putIfAbsent","key":"k","value":"first","tag":7}"#
            .into(),
    };
    let req = KvRequest {
        store: "kv".into(),
        tag: "7".into(),
        op: KvOperation::Write(KvWrite {
            key: "k".into(),
            value: "first".into(),
            condition: KvCondition::Absent,
            ttl_ms: None,
            max_keys: 10,
            max_total_bytes: 1024,
        }),
    };
    wal.commit_batch(&[(turn, Some(PendingKvOp::Request(req)))])
        .unwrap();
    assert_eq!(wal.kv_get("kv", "k").unwrap().as_deref(), Some("first"));
    assert!(wal.kv_tail(1, 2).unwrap().is_none());
    drop(wal);
    let host = p.start("host", true);
    let answer = await_consumed(&p.db());
    assert!(
        answer.contains(r#""inserted":true,"current":"first""#),
        "{answer}"
    );
    drop(host);
    assert!(
        WalStore::open(&p.db())
            .unwrap()
            .kv_tail(1, 1)
            .unwrap()
            .is_none()
    );
    let replay = Command::new(BOX)
        .arg("replay")
        .arg(p.manifest())
        .arg(p.db())
        .output()
        .unwrap();
    assert!(replay.status.success(), "{replay:?}");
    assert!(String::from_utf8_lossy(&replay.stdout).contains(r#""state":true"#));
}

#[test]
fn encrypted_kv_compares_plaintext_and_lists_values() {
    let p = Project::new(
        KV_ACTOR,
        r#","kv":["kv"]"#,
        r#","kv":[{"name":"kv","encrypted":true,"keyEnv":"V29_KEY"}]"#,
    );
    let mut cmd = Command::new(BOX);
    cmd.arg("host")
        .arg(format!("--db={}", p.db().display()))
        .arg(p.manifest())
        .env("V29_KEY", tts_kernel::crypto::encode_base64(&[17; 32]));
    let mut host = Host::start(&mut cmd);
    host.send(
        r#"{"store":"kv","op":"putIfAbsent","key":"k","value":"private"}"#,
        r#""inserted":true,"current":"private""#,
    );
    host.send(
        r#"{"store":"kv","op":"cas","key":"k","expected":"private","value":"second"}"#,
        r#""swapped":true,"current":"second""#,
    );
    drop(host);
    let conn = Connection::open(p.db()).unwrap();
    let stored: String = conn
        .query_row("SELECT v FROM wal_kv", [], |r| r.get(0))
        .unwrap();
    assert_ne!(stored, "second");
    drop(conn);
    let mut host = Host::start(&mut cmd);
    host.send(
        r#"{"store":"kv","op":"list","includeValues":true}"#,
        r#""entries":[["k","second"]]"#,
    );
}

#[test]
fn binary_http_round_trip_and_raw_response_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        for expected in [true, false, false] {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut header = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                header.push_str(&line);
            }
            if expected {
                let mut bytes = [0; 3];
                reader.read_exact(&mut bytes).unwrap();
                assert_eq!(bytes, [0, 128, 255]);
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n\x00\x80\xff").unwrap();
        }
    });
    let actor = r#"
type Req = {origin: "normal" | "small"; path: string; method: "POST"; body?: string; bodyBase64?: string; parse: "text" | "base64"};
interface Caps { http(req: Req): Promise<{ok: {status: number; headers: [string,string][]; body: string}} | {error: string}> }
type In = {from: "caller"; msg: Req};
export const start = 0;
export async function handle(state: number, input: In, caps: Caps) {
  const ans = await caps.http(input.msg);
  return [state, {reply: ans}];
}
"#;
    let p = Project::new(
        actor,
        r#","http":["normal","small"]"#,
        &format!(
            r#","http":[{{"name":"normal","origin":"http://{addr}","allowPrivate":true,"maxResponseBytes":3}},{{"name":"small","origin":"http://{addr}","allowPrivate":true,"maxResponseBytes":2}}]"#
        ),
    );
    let mut host = p.start("host", false);
    host.send(
        r#"{"origin":"normal","path":"/","method":"POST","parse":"base64","bodyBase64":"AID/"}"#,
        r#""body":"AID/""#,
    );
    host.send(
        r#"{"origin":"normal","path":"/","method":"POST","parse":"text"}"#,
        r#""error":"too_large""#,
    );
    host.send(
        r#"{"origin":"small","path":"/","method":"POST","parse":"base64"}"#,
        r#""error":"too_large""#,
    );
    host.send(
        r#"{"origin":"normal","path":"/","method":"POST","parse":"base64","bodyBase64":"???"}"#,
        r#""error":"invalid_request""#,
    );
    host.send(r#"{"origin":"normal","path":"/","method":"POST","parse":"base64","bodyBase64":"AID/","body":"conflict"}"#, r#""error":"invalid_request""#);
    worker.join().unwrap();
}

#[test]
fn open_mcp_schema_keeps_closed_nested_values() {
    let p = Project::new(
        r#"
type In = {from: "caller"; msg: {items: Record<string, {amount: number}>}};
export const start = 0;
export function handle(state: number, input: In) {
  return [state, {reply: Object.keys(input.msg.items)}];
}
"#,
        "",
        "",
    );
    let mut host = p.start("mcp", false);
    let schema = host.ask(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
    assert!(schema.contains(r#""additionalProperties":{"type":"object","properties":{"amount":{"type":"number"}},"required":["amount"],"additionalProperties":false}"#), "{schema}");
}

#[test]
fn taint_refuses_binary_http_and_cas_value() {
    let actor = r#"
type Secret = string & {readonly __label?: "secret"};
type In = {from: "caller"; msg: {op: "http" | "kv"; secret: Secret}};
interface Caps {
  http(req: {origin: "edge"; method: "POST"; path: string; bodyBase64: string}): Promise<{error: string}>;
  kv(req: {store: "kv"; op: "cas"; key: string; expected: null; value: string}): Promise<{error: string}>;
}
export const start = 0;
export async function handle(state: number, input: In, caps: Caps) {
  if (input.msg.op === "http") {
    const a = await caps.http({origin: "edge", method: "POST", path: "/", bodyBase64: input.msg.secret});
    return [state, {reply: a}];
  }
  const b = await caps.kv({store: "kv", op: "cas", key: "key", expected: null, value: input.msg.secret});
  return [state, {reply: b}];
}
"#;
    let p = Project::new(
        actor,
        r#","http":["edge"],"kv":["kv"]"#,
        r#","http":[{"name":"edge","origin":"https://example.com"}],"kv":[{"name":"kv"}]"#,
    );
    let sarif = p.0.join("taint.sarif");
    let result = Command::new(TTS)
        .args(["prove", "--json"])
        .arg(format!("--sarif={}", sarif.display()))
        .arg(p.manifest())
        .output()
        .unwrap();
    let report = format!(
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !result.status.success() && report.contains("TAINT_REFUSED"),
        "{report}"
    );
    let diagnostics = fs::read_to_string(sarif).unwrap();
    assert!(
        diagnostics.contains("http:edge") && diagnostics.contains("kv:kv"),
        "{diagnostics}"
    );
}

#[test]
fn kv_current_and_entries_propagate_store_labels() {
    let actor = r#"
type Req = {store: "kv"; op: "putIfAbsent"; key: string; value: string}
  | {store: "kv"; op: "list"; includeValues: true};
type Ans = {ok: {inserted: boolean; current: string} | {keys: string[]; entries: [string, string][]}} | {error: string};
interface Caps { kv(req: Req): Promise<Ans>; }
type In = {from: "caller"; msg: Req};
export const start = 0;
export async function handle(state: number, input: In, caps: Caps) {
  const ans = await caps.kv(input.msg);
  if ("error" in ans) return [state, {reply: ans.error}];
  if ("current" in ans.ok) return [state, {reply: ans.ok.current}];
  return [state, {reply: ans.ok.entries}];
}
"#;
    let project = Project::new(
        actor,
        r#","kv":["kv"]"#,
        r#","kv":[{"name":"kv","allowLabels":["private"]}]"#,
    );
    let sarif = project.0.join("kv-source.sarif");
    let result = Command::new(TTS)
        .args(["prove", "--json"])
        .arg(format!("--sarif={}", sarif.display()))
        .arg(project.manifest())
        .output()
        .unwrap();
    assert!(!result.status.success(), "{result:?}");
    assert!(
        String::from_utf8_lossy(&result.stdout).contains("TAINT_REFUSED"),
        "{result:?}"
    );
    let diagnostics = fs::read_to_string(sarif).unwrap();
    assert_eq!(
        diagnostics
            .matches(r#"label \"private\" reaches unapproved crossing sink reply"#)
            .count(),
        2,
        "{diagnostics}",
    );
}
