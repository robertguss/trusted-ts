use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tts::compiler::compile;
use tts_kernel::names::Names;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("tts-inv-{}-{stamp}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tts_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tts")
}

fn tts_box_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tts-box")
}

fn run_tts_lines(flags: &[&str], files: &[&Path], requests: &[&str]) -> Vec<String> {
    let mut cmd = Command::new(tts_bin());
    cmd.arg("run").args(flags).args(files);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn tts run");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut replies = Vec::with_capacity(requests.len());
    for req in requests {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        replies.push(line.trim_end().to_string());
    }
    drop(stdin);
    let _ = child.wait();
    replies
}

#[test]
fn compiler_validates_invariant_signature_and_phantom_label_brands() {
    let valid = compile(
        r#"
        type SecretBrand = { readonly __label?: "secret" };
        type Secret = string & SecretBrand;
        type State = { balance: number; token?: Secret };
        type Msg = { delta: number; note?: string & { readonly __label?: "untrusted" } };
        export const start: State = { balance: 0 };
        export function invariant(state: State): boolean {
          return state.balance >= 0;
        }
        export function handle(state: State, msg: Msg): [State, number] {
          return [{ balance: state.balance + msg.delta }, state.balance];
        }
        "#,
        &mut Names::default(),
    )
    .expect("valid invariant + label brands compile");
    assert!(valid.invariant.is_some());
    assert!(valid.verify_stack_safety());

    let bad_arity = compile(
        r#"
        export const start = 0;
        export function invariant(a: number, b: number): boolean { return a === b; }
        export function handle(s: number, m: number) { return [s + m, s]; }
        "#,
        &mut Names::default(),
    )
    .err()
    .expect("2-arg invariant must be refused");
    assert!(
        bad_arity
            .message
            .contains("invariant must take exactly one parameter"),
        "got: {}",
        bad_arity.message
    );

    let bad_ret = compile(
        r#"
        export const start = 0;
        export function invariant(s: number): number { return s; }
        export function handle(s: number, m: number) { return [s + m, s]; }
        "#,
        &mut Names::default(),
    )
    .err()
    .expect("non-boolean invariant return type must be refused");
    assert!(
        bad_ret
            .message
            .contains("invariant must have return type boolean"),
        "got: {}",
        bad_ret.message
    );

    let unexported = compile(
        r#"
        export const start = 0;
        function invariant(s: number): boolean { return s >= 0; }
        export function handle(s: number, m: number) { return [s + m, s]; }
        "#,
        &mut Names::default(),
    )
    .err()
    .expect("unexported invariant in entry file must be refused");
    assert!(unexported.message.contains("invariant"));

    let bad_intersection = compile(
        r#"
        type Other = { x: number };
        export const start = 0;
        export function handle(s: number, m: { a: number } & Other) { return [s, m]; }
        "#,
        &mut Names::default(),
    )
    .err()
    .expect("non-brand intersection must be refused");
    assert!(
        bad_intersection
            .message
            .contains("only __label brand intersections are allowed"),
        "got: {}",
        bad_intersection.message
    );

    let bare_brand = compile(
        r#"
        type SecretBrand = { readonly __label?: "secret" };
        export const start = 0;
        export function handle(s: number, m: SecretBrand) { return [s, m]; }
        "#,
        &mut Names::default(),
    )
    .err()
    .expect("standalone __label brand must be refused");
    assert!(
        bare_brand
            .message
            .contains("a __label brand must intersect a base type"),
        "got: {}",
        bare_brand.message
    );
}

#[test]
fn rollback_preserves_inplace_mutated_objects_maps_cycles_and_meter_under_fuel_1() {
    let dir = TempDir::new();
    let actor = dir.path().join("vault.ts");
    fs::write(
        &actor,
        r#"
        type Node = { id: number; self?: Node };
        type State = {
          balance: number;
          log: number[];
          kv: Map<string, number>;
          sharedA: { tag: string };
          sharedB: { tag: string };
          cyc: Node | null;
        };
        type Msg =
          | { op: "setup_cycle" }
          | { op: "mutate"; delta: number; corrupt_invariant?: boolean }
          | { op: "inspect" };

        export const start: State = {
          balance: 100,
          log: [100],
          kv: new Map<string, number>([["init", 100]]),
          sharedA: { tag: "clean" },
          sharedB: { tag: "clean" },
          cyc: null,
        };

        export function invariant(state: State): boolean {
          // Intentionally mutate argument inside invariant too, verifying candidate isolation!
          state.sharedA.tag = "mutated_by_invariant_check";
          return state.balance >= 0 && state.log.length <= 5 && state.kv.get("init") === 100;
        }

        export function handle(state: State, msg: Msg): [State, string | number | boolean] {
          if (msg.op === "setup_cycle") {
            const shared = { tag: "linked" };
            const node: Node = { id: 7 };
            node.self = node;
            state.sharedA = shared;
            state.sharedB = shared;
            state.cyc = node;
            return [state, "ok"];
          }
          if (msg.op === "mutate") {
            // Mutate every single structure IN PLACE before returning!
            state.balance += msg.delta;
            state.log.push(state.balance);
            state.kv.set("last", state.balance);
            state.sharedA.tag = "dirty";
            if (msg.corrupt_invariant === true) {
              state.kv.set("init", -1);
            }
            return [state, state.balance];
          }
          const sameIdentity = state.sharedA === state.sharedB;
          const cycOk = state.cyc !== null && state.cyc.self === state.cyc && state.cyc.id === 7;
          const tag = state.sharedA.tag;
          const last = state.kv.get("last") ?? -999;
          return [state, `${state.balance}:${state.log.length}:${last}:${tag}:${sameIdentity ? 1 : 0}:${cycOk ? 1 : 0}`];
        }
        "#,
    )
    .unwrap();

    // Test with `--fuel=1` so EVERY cloning, bytecode, invariant, and commit step is preempted!
    let mut requests = vec![
        // 1. Spawn with violating state fails with `invariant_violated` and leaves name free:
        r#"{"id":1,"op":"spawn","kind":"vault","name":"v","state":{"balance":-1,"log":[],"kv":{},"sharedA":{"tag":"x"},"sharedB":{"tag":"x"},"cyc":null}}"#.to_string(),
        // 2. Spawn with valid start succeeds (and invariant's mutation of its param did NOT leak into start!):
        r#"{"id":2,"op":"spawn","kind":"vault","name":"v","cap":65536}"#.to_string(),
        r#"{"id":3,"op":"send","to":"v","msg":{"op":"inspect"}}"#.to_string(),
        r#"{"id":4,"op":"send","to":"v","msg":{"op":"setup_cycle"}}"#.to_string(),
        r#"{"id":5,"op":"send","to":"v","msg":{"op":"mutate","delta":50}}"#.to_string(),
        r#"{"id":6,"op":"stats","name":"v"}"#.to_string(),
    ];
    // Run 40 consecutive rolled-back turns under `--fuel=1` + `--cap=65536` to prove 0 byte leaks!
    for i in 0..40 {
        let id = 100 + i;
        requests.push(format!(
            r#"{{"id":{id},"op":"send","to":"v","msg":{{"op":"mutate","delta":-500,"corrupt_invariant":true}}}}"#
        ));
    }
    requests.push(r#"{"id":200,"op":"stats","name":"v"}"#.to_string());
    requests.push(r#"{"id":201,"op":"send","to":"v","msg":{"op":"inspect"}}"#.to_string());

    let req_refs: Vec<&str> = requests.iter().map(String::as_str).collect();
    let replies = run_tts_lines(&["--fuel=1"], &[actor.as_path()], &req_refs);

    assert_eq!(replies[0], r#"{"id":1,"error":"invariant_violated"}"#);
    assert_eq!(replies[1], r#"{"id":2,"ok":true}"#);
    assert_eq!(replies[2], r#"{"id":3,"reply":"100:1:-999:clean:0:0"}"#);
    assert_eq!(replies[3], r#"{"id":4,"reply":"ok"}"#);
    assert_eq!(replies[4], r#"{"id":5,"reply":150}"#);

    // Extract `used` before rollbacks:
    let stats_before = &replies[5];
    assert!(stats_before.contains(r#""handled":3"#), "{stats_before}");

    for i in 0..40 {
        let id = 100 + i;
        assert_eq!(
            replies[6 + i],
            format!(r#"{{"id":{id},"error":"invariant_violated"}}"#)
        );
    }

    // `used` and `handled` after 40 rollbacks MUST be identical to `stats_before`!
    let stats_after = &replies[46];
    assert_eq!(
        stats_before.replacen(r#""id":6"#, r#""id":200"#, 1),
        *stats_after,
        "meter.used() or handled drifted across 40 rollbacks!"
    );

    // State, shared identity (`sharedA === sharedB`), and cycle (`cyc.self === cyc`) are 100% preserved!
    assert_eq!(replies[47], r#"{"id":201,"reply":"150:2:150:dirty:1:1"}"#);
}

#[test]
fn host_routes_invariant_violated_across_caller_listen_peer_wal_and_replay() {
    let dir = TempDir::new();
    let router_ts = dir.path().join("router.ts");
    let acct_ts = dir.path().join("acct.ts");
    let listen_file = dir.path().join("listen.json");
    let db_file = dir.path().join("durable.sqlite");
    let manifest_path = dir.path().join("manifest.json");

    fs::write(
        &acct_ts,
        r#"
        type State = { balance: number };
        type In = { from: "peer"; peer: string; msg: number };
        export const start: State = { balance: 20 };
        export function invariant(state: State): boolean {
          return state.balance >= 0;
        }
        export function handle(state: State, msg: In) {
          state.balance += msg.msg;
          return [state, { reply: state.balance }];
        }
        "#,
    )
    .unwrap();

    fs::write(
        &router_ts,
        r#"
        type State = { okCount: number };
        type In =
          | { from: "caller"; msg: { to: string; delta: number } | { directFail: boolean } }
          | { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string }
          | { from: "peer"; tag: number; ok: number }
          | { from: "peer"; tag: number; error: string };

        export const start: State = { okCount: 0 };
        export function invariant(state: State): boolean {
          return state.okCount >= 0;
        }
        export function handle(state: State, msg: In) {
          if (msg.from === "listen") {
            if (msg.path === "/violate") {
              state.okCount = -99;
              return [state, { reply: { status: 200, body: "never" } }];
            }
            return [state, { reply: { status: 200, json: { okCount: state.okCount } } }];
          }
          if (msg.from === "caller") {
            if ("directFail" in msg.msg) {
              return [state, { reply: "unreachable" }];
            }
            return [state, { peer: { to: msg.msg.to, msg: msg.msg.delta, tag: 1 } }];
          }
          if ("ok" in msg) {
            return [{ okCount: state.okCount + 1 }, { reply: { ok: msg.ok } }];
          }
          return [state, { reply: { peerError: msg.error } }];
        }
        "#,
    )
    .unwrap();

    // Fix `"directFail" in msg.msg` / `"ok" in msg` -> use strict `tts` property checks (`!== undefined`):
    fs::write(
        &router_ts,
        r#"
        type State = { okCount: number };
        type CallerMsg = { to?: string; delta?: number; directViolate?: boolean };
        type In =
          | { from: "caller"; msg: CallerMsg }
          | { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string }
          | { from: "peer"; tag: number; ok: number }
          | { from: "peer"; tag: number; error: string };

        export const start: State = { okCount: 0 };
        export function invariant(state: State): boolean {
          return state.okCount >= 0;
        }
        export function handle(state: State, msg: In) {
          if (msg.from === "listen") {
            if (msg.path === "/violate") {
              state.okCount = -99;
              return [state, { reply: { status: 200, body: "never" } }];
            }
            return [state, { reply: { status: 200, json: { okCount: state.okCount } } }];
          }
          if (msg.from === "caller") {
            if (msg.msg.directViolate === true) {
              state.okCount = -1;
              return [state, { reply: "never" }];
            }
            return [state, { peer: { to: msg.msg.to ?? "acct:u1", msg: msg.msg.delta ?? 0, tag: 1 } }];
          }
          if (msg.ok !== undefined) {
            return [{ okCount: state.okCount + 1 }, { reply: { ok: msg.ok } }];
          }
          return [state, { reply: { peerError: msg.error } }];
        }
        "#,
    )
    .unwrap();

    fs::write(
        &manifest_path,
        r#"{
          "processes": [
            {
              "name": "router",
              "program": "router.ts",
              "peers": ["acct:*"],
              "allowLabels": ["internal"],
              "replyLabels": ["public"]
            }
          ],
          "pools": [
            {
              "name": "acct",
              "program": "acct.ts",
              "cap": 65536,
              "allowLabels": ["internal"]
            }
          ],
          "listen": [
            { "name": "web", "bind": "127.0.0.1:0", "to": "router" }
          ],
          "boxes": [],
          "limits": { "addressSpace": 2147483648, "snapshotEvery": 2 }
        }"#,
    )
    .unwrap();

    let mut host = Command::new(tts_box_bin())
        .arg("host")
        .arg(format!("--db={}", db_file.display()))
        .arg(&manifest_path)
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn tts-box host");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !listen_file.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let listen_json = fs::read_to_string(&listen_file).unwrap();
    let addr = listen_json
        .split('"')
        .nth(3)
        .expect("bound addr")
        .to_string();

    let mut stdin = host.stdin.take().unwrap();
    let mut stdout = BufReader::new(host.stdout.take().unwrap());
    let mut ask = |line: &str| -> String {
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        stdout.read_line(&mut resp).unwrap();
        resp.trim_end().to_string()
    };

    // 1. Valid peer deposit (+10 -> balance 30, okCount 1):
    assert_eq!(
        ask(r#"{"id":1,"op":"send","to":"router","msg":{"to":"acct:u1","delta":10}}"#),
        r#"{"id":1,"reply":{"ok":30}}"#
    );

    // 2. Peer overdraft (-100 -> acct:u1 rolls back with `invariant_violated`, router receives `{ error: "invariant_violated" }`, acct:u1 stays alive at 30!):
    assert_eq!(
        ask(r#"{"id":2,"op":"send","to":"router","msg":{"to":"acct:u1","delta":-100}}"#),
        r#"{"id":2,"reply":{"peerError":"invariant_violated"}}"#
    );

    // 3. Direct caller violation on router rolls back router (`invariant_violated`), keeping okCount == 1:
    assert_eq!(
        ask(r#"{"id":3,"op":"send","to":"router","msg":{"directViolate":true}}"#),
        r#"{"id":3,"error":"invariant_violated"}"#
    );

    // 4. Inbound HTTP `/violate` gets 502 Bad Gateway while router stays alive at okCount == 1:
    let http_req = |path: &str| -> String {
        let mut s = TcpStream::connect(&addr).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    };
    let bad_http = http_req("/violate");
    assert!(bad_http.starts_with("HTTP/1.1 502 "), "{bad_http}");
    let ok_http = http_req("/status");
    assert!(ok_http.starts_with("HTTP/1.1 200 "), "{ok_http}");
    assert!(ok_http.contains(r#"{"okCount":1}"#), "{ok_http}");

    // 5. Confirm acct:u1 survived its earlier rollback with balance == 30 (+5 -> 35, okCount == 2):
    assert_eq!(
        ask(r#"{"id":4,"op":"send","to":"router","msg":{"to":"acct:u1","delta":5}}"#),
        r#"{"id":4,"reply":{"ok":35}}"#
    );

    drop(stdin);
    let status = host.wait().unwrap();
    assert!(status.success());

    // 6. Verify `tts-box replay` reconstructs exact committed state (`acct:u1` = 35, `router` = 2) with zero rolled-back corruption!
    let replay_out = Command::new(tts_box_bin())
        .args([
            "replay",
            manifest_path.to_str().unwrap(),
            db_file.to_str().unwrap(),
        ])
        .output()
        .expect("tts-box replay");
    assert!(
        replay_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_stdout = String::from_utf8(replay_out.stdout).unwrap();
    assert!(
        replay_stdout.contains(r#""process":"acct:u1""#)
            && replay_stdout.contains(r#""state":{"balance":35}"#),
        "{replay_stdout}"
    );
    assert!(
        replay_stdout.contains(r#""process":"router""#)
            && replay_stdout.contains(r#""state":{"okCount":2}"#),
        "{replay_stdout}"
    );
}
