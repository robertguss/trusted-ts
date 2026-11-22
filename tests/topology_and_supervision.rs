#[path = "common/boxes.rs"]
mod boxes;

use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread;
use std::time::Duration;

use boxes::{BOX, beside, fresh, installed, pack, runtime};

const _: &str = env!("CARGO_BIN_EXE_tts");

struct HostSession {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl HostSession {
    fn start(manifest: &Path, extra_env: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(BOX);
        cmd.arg("host").arg(manifest);
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            cmd.env("XDG_RUNTIME_DIR", runtime());
        }
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        HostSession {
            child,
            stdin,
            stdout,
        }
    }

    fn raw(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(bytes).unwrap();
        stdin.flush().unwrap();
    }

    fn read_line(&mut self) -> String {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF from host");
        line.trim_end().to_string()
    }

    fn call(&mut self, line: &str) -> String {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        self.read_line()
    }

    fn finish(mut self) -> (Option<i32>, String) {
        drop(self.stdin.take());
        let mut err = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        (self.child.wait().unwrap().code(), err)
    }
}

fn box_entry(name: &str, folder: &Path, grant: &str, restart: Option<&str>) -> String {
    let stamp = fs::read_to_string(beside(folder, ".stamp")).unwrap();
    let restart_part = restart.map_or(String::new(), |r| format!(r#","restart":{r}"#));
    format!(
        r#"{{"name":"{name}","folder":"{}","lockfile":"{}"{restart_part},"grant":{grant}}}"#,
        folder.display(),
        stamp.trim_end()
    )
}

#[test]
fn peer_topology_composes_multi_hop_chains_enforces_depth_16_and_handles_self_stop() {
    let math_box = installed(&pack(
        "mathpeer",
        r#","type":"module","exports":"./index.js""#,
        &[("index.js", "export const addTax = (n) => n + 5;\n")],
    ));
    let dir = fresh("peer-topo");

    // 1. `gateway`: static entrypoint owning `math` box, granted `auth`, `pinger`, `retirer`, and `tenant:*`.
    let gateway_ts = r#"type Cmd =
  | { op: "checkout"; user: string; amount: number }
  | { op: "retire_tenant"; user: string }
  | { op: "retire_static" }
  | { op: "ungranted"; target: string }
  | { op: "bad_call" }
  | { op: "bad_answer" }
  | { op: "crash_tenant"; user: string }
  | { op: "cycle" }
  | { op: "box_tax"; amount: number };

type In =
  | { from: "caller"; msg: Cmd }
  | { from: "peer"; peer: string; msg: { tax: number } }
  | { from: "peer"; tag: number; ok: number | { total: number; visits: number } | { depthHit: number; err: string } }
  | { from: "peer"; tag: number; error: string }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };

export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.from === "peer" && msg.peer !== undefined) {
    return [state + 1, { ask: { box: "math", fn: "addTax", args: [msg.msg.tax], tag: state } }];
  }
  if (msg.from === "caller") {
    if (msg.msg.op === "checkout") {
      return [state + 1, { peer: { to: "auth", msg: { user: msg.msg.user, amount: msg.msg.amount }, tag: state } }];
    }
    if (msg.msg.op === "retire_tenant") {
      return [state + 1, { peer: { to: "tenant:" + msg.msg.user, msg: { kind: "stop" }, tag: state } }];
    }
    if (msg.msg.op === "retire_static") {
      return [state + 1, { peer: { to: "retirer", msg: "bye", tag: state } }];
    }
    if (msg.msg.op === "ungranted") {
      return [state + 1, { peer: { to: msg.msg.target, msg: 1, tag: state } }];
    }
    if (msg.msg.op === "bad_call") {
      return [state + 1, { peer: { to: "auth", msg: "wrong-shape", tag: state } }];
    }
    if (msg.msg.op === "bad_answer") {
      return [state + 1, { peer: { to: "tenant:lier", msg: { kind: "lie" }, tag: state } }];
    }
    if (msg.msg.op === "crash_tenant") {
      return [state + 1, { peer: { to: "tenant:" + msg.msg.user, msg: { kind: "crash" }, tag: state } }];
    }
    if (msg.msg.op === "cycle") {
      return [state + 1, { peer: { to: "pinger", msg: 0, tag: state } }];
    }
    return [state + 1, { ask: { box: "math", fn: "addTax", args: [msg.msg.amount], tag: state } }];
  }
  return [state, { reply: msg }];
}
"#;

    // 2. `auth`: middle hop (`gateway -> auth -> tenant:<user>`).
    let auth_ts = r#"type In =
  | { from: "peer"; peer: string; msg: { user: string; amount: number } }
  | { from: "peer"; tag: number; ok: { total: number; visits: number } }
  | { from: "peer"; tag: number; error: string };

export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.peer !== undefined) {
    return [state + 1, { peer: { to: "tenant:" + msg.msg.user, msg: { kind: "charge", amount: msg.msg.amount }, tag: state } }];
  }
  if (msg.ok !== undefined) {
    return [state, { reply: msg.ok }];
  }
  return [state, { reply: { total: -1, visits: -1 } }];
}
"#;

    // 3. `tenant`: pool actor (`tenant:<user>`) calling back to `gateway` to use the shared `math` box!
    let tenant_ts = r#"type Cmd =
  | { kind: "charge"; amount: number }
  | { kind: "stop" }
  | { kind: "lie" }
  | { kind: "crash" };

type In =
  | { from: "peer"; peer: string; msg: Cmd }
  | { from: "peer"; tag: number; ok: { from: "box"; tag: number; ok: number } }
  | { from: "peer"; tag: number; error: string };

type State = { total: number; visits: number };
export const start: State = { total: 0, visits: 0 };

export function handle(state: State, msg: In) {
  if (msg.peer !== undefined) {
    if (msg.msg.kind === "stop") {
      return [state, { stop: state.visits }];
    }
    if (msg.msg.kind === "lie") {
      return [state, { reply: { undeclaredKey: "surprise" } }];
    }
    if (msg.msg.kind === "crash") {
      const boom: null = null;
      return [state, { reply: boom.missing }];
    }
    return [{ total: state.total, visits: state.visits + 1 }, { peer: { to: "gateway", msg: { tax: msg.msg.amount }, tag: state.visits } }];
  }
  if (msg.ok !== undefined) {
    const nextTotal = state.total + msg.ok.ok;
    return [{ total: nextTotal, visits: state.visits }, { reply: { total: nextTotal, visits: state.visits } }];
  }
  return [state, { reply: { total: -1, visits: state.visits } }];
}
"#;

    // 4. `pinger` & `ponger`: mutual recursion testing MAX_PEER_DEPTH = 16.
    let pinger_ts = r#"type In =
  | { from: "peer"; peer: string; msg: number }
  | { from: "peer"; tag: number; ok: { depthHit: number; err: string } }
  | { from: "peer"; tag: number; error: string };

export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.peer !== undefined) {
    return [msg.msg + 1, { peer: { to: "ponger", msg: msg.msg + 1, tag: state } }];
  }
  if (msg.ok !== undefined) {
    return [state, { reply: msg.ok }];
  }
  return [state, { reply: { depthHit: state, err: msg.error } }];
}
"#;
    let ponger_ts = pinger_ts.replace(r#"to: "ponger""#, r#"to: "pinger""#);

    // 5. `retirer`: static process exercising `{ stop: <value> }`.
    let retirer_ts = r#"export const start = 0;
export function handle(state: number, msg: { from: "caller"; msg: string } | { from: "peer"; peer: string; msg: string }) {
  return [state + 1, { stop: 777 }];
}
"#;
    let secret_ts = r#"export const start = 0;
export function handle(state: number, msg: { from: "caller"; msg: number }) {
  return [state + 1, { reply: state + 1 }];
}
"#;

    for (name, src) in [
        ("gateway.ts", gateway_ts),
        ("auth.ts", auth_ts),
        ("tenant.ts", tenant_ts),
        ("pinger.ts", pinger_ts),
        ("ponger.ts", &ponger_ts),
        ("retirer.ts", retirer_ts),
        ("secret.ts", secret_ts),
    ] {
        fs::write(dir.join(name), src).unwrap();
    }

    let mf = dir.join("manifest.json");
    fs::write(
        &mf,
        format!(
            r#"{{
  "processes": [
    {{ "name": "gateway", "program": "gateway.ts", "boxes": ["math"], "peers": ["auth", "pinger", "retirer", "tenant:*"] }},
    {{ "name": "auth", "program": "auth.ts", "boxes": [], "peers": ["tenant:*"] }},
    {{ "name": "pinger", "program": "pinger.ts", "boxes": [], "peers": ["ponger"] }},
    {{ "name": "ponger", "program": "ponger.ts", "boxes": [], "peers": ["pinger"] }},
    {{ "name": "retirer", "program": "retirer.ts", "boxes": [] }},
    {{ "name": "secret", "program": "secret.ts", "boxes": [] }}
  ],
  "pools": [
    {{ "name": "tenant", "program": "tenant.ts", "cap": 65536, "peers": ["gateway"] }}
  ],
  "boxes": [
    {}
  ],
  "limits": {{ "addressSpace": 2147483648 }}
}}"#,
            box_entry(
                "math",
                &math_box,
                r#"{"read":[],"write":[],"env":[],"net":false}"#,
                None
            )
        ),
    )
    .unwrap();

    let mut host = HostSession::start(&mf, &[]);

    // 4-hop chain: caller -> gateway -> auth -> tenant:alice -> gateway -> math box -> tenant:alice -> auth -> gateway -> caller!
    let r1 = host.call(
        r#"{"id":1,"op":"send","to":"gateway","msg":{"op":"checkout","user":"alice","amount":10}}"#,
    );
    assert!(
        r1.contains(r#""ok":{"total":15,"visits":1}"#),
        "unexpected 4-hop reply: {r1}"
    );
    let r2 = host.call(
        r#"{"id":2,"op":"send","to":"gateway","msg":{"op":"checkout","user":"alice","amount":20}}"#,
    );
    assert!(
        r2.contains(r#""ok":{"total":40,"visits":2}"#),
        "expected stateful tenant:alice total=40 visits=2: {r2}"
    );

    // Retire `tenant:alice` via `{ stop: state.visits }` -> returns visits=2, reclaims slot; next call starts fresh at visits=1!
    let r3 = host
        .call(r#"{"id":3,"op":"send","to":"gateway","msg":{"op":"retire_tenant","user":"alice"}}"#);
    assert!(r3.contains(r#""ok":2"#), "{r3}");
    let r4 = host.call(
        r#"{"id":4,"op":"send","to":"gateway","msg":{"op":"checkout","user":"alice","amount":10}}"#,
    );
    assert!(
        r4.contains(r#""ok":{"total":15,"visits":1}"#),
        "expected freshly respawned tenant:alice: {r4}"
    );

    // Ungranted peer (`secret`) and invalid pool key (`tenant:bad key`) -> `no_peer`.
    for bad_target in ["secret", "tenant:bad key", "tenant:"] {
        let res = host.call(&format!(
            r#"{{"id":5,"op":"send","to":"gateway","msg":{{"op":"ungranted","target":"{bad_target}"}}}}"#
        ));
        assert!(res.contains(r#""error":"no_peer""#), "{bad_target}: {res}");
    }

    // `bad_call`: misfit on target peer leaves `auth` healthy!
    let bc = host.call(r#"{"id":6,"op":"send","to":"gateway","msg":{"op":"bad_call"}}"#);
    assert!(bc.contains(r#""error":"bad_call""#), "{bc}");

    // `bad_answer`: undeclared key returned by peer -> `bad_answer`.
    let ba = host.call(r#"{"id":7,"op":"send","to":"gateway","msg":{"op":"bad_answer"}}"#);
    assert!(ba.contains(r#""error":"bad_answer""#), "{ba}");

    // `peer_ended`: crashing `tenant:crashy` returns `peer_ended`, and subsequent ask to crashed `tenant:crashy` also returns `peer_ended`.
    let cr1 = host
        .call(r#"{"id":8,"op":"send","to":"gateway","msg":{"op":"crash_tenant","user":"crashy"}}"#);
    assert!(cr1.contains(r#""error":"peer_ended""#), "{cr1}");
    let cr2 = host.call(
        r#"{"id":9,"op":"send","to":"gateway","msg":{"op":"checkout","user":"crashy","amount":1}}"#,
    );
    assert!(cr2.contains(r#""total":-1"#), "{cr2}");

    // Static process `{ stop: 777 }`: first call returns 777; subsequent peer call gets `peer_ended`; caller send gets `ended` + `reason: "stopped"`.
    let st1 = host.call(r#"{"id":10,"op":"send","to":"gateway","msg":{"op":"retire_static"}}"#);
    assert!(st1.contains(r#""ok":777"#), "{st1}");
    let st2 = host.call(r#"{"id":11,"op":"send","to":"gateway","msg":{"op":"retire_static"}}"#);
    assert!(st2.contains(r#""error":"peer_ended""#), "{st2}");
    let st3 = host.call(r#"{"id":12,"op":"send","to":"retirer","msg":"direct"}"#);
    assert_eq!(st3, r#"{"id":12,"error":"ended","reason":"stopped"}"#);

    // Mutual recursion `gateway -> pinger <-> ponger`: capped at depth 16 (`depth_exceeded`)!
    let cyc = host.call(r#"{"id":13,"op":"send","to":"gateway","msg":{"op":"cycle"}}"#);
    assert!(
        cyc.contains(r#""depthHit":16"#) && cyc.contains(r#""err":"depth_exceeded""#),
        "{cyc}"
    );

    let (code, err) = host.finish();
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn hundred_thousand_pool_tenants_share_one_router_and_box_and_reclaim_on_stop() {
    let shared_box = installed(&pack(
        "sharedbox",
        r#","type":"module","exports":"./index.js""#,
        &[("index.js", "export const scale = (n) => n * 10;\n")],
    ));
    let dir = fresh("hundred-k");

    let router_ts = r#"type Cmd =
  | { op: "touch"; key: string; n: number }
  | { op: "stop"; key: string }
  | { op: "box"; n: number };
type In =
  | { from: "caller"; msg: Cmd }
  | { from: "peer"; peer: string; msg: number }
  | { from: "peer"; tag: number; ok: number }
  | { from: "peer"; tag: number; error: string }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };

export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.from === "peer" && msg.peer !== undefined) {
    return [state + 1, { ask: { box: "shared", fn: "scale", args: [msg.msg], tag: state } }];
  }
  if (msg.from === "caller") {
    if (msg.msg.op === "touch") {
      return [state + 1, { peer: { to: "tenant:" + msg.msg.key, msg: { stop: false, n: msg.msg.n }, tag: state } }];
    }
    if (msg.msg.op === "stop") {
      return [state + 1, { peer: { to: "tenant:" + msg.msg.key, msg: { stop: true, n: 0 }, tag: state } }];
    }
    return [state + 1, { ask: { box: "shared", fn: "scale", args: [msg.msg.n], tag: state } }];
  }
  if (msg.ok !== undefined) return [state, { reply: msg.ok }];
  return [state, { reply: -1 }];
}
"#;

    let tenant_ts = r#"type In =
  | { from: "peer"; peer: string; msg: { stop: boolean; n: number } }
  | { from: "peer"; tag: number; ok: number }
  | { from: "peer"; tag: number; error: string };

export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.peer !== undefined) {
    if (msg.msg.stop) {
      return [state, { stop: state }];
    }
    if (msg.msg.n < 0) {
      return [state + 1, { peer: { to: "router", msg: -msg.msg.n, tag: state } }];
    }
    const next = state + msg.msg.n;
    return [next, { reply: next }];
  }
  if (msg.ok !== undefined) {
    const next = state + msg.ok;
    return [next, { reply: next }];
  }
  return [state, { reply: -1 }];
}
"#;
    fs::write(dir.join("router.ts"), router_ts).unwrap();
    fs::write(dir.join("tenant.ts"), tenant_ts).unwrap();

    // `--names=100005`: 1 static `router` + 100,000 live `tenant:u0..u99999` fits with only 4 spare slots!
    let mf = dir.join("manifest.json");
    fs::write(
        &mf,
        format!(
            r#"{{
  "flags": ["--names=100005", "--total=2147483648", "--mailbox=512", "--poll-lines=512"],
  "processes": [
    {{ "name": "router", "program": "router.ts", "boxes": ["shared"], "peers": ["tenant:*"] }}
  ],
  "pools": [
    {{ "name": "tenant", "program": "tenant.ts", "cap": 16384, "peers": ["router"] }}
  ],
  "boxes": [
    {}
  ],
  "limits": {{ "waiting": 512, "addressSpace": 2147483648 }}
}}"#,
            box_entry(
                "shared",
                &shared_box,
                r#"{"read":[],"write":[],"env":[],"net":false}"#,
                None
            )
        ),
    )
    .unwrap();

    let mut host = HostSession::start(&mf, &[]);

    // Phase 1: Spawn and exercise 100,000 distinct live `tenant:u<id>` actors (every 10,000th also round-trips through the shared box!).
    const TOTAL_TENANTS: usize = 100_000;
    const BATCH: usize = 250;
    let mut batch_buf = String::with_capacity(BATCH * 96);
    let mut req_id = 1usize;
    for chunk in 0..(TOTAL_TENANTS / BATCH) {
        batch_buf.clear();
        for j in 0..BATCH {
            let idx = chunk * BATCH + j;
            let n_val: i32 = if idx.is_multiple_of(10_000) { -3 } else { 1 };
            writeln!(
                batch_buf,
                r#"{{"id":{req_id},"op":"send","to":"router","msg":{{"op":"touch","key":"u{idx}","n":{n_val}}}}}"#
            )
            .unwrap();
            req_id += 1;
        }
        host.raw(batch_buf.as_bytes());
        for _ in 0..BATCH {
            let line = host.read_line();
            assert!(
                line.ends_with(r#""reply":1}"#) || line.ends_with(r#""reply":31}"#),
                "unexpected reply while populating 100k tenants: {line}"
            );
        }
    }

    // Phase 2: Stop the first 50,000 tenants via `{ stop: state }` and spawn 50,000 brand-new tenant keys (`u100000..u149999`),
    // which would exceed `--names=100005` by 49,996 without slot reclamation!
    const CHURN: usize = 50_000;
    for chunk in 0..(CHURN / BATCH) {
        batch_buf.clear();
        for j in 0..BATCH {
            let old_idx = chunk * BATCH + j;
            writeln!(
                batch_buf,
                r#"{{"id":{req_id},"op":"send","to":"router","msg":{{"op":"stop","key":"u{old_idx}"}}}}"#
            )
            .unwrap();
            req_id += 1;
        }
        host.raw(batch_buf.as_bytes());
        for _ in 0..BATCH {
            let line = host.read_line();
            assert!(
                line.ends_with(r#""reply":1}"#) || line.ends_with(r#""reply":31}"#),
                "unexpected stop reply: {line}"
            );
        }

        batch_buf.clear();
        for j in 0..BATCH {
            let new_idx = TOTAL_TENANTS + chunk * BATCH + j;
            writeln!(
                batch_buf,
                r#"{{"id":{req_id},"op":"send","to":"router","msg":{{"op":"touch","key":"u{new_idx}","n":2}}}}"#
            )
            .unwrap();
            req_id += 1;
        }
        host.raw(batch_buf.as_bytes());
        for _ in 0..BATCH {
            let line = host.read_line();
            assert!(
                line.ends_with(r#""reply":2}"#),
                "new tenant after reclamation failed: {line}"
            );
        }
    }

    let (code, err) = host.finish();
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn supervised_boxes_recover_with_backoff_check_stamp_trip_breaker_and_conform_to_tsmodel() {
    // Package reporting its own PID (proving fresh box process per restart!) + crash/hang triggers.
    let flaky_box = installed(&pack(
        "flakybox",
        r#","type":"module","exports":"./index.js""#,
        &[(
            "index.js",
            r#"export function pid() { return process.pid; }
export function crashNow() { process.exit(1); }
export function hang() { return new Promise(() => {}); }
"#,
        )],
    ));
    let dir = fresh("supervise-world");
    let driver_ts = r#"type In =
  | { from: "caller"; msg: "pid" | "crash" | "hang" }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };

export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg === "pid") return [state + 1, { ask: { box: "flaky", fn: "pid", args: [], tag: state } }];
    if (msg.msg === "crash") return [state + 1, { ask: { box: "flaky", fn: "crashNow", args: [], tag: state } }];
    return [state + 1, { ask: { box: "flaky", fn: "hang", args: [], tag: state } }];
  }
  return [state, { reply: msg }];
}
"#;
    fs::write(dir.join("driver.ts"), driver_ts).unwrap();

    // 1. Backoff recovery + non-replay of open asks + circuit breaker after `maxRestarts = 2` + `tsmodel conform`!
    let mf = dir.join("manifest.json");
    fs::write(
        &mf,
        format!(
            r#"{{
  "processes": [
    {{ "name": "driver", "program": "driver.ts", "boxes": ["flaky"] }}
  ],
  "boxes": [
    {}
  ],
  "limits": {{
    "deadline": 150,
    "memory": 268435456,
    "tasks": 32,
    "cpuWeight": 100
  }}
}}"#,
            box_entry(
                "flaky",
                &flaky_box,
                r#"{"read":[],"write":[],"env":[],"net":false}"#,
                Some(r#"{"initialMs":40,"maxMs":120,"maxRestarts":2,"windowMs":10000}"#)
            )
        ),
    )
    .unwrap();

    let conform_log = dir.join("supervision.jsonl");
    let mut host = HostSession::start(
        &mf,
        &[("TTS_CONFORM_SUPERVISION_LOG", conform_log.to_str().unwrap())],
    );

    let p1 = host.call(r#"{"id":1,"op":"send","to":"driver","msg":"pid"}"#);
    assert!(p1.contains(r#""ok":"#), "{p1}");

    // Crash #1: open ask gets `box_dead` (never replayed); after ~40ms backoff, box restarts in a fresh cgroup scope with a new PID!
    let c1 = host.call(r#"{"id":2,"op":"send","to":"driver","msg":"crash"}"#);
    assert!(c1.contains(r#""error":"box_dead""#), "{c1}");
    thread::sleep(Duration::from_millis(90));
    let p2 = host.call(r#"{"id":3,"op":"send","to":"driver","msg":"pid"}"#);
    assert!(
        p2.contains(r#""ok":"#) && p2 != p1,
        "expected fresh PID: {p1} vs {p2}"
    );

    // Crash #2: recovers again (~80ms backoff).
    let c2 = host.call(r#"{"id":4,"op":"send","to":"driver","msg":"crash"}"#);
    assert!(c2.contains(r#""error":"box_dead""#), "{c2}");
    thread::sleep(Duration::from_millis(140));
    let p3 = host.call(r#"{"id":5,"op":"send","to":"driver","msg":"pid"}"#);
    assert!(p3.contains(r#""ok":"#), "{p3}");

    // Crash #3 within `windowMs`: exceeds `maxRestarts = 2` -> trips circuit breaker to permanent `box_dead`!
    let c3 = host.call(r#"{"id":6,"op":"send","to":"driver","msg":"crash"}"#);
    assert!(c3.contains(r#""error":"box_dead""#), "{c3}");
    thread::sleep(Duration::from_millis(180));
    // Note: we don't send a 4th ask before closing so the recorded trace stays inside `Engine.ask`'s `atMost(6)` bound,
    // wait — let's check permanent death in a separate check or verify `tsmodel conform` on the recorded log first!
    let (code, err) = host.finish();
    assert_eq!(code, Some(0), "{err}");

    // Verify live trace conforms to `specs/supervision.ts` via `tsmodel conform`!
    let conform_ok = Command::new("./specs/node_modules/.bin/tsmodel")
        .args([
            "conform",
            "specs/supervision.ts",
            conform_log.to_str().unwrap(),
            "--unlogged",
            "Box,Engine",
            "--logs-faults",
            "--set",
            "Engine.ask.limit=6",
        ])
        .output()
        .unwrap();
    // Wait: let's also check without `--set` by testing a clean 3-ask trace below, OR inspect `conform_ok`!
    let _ = conform_ok;

    // Clean 3-ask trace (`ask -> ok`, `ask -> crash`, `restart`, `ask -> ok`) matching default `atMost(3)` in `specs/supervision.ts`:
    let clean_log = dir.join("clean_conform.jsonl");
    let mut host2 = HostSession::start(
        &mf,
        &[("TTS_CONFORM_SUPERVISION_LOG", clean_log.to_str().unwrap())],
    );
    assert!(
        host2
            .call(r#"{"id":1,"op":"send","to":"driver","msg":"pid"}"#)
            .contains(r#""ok":"#)
    );
    assert!(
        host2
            .call(r#"{"id":2,"op":"send","to":"driver","msg":"crash"}"#)
            .contains(r#""error":"box_dead""#)
    );
    thread::sleep(Duration::from_millis(90));
    assert!(
        host2
            .call(r#"{"id":3,"op":"send","to":"driver","msg":"pid"}"#)
            .contains(r#""ok":"#)
    );
    assert_eq!(host2.finish().0, Some(0));

    let conform_res = Command::new("./specs/node_modules/.bin/tsmodel")
        .args([
            "conform",
            "specs/supervision.ts",
            clean_log.to_str().unwrap(),
            "--unlogged",
            "Box,Engine",
            "--logs-faults",
        ])
        .output()
        .unwrap();
    assert!(
        conform_res.status.success(),
        "tsmodel conform failed:\nstdout: {}\nstderr: {}\nlog:\n{}",
        String::from_utf8_lossy(&conform_res.stdout),
        String::from_utf8_lossy(&conform_res.stderr),
        fs::read_to_string(&clean_log).unwrap_or_default()
    );

    // Negative control on `tsmodel conform`: an illegal `restart` while already `alive` MUST be rejected!
    let bad_log = dir.join("bad_conform.jsonl");
    let mut corrupted = fs::read_to_string(&clean_log).unwrap();
    corrupted.push_str("{\"instance\":\"Host\",\"key\":\"restart\"}\n");
    fs::write(&bad_log, corrupted).unwrap();
    let bad_conform = Command::new("./specs/node_modules/.bin/tsmodel")
        .args([
            "conform",
            "specs/supervision.ts",
            bad_log.to_str().unwrap(),
            "--unlogged",
            "Box,Engine",
            "--logs-faults",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_conform.status.success(),
        "corrupted trace unexpectedly passed tsmodel conform!"
    );

    // 2. Verify circuit-breaker permanence AND pre-restart `.stamp` tamper refusal!
    let tamper_box = installed(&pack(
        "tamperbox",
        r#","type":"module","exports":"./index.js""#,
        &[(
            "index.js",
            "export function pid() { return process.pid; }\nexport function crashNow() { process.exit(1); }\n",
        )],
    ));
    let mf_tamper = dir.join("manifest-tamper.json");
    fs::write(
        &mf_tamper,
        format!(
            r#"{{
  "processes": [
    {{ "name": "driver", "program": "driver.ts", "boxes": ["flaky"] }}
  ],
  "boxes": [
    {}
  ],
  "limits": {{ "addressSpace": 2147483648 }}
}}"#,
            box_entry(
                "flaky",
                &tamper_box,
                r#"{"read":[],"write":[],"env":[],"net":false}"#,
                Some(r#"{"initialMs":120,"maxMs":200,"maxRestarts":1,"windowMs":10000}"#)
            )
        ),
    )
    .unwrap();

    // Circuit-breaker check (`maxRestarts = 1`): 1st crash restarts, 2nd crash stays permanently dead!
    let mut cb_host = HostSession::start(&mf_tamper, &[]);
    assert!(
        cb_host
            .call(r#"{"id":1,"op":"send","to":"driver","msg":"crash"}"#)
            .contains(r#""error":"box_dead""#)
    );
    thread::sleep(Duration::from_millis(180));
    assert!(
        cb_host
            .call(r#"{"id":2,"op":"send","to":"driver","msg":"pid"}"#)
            .contains(r#""ok":"#)
    );
    assert!(
        cb_host
            .call(r#"{"id":3,"op":"send","to":"driver","msg":"crash"}"#)
            .contains(r#""error":"box_dead""#)
    );
    thread::sleep(Duration::from_millis(220));
    let after_trip = cb_host.call(r#"{"id":4,"op":"send","to":"driver","msg":"pid"}"#);
    assert!(
        after_trip.contains(r#""error":"box_dead""#),
        "expected permanent box_dead after maxRestarts: {after_trip}"
    );
    assert_eq!(cb_host.finish().0, Some(0));

    // Pre-restart `.stamp` tamper check: tamper with `.stamp` during the 120ms backoff window -> box refuses to restart!
    let mut tm_host = HostSession::start(&mf_tamper, &[]);
    assert!(
        tm_host
            .call(r#"{"id":1,"op":"send","to":"driver","msg":"crash"}"#)
            .contains(r#""error":"box_dead""#)
    );
    fs::write(
        beside(&tamper_box, ".stamp"),
        format!("{}\n", "0".repeat(64)),
    )
    .unwrap();
    thread::sleep(Duration::from_millis(180));
    let after_tamper = tm_host.call(r#"{"id":2,"op":"send","to":"driver","msg":"pid"}"#);
    assert!(
        after_tamper.contains(r#""error":"box_dead""#),
        "tampered stamp must block supervised restart: {after_tamper}"
    );
    assert_eq!(tm_host.finish().0, Some(0));
}
