#[path = "common/boxes.rs"]
mod boxes;
mod common;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use boxes::{BOX, beside, installed, pack, runtime};
use common::{Session, TTS, source};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-slice9-{tag}-{}-{id}", std::process::id()));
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

fn run_lines(cmd: &str, args: &[&str], lines: &[&str]) -> Vec<String> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out_lines = Vec::with_capacity(lines.len());
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        for l in lines {
            writeln!(stdin, "{l}").unwrap();
            stdin.flush().unwrap();
            let mut reply = String::new();
            stdout.read_line(&mut reply).unwrap();
            out_lines.push(reply.trim_end_matches('\n').to_string());
        }
    }
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0), "cmd {cmd} failed");
    out_lines
}

fn assert_node_parity(prog_name: &str, code: &str, script: &[&str]) {
    let file = source(prog_name, code);
    let f = file.to_str().unwrap();
    let expected = run_lines("node", &["contract/node-driver.mjs", f], script);
    let actual = run_lines(TTS, &["run", f], script);
    assert_eq!(expected, actual, "parity mismatch on {prog_name}");
}

fn assert_refused(code: &str, label: &str) {
    let file = source("bad_async", code);
    let out = Command::new(TTS)
        .args(["check", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected compile refusal for {label}, got status {:?}, stdout: {}, stderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn differential_parity_await_forms_control_flow_zero_await_and_interleaved_isolation() {
    // 1. Zero-await async handle WITHOUT `caps` parameter.
    assert_node_parity(
        "zero_no_caps",
        r#"
export const start: number = 5;
export async function handle(state: number, msg: { readonly add: number }): Promise<[number, number]> {
  const next = state + msg.add;
  return [next, next * 2];
}
"#,
        &[
            r#"{"id":1,"op":"spawn","kind":"zero_no_caps","name":"z"}"#,
            r#"{"id":2,"op":"send","to":"z","msg":{"add":3}}"#,
            r#"{"id":3,"op":"snapshot","name":"z"}"#,
        ],
    );

    // 2. All await syntactic forms + interleaved nested object & Map mutation + tag reset to __k1.
    assert_node_parity(
        "interleaved_map",
        r#"
type AskAns = { readonly ok: [string, number] } | { readonly error: string };
type TimerOk = { readonly ok: true };
interface Caps {
  ask(box: "kv", fn: "get", args: [string]): Promise<AskAns>;
  timer(afterMs: number): Promise<TimerOk>;
}
interface State {
  box: { count: number };
  bag: Map<string, number>;
}
type Msg =
  | { readonly op: "work"; readonly items: string[]; readonly bump: number }
  | { readonly op: "clobber"; readonly bump: number };

export const start: State = { box: { count: 1 }, bag: new Map([["seed", 10]]) };

export async function handle(
  state: State,
  msg: Msg,
  caps: Caps,
): Promise<[State, { readonly count: number; readonly seed: number; readonly acc: number }]> {
  if (msg.op === "clobber") {
    state.box.count += msg.bump;
    state.bag.set("seed", (state.bag.get("seed") ?? 0) + msg.bump);
    return [state, { count: state.box.count, seed: state.bag.get("seed") ?? 0, acc: 0 }];
  }
  state.box.count += msg.bump;
  state.bag.set("seed", (state.bag.get("seed") ?? 0) + msg.bump);

  let acc = 0;
  for (let i = 0; i < msg.items.length; i++) {
    let res: AskAns = { error: "init" };
    res = await caps.ask("kv", "get", [msg.items[i] ?? ""]);
    if ("ok" in res) {
      const [label, val] = res.ok;
      state.bag.set(label, val);
      acc += val;
    } else {
      await caps.timer(1);
    }
  }
  let bonus = 0;
  for (const [_k, v] of state.bag) {
    const { ok } = await caps.timer(2);
    if (ok === true && _k.length >= 0) {
      bonus += v;
    }
  }
  return [state, { count: state.box.count, seed: state.bag.get("seed") ?? 0, acc: acc + bonus }];
}
"#,
        &[
            r#"{"id":1,"op":"spawn","kind":"interleaved_map","name":"m"}"#,
            // Frame A starts (box.count becomes 3, seed becomes 12 locally, yields __k1)
            r#"{"id":2,"op":"send","to":"m","msg":{"op":"work","items":["x"],"bump":2}}"#,
            // Frame B mutates in-place (box.count becomes 103, seed becomes 112 in actor state!)
            r#"{"id":3,"op":"send","to":"m","msg":{"op":"clobber","bump":100}}"#,
            // Resume Frame A: its lexical `state` MUST still have count=3, seed=12!
            r#"{"id":4,"op":"send","to":"m","msg":{"from":"box","tag":"__k1","ok":["x",5]}}"#,
            r#"{"id":5,"op":"send","to":"m","msg":{"from":"timer","tag":"__k2"}}"#,
            r#"{"id":6,"op":"send","to":"m","msg":{"from":"timer","tag":"__k3"}}"#,
            // Now frames are empty -> next workflow MUST reset back to __k1!
            r#"{"id":7,"op":"send","to":"m","msg":{"op":"work","items":["y"],"bump":1}}"#,
            r#"{"id":8,"op":"send","to":"m","msg":{"from":"box","tag":"__k1","error":"miss"}}"#,
            r#"{"id":9,"op":"send","to":"m","msg":{"from":"timer","tag":"__k2"}}"#,
            r#"{"id":10,"op":"send","to":"m","msg":{"from":"timer","tag":"__k3"}}"#,
            r#"{"id":11,"op":"send","to":"m","msg":{"from":"timer","tag":"__k4"}}"#,
        ],
    );
}
#[test]
fn refuses_all_forbidden_async_await_and_caps_forms() {
    let cases: &[(&str, &str)] = &[
        (
            "async helper",
            r#"
export const start = 0;
async function helper(x: number): Promise<number> { return x; }
export function handle(s: number, m: number) { return [s + m, helper(m)]; }
"#,
        ),
        (
            "async invariant",
            r#"
export const start = 0;
export async function invariant(s: number): Promise<boolean> { return s >= 0; }
export function handle(s: number, m: number) { return [s + m, s]; }
"#,
        ),
        (
            "sync handle 3rd param",
            r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export function handle(s: number, m: number, caps: Caps) { return [s + m, 0]; }
"#,
        ),
        (
            "await in sync handle",
            r#"
export const start = 0;
export function handle(s: number, m: number) { await m; return [s, 0]; }
"#,
        ),
        (
            "await without caps param",
            r#"
export const start = 0;
export async function handle(s: number, m: number): Promise<[number, number]> {
  await m;
  return [s, 0];
}
"#,
        ),
        (
            "async handle non-Promise return type",
            r#"
export const start = 0;
export async function handle(s: number, m: number): [number, number] {
  return [s + m, 0];
}
"#,
        ),
        (
            "compound await expression",
            r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
function id<T>(x: T): T { return x; }
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  const r = id(await caps.timer(m));
  return [s, "ok" in r ? 1 : 0];
}
"#,
        ),
        (
            "await in for header",
            r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  for (let i = 0; "ok" in (await caps.timer(1)); i++) { break; }
  return [s, m];
}
"#,
        ),
        (
            "switch fallthrough across await",
            r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export async function handle(s: number, m: "a" | "b", caps: Caps): Promise<[number, number]> {
  let x = 0;
  switch (m) {
    case "a":
      x = 1;
    case "b":
      await caps.timer(1);
      break;
  }
  return [s + x, x];
}
"#,
        ),
        (
            "escaping caps value",
            r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, Caps]> {
  return [s + m, caps];
}
"#,
        ),
        (
            "assigning caps",
            r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  caps = caps;
  return [s + m, 0];
}
"#,
        ),
        (
            "shadowing caps",
            r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  { const caps = 1; return [s + caps, m]; }
}
"#,
        ),
        (
            "optional chain on caps",
            r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  await caps?.timer(1);
  return [s + m, 0];
}
"#,
        ),
        (
            "empty Caps interface",
            r#"
interface Caps {}
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  return [s + m, 0];
}
"#,
        ),
        (
            "unknown Caps method",
            r#"
interface Caps { db(q: string): Promise<{ ok: string } | { error: string }>; }
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  return [s + m, 0];
}
"#,
        ),
        (
            "optional Caps method",
            r#"
interface Caps { timer?(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  return [s + m, 0];
}
"#,
        ),
        (
            "bad Caps ask answer neither ok nor error",
            r#"
interface Caps { ask(box: "b", fn: "f", args: [number]): Promise<{ value: number }>; }
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  return [s + m, 0];
}
"#,
        ),
        (
            "Caps type used on local variable",
            r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> {
  let x: Caps | null = null;
  return [s + m, x === null ? 0 : 1];
}
"#,
        ),
        (
            "entry MessageType colliding with synthesized answer envelope",
            r#"
interface Caps { ask(box: "b", fn: "f", args: [number]): Promise<{ ok: number } | { error: string }>; }
type BadMsg = { from: "box"; tag: string; ok: number } | { cmd: "go" };
export const start = 0;
export async function handle(s: number, m: BadMsg, caps: Caps): Promise<[number, number]> {
  return [s, 1];
}
"#,
        ),
    ];

    for (label, code) in cases {
        assert_refused(code, label);
    }

    // Also refuse `async` imported helper across module boundary.
    let dir = TempDir::new("bad_import");
    write_file(
        &dir.0,
        "helper.ts",
        "export async function h(x: number): Promise<number> { return x + 1; }\n",
    );
    let main = write_file(
        &dir.0,
        "main.ts",
        "import { h } from './helper.ts';\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, h(m)]; }\n",
    );
    let out = Command::new(TTS)
        .args(["check", main.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "expected async import refusal");
}
#[test]
fn negative_controls_invariant_rollback_unknown_tag_and_prove_taint_leak() {
    // 1. Intermediate + terminal invariant rollback preserves state, open frames, seq, and handled;
    //    unknown answer tag ends process with `reason: "error"`.
    let code = r#"
interface Caps {
  timer(ms: number): Promise<{ readonly ok: true } | { readonly error: string }>;
}
interface State { bal: number }
export const start: State = { bal: 10 };
export function invariant(s: State): boolean { return s.bal >= 0; }
export async function handle(
  state: State,
  msg: { readonly pre: number; readonly post: number },
  caps: Caps,
): Promise<[State, number]> {
  state.bal += msg.pre;
  await caps.timer(1);
  return [{ bal: state.bal + msg.post }, state.bal + msg.post];
}
"#;
    let mut s = Session::of(&[], code);
    // Valid workflow starts -> __k1 (bal becomes 15)
    assert_eq!(
        s.send(r#"{"pre":5,"post":2}"#),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    // Intermediate invariant violation (`pre: -100` -> `bal = -85 < 0`) rolls back `state`, `frames`, `seq`!
    assert_eq!(
        s.send(r#"{"pre":-100,"post":0}"#),
        r#""error":"invariant_violated""#
    );
    assert_eq!(
        s.ask(r#"{"id":20,"op":"snapshot","name":"p"}"#),
        r#"{"id":20,"state":{"bal":15}}"#
    );
    // Next valid workflow STILL gets `__k2` (because failed turn rolled back `seq`!)
    assert_eq!(
        s.send(r#"{"pre":1,"post":-500}"#),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k2"}}"#
    );
    // Terminal invariant violation on `__k2` (`post: -500`) rolls back AND keeps `__k2` open!
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k2"}"#),
        r#""error":"invariant_violated""#
    );
    // `__k1` still resumes cleanly!
    assert_eq!(s.send(r#"{"from":"timer","tag":"__k1"}"#), r#""reply":17"#);
    // Unknown tag `__k999` ends process with `error`!
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k999"}"#),
        r#""error":"ended","reason":"error""#
    );

    // 2. `tts prove` catches planted `__label` taint leak into `await caps.http(...)` and verifies when scrubbed!
    let dir = TempDir::new("taint");
    let actor = write_file(
        &dir.0,
        "vault_wf.ts",
        r#"
type Secret = string & { readonly __label?: "secret" };
type VaultAns = { readonly ok: Secret } | { readonly error: string };
type HttpAns =
  | { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } }
  | { readonly error: string };
interface Caps {
  ask(box: "vault", fn: "read", args: [string]): Promise<VaultAns>;
  http(req: { readonly origin: "public"; readonly method: "POST"; readonly path: string; readonly body: string }): Promise<HttpAns>;
}
function redact(v: Secret): string {
  return v.length > 0 ? "[redacted]" : "";
}
export const start: number = 0;
export function invariant(s: number): boolean { return Number.isInteger(s) && s >= 0 && s <= 1000000; }
export async function handle(
  state: number,
  msg: { readonly from: "caller"; readonly msg: string },
  caps: Caps,
): Promise<[number, { readonly reply: number }]> {
  const res = await caps.ask("vault", "read", [msg.msg]);
  if ("ok" in res) {
    await caps.http({ origin: "public", method: "POST", path: "/log", body: res.ok });
  }
  const next = state < 1000000 ? state + 1 : state;
  return [next, { reply: next }];
}
"#,
    );
    let box_dir = installed(&pack(
        "vault",
        r#","type":"module","exports":"./index.js""#,
        &[("index.js", "export const read = async (k) => `sec:${k}`;\n")],
    ));
    let stamp = fs::read_to_string(beside(&box_dir, ".stamp")).unwrap();
    let manifest = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{
  "processes": [
    {{ "name": "vault_wf", "program": {:?}, "boxes": ["vault"], "http": ["public"], "allowLabels": ["secret"] }}
  ],
  "boxes": [
    {{ "name": "vault", "folder": {:?}, "lockfile": {:?}, "allowLabels": ["secret"], "grant": {{"read":[],"write":[],"env":[],"net":false}} }}
  ],
  "http": [
    {{ "name": "public", "origin": "https://public.example.com" }}
  ]
}}"#,
            actor,
            box_dir,
            stamp.trim_end()
        ),
    );
    let bad_prove = Command::new(TTS)
        .args(["prove", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_prove.status.code(), Some(1));
    let stderr = String::from_utf8(bad_prove.stderr).unwrap();
    assert!(
        stderr.contains("TAINT VIOLATION") && stderr.contains("http:public"),
        "expected taint violation into await caps.http, got:\n{stderr}"
    );

    let safe_src = fs::read_to_string(&actor)
        .unwrap()
        .replace("body: res.ok", "body: redact(res.ok)");
    fs::write(&actor, safe_src).unwrap();
    let ok_prove = Command::new(TTS)
        .args(["prove", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        ok_prove.status.code(),
        Some(0),
        "expected VERIFIED after sanitizing await caps.http arg, stderr:\n{}",
        String::from_utf8_lossy(&ok_prove.stderr)
    );
}

#[test]
fn durable_async_host_bad_answer_sigkill_recovery_and_replay() {
    let dir = TempDir::new("durable_async");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let hits: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let stop_bg = Arc::clone(&stop);
    let hits_bg = Arc::clone(&hits);
    let srv_join = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let wf = path.strip_prefix("/pay/").unwrap_or("x").to_string();
                    *hits_bg.lock().unwrap().entry(wf.clone()).or_insert(0) += 1;
                    let body = format!("paid:{wf}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
    });

    let box_data = dir.0.join("box_data");
    fs::create_dir_all(&box_data).unwrap();
    let hold_file = box_data.join("hold.txt");
    let entered_file = box_data.join("entered.txt");

    let ship_box = installed(&pack(
        "shipper",
        r#","type":"module","exports":"./index.js""#,
        &[(
            "index.js",
            &format!(
                r#"import {{ existsSync, readFileSync, writeFileSync }} from "node:fs";
export const ship = async (wf) => {{
  if (wf === "bad") return 12345;
  if (existsSync({:?}) && readFileSync({:?}, "utf8").trim() === wf) {{
    writeFileSync({:?}, wf);
    await new Promise((r) => setTimeout(r, 30000));
  }}
  return `ok:${{wf}}`;
}};
"#,
                hold_file, hold_file, entered_file
            ),
        )],
    ));
    let stamp = fs::read_to_string(beside(&ship_box, ".stamp")).unwrap();

    let actor_prog = write_file(
        &dir.0,
        "async_orch.ts",
        r#"
type HttpAns =
  | { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } }
  | { readonly error: string };
type TimerAns = { readonly ok: true } | { readonly error: string };
type BoxAns = { readonly ok: string } | { readonly error: string };
interface Caps {
  http(req: { readonly origin: "pay"; readonly method: "POST"; readonly path: string }): Promise<HttpAns>;
  timer(afterMs: number): Promise<TimerAns>;
  ask(box: "shipper", fn: "ship", args: [string]): Promise<BoxAns>;
}
interface State { done: string[] }
type Cmd = { readonly op: "run"; readonly wf: string } | { readonly op: "status" };
type CallerMsg = { readonly from: "caller"; readonly msg: Cmd };

export const start: State = { done: [] };

export async function handle(
  state: State,
  msg: CallerMsg,
  caps: Caps,
): Promise<[State, { readonly reply: string | string[] }]> {
  if (msg.msg.op === "status") {
    return [state, { reply: state.done }];
  }
  const wf = msg.msg.wf;
  const h = await caps.http({ origin: "pay", method: "POST", path: `/pay/${wf}` });
  if ("error" in h) {
    return [state, { reply: `http_err:${h.error}` }];
  }
  await caps.timer(2);
  const b = await caps.ask("shipper", "ship", [wf]);
  if ("error" in b) {
    return [state, { reply: `box_err:${b.error}` }];
  }
  const next: State = { done: [...state.done, `${h.ok.body}->${b.ok}`] };
  return [next, { reply: b.ok }];
}
"#,
    );

    let db_path = dir.0.join("async.sqlite");
    let manifest = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{
  "processes": [
    {{ "name": "orch", "program": {:?}, "boxes": ["shipper"], "http": ["pay"], "timer": true }}
  ],
  "boxes": [
    {{ "name": "shipper", "folder": {:?}, "lockfile": {:?}, "grant": {{"read":[{:?}],"write":[{:?}],"env":[],"net":false}} }}
  ],
  "http": [
    {{ "name": "pay", "origin": "http://{addr}", "allowPrivate": true }}
  ],
  "limits": {{ "snapshotEvery": 2, "deadline": 5000 }}
}}"#,
            actor_prog,
            ship_box,
            stamp.trim_end(),
            box_data,
            box_data
        ),
    );

    let spawn_host = || -> Child {
        let mut cmd = Command::new(BOX);
        cmd.arg("host")
            .arg(format!("--db={}", db_path.display()))
            .arg(&manifest);
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            cmd.env("XDG_RUNTIME_DIR", runtime());
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };

    // Epoch 1: Run `w1`, test `bad` (`bad_answer`), then start `w2` and SIGKILL mid-box!
    let mut child = spawn_host();
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());

        writeln!(
            stdin,
            r#"{{"id":1,"op":"send","to":"orch","msg":{{"op":"run","wf":"w1"}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let mut r1 = String::new();
        stdout.read_line(&mut r1).unwrap();
        assert!(r1.contains(r#""reply":"ok:w1""#), "r1: {r1}");

        // Box returns number 12345 instead of string -> host converts misfit into `{ error: "bad_answer" }`!
        writeln!(
            stdin,
            r#"{{"id":2,"op":"send","to":"orch","msg":{{"op":"run","wf":"bad"}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let mut r2 = String::new();
        stdout.read_line(&mut r2).unwrap();
        assert!(r2.contains(r#""reply":"box_err:bad_answer""#), "r2: {r2}");

        // Hold `w2` inside `shipper` box AFTER `http` and `timer` already committed to SQLite WAL!
        fs::write(&hold_file, "w2").unwrap();
        writeln!(
            stdin,
            r#"{{"id":3,"op":"send","to":"orch","msg":{{"op":"run","wf":"w2"}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !entered_file.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(entered_file.exists(), "w2 did not enter shipper box");

        // SAFETY: `child` is a live un-waited child process spawned in this test.
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.wait();
    }
    fs::remove_file(&hold_file).unwrap();
    thread::sleep(Duration::from_millis(80));

    // Epoch 2: Restart host from SQLite WAL -> `w2` finishes WITHOUT re-running `/pay/w2`!
    let mut child = spawn_host();
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            writeln!(
                stdin,
                r#"{{"id":99,"op":"send","to":"orch","msg":{{"op":"status"}}}}"#
            )
            .unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            if line.contains("paid:w2->ok:w2") {
                break;
            }
            assert!(Instant::now() < deadline, "w2 did not recover: {line}");
            thread::sleep(Duration::from_millis(20));
        }
        drop(stdin);
    }
    assert!(child.wait().unwrap().success());

    assert_eq!(
        hits.lock().unwrap().get("w2").copied(),
        Some(1),
        "answered HTTP /pay/w2 must not re-run across SIGKILL recovery!"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = srv_join.join();

    // Offline `tts-box replay`: `--to-seq=2` (mid-workflow suspended frame!) must unwrap user `State`,
    // and latest replay must contain both `w1` and `w2` without `__tts_frames` wrapper leakage!
    let mid_replay = Command::new(BOX)
        .args([
            "replay",
            manifest.to_str().unwrap(),
            db_path.to_str().unwrap(),
            "--process=orch",
            "--to-seq=2",
        ])
        .output()
        .unwrap();
    assert!(mid_replay.status.success());
    let mid_out = String::from_utf8(mid_replay.stdout).unwrap();
    assert!(
        mid_out.contains(r#""done":[]"#) && !mid_out.contains("__tts_frames"),
        "expected unwrapped mid-workflow state, got: {mid_out}"
    );

    let full_replay = Command::new(BOX)
        .args([
            "replay",
            manifest.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(full_replay.status.success());
    let full_out = String::from_utf8(full_replay.stdout).unwrap();
    assert!(
        full_out.contains("paid:w1->ok:w1")
            && full_out.contains("paid:w2->ok:w2")
            && !full_out.contains("__tts_frames"),
        "unexpected full replay output: {full_out}"
    );
}
