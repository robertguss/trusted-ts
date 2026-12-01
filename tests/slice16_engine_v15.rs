//! Integration tests for `v0.16.0` PR 16.1 (Slice 16 — Engine Contract v15):
//! `interface extends` structural flattening across local/imported modules, `Caps`, and MCP JSON
//! Schema; array & object rest destructuring; `Map.prototype.clear` and `for..of` / `[...]` over
//! `m.keys()`/`m.values()`/`m.entries()`; `Array.prototype.with`; `Math.sqrt` & `Math.sign`;
//! Node 24 parity (`tts test --compare-node`); and Z3 symbolic verification + taint + cache v5.

mod common;

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::Session;
use tts::compiler::compile;
use tts::sim::manifest_spec::{JsonVal, parse_json};
use tts_kernel::names::Names;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-s16-{tag}-{}-{id}", std::process::id()));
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

fn tts_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts"))
}

fn tts_box_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts-box"))
}

fn run_tts(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(tts_bin())
        .args(args)
        .env_remove("TTS_PROVE_CACHE")
        .output()
        .expect("spawn tts");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn compile_err(src: &str) -> String {
    match compile(src, &mut Names::default()) {
        Ok(_) => panic!("expected compile refusal for:\n{src}"),
        Err(msg) => msg.message,
    }
}

#[test]
fn interface_extends_single_multiple_cross_module_caps_mcp_and_refusals() {
    let src = r#"
interface Identifiable { id: number }
interface Timestamped { ts: number; note?: string }
interface PutCmd extends Identifiable, Timestamped { kind: "put"; val: string }
interface GetCmd extends Identifiable { kind: "get" }
type Msg = PutCmd | GetCmd;

export const start: number = 0;
export function handle(state: number, msg: Msg) {
  if (msg.kind === "put") {
    return [state + msg.id + msg.ts, `${msg.val}:${msg.note ?? "-"}`];
  }
  return [state, `${msg.id}:${state}`];
}
"#;
    let mut s = Session::of(&[], src);
    assert_eq!(
        s.send(r#"{"kind":"put","id":3,"ts":7,"val":"ok"}"#),
        r#""reply":"ok:-""#
    );
    assert_eq!(s.send(r#"{"kind":"get","id":5}"#), r#""reply":"5:10""#);
    // Missing inherited required property `ts` must be rejected by MessageType wire validation.
    let bad = s.send(r#"{"kind":"put","id":3,"val":"ok"}"#);
    assert!(bad.contains(r#""error":"bad_message""#), "got: {bad}");

    // Cross-module interface inheritance where parent references a non-exported helper alias,
    // plus `Caps` inheritance and `tts-box mcp` JSON Schema verification.
    let dir = TempDir::new("iface_xmod");
    fs::write(
        dir.0.join("base_types.ts"),
        r#"
type InternalNum = number;
export interface BaseReq {
  reqId: InternalNum;
}
"#,
    )
    .unwrap();
    fs::write(
        dir.0.join("caps_types.ts"),
        r#"
type InternalMs = number;
export interface BaseCaps {
  timer(afterMs: InternalMs): Promise<{ ok: true }>;
}
"#,
    )
    .unwrap();
    let actor_path = dir.0.join("actor.ts");
    fs::write(
        &actor_path,
        r#"
import { type BaseReq } from "./base_types.ts";
import { type BaseCaps } from "./caps_types.ts";
interface ExtraReq { label: string }
interface FullReq extends BaseReq, ExtraReq { flag?: boolean }
interface Caps extends BaseCaps {
  ask(box: string, fn: string, args: [number]): Promise<{ ok: number } | { error: string }>;
}
export const start: number = 0;
export async function handle(
  state: number,
  msg: FullReq,
  caps: Caps,
): Promise<[number, { reply: string }]> {
  await caps.timer(1);
  return [state + msg.reqId, { reply: msg.label }];
}
"#,
    )
    .unwrap();
    let (code, _, err) = run_tts(&["check", actor_path.to_str().unwrap()]);
    assert_eq!(code, 0, "cross-module check failed: {err}");

    let sync_actor = dir.0.join("sync_actor.ts");
    fs::write(
        &sync_actor,
        r#"
import { type BaseReq } from "./base_types.ts";
interface ToolMsg extends BaseReq { query: string }
export const start: number = 0;
export function handle(state: number, env: { from: "caller"; msg: ToolMsg }) {
  return [state + env.msg.reqId, { reply: env.msg.query }];
}
"#,
    )
    .unwrap();
    let manifest = dir.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "worker", "program": "sync_actor.ts", "boxes": [] }],
  "boxes": [],
  "limits": { "addressSpace": 2147483648 }
}"#,
    )
    .unwrap();
    let rt_dir = dir.0.join("rt");
    fs::create_dir_all(&rt_dir).unwrap();
    let mut cmd = Command::new(tts_box_bin());
    cmd.args(["mcp", manifest.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd.env("XDG_RUNTIME_DIR", &rt_dir);
    }
    let mut child = cmd.spawn().expect("spawn tts-box mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26","capabilities":{{}},"clientInfo":{{"name":"t","version":"1"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
        stdin.flush().unwrap();
    }
    let mcp_out = child.wait_with_output().expect("wait tts-box mcp");
    let stdout_s = String::from_utf8_lossy(&mcp_out.stdout);
    let stderr_s = String::from_utf8_lossy(&mcp_out.stderr);
    assert!(
        stdout_s.contains(r#""reqId""#),
        "mcp schema missing inherited reqId: stdout={stdout_s} stderr={stderr_s}"
    );
    assert!(
        stdout_s.contains(r#""query""#),
        "mcp schema missing own query: stdout={stdout_s} stderr={stderr_s}"
    );

    for (bad_src, needle) in [
        (
            "interface A extends A { x: number }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "extends itself",
        ),
        (
            "interface A extends B { x: number }\ninterface B extends A { y: number }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "extends itself",
        ),
        (
            "type T = { a: number };\ninterface Sub extends T { b: number }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "must be an interface",
        ),
        (
            "interface Sub extends Missing { b: number }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "not a declared alias",
        ),
        (
            "interface Base { a: number }\ninterface Sub extends Base<number> { b: number }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "plain interface name",
        ),
        (
            "interface Base { a: number }\ninterface Sub extends Ns.Base { b: number }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "plain interface name",
        ),
        (
            "interface Base { id: number }\ninterface Sub extends Base { id: number }\nexport const start = 0;\nexport function handle(s: number, m: Sub) { return [s, m.id]; }",
            "the key id is declared twice",
        ),
        (
            "interface P1 { k: number }\ninterface P2 { k: string }\ninterface Sub extends P1, P2 { z: boolean }\nexport const start = 0;\nexport function handle(s: number, m: Sub) { return [s, 0]; }",
            "the key k is declared twice",
        ),
    ] {
        let e = compile_err(bad_src);
        assert!(e.contains(needle), "expected `{needle}` in `{e}`");
    }
}

#[test]
fn array_and_object_rest_destructuring_runtime_and_errors() {
    let src = r#"
type Msg =
  | { kind: "ok" }
  | { kind: "null_arr" }
  | { kind: "null_obj" }
  | { kind: "bad_arr_str"; raw: string }
  | { kind: "bad_obj_arr"; raw: number[] };

function untyped(x) { return x; }

export const start: number = 0;
export function handle(state: number, msg: Msg) {
  if (msg.kind === "ok") {
    const orig = [10, 20, 30, 40];
    const [h, second = 99, ...tail] = orig;
    const [...clone] = orig;
    clone[0] = 999;
    const [single, ...emptyTail] = [7];
    const emptyArr: number[] = [];
    const [defHead = 42, ...defTail] = emptyArr;

    const parsed = untyped(JSON.parse('{"2":"two","b":2,"0":"zero","a":1}'));
    const { a, ...restOrder } = parsed;
    const { a: a2, b: b2 = 5, ...allGone } = untyped({ a: 1 });

    let sum = 0;
    const rows: number[][] = [[1, 2, 3], [4, 5]];
    for (const [first, ...others] of rows) {
      sum += first + others.length;
    }

    return [
      state + 1,
      {
        h,
        second,
        tail,
        orig0: orig[0],
        single,
        emptyLen: emptyTail.length,
        defHead,
        defTailLen: defTail.length,
        restKeys: Object.keys(restOrder).join(","),
        restRegion: restOrder.b,
        a,
        a2,
        b2,
        goneKeys: Object.keys(allGone).length,
        sum,
      },
    ];
  }
  if (msg.kind === "null_arr") {
    try {
      const [...xs] = untyped(null);
      return [state, xs.length];
    } catch {
      return [state, "caught_null_arr"];
    }
  }
  if (msg.kind === "null_obj") {
    try {
      const { ...r } = untyped(undefined);
      return [state, Object.keys(r).length];
    } catch {
      return [state, "caught_undef_obj"];
    }
  }
  if (msg.kind === "bad_arr_str") {
    const [...xs] = untyped(msg.raw);
    return [state, xs.length];
  }
  const { ...r } = untyped(msg.raw);
  return [state, Object.keys(r).length];
}
"#;
    let mut s = Session::of(&[], src);
    assert_eq!(
        s.send(r#"{"kind":"ok"}"#),
        r#""reply":{"h":10,"second":20,"tail":[30,40],"orig0":10,"single":7,"emptyLen":0,"defHead":42,"defTailLen":0,"restKeys":"0,2,b","restRegion":2,"a":1,"a2":1,"b2":5,"goneKeys":0,"sum":8}"#
    );
    assert_eq!(
        s.send(r#"{"kind":"null_arr"}"#),
        r#""reply":"caught_null_arr""#
    );
    assert_eq!(
        s.send(r#"{"kind":"null_obj"}"#),
        r#""reply":"caught_undef_obj""#
    );
    assert_eq!(
        s.send(r#"{"kind":"bad_arr_str","raw":"abc"}"#),
        r#""error":"ended","reason":"unsupported""#
    );
    assert_eq!(
        s.ask(r#"{"id":10,"op":"spawn","kind":"p","name":"p2"}"#),
        r#"{"id":10,"ok":true}"#
    );
    assert_eq!(
        s.ask(r#"{"id":11,"op":"send","to":"p2","msg":{"kind":"bad_obj_arr","raw":[1,2]}}"#),
        r#"{"id":11,"error":"ended","reason":"unsupported"}"#
    );

    for (bad, needle) in [
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const [...[a]] = [1]; return [s, a]; }",
            "rest destructuring must bind a plain identifier",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const [...{ a }] = [{ a: 1 }]; return [s, a]; }",
            "rest destructuring must bind a plain identifier",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const { ...{ a } } = { a: 1 }; return [s, a]; }",
            "Invalid rest element target",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const [a, ...a] = [1, 2]; return [s, a]; }",
            "declared twice",
        ),
    ] {
        let e = compile_err(bad);
        assert!(e.contains(needle), "expected `{needle}` in `{e}`");
    }
}

#[test]
fn map_clear_iterators_and_spreads_runtime_and_refusals() {
    let src = r#"
type Msg =
  | { kind: "ops" }
  | { kind: "bad_recv"; raw: number[] | { a: number } };

function untyped(x) { return x; }

export const start: number = 0;
export function handle(state: number, msg: Msg) {
  if (msg.kind === "ops") {
    const m = new Map<string, number>([["b", 2], ["a", 1], ["c", 3]]);
    m.delete("a");
    m.set("a", 10);
    const ks1: string[] = [];
    for (const k of m.keys()) {
      ks1.push(k);
    }
    const vs1: number[] = [];
    for (const v of m.values()) {
      vs1.push(v);
    }
    const es1: string[] = [];
    for (const [k, v] of m.entries()) {
      es1.push(`${k}=${v}`);
    }
    const spreadKeys = ["^", ...m.keys(), "$"];
    const spreadVals = [0, ...m.values()];
    const spreadEntries = [...m.entries()];
    const clearedRet = m.clear();
    const sizeAfterClear = m.size;
    m.set("fresh", 77);
    const objKeys = [...Object.keys({ x: 1, y: 2 })];
    return [
      state + 1,
      {
        ks1,
        vs1,
        es1,
        spreadKeys,
        spreadVals,
        spreadEntries,
        clearedIsUndef: clearedRet === undefined,
        sizeAfterClear,
        afterReuse: [...m.entries()],
        objKeys,
      },
    ];
  }
  let caught = 0;
  try {
    const bad = untyped(msg.raw);
    bad.clear();
  } catch {
    caught += 1;
  }
  try {
    const bad = untyped(msg.raw);
    for (const _k of bad.keys()) {
      caught += 100;
    }
  } catch {
    caught += 10;
  }
  try {
    const bad = untyped(msg.raw);
    const xs = [...bad.values()];
    caught += xs.length;
  } catch {
    caught += 100;
  }
  return [state, caught];
}
"#;
    let mut s = Session::of(&[], src);
    assert_eq!(
        s.send(r#"{"kind":"ops"}"#),
        r#""reply":{"ks1":["b","c","a"],"vs1":[2,3,10],"es1":["b=2","c=3","a=10"],"spreadKeys":["^","b","c","a","$"],"spreadVals":[0,2,3,10],"spreadEntries":[["b",2],["c",3],["a",10]],"clearedIsUndef":true,"sizeAfterClear":0,"afterReuse":[["fresh",77]],"objKeys":["x","y"]}"#
    );
    assert_eq!(
        s.send(r#"{"kind":"bad_recv","raw":[1,2]}"#),
        r#""reply":111"#
    );
    assert_eq!(
        s.send(r#"{"kind":"bad_recv","raw":{"a":1}}"#),
        r#""reply":111"#
    );

    for (bad, needle) in [
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const mp = new Map<string, number>(); const it = mp.keys(); return [s, 0]; }",
            "only a declared function or built-in method may be called",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const mp = new Map<string, number>(); const it = mp.values(); return [s, 0]; }",
            "only a declared function or built-in method may be called",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const mp = new Map<string, number>(); const it = mp.entries(); return [s, 0]; }",
            "only a declared function or built-in method may be called",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const mp = new Map<string, number>(); const xs = [...mp.keys(1)]; return [s, xs.length]; }",
            "keys takes 0 arguments",
        ),
    ] {
        let e = compile_err(bad);
        assert!(e.contains(needle), "expected `{needle}` in `{e}`");
    }
}

#[test]
fn array_with_math_sqrt_sign_and_node24_parity() {
    let src = r#"
type Msg =
  | { kind: "ok" }
  | { kind: "bad_with_idx"; raw: string }
  | { kind: "bad_sqrt"; raw: string }
  | { kind: "bad_sign"; raw: boolean };

function untyped(x) { return x; }

export const start: number = 0;
export function handle(state: number, msg: Msg) {
  if (msg.kind === "ok") {
    const base = [10, 20, 30];
    const wPos = base.with(1, 99);
    const wNeg = base.with(-1, 77);
    const wNegZero = base.with(-0.9, 55);
    const wUndef = base.with(untyped(undefined), 44);
    const wNan = base.with(0 / 0, 33);
    const maybeArr: number[] | null = null;
    const optNull = maybeArr?.with(0, 1);

    let oobCaught = 0;
    for (const badIdx of [3, -4, 1 / 0, -1 / 0]) {
      try {
        base.with(badIdx, 0);
      } catch {
        oobCaught += 1;
      }
    }
    try {
      const emptyArr: number[] = [];
      emptyArr.with(0, 1);
    } catch {
      oobCaught += 10;
    }

    const negZeroSqrt = 1 / Math.sqrt(-0) === -1 / 0;
    const negZeroSign = 1 / Math.sign(-0) === -1 / 0;
    const posZeroSign = 1 / Math.sign(0) === 1 / 0;
    const nanSqrt = Number.isNaN(Math.sqrt(-4)) && Number.isNaN(Math.sqrt(0 / 0));
    const nanSign = Number.isNaN(Math.sign(0 / 0));
    const infSqrt = Math.sqrt(1 / 0) === 1 / 0;
    const signs = [Math.sign(-42.5), Math.sign(42.5), Math.sign(-1 / 0), Math.sign(1 / 0)];

    return [
      state + 1,
      {
        base,
        wPos,
        wNeg,
        wNegZero,
        wUndef,
        wNan,
        optNullUndef: optNull === undefined,
        oobCaught,
        sqrt9: Math.sqrt(9),
        negZeroSqrt,
        negZeroSign,
        posZeroSign,
        nanSqrt,
        nanSign,
        infSqrt,
        signs,
      },
    ];
  }
  if (msg.kind === "bad_with_idx") {
    return [state, [1, 2].with(untyped(msg.raw), 9)];
  }
  if (msg.kind === "bad_sqrt") {
    return [state, Math.sqrt(untyped(msg.raw))];
  }
  return [state, Math.sign(untyped(msg.raw))];
}
"#;
    let mut s = Session::of(&[], src);
    assert_eq!(
        s.send(r#"{"kind":"ok"}"#),
        r#""reply":{"base":[10,20,30],"wPos":[10,99,30],"wNeg":[10,20,77],"wNegZero":[55,20,30],"wUndef":[44,20,30],"wNan":[33,20,30],"optNullUndef":true,"oobCaught":14,"sqrt9":3,"negZeroSqrt":true,"negZeroSign":true,"posZeroSign":true,"nanSqrt":true,"nanSign":true,"infSqrt":true,"signs":[-1,1,-1,1]}"#
    );
    assert_eq!(
        s.send(r#"{"kind":"bad_with_idx","raw":"0"}"#),
        r#""error":"ended","reason":"unsupported""#
    );
    assert_eq!(
        s.ask(r#"{"id":10,"op":"spawn","kind":"p","name":"w2"}"#),
        r#"{"id":10,"ok":true}"#
    );
    assert_eq!(
        s.ask(r#"{"id":11,"op":"send","to":"w2","msg":{"kind":"bad_sqrt","raw":"9"}}"#),
        r#"{"id":11,"error":"ended","reason":"unsupported"}"#
    );
    assert_eq!(
        s.ask(r#"{"id":12,"op":"spawn","kind":"p","name":"w3"}"#),
        r#"{"id":12,"ok":true}"#
    );
    assert_eq!(
        s.ask(r#"{"id":13,"op":"send","to":"w3","msg":{"kind":"bad_sign","raw":true}}"#),
        r#"{"id":13,"error":"ended","reason":"unsupported"}"#
    );

    let prop_err = compile_err(
        "export const start = 0;\nexport function handle(s: number, m: number) { const f = [1].with; return [s, 0]; }",
    );
    assert!(
        prop_err.contains("with may appear only as a method call"),
        "{prop_err}"
    );

    let dir = TempDir::new("cmp_node");
    let test_file = dir.0.join("v15.test.ts");
    fs::write(
        &test_file,
        r#"
interface Base { a: number }
interface Ext extends Base { b: number; c: number }

export function test_v15_parity() {
  const item: Ext = { a: 1, b: 2, c: 3 };
  const { a, ...rest } = item;
  const [h, ...tail] = [10, 20, 30];
  const m = new Map<string, number>([["k1", a], ["k2", h]]);
  const snap = [...m.keys(), ...m.values()];
  m.clear();
  const replaced = tail.with(-1, 99);
  let caught = false;
  try {
    tail.with(5, 0);
  } catch {
    caught = true;
  }
  const ok =
    JSON.stringify(rest) === '{"b":2,"c":3}' &&
    JSON.stringify(snap) === '["k1","k2",1,10]' &&
    m.size === 0 &&
    JSON.stringify(replaced) === '[20,99]' &&
    caught &&
    1 / Math.sqrt(-0) === -1 / 0 &&
    1 / Math.sign(-0) === -1 / 0 &&
    Math.sqrt(16) === 4 &&
    Math.sign(-9) === -1;
  if (!ok) {
    throw "mismatch";
  }
}
"#,
    )
    .unwrap();
    let (tc, tout, terr) = run_tts(&["test", "--compare-node", test_file.to_str().unwrap()]);
    assert_eq!(tc, 0, "compare-node failed: {tout} / {terr}");
}

#[test]
fn z3_prove_v15_verified_falsified_taint_and_cache_v5() {
    let dir = TempDir::new("prove_v15");
    let cache_dir = dir.0.join("cache");
    let cache_arg = format!("--cache={}", cache_dir.display());

    let good = dir.0.join("good_v15.ts");
    fs::write(
        &good,
        r#"
interface BaseMsg { idx: number; val: number }
interface UpdateMsg extends BaseMsg { tag: "upd"; extra: number; items: number[] }

export const start: { nonNeg: number } = { nonNeg: 0 };
export function invariant(s: { nonNeg: number }): boolean {
  return s.nonNeg >= 0;
}
export function handle(s: { nonNeg: number }, msg: UpdateMsg): [{ nonNeg: number }, number] {
  const { tag: _t, ...rest } = msg;
  const [first = 0, ...tail] = rest.items;
  const m = new Map<string, number>([["a", first]]);
  m.clear();
  m.set("k", Math.abs(rest.extra));
  const vals = [...m.values()];
  let out = vals[0] ?? 0;
  if (rest.idx >= 0 && rest.idx < tail.length && Number.isFinite(rest.val) && rest.val >= 0) {
    const updated = tail.with(rest.idx, rest.val);
    out += updated.length;
  }
  const root = Math.sqrt(rest.extra >= 0 && Number.isFinite(rest.extra) ? rest.extra : 0);
  const sg = Math.sign(root);
  const delta = sg >= 0 ? sg : 0;
  return [{ nonNeg: s.nonNeg + delta }, out];
}
"#,
    )
    .unwrap();

    let (c1, out1, err1) = run_tts(&["prove", "--json", &cache_arg, good.to_str().unwrap()]);
    assert_eq!(c1, 0, "prove good_v15 failed: {out1} / {err1}");
    let j1 = parse_json(out1.trim()).unwrap();
    assert_eq!(j1.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(j1.get("cached").and_then(JsonVal::as_u64), Some(0));

    let (c2, out2, err2) = run_tts(&["prove", "--json", &cache_arg, good.to_str().unwrap()]);
    assert_eq!(c2, 0, "warm prove good_v15 failed: {out2} / {err2}");
    let j2 = parse_json(out2.trim()).unwrap();
    assert_eq!(j2.get("cached").and_then(JsonVal::as_u64), Some(1));
    let cache_entry = fs::read_dir(&cache_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let cache_raw = fs::read_to_string(cache_entry).unwrap();
    assert!(
        cache_raw.contains(r#""format":"tts-prove-cache-v11""#),
        "{cache_raw}"
    );

    let bad_with = dir.0.join("bad_with.ts");
    fs::write(
        &bad_with,
        r#"
interface Msg { items: number[]; idx: number }
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, number] {
  const next = msg.items.with(msg.idx, 1);
  return [state + 1, next.length];
}
"#,
    )
    .unwrap();
    let (bw_code, bw_out, _) = run_tts(&["prove", "--json", bad_with.to_str().unwrap()]);
    assert_ne!(
        bw_code, 0,
        "expected FALSIFIED on unguarded .with(): {bw_out}"
    );
    assert!(bw_out.contains("FALSIFIED"), "{bw_out}");

    for (name, body, expect_ok) in [
        (
            "taint_iface_leak.ts",
            r#"
type Secret = string & { readonly __label?: "pii" };
interface Parent { secret: Secret; pubVal: string }
interface Child extends Parent { extra: number }
export const start: number = 0;
export function handle(state: number, msg: Child): [number, string] {
  return [state, msg.secret];
}
"#,
            false,
        ),
        (
            "taint_rest_leak.ts",
            r#"
type Secret = string & { readonly __label?: "pii" };
type Msg = { clean: string; secret: Secret };
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, { secret: Secret }] {
  const { clean: _c, ...rest } = msg;
  return [state, rest];
}
"#,
            false,
        ),
        (
            "taint_rest_clean.ts",
            r#"
type Secret = string & { readonly __label?: "pii" };
type Msg = { clean: string; secret: Secret };
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, { clean: string }] {
  const { secret: _s, ...rest } = msg;
  return [state, rest];
}
"#,
            true,
        ),
        (
            "taint_map_keys_leak.ts",
            r#"
type Secret = string & { readonly __label?: "pii" };
export const start: number = 0;
export function handle(state: number, msg: { k: Secret }): [number, string[]] {
  const m = new Map<string, number>();
  m.set(msg.k, 1);
  return [state, [...m.keys()]];
}
"#,
            false,
        ),
        (
            "taint_with_leak.ts",
            r#"
type Secret = string & { readonly __label?: "pii" };
export const start: number = 0;
export function handle(state: number, msg: { s: Secret }): [number, string[]] {
  const base = ["clean"];
  return [state, base.with(0, msg.s)];
}
"#,
            false,
        ),
    ] {
        let p = dir.0.join(name);
        fs::write(&p, body).unwrap();
        let (rc, pout, perr) = run_tts(&["prove", p.to_str().unwrap()]);
        if expect_ok {
            assert_eq!(rc, 0, "{name} should pass taint check: {pout} / {perr}");
        } else {
            assert_ne!(rc, 0, "{name} should fail taint check: {pout} / {perr}");
            assert!(perr.contains("TAINT VIOLATION"), "{name} stderr: {perr}");
        }
    }
}
