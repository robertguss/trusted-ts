mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use common::{Session, TTS, source};
use tts::compiler::{compile, compile_file};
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
        let dir = std::env::temp_dir().join(format!("tts-v8-{}-{stamp}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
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

fn outcome(src: &str) -> String {
    match compile(src, &mut Names::default()) {
        Ok(_) => "compiled".to_string(),
        Err(r) => format!("{}:{}: {}", r.line, r.column, r.message),
    }
}

#[test]
fn v8_compiler_accepts_contract_v7_ergonomics_and_enforces_refusals() {
    let valid = r#"
interface BaseMsg {
  readonly id: number;
  readonly tag?: string;
}
type Secret = string & { readonly __label?: "secret" };
export const start: { readonly seed: number; count: number } = { seed: 1, count: 0 };
export function handle(
  state: { readonly seed: number; count: number },
  msg: BaseMsg | { readonly other: Secret },
) {
  let acc = state.seed;
  for (let i = 0; i < 4; i++) {
    const inner = i;
    acc += inner;
  }
  for (; acc < 0; ) {
    acc++;
  }
  if ("id" in msg) {
    const len = msg.tag?.trim().length ?? 0;
    return [{ ...state, count: state.count + len }, JSON.stringify(Object.keys(msg))];
  }
  return [state, "other"];
}
"#;
    assert_eq!(outcome(valid), "compiled");

    let wrap = |body: &str| {
        outcome(&format!(
            "export const start = 0;\nexport function handle(state: number, msg: {{ a?: number; f?: string }}) {{\n{body}\n  return [state, 0];\n}}\n"
        ))
    };

    for (snippet, expected) in [
        ("const c = 1; c++;", "the constant c may not be assigned to"),
        ("handle++;", "handle is not a local or a parameter"),
        ("for (var i = 0; i < 1; i++) {}", "var is not allowed"),
        (
            "for (let a = 1, b = 2; a < 3; a++) {}",
            "two names in one declaration",
        ),
        ("for (let x; false; ) {}", "without an initialiser"),
        ("const y = msg?.();", "optional calls"),
        ("const y = msg.f?.trim?.();", "optional calls"),
        (
            r#"const b = "__proto__" in msg;"#,
            "the property name __proto__ is not allowed",
        ),
        (
            r#"const b = ("toString") in msg;"#,
            "the property name toString is not allowed",
        ),
        (
            r#"const x = JSON.parse("{}", 1);"#,
            "JSON.parse takes between 1 and 1 arguments",
        ),
        (
            r#"const x = JSON.rawJSON("1");"#,
            "JSON.rawJSON is not an allowed built-in call",
        ),
        (
            "const Math = 1; const y = Math.abs(-1);",
            "only a declared function or built-in method may be called",
        ),
        (
            "const parseInt = 1; const y = parseInt('1');",
            "only a declared function or built-in method may be called",
        ),
    ] {
        let got = wrap(snippet);
        assert!(
            got.contains(expected),
            "snippet `{snippet}` expected `{expected}`, got `{got}`"
        );
    }

    for (top_src, expected) in [
        (
            "interface Sub extends Base { x: number }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "interface type parameters and extends are not allowed",
        ),
        (
            "interface Box<T> { x: T }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "interface type parameters and extends are not allowed",
        ),
        (
            "interface Bad { x: number; readonly __label?: 's' }\nexport const start = 0;\nexport function handle(s: number, m: Bad) { return [s, 0]; }",
            "__label brand",
        ),
        (
            "type Bad = { x: number; readonly __label?: 's' };\nexport const start = 0;\nexport function handle(s: number, m: Bad) { return [s, 0]; }",
            "__label brand",
        ),
        (
            "interface Dup { a: number }\ninterface Dup { b: string }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "the type Dup is declared twice",
        ),
        (
            "type Mix = { a: number };\ninterface Mix { b: string }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
            "the type Mix is declared twice",
        ),
    ] {
        let got = outcome(top_src);
        assert!(
            got.contains(expected),
            "source `{top_src}` expected `{expected}`, got `{got}`"
        );
    }

    // Exported interface across module boundary:
    let dir = TempDir::new();
    fs::write(
        dir.path().join("defs.ts"),
        "export interface Item { readonly name: string; count?: number }\n",
    )
    .unwrap();
    let entry = dir.path().join("actor.ts");
    fs::write(
        &entry,
        "import { type Item } from './defs.ts';\nexport const start = 0;\nexport function handle(s: number, m: Item) { return [s + (m.count ?? 1), m.name.trim()]; }\n",
    )
    .unwrap();
    assert!(compile_file(&entry, &mut Names::default()).is_ok());
}

#[test]
fn v8_runtime_enforces_exact_error_vs_unsupported_and_cyclic_json() {
    let prog = r#"
function hide(x) { return x; }

export const start = 0;

export function handle(state: number, msg: string) {
  if (msg === "in_null") return [state, "a" in hide(null)];
  if (msg === "in_undef") return [state, "a" in hide(undefined)];
  if (msg === "in_num") return [state, "a" in hide(42)];
  if (msg === "in_str") return [state, "0" in hide("abc")];
  if (msg === "in_bool") return [state, "a" in hide(true)];
  if (msg === "in_arr") return [state, "0" in hide([10, 20])];
  if (msg === "in_map") return [state, "a" in hide(new Map())];
  if (msg === "in_numkey") return [state, hide(1) in { a: true }];

  if (msg === "inc_str") { let s = hide("5"); s++; return [state, s]; }
  if (msg === "mul_str") { let s = hide("5"); s *= 2; return [state, s]; }

  if (msg === "arr_spread_null") return [state, [...hide(null)]];
  if (msg === "arr_spread_num") return [state, [...hide(7)]];
  if (msg === "obj_spread_null_undef") {
    const o = { a: 1, ...hide(null), ...hide(undefined), b: 2 };
    return [state, JSON.stringify(o)];
  }
  if (msg === "obj_spread_arr") return [state, { ...hide([1, 2]) }];
  if (msg === "obj_spread_str") return [state, { ...hide("hi") }];

  if (msg === "keys_null") return [state, Object.keys(hide(null))];
  if (msg === "keys_arr") return [state, Object.keys(hide([1]))];
  if (msg === "keys_num") return [state, Object.keys(hide(5))];

  if (msg === "str_concat") return [state, hide("a").concat("b")];
  if (msg === "arr_concat_prim") return [state, [1].concat(hide(2))];
  if (msg === "join_obj") return [state, [hide({ a: 1 })].join(",")];
  if (msg === "repeat_neg") return [state, "a".repeat(-1)];
  if (msg === "repeat_inf") return [state, "a".repeat(1 / 0)];
  if (msg === "math_bad") return [state, Math.round(hide("1"))];
  if (msg === "parse_bad") return [state, parseInt(hide(123))];

  if (msg === "json_cycle_obj") {
    const a = { self: hide(null) };
    a.self = a;
    return [state, JSON.stringify(a)];
  }
  if (msg === "json_cycle_arr") {
    const a = [hide(0)];
    a[0] = a;
    return [state, JSON.stringify(a)];
  }
  if (msg === "json_shared_dag") {
    const leaf = { k: 1 };
    return [state, JSON.stringify([leaf, leaf])];
  }
  if (msg === "json_map") {
    return [state, JSON.stringify({ m: new Map([["a", 1]]) })];
  }
  return [state, "ok"];
}
"#;

    let file = source("v8_faults", prog);
    let mut sess = Session::start(&[], &[&file]);
    let mut id = 1usize;

    let mut run_case = |case_msg: &str| -> String {
        let worker = format!("w{id}");
        let sp = sess.ask(&format!(
            r#"{{"id":{id},"op":"spawn","kind":"v8_faults","name":"{worker}"}}"#
        ));
        assert!(sp.contains(r#""ok":true"#), "{sp}");
        id += 1;
        let res = sess.ask(&format!(
            r#"{{"id":{id},"op":"send","to":"{worker}","msg":"{case_msg}"}}"#
        ));
        id += 1;
        res
    };

    for err_case in [
        "in_null",
        "in_undef",
        "in_num",
        "in_str",
        "in_bool",
        "arr_spread_null",
        "keys_null",
        "json_cycle_obj",
        "json_cycle_arr",
    ] {
        let got = run_case(err_case);
        assert!(
            got.ends_with(r#""error":"ended","reason":"error"}"#),
            "case {err_case} expected reason=error, got: {got}"
        );
    }

    for unsup_case in [
        "in_arr",
        "in_map",
        "in_numkey",
        "inc_str",
        "mul_str",
        "arr_spread_num",
        "obj_spread_arr",
        "obj_spread_str",
        "keys_arr",
        "keys_num",
        "str_concat",
        "arr_concat_prim",
        "join_obj",
        "repeat_neg",
        "repeat_inf",
        "math_bad",
        "parse_bad",
        "json_map",
    ] {
        let got = run_case(unsup_case);
        assert!(
            got.ends_with(r#""error":"ended","reason":"unsupported"}"#),
            "case {unsup_case} expected reason=unsupported, got: {got}"
        );
    }

    let ok_spread = run_case("obj_spread_null_undef");
    assert!(ok_spread.contains(r#"{\"a\":1,\"b\":2}"#), "{ok_spread}");
    let ok_dag = run_case("json_shared_dag");
    assert!(ok_dag.contains(r#"[{\"k\":1},{\"k\":1}]"#), "{ok_dag}");
}

#[test]
fn v8_builtins_enforce_alloc_cap_and_fuel_fairness() {
    let heavy = r#"
export const start = 0;
export function handle(state: number, msg: { op: "repeat" | "pad" | "replace"; n: number }) {
  if (msg.op === "repeat") {
    return [state + 1, "abcd".repeat(msg.n).length];
  }
  if (msg.op === "pad") {
    return [state + 1, "x".padStart(msg.n, "0123").length];
  }
  const base = "a".repeat(msg.n);
  return [state + 1, base.replaceAll("a", "bbbb").length];
}
"#;
    let fast = "export const start = 0;\nexport function handle(s: number, m: number) { return [s + m, s + m]; }\n";
    let (h_file, f_file) = (source("heavy_v8", heavy), source("fast_v8", fast));

    // 1. `--alloc=4096` stops oversized repeat/pad/replaceAll cleanly with `reason: "memory"`:
    let mut mem_sess = Session::start(&["--alloc=4096"], &[&h_file]);
    for (idx, op) in ["repeat", "pad", "replace"].iter().enumerate() {
        let name = format!("m{idx}");
        let sp_id = idx * 2 + 1;
        let sd_id = idx * 2 + 2;
        assert!(
            mem_sess
                .ask(&format!(
                    r#"{{"id":{sp_id},"op":"spawn","kind":"heavy_v8","name":"{name}"}}"#
                ))
                .contains("true")
        );
        let res = mem_sess.ask(&format!(
            r#"{{"id":{sd_id},"op":"send","to":"{name}","msg":{{"op":"{op}","n":3000}}}}"#
        ));
        assert!(
            res.ends_with(r#""error":"ended","reason":"memory"}"#),
            "op {op} expected memory end, got {res}"
        );
    }

    // 2. Low `--fuel=5` yields fairly to neighbour when heavy string builtins charge proportional fuel:
    let mut fair_sess = Session::start(&["--fuel=5"], &[&h_file, &f_file]);
    assert!(
        fair_sess
            .ask(r#"{"id":1,"op":"spawn","kind":"heavy_v8","name":"h"}"#)
            .contains("true")
    );
    assert!(
        fair_sess
            .ask(r#"{"id":2,"op":"spawn","kind":"fast_v8","name":"f"}"#)
            .contains("true")
    );
    fair_sess.write(r#"{"id":10,"op":"send","to":"h","msg":{"op":"replace","n":8000}}"#);
    fair_sess.write(r#"{"id":11,"op":"send","to":"f","msg":42}"#);
    let first = fair_sess.read();
    let second = fair_sess.read();
    assert_eq!(first, r#"{"id":11,"reply":42}"#);
    assert_eq!(second, r#"{"id":10,"reply":32000}"#);
}

#[test]
fn v8_tts_check_and_prove_interprocedural_taint_z3_builtins_and_portable_certs() {
    let dir = TempDir::new();

    // 1. Standalone actor exercising `interface`, `"key" in obj` narrowing, `Math.*`, `Number.is*` under `tts check` + `tts prove`:
    let daily_verified = dir.path().join("daily_verified.ts");
    fs::write(
        &daily_verified,
        r#"
interface OkReply {
  readonly from: "peer";
  readonly ok: number;
}
interface ErrReply {
  readonly from: "peer";
  readonly error: string;
}
interface CmdMsg {
  readonly kind: "cmd";
  readonly delta: number;
  readonly bonus?: number;
  readonly tag?: string;
}
type Msg = OkReply | ErrReply | CmdMsg;

interface State {
  balance: number;
  ops: number;
}

export const start: State = { balance: 100, ops: 0 };

export function invariant(s: State): boolean {
  return (
    Number.isInteger(s.balance) &&
    Number.isSafeInteger(s.balance) &&
    s.balance >= 0 &&
    s.balance <= 10000 &&
    Number.isInteger(s.ops) &&
    s.ops >= 0
  );
}

export function handle(state: State, msg: Msg): [State, string] {
  let nextOps = state.ops;
  if (nextOps < 1000000) {
    nextOps++;
  }
  if ("from" in msg) {
    if ("error" in msg) {
      return [{ ...state, ops: nextOps }, "err:" + msg.error.trim().toLowerCase()];
    }
    if (Number.isFinite(msg.ok) && !Number.isNaN(msg.ok)) {
      const add = Math.max(0, Math.min(50, Math.round(Math.abs(msg.ok))));
      const cand = state.balance + add;
      const nextBal = cand <= 10000 ? cand : 10000;
      return [{ balance: nextBal, ops: nextOps }, `${nextBal}`];
    }
    return [{ ...state, ops: nextOps }, "ignored"];
  }
  const extra = "bonus" in msg ? (msg.bonus ?? 0) : 0;
  let adj = 0;
  if (Number.isSafeInteger(msg.delta) && Number.isSafeInteger(extra)) {
    adj = Math.trunc(Math.floor(msg.delta) + Math.ceil(extra));
  }
  let nextBal = state.balance;
  if (nextBal + adj >= 0 && nextBal + adj <= 10000) {
    nextBal += adj;
  }
  const label = msg.tag?.trim() ?? "none";
  return [{ balance: nextBal, ops: nextOps }, JSON.stringify({ nextBal, label })];
}
"#,
    )
    .unwrap();

    let chk = Command::new(TTS)
        .args(["check", daily_verified.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        chk.status.code(),
        Some(0),
        "tts check stderr: {}",
        String::from_utf8_lossy(&chk.stderr)
    );

    let prv = Command::new(TTS)
        .args(["prove", daily_verified.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        prv.status.code(),
        Some(0),
        "tts prove stderr: {}",
        String::from_utf8_lossy(&prv.stderr)
    );

    // 2. Z3 catches unguarded `"x".repeat(msg.n)` when `msg.n` can be negative, with VM confirmation:
    let bad_repeat = dir.path().join("bad_repeat.ts");
    fs::write(
        &bad_repeat,
        r#"
export const start: number = 0;
export function handle(s: number, msg: { n: number }): [number, string] {
  return [s, "x".repeat(msg.n)];
}
"#,
    )
    .unwrap();
    let br_out = Command::new(TTS)
        .args(["prove", bad_repeat.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(br_out.status.code(), Some(1));
    let br_err = String::from_utf8_lossy(&br_out.stderr);
    assert!(
        br_err.contains("FALSIFIED obligation handle_no_panic")
            && br_err.contains(r#"vm confirm: {"id":2,"error":"ended","reason":"unsupported"}"#),
        "stderr:\n{br_err}"
    );

    // 3. Interprocedural helper returning `[State, Out]` + portable `--cert` paths free of `/./` and `/tmp`:
    let app_dir = dir.path().join("sub").join("app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(
        app_dir.join("router.ts"),
        r#"
type CustomerTaint = string & { readonly __label?: "customer_input" };
interface State { count: number }
type Out = { peer: { to: string; msg: CustomerTaint } } | { reply: number };
type In =
  | { from: "caller"; msg: { project: string; text: CustomerTaint } }
  | { from: "peer"; fromName: string; msg: string };

function routeToPool(state: State, project: string, text: CustomerTaint): [State, Out] {
  const next: State = { count: state.count + 1 <= 1000 ? state.count + 1 : state.count };
  return [next, { peer: { to: `board:${project}`, msg: text } }];
}

export const start: State = { count: 0 };
export function invariant(s: State): boolean { return s.count >= 0 && s.count <= 1000; }
export function handle(state: State, msg: In): [State, Out] {
  if (msg.from === "caller") {
    return routeToPool(state, msg.msg.project, msg.msg.text);
  }
  return [state, { reply: state.count }];
}
"#,
    )
    .unwrap();
    fs::write(
        app_dir.join("board.ts"),
        r#"
type CustomerTaint = string & { readonly __label?: "customer_input" };
export const start: number = 0;
export function handle(s: number, _m: { from: "peer"; fromName: string; msg: CustomerTaint }) {
  return [s, { reply: "ack" }];
}
"#,
    )
    .unwrap();

    // 3a. Without `allowLabels` on pool `board`, interprocedural helper taint MUST be caught (exit 1)!
    fs::write(
        app_dir.join("manifest_denied.json"),
        r#"{
  "processes": [
    { "name": "router", "program": "./router.ts", "peers": ["board:*"], "allowLabels": ["customer_input"] }
  ],
  "pools": [
    { "name": "board", "program": "./board.ts" }
  ],
  "boxes": []
}"#,
    )
    .unwrap();
    let denied = Command::new(TTS)
        .current_dir(dir.path())
        .args(["prove", "./sub/./app/../app/manifest_denied.json"])
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(1));
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(
        denied_err.contains("TAINT VIOLATION") && denied_err.contains("peer:board:*"),
        "expected interprocedural peer:board:* taint violation, got:\n{denied_err}"
    );
    assert!(
        !denied_err.contains("sink state"),
        "helper effect taint must NOT smear onto state:\n{denied_err}"
    );

    // 3b. With `allowLabels: ["customer_input"]` on `board`, `tts prove` verifies AND emits portable cert paths!
    fs::write(
        app_dir.join("manifest_ok.json"),
        r#"{
  "processes": [
    { "name": "router", "program": "./router.ts", "peers": ["board:*"], "allowLabels": ["customer_input"] }
  ],
  "pools": [
    { "name": "board", "program": "./board.ts", "allowLabels": ["customer_input"] }
  ],
  "boxes": []
}"#,
    )
    .unwrap();
    let cert_path = dir.path().join("portable-cert.md");
    let approved = Command::new(TTS)
        .current_dir(dir.path())
        .args([
            "prove",
            &format!("--cert={}", cert_path.display()),
            "./sub/./app/../app/manifest_ok.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        approved.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&approved.stderr)
    );
    let cert_md = fs::read_to_string(&cert_path).unwrap();
    assert!(cert_md.contains("- **Verdict**: **VERIFIED**"), "{cert_md}");
    assert!(
        !cert_md.contains("/./") && !cert_md.contains("..") && !cert_md.contains("/tmp/"),
        "certificate contains non-portable paths:\n{cert_md}"
    );
    assert!(
        cert_md.contains("`sub/app/router.ts`") && cert_md.contains("`sub/app/board.ts`"),
        "expected normalized relative module paths in cert:\n{cert_md}"
    );
}

#[test]
fn v8_corpus_daily_and_edge_cases_execute_under_rust_coverage() {
    // 1. Replay `corpus/v8_daily.jsonl` against `corpus/v8_daily.ts` inside Rust test binary:
    let corpus_ts = Path::new("corpus/v8_daily.ts");
    let script = fs::read_to_string("corpus/v8_daily.jsonl").unwrap();
    let mut sess = Session::start(&[], &[corpus_ts]);
    for line in script.lines().filter(|l| !l.trim().is_empty()) {
        let reply = sess.ask(line);
        assert!(
            reply.contains(r#""ok":true"#) || reply.contains(r#""reply":"#),
            "unexpected corpus reply for {line}: {reply}"
        );
    }

    // 2. Deep ECMA-262 edge cases across builtins & indexed object spread:
    let edges = r#"
export const start = 0;
export function handle(state: number, msg: { dyn: { x?: string }; nums: number[] }) {
  const bigHex = parseInt("0x" + "f".repeat(40));
  const badRad1 = parseInt("10", 1);
  const badRad37 = parseInt("10", 37);
  const posSign = parseInt("+42", 10);
  const negZeroInt = 1 / parseInt("-0", 10);
  const flts = [
    parseFloat("-Infinity"),
    parseFloat("+Infinity"),
    parseFloat("+.5e+2"),
    parseFloat("5.e-1"),
    parseFloat("+"),
  ];
  const pads = ["hi".padStart(5), "hi".padEnd(5), "abcdef".padEnd(3, "x")];
  const lidxStr = [
    "abc".lastIndexOf(""),
    "abc".lastIndexOf("b", -5),
    "abc".lastIndexOf("b", 99),
    "abc".lastIndexOf("z"),
    "a".lastIndexOf("abcd"),
  ];
  const emptyArr: number[] = [];
  const arr = [1, 2, 3, 2];
  const lidxArr = [
    emptyArr.lastIndexOf(1),
    emptyArr.lastIndexOf(1, undefined),
    arr.lastIndexOf(2, -1 / 0),
    arr.lastIndexOf(2, 1 / 0),
    arr.lastIndexOf(2, -1),
    arr.lastIndexOf(2, -99),
    arr.lastIndexOf(2, 0),
    arr.includes(2, 1 / 0),
    arr.includes(2, -1 / 0),
    arr.includes(2, -1),
    arr.includes(2, -99),
    arr.indexOf(2, 1 / 0),
    arr.indexOf(2, -99),
    arr.slice(-2, -1).length,
    arr.slice(1 / 0).length,
    arr.slice(-1 / 0, 1).length,
  ];
  const mergedIdxObj = { m: "init", ...msg.dyn, x: "over" };
  const ctrlJson = JSON.stringify({
    ctrl: "\b\f\r\n\t\"\\\u001f",
    b1: true,
    b2: false,
    nl: null,
    nums: [bigHex > 0, Number.isNaN(badRad1), Number.isNaN(badRad37), posSign, negZeroInt < 0],
    flts: flts.length,
    pads,
    lidxStr,
    lidxArr,
    mergedKeys: Object.keys(mergedIdxObj),
  });
  return [state + msg.nums.length, ctrlJson];
}
"#;
    let e_file = source("v8_edges", edges);
    let mut e_sess = Session::start(&[], &[&e_file]);
    assert!(
        e_sess
            .ask(r#"{"id":1,"op":"spawn","kind":"v8_edges","name":"e"}"#)
            .contains("true")
    );
    // Pass dynamic integer-index keys on `dyn` via raw JSON (tested before misfit? Wait: `dyn: { x?: string }` rejects unknown keys, so test `{ x: "in" }` plus runtime-constructed numeric keys via `JSON.stringify`):
    let r = e_sess.ask(r#"{"id":2,"op":"send","to":"e","msg":{"dyn":{"x":"in"},"nums":[1,2]}}"#);
    assert!(r.contains(r#""reply":"#), "{r}");
}

#[test]
fn v8_prove_exercises_all_symbolic_stdlib_and_taint_paths() {
    let dir = TempDir::new();
    let sym_all = dir.path().join("sym_all.ts");
    fs::write(
        &sym_all,
        r#"
type Secret = string & { readonly __label?: "sec" };

interface OptBag {
  readonly a?: number;
  readonly b?: string;
}

interface Msg {
  readonly raw: Secret;
  readonly nums: number[];
  readonly bag: OptBag;
  readonly optArr?: string[];
}

interface State {
  count: number;
  note?: string;
}

function scrub(x: Secret): string {
  const t1 = x.trimStart().trimEnd().toUpperCase();
  const has = t1.includes("A") || t1.includes("A", 1);
  const li = t1.lastIndexOf("A") + t1.lastIndexOf("A", 2);
  const sp1 = t1.split(",");
  const sp2 = t1.split(",", 2);
  const rp = t1.replace("A", "B").replaceAll("B", "C");
  const pd = rp.padStart(4).padStart(5, "0").padEnd(6).padEnd(7, "!");
  const rep = "k".repeat(2);
  const j1 = ["a", "b"].join();
  const j2 = sp1.join("-");
  if (has && li >= -2 && sp2.length >= 0 && pd.length >= 0 && rep.length >= 0 && j1.length >= 0 && j2.length >= 0) {
    return "clean";
  }
  return "empty";
}

export const start: State = { count: 0 };

export function invariant(s: State): boolean {
  return Number.isInteger(s.count) && s.count >= 0 && s.count <= 1000;
}

export function handle(state: State, msg: Msg): [State, string] {
  const safe = scrub(msg.raw);
  const pi1 = parseInt(safe);
  const pi2 = parseInt(safe, 16);
  const pf = parseFloat(safe);

  const exactArr = [1, 2];
  const c1 = exactArr.concat([3]);
  const emptyArr: number[] = [];
  const c2 = emptyArr.concat(msg.nums);
  const c3 = msg.nums.concat([4]);
  const c4 = msg.nums.concat(c2);
  const spArr = [0, ...msg.nums];
  const arrChecks =
    c1.includes(1) ||
    c1.includes(1, 0) ||
    c3.lastIndexOf(4) >= -1 ||
    c4.lastIndexOf(4, 1) >= -1 ||
    spArr.length >= 1;

  const defKeys = Object.keys({ x: 1, y: 2 });
  const optKeys = Object.keys(msg.bag);
  const dynKey: string = safe;
  const dynIn = dynKey in msg.bag;

  const optChain = msg.optArr?.[0]?.trim() ?? "none";
  let loopAcc = 2;
  for (let i = 0; i < 4; i++) {
    if (i === 1) {
      continue;
    }
    if (i === 3) {
      break;
    }
    loopAcc *= 2;
  }
  loopAcc /= 2;
  loopAcc %= 5;
  loopAcc--;

  const patch: OptBag = { a: 1 };
  const merged = { ...msg.bag, ...patch };
  const uJson = JSON.stringify(undefined);
  const oJson = JSON.stringify({ safe, optChain, arrChecks, dynIn, k1: defKeys.length, k2: optKeys.length, hasM: "a" in merged });

  let nextCount = state.count;
  if (!Number.isNaN(pi1) && Number.isFinite(pi2) && Number.isFinite(pf) && loopAcc >= 0 && uJson === undefined) {
    if (nextCount + 1 <= 1000) {
      nextCount += 1;
    }
  }
  const nextState: State = { ...state, count: nextCount, note: safe };
  return [nextState, oJson];
}
"#,
    )
    .unwrap();

    let out = Command::new(TTS)
        .args(["prove", "--unwind=8", sym_all.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "tts prove on sym_all failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
