mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use tts::compiler::compile;
use tts::sim::manifest_spec::{JsonVal, parse_json};
use tts_kernel::names::Names;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-s14-test-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("mkdir parent");
        }
        std::fs::write(&p, content).expect("write file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_tts_lines(prog_path: &Path, flags: &[&str], requests: &[&str]) -> Vec<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tts"))
        .arg("run")
        .args(flags)
        .arg(prog_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut out = Vec::with_capacity(requests.len());
    for req in requests {
        writeln!(stdin, "{req}").expect("write req");
        stdin.flush().expect("flush");
        let mut line = String::new();
        reader.read_line(&mut line).expect("read reply");
        out.push(line.trim_end().to_string());
    }
    drop(stdin);
    let out_status = child.wait_with_output().expect("wait tts");
    assert!(
        out_status.status.success(),
        "tts run failed: {}",
        String::from_utf8_lossy(&out_status.stderr)
    );
    out
}

fn run_node_driver_lines(prog_path: &Path, requests: &[&str]) -> Vec<String> {
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("contract/node-driver.mjs");
    let mut child = Command::new("node")
        .arg(&driver)
        .arg(prog_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node-driver");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut out = Vec::with_capacity(requests.len());
    for req in requests {
        writeln!(stdin, "{req}").expect("write req");
        stdin.flush().expect("flush");
        let mut line = String::new();
        reader.read_line(&mut line).expect("read reply");
        out.push(line.trim_end().to_string());
    }
    drop(stdin);
    let out_status = child.wait_with_output().expect("wait node-driver");
    assert!(
        out_status.status.success(),
        "node-driver failed: {}",
        String::from_utf8_lossy(&out_status.stderr)
    );
    out
}

fn run_tts_cli(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_tts"))
        .args(args)
        .output()
        .expect("run tts cli");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn top_level_primitive_consts_imports_shadowing_and_refusals() {
    let dir = TempDir::new();
    dir.write(
        "consts.ts",
        r#"
export const FACTOR: number = 3;
export const NEG_BIAS: number = -2;
export const NEG_ZERO = -0;
export const TAG: string = "s14";
export const ENABLED: boolean = true;
export const DISABLED: boolean = false;
export const EMPTY_NULL: null = null;
export const MISSING_UNDEF: undefined = undefined;
const PRIVATE_C = 99;
export function readPrivate(): number { return PRIVATE_C; }
"#,
    );
    let entry = dir.write(
        "actor.ts",
        r#"
import {
  FACTOR,
  NEG_BIAS,
  NEG_ZERO,
  TAG as LABEL,
  ENABLED,
  DISABLED,
  EMPTY_NULL,
  MISSING_UNDEF,
  readPrivate,
} from "./consts.ts";

const LOCAL_OFFSET = 5;
export const EXPORTED_ENTRY_CONST: string = "ok";

function withShadow(FACTOR: number): number {
  const LOCAL_OFFSET = 100;
  return FACTOR + LOCAL_OFFSET;
}

export const start: number = 0;
export function invariant(s: number): boolean {
  return s >= 0 && ENABLED && !DISABLED;
}

export function handle(state: number, msg: { n: number }): [number, string] {
  const base = FACTOR + NEG_BIAS + LOCAL_OFFSET + readPrivate();
  const negZeroSign = 1 / NEG_ZERO === -1 / 0;
  const shadowed = withShadow(msg.n);
  return [
    state + 1,
    JSON.stringify({
      base,
      negZeroSign,
      shadowed,
      lbl: LABEL,
      ex: EXPORTED_ENTRY_CONST,
      nul: EMPTY_NULL,
      undef: MISSING_UNDEF === undefined,
    }),
  ];
}
"#,
    );

    let (chk_code, _, chk_err) = run_tts_cli(&["check", entry.to_str().unwrap()]);
    assert_eq!(chk_code, 0, "tts check failed: {chk_err}");

    let script = [
        r#"{"id":1,"op":"spawn","kind":"actor","name":"a"}"#,
        r#"{"id":2,"op":"send","to":"a","msg":{"n":7}}"#,
    ];
    let tts_out = run_tts_lines(&entry, &[], &script);
    let node_out = run_node_driver_lines(&entry, &script);
    assert_eq!(tts_out, node_out);

    // Shadowing globals (`Array`, `String`, `Object`, `Math`, `parseInt`, `Map`) by top-level const refuses namespace/global calls
    for bad_global_shadow in [
        r#"
const Array = 1;
export const start = 0;
export function handle(s: number, _m: number): [number, boolean] { return [s, Array.isArray([])]; }
"#,
        r#"
const String = 1;
export const start = 0;
export function handle(s: number, _m: number): [number, string] { return [s, String.fromCharCode(65)]; }
"#,
        r#"
const Object = 1;
export const start = 0;
export function handle(s: number, _m: number): [number, boolean] { return [s, Object.hasOwn({}, "a")]; }
"#,
        r#"
const parseInt = 1;
export const start = 0;
export function handle(s: number, _m: number): [number, number] { return [s, parseInt("10")]; }
"#,
        r#"
const Map = 1;
export const start = new Map();
export function handle(s: unknown, _m: number): [unknown, number] { return [s, 0]; }
"#,
    ] {
        assert!(
            compile(bad_global_shadow, &mut Names::default()).is_err(),
            "expected shadowed global call to be refused:\n{bad_global_shadow}"
        );
    }

    // Refused top-level const / let / mutation / duplicate forms
    for bad in [
        "const OBJ = { a: 1 };\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const ARR = [1, 2];\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const SUM = 1 + 2;\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const A = 1;\nconst B = A;\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "let MUT = 1;\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "export let MUT = 1;\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const A = 1, B = 2;\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const [A] = [1];\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const undefined = 1;\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const start = 1;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const DUP = 1;\nconst DUP = 2;\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const DUP = 1;\nfunction DUP(): number { return 2; }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "function DUP(): number { return 2; }\nconst DUP = 1;\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }",
        "const C = 1;\nexport const start = 0;\nexport function handle(s: number, m: number) { C = 2; return [s, m]; }",
        "const C = 1;\nexport const start = 0;\nexport function handle(s: number, m: number) { C ??= 2; return [s, m]; }",
        "const C = 1;\nexport const start = 0;\nexport function handle(s: number, m: number) { C++; return [s, m]; }",
        "const C = 1;\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, C()]; }",
    ] {
        assert!(
            compile(bad, &mut Names::default()).is_err(),
            "expected refusal for:\n{bad}"
        );
    }
}

#[test]
fn logical_assignments_short_circuit_single_eval_and_refusals() {
    let dir = TempDir::new();
    let actor = dir.write(
        "logassign.ts",
        r#"
interface Msg {
  readonly opt?: number | null;
  readonly zero: number;
  readonly empty: string;
}

function getBox(log: string[], box: { a?: number; b: number }): { a?: number; b: number } {
  log.push("box");
  return box;
}

function getIdx(log: string[], i: number): number {
  log.push("idx:" + i);
  return i;
}

function rhs(log: string[], tag: string, val: number): number {
  log.push("rhs:" + tag);
  return val;
}

export const start: number = 0;

export function handle(state: number, msg: Msg): [number, string] {
  const log: string[] = [];
  let x: number | null | undefined = msg.opt;
  x ??= rhs(log, "x", 10);

  // 0, "", false, NaN do NOT trigger ??=, DO trigger ||=, do NOT trigger &&=
  let z: number = msg.zero;
  z ??= rhs(log, "z_nullish", 99);
  const zAfterNullish = z;
  z ||= rhs(log, "z_or", 25);
  const zAfterOr = z;
  z &&= rhs(log, "z_and", 50);

  let s: string = msg.empty;
  s ??= "not-used";
  const sAfterNullish = s;
  s ||= "fallback";

  let nanVal: number = 0 / 0;
  nanVal ??= rhs(log, "nan_nullish", 7);
  const nanKept = Number.isNaN(nanVal);
  nanVal &&= rhs(log, "nan_and", 8);
  const nanStillNaN = Number.isNaN(nanVal);
  nanVal ||= rhs(log, "nan_or", 9);

  // Single-evaluation of member & computed targets
  const box: { a?: number; b: number } = { b: 1 };
  getBox(log, box).a ??= rhs(log, "box_a1", 42);
  getBox(log, box).a ??= rhs(log, "box_a2", 999);

  const arr: (number | undefined)[] = [undefined, 5];
  arr[getIdx(log, 0)] ??= rhs(log, "arr0", 11);
  arr[getIdx(log, 1)] ??= rhs(log, "arr1", 22);
  arr[getIdx(log, 2)] ??= rhs(log, "arr2_append", 33);

  // Also supported in `for` init / update
  let acc: number | undefined = undefined;
  for (acc ??= 1; acc < 4; acc += 1) {
    log.push("for:" + acc);
  }

  return [
    state + 1,
    JSON.stringify({
      x,
      zAfterNullish,
      zAfterOr,
      z,
      sAfterNullish,
      s,
      nanKept,
      nanStillNaN,
      nanVal,
      box,
      arr,
      acc,
      log,
    }),
  ];
}
"#,
    );

    let (chk_code, _, chk_err) = run_tts_cli(&["check", actor.to_str().unwrap()]);
    assert_eq!(chk_code, 0, "tts check failed: {chk_err}");

    let script = [
        r#"{"id":1,"op":"spawn","kind":"logassign","name":"la"}"#,
        r#"{"id":2,"op":"send","to":"la","msg":{"zero":0,"empty":""}}"#,
        r#"{"id":3,"op":"send","to":"la","msg":{"opt":null,"zero":3,"empty":"hi"}}"#,
        r#"{"id":4,"op":"send","to":"la","msg":{"opt":0,"zero":0,"empty":""}}"#,
    ];
    let tts_out = run_tts_lines(&actor, &[], &script);
    let node_out = run_node_driver_lines(&actor, &script);
    assert_eq!(tts_out, node_out);

    // Refusals: const local, function name, outer let in callback, expression position
    for bad in [
        "export const start = 0;\nexport function handle(s: number, m: number) { const x = 1; x ??= 2; return [s, x]; }",
        "export const start = 0;\nexport function handle(s: number, m: number) { const x = 1; x ||= 2; return [s, x]; }",
        "export const start = 0;\nexport function handle(s: number, m: number) { const x = 1; x &&= 2; return [s, x]; }",
        "function f() { return 1; }\nexport const start = 0;\nexport function handle(s: number, m: number) { f ||= 2; return [s, m]; }",
        "export const start = 0;\nexport function handle(s: number, m: number) { let out = 0; [1].forEach((x) => { out ??= x; }); return [s, out]; }",
        "export const start = 0;\nexport function handle(s: number, m: number) { let x = 0; const y = (x ||= m); return [s, y]; }",
    ] {
        assert!(
            compile(bad, &mut Names::default()).is_err(),
            "expected logical assignment refusal:\n{bad}"
        );
    }
}

#[test]
fn stdlib_builtins_is_array_has_own_from_char_code_parity_and_faults() {
    let dir = TempDir::new();
    let actor = dir.write(
        "builtins14.ts",
        r#"
interface Msg {
  readonly code: number;
  readonly key: string;
}

export const start: number = 0;

function testHasOwnAny(o, k): boolean {
  return Object.hasOwn(o, k);
}

export function handle(state: number, msg: Msg): [number, string] {
  const m = new Map<string, number>([["k", 1]]);
  const checks = [
    Array.isArray([]),
    Array.isArray([1, 2]),
    Array.isArray({}),
    Array.isArray(m),
    Array.isArray(null),
    Array.isArray(undefined),
    Array.isArray("arr"),
    Array.isArray(123),
    Array.isArray(true),
  ];

  const dyn = Object.fromEntries([
    ["__proto__", 7],
    ["constructor", 8],
    ["undefVal", undefined],
  ]);
  const own = [
    Object.hasOwn(dyn, "__proto__"),
    Object.hasOwn(dyn, "constructor"),
    Object.hasOwn(dyn, "undefVal"),
    Object.hasOwn(dyn, "toString"),
    Object.hasOwn(dyn, msg.key),
  ];

  let caughtNullHasOwn = false;
  try {
    const bag: ({ a?: number } | null)[] = [null];
    const maybeObj = bag[0];
    if (maybeObj === undefined) {
      caughtNullHasOwn = false;
    } else {
      // Runtime test via untyped helper below
      caughtNullHasOwn = testHasOwnAny(maybeObj, "a");
    }
  } catch {
    caughtNullHasOwn = true;
  }

  const chars = [
    String.fromCharCode(msg.code),
    String.fromCharCode(65602),
    String.fromCharCode(-1).charCodeAt(0),
    String.fromCharCode(0 / 0).charCodeAt(0),
    String.fromCharCode(1 / 0).charCodeAt(0),
    String.fromCharCode(-0.9).charCodeAt(0),
    String.fromCharCode(55296).charCodeAt(0),
  ];

  return [state + 1, JSON.stringify({ checks, own, caughtNullHasOwn, chars })];
}
"#,
    );

    let script = [
        r#"{"id":1,"op":"spawn","kind":"builtins14","name":"b"}"#,
        r#"{"id":2,"op":"send","to":"b","msg":{"code":65,"key":"__proto__"}}"#,
        r#"{"id":3,"op":"send","to":"b","msg":{"code":9731,"key":"missing"}}"#,
    ];
    let tts_out = run_tts_lines(&actor, &[], &script);
    let node_out = run_node_driver_lines(&actor, &script);
    assert_eq!(tts_out, node_out);

    // Uncatchable `unsupported` faults on wrong-typed arguments vs catchable `error` on nullish `Object.hasOwn`
    let fault_actor = dir.write(
        "faults14.ts",
        r#"
function rawHasOwn(o, k): boolean {
  return Object.hasOwn(o, k);
}
function rawFromCharCode(c): string {
  return String.fromCharCode(c);
}
export const start: number = 0;
export function handle(s: number, msg: { mode: string }): [number, string] {
  if (msg.mode === "null_bad_key") {
    return [s, JSON.stringify(rawHasOwn(null, 123))];
  }
  if (msg.mode === "arr_has_own") {
    try {
      return [s, JSON.stringify(Object.hasOwn([1, 2], "0"))];
    } catch {
      return [s, "caught"];
    }
  }
  if (msg.mode === "non_str_key") {
    return [s, JSON.stringify(Object.hasOwn({ a: 1 }, 0))];
  }
  return [s, rawFromCharCode("abc")];
}
"#,
    );
    let fault_replies = run_tts_lines(
        &fault_actor,
        &[],
        &[
            r#"{"id":1,"op":"spawn","kind":"faults14","name":"p1"}"#,
            r#"{"id":2,"op":"send","to":"p1","msg":{"mode":"null_bad_key"}}"#,
            r#"{"id":3,"op":"spawn","kind":"faults14","name":"p2"}"#,
            r#"{"id":4,"op":"send","to":"p2","msg":{"mode":"arr_has_own"}}"#,
            r#"{"id":5,"op":"spawn","kind":"faults14","name":"p3"}"#,
            r#"{"id":6,"op":"send","to":"p3","msg":{"mode":"non_str_key"}}"#,
            r#"{"id":7,"op":"spawn","kind":"faults14","name":"p4"}"#,
            r#"{"id":8,"op":"send","to":"p4","msg":{"mode":"bad_charcode"}}"#,
        ],
    );
    assert_eq!(
        fault_replies[1],
        r#"{"id":2,"error":"ended","reason":"error"}"#
    );
    assert_eq!(
        fault_replies[3],
        r#"{"id":4,"error":"ended","reason":"unsupported"}"#
    );
    assert_eq!(
        fault_replies[5],
        r#"{"id":6,"error":"ended","reason":"unsupported"}"#
    );
    assert_eq!(
        fault_replies[7],
        r#"{"id":8,"error":"ended","reason":"unsupported"}"#
    );
}

#[test]
fn inline_array_hofs_foreach_flatmap_findlast_findlastindex() {
    let dir = TempDir::new();
    let actor = dir.write(
        "hof14.ts",
        r#"
export const start: number = 0;

export function handle(state: number, msg: { xs: number[] }): [number, string] {
  const seen: string[] = [];
  const feRet = msg.xs.forEach((x, i) => {
    if (x === 0) {
      return;
    }
    try {
      if (x < 0) {
        throw "neg:" + x;
      }
      seen.push(i + ":" + x);
    } catch (e) {
      seen.push(typeof e === "string" ? e : "err");
    }
  });

  // flatMap flattens only 1 level and appends non-arrays directly
  const fm = msg.xs.flatMap((x) => {
    if (x < 0) return [];
    if (x === 0) return 0;
    return [x, [x * 10]];
  });

  const order: number[] = [];
  const lastEven = msg.xs.findLast((x, i) => {
    order.push(i);
    return x % 2 === 0;
  });
  const lastEvenIdx = msg.xs.findLastIndex((x) => x % 2 === 0);
  const emptyNums: number[] = [];
  const emptyLast = emptyNums.findLast((x) => x > 0);
  const emptyLastIdx = emptyNums.findLastIndex((x) => x > 0);

  return [
    state + 1,
    JSON.stringify({
      feUndef: feRet === undefined,
      seen,
      fm,
      order,
      lastEven: lastEven ?? null,
      lastEvenIdx,
      emptyUndef: emptyLast === undefined,
      emptyLastIdx,
    }),
  ];
}
"#,
    );

    let script = [
        r#"{"id":1,"op":"spawn","kind":"hof14","name":"h"}"#,
        r#"{"id":2,"op":"send","to":"h","msg":{"xs":[1,-2,0,3,4,5]}}"#,
        r#"{"id":3,"op":"send","to":"h","msg":{"xs":[1,3,5]}}"#,
    ];
    let tts_out = run_tts_lines(&actor, &[], &script);
    let node_out = run_node_driver_lines(&actor, &script);
    assert_eq!(tts_out, node_out);

    for bad in [
        "export const start = 0;\nexport function handle(s: number, m: number[]) { const f = m.forEach(); return [s, 0]; }",
        "export const start = 0;\nexport function handle(s: number, m: number[]) { const f = m.flatMap(); return [s, 0]; }",
        "export const start = 0;\nexport function handle(s: number, m: number[]) { const f = m.findLast(); return [s, 0]; }",
        "export const start = 0;\nexport function handle(s: number, m: number[]) { const f = m.findLastIndex(); return [s, 0]; }",
    ] {
        assert!(compile(bad, &mut Names::default()).is_err());
    }
}

#[test]
fn z3_prove_and_taint_for_slice14_features() {
    let dir = TempDir::new();
    let verified = dir.write(
        "verified14.ts",
        r#"
const MIN_STATE = 0;
const FALLBACK = 5;

interface Msg {
  readonly raw: string;
  readonly code: number;
  readonly opt?: number;
}

export const start: number = 0;
export function invariant(s: number): boolean {
  return s >= MIN_STATE;
}

export function handle(state: number, msg: Msg): [number, string] {
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(msg.raw);
  } catch {
    parsed = null;
  }
  const box: { isArr?: boolean } = {};
  box.isArr ??= Array.isArray(parsed);
  let delta: number | undefined = msg.opt;
  delta ??= FALLBACK;
  if (delta < 0) {
    delta = 0;
  }
  const ok = Object.hasOwn(box, "isArr");
  const ch = String.fromCharCode(msg.code);
  return [state + delta, ok && ch.length === 1 ? ch : ""];
}
"#,
    );
    let (code, stdout, stderr) = run_tts_cli(&["prove", "--json", verified.to_str().unwrap()]);
    assert_eq!(code, 0, "prove failed: {stdout} {stderr}");
    let parsed = parse_json(stdout.trim()).expect("valid json");
    assert!(matches!(parsed.get("ok"), Some(JsonVal::Bool(true))));

    // Uncatchable `unsupported` in `Object.hasOwn([1, 2], "0")` must be FALSIFIED even inside `try/catch`!
    let uncatchable = dir.write(
        "uncatchable_hasown.ts",
        r#"
export const start: number = 0;
export function handle(s: number, _m: { n: number }): [number, boolean] {
  let res = false;
  try {
    res = Object.hasOwn([1, 2], "0");
  } catch {
    res = false;
  }
  return [s, res];
}
"#,
    );
    let (ucode, ustdout, ustderr) =
        run_tts_cli(&["prove", "--json", uncatchable.to_str().unwrap()]);
    assert_eq!(
        ucode, 1,
        "expected uncatchable unsupported falsification: {ustdout} {ustderr}"
    );
    assert!(matches!(
        parse_json(ustdout.trim()).unwrap().get("ok"),
        Some(JsonVal::Bool(false))
    ));

    // Taint violation through `forEach` + `??=` + `String.fromCharCode`
    let taint_leak = dir.write(
        "taint_foreach.ts",
        r#"
type Secret = string & { readonly __label?: "secret" };
interface Msg { readonly items: Secret[] }
export const start: number = 0;
export function handle(s: number, m: Msg): [number, string[]] {
  const out: string[] = [];
  m.items.forEach((item) => {
    let x: string | undefined = undefined;
    x ??= item;
    out.push(x);
  });
  return [s + 1, out];
}
"#,
    );
    let (tcode, tstdout, _) = run_tts_cli(&["prove", "--json", taint_leak.to_str().unwrap()]);
    assert_eq!(tcode, 1, "expected taint refusal: {tstdout}");
    let tjson = parse_json(tstdout.trim()).expect("json");
    assert!(matches!(tjson.get("ok"), Some(JsonVal::Bool(false))));
}

#[test]
fn cli_check_json_and_prove_sarif_determinism() {
    let dir = TempDir::new();
    let ok_file = dir.write(
        "a_ok.ts",
        r#"
interface Msg { readonly n: number }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(s: number, m: Msg): [number, number] {
  return [m.n >= 0 ? s + 1 : s, s];
}
"#,
    );
    let tsc_bad = dir.write(
        "b_tsc.ts",
        r#"
interface Msg { readonly n: number }
export const start: number = 0;
export function handle(s: number, _m: Msg): [number, number] {
  const bad: number = "not-a-number";
  return [s, bad];
}
"#,
    );
    let tts_bad = dir.write(
        "c_tts.ts",
        r#"
let topLet = 1;
export const start: number = 0;
export function handle(s: number, m: { n: number }): [number, number] {
  return [s + topLet, m.n];
}
"#,
    );

    // 1. `tts check --json` clean, combined failures sorted deterministically, and exit 2 bad usage
    let (c_ok, out_ok, err_ok) = run_tts_cli(&["check", "--json", ok_file.to_str().unwrap()]);
    assert_eq!(c_ok, 0, "stderr: {err_ok}");
    assert!(err_ok.is_empty());
    let j_ok = parse_json(out_ok.trim()).expect("json");
    assert!(matches!(j_ok.get("ok"), Some(JsonVal::Bool(true))));
    assert_eq!(
        j_ok.get("diagnostics")
            .and_then(JsonVal::as_arr)
            .map(<[JsonVal]>::len),
        Some(0)
    );

    let (c_comb1, out_comb1, _) = run_tts_cli(&[
        "check",
        "--json",
        tts_bad.to_str().unwrap(),
        tsc_bad.to_str().unwrap(),
    ]);
    let (c_comb2, out_comb2, _) = run_tts_cli(&[
        "check",
        tsc_bad.to_str().unwrap(),
        "--json",
        tts_bad.to_str().unwrap(),
    ]);
    assert_eq!(c_comb1, 1);
    assert_eq!(c_comb2, 1);
    assert_eq!(
        out_comb1, out_comb2,
        "check --json must sort deterministically"
    );
    let j_comb = parse_json(out_comb1.trim()).expect("json");
    let diags = j_comb.get("diagnostics").and_then(JsonVal::as_arr).unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d.get("source").and_then(JsonVal::as_str) == Some("tsc"))
    );
    assert!(diags.iter().any(|d| {
        d.get("source").and_then(JsonVal::as_str) == Some("tts")
            && d.get("code").and_then(JsonVal::as_str) == Some("refused")
    }));

    assert_eq!(run_tts_cli(&["check", "--json"]).0, 2);
    assert_eq!(
        run_tts_cli(&["check", "--unknown", ok_file.to_str().unwrap()]).0,
        2
    );
    assert_eq!(
        run_tts_cli(&[
            "check",
            "--json",
            dir.0.join("missing.ts").to_str().unwrap()
        ])
        .0,
        2
    );

    // 2. `tts prove --sarif=<file>` covering clean, TTS001..TTS005, warning (UNKNOWN), cache & --jobs determinism!
    assert_eq!(
        run_tts_cli(&["prove", "--sarif=", ok_file.to_str().unwrap()]).0,
        2
    );

    // Clean SARIF + cache hit/miss equivalence
    let sarif_miss = dir.0.join("miss.sarif");
    let sarif_hit = dir.0.join("hit.sarif");
    let cache_dir = dir.0.join("prove-cache");
    let cache_arg = format!("--cache={}", cache_dir.display());
    let (pm_code, _, pm_err) = run_tts_cli(&[
        "prove",
        &cache_arg,
        &format!("--sarif={}", sarif_miss.display()),
        ok_file.to_str().unwrap(),
    ]);
    assert_eq!(pm_code, 0, "{pm_err}");
    let (ph_code, ph_out, _) = run_tts_cli(&[
        "prove",
        "--json",
        &cache_arg,
        &format!("--sarif={}", sarif_hit.display()),
        ok_file.to_str().unwrap(),
    ]);
    assert_eq!(ph_code, 0);
    assert_eq!(
        parse_json(ph_out.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(1)
    );
    let miss_bytes = std::fs::read_to_string(&sarif_miss).unwrap();
    let hit_bytes = std::fs::read_to_string(&sarif_hit).unwrap();
    assert_eq!(
        miss_bytes, hit_bytes,
        "SARIF must match across cache miss and hit"
    );

    // Multi-actor manifest exercising TTS001, TTS002, TTS003, TTS004, TTS005, and UNKNOWN across --jobs=1 vs --jobs=4
    dir.write(
        "p_panic.ts",
        r#"
export const start: number = 0;
export function handle(s: number, m: { boom: boolean }): [number, number] {
  if (m.boom) { throw "boom"; }
  return [s + 1, s];
}
"#,
    );
    dir.write(
        "p_ind.ts",
        r#"
export const start: number = 1;
export function invariant(s: number): boolean { return s >= 1; }
export function handle(s: number, m: { delta: number }): [number, number] {
  return [s - m.delta, s];
}
"#,
    );
    dir.write(
        "p_init.ts",
        r#"
export const start: number = -1;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(s: number, _m: { n: number }): [number, number] {
  return [s >= 0 ? s + 1 : 0, s];
}
"#,
    );
    dir.write(
        "p_loop.ts",
        r#"
export const start: number = 0;
export function handle(s: number, m: { xs: number[] }): [number, number] {
  let i = 0;
  /** @invariant i <= 0 */
  while (i < m.xs.length) {
    i += 1;
  }
  return [s, i];
}
"#,
    );
    dir.write(
        "p_taint.ts",
        r#"
type Secret = string & { readonly __label?: "secret" };
export const start: number = 0;
export function handle(s: number, m: { tok: Secret }): [number, { reply: string }] {
  return [s, { reply: m.tok }];
}
"#,
    );
    dir.write(
        "p_unknown.ts",
        r#"
export const start: number = 0;
export function handle(s: number, m: { n: number }): [number, number] {
  let cur = m.n;
  while (cur > 1) {
    cur = Math.floor(cur / 2);
  }
  return [s, cur];
}
"#,
    );
    let manifest = dir.write(
        "manifest.json",
        r#"{
  "processes": [
    { "name": "panic", "program": "p_panic.ts" },
    { "name": "ind", "program": "p_ind.ts" },
    { "name": "init", "program": "p_init.ts" },
    { "name": "loop", "program": "p_loop.ts" },
    { "name": "taint", "program": "p_taint.ts" },
    { "name": "unk", "program": "p_unknown.ts" }
  ],
  "boxes": []
}"#,
    );

    let sarif_j1 = dir.0.join("j1.sarif");
    let sarif_j4 = dir.0.join("j4.sarif");
    let (cj1, _, ej1) = run_tts_cli(&[
        "prove",
        "--unwind=1",
        "--jobs=1",
        &format!("--sarif={}", sarif_j1.display()),
        manifest.to_str().unwrap(),
    ]);
    let (cj4, _, ej4) = run_tts_cli(&[
        "prove",
        "--unwind=1",
        "--jobs=4",
        &format!("--sarif={}", sarif_j4.display()),
        manifest.to_str().unwrap(),
    ]);
    assert_eq!(cj1, 1, "{ej1}");
    assert_eq!(cj4, 1, "{ej4}");

    let s1_raw = std::fs::read_to_string(&sarif_j1).unwrap();
    let s4_raw = std::fs::read_to_string(&sarif_j4).unwrap();
    assert_eq!(
        s1_raw, s4_raw,
        "SARIF must be byte-identical across --jobs=1 and --jobs=4"
    );

    let sarif = parse_json(&s1_raw).expect("valid sarif json");
    assert_eq!(
        sarif.get("version").and_then(JsonVal::as_str),
        Some("2.1.0")
    );
    let runs = sarif.get("runs").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(runs.len(), 1);
    let results = runs[0].get("results").and_then(JsonVal::as_arr).unwrap();
    for expected_rule in ["TTS001", "TTS002", "TTS003", "TTS004", "TTS005"] {
        assert!(
            results
                .iter()
                .any(|r| r.get("ruleId").and_then(JsonVal::as_str) == Some(expected_rule)),
            "missing rule {expected_rule} in SARIF results: {s1_raw}"
        );
    }
    assert!(
        results
            .iter()
            .any(|r| r.get("level").and_then(JsonVal::as_str) == Some("warning")),
        "expected warning level for UNKNOWN unwind obligation: {s1_raw}"
    );
}
