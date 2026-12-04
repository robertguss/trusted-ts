mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use tts::compiler::{compile, compile_file_with_meta};
use tts::engine::interp::{Machine, Step};
use tts::prove::taint::check_standalone_taint;
use tts_kernel::names::Names;
use tts_kernel::region::Region;
use tts_kernel::value::Value;
use tts_kernel::{End, Meter};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-s13-exc-{}-{id}", std::process::id()));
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

#[test]
fn unknown_annotations_catch_param_rules_and_new_error_refusals() {
    // 1. Valid `unknown` in locals, params, return types, aliases, tuples, arrays, Maps, HOFs.
    let valid_unknown = r#"
type AnyVal = unknown;
interface Boxed { readonly item: unknown; readonly list: unknown[] }

function inspect(val: unknown): unknown {
  const pair: [unknown, number] = [val, 1];
  const m = new Map<string, unknown>();
  m.set("k", pair[0]);
  const mapped = [val].map((x: unknown): unknown => x);
  const box: Boxed = { item: mapped[0], list: mapped };
  return box.item;
}

export const start = 0;
export function handle(state: number, msg: string): [number, string] {
  const got: AnyVal = inspect(msg);
  return [state + 1, typeof got === "string" ? got : "other"];
}
"#;
    let mut names = Names::default();
    let prog =
        compile(valid_unknown, &mut names).expect("unknown in local/helper types must compile");
    assert!(prog.verify_stack_safety());

    // 2. Empty try/catch/finally combinations and non-zero operand stack depth verify stack-safe.
    let edge_shapes = r#"
export const start = 0;
export function handle(state: number, msg: number): [number, number] {
  try {} catch {}
  try {} finally {}
  try {} catch {} finally {}
  const sum = 10 + ([1, 2, 3].map((n) => {
    try {
      if (n === 2) throw 20;
      return n;
    } catch (e) {
      return typeof e === "number" ? e : 0;
    } finally {
      const _noop = n + 1;
    }
  })[1] ?? 0);
  return [state + 1, msg + sum];
}
"#;
    let edge_prog = compile(edge_shapes, &mut Names::default()).expect("edge shapes must compile");
    assert!(edge_prog.verify_stack_safety());

    // 3. 24-level nested try/finally compiles in O(N) ops without exponential blowup.
    let mut nested = String::from(
        "export const start = 0;\nexport function handle(s: number, m: number): [number, number] {\n  let x = m;\n",
    );
    for _ in 0..24 {
        nested.push_str("  try { if (x < 0) return [s, -1]; x += 1; } finally { x += 1; }\n");
    }
    nested.push_str("  return [s + 1, x];\n}\n");
    let nested_prog =
        compile(&nested, &mut Names::default()).expect("24-deep try/finally compiles");
    assert!(nested_prog.verify_stack_safety());
    assert!(
        nested_prog.functions[nested_prog.handle as usize]
            .code
            .len()
            < 1500,
        "expected linear O(N) finally lowering, got {} ops",
        nested_prog.functions[nested_prog.handle as usize]
            .code
            .len()
    );

    // 4. Refusals: `unknown` in Msg, `unknown` in Caps, `new Error`, bad catch params, scope leak.
    let refused_cases: &[(&str, &str)] = &[
        (
            "export const start = 0;\nexport function handle(s: number, m: unknown) { return [s, 0]; }",
            "not allowed in a message type",
        ),
        (
            "type U = unknown;\ninterface Msg { x: U }\nexport const start = 0;\nexport function handle(s: number, m: Msg) { return [s, 0]; }",
            "not allowed in a message type",
        ),
        (
            "interface Caps { ask(box: string, fn: string, args: [unknown]): Promise<{ ok: number } | { error: string }>; }\nexport const start = 0;\nexport async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> { return [s, m]; }",
            "unknown is not allowed in Caps",
        ),
        (
            "type U = unknown;\ninterface Caps { ask(box: string, fn: string, args: [number]): Promise<{ ok: U } | { error: string }>; }\nexport const start = 0;\nexport async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> { return [s, m]; }",
            "unknown is not allowed in Caps",
        ),
        (
            "interface Caps { http(req: { origin: string; method: string; path: string; json?: unknown }): Promise<{ ok: string } | { error: string }>; }\nexport const start = 0;\nexport async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> { return [s, m]; }",
            "unknown is not allowed in Caps",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { throw new Error('x'); }",
            "NewExpression",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { try {} catch ({ a }) {} return [s, m]; }",
            "a catch parameter must be a plain identifier",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { try {} catch ([a]) {} return [s, m]; }",
            "a catch parameter must be a plain identifier",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { try {} catch (e: unknown) {} return [s, m]; }",
            "a catch parameter may not have a type annotation",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { try {} catch (undefined) {} return [s, m]; }",
            "may not be named undefined",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { try {} catch (start) {} return [s, m]; }",
            "may not be named start",
        ),
        (
            "function helper() { return 1; }\nexport const start = 0;\nexport function handle(s: number, m: number) { try {} catch (helper) {} return [s, m]; }",
            "may not be named helper",
        ),
        (
            "interface Caps { timer(ms: number): Promise<{ ok: true } | { error: 'cancelled' }>; }\nexport const start = 0;\nexport async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> { try {} catch (caps) {} return [s, m]; }",
            "caps parameter caps may not be shadowed",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { try {} catch (e) { const e = 1; } return [s, m]; }",
            "e is declared twice in one block",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { try { throw 1; } catch (e) {} return [s, e]; }",
            "e is not declared",
        ),
        (
            "interface Caps { timer(ms: number): Promise<{ ok: true } | { error: 'cancelled' }>; }\nexport const start = 0;\nexport async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> { try { const _t = 1 + (await caps.timer(1)).ok; } catch {} return [s, m]; }",
            "await is only allowed as a direct statement",
        ),
        (
            "interface Caps { timer(ms: number): Promise<{ ok: true } | { error: 'cancelled' }>; }\nexport const start = 0;\nexport async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> { try {} catch { const _t = [await caps.timer(1)]; } return [s, m]; }",
            "await is only allowed as a direct statement",
        ),
        (
            "interface Caps { timer(ms: number): Promise<{ ok: true } | { error: 'cancelled' }>; }\nexport const start = 0;\nexport async function handle(s: number, m: number, caps: Caps): Promise<[number, number]> { try {} finally { throw await caps.timer(1); } return [s, m]; }",
            "await is only allowed as a direct statement",
        ),
    ];

    for (src, expected) in refused_cases {
        let err = compile(src, &mut Names::default())
            .err()
            .unwrap_or_else(|| panic!("expected refusal ({expected}) for:\n{src}"));
        assert!(
            err.message.contains(expected),
            "expected '{expected}', got '{}' for:\n{src}",
            err.message
        );
    }
}

#[test]
fn differential_parity_with_node24_and_fuel1_preemption() {
    let dir = TempDir::new();
    let prog_src = r#"
type Cmd =
  | { readonly op: "throw_kinds" }
  | { readonly op: "parse"; readonly raw: string }
  | { readonly op: "unwind"; readonly mode: string }
  | { readonly op: "overrides" }
  | { readonly op: "loops_and_switch" }
  | { readonly op: "hof" }
  | { readonly op: "uncaught_rollback" };

export const start: { count: number; log: string[] } = { count: 0, log: [] };

export function invariant(state: { count: number; log: string[] }): boolean {
  return state.count >= 0;
}

function classify(v: unknown): string {
  if (v === null) return "null";
  if (v === undefined) return "undef";
  if (typeof v === "string") return "str:" + v;
  if (typeof v === "number") return Number.isNaN(v) ? "nan" : "num:" + v;
  if (typeof v === "boolean") return v ? "bool:true" : "bool:false";
  return "obj:" + JSON.stringify(v);
}

function leaf(mode: string, trace: string[]): string {
  try {
    trace.push("leaf_try");
    if (mode === "runtime_null") {
      const bad: { readonly a: number } | null = null;
      return "" + (bad as { readonly a: number }).a;
    }
  } finally {
    trace.push("leaf_fin");
  }
  return "unused";
}

function innerThrow(mode: string, trace: string[]): string {
  try {
    trace.push("inner_try");
    if (mode === "json") {
      JSON.parse("{not_json");
      return "unreachable";
    }
    if (mode === "throw_obj") {
      throw { code: "E_CUSTOM", detail: [1, 2] };
    }
    return "ok:" + mode;
  } finally {
    trace.push("inner_fin");
  }
}

function middleCall(mode: string, trace: string[]): string {
  try {
    trace.push("mid_try");
    return innerThrow(mode, trace);
  } catch (e) {
    trace.push("mid_catch");
    if (mode === "json") {
      return typeof e === "object" && e !== null ? "caught_json_err" : "wrong";
    }
    throw e;
  } finally {
    trace.push("mid_fin");
  }
}

function retOverriddenByReturn(trace: string[]): string {
  try {
    trace.push("t1");
    return "first";
  } finally {
    trace.push("f1");
    return "second";
  }
}

function throwSwallowedByFinallyReturn(trace: string[]): string {
  try {
    trace.push("t2");
    throw "boom_swallowed";
  } finally {
    trace.push("f2");
    return "recovered_in_finally";
  }
}

function retOverriddenByFinallyThrow(trace: string[]): string {
  try {
    try {
      trace.push("t3");
      return "discarded";
    } finally {
      trace.push("f3");
      throw "from_finally";
    }
  } catch (e) {
    return "caught:" + classify(e);
  }
}

function throwReplacedByFinallyThrow(trace: string[]): string {
  try {
    try {
      throw "first_err";
    } finally {
      trace.push("f4");
      throw "second_err";
    }
  } catch (e) {
    return "caught:" + classify(e);
  }
}

function loopAndSwitchFlows(trace: string[]): number {
  let total = 0;
  for (let i = 0; i < 5; i++) {
    try {
      switch (i) {
        case 0:
          total += 1;
          break;
        case 1:
          try {
            total += 10;
            continue;
          } finally {
            trace.push("inner_cont_fin");
          }
        case 3:
          break;
        default:
          total += 100;
          break;
      }
      if (i === 3) {
        break;
      }
    } finally {
      trace.push("iter_" + i);
    }
  }
  const m = new Map<string, number>([["a", 1], ["b", 2], ["c", 3]]);
  for (const [k, v] of m) {
    try {
      if (k === "b") break;
      total += v;
    } finally {
      trace.push("map_" + k);
    }
  }
  return total;
}

export function handle(
  state: { count: number; log: string[] },
  msg: Cmd
): [{ count: number; log: string[] }, string] {
  const _unused = leaf;
  if (msg.op === "throw_kinds") {
    const vals: unknown[] = ["hello", 42, 0, 0 / 0, true, false, null, undefined, { k: 7 }, [8, 9]];
    const out: string[] = [];
    for (const v of vals) {
      try {
        throw v;
      } catch (caught) {
        out.push(classify(caught));
      }
    }
    const m = new Map<string, number>([["x", 5]]);
    try {
      throw m;
    } catch (caughtMap) {
      out.push(typeof caughtMap);
    }
    return [{ count: state.count + 1, log: state.log }, out.join("|")];
  }
  if (msg.op === "parse") {
    try {
      const parsed: unknown = JSON.parse(msg.raw);
      return [{ count: state.count + 1, log: state.log }, "ok:" + JSON.stringify(parsed)];
    } catch (e) {
      const isObj = typeof e === "object" && e !== null;
      return [{ count: state.count + 1, log: state.log }, isObj ? "err_obj" : "bad"];
    }
  }
  if (msg.op === "unwind") {
    const trace: string[] = [];
    let res = "";
    try {
      res = middleCall(msg.mode, trace);
    } catch (e) {
      trace.push("top_catch");
      res = classify(e);
    } finally {
      trace.push("top_fin");
    }
    return [{ count: state.count + 1, log: trace }, res + "::" + trace.join(",")];
  }
  if (msg.op === "overrides") {
    const trace: string[] = [];
    const r1 = retOverriddenByReturn(trace);
    const r2 = throwSwallowedByFinallyReturn(trace);
    const r3 = retOverriddenByFinallyThrow(trace);
    const r4 = throwReplacedByFinallyThrow(trace);
    return [
      { count: state.count + 1, log: trace },
      JSON.stringify({ r1, r2, r3, r4, trace }),
    ];
  }
  if (msg.op === "loops_and_switch") {
    const trace: string[] = [];
    const n = loopAndSwitchFlows(trace);
    return [{ count: state.count + 1, log: trace }, n + "::" + trace.join(",")];
  }
  if (msg.op === "hof") {
    const trace: string[] = [];
    const mapped = [1, 2, 3].map((x) => {
      try {
        if (x === 2) throw "skip2";
        return x * 10;
      } catch (e) {
        return typeof e === "string" ? -2 : -1;
      } finally {
        trace.push("m" + x);
      }
    });
    let escaped = "";
    try {
      const _bad = [1, 2, 3].filter((x) => {
        if (x === 2) throw "abort_filter";
        trace.push("f" + x);
        return true;
      });
    } catch (e) {
      escaped = classify(e);
    } finally {
      trace.push("after_hof");
    }
    return [
      { count: state.count + 1, log: trace },
      JSON.stringify({ mapped, escaped, trace }),
    ];
  }
  // Mutate state in-place, then throw uncaught: state rollback must preserve prior state!
  state.log.push("CORRUPTED");
  state.count = 9999;
  throw "fatal_uncaught";
}
"#;
    // Remove `as` cast in `leaf` so `tts check` accepts strict subset cleanly!
    let clean_src = prog_src.replace("const _unused = leaf;\n", "").replace(
        r#"function leaf(mode: string, trace: string[]): string {
  try {
    trace.push("leaf_try");
    if (mode === "runtime_null") {
      const bad: { readonly a: number } | null = null;
      return "" + (bad as { readonly a: number }).a;
    }
  } finally {
    trace.push("leaf_fin");
  }
  return "unused";
}

"#,
        "",
    );
    let path = dir.write("parity.ts", &clean_src);

    let chk = Command::new(env!("CARGO_BIN_EXE_tts"))
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("tts check");
    assert!(
        chk.status.success(),
        "tts check failed: {}",
        String::from_utf8_lossy(&chk.stderr)
    );

    let reqs = [
        r#"{"id":1,"op":"spawn","kind":"parity","name":"p"}"#,
        r#"{"id":2,"op":"send","to":"p","msg":{"op":"throw_kinds"}}"#,
        r#"{"id":3,"op":"send","to":"p","msg":{"op":"parse","raw":"[1,true,\"ok\"]"}}"#,
        r#"{"id":4,"op":"send","to":"p","msg":{"op":"parse","raw":"{bad"}}"#,
        r#"{"id":5,"op":"send","to":"p","msg":{"op":"unwind","mode":"json"}}"#,
        r#"{"id":6,"op":"send","to":"p","msg":{"op":"unwind","mode":"throw_obj"}}"#,
        r#"{"id":7,"op":"send","to":"p","msg":{"op":"unwind","mode":"normal"}}"#,
        r#"{"id":8,"op":"send","to":"p","msg":{"op":"overrides"}}"#,
        r#"{"id":9,"op":"send","to":"p","msg":{"op":"loops_and_switch"}}"#,
        r#"{"id":10,"op":"send","to":"p","msg":{"op":"hof"}}"#,
        r#"{"id":11,"op":"snapshot","name":"p"}"#,
        r#"{"id":12,"op":"send","to":"p","msg":{"op":"uncaught_rollback"}}"#,
        r#"{"id":13,"op":"snapshot","name":"p"}"#,
    ];

    let tts_default = run_tts_lines(&path, &[], &reqs);
    let tts_fuel1 = run_tts_lines(&path, &["--fuel=1"], &reqs);
    let node_ref = run_node_driver_lines(&path, &reqs);

    assert_eq!(tts_default, node_ref, "tts diverged from Node 24 driver");
    assert_eq!(
        tts_fuel1, tts_default,
        "--fuel=1 diverged from default fuel"
    );
    assert!(tts_default[10].contains(r#""count":9"#));
    assert_eq!(
        tts_default[11],
        r#"{"id":12,"error":"ended","reason":"error"}"#
    );
    assert_eq!(
        tts_default[12],
        r#"{"id":13,"error":"ended","reason":"error"}"#
    );
}

#[test]
fn async_handle_sync_try_catch_finally_executes_across_suspensions() {
    let dir = TempDir::new();
    let src = r#"
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
interface Msg {
  readonly raw: string;
}
export const start: { seen: number; log: string[] } = { seen: 0, log: [] };

export async function handle(
  state: { seen: number; log: string[] },
  msg: Msg,
  caps: Caps
): Promise<[{ seen: number; log: string[] }, string]> {
  const nextLog = [...state.log];
  try {
    if (msg.raw === "early") {
      return [{ seen: state.seen + 1, log: nextLog }, "early_ret"];
    }
  } finally {
    nextLog.push("pre_await_fin");
  }

  const _t = await caps.timer(5);

  try {
    const v: unknown = JSON.parse(msg.raw);
    return [{ seen: state.seen + 1, log: nextLog }, "ok:" + JSON.stringify(v)];
  } catch {
    return [{ seen: state.seen + 1, log: nextLog }, "bad_json"];
  } finally {
    nextLog.push("post_await_fin");
  }
}
"#;
    let path = dir.write("async_try.ts", src);
    let chk = Command::new(env!("CARGO_BIN_EXE_tts"))
        .args(["check", path.to_str().unwrap()])
        .output()
        .expect("tts check async_try.ts");
    assert!(
        chk.status.success(),
        "{}",
        String::from_utf8_lossy(&chk.stderr)
    );

    let replies = run_tts_lines(
        &path,
        &[],
        &[
            r#"{"id":1,"op":"spawn","kind":"async_try","name":"a"}"#,
            r#"{"id":2,"op":"send","to":"a","msg":{"raw":"early"}}"#,
            r#"{"id":3,"op":"send","to":"a","msg":{"raw":"{broken"}}"#,
            r#"{"id":4,"op":"send","to":"a","msg":{"from":"timer","tag":"__k1"}}"#,
            r#"{"id":5,"op":"snapshot","name":"a"}"#,
        ],
    );
    assert_eq!(replies[1], r#"{"id":2,"reply":"early_ret"}"#);
    assert_eq!(
        replies[2],
        r#"{"id":3,"reply":{"timer":{"afterMs":5,"tag":"__k1"}}}"#
    );
    assert_eq!(replies[3], r#"{"id":4,"reply":"bad_json"}"#);
    assert!(replies[4].contains(r#"pre_await_fin"#));
    assert!(replies[4].contains(r#"post_await_fin"#));
}

#[test]
fn non_catchable_memory_stack_unsupported_and_error_object_oom_bypass_handlers() {
    let dir = TempDir::new();
    let src = r#"
function dynNullProp(x) { return x.missing; }
function dynBadMath(x) { return x - 1; }
function inf(n: number): number { return inf(n + 1) + 1; }

type Msg =
  | { readonly op: "oom" }
  | { readonly op: "err_alloc_oom" }
  | { readonly op: "stack" }
  | { readonly op: "unsup_math" }
  | { readonly op: "unsup_oob" };

export const start: string[] = [];

export function handle(state: string[], msg: Msg): [string[], string] {
  try {
    if (msg.op === "oom") {
      let s = "0123456789abcdef";
      for (let i = 0; i < 30; i++) s = s + s;
      return [state, s];
    }
    if (msg.op === "err_alloc_oom") {
      const chunks: string[] = [];
      for (let i = 0; i < 190; i++) {
        chunks.push("0123456789abcdef0123456789abcdef0123456789abcdef");
      }
      return [chunks, "" + dynNullProp(null)];
    }
    if (msg.op === "stack") {
      return [state, "" + inf(0)];
    }
    if (msg.op === "unsup_math") {
      return [state, "" + dynBadMath("str")];
    }
    const xs: number[] = [1, 2];
    xs[10] = 5;
    return [state, "unreachable"];
  } catch {
    return [["CAUGHT"], "CAUGHT"];
  } finally {
    state.push("FINALLY_RAN");
  }
}
"#;
    let path = dir.write("non_catchable.ts", src);
    let replies = run_tts_lines(
        &path,
        &["--cap=32768", "--depth=24"],
        &[
            r#"{"id":1,"op":"spawn","kind":"non_catchable","name":"p1"}"#,
            r#"{"id":2,"op":"send","to":"p1","msg":{"op":"oom"}}"#,
            r#"{"id":3,"op":"spawn","kind":"non_catchable","name":"p2"}"#,
            r#"{"id":4,"op":"send","to":"p2","msg":{"op":"stack"}}"#,
            r#"{"id":5,"op":"spawn","kind":"non_catchable","name":"p3"}"#,
            r#"{"id":6,"op":"send","to":"p3","msg":{"op":"unsup_math"}}"#,
            r#"{"id":7,"op":"spawn","kind":"non_catchable","name":"p4"}"#,
            r#"{"id":8,"op":"send","to":"p4","msg":{"op":"unsup_oob"}}"#,
        ],
    );
    assert_eq!(replies[1], r#"{"id":2,"error":"ended","reason":"memory"}"#);
    assert_eq!(replies[3], r#"{"id":4,"error":"ended","reason":"stack"}"#);
    assert_eq!(
        replies[5],
        r#"{"id":6,"error":"ended","reason":"unsupported"}"#
    );
    assert_eq!(
        replies[7],
        r#"{"id":8,"error":"ended","reason":"unsupported"}"#
    );

    // Also test OOM during `alloc_runtime_error` (`--alloc=16` allows small frame/null fault,
    // while `"runtime error"` string is 13 UTF-16 units = 32 bytes > `--alloc=16` -> `End::Memory`!).
    let err_oom_src = r#"
function triggerNull(x) { return x.a; }
export const start = 0;
export function handle(s: number, m: number): [number, number] {
  try {
    return [s, triggerNull(null)];
  } catch {
    return [s, 99];
  }
}
"#;
    let err_oom_path = dir.write("err_oom.ts", err_oom_src);
    let oom_replies = run_tts_lines(
        &err_oom_path,
        &["--alloc=16"],
        &[
            r#"{"id":1,"op":"spawn","kind":"err_oom","name":"e1"}"#,
            r#"{"id":2,"op":"send","to":"e1","msg":1}"#,
        ],
    );
    assert_eq!(
        oom_replies[1], r#"{"id":2,"error":"ended","reason":"memory"}"#,
        "OOM while allocating runtime Error object must terminate uncaught with memory"
    );
}

#[test]
fn vm_unwind_refunds_memory_identically_to_normal_return_and_preserves_fault_loc() {
    let src = r#"
function level3(shouldThrow: boolean): number {
  const a = 1;
  const b = 2;
  const c = 3;
  const d = 4;
  const e = 5;
  const f = 6;
  const g = 7;
  const h = 8;
  if (shouldThrow) {
    throw a + b + c + d + e + f + g + h;
  }
  return a + b + c + d + e + f + g + h;
}
function level2(shouldThrow: boolean): number {
  const p = 10;
  const q = 20;
  const r = 30;
  const s = 40;
  return level3(shouldThrow) + p + q + r + s;
}
function level1(shouldThrow: boolean): number {
  return level2(shouldThrow);
}
export const start = 0;
export function handle(state: number, shouldThrow: boolean): [number, number] {
  if (shouldThrow) {
    try {
      return [state + 1, level1(true)];
    } catch (caught) {
      return [state + 1, typeof caught === "number" ? caught : -1];
    }
  }
  const normal: unknown = level1(false);
  return [state + 1, typeof normal === "number" ? normal : -1];
}
"#;
    let mut names = Names::default();
    let prog = compile(src, &mut names).expect("compile");
    assert!(prog.verify_stack_safety());

    let run_turns = |flag: bool| -> (usize, usize) {
        let cap = 262_144;
        let region = Region::map(cap, prog.spare(64)).expect("map region");
        let meter = Meter::new(cap, cap);
        let mut machine = Machine::new(region, meter, 64);
        for i in 0..200 {
            machine
                .start(&prog, [Value::number(f64::from(i)), Value::boolean(flag)])
                .expect("start");
            let mut fuel = 100_000;
            match machine.run_with_names(&prog, &names, &mut fuel) {
                Step::Returned(_) => {}
                Step::Paused => panic!("unexpected pause"),
                Step::Ended(end) => panic!("unexpected end: {}", end.as_str()),
            }
        }
        (machine.meter.used(), machine.region.heap_bytes())
    };

    let (used_ret, heap_ret) = run_turns(false);
    let (used_unw, heap_unw) = run_turns(true);
    assert_eq!(
        used_unw, used_ret,
        "meter.used() after 200 multi-frame unwinds must match normal returns byte-for-byte"
    );
    assert_eq!(
        heap_unw, heap_ret,
        "region.heap_bytes() after scalar unwinds must match normal returns byte-for-byte"
    );

    // Also verify uncaught `End::Error` with NO handler allocates 0 extra heap bytes,
    // and uncaught `throw` preserves exact `fault_location`!
    let uncaught_err_src = r#"
function bad(x) { return x.prop; }
export const start = 0;
export function handle(s: number, m: boolean): [number, number] {
  if (m) {
    throw "boom_line_6";
  }
  return [s, bad(null)];
}
"#;
    let mut names2 = Names::default();
    let prog2 = compile(uncaught_err_src, &mut names2).expect("compile");
    let cap = 65_536;

    // Uncaught null property read: zero heap bytes allocated!
    let mut m_null = Machine::new(
        Region::map(cap, prog2.spare(32)).unwrap(),
        Meter::new(cap, cap),
        32,
    );
    m_null
        .start(&prog2, [Value::number(0.0), Value::FALSE])
        .unwrap();
    let mut fuel = 10_000;
    assert!(matches!(
        m_null.run_with_names(&prog2, &names2, &mut fuel),
        Step::Ended(End::Error)
    ));
    assert_eq!(
        m_null.region.heap_bytes(),
        0,
        "uncaught End::Error without handler must allocate zero heap bytes"
    );
    assert_eq!(m_null.fault_location(&prog2), Some(("<input>", 2, 26)));

    // Uncaught `throw` reports line 6!
    let mut m_thr = Machine::new(
        Region::map(cap, prog2.spare(32)).unwrap(),
        Meter::new(cap, cap),
        32,
    );
    m_thr
        .start(&prog2, [Value::number(0.0), Value::TRUE])
        .unwrap();
    let mut fuel2 = 10_000;
    assert!(matches!(
        m_thr.run_with_names(&prog2, &names2, &mut fuel2),
        Step::Ended(End::Error)
    ));
    assert_eq!(m_thr.fault_location(&prog2), Some(("<input>", 6, 5)));
}

#[test]
fn taint_propagates_across_intra_and_interprocedural_throws_and_finally_mutations() {
    let dir = TempDir::new();

    // 1. Direct throw -> catch -> reply: refused!
    let p_direct = dir.write(
        "taint_direct.ts",
        r#"
type Secret = string & { readonly __label?: "secret" };
interface Msg { readonly s: Secret }
export const start = 0;
export function handle(state: number, msg: Msg): [number, string] {
  try {
    throw msg.s;
  } catch (e) {
    return [state + 1, typeof e === "string" ? e : ""];
  }
}
"#,
    );
    let (_, meta_direct) = compile_file_with_meta(&p_direct, &mut Names::default()).unwrap();
    let audit_direct = check_standalone_taint("direct", &meta_direct);
    assert_eq!(audit_direct.violations.len(), 1);
    assert_eq!(audit_direct.violations[0].label, "secret");

    // 2. Cross-function throw (through try/finally without catch) -> outer catch -> reply: refused!
    let p_cross = dir.write(
        "taint_cross.ts",
        r#"
type Secret = string & { readonly __label?: "secret" };
interface Msg { readonly s: Secret }

function deepThrow(x: Secret): string {
  throw { leaked: x };
}

function midPass(x: Secret): string {
  let _count = 0;
  try {
    return deepThrow(x);
  } finally {
    _count += 1;
  }
}

export const start = 0;
export function handle(state: number, msg: Msg): [number, unknown] {
  try {
    return [state + 1, midPass(msg.s)];
  } catch (err) {
    return [state + 1, err];
  }
}
"#,
    );
    let (_, meta_cross) = compile_file_with_meta(&p_cross, &mut Names::default()).unwrap();
    let audit_cross = check_standalone_taint("cross", &meta_cross);
    assert_eq!(audit_cross.violations.len(), 1);
    assert_eq!(audit_cross.violations[0].label, "secret");

    // 3. Sanitizer function that throws tainted input is NOT treated as sanitized on throw path!
    let p_san_throw = dir.write(
        "taint_san_throw.ts",
        r#"
type Secret = string & { readonly __label?: "secret" };
interface Msg { readonly s: Secret }

/** @sanitizer */
function fakeSanitizer(x: Secret): string {
  throw x;
}

export const start = 0;
export function handle(state: number, msg: Msg): [number, string] {
  try {
    return [state + 1, fakeSanitizer(msg.s)];
  } catch (e) {
    return [state + 1, typeof e === "string" ? e : ""];
  }
}
"#,
    );
    let (_, meta_san) = compile_file_with_meta(&p_san_throw, &mut Names::default()).unwrap();
    let audit_san = check_standalone_taint("san", &meta_san);
    assert_eq!(
        audit_san.violations.len(),
        1,
        "thrown value from sanitizer must retain taint label"
    );

    // 4. State object mutated with secret in `finally` after `return [state, "ok"]`: refused!
    let p_fin_state = dir.write(
        "taint_fin_state.ts",
        r#"
type Secret = string & { readonly __label?: "secret" };
interface State { note: string }
interface Msg { readonly s: Secret }
export const start: State = { note: "" };
export function handle(state: State, msg: Msg): [State, string] {
  try {
    return [state, "ok"];
  } finally {
    state.note = msg.s;
  }
}
"#,
    );
    let (_, meta_fin) = compile_file_with_meta(&p_fin_state, &mut Names::default()).unwrap();
    let audit_fin = check_standalone_taint("fin", &meta_fin);
    assert!(
        !audit_fin.violations.is_empty(),
        "mutating state with secret inside finally after return must be flagged"
    );

    // 5. Swallowed tainted exception does NOT false-positive when clean constant is returned!
    let p_safe = dir.write(
        "taint_swallowed_safe.ts",
        r#"
type Secret = string & { readonly __label?: "secret" };
interface Msg { readonly s: Secret }
export const start = 0;
export function handle(state: number, msg: Msg): [number, string] {
  try {
    throw msg.s;
  } catch {
    return [state + 1, "redacted"];
  }
}
"#,
    );
    let (_, meta_safe) = compile_file_with_meta(&p_safe, &mut Names::default()).unwrap();
    let audit_safe = check_standalone_taint("safe", &meta_safe);
    assert!(
        audit_safe.violations.is_empty(),
        "expected 0 taint violations when secret throw is swallowed: {:?}",
        audit_safe.violations
    );
}
