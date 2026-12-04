//! Integration tests for `v0.17.0` PR 17.1 (Slice 17 — Engine Contract v16):
//! `try`/`catch`/`finally` across `await` in `export async function handle`; `Array.prototype.fill`;
//! `Object.assign(target, source)`; `Math.pow(a, b)` & `Math.imul(a, b)`; Node 24 parity
//! (`tts test --compare-node`); Z3 symbolic verification (`VERIFIED` & `FALSIFIED`), crossing taint,
//! and proof cache `tts-prove-cache-v6`.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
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
        let path = std::env::temp_dir().join(format!("tts-s17-{tag}-{}-{id}", std::process::id()));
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
fn async_try_catch_finally_across_await_return_throw_nested_loops_and_preemption() {
    let src = r#"
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
type Msg = {
  readonly mode:
    | "ret_fin"
    | "throw_try"
    | "json_err"
    | "rethrow_catch"
    | "fin_override"
    | "loop_brk_cont"
    | "unsup"
    | "mem"
    | "stk";
};

function recurse(n: number): number {
  if (n <= 0) return 0;
  return 1 + recurse(n - 1);
}

export const start: number = 0;
export function invariant(s: number): boolean {
  return s >= 0;
}

export async function handle(
  state: number,
  msg: Msg,
  caps: Caps,
): Promise<[number, string]> {
  const trace: string[] = [];

  if (msg.mode === "ret_fin" || msg.mode === "throw_try" || msg.mode === "json_err") {
    let local = 10;
    try {
      trace.push("try1");
      const t1 = await caps.timer(1);
      trace.push("ok" in t1 ? "try2" : "try_err");
      if (msg.mode === "throw_try") {
        throw "boom";
      }
      if (msg.mode === "json_err") {
        const _bad: unknown = JSON.parse("{bad-json");
        if (_bad) trace.push("never");
      }
      return [state + local, trace.join(",")];
    } catch (e) {
      trace.push(typeof e === "string" ? "catch:" + e : "catch:err");
      await caps.timer(2);
      trace.push("catch2");
    } finally {
      local = 999;
      trace.push("fin1");
      await caps.timer(3);
      trace.push("fin2");
    }
    return [state + 1, trace.join(",")];
  }

  if (msg.mode === "rethrow_catch") {
    try {
      try {
        await caps.timer(10);
        throw "inner";
      } catch (e) {
        trace.push(typeof e === "string" ? "ic:" + e : "ic:other");
        await caps.timer(11);
        throw "rethrown";
      } finally {
        trace.push("ifin1");
        await caps.timer(12);
        trace.push("ifin2");
      }
    } catch (outer) {
      trace.push(typeof outer === "string" ? "oc:" + outer : "oc:other");
      await caps.timer(13);
    }
    return [state + 2, trace.join(",")];
  }

  if (msg.mode === "fin_override") {
    try {
      await caps.timer(20);
      throw "discarded";
    } finally {
      await caps.timer(21);
      return [state + 5, "from_finally"];
    }
  }

  if (msg.mode === "loop_brk_cont") {
    let i = 0;
    while (i < 4) {
      i += 1;
      try {
        await caps.timer(i);
        if (i === 1) {
          continue;
        }
        if (i === 3) {
          break;
        }
        trace.push(`body${i}`);
      } finally {
        await caps.timer(100 + i);
        trace.push(`fin${i}`);
      }
    }
    return [state + i, trace.join(",")];
  }

  if (msg.mode === "unsup") {
    try {
      await caps.timer(1);
      const xs = [1, 2];
      const bad = JSON.parse('"nan"');
      xs.fill(0, bad);
    } catch {
      return [state, "caught_unsup"];
    } finally {
      await caps.timer(99);
    }
    return [state, "done"];
  }

  if (msg.mode === "mem") {
    try {
      await caps.timer(1);
      const _big = "abcdefgh".repeat(1000);
      return [state, _big];
    } catch {
      return [state, "caught_mem"];
    }
  }

  try {
    await caps.timer(1);
    return [state, `${recurse(50)}`];
  } catch {
    return [state, "caught_stk"];
  }
}
"#;

    // Compile + run under aggressive fuel preemption (--fuel=7) to verify CPS + handler suspension!
    let mut s = Session::of(&["--fuel=7"], src);

    // 1. Return inside try evaluates `[state + local, trace.join(",")]` BEFORE finally mutates `local` / `trace`,
    //    yet still suspends on `await caps.timer(3)` inside `finally`!
    assert_eq!(
        s.send(r#"{"mode":"ret_fin"}"#),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k1"}"#),
        r#""reply":{"timer":{"afterMs":3,"tag":"__k2"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k2"}"#),
        r#""reply":"try1,try2""#
    );
    assert_eq!(
        s.ask(r#"{"id":20,"op":"snapshot","name":"p"}"#),
        r#"{"id":20,"state":10}"#
    );

    assert_eq!(
        s.send(r#"{"mode":"throw_try"}"#),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    s.write(r#"{"id":21,"op":"send","to":"p","msg":{"mode":"json_err"}}"#);
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k1"}"#),
        r#""reply":{"timer":{"afterMs":2,"tag":"__k2"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k2"}"#),
        r#""reply":{"timer":{"afterMs":3,"tag":"__k3"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k3"}"#),
        r#""reply":"try1,try2,catch:boom,catch2,fin1,fin2""#
    );
    assert_eq!(
        s.read(),
        r#"{"id":21,"reply":{"timer":{"afterMs":1,"tag":"__k1"}}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k1"}"#),
        r#""reply":{"timer":{"afterMs":2,"tag":"__k2"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k2"}"#),
        r#""reply":{"timer":{"afterMs":3,"tag":"__k3"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k3"}"#),
        r#""reply":"try1,try2,catch:err,catch2,fin1,fin2""#
    );
    assert_eq!(
        s.ask(r#"{"id":22,"op":"snapshot","name":"p"}"#),
        r#"{"id":22,"state":12}"#
    );

    // 3. Nested try/catch/finally where catch throws after await -> inner finally awaits -> outer catch awaits!
    assert_eq!(
        s.send(r#"{"mode":"rethrow_catch"}"#),
        r#""reply":{"timer":{"afterMs":10,"tag":"__k1"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k1"}"#),
        r#""reply":{"timer":{"afterMs":11,"tag":"__k2"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k2"}"#),
        r#""reply":{"timer":{"afterMs":12,"tag":"__k3"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k3"}"#),
        r#""reply":{"timer":{"afterMs":13,"tag":"__k4"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k4"}"#),
        r#""reply":"ic:inner,ifin1,ifin2,oc:rethrown""#
    );

    // 4. `return` inside `finally` after `await` overrides pending thrown exception!
    assert_eq!(
        s.send(r#"{"mode":"fin_override"}"#),
        r#""reply":{"timer":{"afterMs":20,"tag":"__k1"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k1"}"#),
        r#""reply":{"timer":{"afterMs":21,"tag":"__k2"}}"#
    );
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k2"}"#),
        r#""reply":"from_finally""#
    );

    // 5. `continue` (i=1) and `break` (i=3) inside loop route through `finally` with `await`!
    assert_eq!(
        s.send(r#"{"mode":"loop_brk_cont"}"#),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    for (in_tag, expected_ms, out_tag) in [
        ("__k1", 101, "__k2"),
        ("__k2", 2, "__k3"),
        ("__k3", 102, "__k4"),
        ("__k4", 3, "__k5"),
        ("__k5", 103, "__k6"),
    ] {
        assert_eq!(
            s.send(&format!(r#"{{"from":"timer","tag":"{in_tag}"}}"#)),
            format!(r#""reply":{{"timer":{{"afterMs":{expected_ms},"tag":"{out_tag}"}}}}"#)
        );
    }
    assert_eq!(
        s.send(r#"{"from":"timer","tag":"__k6"}"#),
        r#""reply":"fin1,body2,fin2,fin3""#
    );

    // 6. Non-catchable faults (`unsupported`, `memory`, `stack`) after `await` inside `try` MUST NOT be caught!
    {
        let mut su = Session::of(&[], src);
        assert_eq!(
            su.send(r#"{"mode":"unsup"}"#),
            r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
        );
        let ended = su.send(r#"{"from":"timer","tag":"__k1"}"#);
        assert!(
            ended.contains(r#""error":"ended""#) && ended.contains(r#""reason":"unsupported""#),
            "got: {ended}"
        );
    }
    {
        let mut sm = Session::of(&["--alloc=128"], src);
        assert_eq!(
            sm.send(r#"{"mode":"mem"}"#),
            r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
        );
        let ended = sm.send(r#"{"from":"timer","tag":"__k1"}"#);
        assert!(
            ended.contains(r#""error":"ended""#) && ended.contains(r#""reason":"memory""#),
            "got: {ended}"
        );
    }
    {
        let mut ss = Session::of(&["--depth=10"], src);
        assert_eq!(
            ss.send(r#"{"mode":"stk"}"#),
            r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
        );
        let ended = ss.send(r#"{"from":"timer","tag":"__k1"}"#);
        assert!(
            ended.contains(r#""error":"ended""#) && ended.contains(r#""reason":"stack""#),
            "got: {ended}"
        );
    }

    // `tts sim` preemption equivalence across 20 seeds on an async try/catch/finally actor!
    let dir = TempDir::new("sim_async_try");
    let actor = dir.0.join("sim_try.ts");
    fs::write(
        &actor,
        r#"
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
type Msg = { readonly n: number };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(state: number, msg: Msg, caps: Caps): Promise<[number, number]> {
  let delta = 1;
  try {
    await caps.timer(1);
    if (msg.n < 0) {
      throw "neg";
    }
    return [state + delta, msg.n];
  } catch {
    await caps.timer(2);
    delta = 2;
  } finally {
    await caps.timer(3);
  }
  return [state + delta, 0];
}
"#,
    )
    .unwrap();
    let (sc, sout, serr) = run_tts(&[
        "sim",
        "--seeds=1..20",
        "--steps=10",
        actor.to_str().unwrap(),
    ]);
    assert_eq!(sc, 0, "tts sim failed: {sout} / {serr}");
}

#[test]
fn arr_fill_object_assign_math_pow_and_math_imul_semantics_refusals_and_node24_parity() {
    // 1. Compiler refusals: arity, method-only `.fill`, object key `fill`, shadowing, and `@invariant` purity.
    for (bad_src, expected) in [
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { const a = [1]; a.fill(); return [s, a.length]; }",
            "fill takes between 1 and 3 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { const a = [1]; a.fill(1, 0, 1, 2); return [s, a.length]; }",
            "fill takes between 1 and 3 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { const a = [1]; const f = a.fill; return [s, f]; }",
            "fill may appear only as a method call",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { const o = { fill: 1 }; return [s, o.fill]; }",
            "the property name fill is not allowed",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { Object.assign({}); return [s, 0]; }",
            "Object.assign takes between 2 and 2 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { Object.assign({}, {}, {}); return [s, 0]; }",
            "Object.assign takes between 2 and 2 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, Object: number) { Object.assign({}, {}); return [s, Object]; }",
            "built-in method may be called",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, Math.pow(2)]; }",
            "Math.pow takes between 2 and 2 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, Math.imul(2, 3, 4)]; }",
            "Math.imul takes between 2 and 2 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, Math: number) { return [s, Math.imul(2, 3)]; }",
            "built-in method may be called",
        ),
    ] {
        let err = compile_err(bad_src);
        assert!(
            err.contains(expected),
            "expected '{expected}', got '{err}' for:\n{bad_src}"
        );
    }

    // `@invariant` purity refuses side-effecting `a.fill` and `Object.assign` during `tts prove` compilation.
    let inv_dir = TempDir::new("inv_purity");
    for (name, inv_expr) in [
        ("bad_inv_fill.ts", "xs.fill(0).length >= 0"),
        ("bad_inv_assign.ts", "Object.assign(box, {}).a >= 0"),
    ] {
        let p = inv_dir.0.join(name);
        fs::write(
            &p,
            format!(
                "export const start = 0;\nexport function handle(s: number, m: number): [number, number] {{\n  const xs = [1, 2];\n  const box = {{ a: xs.length }};\n  let i = 0;\n  /** @invariant {inv_expr} */\n  while (i < m) {{ i += 1; }}\n  return [s + box.a, i];\n}}\n"
            ),
        )
        .unwrap();
        let (ic, iout, ierr) = run_tts(&["prove", p.to_str().unwrap()]);
        assert_ne!(ic, 0, "expected @invariant refusal for {name}: {iout}");
        assert!(
            ierr.contains("@invariant expression must be side-effect-free")
                || iout.contains("@invariant expression must be side-effect-free"),
            "got: {iout} / {ierr}"
        );
    }

    // 2. Runtime fault classification: catchable `error` vs non-catchable `unsupported`.
    let fault_src = r#"
type Msg =
  | { readonly op: "catchable" }
  | { readonly op: "fill_bad_start" }
  | { readonly op: "fill_bad_end" }
  | { readonly op: "assign_prim_target" }
  | { readonly op: "assign_arr_target" }
  | { readonly op: "assign_prim_src" }
  | { readonly op: "assign_arr_src" }
  | { readonly op: "pow_non_num" }
  | { readonly op: "imul_non_num" };

export const start: number = 0;
export function handle(state: number, msg: Msg) {
  if (msg.op === "catchable") {
    let caught = 0;
    try {
      const notArr = JSON.parse('"hello"');
      notArr.fill(1);
    } catch {
      caught += 1;
    }
    try {
      const nullTarget = JSON.parse("null");
      Object.assign(nullTarget, null);
    } catch {
      caught += 10;
    }
    try {
      const undefTarget = ([][0]);
      Object.assign(undefTarget, { a: 1 });
    } catch {
      caught += 100;
    }
    return [state + 1, `${caught}`];
  }
  if (msg.op === "fill_bad_start") {
    const empty: number[] = [];
    empty.fill(1, JSON.parse('"0"'));
    return [state, "unreachable"];
  }
  if (msg.op === "fill_bad_end") {
    const xs = [1, 2];
    xs.fill(1, 0, JSON.parse("false"));
    return [state, "unreachable"];
  }
  if (msg.op === "assign_prim_target") {
    Object.assign(JSON.parse("42"), { a: 1 });
    return [state, "unreachable"];
  }
  if (msg.op === "assign_arr_target") {
    Object.assign(JSON.parse("[1,2]"), { a: 1 });
    return [state, "unreachable"];
  }
  if (msg.op === "assign_prim_src") {
    Object.assign({}, JSON.parse('"abc"'));
    return [state, "unreachable"];
  }
  if (msg.op === "assign_arr_src") {
    Object.assign({}, JSON.parse("[1,2]"));
    return [state, "unreachable"];
  }
  if (msg.op === "pow_non_num") {
    return [state, `${Math.pow(JSON.parse('"2"'), 3)}`];
  }
  return [state, `${Math.imul(1, JSON.parse("null"))}`];
}
"#;
    let mut sf = Session::of(&[], fault_src);
    assert_eq!(sf.send(r#"{"op":"catchable"}"#), r#""reply":"111""#);

    for unsup_op in [
        "fill_bad_start",
        "fill_bad_end",
        "assign_prim_target",
        "assign_arr_target",
        "assign_prim_src",
        "assign_arr_src",
        "pow_non_num",
        "imul_non_num",
    ] {
        let mut su = Session::of(&[], fault_src);
        let rep = su.send(&format!(r#"{{"op":"{unsup_op}"}}"#));
        assert!(
            rep.contains(r#""error":"ended""#) && rep.contains(r#""reason":"unsupported""#),
            "{unsup_op} expected unsupported fault, got: {rep}"
        );
    }

    // 3. `tts test --compare-node` differential suite against Node 24 across all edge cases!
    let dir = TempDir::new("node_parity_s17");
    let suite = dir.0.join("v16.test.ts");
    fs::write(
        &suite,
        r#"
export function test_array_fill_clamping_identity_and_edge_bounds(): boolean {
  const a: [number, number, number, number] = [1, 2, 3, 4];
  const alias = a;
  const r = a.fill(9);
  if (r !== a || alias[0] !== 9 || JSON.stringify(a) !== "[9,9,9,9]") return false;

  const b = [10, 20, 30, 40, 50];
  b.fill(7, 1, 4);
  if (JSON.stringify(b) !== "[10,7,7,7,50]") return false;

  const c = [1, 2, 3, 4];
  c.fill(5, -3, -1);
  if (JSON.stringify(c) !== "[1,5,5,4]") return false;

  const d = [1, 2, 3];
  d.fill(8, undefined, undefined);
  if (JSON.stringify(d) !== "[8,8,8]") return false;

  const e = [1, 2, 3, 4];
  e.fill(6, 0 / 0, 2.9);
  if (JSON.stringify(e) !== "[6,6,3,4]") return false;

  const f = [1, 2, 3];
  f.fill(9, -100, 100);
  if (JSON.stringify(f) !== "[9,9,9]") return false;

  const g = [1, 2, 3];
  g.fill(9, 2, 1);
  g.fill(9, 1 / 0, 2);
  g.fill(9, 0, -1 / 0);
  if (JSON.stringify(g) !== "[1,2,3]") return false;

  const empty: number[] = [];
  if (empty.fill(1) !== empty || empty.length !== 0) return false;

  const maybe: number[] | null = null;
  if (maybe?.fill(1) !== undefined) return false;

  return true;
}

export function test_object_assign_order_identity_chunks_and_nullish_source(): boolean {
  const target: { a: number; b: number; c?: number; d?: number } = { a: 1, b: 2 };
  const alias = target;
  const ret = Object.assign(target, { b: 20, c: 30 });
  if (ret !== target || alias !== target) return false;
  if (JSON.stringify(target) !== '{"a":1,"b":20,"c":30}') return false;

  if (Object.assign(target, null) !== target) return false;
  if (Object.assign(target, undefined) !== target) return false;

  // Dynamic JSON.parse integer-index + string keys preserve §3.1 key order AND target identity!
  const dynTarget = {};
  const dynAlias = dynTarget;
  const parsed1 = JSON.parse('{"b":1,"10":"ten","2":"two"}');
  const parsed2 = JSON.parse('{"a":2,"1":"one","b":99,"c":3,"d":4,"e":5,"f":6}');
  const r1 = Object.assign(dynTarget, parsed1);
  const r2 = Object.assign(dynTarget, parsed2);
  if (r1 !== dynTarget || r2 !== dynAlias) return false;
  if (JSON.stringify(Object.keys(dynAlias)) !== '["1","2","10","b","a","c","d","e","f"]') {
    return false;
  }
  if (JSON.stringify(dynAlias) !== '{"1":"one","2":"two","10":"ten","b":99,"a":2,"c":3,"d":4,"e":5,"f":6}') {
    return false;
  }

  return true;
}

export function test_math_pow_and_math_imul_ecma262_corners(): boolean {
  if (Math.pow(2, 10) !== 1024) return false;
  if (!Number.isNaN(Math.pow(1, 1 / 0))) return false;
  if (!Number.isNaN(Math.pow(1, -1 / 0))) return false;
  if (!Number.isNaN(Math.pow(-1, 1 / 0))) return false;
  if (!Number.isNaN(Math.pow(-1, -1 / 0))) return false;
  if (Math.pow(0 / 0, 0) !== 1 || Math.pow(0 / 0, -0) !== 1) return false;
  if (1 / Math.pow(-0, 3) !== -1 / 0 || 1 / Math.pow(-0, 2) !== 1 / 0) return false;
  if (!Number.isNaN(Math.pow(-4, 0.5))) return false;

  if (Math.imul(2, 4) !== 8) return false;
  if (Math.imul(-1, 8) !== -8) return false;
  if (Math.imul(-2, -2) !== 4) return false;
  if (Math.imul(4294967295, 5) !== -5) return false;
  if (Math.imul(4294967294, 5) !== -10) return false;
  if (Math.imul(65536, 65536) !== 0) return false;
  if (Math.imul(2147483647, 2) !== -2) return false;
  if (1 / Math.imul(-5, 0) !== 1 / 0) return false;
  if (Math.imul(0 / 0, 7) !== 0) return false;
  if (Math.imul(1 / 0, 7) !== 0 || Math.imul(-1 / 0, 7) !== 0) return false;
  if (Math.imul(3.9, 2.9) !== 6) return false;

  return true;
}

export function test_null_target_assign_throws_error(): void {
  Object.assign(JSON.parse("null"), {});
}
"#,
    )
    .unwrap();

    // First 3 tests pass in both `tts` and Node 24; 4th throws Error identically in both!
    let (tc, tout, terr) = run_tts(&[
        "test",
        "--no-typecheck",
        "--compare-node",
        "--filter=test_array_fill",
        suite.to_str().unwrap(),
    ]);
    assert_eq!(tc, 0, "fill parity failed: {tout} / {terr}");
    let (tc2, tout2, terr2) = run_tts(&[
        "test",
        "--no-typecheck",
        "--compare-node",
        "--filter=test_object_assign",
        suite.to_str().unwrap(),
    ]);
    assert_eq!(tc2, 0, "assign parity failed: {tout2} / {terr2}");
    let (tc3, tout3, terr3) = run_tts(&[
        "test",
        "--no-typecheck",
        "--compare-node",
        "--filter=test_math_pow",
        suite.to_str().unwrap(),
    ]);
    assert_eq!(tc3, 0, "math parity failed: {tout3} / {terr3}");
    let (tc4, tout4, _) = run_tts(&[
        "test",
        "--no-typecheck",
        "--compare-node",
        "--json",
        "--filter=test_null_target",
        suite.to_str().unwrap(),
    ]);
    assert_eq!(tc4, 1);
    assert!(
        !tout4.contains("parity mismatch"),
        "expected matching throw:error in Node 24, got: {tout4}"
    );
}

#[test]
fn z3_prove_taint_and_cache_v6_for_async_try_fill_assign_pow_and_imul() {
    let dir = TempDir::new("prove_s17");
    let cache_dir = dir.0.join("cache");
    let cache_arg = format!("--cache={}", cache_dir.display());

    // 1. VERIFIED async try/catch/finally + a.fill + Object.assign + Math.pow + Math.imul + cache v6
    let good = dir.0.join("good_v16.ts");
    fs::write(
        &good,
        r#"
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
interface Msg {
  readonly nums: number[];
  readonly lhs: number;
  readonly rhs: number;
  readonly fail: boolean;
}
export const start: number = 0;
export function invariant(s: number): boolean {
  return s >= 0;
}
export async function handle(
  state: number,
  msg: Msg,
  caps: Caps,
): Promise<[number, number]> {
  const copy = [...msg.nums];
  copy.fill(7);
  const head = copy.length > 0 ? (copy[0] ?? 0) : 0;
  const box: { a: number; b?: number } = { a: head };
  Object.assign(box, { b: Math.pow(2, 3) });
  const prod = Math.imul(msg.lhs, msg.rhs);
  const bonus = prod >= 0 ? 1 : 0;
  try {
    await caps.timer(1);
    if (msg.fail) {
      throw "err";
    }
    return [state + box.a + bonus, box.b ?? 0];
  } catch {
    await caps.timer(2);
    return [state + 1, 0];
  } finally {
    await caps.timer(3);
  }
}
"#,
    )
    .unwrap();

    let (c1, out1, err1) = run_tts(&["prove", "--json", &cache_arg, good.to_str().unwrap()]);
    assert_eq!(c1, 0, "prove good_v16 failed: {out1} / {err1}");
    let j1 = parse_json(out1.trim()).unwrap();
    assert_eq!(j1.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(j1.get("cached").and_then(JsonVal::as_u64), Some(0));

    let (c2, out2, err2) = run_tts(&["prove", "--json", &cache_arg, good.to_str().unwrap()]);
    assert_eq!(c2, 0, "warm prove good_v16 failed: {out2} / {err2}");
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
        cache_raw.contains(r#""format":"tts-prove-cache-v12""#),
        "{cache_raw}"
    );

    // 2. FALSIFIED async try/catch/finally: catch branch violates invariant after await!
    let bad_async = dir.0.join("bad_async_try.ts");
    fs::write(
        &bad_async,
        r#"
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
interface Msg { readonly boom: boolean }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(state: number, msg: Msg, caps: Caps): Promise<[number, number]> {
  try {
    await caps.timer(1);
    if (msg.boom) {
      throw "fail";
    }
    return [state + 1, 1];
  } catch {
    await caps.timer(2);
    return [-1, 0];
  }
}
"#,
    )
    .unwrap();
    let (ba_c, ba_out, _) = run_tts(&["prove", "--json", bad_async.to_str().unwrap()]);
    assert_eq!(ba_c, 1, "expected FALSIFIED on bad_async_try: {ba_out}");
    assert!(ba_out.contains("FALSIFIED"), "got: {ba_out}");

    // 3. FALSIFIED `a.fill(-1)` violating invariant when `msg.xs` is non-empty!
    let bad_fill = dir.0.join("bad_fill.ts");
    fs::write(
        &bad_fill,
        r#"
interface Msg { readonly xs: number[] }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, number] {
  const copy = [...msg.xs];
  copy.fill(-1);
  const next = copy.length > 0 ? (copy[0] ?? 0) : state;
  return [next, copy.length];
}
"#,
    )
    .unwrap();
    let (bf_c, bf_out, bf_err) = run_tts(&["prove", bad_fill.to_str().unwrap()]);
    assert_eq!(
        bf_c, 1,
        "expected FALSIFIED on bad_fill: {bf_out} / {bf_err}"
    );
    assert!(
        bf_err.contains("FALSIFIED") && bf_err.contains("vm confirm:"),
        "expected VM-confirmed counterexample, got: {bf_out} / {bf_err}"
    );

    // 4. Crossing taint across `await` + `throw`/`catch`, `a.fill`, and `Object.assign` (tested individually)!
    for (name, body) in [
        (
            "taint_throw.ts",
            r#"
type Secret = string & { readonly __label?: "pii" };
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
export const start: number = 0;
export async function handle(state: number, msg: { readonly secret: Secret }, caps: Caps): Promise<[number, string]> {
  try {
    await caps.timer(1);
    throw msg.secret;
  } catch (e) {
    await caps.timer(2);
    return [state + 1, typeof e === "string" ? e : ""];
  }
}
"#,
        ),
        (
            "taint_fill.ts",
            r#"
type Secret = string & { readonly __label?: "pii" };
export const start: number = 0;
export function handle(state: number, msg: { readonly secret: Secret }): [number, string] {
  const arr: string[] = ["safe"];
  arr.fill(msg.secret);
  return [state + 1, arr[0] ?? ""];
}
"#,
        ),
        (
            "taint_assign.ts",
            r#"
type Secret = string & { readonly __label?: "pii" };
export const start: number = 0;
export function handle(state: number, msg: { readonly secret: Secret }): [number, string] {
  const obj: { out: string } = { out: "safe" };
  Object.assign(obj, { out: msg.secret });
  return [state + 1, obj.out];
}
"#,
        ),
    ] {
        let p = dir.0.join(name);
        fs::write(&p, body).unwrap();
        let (tb_c, tb_out, tb_err) = run_tts(&["prove", p.to_str().unwrap()]);
        assert_eq!(
            tb_c, 1,
            "expected taint violation on {name}: {tb_out} / {tb_err}"
        );
        assert!(
            tb_err.contains("TAINT VIOLATION") && tb_err.contains("pii"),
            "expected pii TAINT VIOLATION on {name}, got: {tb_out} / {tb_err}"
        );
    }

    // Sanitized version passes taint & Z3 verification!
    let taint_ok = dir.0.join("taint_ok.ts");
    fs::write(
        &taint_ok,
        r#"
type Secret = string & { readonly __label?: "pii" };
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
/** @sanitizer */
function redact(_s: Secret): string {
  return "[redacted]";
}
interface Msg { readonly secret: Secret }
export const start: number = 0;
export async function handle(state: number, msg: Msg, caps: Caps): Promise<[number, string]> {
  const safe = redact(msg.secret);
  const arr: string[] = ["init"];
  arr.fill(safe);
  const obj: { out: string } = { out: "" };
  Object.assign(obj, { out: arr[0] ?? "" });
  try {
    await caps.timer(1);
    throw obj.out;
  } catch (e) {
    await caps.timer(2);
    return [state + 1, typeof e === "string" ? e : "ok"];
  }
}
"#,
    )
    .unwrap();
    let (to_c, to_out, to_err) = run_tts(&["prove", "--json", taint_ok.to_str().unwrap()]);
    assert_eq!(
        to_c, 0,
        "expected sanitized taint_ok to pass: {to_out} / {to_err}"
    );
}
