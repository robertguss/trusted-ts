//! Integration tests for `v0.18.0` PR 18.1 (Slice 18 — Engine Contract v17):
//! `do … while` (sync & async CPS `await`, `break`, `continue`, `try`/`finally`, `@invariant`),
//! hex/binary/octal & `_` numeric literals (and refusal of legacy octal `010` & `BigInt` `1n`),
//! compile-time `Math.*` & `Number.*` constants, `Object.is`, `s.codePointAt`,
//! `String.fromCodePoint`, `Math.clz32`, Node 24 parity (`--compare-node` & `node-driver.mjs`),
//! `tts sim`, Z3 symbolic verification (`VERIFIED` & `FALSIFIED`), taint, and `tts-prove-cache-v7`.

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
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
        let path = std::env::temp_dir().join(format!("tts-s18-{tag}-{}-{id}", std::process::id()));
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
fn dowhile_sync_async_cps_try_finally_and_sim() {
    // 1. Sync `do..while`: 1-shot false condition, `continue` -> re-tests guard, `break`, nested `try`/`finally`.
    let sync_src = r#"
type Msg = { readonly mode: "oneshot" | "cont_false" | "try_fin"; readonly limit: number };
export const start: number = 0;

export function handle(state: number, msg: Msg): [number, string] {
  const trace: string[] = [];
  if (msg.mode === "oneshot") {
    let runs = 0;
    do {
      runs += 1;
    } while (false);
    return [state + runs, `runs=${runs}`];
  }
  if (msg.mode === "cont_false") {
    let n = 0;
    do {
      n += 1;
      trace.push(`b${n}`);
      if (n === 1) {
        continue;
      }
      trace.push("unreachable");
    } while (n < msg.limit);
    return [state + n, trace.join(",")];
  }
  let i = 0;
  do {
    i += 1;
    try {
      trace.push(`t${i}`);
      if (i === 2) {
        continue;
      }
      if (i === 4) {
        break;
      }
      trace.push(`ok${i}`);
    } finally {
      trace.push(`f${i}`);
    }
  } while (i < msg.limit);
  return [state + i, trace.join(",")];
}
"#;
    let mut s = Session::of(&[], sync_src);
    assert_eq!(
        s.send(r#"{"mode":"oneshot","limit":0}"#),
        r#""reply":"runs=1""#
    );
    // When limit=0, `continue` on iteration 1 still evaluates `while (n < 0)` -> false and exits!
    assert_eq!(
        s.send(r#"{"mode":"cont_false","limit":0}"#),
        r#""reply":"b1""#
    );
    assert_eq!(
        s.send(r#"{"mode":"try_fin","limit":10}"#),
        r#""reply":"t1,ok1,f1,t2,f2,t3,ok3,f3,t4,f4""#
    );

    // 2. Async `export async function handle` with `await` inside `do..while` + `continue` + `break` + `try`/`finally`.
    let dir = TempDir::new("async_dowhile");
    let async_actor = dir.0.join("async_do.ts");
    fs::write(
        &async_actor,
        r#"
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
interface Msg { readonly steps: number }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }

export async function handle(state: number, msg: Msg, caps: Caps): Promise<[number, string]> {
  const log: string[] = [];
  let i = 0;
  let acc = 0;
  do {
    i += 1;
    try {
      if (i === 2) {
        log.push("skip2");
        continue;
      }
      const res = await caps.timer(i);
      log.push("error" in res ? "err" : `w${i}`);
      acc += i;
      if (i >= 4) {
        log.push("brk4");
        break;
      }
    } finally {
      log.push(`fin${i}`);
    }
  } while (i < msg.steps);
  return [state + acc, `${acc}:${log.join(",")}`];
}
"#,
    )
    .unwrap();

    let (chk_c, _, chk_err) = run_tts(&["check", async_actor.to_str().unwrap()]);
    assert_eq!(chk_c, 0, "tts check async_do.ts failed: {chk_err}");

    let mut sa = Session::of(&[], &fs::read_to_string(&async_actor).unwrap());
    // steps=0 -> executes 1 iteration (i=1), suspends on timer(1), resumes, checks 1 < 0 -> exits!
    assert_eq!(
        sa.send(r#"{"steps":0}"#),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    assert_eq!(
        sa.send(r#"{"from":"timer","tag":"__k1"}"#),
        r#""reply":"1:w1,fin1""#
    );
    // steps=6 -> i=1 (timer), i=2 (continue via finally), i=3 (timer), i=4 (timer + break via finally) -> acc=8!
    assert_eq!(
        sa.send(r#"{"steps":6}"#),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    assert_eq!(
        sa.send(r#"{"from":"timer","tag":"__k1"}"#),
        r#""reply":{"timer":{"afterMs":3,"tag":"__k2"}}"#
    );
    assert_eq!(
        sa.send(r#"{"from":"timer","tag":"__k2"}"#),
        r#""reply":{"timer":{"afterMs":4,"tag":"__k3"}}"#
    );
    assert_eq!(
        sa.send(r#"{"from":"timer","tag":"__k3"}"#),
        r#""reply":"8:w1,fin1,skip2,fin2,w3,fin3,w4,brk4,fin4""#
    );

    // `await` inside `do {} while (await ...)` condition is refused.
    let bad_cond_await = r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: "cancelled" }>; }
export const start = 0;
export async function handle(s: number, _m: number, caps: Caps): Promise<[number, number]> {
  do { s += 1; } while (await caps.timer(1));
  return [s, s];
}
"#;
    assert!(compile_err(bad_cond_await).contains("await is only allowed"));

    // 3. `tts sim` exercises `do..while` + Contract v17 literals/constants/builtins cleanly.
    let sim_actor = dir.0.join("sim_s18.ts");
    fs::write(
        &sim_actor,
        r#"
const MASK = 0x0F_0F;
interface Msg { readonly delta: number; readonly text: string }
export const start: number = 0o0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, number] {
  let step = 0;
  do {
    step += 1;
  } while (step < 2);
  const cp = msg.text.codePointAt(0) ?? 0x41;
  const clz = Math.clz32(msg.delta & MASK);
  const bonus = Object.is(Number.NaN, Number.NaN) && Math.PI > 3 ? 1 : 0;
  return [state + step + bonus + (cp >= 0 ? 0 : 1) + (clz >= 0 ? 0 : 1), clz];
}
"#,
    )
    .unwrap();
    let (sim_c, sim_out, sim_err) = run_tts(&[
        "sim",
        "--seeds=1..4",
        "--steps=12",
        sim_actor.to_str().unwrap(),
    ]);
    assert_eq!(sim_c, 0, "tts sim failed: {sim_out} / {sim_err}");
}

#[test]
fn numeric_literals_constants_and_v17_builtins_refusals_faults_and_node24_parity() {
    // 1. Multi-module top-level `const`, `start`, literal types, and expressions with 0x/0b/0o/`_`!
    let dir = TempDir::new("literals_v17");
    let lib_file = dir.0.join("consts.ts");
    fs::write(
        &lib_file,
        r#"
export const HEX_HI = 0xFF_00;
export const NEG_HEX = -0x10;
export const BIN_MASK = 0b1010_0101;
export const OCT_PERM = 0o755;
export const SEP_DEC = 1_000_000;
export const SEP_FLOAT = 1_234.5_6e2;
export type Code = 0x10 | 0b10 | 0o77 | -0x01 | 1_000;
"#,
    )
    .unwrap();

    let actor_file = dir.0.join("lit_actor.ts");
    fs::write(
        &actor_file,
        r#"
import { HEX_HI, NEG_HEX, BIN_MASK, OCT_PERM, SEP_DEC, SEP_FLOAT, type Code } from "./consts.ts";

interface Msg { readonly code: Code }
export const start: { readonly init: number; readonly neg: number } = {
  init: 0x10_00,
  neg: -0o10,
};

export function handle(
  state: { readonly init: number; readonly neg: number },
  msg: Msg,
): [{ readonly init: number; readonly neg: number }, string] {
  return [
    state,
    JSON.stringify([
      state.init,
      state.neg,
      HEX_HI,
      NEG_HEX,
      BIN_MASK,
      OCT_PERM,
      SEP_DEC,
      SEP_FLOAT,
      msg.code,
      0XAB_CD,
      0B1100,
      0O17,
    ]),
  ];
}
"#,
    )
    .unwrap();

    let (chk_c, chk_out, chk_err) = run_tts(&["check", actor_file.to_str().unwrap()]);
    assert_eq!(
        chk_c, 0,
        "tts check lit_actor.ts failed: {chk_out} / {chk_err}"
    );

    let run_seq = |prog: &str, args: &[&str], reqs: &[&str]| -> Vec<String> {
        let mut child = Command::new(prog)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut replies = Vec::with_capacity(reqs.len());
        for req in reqs {
            writeln!(stdin, "{req}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            let n = stdout.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF from {prog}");
            replies.push(line.trim_end_matches('\n').to_string());
        }
        drop(stdin);
        let status = child.wait().unwrap();
        assert!(status.success(), "{prog} exited with {status}");
        replies
    };

    let lit_reqs = [
        r#"{"id":1,"op":"spawn","kind":"lit_actor","name":"a"}"#,
        r#"{"id":2,"op":"send","to":"a","msg":{"code":16}}"#,
        r#"{"id":3,"op":"send","to":"a","msg":{"code":2}}"#,
        r#"{"id":4,"op":"send","to":"a","msg":{"code":63}}"#,
        r#"{"id":5,"op":"send","to":"a","msg":{"code":-1}}"#,
        r#"{"id":6,"op":"send","to":"a","msg":{"code":1000}}"#,
        r#"{"id":7,"op":"send","to":"a","msg":{"code":999}}"#,
    ];
    let lit_replies = run_seq(
        tts_bin().to_str().unwrap(),
        &["run", actor_file.to_str().unwrap()],
        &lit_reqs,
    );
    assert_eq!(lit_replies[0], r#"{"id":1,"ok":true}"#);
    assert_eq!(
        lit_replies[1],
        r#"{"id":2,"reply":"[4096,-8,65280,-16,165,493,1000000,123456,16,43981,12,15]"}"#
    );
    assert!(lit_replies[2].contains(",2,43981,12,15]"));
    assert!(lit_replies[3].contains(",63,43981,12,15]"));
    assert!(lit_replies[4].contains(",-1,43981,12,15]"));
    assert!(lit_replies[5].contains(",1000,43981,12,15]"));
    assert_eq!(
        lit_replies[6],
        r#"{"id":7,"error":"bad_message","at":["code"]}"#
    );

    // Byte-for-byte line-driver parity (`tts run` vs `node contract/node-driver.mjs`) across Contract v17!
    let driver_actor = dir.0.join("driver_v17.ts");
    fs::write(
        &driver_actor,
        r#"
import { HEX_HI, NEG_HEX, BIN_MASK, OCT_PERM, SEP_DEC, SEP_FLOAT } from "./consts.ts";

interface Msg { readonly sample: string; readonly n: number }
export const start: number = 0x10_00;

export function handle(state: number, msg: Msg): [number, string] {
  let k = 0;
  let acc = 0;
  do {
    k += 1;
    if (k === 2) continue;
    acc += k;
  } while (k < 4);
  const smile = String.fromCodePoint(0x1F600);
  return [
    state + acc,
    JSON.stringify({
      state,
      acc,
      lits: [HEX_HI, NEG_HEX, BIN_MASK, OCT_PERM, SEP_DEC, SEP_FLOAT, 0XAB_CD, 0B1100, 0O17],
      consts: [
        Math.PI,
        Math.E,
        Math.LN2,
        Math.LN10,
        Math.SQRT2,
        Number.MAX_SAFE_INTEGER,
        Number.MIN_SAFE_INTEGER,
        Number.EPSILON,
        Number.isFinite(Number.POSITIVE_INFINITY),
        Number.isFinite(Number.NEGATIVE_INFINITY),
        Number.isNaN(Number.NaN),
      ],
      objIs: [Object.is(Number.NaN, 0 / 0), Object.is(0, -0), Object.is(-0, -0)],
      cp: [msg.sample.codePointAt(0), msg.sample.codePointAt(1), msg.sample.codePointAt(99) === undefined, smile],
      clz: [Math.clz32(0), Math.clz32(1), Math.clz32(msg.n), Math.clz32(-1)],
    }),
  ];
}
"#,
    )
    .unwrap();
    let driver_reqs = [
        r#"{"id":1,"op":"spawn","kind":"driver_v17","name":"d"}"#,
        r#"{"id":2,"op":"send","to":"d","msg":{"sample":"A\ud83d\ude00B","n":4096}}"#,
    ];
    let tts_lines = run_seq(
        tts_bin().to_str().unwrap(),
        &["run", driver_actor.to_str().unwrap()],
        &driver_reqs,
    );
    let node_lines = run_seq(
        "node",
        &["contract/node-driver.mjs", driver_actor.to_str().unwrap()],
        &driver_reqs,
    );
    assert_eq!(
        tts_lines, node_lines,
        "Node 24 driver mismatch on driver_v17"
    );

    // 2. Compile-time refusals: legacy octal (`010`, `00`, `08`), BigInt (`1n`, `0xFFn`),
    //    `Math`/`Number` unknown/write/update/optional-chain, and builtin arity/property rules.
    for (bad_src, expected) in [
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, 010]; }",
            "legacy octal",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, 00]; }",
            "legacy octal",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, 08]; }",
            "legacy octal",
        ),
        (
            "const BAD = 010;\nexport const start = 0;\nexport function handle(s: number, _m: number) { return [s, BAD]; }",
            "legacy octal",
        ),
        (
            "export const start = 010;\nexport function handle(s: number, _m: number) { return [s, 0]; }",
            "legacy octal",
        ),
        (
            "type T = 010;\nexport const start = 0;\nexport function handle(s: number, m: T) { return [s, m]; }",
            "legacy octal",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, 1n]; }",
            "BigIntLiteral",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, 0xFFn]; }",
            "BigIntLiteral",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, Math.FOO]; }",
            "Math.FOO is not an allowed constant",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, Number.MAX_VALUE]; }",
            "Number.MAX_VALUE is not an allowed constant",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { const f = Math.floor; return [s, f]; }",
            "Math.floor is not an allowed constant",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, Math?.PI]; }",
            "Math is not declared",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { Math.PI = 3; return [s, 0]; }",
            "Math is not declared",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { Math.PI += 1; return [s, 0]; }",
            "Math is not declared",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { Math.PI++; return [s, 0]; }",
            "Math is not declared",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { Number.NaN = 1; return [s, 0]; }",
            "Number is not declared",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, Object.is(1)]; }",
            "Object.is takes between 2 and 2 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, Object.is(1, 2, 3)]; }",
            "Object.is takes between 2 and 2 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, 'a'.codePointAt()]; }",
            "codePointAt takes between 1 and 1 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { const f = 'a'.codePointAt; return [s, f]; }",
            "codePointAt may appear only as a method call",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { const o = { codePointAt: 1 }; return [s, o]; }",
            "the property name codePointAt is not allowed",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, String.fromCodePoint()]; }",
            "String.fromCodePoint takes between 1 and 1 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, String.fromCodePoint(65, 66)]; }",
            "String.fromCodePoint takes between 1 and 1 arguments",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, _m: number) { return [s, Math.clz32()]; }",
            "Math.clz32 takes between 1 and 1 arguments",
        ),
    ] {
        let err = compile_err(bad_src);
        assert!(
            err.contains(expected),
            "expected '{expected}', got '{err}' for:\n{bad_src}"
        );
    }

    // 3. Runtime fault classification: catchable `error` vs non-catchable `unsupported`.
    let fault_src = r#"
type Msg =
  | { readonly op: "catchable" }
  | { readonly op: "cpa_non_num" }
  | { readonly op: "fcp_non_num" }
  | { readonly op: "clz_non_num" };

export const start: number = 0;
export function handle(state: number, msg: Msg): [number, string] {
  if (msg.op === "catchable") {
    let mask = 0;
    try {
      const nonStr = JSON.parse("123");
      nonStr.codePointAt(0);
    } catch {
      mask |= 0b0000_0001;
    }
    for (const badCp of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0x11_0000]) {
      let caught = false;
      try {
        String.fromCodePoint(badCp);
      } catch {
        caught = true;
      }
      if (!caught) {
        return [state, "missed"];
      }
    }
    mask |= 0b0000_0010;
    return [state + 1, `${mask}`];
  }
  try {
    if (msg.op === "cpa_non_num") {
      return [state, `${"abc".codePointAt(JSON.parse('"0"'))}`];
    }
    if (msg.op === "fcp_non_num") {
      return [state, String.fromCodePoint(JSON.parse('"65"'))];
    }
    return [state, `${Math.clz32(JSON.parse("true"))}`];
  } catch {
    return [state, "must_not_catch_unsupported"];
  }
}
"#;
    let mut sf = Session::of(&[], fault_src);
    assert_eq!(sf.send(r#"{"op":"catchable"}"#), r#""reply":"3""#);
    for unsup in ["cpa_non_num", "fcp_non_num", "clz_non_num"] {
        let mut su = Session::of(&[], fault_src);
        let rep = su.send(&format!(r#"{{"op":"{unsup}"}}"#));
        assert!(
            rep.contains(r#""error":"ended""#) && rep.contains(r#""reason":"unsupported""#),
            "{unsup} expected uncatchable unsupported fault, got: {rep}"
        );
    }

    // 4. `tts test --compare-node` differential suite against Node 24!
    let suite = dir.0.join("v17_parity.test.ts");
    fs::write(
        &suite,
        r#"
export function test_math_and_number_constants_and_shadowing(): boolean {
  if (Math.PI !== 3.141592653589793) return false;
  if (Math.E !== 2.718281828459045) return false;
  if (Math.LN2 !== 0.6931471805599453) return false;
  if (Math.LN10 !== 2.302585092994046) return false;
  if (Math.SQRT2 !== 1.4142135623730951) return false;
  if (Number.MAX_SAFE_INTEGER !== 9007199254740991) return false;
  if (Number.MIN_SAFE_INTEGER !== -9007199254740991) return false;
  if (Number.EPSILON !== 2.220446049250313e-16) return false;
  if (Number.POSITIVE_INFINITY !== 1 / 0) return false;
  if (Number.NEGATIVE_INFINITY !== -1 / 0) return false;
  if (!Number.isNaN(Number.NaN)) return false;

  // Shadowing Math and Number uses the local binding and allows mutation on local objects!
  let shadowCheck = 0;
  {
    const Math = { PI: 42, extra: 7 };
    const Number = { NaN: 99, MAX_SAFE_INTEGER: 1 };
    Math.PI = 43;
    shadowCheck = Math.PI + Math.extra + Number.NaN + Number.MAX_SAFE_INTEGER;
  }
  if (shadowCheck !== 150) return false;
  return true;
}

export function test_object_is_same_value_all_types(): boolean {
  if (!Object.is(Number.NaN, 0 / 0)) return false;
  if (!Object.is(-Number.NaN, Number.NaN)) return false;
  if (Object.is(0, -0) || Object.is(-0, 0)) return false;
  if (!Object.is(-0, -0) || !Object.is(0, 0)) return false;
  if (!Object.is(Number.POSITIVE_INFINITY, 1 / 0)) return false;
  if (Object.is(Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY)) return false;
  if (!Object.is("hello", "hel" + "lo") || Object.is("a", "b")) return false;
  if (!Object.is(true, true) || Object.is(true, false)) return false;
  if (!Object.is(null, null) || !Object.is(undefined, undefined) || Object.is(null, undefined)) {
    return false;
  }
  const obj = { k: 1 };
  const arr = [1, 2];
  if (!Object.is(obj, obj) || Object.is(obj, { k: 1 })) return false;
  if (!Object.is(arr, arr) || Object.is(arr, [1, 2])) return false;
  return true;
}

export function test_code_point_at_from_code_point_and_clz32(): boolean {
  const smile = String.fromCodePoint(0x1F600);
  if (smile.length !== 2) return false;
  const s = "A" + smile + "B";
  if (s.codePointAt(0) !== 0x41) return false;
  if (s.codePointAt(1) !== 0x1F600) return false;
  // Index 2 points directly at the trailing low surrogate!
  if (s.codePointAt(2) !== 0xDE00) return false;
  if (s.codePointAt(3) !== 0x42) return false;
  if (s.codePointAt(4) !== undefined || s.codePointAt(-1) !== undefined) return false;
  if (s.codePointAt(undefined) !== 0x41) return false;
  if (s.codePointAt(Number.NaN) !== 0x41 || s.codePointAt(-0) !== 0x41) return false;
  if (s.codePointAt(Number.POSITIVE_INFINITY) !== undefined) return false;
  if (s.codePointAt(1.9) !== 0x1F600) return false;

  // Lone high surrogate at end and before BMP character
  const loneHi = String.fromCodePoint(0xD800);
  if (loneHi.length !== 1 || loneHi.codePointAt(0) !== 0xD800) return false;
  if ((loneHi + "Z").codePointAt(0) !== 0xD800) return false;
  if (String.fromCodePoint(-0).codePointAt(0) !== 0) return false;
  if (String.fromCodePoint(0x10_FFFF).codePointAt(0) !== 0x10_FFFF) return false;

  const maybeStr: string | null = null;
  if (maybeStr?.codePointAt(0) !== undefined) return false;

  // Math.clz32
  if (Math.clz32(0) !== 32 || Math.clz32(-0) !== 32) return false;
  if (Math.clz32(Number.NaN) !== 32 || Math.clz32(Number.POSITIVE_INFINITY) !== 32) return false;
  if (Math.clz32(Number.NEGATIVE_INFINITY) !== 32) return false;
  if (Math.clz32(1) !== 31) return false;
  if (Math.clz32(0x1000) !== 19) return false;
  if (Math.clz32(-1) !== 0) return false;
  if (Math.clz32(3.9) !== 30) return false;
  if (Math.clz32(0x1_0000_0000) !== 32) return false;
  return true;
}

export function test_dowhile_parity(): boolean {
  let acc = 0;
  let i = 0;
  do {
    i += 1;
    if (i % 2 === 0) continue;
    acc = acc * 10 + i;
    if (i >= 5) break;
  } while (i < 10);
  return acc === 135 && i === 5;
}
"#,
    )
    .unwrap();

    let (tc, tout, terr) = run_tts(&[
        "test",
        "--no-typecheck",
        "--compare-node",
        suite.to_str().unwrap(),
    ]);
    assert_eq!(tc, 0, "Contract v17 Node 24 parity failed: {tout} / {terr}");
}

#[test]
fn z3_prove_dowhile_invariant_v17_builtins_taint_and_cache_v7() {
    let dir = TempDir::new("prove_s18");
    let cache_dir = dir.0.join("cache");
    let cache_arg = format!("--cache={}", cache_dir.display());

    // 1. VERIFIED sync actor with unbounded `do..while` (`@invariant`), `Object.is`, `codePointAt`, `fromCodePoint`, `clz32`, constants, and cache v7!
    let good_sync = dir.0.join("good_v17.ts");
    fs::write(
        &good_sync,
        r#"
const MASK = 0xFF_FF;
interface Msg { readonly limit: number; readonly sample: string; readonly cp: number; readonly x: number }
export const start: number = 0x00;
export function invariant(s: number): boolean {
  return Number.isInteger(s) && s >= 0;
}

export function handle(state: number, msg: Msg): [number, string] {
  let i = 0;
  /** @invariant Number.isInteger(i) && i >= 0 */
  do {
    i += 1;
  } while (i < msg.limit);

  if (!Object.is(Number.NaN, Number.NaN) || Object.is(0, -0) || !Object.is(-0, -0)) {
    throw "broken_object_is";
  }
  const smile = String.fromCodePoint(0x1F600);
  if (smile.length !== 2 || smile.codePointAt(0) !== 0x1F600) {
    throw "broken_surrogate";
  }
  const dynChar =
    Number.isInteger(msg.cp) && msg.cp >= 0 && msg.cp <= 0x10_FFFF
      ? String.fromCodePoint(msg.cp)
      : "?";
  const cp0 = msg.sample.length > 0 ? (msg.sample.codePointAt(0) ?? -1) : 0;
  if (cp0 < 0 || cp0 > 0x10_FFFF) {
    throw "broken_cp_bounds";
  }
  const clz = Math.clz32(msg.x & MASK);
  if (clz < 0 || clz > 32) {
    throw "broken_clz32";
  }
  const constOk = Math.PI > 3 && Number.MAX_SAFE_INTEGER === 9007199254740991 ? 1 : 0;
  return [state + i + clz + constOk, dynChar];
}
"#,
    )
    .unwrap();

    let (c1, out1, err1) = run_tts(&["prove", "--json", &cache_arg, good_sync.to_str().unwrap()]);
    assert_eq!(c1, 0, "prove good_v17 failed: {out1} / {err1}");
    let j1 = parse_json(out1.trim()).unwrap();
    assert_eq!(j1.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(j1.get("cached").and_then(JsonVal::as_u64), Some(0));

    let (c2, out2, err2) = run_tts(&["prove", "--json", &cache_arg, good_sync.to_str().unwrap()]);
    assert_eq!(c2, 0, "warm prove good_v17 failed: {out2} / {err2}");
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
        cache_raw.contains(r#""format":"tts-prove-cache-v7""#),
        "{cache_raw}"
    );

    // 2. VERIFIED async `do..while` with `await`, `continue`, and `break`!
    let good_async = dir.0.join("good_async_dowhile.ts");
    fs::write(
        &good_async,
        r#"
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
interface Msg { readonly steps: number }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(state: number, msg: Msg, caps: Caps): Promise<[number, number]> {
  let i = 0;
  let acc = 0;
  do {
    i += 1;
    if (i === 2) continue;
    await caps.timer(i);
    acc += i;
    if (i >= 4) break;
  } while (i < msg.steps);
  return [state + acc, acc];
}
"#,
    )
    .unwrap();
    let (ac, aout, aerr) = run_tts(&["prove", "--json", good_async.to_str().unwrap()]);
    assert_eq!(ac, 0, "prove good_async_dowhile failed: {aout} / {aerr}");

    // 3. FALSIFIED unguarded `String.fromCodePoint(msg.cp)` with VM-confirmed counterexample!
    let bad_fcp = dir.0.join("bad_fcp.ts");
    fs::write(
        &bad_fcp,
        r#"
interface Msg { readonly cp: number }
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, string] {
  return [state + 1, String.fromCodePoint(msg.cp)];
}
"#,
    )
    .unwrap();
    let (fc, fout, ferr) = run_tts(&["prove", bad_fcp.to_str().unwrap()]);
    assert_eq!(fc, 1, "expected FALSIFIED on bad_fcp: {fout} / {ferr}");
    assert!(
        ferr.contains("FALSIFIED") && ferr.contains("vm confirm:"),
        "expected VM-confirmed counterexample on bad_fcp, got: {fout} / {ferr}"
    );

    // 4. FALSIFIED `do..while` first-iteration side effect even when `msg.steps <= 0`!
    let bad_dowhile = dir.0.join("bad_dowhile.ts");
    fs::write(
        &bad_dowhile,
        r#"
interface Msg { readonly steps: number }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, number] {
  let cur = state;
  let i = 0;
  do {
    cur -= 1;
    i += 1;
  } while (i < msg.steps && i < 3);
  return [cur, i];
}
"#,
    )
    .unwrap();
    let (dc, dout, derr) = run_tts(&["prove", bad_dowhile.to_str().unwrap()]);
    assert_eq!(dc, 1, "expected FALSIFIED on bad_dowhile: {dout} / {derr}");
    assert!(
        derr.contains("FALSIFIED") && derr.contains("vm confirm:"),
        "expected VM-confirmed counterexample on bad_dowhile, got: {dout} / {derr}"
    );

    // 5. Crossing taint through `do..while`, `s.codePointAt`, `String.fromCodePoint`, and `Math.clz32`!
    for (name, expr) in [
        ("taint_cpa.ts", r#"`${msg.secret.codePointAt(0) ?? 0}`"#),
        (
            "taint_fcp.ts",
            r#"String.fromCodePoint(msg.secretNum & 0x7F)"#,
        ),
        ("taint_clz.ts", r#"`${Math.clz32(msg.secretNum)}`"#),
        ("taint_dowhile.ts", r#"leaked"#),
    ] {
        let p = dir.0.join(name);
        fs::write(
            &p,
            format!(
                r#"
type SecretStr = string & {{ readonly __label?: "pii" }};
type SecretNum = number & {{ readonly __label?: "pii" }};
interface Msg {{ readonly secret: SecretStr; readonly secretNum: SecretNum }}
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, string] {{
  let leaked = "";
  do {{
    leaked = msg.secret;
  }} while (false);
  return [state + 1, {expr}];
}}
"#
            ),
        )
        .unwrap();
        let (tc, tout, terr) = run_tts(&["prove", p.to_str().unwrap()]);
        assert_eq!(tc, 1, "expected taint violation on {name}: {tout} / {terr}");
        assert!(
            terr.contains("TAINT VIOLATION") && terr.contains("pii"),
            "expected pii TAINT VIOLATION on {name}, got: {tout} / {terr}"
        );
    }
}
