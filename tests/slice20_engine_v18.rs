//! Integration tests for `v0.20.0` PR 20.1 (Slice 20 — Engine Contract v18):
//! `Set<string>`, labelled `break <label>` & `continue <label>` (sync, CPS `async`/`await`,
//! `switch`, `try`/`finally`, `@invariant`), `a.toSpliced` & `a.splice`,
//! `s.isWellFormed` & `s.toWellFormed`, `Math.fround`, `Number.MAX_VALUE` & `Number.MIN_VALUE`,
//! Node 24 parity (`--compare-node`), Z3 symbolic verification (`VERIFIED` & `FALSIFIED`),
//! `__label` crossing taint, and `tts-prove-cache-v8`.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{Lab, Session, source};
use tts::compiler::{compile, compile_file_with_meta};
use tts::sim::manifest_spec::{JsonVal, parse_json};
use tts_kernel::End;
use tts_kernel::names::Names;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-s20-{tag}-{}-{id}", std::process::id()));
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
fn set_string_semantics_persistence_and_refusals() {
    let actor = r#"
type State = { seen: Set<string>; empty: Set<string>; plain: { add: number } };
type Msg =
  | { readonly op: "inspect" }
  | { readonly op: "mutate"; readonly key: string }
  | { readonly op: "special_keys" }
  | { readonly op: "views_and_clone" }
  | { readonly op: "clear" }
  | { readonly op: "json_stringify" }
  | { readonly op: "reply_set" };

export const start: State = {
  seen: new Set<string>(["alpha", "beta", "alpha"]),
  empty: new Set(),
  plain: { add: 42 },
};

export function handle(state: State, msg: Msg): [State, unknown] {
  if (msg.op === "inspect") {
    const direct: string[] = [];
    for (const item of state.seen) {
      direct.push(item);
    }
    const maybeNull: Set<string> | null = null;
    return [
      state,
      {
        size: state.seen.size,
        emptySize: state.empty.size,
        plainAdd: state.plain.add,
        direct,
        spread: [...state.seen],
        typeofSet: typeof state.seen,
        isArray: Array.isArray(state.seen),
        optNull: maybeNull?.has("alpha") ?? "none",
      },
    ];
  }
  if (msg.op === "mutate") {
    const chained = state.seen.add(msg.key).add("tail");
    const sameRef = chained === state.seen;
    // Delete "alpha" and re-add to verify it moves to insertion-order tail!
    const hadAlpha = state.seen.delete("alpha");
    const hadMissing = state.seen.delete("missing");
    state.seen.add("alpha");
    return [
      state,
      {
        sameRef,
        hadAlpha,
        hadMissing,
        order: [...state.seen],
      },
    ];
  }
  if (msg.op === "special_keys") {
    const s = new Set(["__proto__", "constructor", "toString", "__proto__"]);
    return [
      state,
      {
        size: s.size,
        hasProto: s.has("__proto__"),
        hasCtor: s.has("constructor"),
        hasToStr: s.has("toString"),
        hasOther: s.has("valueOf"),
        vals: [...s],
      },
    ];
  }
  if (msg.op === "views_and_clone") {
    const clone = new Set(state.seen);
    clone.add("only_in_clone");
    const undefSet = new Set(undefined);
    const m = new Map<string, number>([["k1", 10], ["k2", 20]]);
    const mKeys: string[] = [];
    for (const k of m.keys()) mKeys.push(k);
    const mVals: number[] = [];
    for (const v of m.values()) mVals.push(v);
    const sEntries: [string, string][] = [];
    for (const pair of state.seen.entries()) sEntries.push(pair);
    return [
      state,
      {
        origSize: state.seen.size,
        cloneSize: clone.size,
        undefSize: undefSet.size,
        sKeys: [...state.seen.keys()],
        sVals: [...state.seen.values()],
        sEntries,
        mKeys,
        mVals,
        mEntries: [...m.entries()],
      },
    ];
  }
  if (msg.op === "clear") {
    state.seen.clear();
    return [state, state.seen.size];
  }
  if (msg.op === "json_stringify") {
    return [state, JSON.stringify(state.seen)];
  }
  return [state, state.seen];
}
"#;

    let mut s = Session::of(&[], actor);
    assert_eq!(
        s.send(r#"{"op":"inspect"}"#),
        r#""reply":{"size":2,"emptySize":0,"plainAdd":42,"direct":["alpha","beta"],"spread":["alpha","beta"],"typeofSet":"object","isArray":false,"optNull":"none"}"#
    );
    assert_eq!(
        s.send(r#"{"op":"mutate","key":"beta"}"#),
        r#""reply":{"sameRef":true,"hadAlpha":true,"hadMissing":false,"order":["beta","tail","alpha"]}"#
    );
    // Persisted across turns!
    assert_eq!(
        s.send(r#"{"op":"views_and_clone"}"#),
        r#""reply":{"origSize":3,"cloneSize":4,"undefSize":0,"sKeys":["beta","tail","alpha"],"sVals":["beta","tail","alpha"],"sEntries":[["beta","beta"],["tail","tail"],["alpha","alpha"]],"mKeys":["k1","k2"],"mVals":[10,20],"mEntries":[["k1",10],["k2",20]]}"#
    );
    assert_eq!(
        s.send(r#"{"op":"special_keys"}"#),
        r#""reply":{"size":3,"hasProto":true,"hasCtor":true,"hasToStr":true,"hasOther":false,"vals":["__proto__","constructor","toString"]}"#
    );
    assert_eq!(s.send(r#"{"op":"reply_set"}"#), r#""error":"bad_reply""#);
    // State survived bad_reply rollback intact; now clear it, then test JSON.stringify(Set) -> ended/unsupported!
    assert_eq!(s.send(r#"{"op":"clear"}"#), r#""reply":0"#);
    assert_eq!(
        s.send(r#"{"op":"json_stringify"}"#),
        r#""error":"ended","reason":"unsupported""#
    );

    // Dynamic runtime error vs unsupported checks via Lab (without `tsgo` or `as` casts)
    let dyn_actor = r#"
export const start: number = 0;
export function handle(state: number, code: number): [number, unknown] {
  if (code === 1) {
    let caught = false;
    try {
      const bad = new Set(null);
      return [state, bad.size];
    } catch {
      caught = true;
    }
    return [state, caught ? 1 : 0];
  }
  if (code === 2) {
    const bad = new Set(null);
    return [state, bad.size];
  }
  if (code === 3) {
    const bad = new Set([123]);
    return [state, bad.size];
  }
  if (code === 4) {
    const seen = new Set(["ok"]);
    seen.add(123);
    return [state, seen.size];
  }
  if (code === 5) {
    const m = new Map([["a", "b"]]);
    m.add("x");
    return [state, 0];
  }
  if (code === 6) {
    const seen = new Set(["a"]);
    return [state, seen.get("a")];
  }
  if (code === 7) {
    const seen = new Set(["a"]);
    seen.set("a", "b");
    return [state, 0];
  }
  const plain = { k: 1 };
  return [state, [...plain.values()]];
}
"#;
    assert!(Lab::new(dyn_actor, 1 << 20).run(1.0).is_ok());
    assert_eq!(Lab::new(dyn_actor, 1 << 20).run(2.0), Err(End::Error));
    assert_eq!(Lab::new(dyn_actor, 1 << 20).run(3.0), Err(End::Unsupported));
    assert_eq!(Lab::new(dyn_actor, 1 << 20).run(4.0), Err(End::Unsupported));
    for code in [5.0, 6.0, 7.0, 8.0] {
        assert_eq!(
            Lab::new(dyn_actor, 1 << 20).run(code),
            Err(End::Error),
            "expected TypeError End::Error for code={code}"
        );
    }

    // Compile-time refusals for Set<string>
    let err_msg_set = compile_err(
        r#"
export const start: number = 0;
export function handle(s: number, msg: { readonly tags: Set<string> }): [number, number] {
  return [s, msg.tags.size];
}
"#,
    );
    assert!(
        err_msg_set.contains("not allowed in a message type"),
        "got: {err_msg_set}"
    );

    compile_err(
        r#"
export const start: number = 0;
export function handle(s: number, _m: number): [number, number] {
  const x = new Set(["a"], ["b"]);
  return [s, x.size];
}
"#,
    );

    compile_err(
        r#"
const dynKey = "a" + "b";
export const start = new Set([dynKey]);
export function handle(s: Set<string>, _m: number): [Set<string>, number] {
  return [s, s.size];
}
"#,
    );

    assert!(
        compile_file_with_meta(
            &source(
                "bad_inv_set",
                r#"
export const start: number = 0;
export function handle(s: number, _m: number): [number, number] {
  const seen = new Set<string>();
  let i = 0;
  /** @invariant seen.add("x").size >= 0 */
  while (i < 3) {
    i += 1;
  }
  return [s, i];
}
"#,
            ),
            &mut Names::default(),
        )
        .is_err()
    );
}

#[test]
fn labelled_break_continue_sync_async_cps_finally_and_refusals() {
    let sync_src = r#"
type Msg = { readonly mode: "grid" | "dowhile_forof" | "switch_fin" | "reuse" };
export const start: number = 0;

export function handle(state: number, msg: Msg): [number, string] {
  const trace: string[] = [];
  if (msg.mode === "grid") {
    outer: for (let i = 0; i < 4; i += 1) {
      inner: while (true) {
        if (i === 1) {
          trace.push("cont_outer_1");
          continue outer;
        }
        if (i === 3) {
          trace.push("brk_outer_3");
          break outer;
        }
        trace.push(`ok_${i}`);
        break inner;
      }
    }
    return [state + 1, trace.join(",")];
  }
  if (msg.mode === "dowhile_forof") {
    let round = 0;
    top: do {
      round += 1;
      for (const item of ["a", "b", "c"]) {
        trace.push(`${round}${item}`);
        if (round === 1 && item === "b") {
          // Jumps directly to `while (round < 2)` test!
          continue top;
        }
        if (round === 2 && item === "b") {
          break top;
        }
      }
    } while (round < 2);
    return [state + round, trace.join(",")];
  }
  if (msg.mode === "switch_fin") {
    try {
      outer: for (let k = 0; k < 4; k += 1) {
        try {
          switch (k) {
            case 0:
              trace.push("sw0");
              break;
            case 1:
              trace.push("sw1_cont");
              continue outer;
            case 2:
              try {
                trace.push("sw2_brk");
                break outer;
              } finally {
                trace.push("inner_fin2");
              }
            default:
              trace.push("unreachable");
          }
          trace.push(`after_sw_${k}`);
        } finally {
          trace.push(`loop_fin_${k}`);
        }
      }
    } finally {
      trace.push("outer_fin");
    }
    return [state + 1, trace.join(",")];
  }
  // Sequential reuse of the same label name `step`
  let sum = 0;
  step: for (let a = 1; a <= 3; a += 1) {
    sum += a;
    if (a === 2) break step;
  }
  step: for (let b = 10; b <= 30; b += 10) {
    if (b === 20) continue step;
    sum += b;
  }
  return [state + sum, `sum=${sum}`];
}
"#;

    let mut s = Session::of(&[], sync_src);
    assert_eq!(
        s.send(r#"{"mode":"grid"}"#),
        r#""reply":"ok_0,cont_outer_1,ok_2,brk_outer_3""#
    );
    assert_eq!(
        s.send(r#"{"mode":"dowhile_forof"}"#),
        r#""reply":"1a,1b,2a,2b""#
    );
    assert_eq!(
        s.send(r#"{"mode":"switch_fin"}"#),
        r#""reply":"sw0,after_sw_0,loop_fin_0,sw1_cont,loop_fin_1,sw2_brk,inner_fin2,loop_fin_2,outer_fin""#
    );
    assert_eq!(s.send(r#"{"mode":"reuse"}"#), r#""reply":"sum=43""#);

    // Async CPS `export async function handle` with `await` inside nested labelled loops + `try`/`finally`!
    let async_src = r#"
interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
interface Msg { readonly limit: number }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }

export async function handle(state: number, msg: Msg, caps: Caps): Promise<[number, string]> {
  const log: string[] = [];
  outer: for (let i = 1; i <= msg.limit; i += 1) {
    try {
      await caps.timer(i * 10);
      let j = 0;
      inner: do {
        j += 1;
        try {
          if (i === 1 && j === 1) {
            log.push("c1");
            continue outer;
          }
          await caps.timer(j);
          log.push(`run_${i}_${j}`);
          if (i === 2 && j === 2) {
            log.push("b2");
            break outer;
          }
        } finally {
          log.push(`jf_${i}_${j}`);
        }
      } while (j < 2);
    } finally {
      log.push(`if_${i}`);
    }
  }
  return [state + 1, log.join(",")];
}
"#;
    let mut sa = Session::of(&[], async_src);
    // i=1 -> timer(10), then j=1 -> continue outer (runs jf_1_1, if_1) -> i=2 -> timer(20)
    assert_eq!(
        sa.send(r#"{"limit":4}"#),
        r#""reply":{"timer":{"afterMs":10,"tag":"__k1"}}"#
    );
    assert_eq!(
        sa.send(r#"{"from":"timer","tag":"__k1"}"#),
        r#""reply":{"timer":{"afterMs":20,"tag":"__k2"}}"#
    );
    // i=2, j=1 -> timer(1)
    assert_eq!(
        sa.send(r#"{"from":"timer","tag":"__k2"}"#),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k3"}}"#
    );
    // i=2, j=2 -> timer(2), then break outer (runs jf_2_2, if_2) and completes!
    assert_eq!(
        sa.send(r#"{"from":"timer","tag":"__k3"}"#),
        r#""reply":{"timer":{"afterMs":2,"tag":"__k4"}}"#
    );
    assert_eq!(
        sa.send(r#"{"from":"timer","tag":"__k4"}"#),
        r#""reply":"c1,jf_1_1,if_1,run_2_1,jf_2_1,run_2_2,b2,jf_2_2,if_2""#
    );

    // Compile-time refusals for labels
    for bad in [
        // Label on block
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  blk: { break blk; }
  return [s, 0];
}"#,
        // Label on if
        r#"
export const start = 0;
export function handle(s: number, m: number): [number, number] {
  cond: if (m > 0) { return [s, 1]; }
  return [s, 0];
}"#,
        // Label on switch
        r#"
export const start = 0;
export function handle(s: number, m: number): [number, number] {
  sw: switch (m) { default: break sw; }
  return [s, 0];
}"#,
        // Chained labels `a: b: while`
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  a: b: while (false) {}
  return [s, 0];
}"#,
        // Duplicate active label
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  dup: while (false) {
    dup: for (let i = 0; i < 1; i += 1) {}
  }
  return [s, 0];
}"#,
        // Unknown break label
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  while (false) { break nope; }
  return [s, 0];
}"#,
        // Unknown continue label
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  while (false) { continue nope; }
  return [s, 0];
}"#,
        // Crossing HOF arrow callback boundary
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  outer: for (const xs of [[1, 2]]) {
    xs.forEach((_x) => {
      break outer;
    });
  }
  return [s, 0];
}"#,
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  outer: for (const xs of [[1, 2]]) {
    xs.forEach((_x) => {
      continue outer;
    });
  }
  return [s, 0];
}"#,
    ] {
        compile_err(bad);
    }
}

#[test]
fn array_splice_tospliced_wellformed_fround_and_number_constants() {
    let actor = r#"
type Msg =
  | { readonly op: "splice_suite" }
  | { readonly op: "wellformed_suite" }
  | { readonly op: "fround_and_consts" };

export const start: number = 0;

export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.op === "splice_suite") {
    const base = [10, 20, 30, 40];
    const ts1 = base.toSpliced(2);
    const tsUndef = base.toSpliced(1, undefined);
    const tsNegDel = base.toSpliced(1, -3);
    const tsGrow = base.toSpliced(1, 0, 15);
    const tsShrink = base.toSpliced(-3, 2, 99);
    const maybeNull: number[] | null = null;
    const optNull = maybeNull?.toSpliced(0) ?? "none";

    const a1 = [1, 2, 3, 4];
    const r1 = a1.splice(2);
    const a2 = [1, 2, 3];
    const rUndef = a2.splice(1, undefined);
    const rNeg = a2.splice(1, -2);
    const rIns = a2.splice(1, 0, 99);
    const rRep = a2.splice(1, 2, 77);

    return [
      state + 1,
      {
        base,
        ts1,
        tsUndef,
        tsNegDel,
        tsGrow,
        tsShrink,
        optNull,
        a1,
        r1,
        a2,
        rUndef,
        rNeg,
        rIns,
        rRep,
      },
    ];
  }
  if (msg.op === "wellformed_suite") {
    const ascii = "hello";
    const rocket = "A\u{1F680}B";
    const loneHi = String.fromCharCode(0xD800);
    const loneLo = String.fromCharCode(0xDC00);
    const rev = loneLo + loneHi;
    const hiThenPair = loneHi + String.fromCharCode(0xD800) + String.fromCharCode(0xDC00);
    const fixed = hiThenPair.toWellFormed();
    return [
      state + 1,
      {
        emptyOk: "".isWellFormed(),
        asciiOk: ascii.isWellFormed(),
        rocketOk: rocket.isWellFormed(),
        rocketSame: rocket.toWellFormed() === rocket,
        loneHiOk: loneHi.isWellFormed(),
        loneHiFix: loneHi.toWellFormed() === "\uFFFD",
        loneLoOk: loneLo.isWellFormed(),
        loneLoFix: (loneLo + "z").toWellFormed() === "\uFFFDz",
        revOk: rev.isWellFormed(),
        revFix: rev.toWellFormed() === "\uFFFD\uFFFD",
        hiThenPairOk: hiThenPair.isWellFormed(),
        fixedOk: fixed.isWellFormed(),
        fixedEq: fixed === "\uFFFD\u{10000}",
        fixedLen: fixed.length,
      },
    ];
  }
  return [
    state + 1,
    {
      maxFinite: Number.isFinite(Number.MAX_VALUE) && Number.MAX_VALUE > 1e308,
      maxEq: Number.MAX_VALUE === 1.7976931348623157e+308,
      minPos: Number.MIN_VALUE > 0 && Number.MIN_VALUE === 5e-324,
      minUnderflow: Number.MIN_VALUE / 2 === 0,
      fPosZero: Object.is(Math.fround(0), 0),
      fNegZero: Object.is(Math.fround(-0), -0),
      fNaN: Number.isNaN(Math.fround(Number.NaN)),
      fInf: Math.fround(Number.POSITIVE_INFINITY) === Number.POSITIVE_INFINITY,
      fNegInf: Math.fround(Number.NEGATIVE_INFINITY) === Number.NEGATIVE_INFINITY,
      fExact: Math.fround(1.5) === 1.5,
      fInexact:
        Math.fround(1.337) !== 1.337 && Math.fround(Math.fround(1.337)) === Math.fround(1.337),
      fOverflow: Math.fround(Number.MAX_VALUE) === Number.POSITIVE_INFINITY,
      fNegUnderflow: Object.is(Math.fround(-Number.MIN_VALUE), -0),
    },
  ];
}
"#;

    let mut s = Session::of(&[], actor);
    assert_eq!(
        s.send(r#"{"op":"splice_suite"}"#),
        r#""reply":{"base":[10,20,30,40],"ts1":[10,20],"tsUndef":[10,20,30,40],"tsNegDel":[10,20,30,40],"tsGrow":[10,15,20,30,40],"tsShrink":[10,99,40],"optNull":"none","a1":[1,2],"r1":[3,4],"a2":[1,77,3],"rUndef":[],"rNeg":[],"rIns":[],"rRep":[99,2]}"#
    );
    assert_eq!(
        s.send(r#"{"op":"wellformed_suite"}"#),
        r#""reply":{"emptyOk":true,"asciiOk":true,"rocketOk":true,"rocketSame":true,"loneHiOk":false,"loneHiFix":true,"loneLoOk":false,"loneLoFix":true,"revOk":false,"revFix":true,"hiThenPairOk":false,"fixedOk":true,"fixedEq":true,"fixedLen":3}"#
    );
    assert_eq!(
        s.send(r#"{"op":"fround_and_consts"}"#),
        r#""reply":{"maxFinite":true,"maxEq":true,"minPos":true,"minUnderflow":true,"fPosZero":true,"fNegZero":true,"fNaN":true,"fInf":true,"fNegInf":true,"fExact":true,"fInexact":true,"fOverflow":true,"fNegUnderflow":true}"#
    );

    let dyn_actor = r#"
export const start: number = 0;
export function handle(state: number, code: number): [number, unknown] {
  if (code === 1) {
    const a = [1, 2];
    return [state, a.splice("0")];
  }
  if (code === 2) {
    const a = [1, 2];
    return [state, a.toSpliced(0, "1")];
  }
  return [state, Math.fround("1.5")];
}
"#;
    for code in [1.0, 2.0, 3.0] {
        assert_eq!(
            Lab::new(dyn_actor, 1 << 20).run(code),
            Err(End::Unsupported),
            "expected End::Unsupported for code={code}"
        );
    }

    // Compile-time arity & mutation refusals
    for bad in [
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number[]] {
  const a = [1, 2];
  return [s, a.splice()];
}"#,
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number[]] {
  const a = [1, 2];
  return [s, a.toSpliced()];
}"#,
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number[]] {
  const a = [1, 2];
  return [s, a.splice(0, 1, 3, 4)];
}"#,
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number[]] {
  const a = [1, 2];
  return [s, a.toSpliced(0, 1, 3, 4)];
}"#,
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, boolean] {
  return [s, "abc".isWellFormed(1)];
}"#,
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, string] {
  return [s, "abc".toWellFormed(1)];
}"#,
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  return [s, Math.fround()];
}"#,
        r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  Number.MAX_VALUE = 1;
  return [s, 0];
}"#,
    ] {
        compile_err(bad);
    }

    assert!(
        compile_file_with_meta(
            &source(
                "bad_inv_splice",
                r#"
export const start = 0;
export function handle(s: number, _m: number): [number, number] {
  const a = [1, 2, 3];
  let i = 0;
  /** @invariant a.splice(0, 1).length >= 0 */
  while (i < 2) { i += 1; }
  return [s, i];
}"#,
            ),
            &mut Names::default(),
        )
        .is_err()
    );
}

#[test]
fn node24_parity_compare_node_v18() {
    let dir = TempDir::new("node_parity_v18");
    let suite = dir.0.join("v18_parity.test.ts");
    fs::write(
        &suite,
        r#"
export function test_set_string_parity(): boolean {
  const s = new Set<string>(["x", "y", "x", "__proto__"]);
  if (s.size !== 3 || !s.has("x") || !s.has("__proto__")) return false;
  if (s.add("z") !== s) return false;
  s.delete("x");
  s.add("x");
  const joined = [...s].join(",");
  if (joined !== "y,__proto__,z,x") return false;
  const copy = new Set(s);
  s.clear();
  return s.size === 0 && copy.size === 4 && [...copy.keys()].join("|") === "y|__proto__|z|x";
}

export function test_labelled_loops_parity(): boolean {
  const out: string[] = [];
  outer: for (let i = 0; i < 4; i += 1) {
    let j = 0;
    inner: do {
      j += 1;
      try {
        if (i === 1) continue outer;
        if (i === 2 && j === 2) break outer;
        out.push(`${i}:${j}`);
      } finally {
        out.push(`f${i}${j}`);
      }
      if (j >= 2) break inner;
    } while (j < 3);
  }
  return out.join(",") === "0:1,f01,0:2,f02,f11,2:1,f21,f22";
}

export function test_splice_tospliced_wellformed_fround_parity(): boolean {
  const orig = ["a", "b", "c", "d"];
  const ts1 = orig.toSpliced(2);
  const ts2 = orig.toSpliced(1, undefined);
  const ts3 = orig.toSpliced(-2, 1, "C");
  if (orig.join("") !== "abcd") return false;
  if (ts1.join("") !== "ab" || ts2.join("") !== "abcd" || ts3.join("") !== "abCd") return false;

  const mut = [10, 20, 30, 40];
  const d1 = mut.splice(1, undefined);
  const d2 = mut.splice(1, 2, 25);
  const d3 = mut.splice(1);
  if (d1.length !== 0 || d2.join(",") !== "20,30" || d3.join(",") !== "25,40" || mut.join(",") !== "10") {
    return false;
  }

  const bad = String.fromCharCode(0xD800) + String.fromCodePoint(0x1F680) + String.fromCharCode(0xDC00);
  if (bad.isWellFormed()) return false;
  const wf = bad.toWellFormed();
  if (!wf.isWellFormed() || wf !== "\uFFFD\u{1F680}\uFFFD") return false;

  if (!Object.is(Math.fround(-0), -0) || !Object.is(Math.fround(0), 0)) return false;
  if (!Number.isNaN(Math.fround(Number.NaN))) return false;
  if (Math.fround(Number.MAX_VALUE) !== Number.POSITIVE_INFINITY) return false;
  if (!Object.is(Math.fround(-Number.MIN_VALUE), -0)) return false;
  return Number.MAX_VALUE === 1.7976931348623157e+308 && Number.MIN_VALUE === 5e-324;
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
    assert_eq!(tc, 0, "Contract v18 Node 24 parity failed: {tout} / {terr}");
}

#[test]
fn z3_prove_v18_set_labels_stdlib_taint_and_cache_v8() {
    let dir = TempDir::new("prove_s20");
    let cache_dir = dir.0.join("cache");
    let cache_arg = format!("--cache={}", cache_dir.display());

    // 1. VERIFIED sync actor exercising Set<string>, symbolic `new Set(msg.tags)`, labelled loops with `@invariant`,
    //    `toSpliced`/`splice`, `toWellFormed`/`isWellFormed`, `Math.fround`, `Number.MAX_VALUE`/`MIN_VALUE`, and cache v8!
    let good_v18 = dir.0.join("good_v18.ts");
    fs::write(
        &good_v18,
        r#"
type State = { seen: Set<string>; count: number };
interface Msg {
  readonly tags: string[];
  readonly raw: string;
  readonly limit: number;
  readonly x: number;
}
export const start: State = { seen: new Set(["boot"]), count: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.count) && s.count >= 0 && s.seen.size >= 0;
}

export function handle(state: State, msg: Msg): [State, string] {
  const dynSet = new Set(msg.tags);
  dynSet.add("fixed");
  if (!dynSet.has("fixed") || dynSet.size < 1) {
    throw "broken_dyn_set";
  }

  const litSet = new Set(["p", "q", "p"]);
  litSet.delete("p");
  litSet.add("r");
  if (litSet.size !== 2 || !litSet.has("q") || !litSet.has("r") || litSet.has("p")) {
    throw "broken_lit_set";
  }

  let steps = 0;
  /** @invariant Number.isInteger(steps) && steps >= 0 */
  outer: while (steps < msg.limit) {
    steps += 1;
    for (let j = 0; j < 2; j += 1) {
      if (j === 1) continue outer;
    }
  }

  const arr = [10, 20, 30];
  const copy = arr.toSpliced(1, 1, 99);
  const removed = arr.splice(1, 1, 50);
  if (copy.length !== 3 || copy[1] !== 99 || removed.length !== 1 || removed[0] !== 20 || arr[1] !== 50) {
    throw "broken_splice";
  }

  const clean = msg.raw.toWellFormed();
  if (!clean.isWellFormed() || clean.length !== msg.raw.length) {
    throw "broken_well_formed";
  }

  const fr = Math.fround(msg.x);
  if (Number.MAX_VALUE <= 0 || Number.MIN_VALUE <= 0 || (!Number.isNaN(fr) && fr !== fr)) {
    throw "broken_fround_consts";
  }

  state.seen.add(clean);
  state.count += steps + 1;
  return [state, clean];
}
"#,
    )
    .unwrap();

    let (c1, out1, err1) = run_tts(&["prove", "--json", &cache_arg, good_v18.to_str().unwrap()]);
    assert_eq!(c1, 0, "prove good_v18 failed: {out1} / {err1}");
    let j1 = parse_json(out1.trim()).unwrap();
    assert_eq!(j1.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(j1.get("cached").and_then(JsonVal::as_u64), Some(0));

    let (c2, out2, err2) = run_tts(&["prove", "--json", &cache_arg, good_v18.to_str().unwrap()]);
    assert_eq!(c2, 0, "warm prove good_v18 failed: {out2} / {err2}");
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
        cache_raw.contains(r#""format":"tts-prove-cache-v10""#),
        "{cache_raw}"
    );

    // 2. FALSIFIED Set<string> membership/size with VM-confirmed counterexample!
    let bad_set = dir.0.join("bad_set.ts");
    fs::write(
        &bad_set,
        r#"
interface Msg { readonly tag: string }
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, number] {
  const s = new Set(["a", "b"]);
  s.add(msg.tag);
  if (s.size === 3) {
    throw "distinct_third_tag";
  }
  return [state + 1, s.size];
}
"#,
    )
    .unwrap();
    let (fc, fout, ferr) = run_tts(&["prove", bad_set.to_str().unwrap()]);
    assert_eq!(fc, 1, "expected FALSIFIED on bad_set: {fout} / {ferr}");
    assert!(
        ferr.contains("FALSIFIED") && ferr.contains("vm confirm:"),
        "expected VM-confirmed counterexample on bad_set, got: {fout} / {ferr}"
    );

    // 3. FALSIFIED labelled `break outer` skipping invariant restoration!
    let bad_label = dir.0.join("bad_label.ts");
    fs::write(
        &bad_label,
        r#"
interface Msg { readonly code: number }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, number] {
  let next = state - 1;
  outer: for (let i = 0; i < 2; i += 1) {
    for (let j = 0; j < 2; j += 1) {
      if (msg.code === 7) {
        break outer;
      }
    }
    next = state + 1;
  }
  return [next, 0];
}
"#,
    )
    .unwrap();
    let (lc, lout, lerr) = run_tts(&["prove", bad_label.to_str().unwrap()]);
    assert_eq!(lc, 1, "expected FALSIFIED on bad_label: {lout} / {lerr}");
    assert!(
        lerr.contains("FALSIFIED") && lerr.contains("vm confirm:"),
        "expected VM-confirmed counterexample on bad_label, got: {lout} / {lerr}"
    );

    // 4. Crossing taint (`TAINT VIOLATION`) across Set<string>, splice/toSpliced, toWellFormed, and labelled loops!
    for (name, body) in [
        (
            "taint_set_forof.ts",
            r#"const s = new Set([msg.secret]); let out = ""; for (const v of s) { out = v; } return [state, out];"#,
        ),
        (
            "taint_set_add_spread.ts",
            r#"const s = new Set<string>(); s.add(msg.secret); return [state, [...s][0] ?? ""];"#,
        ),
        (
            "taint_set_keys.ts",
            r#"const s = new Set([msg.secret]); return [state, [...s.keys()][0] ?? ""];"#,
        ),
        (
            "taint_set_values.ts",
            r#"const s = new Set([msg.secret]); return [state, [...s.values()][0] ?? ""];"#,
        ),
        (
            "taint_set_entries.ts",
            r#"const s = new Set([msg.secret]); return [state, [...s.entries()][0]?.[0] ?? ""];"#,
        ),
        (
            "taint_tospliced.ts",
            r#"const a = ["pub"].toSpliced(0, 1, msg.secret); return [state, a[0] ?? ""];"#,
        ),
        (
            "taint_splice_mut.ts",
            r#"const a = ["pub"]; a.splice(0, 1, msg.secret); return [state, a[0] ?? ""];"#,
        ),
        (
            "taint_splice_ret.ts",
            r#"const a = [msg.secret]; const del = a.splice(0, 1); return [state, del[0] ?? ""];"#,
        ),
        (
            "taint_towellformed.ts",
            r#"return [state, msg.secret.toWellFormed()];"#,
        ),
        (
            "taint_labelled.ts",
            r#"let out = ""; outer: while (true) { out = msg.secret; break outer; } return [state, out];"#,
        ),
    ] {
        let p = dir.0.join(name);
        fs::write(
            &p,
            format!(
                r#"
type SecretStr = string & {{ readonly __label?: "pii" }};
interface Msg {{ readonly secret: SecretStr }}
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, string] {{
  {body}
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

    // 5. Untainted metadata (`Set.size`, `Set.has`, `isWellFormed`) + `@sanitizer("pii")` declassification passes!
    let clean_taint = dir.0.join("clean_taint.ts");
    fs::write(
        &clean_taint,
        r#"
type SecretStr = string & { readonly __label?: "pii" };
interface Msg { readonly secret: SecretStr }
export const start: number = 0;

/** @sanitizer("pii") */
function redact(s: SecretStr): string {
  return s.toWellFormed().length > 0 ? "[REDACTED]" : "";
}

export function handle(state: number, msg: Msg): [number, string] {
  const s = new Set([msg.secret]);
  const meta = s.size + (s.has("admin") ? 1 : 0) + (msg.secret.isWellFormed() ? 1 : 0);
  s.clear();
  return [state + meta, redact(msg.secret)];
}
"#,
    )
    .unwrap();
    let (cc, cout, cerr) = run_tts(&["prove", "--json", clean_taint.to_str().unwrap()]);
    assert_eq!(cc, 0, "expected clean_taint to verify: {cout} / {cerr}");
}
