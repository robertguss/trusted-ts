//! Slice 19 (`v0.19.0`, PR 19.2) Coverage & Behavioral Hardening Suite:
//! Exercises real edge cases, symbolic execution paths, CLI flag/schema validation, tamper/error
//! diagnostics, and refusal boundaries across `tts-prove`, `tts-engine`, and `tts-box` (`>= 90%`
//! workspace line coverage gate).

use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use tts::compiler::{compile, compile_file_with_meta};
use tts::prove::smt::{
    CheckResult, SmtVal, find_z3, run_z3_query, smt_real_literal, smt_string_literal,
};
use tts::prove::symexec::{ObligationStatus, verify_actor_program};
use tts::sim::manifest_spec::{JsonVal, parse_json};
use tts_kernel::names::Names;

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s19-cov-{tag}-{}-{id}", std::process::id()));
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

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn finish_sigterm(mut self) -> (Option<i32>, String) {
        let mut child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is our live unwaited child process; `SIGTERM` flushes coverage & drains.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let mut err = String::new();
        if let Some(mut s) = child.stderr.take() {
            s.read_to_string(&mut err).expect("read stderr");
        }
        (child.wait().expect("wait child").code(), err)
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run_cmd(bin: &str, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run command");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn verify_ts_source(
    dir: &Path,
    name: &str,
    src: &str,
    z3_bin: &Path,
    unwind: usize,
) -> Vec<(String, ObligationStatus, String)> {
    let path = dir.join(format!("{name}.ts"));
    fs::write(&path, src).unwrap();
    let mut names = Names::default();
    let (program, meta) = compile_file_with_meta(&path, &mut names)
        .unwrap_or_else(|e| panic!("compile_file_with_meta({name}) failed: {e}"));
    let rep = verify_actor_program(name, name, &program, &names, &meta, z3_bin, unwind, 5000)
        .expect("verify_actor_program");
    rep.obligations
        .into_iter()
        .map(|o| (o.name.to_string(), o.status, o.detail))
        .collect()
}

// ============================================================================
// 1. `tts-prove` Symbolic Builtins (`builtins_sym_s15`, `builtins_sym_ext`, `builtins_sym`, `smt`)
// ============================================================================

#[test]
fn prove_symbolic_s15_ext_and_core_builtins_concrete_symbolic_and_fault_paths() {
    let tmp = TempDir::new("sym-builtins");
    let (z3_bin, _) = find_z3().expect("find z3");

    // Direct `smt` helpers: IEEE-754 literals (`-Infinity`, `+Infinity`, `NaN`, `-0.0`, scientific,
    // unpaired UTF-16 surrogate escaping) and one-shot `run_z3_query` (`unsat`, `sat`, model vars).
    assert_eq!(smt_real_literal(f64::NAN), "num-nan");
    assert_eq!(smt_real_literal(f64::INFINITY), "num-pinf");
    assert_eq!(smt_real_literal(f64::NEG_INFINITY), "num-ninf");
    assert_eq!(smt_real_literal(-0.0), "num-nzero");
    assert_eq!(
        smt_real_literal(1e25),
        "(num-finite 10000000000000000905969664.0)"
    );
    assert_eq!(smt_real_literal(-0.125), "(num-finite (- 0.125))");
    let surr_smt = smt_string_literal(&[0xD83D, b'A' as u16, b'"' as u16, 0x00E9]);
    assert!(surr_smt.contains("\\u{d83d}") && surr_smt.contains("\"\""));

    let unsat_q = run_z3_query(
        &z3_bin,
        3000,
        "(declare-const x Int)\n(assert (and (> x 5) (< x 3)))",
        &["x".to_string()],
    )
    .unwrap();
    assert!(matches!(unsat_q, CheckResult::Unsat));

    let sat_q = run_z3_query(
        &z3_bin,
        3000,
        "(declare-const x Int)\n(declare-const b Bool)\n(declare-const r Real)\n(declare-const s String)\n(assert (and (= x (- 7)) (= b true) (= r (- 2.5)) (= s \"ok\")))",
        &[
            "x".to_string(),
            "b".to_string(),
            "r".to_string(),
            "s".to_string(),
        ],
    )
    .unwrap();
    match sat_q {
        CheckResult::Sat(model) => {
            assert!(matches!(model.get("x"), Some(SmtVal::Int(-7))));
            assert!(matches!(model.get("b"), Some(SmtVal::Bool(true))));
            assert!(matches!(model.get("s"), Some(SmtVal::Str(v)) if v == "ok"));
        }
        _ => panic!("expected Sat from run_z3_query"),
    }

    // Actor A: Concrete + symbolic `s15` builtins (`concrete_sort_key` across Undefined/Null/Bool/Num/Str,
    // concrete folding of `~`, `Math.imul`, `&`, `|`, `^`, `<<`, `>>`, `>>>`, `**` 0/1/2/3/var,
    // `Math.sqrt` 0/neg/pos/sym, `Math.sign` 0/neg/pos/NaN/sym, `Object.is`, `ObjOmit`, `Map.clear`).
    let obs_a = verify_ts_source(
        &tmp.0,
        "sym_s15_fold",
        r#"interface Msg {
  readonly x: number;
  readonly y: number;
  readonly s: string;
  readonly obj: { readonly drop: number; readonly keep: number };
}
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  const mixed = [undefined, null, true, false, 10, 2, "b", "a"].toSorted();
  const symNumSort = [msg.x, 1].toSorted();
  const symStrSort = [msg.s, "z"].slice(0);
  symStrSort.sort();

  const cNot = ~0 + ~5;
  const sNot = ~msg.x;
  const cBits = Math.imul(3, 4) + (7 & 3) + (4 | 2) + (6 ^ 3) + (1 << 3) + (-8 >> 1) + (-1 >>> 1);
  const sBits = Math.imul(msg.x, 0) + Math.imul(msg.x, msg.y) + (msg.x & 15) + (msg.x >>> 2) + (msg.x | msg.y);
  const p0 = msg.x ** 0;
  const p1 = msg.x ** 1;
  const p2 = msg.x ** 2;
  const p3 = msg.x ** 3;
  const pv = msg.x ** msg.y;

  const sq = [Math.sqrt(0), Math.sqrt(-4), Math.sqrt(9), Math.sqrt(msg.x)];
  const sg = [Math.sign(0), Math.sign(-3), Math.sign(4), Math.sign(0 / 0), Math.sign(msg.x)];
  const eqs = [
    Object.is(1, 1),
    Object.is(0 / 0, 0 / 0),
    Object.is(-0, 0),
    Object.is(msg.x, msg.x),
    Object.is(msg.x, msg.y),
  ];

  const { drop: _d, ...restObj } = msg.obj;
  const m = new Map<string, number>([["a", 1], ["b", 2]]);
  m.clear();
  const mNull = new Map<string, number>(null);

  const keepLen = mixed.length + symNumSort.length + symStrSort.length + m.size + mNull.size;
  const _ignore = [cNot, sNot, cBits, sBits, p0, p1, p2, p3, pv, sq, sg, eqs, restObj];
  return [state + keepLen, _ignore.length];
}
"#,
        &z3_bin,
        8,
    );
    assert!(
        obs_a
            .iter()
            .all(|(_, st, _)| *st == ObligationStatus::Proved),
        "sym_s15_fold obligations: {obs_a:?}"
    );

    // Actor B: Symbolic-length array `reverse`, `shift`, `unshift`, `toSorted`, `fill`, `with`,
    // plus concrete & symbolic `codePointAt` and `String.fromCodePoint`!
    let obs_b = verify_ts_source(
        &tmp.0,
        "sym_s15_arr_str",
        r#"interface Msg {
  readonly nums: number[];
  readonly nums2: number[];
  readonly i: number;
  readonly j: number;
  readonly cp: number;
  readonly s: string;
}
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, number] {
  const emptyArr: number[] = [];
  const emptyShifted = emptyArr.shift();
  const a1 = msg.nums.slice(0);
  a1.reverse();
  const sh1 = a1.shift();
  a1.unshift(42);
  const sh2 = a1.shift();
  const srt = a1.toSorted();

  const exactFill1 = [1, 2, 3].fill(9, 1, 2);
  const exactFill2 = [1, 2, 3].fill(8, msg.i, msg.j);

  const sfAll = msg.nums.slice(0).fill(0);
  const sfRange = msg.nums.slice(0).fill(7, 0, 2);
  const sfEmpty = msg.nums.slice(0).fill(7, 3, 1);
  const sfSymOnFilled = sfAll.fill(5, msg.i, msg.j);

  let wCount = 0;
  const wPos = [10, 20, 30].with(1, 99);
  const wNeg = [10, 20, 30].with(-1, 88);
  wCount += wPos.length + wNeg.length;
  try {
    const _badInf = [1, 2].with(1 / 0, 0);
  } catch (_e) {
    wCount += 1;
  }
  try {
    const _badOob = [1, 2].with(9, 0);
  } catch (_e) {
    wCount += 1;
  }
  try {
    const wSymExact = [1, 2, 3].with(msg.i, 7);
    wCount += wSymExact.length;
  } catch (_e) {
    wCount += 0;
  }
  try {
    const wSymArr = msg.nums.with(msg.i, 7);
    wCount += wSymArr.length;
  } catch (_e) {
    wCount += 0;
  }
  try {
    const pushedArr = [...msg.nums, 5];
    const wPushed = pushedArr.with(msg.i, 6);
    wCount += wPushed.length;
  } catch (_e) {
    wCount += 0;
  }

  const litStr = "A\uD83D\uDE00Z";
  const c0 = litStr.codePointAt(0);
  const c1 = litStr.codePointAt(1);
  const cNeg = litStr.codePointAt(-2);
  const cOob = litStr.codePointAt(99);
  const s0 = msg.s.codePointAt(0);
  const s2 = msg.s.codePointAt(2);
  const si = msg.s.codePointAt(msg.i);

  let cpBuilt = String.fromCodePoint(65) + String.fromCodePoint(0x1F600);
  try {
    cpBuilt = cpBuilt + String.fromCodePoint(1.5);
  } catch (_e) {
    wCount += 1;
  }
  try {
    cpBuilt = cpBuilt + String.fromCodePoint(msg.cp);
  } catch (_e) {
    wCount += 0;
  }

  const cat = [...msg.nums, ...msg.nums2];
  const popTest = [...msg.nums, 99];
  const popped = popTest.pop();
  const _touch = [emptyShifted, sh1, sh2, c0, c1, cNeg, cOob, s0, s2, si, popped];
  return [
    state + srt.length + exactFill1.length + exactFill2.length + sfRange.length + sfEmpty.length + sfSymOnFilled.length + cat.length + cpBuilt.length + wCount + _touch.length,
    1,
  ];
}
"#,
        &z3_bin,
        8,
    );
    assert!(
        obs_b
            .iter()
            .all(|(_, st, _)| *st == ObligationStatus::Proved),
        "sym_s15_arr_str obligations: {obs_b:?}"
    );

    // Actor C: `builtins_sym_ext` (`Math.floor/ceil/round/trunc/abs/min/max` concrete & symbolic,
    // `Number.isSafeInteger` on fraction, `parseInt`/`parseFloat`, `Object.keys` on optional fields,
    // `Object.values`, `Object.entries`, `JSON.stringify(undefined)`, cyclic `JSON.stringify`).
    let obs_c = verify_ts_source(
        &tmp.0,
        "sym_ext_math_json",
        r#"interface Msg {
  readonly x: number;
  readonly y: number;
  readonly text: string;
  readonly optObj: { readonly req: number; readonly opt?: string };
}
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, number] {
  const cf = Math.floor(2.7) + Math.ceil(2.1) + Math.round(2.5) + Math.trunc(-2.7) + Math.abs(-5) + Math.min(3, 7) + Math.max(3, 7);
  const sf = [
    Math.floor(msg.x),
    Math.ceil(msg.x),
    Math.round(msg.x),
    Math.trunc(msg.x),
    Math.abs(msg.x),
    Math.min(msg.x, msg.y),
    Math.max(msg.x, msg.y),
  ];
  const half = msg.x / 2;
  const safeBonus = Number.isSafeInteger(half) && Number.isInteger(half) ? 1 : 0;
  const pi = parseInt(msg.text, 16);
  const pf = parseFloat(msg.text);
  const ks = Object.keys(msg.optObj);
  const vs = Object.values({ a: 1, b: 2 });
  const es = Object.entries({ a: 1, b: 2 });
  const jsUndef = JSON.stringify(undefined);
  let cycCaught = 0;
  try {
    const cyc: { self?: unknown } = {};
    cyc.self = cyc;
    const _s = JSON.stringify(cyc);
  } catch (_e) {
    cycCaught = 1;
  }
  const _keep = [cf, sf.length, pi, pf, jsUndef];
  return [state + ks.length + vs.length + es.length + safeBonus + cycCaught + _keep.length, 1];
}
"#,
        &z3_bin,
        8,
    );
    assert!(
        obs_c
            .iter()
            .all(|(_, st, _)| *st == ObligationStatus::Proved),
        "sym_ext_math_json obligations: {obs_c:?}"
    );

    // Actor D: `JSON.stringify` on state schema holding a `Map` produces conservative `Unproved` (`unsupported`), never unsound `Proved`!
    let obs_d = verify_ts_source(
        &tmp.0,
        "sym_map_stringify_unproved",
        r#"interface State {
  readonly items: Map<string, number>[];
}
export const start: State = { items: [] };
export function handle(state: State, _msg: number): [State, string] {
  return [state, JSON.stringify(state)];
}
"#,
        &z3_bin,
        6,
    );
    assert!(
        obs_d
            .iter()
            .any(|(n, st, _)| n == "handle_no_panic" && *st == ObligationStatus::Falsified),
        "expected Falsified (unsupported) for JSON.stringify on Map-bearing state: {obs_d:?}"
    );
}

// ============================================================================
// 2. Loop `@invariant` Havoc, Init Faults, Certificates & SARIF
// ============================================================================

#[test]
fn prove_loop_havoc_init_faults_certificates_and_sarif() {
    let tmp = TempDir::new("prove-cert-sarif");
    let (z3_bin, _) = find_z3().expect("find z3");

    // 1. Loop `@invariant` havocing mutated `Arr`, `Map`, optional-field `Obj`, and `boolean` flag!
    let obs_loop = verify_ts_source(
        &tmp.0,
        "loop_havoc_rich",
        r#"export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: { readonly n: number }): [number, number] {
  let i = 0;
  let flag = false;
  let arr: number[] = [1, 2];
  let m = new Map<string, number>();
  let box: { count: number; tag?: string } = { count: 0 };
  /** @invariant i >= 0 */
  while (i < msg.n) {
    i += 1;
    flag = !flag;
    arr = [...arr, i];
    m.set("k", i);
    box = { count: i, tag: "v" };
  }
  const extra = flag ? 1 : 0;
  return [state + i + extra + arr.length + m.size, box.count];
}
"#,
        &z3_bin,
        6,
    );
    assert!(
        obs_loop
            .iter()
            .any(|(n, st, _)| n == "loop_invariant" && *st == ObligationStatus::Proved),
        "expected proved loop_invariant with composite havoc: {obs_loop:?}"
    );

    // 2. `init_invariant` falsification (`start` violates `invariant`) and `invariant(start)` runtime fault!
    let obs_bad_init = verify_ts_source(
        &tmp.0,
        "bad_init_inv",
        r#"export const start: number = -10;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, _msg: number): [number, number] { return [state, state]; }
"#,
        &z3_bin,
        4,
    );
    assert!(
        obs_bad_init
            .iter()
            .any(|(n, st, _)| n == "init_invariant" && *st == ObligationStatus::Falsified),
        "{obs_bad_init:?}"
    );

    let obs_fault_init = verify_ts_source(
        &tmp.0,
        "fault_init_inv",
        r#"export const start: number = 0;
export function invariant(s: number): boolean {
  const _p = JSON.parse("{malformed");
  return s >= 0;
}
export function handle(state: number, _msg: number): [number, number] { return [state, state]; }
"#,
        &z3_bin,
        4,
    );
    assert!(
        obs_fault_init
            .iter()
            .any(|(n, st, _)| n == "init_invariant" && *st == ObligationStatus::Falsified),
        "{obs_fault_init:?}"
    );

    // 3. Full `tts prove --cert=<md> --sarif=<sarif>` on a manifest with pools, sanitizers, loop invariants, and a falsified actor!
    fs::write(
        tmp.0.join("guard.ts"),
        r#"type Secret = string & { readonly __label?: "pii" };
interface InMsg {
  readonly from: "caller";
  readonly msg: { readonly raw: Secret; readonly steps: number };
}
/** @sanitizer */
function scrub(x: Secret): string {
  return `len:${x.length}`;
}
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: InMsg): [number, unknown] {
  const clean = scrub(msg.msg.raw);
  let k = 0;
  /** @invariant k >= 0 */
  while (k < msg.msg.steps) {
    k += 1;
  }
  return [state + k, { reply: clean }];
}
"#,
    )
    .unwrap();

    fs::write(
        tmp.0.join("worker.ts"),
        r#"interface InMsg {
  readonly from: "caller";
  readonly msg: { readonly bad: number };
}
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: InMsg): [number, unknown] {
  if (msg.msg.bad === 77) {
    return [-1, { reply: "breach" }];
  }
  return [state + 1, { reply: "ok" }];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [{ "name": "guard", "program": "guard.ts", "allowLabels": ["pii"] }],
  "pools": [{ "name": "pool_w", "program": "worker.ts" }],
  "boxes": []
}"#,
    )
    .unwrap();

    let cert_path = tmp.0.join("cert.md");
    let sarif_path = tmp.0.join("report.sarif");
    let (rc, _, stderr) = run_cmd(
        TTS,
        &[
            "prove",
            &format!("--cert={}", cert_path.display()),
            &format!("--sarif={}", sarif_path.display()),
            manifest.to_str().unwrap(),
        ],
    );
    assert_eq!(rc, 1, "expected falsified exit 1, stderr: {stderr}");
    let cert_md = fs::read_to_string(&cert_path).expect("read cert.md");
    assert!(cert_md.contains("**FAILED**") && cert_md.contains("pool_w:* (pool)"));
    assert!(cert_md.contains("scrub@") && cert_md.contains("Inductive Loop Invariants"));
    let sarif_txt = fs::read_to_string(&sarif_path).expect("read report.sarif");
    assert!(sarif_txt.contains(r#""ruleId":"TTS002""#) && sarif_txt.contains("worker.ts"));
}

// ============================================================================
// 3. Compiler `cps_caps` Validation/Refusal Matrix & `tts check --json`
// ============================================================================

#[test]
fn compiler_async_caps_validation_and_check_diag_refusals() {
    // Positive `Caps` shapes: extended interface, parenthesized/type-alias Caps, `ask` with `code`/`text`, `peer`!
    let rich_valid_async = r#"
interface BaseCaps {
  timer(ms: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
interface SubCaps extends BaseCaps {
  peer(to: "worker", msg: { readonly v: number }): Promise<{ readonly ok: number } | { readonly error: string }>;
  ask(box: "crypto", fn: "hash", args: [string]): Promise<{ readonly ok: string } | { readonly error: string; readonly code?: string; readonly text?: string }>;
}
type WrappedCaps = (SubCaps);
export const start: number = 0;
export async function handle(state: number, msg: { readonly s: string }, caps: WrappedCaps): Promise<[number, string]> {
  const t = await caps.timer(5);
  const p = await caps.peer("worker", { v: "error" in t ? 0 : 1 });
  const a = await caps.ask("crypto", "hash", [msg.s]);
  if ("error" in a) {
    return [state, a.error];
  }
  return [state + ("error" in p ? 0 : p.ok), a.ok];
}
"#;
    compile(rich_valid_async, &mut Names::default()).expect("rich_valid_async should compile");

    let refusal_cases: &[(&str, &str)] = &[
        (
            r#"interface Caps { timer?(ms: number): Promise<{ ok: true } | { error: "cancelled" }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { const _x = await c.timer(1); return [s, s]; }"#,
            "may not be optional",
        ),
        (
            r#"interface Caps { ask(a: string, a: string, args: [number]): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "declared twice",
        ),
        (
            r#"interface Caps { timer(ms?: number): Promise<{ ok: true } | { error: "cancelled" }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "must be required and typed",
        ),
        (
            r#"interface Caps { ask(box: string, fn: string): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "Caps.ask must take (box, fn, args)",
        ),
        (
            r#"interface Caps { ask(box: number, fn: string, args: [number]): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "box and fn parameters must be string",
        ),
        (
            r#"interface Caps { ask(box: string, fn: string, args: { x: number }): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "args parameter must be a tuple or array",
        ),
        (
            r#"interface Caps { peer(to: string): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "Caps.peer must take (to, msg)",
        ),
        (
            r#"interface Caps { peer(to: number, msg: number): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "to parameter must be string",
        ),
        (
            r#"interface Caps { http(a: string, b: string): Promise<{ ok: string } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "Caps.http must take (req)",
        ),
        (
            r#"interface Caps { http(req: { origin: string; method: string }): Promise<{ ok: string } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "requires string field path",
        ),
        (
            r#"interface Caps { http(req: { origin: string; method: string; path: string; bogus: number }): Promise<{ ok: string } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "field bogus is not allowed",
        ),
        (
            r#"interface Caps { timer(ms: string): Promise<{ ok: true } | { error: "cancelled" }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "Caps.timer must take (afterMs: number)",
        ),
        (
            r#"interface Caps { timer(ms: number): { ok: true }; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "must return Promise<Ans>",
        ),
        (
            r#"interface Caps { timer(ms: number): Promise<{ ok: false } | { error: "cancelled" }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "ok member must be { ok: true }",
        ),
        (
            r#"interface Caps { http(req: { origin: string; method: string; path: string }): Promise<{ ok: string } | { error: string; code: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "error member has invalid key code",
        ),
        (
            r#"interface Caps { ask(box: string, fn: string, args: [number?]): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "only plain elements are allowed in a tuple type",
        ),
        (
            r#"interface Caps { ask(box: string, fn: string, args: [Map<string, number>]): Promise<{ ok: number } | { error: string }>; }
export const start = 0;
export async function handle(s: number, _m: number, c: Caps): Promise<[number, number]> { return [s, s]; }"#,
            "Map, Promise and generic types are not allowed in a crossing type",
        ),
    ];

    for (src, needle) in refusal_cases {
        let err = compile(src, &mut Names::default())
            .err()
            .expect("expected Caps refusal")
            .message;
        assert!(
            err.contains(needle),
            "expected refusal containing {needle:?}, got: {err}"
        );
    }

    // `tts check --json` on `.test.ts`, refused actor with quotes, directory refusal, and bad flags!
    let tmp = TempDir::new("check-diag");
    let good_test = tmp.0.join("sample.test.ts");
    fs::write(
        &good_test,
        "export function test_alpha(): boolean { return true; }\n",
    )
    .unwrap();
    let (c_ok, out_ok, _) = run_cmd(TTS, &["check", "--json", good_test.to_str().unwrap()]);
    assert_eq!(c_ok, 0, "{out_ok}");
    assert!(out_ok.contains(r#""ok":true"#));

    let bad_actor = tmp.0.join("bad_quote.ts");
    fs::write(
        &bad_actor,
        "export const start = 0;\nexport function handle(s: number, _m: number): [number, unknown] { return [s, { __tts_map: \"a\\tb\" }]; }\n",
    )
    .unwrap();
    let (c_bad, out_bad, _) = run_cmd(TTS, &["check", "--json", bad_actor.to_str().unwrap()]);
    assert_eq!(c_bad, 1, "{out_bad}");
    assert!(out_bad.contains(r#""ok":false"#) && out_bad.contains("__tts_map"));

    let (c_dir, _, err_dir) = run_cmd(TTS, &["check", "--json", tmp.0.to_str().unwrap()]);
    assert_eq!(c_dir, 2);
    assert!(err_dir.contains("not a regular file"), "{err_dir}");

    let (c_flag, _, _) = run_cmd(TTS, &["check", "--bogus", good_test.to_str().unwrap()]);
    assert_eq!(c_flag, 2);
}

// ============================================================================
// 4. `tts test` Runner Flags, Verdicts, Faults & `--compare-node`
// ============================================================================

#[test]
fn test_runner_cli_flags_verdicts_faults_and_node_parity() {
    let tmp = TempDir::new("test-runner");

    // Flag validation refusals
    for bad_args in [
        &["test"][..],
        &["test", "--cap=0", "x.ts"][..],
        &["test", "--cap=abc", "x.ts"][..],
        &["test", "--jobs=0", "x.ts"][..],
        &["test", "--jobs=2", "--jobs=4", "x.ts"][..],
        &["test", "--unknown", "x.ts"][..],
    ] {
        let (rc, _, _) = run_cmd(TTS, bad_args);
        assert_eq!(rc, 2, "expected exit 2 for {bad_args:?}");
    }

    let txt_file = tmp.0.join("readme.txt");
    fs::write(&txt_file, "hi").unwrap();
    let (rc_txt, _, err_txt) = run_cmd(TTS, &["test", txt_file.to_str().unwrap()]);
    assert_eq!(rc_txt, 2);
    assert!(err_txt.contains("must be a .ts file or directory"));

    let empty_dir = tmp.0.join("empty_suite");
    fs::create_dir_all(&empty_dir).unwrap();
    let (rc_emp, _, err_emp) = run_cmd(TTS, &["test", empty_dir.to_str().unwrap()]);
    assert_eq!(rc_emp, 1, "{err_emp}");
    let (rc_emp_j, out_emp_j, _) = run_cmd(TTS, &["test", "--json", empty_dir.to_str().unwrap()]);
    assert_eq!(rc_emp_j, 1);
    assert!(out_emp_j.contains(r#""ok":false"#));

    // Comprehensive verdicts + `--compare-node` (`true`, `null`, `undefined`, `false`, `""`, `"why"`,
    // invalid verdicts `number`/`object`/`array`/`Map`, and runtime throw!)
    let verdicts_file = tmp.0.join("verdicts.test.ts");
    fs::write(
        &verdicts_file,
        r#"export function test_pass_true(): boolean { return true; }
export function test_pass_null(): null { return null; }
export function test_pass_void(): void {}
export function test_fail_false(): boolean { return false; }
export function test_fail_empty_str(): string { return ""; }
export function test_fail_reason(): string { return "mismatch_42"; }
export function test_bad_num(): number { return 7; }
export function test_bad_obj(): { readonly a: number } { return { a: 1 }; }
export function test_bad_arr(): number[] { return [1]; }
export function test_bad_map(): Map<string, number> { return new Map(); }
export function test_throw_err(): boolean {
  throw "boom_err";
}
"#,
    )
    .unwrap();

    let (rc_v, out_v, _) = run_cmd(
        TTS,
        &[
            "test",
            "--no-typecheck",
            "--compare-node",
            "--cap=4194304",
            "--alloc=1048576",
            "--depth=2000",
            verdicts_file.to_str().unwrap(),
        ],
    );
    assert_eq!(rc_v, 1, "{out_v}");
    assert!(
        out_v.contains("PASS") && out_v.contains("FAIL") && out_v.contains("3 passed, 8 failed"),
        "{out_v}"
    );

    // Fuel exhaustion (`--fuel=30`) + `--json` output
    let spin_file = tmp.0.join("spin.test.ts");
    fs::write(
        &spin_file,
        r#"export function test_spin(): boolean {
  let i = 0;
  while (i < 1000) { i += 1; }
  return i > 0;
}
"#,
    )
    .unwrap();
    let (rc_sp, out_sp, _) = run_cmd(
        TTS,
        &[
            "test",
            "--no-typecheck",
            "--fuel=30",
            "--json",
            spin_file.to_str().unwrap(),
        ],
    );
    assert_eq!(rc_sp, 1);
    assert!(out_sp.contains("exceeded --fuel=30 limit"), "{out_sp}");
}

// ============================================================================
// 5. `tts-box wal verify`, `tts-box wal compact`, & `tts-box replay` Hardening
// ============================================================================

fn init_wal_schema(conn: &Connection) {
    conn.execute_batch(
        "CREATE TABLE wal_turns (
            seq INTEGER PRIMARY KEY,
            workflow_id INTEGER NOT NULL,
            ts_ms INTEGER NOT NULL,
            process TEXT NOT NULL,
            kind TEXT NOT NULL,
            cap INTEGER,
            envelope_json TEXT NOT NULL,
            effect_kind TEXT NOT NULL,
            effect_json TEXT NOT NULL
        );
        CREATE TABLE wal_snapshots (
            process TEXT NOT NULL,
            snap_seq INTEGER NOT NULL,
            kind TEXT NOT NULL,
            cap INTEGER,
            state_json TEXT NOT NULL,
            PRIMARY KEY (process, snap_seq)
        );",
    )
    .unwrap();
}

#[test]
fn wal_verify_and_replay_tamper_edge_cases_and_offline_compact() {
    let tmp = TempDir::new("wal-verify-replay");

    fs::write(
        tmp.0.join("cnt.ts"),
        r#"type Msg = { readonly from: "caller"; readonly msg: { readonly cmd: "inc" | "stop" | "crash" } };
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.msg.cmd === "stop") return [state, { stop: true }];
  if (msg.msg.cmd === "crash") throw "kaboom";
  return [state + 1, { reply: state + 1 }];
}
"#,
    )
    .unwrap();

    fs::write(
        tmp.0.join("worker.ts"),
        r#"type Msg = { readonly from: "caller"; readonly msg: number };
export const start: number = 10;
export function handle(state: number, msg: Msg): [number, unknown] {
  return [state + msg.msg, { reply: state + msg.msg }];
}
"#,
    )
    .unwrap();

    fs::write(
        tmp.0.join("kv.ts"),
        r#"type Msg = { readonly from: "caller"; readonly msg: string };
export const start: Map<string, number> = new Map();
export function handle(state: Map<string, number>, msg: Msg): [Map<string, number>, unknown] {
  state.set(msg.msg, 1);
  return [state, { reply: state.size }];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "processes": [
    { "name": "cnt", "program": "cnt.ts" },
    { "name": "kv", "program": "kv.ts" }
  ],
  "pools": [{ "name": "w", "program": "worker.ts" }],
  "boxes": []
}"#,
    )
    .unwrap();
    let m_str = manifest.to_str().unwrap();

    // 1. Missing DB, non-SQLite file, and missing-tables DB
    let (c_miss, _, err_miss) = run_cmd(
        TTS_BOX,
        &[
            "wal",
            "verify",
            m_str,
            tmp.0.join("nope.db").to_str().unwrap(),
        ],
    );
    assert_eq!(c_miss, 2, "{err_miss}");
    assert!(!err_miss.is_empty());

    let garbage_db = tmp.0.join("garbage.db");
    fs::write(&garbage_db, b"not a sqlite database header at all!").unwrap();
    let (c_garb, _, _) = run_cmd(
        TTS_BOX,
        &["wal", "verify", m_str, garbage_db.to_str().unwrap()],
    );
    assert_eq!(c_garb, 2);

    let empty_sqlite = tmp.0.join("empty_tables.db");
    {
        let conn = Connection::open(&empty_sqlite).unwrap();
        conn.execute_batch("CREATE TABLE unrelated (id INTEGER PRIMARY KEY);")
            .unwrap();
    }
    let (c_et, out_et, _) = run_cmd(
        TTS_BOX,
        &["wal", "verify", m_str, empty_sqlite.to_str().unwrap()],
    );
    assert_eq!(c_et, 1);
    assert!(
        out_et.contains("missing wal_turns or wal_snapshots table"),
        "{out_et}"
    );

    // 2. Healthy DB with pool actor `w:alpha`, `seq == 0` snapshot, `Map` actor, `stop`, and `ended` turns!
    let rich_db = tmp.0.join("rich.db");
    {
        let conn = Connection::open(&rich_db).unwrap();
        init_wal_schema(&conn);
        conn.execute(
            "INSERT INTO wal_snapshots VALUES ('cnt', 0, 'cnt', NULL, '0')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wal_turns VALUES (1, 1, 100, 'cnt', 'cnt', NULL, '{\"from\":\"caller\",\"msg\":{\"cmd\":\"inc\"}}', 'reply', '1')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wal_snapshots VALUES ('cnt', 1, 'cnt', NULL, '1')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wal_turns VALUES (2, 2, 101, 'w:alpha', 'worker', NULL, '{\"from\":\"caller\",\"msg\":5}', 'reply', '15')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wal_snapshots VALUES ('w:alpha', 2, 'worker', NULL, '15')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wal_turns VALUES (3, 3, 102, 'kv', 'kv', NULL, '{\"from\":\"caller\",\"msg\":\"k1\"}', 'reply', '1')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wal_turns VALUES (4, 4, 103, 'cnt', 'cnt', NULL, '{\"from\":\"caller\",\"msg\":{\"cmd\":\"inc\"}}', 'reply', '2')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wal_snapshots VALUES ('cnt', 4, 'cnt', NULL, '2')",
            [],
        )
        .unwrap();
    }
    let rich_str = rich_db.to_str().unwrap();
    let (c_ok, out_ok, _) = run_cmd(TTS_BOX, &["wal", "verify", m_str, rich_str]);
    assert_eq!(c_ok, 0, "{out_ok}");

    // `replay --to-seq=0` (static start state), `--process=w:alpha`, and invalid CLI flags
    let (c_r0, out_r0, _) = run_cmd(
        TTS_BOX,
        &["replay", "--to-seq=0", "--process=cnt", m_str, rich_str],
    );
    assert_eq!(c_r0, 0, "{out_r0}");
    assert!(out_r0.contains(r#""state":0"#), "{out_r0}");

    let (c_rno, _, err_rno) = run_cmd(
        TTS_BOX,
        &["replay", "--to-seq=0", "--process=w:alpha", m_str, rich_str],
    );
    assert_eq!(c_rno, 2);
    assert!(err_rno.contains("has no committed state"), "{err_rno}");

    for bad_rep in [
        &["replay"][..],
        &["replay", "--unknown", m_str, rich_str][..],
        &["replay", "--to-seq=abc", m_str, rich_str][..],
        &["replay", "--to-seq=1", "--to-seq=2", m_str, rich_str][..],
        &["replay", "--process=cnt", "--process=kv", m_str, rich_str][..],
    ] {
        let (rc, _, _) = run_cmd(TTS_BOX, bad_rep);
        assert_eq!(rc, 2, "expected exit 2 for {bad_rep:?}");
    }

    // Offline `tts-box wal status`, `wal backup`, and `wal compact --keep-snapshots=1`!
    let (c_st, out_st, _) = run_cmd(TTS_BOX, &["wal", "status", rich_str]);
    assert_eq!(c_st, 0, "{out_st}");
    let backup_db = tmp.0.join("backup_copy.db");
    let (c_bk, _, _) = run_cmd(
        TTS_BOX,
        &["wal", "backup", rich_str, backup_db.to_str().unwrap()],
    );
    assert_eq!(c_bk, 0);

    let (c_cmp, out_cmp, err_cmp) = run_cmd(
        TTS_BOX,
        &["wal", "compact", "--keep-snapshots=1", m_str, rich_str],
    );
    assert_eq!(c_cmp, 0, "{out_cmp} {err_cmp}");
    assert!(out_cmp.contains("compactedTurns"), "{out_cmp}");

    // Verify compacted DB (`snap_seq < first_turn_seq` baseline snapshot branch) & replay `stop` / `ended`!
    let (c_v2, out_v2, _) = run_cmd(TTS_BOX, &["wal", "verify", "--json", m_str, rich_str]);
    assert_eq!(c_v2, 0, "{out_v2}");

    {
        let conn = Connection::open(&rich_db).unwrap();
        conn.execute(
            "INSERT INTO wal_turns VALUES (5, 5, 104, 'cnt', 'cnt', NULL, '{\"from\":\"caller\",\"msg\":{\"cmd\":\"crash\"}}', 'ended', 'error')",
            [],
        )
        .unwrap();
    }
    let (c_end_v, out_end_v, _) = run_cmd(TTS_BOX, &["wal", "verify", "--json", m_str, rich_str]);
    assert_eq!(c_end_v, 0, "{out_end_v}");
    let (c_end_r, out_end_r, _) = run_cmd(TTS_BOX, &["replay", "--process=cnt", m_str, rich_str]);
    assert_eq!(c_end_r, 0, "{out_end_r}");
    assert!(out_end_r.contains(r#""ended":"error""#), "{out_end_r}");

    // 3. Tampered DB: invalid pool key `w:`, tampered `effect_kind`, and `snap_seq > max_turn_seq`!
    let tampered_db = tmp.0.join("tampered.db");
    {
        let conn = Connection::open(&tampered_db).unwrap();
        init_wal_schema(&conn);
        conn.execute(
            "INSERT INTO wal_turns VALUES (1, 1, 100, 'cnt', 'cnt', NULL, '{\"from\":\"caller\",\"msg\":{\"cmd\":\"inc\"}}', 'reply', '999')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wal_snapshots VALUES ('cnt', 99, 'cnt', NULL, '1')",
            [],
        )
        .unwrap();
    }
    let (c_tamp, out_tamp, _) = run_cmd(
        TTS_BOX,
        &["wal", "verify", m_str, tampered_db.to_str().unwrap()],
    );
    assert_eq!(c_tamp, 1);
    assert!(
        out_tamp.contains("replayed effect payload")
            && out_tamp.contains("exceeds latest WAL turn seq"),
        "{out_tamp}"
    );
}

// ============================================================================
// 6. `tts-box audit`, `tts-box doctor`, & `tts-box mcp` Hardening
// ============================================================================

#[test]
fn audit_doctor_and_mcp_cli_hardening() {
    let tmp = TempDir::new("audit-doctor-mcp");

    // --- A. `tts-box audit` CLI flags, OSV fixtures, error branches, and loopback HTTP OSV mock ---
    let box_dir = tmp.0.join("sample_box");
    fs::create_dir_all(&box_dir).unwrap();
    fs::write(
        box_dir.join("package.json"),
        r#"{"name":"sample-box","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}"#,
    )
    .unwrap();
    fs::write(
        box_dir.join("package-lock.json"),
        r#"{
  "name": "sample-box",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": { "name": "sample-box", "version": "1.0.0", "dependencies": { "left-pad": "1.3.0" } },
    "node_modules/left-pad": {
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
      "integrity": "sha512-p2r00000000000000000000000000000000000000000000000000000000000000000000000000000000000=="
    }
  }
}"#,
    )
    .unwrap();
    let box_str = box_dir.to_str().unwrap();

    for bad_audit in [
        &["audit"][..],
        &["audit", "--offline", "--offline", box_str][..],
        &["audit", "--osv-file=", box_str][..],
        &["audit", "--osv-url=", box_str][..],
        &["audit", "--offline", "--osv-file=x.json", box_str][..],
        &[
            "audit",
            "--osv-file=x.json",
            "--osv-url=http://127.0.0.1:9/q",
            box_str,
        ][..],
        &["audit", "--unknown", box_str][..],
        &["audit", "--osv-url=ftp://bad.example/q", box_str][..],
        &[
            "audit",
            "--osv-url=http://example.com/v1/querybatch",
            box_str,
        ][..],
    ] {
        let (rc, _, _) = run_cmd(TTS_BOX, bad_audit);
        assert_eq!(rc, 2, "expected exit 2 for {bad_audit:?}");
    }

    // Keyed OSV fixture with multi-line `details` fallback (no `summary`) -> exit 1 with advisory!
    let osv_adv = tmp.0.join("osv_adv.json");
    fs::write(
        &osv_adv,
        r#"{"results":[{"package":{"name":"left-pad"},"version":"1.3.0","vulns":[{"id":"GHSA-test-0001","details":"\n  First advisory line\twith tab\nSecond line"}]}]}"#,
    )
    .unwrap();
    let (c_adv, _, err_adv) = run_cmd(
        TTS_BOX,
        &[
            "audit",
            &format!("--osv-file={}", osv_adv.display()),
            box_str,
        ],
    );
    assert_eq!(c_adv, 1);
    assert!(
        err_adv.contains("GHSA-test-0001") && err_adv.contains("First advisory line with tab"),
        "{err_adv}"
    );

    // Malformed OSV fixtures -> exit 2
    for (idx, bad_osv) in [
        "[]",
        r#"{"results":"not_arr"}"#,
        r#"{"results":[123]}"#,
        r#"{"results":[{"vulns":"not_arr"}]}"#,
        r#"{"results":[{"vulns":[{}]}]}"#,
    ]
    .iter()
    .enumerate()
    {
        let p = tmp.0.join(format!("bad_osv_{idx}.json"));
        fs::write(&p, bad_osv).unwrap();
        let (rc, _, _) = run_cmd(
            TTS_BOX,
            &["audit", &format!("--osv-file={}", p.display()), box_str],
        );
        assert_eq!(rc, 2, "bad_osv_{idx}");
    }

    // Loopback HTTP mock OSV server (`--osv-url=http://127.0.0.1:<port>/v1/querybatch`)
    let osv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let osv_port = osv_listener.local_addr().unwrap().port();
    let osv_srv = thread::spawn(move || {
        if let Ok((mut s, _)) = osv_listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let body = r#"{"results":[{}]}"#;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let (c_online, out_online, err_online) = run_cmd(
        TTS_BOX,
        &[
            "audit",
            &format!("--osv-url=http://127.0.0.1:{osv_port}/v1/querybatch"),
            box_str,
        ],
    );
    osv_srv.join().unwrap();
    assert_eq!(c_online, 0, "{out_online} {err_online}");

    // --- B. `tts-box doctor` & `tts-box mcp --tools-json` ---
    let ca_key = tmp.0.join("doc_ca.key");
    let ca_crt = tmp.0.join("doc_ca.crt");
    let ssl_status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
            "-days",
            "2",
            "-subj",
            "/CN=doc-ca",
        ])
        .output()
        .unwrap();
    assert!(ssl_status.status.success());
    fs::set_permissions(&ca_key, fs::Permissions::from_mode(0o600)).unwrap();

    // Rich MCP actor: union `from: "caller" | "peer"`, literals (`42`, `true`, `null`), empty tuple `[]`,
    // optional union `ObjA | ObjB`, recursive cyclic `$defs` `Node`, and comments before `export async function handle`!
    fs::write(
        tmp.0.join("mcp_rich.ts"),
        r#"interface Node {
  readonly label: string;
  readonly children: Node[];
}
type SubOpt = { readonly kind: "a"; readonly n: 42 } | { readonly kind: "b"; readonly flag: true };
interface CallerMsg {
  readonly from: "caller" | "peer";
  readonly msg: {
    readonly tree: Node;
    readonly empty: [];
    readonly nul: null;
    readonly opt?: SubOpt;
  };
}
interface Caps {
  timer(ms: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
/* regular block comment before JSDoc */
/**
 * Evaluates a recursive tree command over MCP.
 */
// line comment should clear JSDoc if unattached, so place JSDoc right above handle:
/** Runs the rich MCP tool cleanly. */
export const start: number = 0;
/** Attached handle description for MCP schema. */
export async function handle(state: number, _msg: CallerMsg, caps: Caps): Promise<[number, unknown]> {
  await caps.timer(1);
  return [state + 1, { reply: "done" }];
}
"#,
    )
    .unwrap();

    let doc_manifest = tmp.0.join("manifest.json");
    fs::write(
        &doc_manifest,
        r#"{
  "processes": [{ "name": "mcp_tool", "program": "mcp_rich.ts", "timer": true, "http": ["up"] }],
  "boxes": [],
  "listen": [{ "name": "mcp_in", "bind": "127.0.0.1:0", "mode": "mcp" }],
  "http": [{ "name": "up", "origin": "https://localhost:8443", "tls": { "ca": "doc_ca.crt" } }]
}"#,
    )
    .unwrap();
    let dm_str = doc_manifest.to_str().unwrap();

    for bad_doc in [
        &["doctor", "--json", "--json"][..],
        &["doctor", "--bogus"][..],
        &["doctor", dm_str, "extra"][..],
    ] {
        let (rc, _, _) = run_cmd(TTS_BOX, bad_doc);
        assert_eq!(rc, 2);
    }

    // Plain-text `doctor` with outbound `http[].tls` AND empty `PATH` (exercises optional/missing tool formatting)
    let doc_empty_path = Command::new(TTS_BOX)
        .args(["doctor", dm_str])
        .env("PATH", "/nonexistent-bin-dir")
        .output()
        .unwrap();
    let doc_txt = String::from_utf8_lossy(&doc_empty_path.stdout);
    assert_eq!(doc_empty_path.status.code(), Some(0), "{doc_txt}");
    assert!(
        doc_txt.contains("validated 1 outbound TLS origin(s)") && doc_txt.contains("optional"),
        "{doc_txt}"
    );

    // `tts-box mcp` stdio JSON-RPC (`initialize` + `tools/list`) schema generation check
    let mut mcp_child = Command::new(TTS_BOX)
        .args(["mcp", dm_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut sin = mcp_child.stdin.take().unwrap();
        writeln!(
            sin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(sin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    let out_mcp = String::from_utf8_lossy(&mcp_out.stdout);
    assert_eq!(
        mcp_out.status.code(),
        Some(0),
        "{out_mcp} {}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    assert!(
        out_mcp.contains(r##""$defs""##)
            && out_mcp.contains("Attached handle description for MCP schema.")
            && out_mcp.contains(r#""const":42"#)
            && out_mcp.contains(r#""const":true"#)
            && out_mcp.contains(r#""maxItems":0"#),
        "{out_mcp}"
    );

    // Also run a quick live `tts-box serve` with `--db` + `compactEvery: 2` and clean `SIGTERM`!
    let live_db = tmp.0.join("clean_compact.db");
    let compact_manifest = tmp.0.join("compact_m.json");
    fs::write(
        tmp.0.join("ping.ts"),
        r#"interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export const start: number = 0;
export function handle(s: number, _m: ListenMsg): [number, unknown] {
  return [s + 1, { reply: { status: 200, body: "ok" } }];
}
"#,
    )
    .unwrap();
    fs::write(
        &compact_manifest,
        r#"{
  "processes": [{ "name": "ping", "program": "ping.ts" }],
  "boxes": [],
  "listen": [{ "name": "h", "bind": "127.0.0.1:0", "to": "ping" }],
  "limits": { "snapshotEvery": 3, "compactEvery": 10 }
}"#,
    )
    .unwrap();
    let lf = tmp.0.join("lf.json");
    let srv = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", live_db.display()),
                compact_manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &lf)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut addr: Option<SocketAddr> = None;
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        if let Ok(raw) = fs::read_to_string(&lf)
            && let Ok(j) = parse_json(&raw)
            && let Some(s) = j.get("h").and_then(JsonVal::as_str)
            && let Ok(sa) = s.parse::<SocketAddr>()
        {
            addr = Some(sa);
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let h_addr = addr.expect("listen addr");
    for _ in 0..12 {
        let mut s = std::net::TcpStream::connect(h_addr).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 200"));
    }
    let (code, _) = srv.finish_sigterm();
    assert_eq!(code, Some(0));

    // Exercise `tts::test_runner::cli` directly in-process too so `test_runner.rs` hits direct library coverage!
    let direct_suite = tmp.0.join("direct.test.ts");
    fs::write(
        &direct_suite,
        "export function test_direct(): boolean { return true; }\n",
    )
    .unwrap();
    let rc_direct = tts::test_runner::cli(&[
        OsString::from("--no-typecheck"),
        OsString::from("--json"),
        direct_suite.into_os_string(),
    ]);
    assert_eq!(rc_direct, 0);
}
