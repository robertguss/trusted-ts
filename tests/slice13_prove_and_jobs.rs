//! Integration tests for `v0.13.0` PR 13.3:
//! Z3 symbolic exception unwinding (`crates/tts-prove/src/unwind_sym.rs`), non-catchable
//! `End::Unsupported` soundness inside `try`/`catch`, `finally` state-invariant preservation
//! vs violation, loop induction across `try`/`catch`, taint blocking across `throw`/`catch`,
//! and deterministic parallel multi-actor `tts prove --jobs=<n>` with concurrent `--cache`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use tts::sim::manifest_spec::{JsonVal, parse_json};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s13-prove-{tag}-{}-{id}", std::process::id()));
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

fn run_prove(args: &[&str], env_cache: Option<&Path>) -> (i32, String, String) {
    let mut cmd = Command::new(tts_bin());
    cmd.arg("prove").args(args);
    if let Some(dir) = env_cache {
        cmd.env("TTS_PROVE_CACHE", dir);
    } else {
        cmd.env_remove("TTS_PROVE_CACHE");
    }
    let out = cmd.output().expect("spawn tts prove");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn prove_verifies_caught_json_parse_null_deref_and_cross_frame_unwind() {
    let tmp = TempDir::new("caught-verified");

    // Caught JSON.parse + typeof narrowing + null deref (`v.field` on JSON `null`) + cross-frame throw
    let safe_actor = tmp.0.join("safe_actor.ts");
    fs::write(
        &safe_actor,
        r#"interface Msg {
  readonly raw: string;
  readonly code: string;
}
export const start: number = 0;
export function invariant(state: number): boolean {
  return state >= 0;
}

function deepThrow(code: string, log: string[]): number {
  try {
    log.push("deep");
    if (code === "num") {
      throw 42;
    }
    throw { tag: code };
  } finally {
    log.push("deep_fin");
  }
}

function midCall(code: string, log: string[]): number {
  try {
    return deepThrow(code, log);
  } finally {
    log.push("mid_fin");
  }
}

export function handle(state: number, msg: Msg): [number, string] {
  let parsedTag = "none";
  try {
    const v = JSON.parse(msg.raw);
    if (typeof v === "string") {
      parsedTag = "s:" + v;
    } else if (typeof v === "number") {
      parsedTag = "n";
    } else if (typeof v === "boolean") {
      parsedTag = v ? "t" : "f";
    } else {
      // Covers both `v === null` (where `v.field` faults with catchable End::Error!) and object/array!
      const _probe: unknown = v.field;
      parsedTag = "obj";
    }
  } catch (err) {
    parsedTag = typeof err === "object" && err !== null ? "caught_err" : "other";
  }

  const log: string[] = [];
  let unwindTag = "ok";
  try {
    midCall(msg.code, log);
  } catch (e) {
    unwindTag = typeof e === "number" ? "caught_num" : "caught_obj";
  } finally {
    log.push("outer_fin");
  }

  return [state + 1, parsedTag + ":" + unwindTag + ":" + log.length];
}
"#,
    )
    .expect("write final safe_actor.ts");

    let (code, out, err) = run_prove(&["--json", safe_actor.to_str().unwrap()], None);
    assert_eq!(code, 0, "safe_actor failed: stderr={err}\nstdout={out}");
    let j = parse_json(out.trim()).expect("valid json");
    assert_eq!(j.get("ok").and_then(JsonVal::as_bool), Some(true));
    let actors = j.get("actors").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(
        actors[0].get("status").and_then(JsonVal::as_str),
        Some("VERIFIED")
    );
}

#[test]
fn prove_falsifies_uncaught_throw_and_uncatchable_unsupported_inside_try() {
    let tmp = TempDir::new("falsified-cases");

    // 1. Uncaught throw propagating through try/finally -> FALSIFIED with VM confirmation
    let uncaught = tmp.0.join("uncaught_finally.ts");
    fs::write(
        &uncaught,
        r#"interface Msg { readonly trigger: boolean }
export const start: number = 0;
function helper(trigger: boolean): number {
  let clean = 0;
  try {
    if (trigger) {
      throw "boom";
    }
    return 1;
  } finally {
    clean += 1;
  }
}
export function handle(state: number, msg: Msg): [number, number] {
  return [state + helper(msg.trigger), state];
}
"#,
    )
    .unwrap();

    let (uc_code, uc_out, uc_err) = run_prove(&[uncaught.to_str().unwrap()], None);
    assert_eq!(uc_code, 1, "expected exit 1: {uc_out} / {uc_err}");
    assert!(
        uc_err.contains("FALSIFIED obligation handle_no_panic"),
        "stderr:\n{uc_err}"
    );
    assert!(
        uc_err.contains(r#""reason":"error""#),
        "expected VM error confirmation:\n{uc_err}"
    );

    // 2. End::Unsupported inside try/catch (OOB array write & negative repeat) -> NEVER catchable!
    for (name, body) in [
        (
            "unsup_oob_write.ts",
            "const arr: number[] = [1, 2];\n    arr[msg.n] = 9;\n    return [state + 1, 1];",
        ),
        (
            "unsup_neg_index.ts",
            "const arr: number[] = [1, 2];\n    const x = arr[msg.n] ?? 0;\n    return [state + 1, x];",
        ),
        (
            "unsup_bad_repeat.ts",
            "const s = \"a\".repeat(msg.n);\n    return [state + 1, s.length];",
        ),
    ] {
        let f = tmp.0.join(name);
        fs::write(
            &f,
            format!(
                "interface Msg {{ readonly n: number }}\n\
                 export const start: number = 0;\n\
                 export function handle(state: number, msg: Msg): [number, number] {{\n\
                   try {{\n    {body}\n  }} catch {{\n    return [state + 1, 0];\n  }}\n\
                 }}\n"
            ),
        )
        .unwrap();
        let (fc, fout, ferr) = run_prove(&["--json", f.to_str().unwrap()], None);
        assert_eq!(fc, 1, "{name} must falsify (got {fc}): {fout} / {ferr}");
        assert!(
            fout.contains(r#""status":"FALSIFIED""#),
            "{name} expected FALSIFIED: {fout}"
        );
    }
}

#[test]
fn prove_distinguishes_finally_preserving_vs_violating_state_and_loop_invariants() {
    let tmp = TempDir::new("finally-inv");

    // 1. `finally` preserving state invariant on both normal and exception paths -> VERIFIED
    let fin_ok = tmp.0.join("fin_ok.ts");
    fs::write(
        &fin_ok,
        r#"interface State { count: number }
interface Msg { readonly fail: boolean }
export const start: State = { count: 0 };
export function invariant(s: State): boolean {
  return s.count >= 0;
}
export function handle(state: State, msg: Msg): [State, number] {
  try {
    if (msg.fail) {
      throw "err";
    }
    state.count += 2;
  } catch {
    state.count += 1;
  } finally {
    state.count += 1;
  }
  return [state, state.count];
}
"#,
    )
    .unwrap();
    let (ok_c, ok_out, ok_err) = run_prove(&["--json", fin_ok.to_str().unwrap()], None);
    assert_eq!(ok_c, 0, "fin_ok failed: {ok_err} / {ok_out}");
    assert!(ok_out.contains(r#""status":"VERIFIED""#));

    // 2. `finally` mutating returned state object after `return` to violate invariant -> FALSIFIED!
    let fin_bad = tmp.0.join("fin_bad.ts");
    fs::write(
        &fin_bad,
        r#"interface State { count: number }
interface Msg { readonly corrupt: boolean }
export const start: State = { count: 0 };
export function invariant(s: State): boolean {
  return s.count >= 0;
}
export function handle(state: State, msg: Msg): [State, number] {
  try {
    state.count += 1;
    return [state, state.count];
  } finally {
    if (msg.corrupt) {
      state.count = -1;
    }
  }
}
"#,
    )
    .unwrap();
    let (bad_c, _, bad_err) = run_prove(&[fin_bad.to_str().unwrap()], None);
    assert_eq!(bad_c, 1, "fin_bad must falsify:\n{bad_err}");
    assert!(
        bad_err.contains("FALSIFIED obligation inductive_invariant"),
        "expected inductive_invariant falsification:\n{bad_err}"
    );
    assert!(
        bad_err.contains("invariant_violated"),
        "expected VM confirmation of invariant_violated:\n{bad_err}"
    );

    // 3. Inducted bounded-counter loop throwing out to enclosing catch that breaks invariant -> FALSIFIED!
    let loop_throw_bad = tmp.0.join("loop_throw_bad.ts");
    fs::write(
        &loop_throw_bad,
        r#"interface Msg { readonly n: number }
export const start: number = 0;
export function invariant(s: number): boolean {
  return s >= 0;
}
export function handle(state: number, msg: Msg): [number, number] {
  if (!Number.isFinite(msg.n) || msg.n < 0) {
    return [state, 0];
  }
  try {
    let acc = 0;
    for (let i = 0; i < msg.n; i++) {
      if (i === 25) {
        throw "bail";
      }
      acc += 1;
    }
    return [state + acc, acc];
  } catch {
    return [-1, 0];
  }
}
"#,
    )
    .unwrap();
    let (lb_c, lb_out, lb_err) = run_prove(&["--json", loop_throw_bad.to_str().unwrap()], None);
    assert_eq!(
        lb_c, 1,
        "loop_throw_bad must never drop loop-exit exception path: {lb_out} / {lb_err}"
    );
    assert!(lb_out.contains(r#""status":"FALSIFIED""#), "got {lb_out}");

    // 4. Inducted loop with caught exception inside body + safe enclosing catch -> VERIFIED!
    let loop_throw_ok = tmp.0.join("loop_throw_ok.ts");
    fs::write(
        &loop_throw_ok,
        r#"interface Msg { readonly items: string[] }
export const start: number = 0;
export function invariant(s: number): boolean {
  return s >= 0;
}
export function handle(state: number, msg: Msg): [number, number] {
  let okCount = 0;
  /** @invariant okCount >= 0 && i >= 0 && i <= msg.items.length */
  for (let i = 0; i < msg.items.length; i++) {
    try {
      const raw = msg.items[i] ?? "";
      JSON.parse(raw);
      okCount += 1;
    } catch {
      okCount += 0;
    }
  }
  return [state + okCount, okCount];
}
"#,
    )
    .unwrap();
    let (lo_c, lo_out, lo_err) = run_prove(&["--json", loop_throw_ok.to_str().unwrap()], None);
    assert_eq!(lo_c, 0, "loop_throw_ok failed: {lo_err} / {lo_out}");
    assert!(lo_out.contains(r#""status":"VERIFIED""#), "got {lo_out}");
}

#[test]
fn prove_refuses_taint_laundering_across_throw_catch_and_validates_jobs_cli() {
    let tmp = TempDir::new("taint-and-cli");

    let taint_actor = tmp.0.join("taint_throw.ts");
    fs::write(
        &taint_actor,
        r#"type Secret = string & { readonly __label?: "secret" };
interface Msg { readonly secret: Secret }
export const start: number = 0;
function launder(x: Secret): string {
  throw x;
}
export function handle(state: number, msg: Msg): [number, string] {
  try {
    return [state + 1, launder(msg.secret)];
  } catch (e) {
    return [state + 1, typeof e === "string" ? e : "none"];
  }
}
"#,
    )
    .unwrap();
    let (tc, tout, terr) = run_prove(&["--json", taint_actor.to_str().unwrap()], None);
    assert_eq!(tc, 1, "expected taint refusal: {tout} / {terr}");
    assert!(tout.contains(r#""status":"TAINT_REFUSED""#), "got {tout}");

    for bad_flag in [
        "--jobs=0",
        "--jobs=65",
        "--jobs=-1",
        "--jobs=abc",
        "--jobs=",
    ] {
        let (code, out, err) = run_prove(&[bad_flag, "corpus/verified_escrow.ts"], None);
        assert_eq!(
            code, 2,
            "expected exit 2 for {bad_flag}, got {code}: {out} / {err}"
        );
        assert!(out.is_empty(), "stdout must be empty on bad {bad_flag}");
        assert!(err.contains("--jobs"), "stderr missing --jobs: {err}");
    }
}

#[test]
fn prove_parallel_jobs_is_bit_identical_and_cache_safe_across_verdicts() {
    let tmp = TempDir::new("parallel-jobs");

    let a1 = tmp.0.join("alpha.ts");
    let a2 = tmp.0.join("beta.ts");
    let a3 = tmp.0.join("gamma.ts");
    let a4 = tmp.0.join("delta.ts");

    fs::write(
        &a1,
        r#"interface Msg { readonly raw: string }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(s: number, m: Msg): [number, string] {
  try {
    const v: unknown = JSON.parse(m.raw);
    return [s + 1, typeof v === "string" ? v : "ok"];
  } catch {
    return [s + 1, "bad"];
  }
}
"#,
    )
    .unwrap();

    fs::write(
        &a2,
        r#"interface Msg { readonly xs: number[] }
export const start: number = 1;
export function invariant(s: number): boolean { return s >= 1; }
export function handle(s: number, m: Msg): [number, number] {
  let c = 0;
  /** @invariant c >= 0 && i >= 0 && i <= m.xs.length */
  for (let i = 0; i < m.xs.length; i++) {
    c += 1;
  }
  return [s + c, c];
}
"#,
    )
    .unwrap();

    fs::write(
        &a3,
        r#"interface Msg { readonly flag: boolean }
export const start: { total: number } = { total: 0 };
export function invariant(s: { total: number }): boolean { return s.total >= 0; }
function failIf(flag: boolean): number {
  if (flag) { throw "boom"; }
  return 2;
}
export function handle(s: { total: number }, m: Msg): [{ total: number }, number] {
  try {
    s.total += failIf(m.flag);
  } catch {
    s.total += 1;
  } finally {
    s.total += 1;
  }
  return [s, s.total];
}
"#,
    )
    .unwrap();

    fs::write(
        &a4,
        r#"interface Msg { readonly delta: number }
export const start: number = 10;
export function invariant(s: number): boolean { return s >= 0 && s <= 1000; }
export function handle(s: number, m: Msg): [number, number] {
  if (m.delta >= 0 && s + m.delta <= 1000) {
    return [s + m.delta, s + m.delta];
  }
  return [s, s];
}
"#,
    )
    .unwrap();

    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "version": 1,
  "boxes": [],
  "processes": {
    "alpha": { "program": "./alpha.ts" },
    "beta": { "program": "./beta.ts" },
    "gamma": { "program": "./gamma.ts" },
    "delta": { "program": "./delta.ts" }
  }
}
"#,
    )
    .unwrap();
    let mf = manifest.to_str().unwrap();

    // 1. Human output bit-for-bit parity: --jobs=1 vs --jobs=2 vs --jobs=4
    let (hc1, ho1, he1) = run_prove(&["--jobs=1", mf], None);
    let (hc2, ho2, he2) = run_prove(&["--jobs=2", mf], None);
    let (hc4, ho4, he4) = run_prove(&["--jobs=4", mf], None);
    assert_eq!((hc1, hc2, hc4), (0, 0, 0), "human runs failed: {he1}");
    assert_eq!(ho1, ho2, "human stdout --jobs=1 vs --jobs=2");
    assert_eq!(ho1, ho4, "human stdout --jobs=1 vs --jobs=4");
    assert_eq!(he1, he2, "human stderr --jobs=1 vs --jobs=2");
    assert_eq!(he1, he4, "human stderr --jobs=1 vs --jobs=4");

    // 2. JSON + Certificate + Concurrent Cache parity (--jobs=1 cold vs --jobs=4 cold-write vs --jobs=4 warm)
    let cert_j1 = tmp.0.join("cert_j1.md");
    let cert_j2 = tmp.0.join("cert_j2.md");
    let cert_j4_cold = tmp.0.join("cert_j4_cold.md");
    let cert_j4_warm = tmp.0.join("cert_j4_warm.md");
    let cache_dir = tmp.0.join("cache");

    let (jc1, jo1, je1) = run_prove(
        &[
            "--jobs=1",
            "--json",
            &format!("--cert={}", cert_j1.display()),
            mf,
        ],
        None,
    );
    let (jc2, jo2, je2) = run_prove(
        &[
            "--jobs=2",
            "--json",
            &format!("--cert={}", cert_j2.display()),
            mf,
        ],
        None,
    );
    let cflag = format!("--cache={}", cache_dir.display());
    let (jc4, jo4, je4) = run_prove(
        &[
            "--jobs=4",
            "--json",
            &cflag,
            &format!("--cert={}", cert_j4_cold.display()),
            mf,
        ],
        None,
    );
    assert_eq!((jc1, jc2, jc4), (0, 0, 0), "{je1} / {je2} / {je4}");
    assert_eq!(jo1, jo2, "JSON --jobs=1 vs --jobs=2");
    assert_eq!(jo1, jo4, "JSON --jobs=1 vs --jobs=4 cold");
    assert!(jo4.contains(r#""cached":0"#), "expected cold miss: {jo4}");

    let md1 = fs::read_to_string(&cert_j1).unwrap();
    let md2 = fs::read_to_string(&cert_j2).unwrap();
    let md4_cold = fs::read_to_string(&cert_j4_cold).unwrap();
    assert_eq!(md1, md2, "cert --jobs=1 vs --jobs=2");
    assert_eq!(md1, md4_cold, "cert --jobs=1 vs --jobs=4 cold");

    // Verify zero leftover `.tmp-*` files in concurrent cache directory
    let entries: Vec<String> = fs::read_dir(&cache_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries.len(),
        4,
        "expected 4 cached actor files: {entries:?}"
    );
    assert!(
        entries
            .iter()
            .all(|n| !n.starts_with(".tmp-") && n.ends_with(".json")),
        "unexpected temp files in cache: {entries:?}"
    );

    let (wc4, wo4, we4) = run_prove(
        &[
            "--jobs=4",
            "--json",
            &cflag,
            &format!("--cert={}", cert_j4_warm.display()),
            mf,
        ],
        None,
    );
    assert_eq!(wc4, 0, "{we4}");
    assert!(
        wo4.contains(r#""cached":4"#),
        "expected 4 cache hits: {wo4}"
    );
    assert_eq!(
        md1,
        fs::read_to_string(&cert_j4_warm).unwrap(),
        "warm --jobs=4 cert diverged from cold --jobs=1 cert"
    );

    // 3. Multi-actor manifest with a FALSIFIED actor: --jobs=1 vs --jobs=4 still match bit-for-bit!
    fs::write(
        &a4,
        r#"interface Msg { readonly delta: number }
export const start: number = 10;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(s: number, m: Msg): [number, number] {
  if (m.delta < 0) {
    throw "uncaught_delta";
  }
  return [s + 1, s];
}
"#,
    )
    .unwrap();
    let fcert1 = tmp.0.join("fcert1.md");
    let fcert4 = tmp.0.join("fcert4.md");
    let (fc1, fo1, fe1) = run_prove(
        &[
            "--jobs=1",
            "--json",
            &format!("--cert={}", fcert1.display()),
            mf,
        ],
        None,
    );
    let (fc4, fo4, fe4) = run_prove(
        &[
            "--jobs=4",
            "--json",
            &format!("--cert={}", fcert4.display()),
            mf,
        ],
        None,
    );
    assert_eq!((fc1, fc4), (1, 1), "{fe1} / {fe4}");
    assert_eq!(fo1, fo4, "falsified JSON --jobs=1 vs --jobs=4");
    assert_eq!(
        fs::read_to_string(&fcert1).unwrap(),
        fs::read_to_string(&fcert4).unwrap(),
        "falsified cert --jobs=1 vs --jobs=4"
    );
}
