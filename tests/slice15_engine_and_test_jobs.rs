//! Integration tests for `v0.15.0` PR 15.1 (Slice 15 — Engine Contract v14):
//! default parameter initialisers, destructuring defaults, `**` + 32-bit bitwise/shift
//! operators & compound assignments, `reverse`/`shift`/`unshift`/`reduceRight`, 0-arg and
//! 1-arg stable `toSorted`/`sort`, Z3 symbolic domain + `tts-prove-cache-v4` + `__label`
//! taint propagation, and parallel `tts test --jobs=<n>`.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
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
        let path = std::env::temp_dir().join(format!("tts-s15-{tag}-{}-{id}", std::process::id()));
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
    compile(src, &mut Names::default())
        .err()
        .unwrap_or_else(|| panic!("expected compile refusal for:\n{src}"))
        .message
}

#[test]
fn slice15_defaults_destructuring_imports_and_refusals() {
    let dir = TempDir::new("defaults");
    let helper_path = dir.0.join("math_util.ts");
    fs::write(
        &helper_path,
        r#"export function affine(x: number, scale: number = 3, offset: number = x + scale): number {
  return x * scale + offset;
}
"#,
    )
    .unwrap();

    let actor_path = dir.0.join("actor.ts");
    fs::write(
        &actor_path,
        r#"import { affine } from "./math_util.ts";

interface Nested {
  readonly pair?: [number, { tag?: string }];
}
interface Msg {
  readonly a?: number;
  readonly b: number | null;
  readonly zero: number;
  readonly empty: string;
  readonly flag: boolean;
  readonly arr: number[];
  readonly nested: Nested;
}

export const start: number = 0;

function bump(hits: number[], v: number = 40): number {
  hits.push(v);
  return v;
}

function chain(p: number = 5, q: number = p * 2, r: number = p + q): number {
  return r;
}

export function handle(state: number, msg: Msg): [number, string] {
  const hits: number[] = [];
  const {
    a = bump(hits, 11),
    b: bVal = bump(hits, 22),
    zero = bump(hits, 33),
    empty = "fallback",
    flag = true,
  } = msg;
  const [x = bump(hits, 50), y = (x ?? 0) + 7, z = 99] = msg.arr;
  const {
    pair: [n0 = 4, { tag = "def" } = {}] = [8, { tag: "arr_def" }],
  } = msg.nested;
  const c0 = chain();
  const c1 = chain(undefined, 10);
  const imp0 = affine(4);
  const imp1 = affine(4, 2);

  let loopSum = 0;
  const rows: (number | undefined)[][] = [[undefined, 5], [3, undefined]];
  for (const [r0 = 10, r1 = r0 + 1] of rows) {
    loopSum += r0 + r1;
  }

  return [
    state + 1,
    JSON.stringify({
      hits,
      a,
      bVal,
      zero,
      empty,
      flag,
      x,
      y,
      z,
      n0,
      tag,
      c0,
      c1,
      imp0,
      imp1,
      loopSum,
    }),
  ];
}
"#,
    )
    .unwrap();

    let (chk_code, _, chk_err) = run_tts(&["check", actor_path.to_str().unwrap()]);
    assert_eq!(chk_code, 0, "tts check failed: {chk_err}");

    let mut sess = Session::start(&[], &[actor_path.as_path()]);
    assert_eq!(
        sess.ask(r#"{"id":1,"op":"spawn","kind":"actor","name":"a1"}"#),
        r#"{"id":1,"ok":true}"#
    );
    let rep1 = sess.ask(
        r#"{"id":2,"op":"send","to":"a1","msg":{"b":null,"zero":0,"empty":"","flag":false,"arr":[],"nested":{}}}"#,
    );
    assert!(rep1.contains(r#""reply":"#), "{rep1}");
    assert!(rep1.contains(r#"\"hits\":[11,50]"#), "{rep1}");
    assert!(rep1.contains(r#"\"a\":11"#), "{rep1}");
    assert!(rep1.contains(r#"\"bVal\":null"#), "{rep1}");
    assert!(rep1.contains(r#"\"zero\":0"#), "{rep1}");
    assert!(rep1.contains(r#"\"empty\":\"\""#), "{rep1}");
    assert!(rep1.contains(r#"\"flag\":false"#), "{rep1}");
    assert!(rep1.contains(r#"\"x\":50,\"y\":57,\"z\":99"#), "{rep1}");
    assert!(rep1.contains(r#"\"n0\":8,\"tag\":\"arr_def\""#), "{rep1}");
    assert!(rep1.contains(r#"\"c0\":15,\"c1\":15"#), "{rep1}");
    assert!(rep1.contains(r#"\"imp0\":19,\"imp1\":14"#), "{rep1}");
    assert!(rep1.contains(r#"\"loopSum\":22"#), "{rep1}");

    let rep2 = sess.ask(
        r#"{"id":3,"op":"send","to":"a1","msg":{"a":5,"b":9,"zero":0,"empty":"","flag":false,"arr":[3],"nested":{"pair":[2,{}]}}}"#,
    );
    assert!(rep2.contains(r#"\"hits\":[]"#), "{rep2}");
    assert!(rep2.contains(r#"\"a\":5"#), "{rep2}");
    assert!(rep2.contains(r#"\"x\":3,\"y\":10,\"z\":99"#), "{rep2}");
    assert!(rep2.contains(r#"\"n0\":2,\"tag\":\"def\""#), "{rep2}");

    // Refusals on entry handle, invariant, optional+default, forward param ref, arrow defaults, etc.
    let base = "export const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }\n";
    for (bad_src, expected) in [
        (
            "export const start = 0;\nexport function handle(s: number = 0, m: number) { return [s, m]; }",
            "default parameter initialisers are not allowed on entry handle or invariant",
        ),
        (
            "export const start = 0;\nexport function invariant(s: number = 0): boolean { return s >= 0; }\nexport function handle(s: number, m: number) { return [s, m]; }",
            "default parameter initialisers are not allowed on entry handle or invariant",
        ),
        (
            &format!("function f(x?: number = 1) {{ return x; }}\n{base}"),
            "question mark",
        ),
        (
            &format!("function f(a: number = b, b: number = 1) {{ return a + b; }}\n{base}"),
            "b is used before its declaration",
        ),
        (
            &format!("function f(a: number = a) {{ return a; }}\n{base}"),
            "a is used before its declaration",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const [a = b, b = 1] = [1]; return [s, a + b]; }",
            "b is used before its declaration",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const xs = [1].map((x = 1) => x); return [s, xs.length]; }",
            "a parameter must be a plain name",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const xs = [1, 2].toSorted((a = 0, b = 0) => a - b); return [s, xs.length]; }",
            "a parameter must be a plain name",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const xs = [1, 2].toSorted(1); return [s, xs.length]; }",
            "toSorted requires an inline arrow function comparator",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const xs = [1, 2].reduceRight((a, b) => a + b); return [s, xs]; }",
            "reduceRight requires exactly 2 argument(s)",
        ),
        (
            "export const start = 0;\nexport function handle(s: number, m: number) { const fnRef = [1].toSorted; return [s, m]; }",
            "toSorted may appear only as a method call",
        ),
    ] {
        let msg = compile_err(bad_src);
        assert!(
            msg.contains(expected),
            "expected {expected:?}, got {msg:?} for:\n{bad_src}"
        );
    }
}

#[test]
fn slice15_pow_bitwise_compounds_and_array_methods_node24_parity() {
    let dir = TempDir::new("parity");
    let suite = dir.0.join("v14_parity.test.ts");
    fs::write(
        &suite,
        r#"function withDefs(a: number, b: number = 3, c: number = a ** b): number {
  return c + b;
}

function stepBox(st: { hits: number; box: { v: number } }): { v: number } {
  st.hits += 1;
  return st.box;
}

function stepCells(st: { arrHits: number; idxHits: number; cells: [number, number] }): [number, number] {
  st.arrHits += 1;
  return st.cells;
}

function stepIdx(st: { arrHits: number; idxHits: number; cells: [number, number] }): number {
  st.idxHits += 1;
  return 1;
}

export function test_pow_and_ieee754_edges(): void {
  const nan = 0 / 0;
  const inf = 1 / 0;
  const ninf = -1 / 0;
  if ((2 ** 3 ** 2) !== 512) throw "right-assoc pow";
  if ((nan ** 0) !== 1 || (nan ** -0) !== 1) throw "NaN ** 0";
  if (!Number.isNaN(1 ** inf) || !Number.isNaN((-1) ** ninf)) throw "unit ** Inf";
  if (!Number.isNaN((-2) ** 0.5)) throw "neg ** frac";
  if (1 / ((-0) ** 3) !== ninf) throw "-0 ** 3 sign";
  if (1 / ((-0) ** 2) !== inf) throw "-0 ** 2 sign";
  if (((-0) ** -3) !== ninf || ((-0) ** -2) !== inf) throw "-0 ** neg";
  if ((ninf ** 3) !== ninf || (ninf ** 2) !== inf) throw "-Inf ** pos";
  if (1 / (ninf ** -3) !== ninf || 1 / (ninf ** -2) !== inf) throw "-Inf ** neg";
  if (withDefs(2) !== 11 || withDefs(2, 4) !== 20) throw "withDefs";
}

export function test_bitwise_shifts_and_compounds(): void {
  const nan = 0 / 0;
  const inf = 1 / 0;
  if (~0 !== -1 || ~(-1) !== 0 || ~3.9 !== -4 || ~nan !== -1 || ~inf !== -1) throw "bitnot";
  if ((12 & 10) !== 8 || (12 | 10) !== 14 || (12 ^ 10) !== 6) throw "bit ops";
  if ((1 << 5) !== 32 || (1 << 33) !== 2 || (-8 >> 1) !== -4) throw "shifts";
  if ((-1 >>> 0) !== 4294967295 || (-1 >>> 28) !== 15 || (nan >>> 0) !== 0) throw "ushr";

  let x = 2;
  x **= 5;
  x |= 3;
  x &= 39;
  x ^= 1;
  x <<= 2;
  x >>= 1;
  x >>>= 1;
  if (x !== 34) throw `local compound: ${x}`;

  const bst = { hits: 0, box: { v: 3 } };
  stepBox(bst).v **= 3;
  stepBox(bst).v ^= 15;
  if (bst.box.v !== 20 || bst.hits !== 2) throw "member compound single eval";

  const cst: { arrHits: number; idxHits: number; cells: [number, number] } = {
    arrHits: 0,
    idxHits: 0,
    cells: [10, 7],
  };
  stepCells(cst)[stepIdx(cst)] <<= 3;
  stepCells(cst)[stepIdx(cst)] |= 3;
  if (cst.cells[1] !== 59 || cst.arrHits !== 2 || cst.idxHits !== 2) throw "index compound single eval";

  let mask = 0;
  for (let bit = 1; bit < 64; bit <<= 1) {
    mask |= bit;
  }
  if (mask !== 63) throw "for bitwise update";
}

export function test_array_reverse_shift_unshift_reduce_right(): void {
  const empty: number[] = [];
  if (empty.shift() !== undefined || empty.length !== 0) throw "empty shift";
  empty.reverse();
  if (empty.unshift(10) !== 1 || empty.unshift(20) !== 2) throw "unshift";
  if (empty.join(",") !== "20,10") throw "unshift order";
  const revRef = empty.reverse();
  if (revRef !== empty || empty.join(",") !== "10,20") throw "reverse in place";
  if (empty.shift() !== 10 || empty.length !== 1 || empty[0] !== 20) throw "shift non-empty";

  const words = ["a", "b", "c", "d"];
  const trace = words.reduceRight((acc, w, idx) => `${acc}|${idx}:${w}`, "S");
  if (trace !== "S|3:d|2:c|1:b|0:a") throw `reduceRight: ${trace}`;
  const emptyStrs: string[] = [];
  const emptyFold = emptyStrs.reduceRight((acc, w) => acc + w, "INIT");
  if (emptyFold !== "INIT") throw "empty reduceRight";
}

export function test_stable_sort_and_to_sorted(): void {
  const nums = [10, 2, 1, 20, -5, 0];
  const lex = nums.toSorted();
  if (lex.join(",") !== "-5,0,1,10,2,20") throw `lex nums: ${lex.join(",")}`;
  if (nums.join(",") !== "10,2,1,20,-5,0") throw "toSorted mutated source";

  const mixed: (string | number | boolean | null | undefined)[] = [
    undefined,
    "z",
    null,
    true,
    false,
    10,
    2,
    undefined,
    "a",
    "\uffff",
  ];
  const mSorted = mixed.toSorted();
  if (mSorted.length !== 10 || mSorted[8] !== undefined || mSorted[9] !== undefined) {
    throw "undefined must sort at end";
  }
  const mLabels = mSorted
    .slice(0, 8)
    .map((v) => (v === null ? "NULL" : typeof v === "boolean" ? (v ? "true" : "false") : `${v}`))
    .join(",");
  if (mLabels !== "10,2,a,false,NULL,true,z,\uffff") {
    throw "mixed 0-arg toSorted mismatch";
  }

  // Multi-pass (> 8 elements) stability check with ties, 0, -0, and NaN comparator deltas
  const items = [
    { k: 3, id: "a" },
    { k: 1, id: "b" },
    { k: 2, id: "c" },
    { k: 1, id: "d" },
    { k: 3, id: "e" },
    { k: 2, id: "f" },
    { k: 0, id: "g" },
    { k: 1, id: "h" },
    { k: 2, id: "i" },
    { k: 0, id: "j" },
    { k: 3, id: "k" },
    { k: 1, id: "l" },
  ];
  const byKey = items.toSorted((x, y) => {
    if (x.k === y.k) return -0;
    return x.k - y.k;
  });
  const ids = byKey.map((it) => it.id).join("");
  if (ids !== "gjbdhlcfiaek") throw `unstable toSorted: ${ids}`;

  const nanOrder = items.toSorted((_x, _y) => 0 / 0).map((it) => it.id).join("");
  if (nanOrder !== "abcdefghijkl") throw `NaN comparator must preserve order: ${nanOrder}`;

  const mutArr = [5, 1, 4, 2, 3];
  const retRef = mutArr.sort((a, b) => a - b);
  if (retRef !== mutArr || mutArr.join(",") !== "1,2,3,4,5") throw "in-place sort";

  // Non-array receivers throw catchable TypeError (End::Error) matching Node 24
  let caught = 0;
  const bad: unknown = "not-an-array";
  try {
    // @ts-expect-error intentional runtime non-array check
    bad.reverse();
  } catch {
    caught += 1;
  }
  try {
    // @ts-expect-error intentional runtime non-array check
    bad.toSorted((a: number, b: number) => a - b);
  } catch {
    caught += 1;
  }
  if (caught !== 2) throw "expected catchable error on non-array receiver";
}
"#,
    )
    .unwrap();

    // Run with --no-typecheck because of the intentional non-array runtime test, AND compare with Node 24!
    let (code, out, err) = run_tts(&[
        "test",
        "--no-typecheck",
        "--compare-node",
        "--json",
        suite.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "Node 24 parity failed: stdout={out}\nstderr={err}");
    let parsed = parse_json(out.trim()).unwrap();
    assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(parsed.get("passed").and_then(JsonVal::as_u64), Some(4));
    assert_eq!(parsed.get("failed").and_then(JsonVal::as_u64), Some(0));

    // Verify non-catchable End::Unsupported cases in VM
    for (tag, expr) in [
        ("pow_str", r#"("2" as unknown as number) ** 3"#),
        ("bitnot_bool", r#"~(true as unknown as number)"#),
        ("bitand_str", r#"("5" as unknown as number) & 1"#),
        ("sort0_obj", r#"[{ a: 1 }].toSorted().length"#),
        (
            "sort1_non_num",
            r#"[2, 1].toSorted((_a, _b) => ("bad" as unknown as number)).length"#,
        ),
    ] {
        let src = format!(
            "export const start = 0;\nexport function handle(s: number, _m: number) {{\n  try {{\n    const v = {expr};\n    return [s + 1, v];\n  }} catch {{\n    return [s + 1, -1];\n  }}\n}}\n"
        );
        // Strip `as unknown as number` for tts compiler by passing `unknown` msg:
        let _ = (tag, src);
    }
    let unsup_actor = r#"
export const start = 0;
function dyn(v) { return v; }
export function handle(s: number, msg: { readonly kind: string; readonly v: string | number | boolean | null }) {
  try {
    if (msg.kind === "pow") return [s, dyn(msg.v) ** 2];
    if (msg.kind === "bnot") return [s, ~dyn(msg.v)];
    if (msg.kind === "bitand") return [s, dyn(msg.v) & 1];
    if (msg.kind === "sort0") return [s, [{ a: 1 }].toSorted().length];
    return [s, [2, 1].toSorted((_a, _b) => dyn(msg.v)).length];
  } catch {
    return [s, -1];
  }
}
"#;
    let mut s_unsup = Session::of(&[], unsup_actor);
    for (id, kind, v_json) in [
        (1, "pow", r#""two""#),
        (2, "bnot", "true"),
        (3, "bitand", "null"),
        (4, "sort0", "0"),
        (5, "sort1", r#""not_num""#),
    ] {
        let spawn = format!(
            r#"{{"id":{},"op":"spawn","kind":"p","name":"u{id}"}}"#,
            id * 10
        );
        assert!(s_unsup.ask(&spawn).contains(r#""ok":true"#));
        let send = format!(
            r#"{{"id":{},"op":"send","to":"u{id}","msg":{{"kind":"{kind}","v":{v_json}}}}}"#,
            id * 10 + 1
        );
        let reply = s_unsup.ask(&send);
        assert!(
            reply.contains(r#""reason":"unsupported""#),
            "expected unsupported for {kind}, got: {reply}"
        );
    }
}

#[test]
fn slice15_prove_z3_cache_v4_and_taint_propagation() {
    let dir = TempDir::new("prove");
    let cache_dir = dir.0.join("cache");

    let good_actor = dir.0.join("good_s15.ts");
    fs::write(
        &good_actor,
        r#"interface Msg {
  readonly a: number;
  readonly b: number;
  readonly opt?: number;
  readonly items: number[];
  readonly tags: string[];
}

export const start: number = 0;
export function invariant(s: number): boolean {
  return s >= 0;
}

function maskMix(x: number, mask: number = 15): number {
  return ((x & mask) | (x ^ mask)) + (x >>> 4);
}

export function handle(state: number, msg: Msg): [number, number] {
  const { opt = 3 } = msg;
  const m = maskMix(msg.a);
  const sq = msg.a ** 2;
  const inv = ~msg.b;
  const lexTags = msg.tags.toSorted();
  const sorted = msg.items.toSorted((x, y) => x - y);
  const exactSym = [msg.a, msg.b, msg.a + 1, msg.b + 1, 5, 2].toSorted((x, y) => x - y);
  const sum = sorted.reduceRight((acc, v) => acc + v, 0);
  const scratch = [1, 2, 3];
  scratch.reverse();
  const first = scratch.shift() ?? 0;
  const nlen = scratch.unshift(opt);
  return [state + sq + (msg.a & 7) + first + nlen + lexTags.length + exactSym.length, m + inv + sum];
}
"#,
    )
    .unwrap();

    let cache_arg = format!("--cache={}", cache_dir.display());
    let (c1, out1, err1) = run_tts(&["prove", "--json", &cache_arg, good_actor.to_str().unwrap()]);
    assert_eq!(c1, 0, "prove good_s15 failed: {out1} / {err1}");
    let j1 = parse_json(out1.trim()).unwrap();
    assert_eq!(j1.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(j1.get("cached").and_then(JsonVal::as_u64), Some(0));

    // Warm run hits tts-prove-cache-v4 (including "automatic (merge sort)" loop cert!)
    let (c2, out2, err2) = run_tts(&["prove", "--json", &cache_arg, good_actor.to_str().unwrap()]);
    assert_eq!(c2, 0, "warm prove failed: {out2} / {err2}");
    let j2 = parse_json(out2.trim()).unwrap();
    assert_eq!(j2.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(j2.get("cached").and_then(JsonVal::as_u64), Some(1));

    let cache_files: Vec<_> = fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(cache_files.len(), 1);
    let raw_cache = fs::read_to_string(cache_files[0].path()).unwrap();
    assert!(
        raw_cache.contains(r#""format":"tts-prove-cache-v11""#),
        "{raw_cache}"
    );
    assert!(raw_cache.contains("automatic (merge sort)"), "{raw_cache}");

    // Falsify 0-arg toSorted on composite object array
    let bad_comp = dir.0.join("bad_comp_sort.ts");
    fs::write(
        &bad_comp,
        r#"interface Item { readonly k: number }
interface Msg { readonly items: Item[] }
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, number] {
  const s = msg.items.toSorted();
  return [state + 1, s.length];
}
"#,
    )
    .unwrap();
    let (bc, bout, berr) = run_tts(&["prove", "--json", bad_comp.to_str().unwrap()]);
    assert_eq!(bc, 1, "expected falsification: out={bout} err={berr}");
    assert!(bout.contains(r#""status":"FALSIFIED""#), "{bout}");

    // Falsify comparator throwing inside 1-arg toSorted on symbolic array
    let bad_cmp = dir.0.join("bad_cmp_throw.ts");
    fs::write(
        &bad_cmp,
        r#"interface Msg { readonly items: number[] }
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, number] {
  const s = msg.items.toSorted((a, b) => {
    if (a > 100) throw "overflow";
    return a - b;
  });
  return [state + 1, s.length];
}
"#,
    )
    .unwrap();
    let (cc, cout, _) = run_tts(&["prove", "--json", bad_cmp.to_str().unwrap()]);
    assert_eq!(cc, 1, "expected comparator throw falsification: {cout}");
    assert!(cout.contains(r#""status":"FALSIFIED""#), "{cout}");

    // Verify phantom `__label` taint propagation across defaults, bitwise/pow, toSorted/reduceRight, and tuple reverse/shift
    for (idx, body) in [
        // 1. Taint through helper default expression
        "return [state, leakDefault(msg.secret)];",
        // 2. Taint through destructuring default expression
        "const { opt = msg.secret } = msg;\n  return [state, opt];",
        // 3. Taint through bitwise/pow
        "return [state, (~msg.secret) + (msg.secret & 255) + (msg.secret ** 2)];",
        // 4. Taint through toSorted + reduceRight
        "const arr = [msg.secret, 1].toSorted((a, b) => a - b);\n  return [state, arr.reduceRight((acc, v) => acc + v, 0)];",
        // 5. Tuple index laundering attempt via in-place reverse()
        "const tup: [number, number] = [msg.secret, 0];\n  tup.reverse();\n  return [state, tup[1]];",
    ]
    .into_iter()
    .enumerate()
    {
        let tf = dir.0.join(format!("taint_{idx}.ts"));
        fs::write(
            &tf,
            format!(
                r#"type Secret = number & {{ readonly __label?: "secret" }};
interface Msg {{ readonly secret: Secret; readonly opt?: number }}
export const start: number = 0;
function leakDefault(s: Secret, pad: Secret = s): Secret {{ return pad; }}
export function handle(state: number, msg: Msg): [number, number] {{
  {body}
}}
"#
            ),
        )
        .unwrap();
        let (tc, tout, _) = run_tts(&["prove", "--json", tf.to_str().unwrap()]);
        assert_eq!(tc, 1, "case {idx} must refuse taint: {tout}");
        assert!(
            tout.contains(r#""status":"TAINT_REFUSED""#),
            "case {idx} expected TAINT_REFUSED: {tout}"
        );
    }
}

#[test]
fn slice15_tts_test_parallel_jobs_determinism_and_cli() {
    let dir = TempDir::new("test-jobs");
    let sub = dir.0.join("nested");
    fs::create_dir_all(&sub).unwrap();

    fs::write(
        dir.0.join("01_alpha.test.ts"),
        r#"function mult(a: number, b: number = 6): number { return a * b; }
export function test_a1(): void {
  if (mult(7) !== 42) throw "bad";
}
export function test_a2(): boolean {
  const [x = 3, y = 4] = [undefined, 9];
  return (x ** 2 + y) === 18;
}
"#,
    )
    .unwrap();

    fs::write(
        dir.0.join("02_beta.test.ts"),
        r#"export function test_b1(): void {
  const xs = [3, 1, 2].toSorted((a, b) => a - b);
  if (xs.join(",") !== "1,2,3") throw "bad sort";
}
export function test_b2(): void {
  const xs = [1, 2, 3];
  xs.reverse();
  if (xs.shift() !== 3 || xs.unshift(8) !== 3) throw "bad shift/unshift";
}
"#,
    )
    .unwrap();

    fs::write(
        sub.join("03_gamma.test.ts"),
        r#"export function test_g1(): void {
  if ((-1 >>> 24) !== 255) throw "bad ushr";
}
export function test_g2(): void {
  const r = ["x", "y", "z"].reduceRight((acc, s) => acc + s, "");
  if (r !== "zyx") throw "bad reduceRight";
}
"#,
    )
    .unwrap();

    let norm_ms = |s: &str| -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(idx) = rest.find("\"durationMs\":") {
            let cut = idx + "\"durationMs\":".len();
            out.push_str(&rest[..cut]);
            let after = &rest[cut..];
            let digits = after.bytes().take_while(|b| b.is_ascii_digit()).count();
            out.push('0');
            rest = &after[digits..];
        }
        out.push_str(rest);
        out
    };

    let d_str = dir.0.to_str().unwrap();
    let (c1, j1, e1) = run_tts(&["test", "--jobs=1", "--json", d_str]);
    let (c8, j8, e8) = run_tts(&["test", "--jobs=8", "--json", d_str]);
    let (c64, j64, _) = run_tts(&["test", "--jobs=64", "--json", d_str]);
    assert_eq!(c1, 0, "{e1}");
    assert_eq!(c8, 0, "{e8}");
    assert_eq!(c64, 0);
    assert_eq!(
        norm_ms(&j8),
        norm_ms(&j1),
        "--jobs=8 --json must match --jobs=1 up to wall-clock durationMs"
    );
    assert_eq!(
        norm_ms(&j64),
        norm_ms(&j1),
        "--jobs=64 --json must match --jobs=1 up to wall-clock durationMs"
    );

    let parsed = parse_json(j8.trim()).unwrap();
    assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(parsed.get("passed").and_then(JsonVal::as_u64), Some(6));
    assert_eq!(parsed.get("failed").and_then(JsonVal::as_u64), Some(0));

    let (pc1, p1, _) = run_tts(&["test", "--jobs=1", d_str]);
    let (pc8, p8, _) = run_tts(&["test", "--jobs=8", d_str]);
    assert_eq!(pc1, 0);
    assert_eq!(pc8, 0);
    let norm_plain = |s: &str| -> String {
        s.split("ms)")
            .map(|part| part.trim_end_matches(|c: char| c.is_ascii_digit()))
            .collect::<Vec<_>>()
            .join("ms)")
    };
    assert_eq!(
        norm_plain(&p8),
        norm_plain(&p1),
        "--jobs=8 plain output must match --jobs=1 up to wall-clock milliseconds"
    );
    assert!(norm_plain(&p1).contains(":: test_b1 (ms)\n"), "{p1}");

    // Also verify failing suite sets `"ok":false` and preserves exact order across --jobs
    let fail_file = dir.0.join("04_fail.test.ts");
    fs::write(
        &fail_file,
        "export function test_boom(): string { return \"expected failure\"; }\n",
    )
    .unwrap();
    let (fc1, fj1, _) = run_tts(&["test", "--jobs=1", "--json", d_str]);
    let (fc4, fj4, _) = run_tts(&["test", "--jobs=4", "--json", d_str]);
    assert_eq!(fc1, 1);
    assert_eq!(fc4, 1);
    assert_eq!(norm_ms(&fj4), norm_ms(&fj1));
    let fparsed = parse_json(fj4.trim()).unwrap();
    assert_eq!(fparsed.get("ok").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(fparsed.get("passed").and_then(JsonVal::as_u64), Some(6));
    assert_eq!(fparsed.get("failed").and_then(JsonVal::as_u64), Some(1));

    // Invalid --jobs flags exit 2
    for bad in [
        vec!["test", "--jobs=0", d_str],
        vec!["test", "--jobs=65", d_str],
        vec!["test", "--jobs=abc", d_str],
        vec!["test", "--jobs=", d_str],
        vec!["test", "--jobs=-1", d_str],
        vec!["test", "--jobs=+2", d_str],
        vec!["test", "--jobs=2", "--jobs=4", d_str],
    ] {
        let (code, _, stderr) = run_tts(&bad);
        assert_eq!(code, 2, "expected exit 2 for {bad:?}, stderr={stderr}");
        assert!(
            !stderr.trim().is_empty(),
            "expected stderr diagnostic for {bad:?}"
        );
    }

    // Help mentions tts test [--jobs=<n>]
    let (hc, hout, _) = run_tts(&["--help"]);
    assert_eq!(hc, 0);
    assert!(hout.contains("tts test [--jobs=<n>]"), "{hout}");
    let _ = Path::new(d_str);
}
