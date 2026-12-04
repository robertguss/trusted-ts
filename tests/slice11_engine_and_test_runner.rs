use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use tts::compiler::compile;
use tts_kernel::names::Names;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-slice11-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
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

fn compile_err(src: &str) -> String {
    let mut names = Names::default();
    compile(src, &mut names)
        .err()
        .unwrap_or_else(|| panic!("expected compile refusal on:\n{src}"))
        .message
}

fn wrap_handler(body: &str) -> String {
    format!(
        "export const start = 0;\nexport function handle(state: number, msg: number[]) {{\n  {body}\n  return [state, 0];\n}}\n"
    )
}

fn run_actor_lines(args: &[&str], lines: &[&str]) -> Vec<String> {
    let mut child = Command::new(tts_bin())
        .arg("run")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut replies = Vec::with_capacity(lines.len());
    for line in lines {
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut out = String::new();
        reader.read_line(&mut out).unwrap();
        replies.push(out.trim().to_string());
    }
    drop(stdin);
    let _ = child.wait();
    replies
}

#[test]
fn hof_and_builtin_compile_refusals_are_enforced() {
    let cases = [
        (
            "let outer = 1; const y = msg.map((x: number) => { outer = x; return x; });",
            "outer binding outer may not be mutated inside an inline callback",
        ),
        (
            "let outer = 1; const y = msg.map((x: number) => { outer += x; return x; });",
            "outer binding outer may not be mutated inside an inline callback",
        ),
        (
            "let outer = 1; const y = msg.map((x: number) => { outer++; return x; });",
            "outer binding outer may not be mutated inside an inline callback",
        ),
        (
            "const y = msg.map((x: number) => { state = x; return x; });",
            "outer binding state may not be mutated inside an inline callback",
        ),
        (
            "const y = msg.reduce((a: number, b: number) => a + b);",
            "reduce requires exactly 2 argument(s)",
        ),
        (
            "const y = msg.reduce((a: number, b: number) => a + b, 0, 1);",
            "reduce requires exactly 2 argument(s)",
        ),
        ("const y = msg.map();", "map requires exactly 1 argument(s)"),
        (
            "const y = msg.map((x: number) => x, 1);",
            "map requires exactly 1 argument(s)",
        ),
        (
            "const y = msg.map(async (x: number) => x);",
            "async arrow callbacks are not allowed",
        ),
        (
            "const y = msg.map(<T>(x: T) => x);",
            "generic type parameters on callbacks are not allowed",
        ),
        (
            "const y = msg.map((...xs: number[]) => 1);",
            "a rest parameter is not allowed",
        ),
        (
            "const y = msg.map((x = 1) => x);",
            "a parameter must be a plain name",
        ),
        (
            "const y = msg.map(([x]: number[]) => x);",
            "a parameter must be a plain name",
        ),
        (
            "const y = msg.map((a: number, b: number, c: number) => a);",
            "map callback takes at most 2 parameters",
        ),
        (
            "const y = msg.reduce((a: number, b: number, c: number, d: number) => a, 0);",
            "reduce callback takes at most 3 parameters",
        ),
        (
            "while (true) { const y = msg.map((x: number) => { break; }); break; }",
            "break is only allowed inside a loop or switch",
        ),
        (
            "while (true) { const y = msg.map((x: number) => { continue; }); break; }",
            "continue is only allowed inside a loop",
        ),
        (
            "const y = Object.values();",
            "Object.values takes between 1 and 1 arguments",
        ),
        (
            "const y = Object.entries(msg, 1);",
            "Object.entries takes between 1 and 1 arguments",
        ),
        (
            "const y = JSON.parse();",
            "JSON.parse takes between 1 and 1 arguments",
        ),
        (
            "const y = JSON.parse('{}', 1);",
            "JSON.parse takes between 1 and 1 arguments",
        ),
        ("const y: void = undefined;", "TSVoidKeyword"),
    ];
    for (body, expected) in cases {
        let err = compile_err(&wrap_handler(body));
        assert!(
            err.contains(expected),
            "snippet `{body}` expected `{expected}`, got `{err}`"
        );
    }

    // Non-arrow callback (`a.map(fnRef)`) & `await` inside callback in `async function handle`
    let non_arrow = "function id(x: number): number { return x; }\nexport const start = 0;\nexport function handle(s: number, m: number[]) { return [s, m.map(id)]; }\n";
    assert!(compile_err(non_arrow).contains("map requires an inline arrow function callback"));

    let await_in_cb = "interface Caps { timer(ms: number): Promise<void>; }\nexport const start = 0;\nexport async function handle(s: number, m: number[], caps: Caps) {\n  const out = m.map((x: number) => { await caps.timer(x); return x; });\n  return [s, out];\n}\n";
    assert!(compile_err(await_in_cb).contains("await"));
}

#[test]
fn runtime_semantics_hofs_typeof_object_and_json_parse_limits() {
    let dir = TempDir::new();
    let actor = dir.0.join("runtime_s11.ts");
    // Unannotated helper parameter exercises dynamic receiver/arg runtime fault paths cleanly in `tts run`
    fs::write(
        &actor,
        r#"
export type AnyMsg =
  | { readonly kind: "hof"; readonly items?: number[] | null }
  | { readonly kind: "bad_recv"; readonly target: string | number | boolean | null | { readonly k: number } }
  | { readonly kind: "bad_map_recv" }
  | { readonly kind: "obj_err"; readonly v: null | number[] }
  | { readonly kind: "json"; readonly text: string }
  | { readonly kind: "json_non_str" };

export const start = 0;

export function helperVoid(): void {
  return;
}

function dynMap(recv) {
  return recv.map((x) => x);
}

function dynObjValues(v) {
  return Object.values(v);
}

function dynJsonParse(v) {
  return JSON.parse(v);
}

export function handle(state: number, msg: AnyMsg) {
  helperVoid();
  if (msg.kind === "hof") {
    const optMap = msg.items?.map((x: number, i: number): number => {
      let acc = 0;
      for (let k = 0; k <= i; k++) {
        if (k === 99) continue;
        acc += x;
      }
      return acc;
    });
    const optFilt = msg.items?.filter((x: number): boolean => x > 1);
    const optRed = msg.items?.reduce((a: number, b: number): number => a + b, 5);
    const base = [1, 2, 3, 4, 5];
    const found = base.find((x: number): boolean => x > 3);
    const notFound = base.find((x: number): boolean => x > 99);
    const idx = base.findIndex((x: number): boolean => x === 4);
    const noIdx = base.findIndex((x: number): boolean => x === 99);
    const sm1 = base.some((x: number): boolean => x === 2);
    const sm2 = base.some((x: number): boolean => x === 99);
    const ev1 = base.every((x: number): boolean => x < 10);
    const ev2 = base.every((x: number): boolean => x < 3);
    const emptyArr: number[] = [];
    const emptyRed = emptyArr.reduce((a: number, b: number): number => a + b, 42);
    return [
      state + 1,
      JSON.stringify({
        optMap: optMap === undefined ? "undef" : optMap,
        optFilt: optFilt === undefined ? "undef" : optFilt,
        optRed: optRed === undefined ? "undef" : optRed,
        found,
        noFoundTag: typeof notFound,
        idx,
        noIdx,
        sm1,
        sm2,
        ev1,
        ev2,
        emptyRed,
      }),
    ];
  }
  if (msg.kind === "bad_recv") {
    return [state, dynMap(msg.target)];
  }
  if (msg.kind === "bad_map_recv") {
    return [state, dynMap(new Map<string, number>())];
  }
  if (msg.kind === "obj_err") {
    return [state, dynObjValues(msg.v)];
  }
  if (msg.kind === "json_non_str") {
    return [state, dynJsonParse(123)];
  }
  return [state + 1, JSON.stringify(JSON.parse(msg.text))];
}
"#,
    )
    .unwrap();

    let actor_str = actor.to_str().unwrap();
    let replies = run_actor_lines(
        &["--json-depth=3", actor_str],
        &[
            r#"{"id":1,"op":"spawn","kind":"runtime_s11","name":"a1"}"#,
            r#"{"id":2,"op":"send","to":"a1","msg":{"kind":"hof","items":[2,3]}}"#,
            r#"{"id":3,"op":"send","to":"a1","msg":{"kind":"hof","items":null}}"#,
            r#"{"id":4,"op":"send","to":"a1","msg":{"kind":"json","text":"[[[1]]]"}}"#,
            r#"{"id":5,"op":"send","to":"a1","msg":{"kind":"json","text":"[[[[1]]]]"}}"#,
            r#"{"id":6,"op":"spawn","kind":"runtime_s11","name":"a2"}"#,
            r#"{"id":7,"op":"send","to":"a2","msg":{"kind":"bad_recv","target":"not_array"}}"#,
            r#"{"id":8,"op":"spawn","kind":"runtime_s11","name":"a3"}"#,
            r#"{"id":9,"op":"send","to":"a3","msg":{"kind":"bad_recv","target":{"k":1}}}"#,
            r#"{"id":10,"op":"spawn","kind":"runtime_s11","name":"a4"}"#,
            r#"{"id":11,"op":"send","to":"a4","msg":{"kind":"bad_map_recv"}}"#,
            r#"{"id":12,"op":"spawn","kind":"runtime_s11","name":"a5"}"#,
            r#"{"id":13,"op":"send","to":"a5","msg":{"kind":"obj_err","v":null}}"#,
            r#"{"id":14,"op":"spawn","kind":"runtime_s11","name":"a6"}"#,
            r#"{"id":15,"op":"send","to":"a6","msg":{"kind":"obj_err","v":[1,2]}}"#,
            r#"{"id":16,"op":"spawn","kind":"runtime_s11","name":"a7"}"#,
            r#"{"id":17,"op":"send","to":"a7","msg":{"kind":"json_non_str"}}"#,
        ],
    );
    assert!(replies[1].contains(r#"\"optMap\":[2,6]"#), "{}", replies[1]);
    assert!(
        replies[2].contains(r#"\"optMap\":\"undef\""#),
        "{}",
        replies[2]
    );
    assert_eq!(replies[3], r#"{"id":4,"reply":"[[[1]]]"}"#);
    assert_eq!(replies[4], r#"{"id":5,"error":"ended","reason":"error"}"#);
    assert_eq!(replies[6], r#"{"id":7,"error":"ended","reason":"error"}"#);
    assert_eq!(replies[8], r#"{"id":9,"error":"ended","reason":"error"}"#);
    assert_eq!(replies[10], r#"{"id":11,"error":"ended","reason":"error"}"#);
    assert_eq!(replies[12], r#"{"id":13,"error":"ended","reason":"error"}"#);
    assert_eq!(
        replies[14],
        r#"{"id":15,"error":"ended","reason":"unsupported"}"#
    );
    assert_eq!(replies[16], r#"{"id":17,"error":"ended","reason":"error"}"#);

    // Invalid JSON forms (BOM, leading zero, trailing comma, trailing token, bad \u escape) & --alloc OOM
    for (idx, bad_json) in [
        r#""\ufeff1""#,
        r#""01""#,
        r#""[1,]""#,
        r#""1 2""#,
        r#""\"\\u123g\"""#,
    ]
    .iter()
    .enumerate()
    {
        let r = run_actor_lines(
            &[actor_str],
            &[
                r#"{"id":1,"op":"spawn","kind":"runtime_s11","name":"b"}"#,
                &format!(
                    r#"{{"id":2,"op":"send","to":"b","msg":{{"kind":"json","text":{bad_json}}}}}"#
                ),
            ],
        );
        assert_eq!(
            r[1], r#"{"id":2,"error":"ended","reason":"error"}"#,
            "case {idx} ({bad_json}): {}",
            r[1]
        );
    }

    let big_json = format!("[{}]", vec!["12345"; 400].join(","));
    let oom = run_actor_lines(
        &["--alloc=512", actor_str],
        &[
            r#"{"id":1,"op":"spawn","kind":"runtime_s11","name":"m"}"#,
            &format!(
                r#"{{"id":2,"op":"send","to":"m","msg":{{"kind":"json","text":"{big_json}"}}}}"#
            ),
        ],
    );
    assert_eq!(oom[1], r#"{"id":2,"error":"ended","reason":"memory"}"#);
}

#[test]
fn tts_check_and_actor_import_rules() {
    let dir = TempDir::new();
    let actor = dir.0.join("actor.ts");
    fs::write(
        &actor,
        r#"
export interface Caps {
  http(req: { readonly origin: string; readonly method: string; readonly path: string }): Promise<
    | { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } }
    | { readonly error: string }
  >;
}
export type Item = { readonly v: number };
export const start = 0;
export function doubleSum(items: Item[]): number {
  return items.map((it: Item): number => it.v * 2).reduce((a: number, b: number): number => a + b, 0);
}
export async function handle(state: number, msg: Item[], caps: Caps): Promise<[number, number]> {
  const res = await caps.http({ origin: "api", method: "GET", path: "/ok" });
  const bump = "ok" in res ? res.ok.status : 0;
  return [state + bump, doubleSum(msg)];
}
"#,
    )
    .unwrap();

    let test_file = dir.0.join("actor.test.ts");
    fs::write(
        &test_file,
        r#"
import { doubleSum, type Item } from "./actor.ts";

export function test_actor_helper(): boolean {
  const xs: Item[] = [{ v: 3 }, { v: 4 }];
  return doubleSum(xs) === 14;
}
"#,
    )
    .unwrap();

    let chk = Command::new(tts_bin())
        .args([
            "check",
            actor.to_str().unwrap(),
            test_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "tts check failed: {}",
        String::from_utf8_lossy(&chk.stderr)
    );

    let run_test = Command::new(tts_bin())
        .args([
            "test",
            "--compare-node",
            "--json",
            test_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run_test.status.success(),
        "tts test failed: {}",
        String::from_utf8_lossy(&run_test.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_test.stdout);
    assert!(stdout.contains(r#""passed":1,"failed":0"#), "{stdout}");

    // Refusal when importing `start` or importing `async` `handle`
    let bad_imp_start = dir.0.join("bad_start.test.ts");
    fs::write(
        &bad_imp_start,
        "import { start } from \"./actor.ts\";\nexport function test_x(): boolean { return true; }\n",
    )
    .unwrap();
    let ref1 = Command::new(tts_bin())
        .args(["test", "--no-typecheck", bad_imp_start.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(ref1.status.code(), Some(2));

    let bad_imp_async = dir.0.join("bad_async.test.ts");
    fs::write(
        &bad_imp_async,
        "import { handle } from \"./actor.ts\";\nexport function test_x(): boolean { return true; }\n",
    )
    .unwrap();
    let ref2 = Command::new(tts_bin())
        .args(["test", "--no-typecheck", bad_imp_async.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(ref2.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&ref2.stderr)
            .contains("importing async function handle is not allowed"),
        "{}",
        String::from_utf8_lossy(&ref2.stderr)
    );

    // `tts check` still refuses non-`.test.ts` file without `start` / `handle`
    let plain_no_actor = dir.0.join("helper_only.ts");
    fs::write(
        &plain_no_actor,
        "export function f(): number { return 1; }\n",
    )
    .unwrap();
    let ref3 = Command::new(tts_bin())
        .args(["check", plain_no_actor.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!ref3.status.success());
}

#[test]
fn tts_test_cli_discovery_verdicts_limits_and_refusals() {
    let dir = TempDir::new();
    let sub = dir.0.join("sub");
    let git_dir = dir.0.join(".git");
    let nm_dir = dir.0.join("node_modules");
    fs::create_dir_all(&sub).unwrap();
    fs::create_dir_all(&git_dir).unwrap();
    fs::create_dir_all(&nm_dir).unwrap();

    fs::write(
        git_dir.join("ignored.test.ts"),
        "export function test_git(): boolean { return false; }\n",
    )
    .unwrap();
    fs::write(
        nm_dir.join("ignored.test.ts"),
        "export function test_nm(): boolean { return false; }\n",
    )
    .unwrap();
    fs::write(
        dir.0.join("a.test.ts"),
        "export function test_one(): boolean { return true; }\nexport function test_two(): null { return null; }\n",
    )
    .unwrap();
    fs::write(
        sub.join("b.test.ts"),
        "export function test_three(): void { const xs = [1, 2]; if (xs.length !== 2) { JSON.parse('{'); } }\n",
    )
    .unwrap();

    // Directory discovery + duplicate target deduplication + plain output
    let plain = Command::new(tts_bin())
        .args([
            "test",
            dir.0.to_str().unwrap(),
            dir.0.join("a.test.ts").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(plain.status.code(), Some(0));
    let plain_out = String::from_utf8_lossy(&plain.stdout);
    assert!(
        plain_out.contains("tts test: 3 passed, 0 failed"),
        "{plain_out}"
    );

    // --filter matching 0 tests on valid suite exits 0
    let zero_match = Command::new(tts_bin())
        .args([
            "test",
            "--filter=nonexistent_xyz",
            "--json",
            dir.0.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(zero_match.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&zero_match.stdout).trim(),
        r#"{"ok":true,"passed":0,"failed":0,"results":[]}"#
    );

    // Suite with 0 test_* functions exits 1
    let empty_suite = dir.0.join("empty.test.ts");
    fs::write(
        &empty_suite,
        "export function helper(): number { return 1; }\n",
    )
    .unwrap();
    let zero_tests = Command::new(tts_bin())
        .args(["test", "--json", empty_suite.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(zero_tests.status.code(), Some(1));

    // Exit 2 refusals: missing args, bad flags, --cap=0, missing path, non-.ts file, bad test_* sigs
    for bad_args in [
        vec!["test"],
        vec!["test", "--bogus", empty_suite.to_str().unwrap()],
        vec!["test", "--cap=0", empty_suite.to_str().unwrap()],
        vec!["test", "/nonexistent/does_not_exist.test.ts"],
    ] {
        let out = Command::new(tts_bin()).args(&bad_args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args: {bad_args:?}");
    }

    let txt_file = dir.0.join("readme.txt");
    fs::write(&txt_file, "hi").unwrap();
    assert_eq!(
        Command::new(tts_bin())
            .args(["test", txt_file.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    let param_test = dir.0.join("param_bad.test.ts");
    fs::write(
        &param_test,
        "export function test_bad(x: number): boolean { return x > 0; }\n",
    )
    .unwrap();
    assert_eq!(
        Command::new(tts_bin())
            .args(["test", "--no-typecheck", param_test.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    let async_test = dir.0.join("async_bad.test.ts");
    fs::write(
        &async_test,
        "export async function test_bad() { return true; }\n",
    )
    .unwrap();
    assert_eq!(
        Command::new(tts_bin())
            .args(["test", "--no-typecheck", async_test.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    // Fuel exhaustion, stack depth fault, empty string failure, and invalid verdict number
    let faults_file = dir.0.join("faults.test.ts");
    fs::write(
        &faults_file,
        r#"
function recurse(n: number): number { return recurse(n + 1) + 1; }
export function test_empty_str(): string { return ""; }
export function test_num_verdict() { return 42; }
export function test_stack(): boolean { return recurse(0) > 0; }
export function test_fuel(): boolean { while (true) {} return true; }
"#,
    )
    .unwrap();
    let fault_res = Command::new(tts_bin())
        .args([
            "test",
            "--no-typecheck",
            "--depth=32",
            "--fuel=5000",
            "--json",
            faults_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(fault_res.status.code(), Some(1));
    let fj = String::from_utf8_lossy(&fault_res.stdout);
    assert!(fj.contains(r#""passed":0,"failed":4"#), "{fj}");
    assert!(fj.contains("empty failure string"), "{fj}");
    assert!(fj.contains("invalid verdict (number)"), "{fj}");
    assert!(fj.contains("runtime fault (stack)"), "{fj}");
    assert!(fj.contains("exceeded --fuel=5000 limit"), "{fj}");
}

#[test]
fn tts_prove_verifies_hof_object_typeof_json_and_taint() {
    let dir = TempDir::new();

    // 1. Exact `prove_hof.ts` from Slice 11 conformance (`--unwind=6`)
    let prove_hof = dir.0.join("prove_hof.ts");
    fs::write(
        &prove_hof,
        r#"
interface State { count: number }
interface Msg { readonly items: number[] }
export const start: State = { count: 0 };
export function invariant(state: State): boolean {
  return Number.isInteger(state.count) && state.count >= 0 && state.count <= 1000000;
}
export function handle(state: State, msg: Msg): [State, string] {
  const bounded = msg.items.slice(0, 4);
  const positives = bounded.filter((x: number): boolean => Number.isInteger(x) && x > 0 && x <= 10);
  const doubled = positives.map((x: number): number => x * 2);
  const added = doubled.reduce((acc: number, x: number): number => acc + x, 0);
  const next = state.count + added <= 1000000 ? state.count + added : 1000000;
  return [{ count: next }, typeof next];
}
"#,
    )
    .unwrap();
    let res_hof = Command::new(tts_bin())
        .args(["prove", "--unwind=6", prove_hof.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        res_hof.status.success(),
        "prove_hof failed:\n{}\n{}",
        String::from_utf8_lossy(&res_hof.stdout),
        String::from_utf8_lossy(&res_hof.stderr)
    );
    assert!(String::from_utf8_lossy(&res_hof.stdout).contains("VERIFIED"));

    // 2. Object.values, Object.entries (with optional field), typeof, and concrete JSON.parse
    let prove_obj = dir.0.join("prove_obj.ts");
    fs::write(
        &prove_obj,
        r#"
interface Bag { readonly a: number; readonly b?: number }
interface State { ok: boolean }
export const start: State = { ok: true };
export function invariant(state: State): boolean { return state.ok; }
export function handle(state: State, msg: Bag): [State, number] {
  const vals = Object.values(msg);
  const ents = Object.entries(msg);
  const cfg = JSON.parse('{"limit":10}');
  const tagOk = typeof cfg === "object" && ents.length === vals.length;
  return [{ ok: state.ok && tagOk }, vals.length];
}
"#,
    )
    .unwrap();
    let res_obj = Command::new(tts_bin())
        .args(["prove", "--unwind=6", prove_obj.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        res_obj.status.success(),
        "prove_obj failed:\n{}\n{}",
        String::from_utf8_lossy(&res_obj.stdout),
        String::from_utf8_lossy(&res_obj.stderr)
    );

    // 3. Unconstrained JSON.parse(msg.raw) is FALSIFIED with VM-confirmed counterexample
    let prove_bad_json = dir.0.join("prove_bad_json.ts");
    fs::write(
        &prove_bad_json,
        r#"
export const start = 0;
export function handle(state: number, msg: { readonly raw: string }): [number, string] {
  const v = JSON.parse(msg.raw);
  return [state + 1, typeof v];
}
"#,
    )
    .unwrap();
    let res_bad_json = Command::new(tts_bin())
        .args(["prove", "--unwind=4", prove_bad_json.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(res_bad_json.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&res_bad_json.stderr).contains("FALSIFIED"));

    // 4. Taint propagation through HOFs & Object.values: unsanitized leaks fail, sanitized pass
    let taint_leak = dir.0.join("taint_leak.ts");
    fs::write(
        &taint_leak,
        r#"
type Secret = string & { readonly __label?: "pii" };
export const start = 0;
export function handle(state: number, msg: { readonly secrets: Secret[] }): [number, string[]] {
  const leaked = msg.secrets.map((s: Secret): Secret => s);
  return [state, leaked];
}
"#,
    )
    .unwrap();
    let res_leak = Command::new(tts_bin())
        .args(["prove", "--unwind=4", taint_leak.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!res_leak.status.success());

    let taint_clean = dir.0.join("taint_clean.ts");
    fs::write(
        &taint_clean,
        r#"
type Secret = string & { readonly __label?: "pii" };
/** @sanitizer */
function redact(s: Secret): string {
  return s.length > 0 ? "***" : "";
}
export const start = 0;
export function handle(state: number, msg: { readonly secrets: Secret[] }): [number, string[]] {
  const safe = msg.secrets.slice(0, 2).map((s: Secret): string => redact(s));
  return [state, safe];
}
"#,
    )
    .unwrap();
    let res_clean = Command::new(tts_bin())
        .args(["prove", "--unwind=4", taint_clean.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        res_clean.status.success(),
        "taint_clean failed:\n{}\n{}",
        String::from_utf8_lossy(&res_clean.stdout),
        String::from_utf8_lossy(&res_clean.stderr)
    );
}
