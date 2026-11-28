//! Integration tests for `v0.22.0` PR 22.1 (Slice 22 — Engine Contract v19):
//! `encodeURIComponent`, `decodeURIComponent`, `btoa`, `atob`, linear-time ReDoS-proof `RegExp`
//! (`.test`, `.match`, `.replace`, `.split`, module/local/imported `const` regexes, flags `i/g/m/s`),
//! compile-time refusals, ReDoS immunity, Z3 symbolic verification, `__label` taint propagation,
//! and `tts-prove-cache-v9`.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use common::Session;
use tts::compiler::{compile, compile_file};
use tts::sim::manifest_spec::{JsonVal, parse_json};
use tts_engine::engine::regex::{CompiledRegex, encode_spec};
use tts_kernel::names::Names;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-s22-{tag}-{}-{id}", std::process::id()));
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
fn uri_and_base64_builtins_and_catchable_errors() {
    let src = r#"
interface Msg {
  readonly op: string;
  readonly s: string;
}
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.op === "enc") {
    return [state + 1, encodeURIComponent(msg.s)];
  }
  if (msg.op === "dec") {
    return [state + 1, decodeURIComponent(msg.s)];
  }
  if (msg.op === "btoa") {
    return [state + 1, btoa(msg.s)];
  }
  if (msg.op === "atob") {
    const raw = atob(msg.s);
    const codes: number[] = [];
    for (let i = 0; i < raw.length; i++) {
      codes.push(raw.charCodeAt(i));
    }
    return [state + 1, codes];
  }
  if (msg.op === "errors") {
    const caught: boolean[] = [];
    const tryEnc = (x: string): boolean => {
      try { encodeURIComponent(x); return false; } catch { return true; }
    };
    let e1 = false;
    try { encodeURIComponent("\uD800"); } catch { e1 = true; }
    let e2 = false;
    try { encodeURIComponent("\uDC00"); } catch { e2 = true; }
    let d1 = false;
    try { decodeURIComponent("%"); } catch { d1 = true; }
    let d2 = false;
    try { decodeURIComponent("%2"); } catch { d2 = true; }
    let d3 = false;
    try { decodeURIComponent("%ZZ"); } catch { d3 = true; }
    let d4 = false;
    try { decodeURIComponent("%C0%AF"); } catch { d4 = true; }
    let d5 = false;
    try { decodeURIComponent("%ED%A0%80"); } catch { d5 = true; }
    let d6 = false;
    try { decodeURIComponent("%F4%90%80%80"); } catch { d6 = true; }
    let d7 = false;
    try { decodeURIComponent("%80"); } catch { d7 = true; }
    let d8 = false;
    try { decodeURIComponent("%F0%90%80"); } catch { d8 = true; }
    let b1 = false;
    try { btoa("\u0100"); } catch { b1 = true; }
    let a1 = false;
    try { atob("A"); } catch { a1 = true; }
    let a2 = false;
    try { atob("YQ="); } catch { a2 = true; }
    let a3 = false;
    try { atob("YQ==="); } catch { a3 = true; }
    let a4 = false;
    try { atob("AB=C"); } catch { a4 = true; }
    let a5 = false;
    try { atob("YWJj\x0b"); } catch { a5 = true; }
    let a6 = false;
    try { atob("!!!"); } catch { a6 = true; }
    caught.push(e1);
    caught.push(e2);
    caught.push(d1);
    caught.push(d2);
    caught.push(d3);
    caught.push(d4);
    caught.push(d5);
    caught.push(d6);
    caught.push(d7);
    caught.push(d8);
    caught.push(b1);
    caught.push(a1);
    caught.push(a2);
    caught.push(a3);
    caught.push(a4);
    caught.push(a5);
    caught.push(a6);
    return [state + 1, caught];
  }
  return [state, null];
}
"#;
    // Note: remove unused arrow helper (`tryEnc`) since closures are refused in tts
    let src = src.replace(
        "    const tryEnc = (x: string): boolean => {\n      try { encodeURIComponent(x); return false; } catch { return true; }\n    };\n",
        "",
    );
    let mut sess = Session::of(&[], &src);
    assert_eq!(
        sess.send(r#"{"op":"enc","s":"AZaz09-_.!~*'() 🚀 café?a=1&b=2"}"#),
        r#""reply":"AZaz09-_.!~*'()%20%F0%9F%9A%80%20caf%C3%A9%3Fa%3D1%26b%3D2""#
    );
    assert_eq!(
        sess.send(
            r#"{"op":"dec","s":"AZaz09-_.!~*'()%20%F0%9F%9A%80%20caf%C3%A9%3Fa%3D1%26b%3D2"}"#
        ),
        "\"reply\":\"AZaz09-_.!~*'() \u{1F680} caf\u{00E9}?a=1&b=2\""
    );
    assert_eq!(
        sess.send(r#"{"op":"btoa","s":"hello:world\u0000\u00ff"}"#),
        r#""reply":"aGVsbG86d29ybGQA/w==""#
    );
    assert_eq!(
        sess.send(r#"{"op":"atob","s":" \t\n\f\r YQ== "}"#),
        r#""reply":[97]"#
    );
    assert_eq!(sess.send(r#"{"op":"atob","s":"YR=="}"#), r#""reply":[97]"#);
    assert_eq!(
        sess.send(r#"{"op":"atob","s":"YWI"}"#),
        r#""reply":[97,98]"#
    );
    assert_eq!(sess.send(r#"{"op":"atob","s":""}"#), r#""reply":[]"#);
    assert_eq!(
        sess.send(r#"{"op":"errors","s":""}"#),
        r#""reply":[true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true]"#
    );
}

#[test]
fn regexp_operations_captures_flags_imports_and_edge_cases() {
    let tmp = TempDir::new("regex-imports");
    let lib_path = tmp.0.join("patterns.ts");
    let entry_path = tmp.0.join("actor.ts");
    fs::write(
        &lib_path,
        r#"
export const EMAIL_RE: RegExp = /^([a-z0-9._-]+)@([a-z0-9.-]+\.[a-z]{2,})$/i;
export const WORD_G = /[a-z]+/gi;
export const ESC_RE = /\d+\s+\w+\D+\W+\S+\n\r\t\f\v\0\x41\u0042/;
"#,
    )
    .unwrap();
    fs::write(
        &entry_path,
        r#"
import { EMAIL_RE, WORD_G, ESC_RE } from "./patterns.ts";

export const start: number = 0;

export function handle(state: number, msg: string): [number, unknown] {
  const localRe: RegExp = /(a+?)(a+)/;
  const optRe = /(a)(b)?/;
  const negCls = /[^a-z]+/i;
  const multiStart = /^./gm;
  const multiEnd = /.$/gm;
  const dotAll = /a.b/s;
  const dotNoS = /a.b/;
  const bounded = /^x{2,4}$/;
  const exactQ = /^y{3}$/;
  const openQ = /^z{2,}$/;
  const wb = /\bcat\b/;
  const nwb = /\Bcat\B/;
  const repCap = /(?:(a)|(b))+/;
  return [
    state + 1,
    {
      emailOk: EMAIL_RE.test(msg),
      emailMatch: msg.match(EMAIL_RE),
      words: msg.match(WORD_G),
      swapped: msg.replace(EMAIL_RE, "$2::$1::$$::$&::$01"),
      escOk: ESC_RE.test("12 abc!@#\n\r\t\f\u000b\u0000AB"),
      lazy: "aaaa".match(localRe),
      opt: "a".match(optRe),
      optRepl: "ab".replace(/(a)(x)?/, "$1|$2|$3|$0|$`|$'"),
      negCls: negCls.test("123"),
      negClsAlpha: negCls.test("ABC"),
      mlStart: "a\nb\rc".match(multiStart),
      mlEnd: "a\nb".match(multiEnd),
      dotAll: dotAll.test("a\nb"),
      dotNoS: dotNoS.test("a\nb"),
      bounded: [bounded.test("x"), bounded.test("xxx"), bounded.test("xxxxx")],
      exactQ: [exactQ.test("yy"), exactQ.test("yyy"), exactQ.test("yyyy")],
      openQ: [openQ.test("z"), openQ.test("zzz")],
      wb: [wb.test("the cat sat"), wb.test("concat")],
      nwb: [nwb.test("the cat sat"), nwb.test("scatter")],
      repCap: "ab".match(repCap),
      splitCsv: "a, b ,  c".split(/\s*,\s*/),
      splitCap: "a,b;c".split(/(,)|(;)/),
      splitZw: "abc".split(/(?:)/),
      splitEmpty: "".split(/(?:)/),
      splitMiss: "".split(/a/),
      splitEnd: "a\nb".split(/$/m),
      replZw: "abc".replace(/(?:)/g, "-"),
      matchZw: "ab".match(/a*/g),
      optChain: (msg.length > 0 ? msg : null)?.match(WORD_G) ?? null,
    },
  ];
}
"#,
    )
    .unwrap();

    let mut names = Names::default();
    let prog = compile_file(&entry_path, &mut names).expect("multi-module regex actor compiles");
    assert!(prog.verify_stack_safety());

    let (code, stdout, stderr) =
        run_tts(&["test", "--no-typecheck", "--compare-node", "--json", &{
            let t = tmp.0.join("parity.test.ts");
            fs::write(
                &t,
                r#"
import { EMAIL_RE, WORD_G } from "./patterns.ts";
export function test_s22_parity(): boolean {
  const m = "Alice@Example.ORG".match(EMAIL_RE);
  if (!m || m[1] !== "Alice" || m[2] !== "Example.ORG") return false;
  const w = "Hi 12 there".match(WORD_G);
  if (!w || w.length !== 2 || w[0] !== "Hi" || w[1] !== "there") return false;
  const r = "Alice@Example.ORG".replace(EMAIL_RE, "$2/$1/$$");
  if (r !== "Example.ORG/Alice/$") return false;
  const s = "a, b ,c".split(/\s*,\s*/);
  if (s.length !== 3 || s[1] !== "b") return false;
  if (encodeURIComponent("café 🚀") !== "caf%C3%A9%20%F0%9F%9A%80") return false;
  if (decodeURIComponent("caf%C3%A9%20%F0%9F%9A%80") !== "café 🚀") return false;
  if (btoa("hi\x00\xff") !== "aGkA/w==" || atob(" aGkA/w==\n") !== "hi\x00\xff") return false;
  return true;
}
"#,
            )
            .unwrap();
            t.to_string_lossy().into_owned()
        }]);
    assert_eq!(code, 0, "tts test --compare-node failed: {stdout} {stderr}");

    // Also run the multi-module actor directly via `tts run`
    let mut child = Command::new(tts_bin())
        .args(["run", entry_path.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        stdin
            .write_all(
                br#"{"id":1,"op":"spawn","kind":"actor","name":"a"}
{"id":2,"op":"send","to":"a","msg":"Alice.Smith@Example.ORG"}
"#,
            )
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "tts run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines.len(), 2);
    let reply = parse_json(lines[1]).unwrap();
    let r = reply.get("reply").unwrap();
    assert_eq!(r.get("emailOk").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(r.get("escOk").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(r.get("dotAll").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(r.get("dotNoS").and_then(JsonVal::as_bool), Some(false));
    assert_eq!(
        r.get("swapped").and_then(JsonVal::as_str),
        Some("Example.ORG::Alice.Smith::$::Alice.Smith@Example.ORG::Alice.Smith")
    );
    assert_eq!(r.get("replZw").and_then(JsonVal::as_str), Some("-a-b-c-"));
    assert_eq!(
        r.get("optRepl").and_then(JsonVal::as_str),
        Some("a||$3|$0||bb")
    );
    assert_eq!(
        r.get("mlStart")
            .and_then(JsonVal::as_arr)
            .map(|a| a.iter().filter_map(JsonVal::as_str).collect::<Vec<_>>()),
        Some(vec!["a", "b", "c"])
    );
    assert_eq!(
        r.get("mlEnd")
            .and_then(JsonVal::as_arr)
            .map(|a| a.iter().filter_map(JsonVal::as_str).collect::<Vec<_>>()),
        Some(vec!["a", "b"])
    );
}

#[test]
fn redos_immunity_under_bounded_fuel_and_wall_clock() {
    let src = r#"
const EVIL_RE = /^(a+)+$/;
export const start: number = 0;
export function handle(state: number, msg: string): [number, boolean] {
  return [state + 1, EVIL_RE.test(msg)];
}
"#;
    let mut sess = Session::of(&["--fuel=200000"], src);
    let payload = format!("\"{}!\"", "a".repeat(40));
    let t0 = Instant::now();
    let reply = sess.send(&payload);
    let elapsed = t0.elapsed();
    assert_eq!(reply, r#""reply":false"#);
    assert!(
        elapsed.as_millis() < 200,
        "ReDoS input took too long: {elapsed:?}"
    );
}

#[test]
fn regexp_compile_time_refusals_cover_all_disallowed_forms() {
    let cases = [
        (
            "lookahead",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /(?=a)a/.test(m)]; }",
        ),
        (
            "neg_lookahead",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /(?!a)b/.test(m)]; }",
        ),
        (
            "lookbehind",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /(?<=a)b/.test(m)]; }",
        ),
        (
            "neg_lookbehind",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /(?<!a)b/.test(m)]; }",
        ),
        (
            "backref",
            r#"export const start = 0; export function handle(s: number, m: string) { return [s, /(a)\1/.test(m)]; }"#,
        ),
        (
            "named_group",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /(?<x>a)/.test(m)]; }",
        ),
        (
            "unicode_prop",
            r#"export const start = 0; export function handle(s: number, m: string) { return [s, /\p{L}/.test(m)]; }"#,
        ),
        (
            "flag_u",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /a/u.test(m)]; }",
        ),
        (
            "flag_y",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /a/y.test(m)]; }",
        ),
        (
            "g_on_test",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /a/g.test(m)]; }",
        ),
        (
            "g_const_on_test",
            "const R = /a/g; export const start = 0; export function handle(s: number, m: string) { return [s, R.test(m)]; }",
        ),
        (
            "too_many_captures",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)/.test(m)]; }",
        ),
        (
            "too_many_states",
            "export const start = 0; export function handle(s: number, m: string) { return [s, /a{0,300}/.test(m)]; }",
        ),
        (
            "let_regex",
            "export const start = 0; export function handle(s: number, m: string) { let r = /a/; return [s, m]; }",
        ),
        (
            "escape_regex_return",
            "const R = /a/; export const start = 0; export function handle(s: number, m: string) { return [s, R]; }",
        ),
        (
            "escape_local_regex",
            "export const start = 0; export function handle(s: number, m: string) { const r = /a/; return [s, r]; }",
        ),
        (
            "new_regexp",
            r#"export const start = 0; export function handle(s: number, m: string) { return [s, new RegExp("a")]; }"#,
        ),
        (
            "split_regex_with_limit",
            "export const start = 0; export function handle(s: number, m: string) { return [s, m.split(/,/, 2)]; }",
        ),
        (
            "match_non_regex",
            r#"export const start = 0; export function handle(s: number, m: string) { return [s, m.match("a")]; }"#,
        ),
        (
            "assign_local_regex",
            "export const start = 0; export function handle(s: number, m: string) { const r = /a/; r = 1; return [s, m]; }",
        ),
        (
            "non_test_on_regex",
            "const R = /a/; export const start = 0; export function handle(s: number, m: string) { return [s, R.exec(m)]; }",
        ),
    ];
    for (label, src) in cases {
        let msg = compile_err(src);
        assert!(
            !msg.is_empty(),
            "expected non-empty refusal message for {label}"
        );
    }

    // Pattern > 256 code units refused
    let long_pat = "a".repeat(257);
    let long_src = format!(
        "export const start = 0; export function handle(s: number, m: string) {{ return [s, /{long_pat}/.test(m)]; }}"
    );
    let _ = compile_err(&long_src);

    // Direct kernel regex API edge-case error paths
    assert!(encode_spec("a", "gg").is_err());
    assert!(encode_spec("a", "z").is_err());
    assert!(encode_spec("(a", "").is_err());
    assert!(encode_spec("a)", "").is_err());
    assert!(encode_spec("[a", "").is_err());
    assert!(encode_spec("[z-a]", "").is_err());
    assert!(encode_spec("a{5,2}", "").is_err());
    assert!(encode_spec("*", "").is_err());
    assert!(encode_spec("^+", "").is_err());
    assert!(encode_spec(r"\", "").is_err());
    assert!(encode_spec(r"\01", "").is_err());
    assert!(encode_spec(r"\x1", "").is_err());
    assert!(encode_spec(r"\u123", "").is_err());
    assert!(encode_spec(r"\q", "").is_err());
    assert!(encode_spec(r"\k<x>", "").is_err());
    assert!(encode_spec("(?i:a)", "").is_err());
    assert!(CompiledRegex::compile_spec(&[u16::from(b'a')]).is_err());
}

#[test]
fn prove_soundness_taint_propagation_and_cache_v9() {
    let tmp = TempDir::new("prove-s22");
    let cache_dir = tmp.0.join("cache");

    // 1. Verified actor: guarded encodeURIComponent + btoa + roundtrip decodeURIComponent/atob + regex ops
    let verified_path = tmp.0.join("verified22.ts");
    fs::write(
        &verified_path,
        r##"
const SLUG_RE = /^[a-z0-9-]+$/;
const NUM_G = /[0-9]+/g;
const CAP_RE = /^([a-z]+)-([0-9]+)$/;
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(s: number, m: string): [number, unknown] {
  const ok = SLUG_RE.test(m) ? decodeURIComponent(encodeURIComponent(m)) : "invalid";
  const b64rt = SLUG_RE.test(m) ? atob(btoa(m)) : "";
  const m1 = m.match(CAP_RE);
  const m2 = m.match(NUM_G);
  const r = m.replace(NUM_G, "#");
  const sp = m.split(/,/);
  const spCap = m.split(/(,)/);
  const concrete = [
    encodeURIComponent("a b"),
    decodeURIComponent("a%20b"),
    btoa("hi"),
    atob("aGk="),
    SLUG_RE.test("abc-1"),
    "abc-1".match(CAP_RE),
    "1a2".match(NUM_G),
    "1a2".replace(NUM_G, "X"),
    "a,b".split(/,/),
  ];
  return [s + 1, { ok, b64rt, m1, m2, r, sp, spCap, concrete }];
}
"##,
    )
    .unwrap();
    let (code, stdout, stderr) = run_tts(&[
        "prove",
        &format!("--cache={}", cache_dir.display()),
        "--json",
        verified_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "prove verified22 failed: {stdout} {stderr}");
    assert!(
        stdout.contains(r#""ok":true"#),
        "expected ok:true: {stdout}"
    );

    // Verify cache format v9 was written and warm run hits cache
    let cache_files: Vec<_> = fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(!cache_files.is_empty(), "expected cache file written");
    let cache_raw = fs::read_to_string(cache_files[0].path()).unwrap();
    assert!(
        cache_raw.contains(r#""format":"tts-prove-cache-v10""#),
        "expected tts-prove-cache-v10 in cache: {cache_raw}"
    );
    let (code2, stdout2, stderr2) = run_tts(&[
        "prove",
        &format!("--cache={}", cache_dir.display()),
        "--json",
        verified_path.to_str().unwrap(),
    ]);
    assert_eq!(code2, 0, "warm prove failed: {stdout2} {stderr2}");
    assert!(
        stdout2.contains(r#""cached":1"#),
        "expected cache hit: {stdout2}"
    );

    // 2. Falsified actor: unguarded decodeURIComponent on untrusted symbolic string can throw
    let falsified_path = tmp.0.join("falsified22.ts");
    fs::write(
        &falsified_path,
        r#"
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(s: number, m: string): [number, string] {
  return [s + 1, decodeURIComponent(m)];
}
"#,
    )
    .unwrap();
    let (fcode, fstdout, _fstderr) =
        run_tts(&["prove", "--json", falsified_path.to_str().unwrap()]);
    assert_eq!(fcode, 1, "expected FALSIFIED (exit 1): {fstdout}");
    assert!(
        fstdout.contains("FALSIFIED"),
        "expected FALSIFIED status: {fstdout}"
    );

    // 3. Taint propagation through encodeURIComponent, btoa, match, replace, split (and clean .test)
    let taint_bad = tmp.0.join("taint_bad22.ts");
    fs::write(
        &taint_bad,
        r#"
type Secret = string & { readonly __label?: "pii" };
interface Msg { readonly s: Secret; }
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, unknown] {
  try {
    const a = encodeURIComponent(msg.s);
    const b = btoa(a);
    const c = b.replace(/[a-z]/g, "x");
    const d = c.match(/[A-Z]+/);
    return [state + 1, { a, b, c, d }];
  } catch {
    return [state + 1, "err"];
  }
}
"#,
    )
    .unwrap();
    let (tcode, tstdout, _tstderr) = run_tts(&["prove", "--json", taint_bad.to_str().unwrap()]);
    assert_eq!(tcode, 1, "expected TAINT_REFUSED: {tstdout}");
    assert!(
        tstdout.contains("TAINT_REFUSED"),
        "expected TAINT_REFUSED: {tstdout}"
    );

    // 4. Regex .test() returns boolean (clean, does not propagate string taint)
    let taint_ok = tmp.0.join("taint_ok22.ts");
    fs::write(
        &taint_ok,
        r#"
type Secret = string & { readonly __label?: "pii" };
interface Msg { readonly s: Secret; }
export const start: number = 0;
export function handle(state: number, msg: Msg): [number, boolean] {
  return [state + 1, /^[a-z]+$/.test(msg.s)];
}
"#,
    )
    .unwrap();
    let (okcode, okstdout, okstderr) = run_tts(&["prove", "--json", taint_ok.to_str().unwrap()]);
    assert_eq!(
        okcode, 0,
        "expected VERIFIED for boolean .test(): {okstdout} {okstderr}"
    );
}
