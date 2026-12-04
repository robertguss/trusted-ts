mod common;

use std::process::Command;

use common::{TTS, source};

fn prove(name: &str, text: &str) -> (i32, String) {
    let path = source(name, text);
    let out = Command::new(TTS)
        .args(["prove", "--json", "--unwind=8"])
        .arg(path)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn rejected(name: &str, text: &str, verdicts: &[&str]) {
    let (status, out) = prove(name, text);
    assert_eq!(status, 1, "{name}\n{out}");
    assert!(
        verdicts
            .iter()
            .any(|v| out.contains(&format!("\"status\":\"{v}\""))),
        "{name}\n{out}"
    );
}

fn verified(name: &str, text: &str) {
    let (status, out) = prove(name, text);
    assert_eq!(status, 0, "{name}\n{out}");
    assert!(out.contains("\"status\":\"VERIFIED\""), "{name}\n{out}");
}

#[test]
fn negative_zero_exponent_is_one() {
    verified(
        "negative_zero_exponent",
        r#"
export const start = 1;
export function invariant(state: number): boolean { return state === 1; }
export function handle(state: number, msg: number): [number, number] {
  return [msg ** -0, state];
}
"#,
    );
}

#[test]
fn repeated_open_property_checks_agree() {
    verified(
        "open_presence",
        r#"
export const start = true;
export function invariant(state: boolean): boolean { return state; }
export function handle(state: boolean, msg: string): [boolean, boolean] {
  let obj: { x?: number } = {};
  try { obj = JSON.parse(msg); } catch { return [state, false]; }
  if (obj === null || typeof obj !== "object" || Array.isArray(obj)) return [state, false];
  return [Object.hasOwn(obj, "x") === Object.hasOwn(obj, "x"), state];
}
"#,
    );
}

#[test]
fn clean_returns_capture_only_their_own_path() {
    verified(
        "clean_exits",
        r#"
type Secret = string & { readonly __label?: "private" };
type Msg = { readonly flag: boolean; readonly value: Secret };
export const start = 0;
export function handle(state: number, msg: Msg): [number, string] {
  const local = { note: "public" };
  if (msg.flag) {
    local.note = msg.value;
    return [state, "not returned"];
  }
  return [state, local.note];
}
"#,
    );
}

#[test]
fn sanitizer_can_return_redacted_next_state() {
    verified(
        "redacted_next_state",
        r#"
type Secret = string & { readonly __label?: "private" };
type State = { note: string };
/** @sanitizer */
function redact(note: Secret): [State, string] {
  return [{ note: note.substring(0, 0) }, "redacted"];
}
export const start: State = { note: "" };
export function handle(state: State, msg: Secret): [State, string] {
  return redact(msg);
}
"#,
    );
}

#[test]
fn literal_string_order_uses_utf16_units() {
    verified(
        "utf16_literal_order",
        r#"
export const start = true;
export function invariant(state: boolean): boolean { return state; }
export function handle(state: boolean, msg: boolean): [boolean, boolean] {
  return ["\u{2ffff}" < "\u{30000}", msg];
}
"#,
    );
}

#[test]
fn deep_message_instantiation_is_unknown() {
    rejected(
        "deep_schema",
        r#"
export const start = 0;
type Msg = { a: { b: { c: { d: { e: { f: { g: number } } } } } } };
export function handle(state: number, msg: Msg): [number, number] {
  if (msg.a.b.c.d.e.f.g !== null) throw "deep leaf";
  return [state, 0];
}
"#,
        &["UNKNOWN"],
    );
}

#[test]
fn symbolic_division_preserves_negative_zero() {
    rejected(
        "signed_zero",
        r#"
export const start = 0;
export function handle(state: number, msg: number): [number, number] {
  if (Object.is(msg, -0) && 1 / msg === -1 / 0) throw "negative infinity";
  return [state, 0];
}
"#,
        &["FALSIFIED"],
    );
}

#[test]
fn prover_refuses_unmodeled_or_faulting_paths() {
    let cases = [
        (
            "overflow",
            r#"
export const start = 0;
export function handle(state: number, msg: number): [number, number] {
  if (msg === Number.MAX_VALUE && msg * 2 === 1 / 0) throw "overflow";
  return [state, 0];
}
"#,
        ),
        (
            "open_json",
            r#"
export const start = 0;
export function handle(state: number, msg: string): [number, number] {
  let obj: { x?: number } = {};
  try { obj = JSON.parse(msg); } catch { return [state, 0]; }
  if (obj !== null && obj.x === 5) throw "open property";
  return [state, 0];
}
"#,
        ),
        (
            "symbolic_key",
            r#"
export const start = 0;
export function handle(state: number, msg: string): [number, number] {
  const obj = Object.fromEntries([[msg, 1]]);
  if (Object.hasOwn(obj, "x")) throw "dynamic property";
  return [state, 0];
}
"#,
        ),
        (
            "symbolic_write",
            r#"
export const start = 0;
export function handle(state: number, msg: number[]): [number, number] {
  const at = msg.length;
  msg.push(3);
  msg[at] = 7;
  if (msg.at(-1) === 7) throw "written tail";
  return [state, 0];
}
"#,
        ),
        (
            "transitive_write",
            r#"
type Counter = { n: number };
function write(box: Counter): number { box.n += 1; return box.n; }
function leaf(box: Counter): number { return write(box); }
function mid(box: Counter): number { return leaf(box); }
function top(box: Counter): number { return mid(box); }
export const start = 0;
export function handle(state: number, msg: number): [number, number] {
  const box = { n: 0 };
  let i = 0;
  /** @invariant i >= 0 */
  while (i < 32) { top(box); i += 1; }
  if (box.n > 16) throw "transitive write";
  return [state, msg];
}
"#,
        ),
        (
            "utf16",
            r#"
export const start = 0;
export function handle(state: number, msg: boolean): [number, number] {
  const s = (msg ? "😀" : "abc") + "";
  if (s.length === 2) throw "surrogate pair";
  return [state, 0];
}
"#,
        ),
        (
            "conditional_cycle",
            r#"
type Link = { next?: Link };
export const start = 0;
export function handle(state: number, msg: boolean): [number, string] {
  const a: Link = {};
  a.next = msg ? a : {};
  return [state, JSON.stringify(a) ?? ""];
}
"#,
        ),
    ];
    for (name, text) in cases {
        rejected(name, text, &["FALSIFIED", "UNKNOWN"]);
    }
}

fn taint_body(name: &str, helper: &str, body: &str) {
    let text = format!(
        r#"
type Secret = string & {{ readonly __label?: "private" }};
{helper}
export const start = 0;
export function handle(state: number, msg: Secret): [number, unknown] {{
{body}
}}
"#
    );
    rejected(name, &text, &["TAINT_REFUSED"]);
}

#[test]
fn aliases_and_nested_mutations_keep_labels() {
    let cases = [
        (
            "alias",
            "const a = { x: '' }; const b = a; b.x = msg; return [state, a];",
        ),
        (
            "nested",
            "const a = { nested: { x: '' } }; a.nested.x = msg; return [state, a];",
        ),
        (
            "nested_index",
            "const a = { items: [''] }; a.items[0] = msg; return [state, a];",
        ),
        (
            "conditional",
            "const a = { x: '' }; const b = { x: '' }; (msg.length > 0 ? a : b).x = msg; return [state, a];",
        ),
        (
            "post_insertion",
            "const inner = { x: '' }; const out = { inner }; inner.x = msg; return [state, out];",
        ),
        (
            "object_assign",
            "const a = { nested: { x: '' } }; Object.assign(a.nested, { x: msg }); return [state, a];",
        ),
    ];
    for (name, body) in cases {
        taint_body(name, "", body);
    }
    taint_body(
        "sync_helper",
        "function write(a: { x: string }, msg: Secret): void { a.x = msg; }",
        "const a = { x: '' }; write(a, msg); return [state, a];",
    );
}

#[test]
fn nested_push_writes_into_the_reachable_heap() {
    taint_body(
        "push",
        "",
        "const out = { items: [''] }; out.items.push(msg); return [state, out];",
    );
}

#[test]
fn unannotated_sanitizer_propagates_its_return_label() {
    taint_body(
        "no_implicit_sanitizer",
        "function passthrough(s: Secret): string { return s; }",
        "return [state, passthrough(msg)];",
    );
}

#[test]
fn invalid_sanitizer_tags_refuse_compilation() {
    let cases = [
        ("/** @sanitizer */\nconst unused = 0;", ""),
        (
            "/** @sanitizer */\nfunction helper(x: string): string { return x; }",
            "",
        ),
        (
            "/** @sanitizer(\"private\") */\nfunction helper(x: Secret): string { return x; }",
            "",
        ),
        (
            "/** @sanitizer */\nfunction test_helper(x: Secret): string { return x; }",
            "",
        ),
        ("", "/** @sanitizer */"),
    ];
    for (prefix, suffix) in cases {
        let text = format!(
            "type Secret = string & {{ readonly __label?: 'private' }};\n{prefix}\nexport const start = 0;\nexport function handle(s: number, m: Secret): [number, string] {{ return [s, m]; }}\n{suffix}"
        );
        let path = source("invalid_sanitizer", &text);
        let check = Command::new(TTS).arg("check").arg(&path).output().unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );
        assert_eq!(check.status.code(), Some(1), "{all}");
        assert!(all.contains("@sanitizer"), "{all}");
        let (status, out) = prove("invalid_sanitizer", &text);
        assert_eq!(status, 2, "{out}");
        assert!(out.contains("@sanitizer"), "{out}");
    }
}

#[test]
fn async_sanitizer_declassifies_its_result_and_retains_parameter_mutations() {
    let file = r#"
type Secret = string & { readonly __label?: "private" };
type Box = { x: string };
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
/** @sanitizer */
async function redact(target: Box, secret: Secret, caps: Caps): Promise<string> {
  target.x = secret;
  await caps.timer(1);
  return secret;
}
export const start = 0;
export async function handle(state: number, msg: Secret, caps: Caps): Promise<[number, string]> {
  const out = { x: "" };
  const clean = await redact(out, msg, caps);
  return [state, RESULT];
}
"#;
    rejected(
        "async_helper_side_effect",
        &file.replace("RESULT", "out.x"),
        &["TAINT_REFUSED"],
    );
    let (status, out) = prove("async_helper_return", &file.replace("RESULT", "clean"));
    assert_eq!(status, 0, "{out}");
    assert!(out.contains("\"status\":\"VERIFIED\""), "{out}");
}

#[test]
fn nested_await_reads_live_actor_state() {
    rejected(
        "live_await_state",
        r#"
type Secret = string & { readonly __label?: "private" };
type State = { x: string };
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
async function suspend(value: State, data: Secret, caps: Caps): Promise<string> {
  value.x = data;
  await caps.timer(1);
  return "ok";
}
export const start: State = { x: "" };
export async function handle(state: State, msg: Secret, caps: Caps): Promise<[State, string]> {
  const reply = await suspend(state, msg, caps);
  return [{ x: "" }, reply];
}
"#,
        &["TAINT_REFUSED"],
    );
}
