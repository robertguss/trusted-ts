mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use common::{Session, TTS, source};

const ROWS: &[(&str, &str)] = &[
    ("number", r#""abc""#),
    ("number", "1e400"),
    ("number", "-0"),
    ("string", "1"),
    ("boolean", "false"),
    ("boolean", "0"),
    ("null", "null"),
    ("null", "0"),
    (r#""a" | 1 | -2 | true | null"#, "-2"),
    (r#""a" | 1 | -2 | true | null"#, "null"),
    (r#""a" | 1 | -2 | true | null"#, "2"),
    (r#""a" | 1 | -2 | true | null"#, "false"),
    ("{ a: { b: number } }", r#"{"a":{"b":"x"}}"#),
    ("{ a: number; b?: string }", r#"{"b":"x"}"#),
    ("{ a: number; b?: string }", r#"{"a":1}"#),
    ("{ a: number; b?: string }", r#"{"a":1,"b":null}"#),
    ("{ a: number }", r#"{"a":1,"z":2}"#),
    ("{ a: number }", "[1]"),
    ("{ a: number }", "null"),
    ("{ a?: number }", "[]"),
    ("{ toString: number } | number", "{}"),
    ("{ a: undefined }", r#"{"a":null}"#),
    ("number[]", "[]"),
    ("number[]", r#"{"0":1}"#),
    (
        "{ list: [number, string][] }",
        r#"{"list":[[1,"x"],[2,3]]}"#,
    ),
    ("{ list: [number, string][] }", r#"{"list":[[1,"x"],[2]]}"#),
    ("[number, string]", r#"[1,"x",2]"#),
    ("[]", "[]"),
    (
        r#"{ kind: "add"; n: number } | { kind: "list" }"#,
        r#"{"kind":"list"}"#,
    ),
    (
        r#"{ kind: "add"; n: number } | { kind: "list" }"#,
        r#"{"kind":"list","n":1}"#,
    ),
    (
        r#"{ kind: "add"; n: number } | { kind: "list" }"#,
        r#"{"kind":"add","n":"1"}"#,
    ),
    (
        r#"{ kind: "add"; n: number } | { kind: "list" }"#,
        r#"{"kind":"add"}"#,
    ),
    (
        r#"{ kind: "add"; n: number } | { kind: "list" }"#,
        r#"{"kind":"other"}"#,
    ),
    (
        r#"{ inner: ({ kind: "add"; n: number } | { kind: "list" })[] }"#,
        r#"{"inner":[{"kind":"list"},{"kind":"other"}]}"#,
    ),
    (
        r#"{ from: "caller"; msg: "inc" | "dec" } | { from: "box"; tag: number; ok: number }"#,
        r#"{"from":"caller","msg":"foo"}"#,
    ),
    (
        r#"{ from: "caller"; msg: "inc" | "dec" } | { from: "box"; tag: number; ok: number }"#,
        r#"{"from":"box","tag":0,"ok":1}"#,
    ),
    (
        r#"{ k: "a"; f: boolean } | { k: "b" }"#,
        r#"{"k":"a","f":3}"#,
    ),
    (
        r#"{ k: "a"; o?: "x" } | { k: "b" }"#,
        r#"{"k":"a","o":"y"}"#,
    ),
    ("{ a: number } | { b: number }", r#"{"a":1,"b":2}"#),
    (
        "{ a: number } | { a: number; b: number }",
        r#"{"a":1,"b":2}"#,
    ),
    (
        r#"{ ok: boolean; v: number } | { ok: "no"; v: string }"#,
        r#"{"ok":"no","v":1}"#,
    ),
    (
        r#"{ ok: boolean; v: number } | { ok: "no"; v: string }"#,
        r#"{"ok":false,"v":"x"}"#,
    ),
    (
        r#"{ at: null; v: number } | { at: "x"; v: string }"#,
        r#"{"at":"x","v":1}"#,
    ),
    (
        r#"{ a: "x"; b: "p"; v: number } | { a: "x"; b: "q"; v: string }"#,
        r#"{"a":"x","b":"q","v":1}"#,
    ),
    ("number | string[] | { a: number }", r#"["x",1]"#),
    ("number | [number] | [number, number]", "[1,2]"),
    ("number | [number] | [number, number]", "[1,2,3]"),
];

fn run_lines(program: &str, args: &[&str], script: &str) -> String {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn misfit_refusal_leaves_process_state_and_stats_untouched() {
    let program = r#"
export const start = 10;
export function handle(state: number, msg: number) {
  return [state + msg, state + msg];
}
"#;
    let mut session = Session::of(&[], program);
    let before = session.ask(r#"{"id":1,"op":"stats","name":"p"}"#);
    assert_eq!(
        session.ask(r#"{"id":2,"op":"send","to":"p","msg":"abc"}"#),
        r#"{"id":2,"error":"bad_message","at":[]}"#
    );
    let after = session.ask(r#"{"id":3,"op":"stats","name":"p"}"#);
    assert_eq!(after.replace(r#""id":3"#, r#""id":1"#), before);
    assert_eq!(
        session.ask(r#"{"id":4,"op":"send","to":"p","msg":5}"#),
        r#"{"id":4,"reply":15}"#
    );
    let final_stats = session.ask(r#"{"id":5,"op":"stats","name":"p"}"#);
    assert!(
        final_stats.ends_with(r#""queued":0,"handled":1}}"#),
        "{final_stats}"
    );
}

#[test]
fn nested_place_holds_no_part_of_refused_value() {
    let program = r#"
export const start = 0;
export function handle(state: number, msg: { a: { b: number } }) {
  return [state + 1, msg.a.b];
}
"#;
    let mut session = Session::of(&[], program);
    let r1 = session.send(r#"{"a":{"b":"SECRET_VALUE"}}"#);
    assert_eq!(r1, r#""error":"bad_message","at":["a","b"]"#);
    assert!(!r1.contains("SECRET_VALUE"));
    let r2 = session.send(r#"{"a":{"b":1},"SECRET_KEY":"SECRET_VAL"}"#);
    assert_eq!(r2, r#""error":"bad_message","at":[]"#);
    assert!(!r2.contains("SECRET_KEY") && !r2.contains("SECRET_VAL"));
}

#[test]
fn every_fits_scenario_matches_the_reference_driver() {
    let mut files = Vec::new();
    let mut script = String::new();
    let mut id = 1usize;
    for (index, (ty, msg)) in ROWS.iter().enumerate() {
        let code = format!(
            "export const start = 0;\nexport function handle(state: number, msg: {ty}) {{ return [state + 1, msg]; }}\n"
        );
        let file = source(&format!("r{index}"), &code);
        script.push_str(&format!(
            r#"{{"id":{id},"op":"spawn","kind":"r{index}","name":"p{index}"}}"#
        ));
        script.push('\n');
        id += 1;
        script.push_str(&format!(
            r#"{{"id":{id},"op":"send","to":"p{index}","msg":{msg}}}"#
        ));
        script.push('\n');
        id += 1;
        files.push(file);
    }
    let file_args: Vec<&str> = files.iter().map(|p| p.to_str().unwrap()).collect();
    let mut tts_args = vec!["run"];
    tts_args.extend(&file_args);
    let mut node_args = vec!["contract/node-driver.mjs"];
    node_args.extend(&file_args);
    let mut engine = Session::start(&[], &files.iter().map(Path::new).collect::<Vec<_>>());
    let mut engine_out = String::new();
    for line in script.lines() {
        engine_out.push_str(&engine.ask(line));
        engine_out.push('\n');
    }
    let reference_out = run_lines("node", &node_args, &script);
    assert_eq!(engine_out, reference_out);
}

#[test]
fn queued_misfit_between_valid_messages_keeps_order_and_ids() {
    let program = r#"
export const start = 0;
export function handle(state: number, msg: number) {
  let i = 0;
  while (i < 50) { i = i + 1; }
  return [state + msg, state + msg];
}
"#;
    let mut session = Session::of(&["--fuel=5"], program);
    session.write(r#"{"id":1,"op":"send","to":"p","msg":2}"#);
    session.write(r#"{"id":2,"op":"send","to":"p","msg":"nope"}"#);
    session.write(r#"{"id":3,"op":"send","to":"p","msg":3}"#);
    assert_eq!(session.read(), r#"{"id":1,"reply":2}"#);
    assert_eq!(session.read(), r#"{"id":2,"error":"bad_message","at":[]}"#);
    assert_eq!(session.read(), r#"{"id":3,"reply":5}"#);
}

#[test]
fn wide_union_and_wide_object_pause_for_a_neighbour_at_low_fuel() {
    let members: Vec<String> = (0..30)
        .map(|i| format!(r#"{{ tag: "m{i}"; body: number[] }}"#))
        .collect();
    let wide_union = format!(
        "type Msg = {};\nexport const start = 0;\nexport function handle(state: number, msg: Msg) {{ return [state + 1, state]; }}\n",
        members.join(" | ")
    );
    let neighbour = "export const start = 0;\nexport function handle(state: number, msg: number) { return [state + msg, state + msg]; }\n";
    let (w, n) = (source("wide", &wide_union), source("neigh", neighbour));
    let mut session = Session::start(&["--fuel=3"], &[&w, &n]);
    assert_eq!(
        session.ask(r#"{"id":1,"op":"spawn","kind":"wide","name":"w"}"#),
        r#"{"id":1,"ok":true}"#
    );
    assert_eq!(
        session.ask(r#"{"id":2,"op":"spawn","kind":"neigh","name":"n"}"#),
        r#"{"id":2,"ok":true}"#
    );
    // 60 KiB array ending in a string (misfit near end of body)
    let mut body = vec!["1"; 20000].join(",");
    body.push_str(r#","bad""#);
    session.write(&format!(
        r#"{{"id":10,"op":"send","to":"w","msg":{{"tag":"m29","body":[{body}]}}}}"#
    ));
    session.write(r#"{"id":11,"op":"send","to":"n","msg":7}"#);
    let first = session.read();
    let second = session.read();
    assert_eq!(first, r#"{"id":11,"reply":7}"#);
    assert_eq!(
        second,
        r#"{"id":10,"error":"bad_message","at":["body",20000]}"#
    );
}

#[test]
fn wide_8000_key_object_pauses_during_one_look_for_neighbour() {
    let keys: Vec<String> = (0..8000).map(|i| format!("k{i}: number")).collect();
    let shape = keys.join("; ");
    let program = format!(
        "type A = {{ tag: \"a\"; {shape} }};\ntype B = {{ tag: \"b\"; {shape} }};\ntype C = {{ tag: \"c\"; {shape} }};\nexport const start = 0;\nexport function handle(state: number, msg: A | B | C) {{ return [state + 1, state]; }}\n"
    );
    let neighbour = "export const start = 0;\nexport function handle(state: number, msg: number) { return [state + msg, state + msg]; }\n";
    let (w, n) = (source("wide8k", &program), source("neigh2", neighbour));
    let mut session = Session::start(&["--fuel=3", "--line=131072"], &[&w, &n]);
    assert_eq!(
        session.ask(r#"{"id":1,"op":"spawn","kind":"wide8k","name":"w"}"#),
        r#"{"id":1,"ok":true}"#
    );
    assert_eq!(
        session.ask(r#"{"id":2,"op":"spawn","kind":"neigh2","name":"n"}"#),
        r#"{"id":2,"ok":true}"#
    );
    let mut entries: Vec<String> = (0..8000).map(|i| format!(r#""k{i}":1"#)).collect();
    entries.push(r#""tag":"z""#.to_string());
    session.write(&format!(
        r#"{{"id":10,"op":"send","to":"w","msg":{{{}}}}}"#,
        entries.join(",")
    ));
    session.write(r#"{"id":11,"op":"send","to":"n","msg":9}"#);
    let first = session.read();
    let second = session.read();
    assert_eq!(first, r#"{"id":11,"reply":9}"#);
    assert_eq!(second, r#"{"id":10,"error":"bad_message","at":[]}"#);
}

#[test]
fn deep_recursive_union_is_refused_in_linear_steps() {
    // AE11: recursive union of object types nested 60 deep
    let program = r#"
type Node = { kind: "a"; next: Node } | { kind: "b"; next: Node } | null;
export const start = 0;
export function handle(state: number, msg: Node) {
  return [state + 1, state];
}
"#;
    let mut session = Session::of(&["--json-depth=80"], program);
    let valid = format!(
        "{}{}{}",
        r#"{"kind":"a","next":"#.repeat(60),
        "null",
        "}".repeat(60)
    );
    assert_eq!(session.send(&valid), r#""reply":0"#);
    let bad = format!(
        "{}{}{}",
        r#"{"kind":"a","next":"#.repeat(60),
        "7",
        "}".repeat(60)
    );
    let place = format!("[{}]", vec![r#""next""#; 60].join(","));
    assert_eq!(
        session.send(&bad),
        format!(r#""error":"bad_message","at":{place}"#)
    );
}

#[test]
fn process_near_cap_keeps_its_state_after_refused_message() {
    let program = r#"
export const start: number[] = [];
export function handle(state: number[], msg: number[]) {
  let i = 0;
  while (i < msg.length) {
    state.push(msg[i]);
    i = i + 1;
  }
  return [state, state.length];
}
"#;
    let mut session = Session::of(&["--cap=8192"], program);
    let batch = format!("[{}]", vec!["1"; 200].join(","));
    assert_eq!(session.send(&batch), r#""reply":200"#);
    assert_eq!(
        session.send(r#""wrong""#),
        r#""error":"bad_message","at":[]"#
    );
    assert_eq!(session.send("[]"), r#""reply":200"#);
}

#[test]
fn bad_message_reply_longer_than_line_limit_becomes_too_large() {
    let program = r#"
export const start = 0;
export function handle(state: number, msg: { veryLongDeclaredPropertyNameHereExceedingLimit: number }) {
  return [state, 0];
}
"#;
    let mut session = Session::of(&["--line=60"], program);
    assert_eq!(session.send("{}"), r#""error":"too_large""#);
}

#[test]
fn tts_run_refuses_untyped_handle() {
    let file = source(
        "bare",
        "export const start = 0;\nexport function handle(state, msg) { return [state, msg]; }\n",
    );
    let run = Command::new(TTS)
        .args(["run", file.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    assert!(run.stdout.is_empty());
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(err.contains("msg") && err.contains("no type"), "{err}");
}
