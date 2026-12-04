mod common;

use std::process::Command;

use common::{Session, TTS, source};

#[test]
fn generic_schemas_keep_each_specialization() {
    let mut session = Session::of(
        &[],
        r#"
interface Base<T> { "content-type": T }
interface Box<T> extends Base<T> { item: T }
type Wrapper<T> = Box<T>;
type Msg = { text: Wrapper<string>; number: Wrapper<number> };
export const start = 0;
export function handle(s: number, m: Msg) {
  const { "content-type": contentType } = m.text;
  return [s, [contentType, m.number.item]];
}
"#,
    );
    assert_eq!(
        session.send(
            r#"{"text":{"content-type":"text","item":"a"},"number":{"content-type":1,"item":2}}"#
        ),
        r#""reply":["text",2]"#
    );
    assert_eq!(
        session.send(
            r#"{"text":{"content-type":"text","item":"a"},"number":{"content-type":1,"item":"b"}}"#
        ),
        r#""error":"bad_message","at":["number","item"]"#
    );
}

#[test]
fn open_objects_report_the_schema_path() {
    let mut session = Session::of(
        &[],
        r#"
type Msg = { headers: Record<string, { value: number }> };
export const start = 0;
export function handle(s: number, m: Msg) {
  return [s, Object.entries(m.headers)];
}
"#,
    );
    assert_eq!(
        session.send(r#"{"headers":{"X":{"value":2}}}"#),
        r#""reply":[["X",{"value":2}]]"#
    );
    assert_eq!(
        session.send(r#"{"headers":{"sender":{"value":"bad"}}}"#),
        r#""error":"bad_message","at":["headers"]"#
    );
    assert_eq!(
        session.send(r#"{"headers":{"__tts_set":[]}}"#),
        r#""error":"bad_message","at":["headers"]"#
    );
}

#[test]
fn collection_snapshots_are_separate_from_replies() {
    let mut session = Session::of(
        &[],
        r#"
type State = { map: Map<string, number | null | undefined>; set: Set<string> };
export const start: State = { map: new Map([["b", undefined], ["a", null]]), set: new Set(["z", "y"]) };
export function handle(s: State, msg: "keys" | "collection") {
  if (msg === "collection") return [s, s.map];
  return [s, [Array.from(s.map.keys()), s.set.values(), [41, 42].entries()]];
}
"#,
    );
    let state = r#"{"map":{"__tts_map":[["b"],["a",null]]},"set":{"__tts_set":["z","y"]}}"#;
    assert_eq!(
        session.ask(r#"{"id":1,"op":"snapshot","name":"p"}"#),
        format!(r#"{{"id":1,"state":{state}}}"#)
    );
    assert_eq!(
        session.ask(r#"{"id":2,"op":"spawn","kind":"p","name":"restored","state":{"map":{"__tts_map":[["b",4],["a",null],["b"]]},"set":{"__tts_set":["z","y","z"]}}}"#),
        r#"{"id":2,"ok":true}"#
    );
    assert_eq!(
        session.ask(r#"{"id":3,"op":"snapshot","name":"restored"}"#),
        format!(r#"{{"id":3,"state":{state}}}"#)
    );
    assert_eq!(
        session.send(r#""keys""#),
        r#""reply":[["b","a"],["z","y"],[[0,41],[1,42]]]"#
    );
    assert_eq!(session.send(r#""collection""#), r#""error":"bad_reply""#);
    assert_eq!(
        session.ask(
            r#"{"id":4,"op":"spawn","kind":"p","name":"bad","state":{"__tts_map":[["x",1,2]]}}"#
        ),
        r#"{"id":4,"error":"bad_request"}"#
    );
}

#[test]
fn integer_keys_sort_after_value_evaluation() {
    let mut session = Session::of(
        &[],
        r#"
export const start = { "10": 10, "2": 2, last: 1 };
function add(seq: number[], n: number): number {
  seq.push(n);
  return n;
}
export function handle(s: { "10": number; "2": number; last: number }, msg: null) {
  const seq: number[] = [];
  const data = { "10": add(seq, 10), "2": add(seq, 2), last: add(seq, 1) };
  return [s, [seq, Object.keys(data), Object.keys(s)]];
}
"#,
    );
    assert_eq!(
        session.send("null"),
        r#""reply":[[10,2,1],["2","10","last"],["2","10","last"]]"#
    );
}

#[test]
fn length_field_keeps_its_label() {
    let file = source(
        "label",
        r#"
type Secret = string & { readonly __label?: "private" };
export const start = 0;
export function handle(state: number, secret: Secret): [number, string] {
  return [state, { length: secret }.length];
}
"#,
    );
    let out = Command::new(TTS)
        .args(["prove", "--json"])
        .arg(file)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(stdout.contains("TAINT_REFUSED"), "{stdout}\n{stderr}");
}

#[test]
fn check_reports_multiple_index_refusals() {
    let file = source(
        "indexes",
        r#"
export const start = 0;
export function handle(state: number, msg: { text: string; values: number[]; key: string }) {
  const text = msg.text[0];
  const value = msg.values[msg.key];
  return [state, [text, value]];
}
"#,
    );
    let out = Command::new(TTS)
        .args(["check", "--json"])
        .arg(file)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("string bracket indexing")
            && stdout.contains("string-key bracket indexing"),
        "{stdout}"
    );
}

#[test]
fn return_await_resumes_inside_try_and_routes_through_finally() {
    let mut session = Session::of(
        &[],
        r#"
type State = { count: number };
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start: State = { count: 0 };
async function finish(s: State, caps: Caps): Promise<[State, number]> {
  const result = await caps.timer(1);
  if ("error" in result) throw 7;
  return [s, 2];
}
export async function handle(s: State, msg: number, caps: Caps): Promise<[State, number]> {
  try {
    return await finish(s, caps);
  } catch (error: unknown) {
    return [s, 3];
  } finally {
    s.count += 1;
  }
}
"#,
    );
    assert_eq!(
        session.send("0"),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    assert_eq!(
        session.send(r#"{"from":"timer","tag":"__k1","error":"late"}"#),
        r#""reply":3"#
    );
    assert_eq!(
        session.ask(r#"{"id":9,"op":"snapshot","name":"p"}"#),
        r#"{"id":9,"state":{"count":1}}"#
    );
    assert_eq!(
        session.send("0"),
        r#""reply":{"timer":{"afterMs":1,"tag":"__k1"}}"#
    );
    assert_eq!(
        session.send(r#"{"from":"timer","tag":"__k1"}"#),
        r#""reply":2"#
    );
    assert_eq!(
        session.ask(r#"{"id":9,"op":"snapshot","name":"p"}"#),
        r#"{"id":9,"state":{"count":2}}"#
    );
}

#[test]
fn migrate_validates_hydrated_previous_collections() {
    let mut session = Session::of(
        &[],
        r#"
type PrevState = Map<string, number | undefined>;
export const start = 0;
export function migrate(previous: PrevState): number { return previous.size; }
export function handle(state: number, msg: null): [number, number] { return [state, state]; }
"#,
    );
    assert_eq!(
        session.ask(r#"{"id":1,"op":"spawn","kind":"p","name":"good","migrate":true,"state":{"__tts_map":[["n",1],["missing"]]}}"#),
        r#"{"id":1,"ok":true}"#
    );
    assert_eq!(
        session.ask(r#"{"id":2,"op":"snapshot","name":"good"}"#),
        r#"{"id":2,"state":2}"#
    );
    assert_eq!(
        session.ask(r#"{"id":3,"op":"spawn","kind":"p","name":"bad","migrate":true,"state":{"__tts_map":[["n",null]]}}"#),
        r#"{"id":3,"error":"bad_state"}"#
    );
}

#[test]
fn state_schemas_keep_each_generic_specialization() {
    use tts::compiler::{compile_file_with_meta, meta::ShapeKind};
    use tts_kernel::names::Names;

    let file = source(
        "state",
        r#"
type Box<T> = { item: T };
type State = { text: Box<string>; number: Box<number> };
export const start: State = { text: { item: "text" }, number: { item: 1 } };
export function handle(s: State, msg: null): [State, null] { return [s, msg]; }
"#,
    );
    let (_, meta) = compile_file_with_meta(&file, &mut Names::default()).unwrap();
    let schema = meta.state_schema;
    let ShapeKind::Object { fields, .. } = &schema.nodes[schema.root as usize].kind else {
        panic!("expected a state object");
    };
    assert_eq!(fields.len(), 2);
    let kinds = fields
        .iter()
        .map(|field| {
            let ShapeKind::Object { fields, .. } = &schema.nodes[field.ty as usize].kind else {
                panic!("expected a specialized Box");
            };
            &schema.nodes[fields[0].ty as usize].kind
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        kinds.as_slice(),
        [ShapeKind::String, ShapeKind::Number]
    ));
}

#[test]
fn open_wire_values_keep_their_labels() {
    let file = source(
        "open_label",
        r#"
type Secret = string & { readonly __label?: "private" };
type Wire<T> = { readonly [key: string]: T };
export const start = 0;
export function handle(state: number, msg: Wire<Secret>): [number, unknown] {
  return [state, Object.entries(msg)];
}
"#,
    );
    let out = Command::new(TTS)
        .args(["prove", "--json"])
        .arg(file)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(stdout.contains("TAINT_REFUSED"), "{stdout}\n{stderr}");
}

#[test]
fn snapshot_envelopes_in_messages_stay_json_and_cycles_refuse() {
    let mut session = Session::of(
        &[],
        r#"
type State = { map: Map<string, State> };
type Msg = { __tts_map: string[] };
export const start: State = { map: new Map() };
export function handle(state: State, msg: Msg): [State, unknown] {
  state.map.set("self", state);
  return [state, Object.keys(msg)];
}
"#,
    );
    assert_eq!(
        session.send(r#"{"__tts_map":["raw JSON"]}"#),
        r#""reply":["__tts_map"]"#
    );
    assert_eq!(
        session.ask(r#"{"id":1,"op":"snapshot","name":"p"}"#),
        r#"{"id":1,"error":"bad_reply"}"#
    );
}

#[test]
fn tsc_diagnostics_keep_nested_type_mismatch_context() {
    let file = source(
        "continuation",
        r#"
type Input = { nested: { value: string } };
type Output = { nested: { value: number } };
export const start = 0;
export function handle(state: number, msg: Input): [number, Output] {
  return [state, msg];
}
"#,
    );
    let out = Command::new(TTS)
        .args(["check", "--json"])
        .arg(file)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains(r#"\n  The types of 'nested.value'"#)
            || stdout.contains(r#"\n  Types of property 'nested'"#),
        "{stdout}"
    );
}
