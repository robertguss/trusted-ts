mod common;

use common::{Session, source};
use tts::compiler::compile_file;
use tts_kernel::names::Names;

fn check(program: &str) -> Result<(), String> {
    compile_file(&source("actor", program), &mut Names::default()).map(|_| ())
}

#[test]
fn tagged_previous_state_validates_collection_fields() {
    let mut session = Session::of(
        &[],
        r#"
type PrevState = { items: Map<string, number>; kind: "old" } | { kind: "empty" };
export const start = 0;
export function migrate(old: PrevState): number { return old.kind === "old" ? old.items.size : 0; }
export function handle(s: number, msg: null) { return [s, msg]; }
"#,
    );
    assert_eq!(session.ask(r#"{"id":1,"op":"spawn","kind":"p","name":"valid","migrate":true,"state":{"kind":"old","items":{"__tts_map":[["x",1]]}}}"#), r#"{"id":1,"ok":true}"#);
    assert_eq!(
        session.ask(r#"{"id":2,"op":"snapshot","name":"valid"}"#),
        r#"{"id":2,"state":1}"#
    );
    assert_eq!(session.ask(r#"{"id":3,"op":"spawn","kind":"p","name":"invalid","migrate":true,"state":{"kind":"old","items":{"__tts_map":[["x",false]]}}}"#), r#"{"id":3,"error":"bad_state"}"#);
}

#[test]
fn spread_can_override_an_earlier_string_property() {
    let mut session = Session::of(
        &[],
        r#"
export const start = 0;
export function handle(s: number, msg: { data?: number[] }) {
  const obj = { data: "old", ...msg };
  return [s, obj.data[0]];
}
"#,
    );
    assert_eq!(session.send(r#"{"data":[41]}"#), r#""reply":41"#);
    let err = check(
        r#"
export const start = 0;
export function handle(s: number, msg: { data?: number[] }) {
  const obj = { ...msg, data: "new" };
  return [s, obj.data[0]];
}
"#,
    )
    .unwrap_err();
    assert!(err.contains("string bracket indexing"), "{err}");
}

#[test]
fn destructuring_preserves_known_string_properties() {
    for init in ["msg", r#"{ inner: { text: "abc" } }"#] {
        let program = format!(
            r#"
export const start = 0;
export function handle(s: number, msg: {{ inner: {{ text: string }} }}) {{
  const {{ inner: {{ text: renamed }} }} = {init};
  return [s, renamed[0]];
}}
"#
        );
        let err = check(&program).unwrap_err();
        assert!(err.contains("string bracket indexing"), "{err}");
    }
}

#[test]
fn explicit_generic_applications_are_limited_to_sixteen() {
    for depth in [16, 17] {
        let arg = format!("{}number{}", "Id<".repeat(depth), ">".repeat(depth));
        let program = format!(
            "type Id<T> = T; export const start = 0; export function handle(s: number, m: {arg}) {{ return [s, m]; }}"
        );
        let result = check(&program);
        if depth == 16 {
            result.unwrap();
        } else {
            let err = result.unwrap_err();
            assert!(
                err.contains("generic type instantiation exceeds depth 16"),
                "{err}"
            );
        }
    }
}
