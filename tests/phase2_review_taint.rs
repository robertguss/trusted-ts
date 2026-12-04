mod common;

use tts::compiler::{compile_file_with_meta, meta::ProgramMeta};
use tts::prove::taint::check_standalone_taint;
use tts_kernel::names::Names;

fn metadata(actor: &str) -> ProgramMeta {
    let src = format!("type Secret = string & {{ readonly __label?: \"private\" }};\n{actor}");
    compile_file_with_meta(&common::source("actor", &src), &mut Names::default())
        .unwrap()
        .1
}

fn assert_sinks(meta: &ProgramMeta, expected: &[&str]) {
    let audit = check_standalone_taint("actor", meta);
    let mut sinks = Vec::new();
    for v in &audit.violations {
        assert_eq!(v.label, "private");
        sinks.push(v.sink.as_str());
    }
    assert_eq!(sinks, expected);
}

#[test]
fn quoted_caps_keep_answer_schema_and_label() {
    for signature in [
        r#""ask"(box: "b", fn: "f", args: []): Promise<Answer>"#,
        r#""ask": (box: "b", fn: "f", args: []) => Promise<Answer>"#,
    ] {
        for (payload, expected) in [("Secret", &["reply"][..]), ("string", &[][..])] {
            let meta = metadata(&format!(
                r#"
type Answer = {{ ok: {payload} }} | {{ error: string }};
interface Caps {{ {signature}; }}
export const start = 0;
export async function handle(s: number, m: number, caps: Caps): Promise<[number, string]> {{
  const ans = await caps.ask("b", "f", []);
  if ("ok" in ans) return [s, ans.ok];
  return [s, ""];
}}"#
            ));
            assert!(meta.caps_ans_schemas.contains_key("ask"));
            assert_sinks(&meta, expected);
        }
    }
}

#[test]
fn from_entries_properties_are_values_not_collection_metadata() {
    for (expr, expected) in [
        ("Object.fromEntries(m.pairs).length", &["reply"][..]),
        ("Object.fromEntries(m.pairs).size", &["reply"][..]),
        ("m.pairs.length", &[][..]),
        ("new Map<string, Secret>(m.pairs).size", &[][..]),
    ] {
        let meta = metadata(&format!(
            r#"
export const start = 0;
export function handle(s: number, m: {{ pairs: [string, Secret][] }}) {{
  return [s, {expr}];
}}"#
        ));
        assert_sinks(&meta, expected);
    }
}

#[test]
fn state_extra_fields_use_index_signature_labels() {
    for (state, next, expected) in [
        ("Record<string, Secret>", "s", &[][..]),
        ("Record<string, Secret>", "{ note: m }", &[][..]),
        ("Record<string, string>", "{ note: m }", &["state.note"][..]),
        (
            "{ note?: string; [key: string]: Secret | undefined }",
            "{ note: m }",
            &["state.note"][..],
        ),
    ] {
        let meta = metadata(&format!(
            r#"
type State = {state};
export const start: State = {{}};
export function handle(s: State, m: Secret): [State, number] {{
  return [{next}, 0];
}}"#
        ));
        assert_sinks(&meta, expected);
    }
}

#[test]
fn state_wildcard_rejects_an_unapproved_record_value() {
    let meta = metadata(
        r#"
type State = Record<string, string>;
export const start: State = {};
export function handle(s: State, m: Record<string, Secret>): [State, number] {
  return [m, 0];
}"#,
    );
    assert_sinks(&meta, &["state.length", "state.size", "state[*]"]);
}
