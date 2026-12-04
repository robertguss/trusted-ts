mod common;

use common::{TTS, source};
use std::process::Command;

fn prove(text: &str, exit: i32) -> String {
    let output = Command::new(TTS)
        .args(["prove", "--json"])
        .arg(source("actor", text))
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

#[test]
fn symbolic_shallow_copies_do_not_prove_distinct_element_identity() {
    for copy in ["Array.from(msg)", "[...msg.values()]"] {
        let report = prove(
            &format!(
                r#"
export const start = true;
export function invariant(s: boolean): boolean {{ return s; }}
export function handle(s: boolean, msg: {{ n: number }}[]): [boolean, boolean] {{
  if (msg.length === 0) return [s, true];
  const copy = {copy};
  return [copy[0] !== msg[0], true];
}}
"#
            ),
            1,
        );
        assert!(
            report.contains(r#""name":"inductive_invariant","status":"UNKNOWN""#),
            "{report}"
        );
    }
}

#[test]
fn incomplete_copy_in_migration_cannot_verify_preservation() {
    let report = prove(
        r#"
type PrevState = { n: number }[];
type State = boolean;
export const start: State = true;
export function invariant(s: State): boolean { return s; }
export function migrate(old: PrevState): State {
  const copy = Array.from(old);
  return copy[0] !== old[0];
}
export function handle(s: State, msg: null): [State, null] { return [s, msg]; }
"#,
        1,
    );
    assert!(
        report.contains(r#""name":"migrate_preserves_invariant","status":"UNKNOWN""#),
        "{report}"
    );
}

#[test]
fn exact_shallow_copy_shares_elements_but_not_slots() {
    let report = prove(
        r#"
export const start = true;
export function invariant(s: boolean): boolean { return s; }
export function handle(s: boolean, msg: number): [boolean, number] {
  const original = [{ n: 1 }];
  const copy = Array.from(original);
  const item = copy[0];
  if (item === undefined) return [false, msg];
  item.n = 2;
  copy[0] = { n: 3 };
  return [original[0]?.n === 2, msg];
}
"#,
        0,
    );
    assert!(report.contains("\"status\":\"VERIFIED\""), "{report}");
}

#[test]
fn stringify_checks_nested_open_state_rest_values() {
    for (value, exit) in [
        ("Map<string, number>", 1),
        ("Set<string>", 1),
        ("number", 0),
    ] {
        let report = prove(
            &format!(
                r#"
type State = Record<string, {{ value: {value} }}>[];
export const start: State = [];
export function handle(s: State, msg: null): [State, string] {{
  return [s, JSON.stringify(s)];
}}
"#
            ),
            exit,
        );
        if exit == 1 {
            assert!(
                report.contains("\"status\":\"UNKNOWN\"")
                    || report.contains("\"status\":\"FALSIFIED\""),
                "{report}"
            );
        }
    }
}
