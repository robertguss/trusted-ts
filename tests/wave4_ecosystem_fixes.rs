//! Regression tests for Wave 4 multi-tier production & strict `tts` ergonomics fixes:
//! 1. `tts-prove` enables integer/fractional decomposition (`FracInfo`) for loop-free programs
//!    that call `Number.isInteger` or `Number.isSafeInteger`, so ledger/quota/counter actors
//!    prove `VERIFIED` instead of timing out as `UNPROVED (unknown)`.
//! 2. `tts-engine` distinguishes importing actor state export `start` (even under an alias like
//!    `import { start as initState }`) from importing under a reserved local name.
//! 3. `tts-box` `parse_restart` preserves `object(...)`'s unknown-key diagnostic for object
//!    values while keeping the generic error for non-object, non-`"never"` values.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

mod common;

fn tts_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts"))
}

fn tts_box_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts-box"))
}

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tts-wave4-fix-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn loop_free_number_is_integer_actor_proves_and_catches_violation() {
    let dir = fresh_dir("prove-is-int");
    let ledger = dir.join("ledger.ts");
    fs::write(
        &ledger,
        r#"
interface State { readonly balance: number; }
type Msg =
  | { readonly kind: "deposit"; readonly amount: number }
  | { readonly kind: "debit"; readonly amount: number };

export const start: State = { balance: 100 };

const MAX_BALANCE = 1000000000;

export function invariant(s: State): boolean {
  return Number.isInteger(s.balance) && s.balance >= 0 && s.balance <= MAX_BALANCE;
}

export function handle(s: State, msg: Msg): [State, { readonly ok: boolean; readonly balance: number }] {
  if (!Number.isInteger(msg.amount) || msg.amount <= 0) {
    return [s, { ok: false, balance: s.balance }];
  }
  if (msg.kind === "deposit") {
    if (msg.amount > MAX_BALANCE - s.balance) {
      return [s, { ok: false, balance: s.balance }];
    }
    const nb = s.balance + msg.amount;
    return [{ balance: nb }, { ok: true, balance: nb }];
  }
  if (msg.amount > s.balance) {
    return [s, { ok: false, balance: s.balance }];
  }
  const nb = s.balance - msg.amount;
  return [{ balance: nb }, { ok: true, balance: nb }];
}
"#,
    )
    .unwrap();

    let out = Command::new(tts_bin())
        .args(["prove", ledger.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "loop-free Number.isInteger actor should prove VERIFIED:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("VERIFIED"),
        "expected VERIFIED in stdout, got:\n{stdout}"
    );

    let mut vm = common::Session::start(&[], &[ledger.as_path()]);
    assert_eq!(
        vm.ask(r#"{"id":1,"op":"spawn","kind":"ledger","name":"p"}"#),
        r#"{"id":1,"ok":true}"#
    );
    for id in 2..=3 {
        assert_eq!(
            vm.ask(&format!(
                r#"{{"id":{id},"op":"send","to":"p","msg":{{"kind":"deposit","amount":1.7976931348623157e308}}}}"#
            )),
            format!(r#"{{"id":{id},"reply":{{"ok":false,"balance":100}}}}"#)
        );
    }
    assert_eq!(
        vm.ask(r#"{"id":4,"op":"send","to":"p","msg":{"kind":"deposit","amount":999999900}}"#),
        r#"{"id":4,"reply":{"ok":true,"balance":1000000000}}"#
    );
    assert_eq!(
        vm.ask(r#"{"id":5,"op":"send","to":"p","msg":{"kind":"deposit","amount":1}}"#),
        r#"{"id":5,"reply":{"ok":false,"balance":1000000000}}"#
    );

    // Safe-integer variant also proves cleanly without loops.
    let safe_ledger = dir.join("safe_ledger.ts");
    fs::write(
        &safe_ledger,
        r#"
interface State { readonly used: number; readonly limit: number; }
interface Msg { readonly delta: number; }
export const start: State = { used: 0, limit: 10 };
export function invariant(s: State): boolean {
  return Number.isSafeInteger(s.used) && s.used >= 0 && s.used <= s.limit && s.limit === 10;
}
export function handle(s: State, msg: Msg): [State, boolean] {
  if (!Number.isSafeInteger(msg.delta) || msg.delta <= 0 || s.used + msg.delta > s.limit) {
    return [s, false];
  }
  return [{ used: s.used + msg.delta, limit: s.limit }, true];
}
"#,
    )
    .unwrap();

    let safe_out = Command::new(tts_bin())
        .args(["prove", safe_ledger.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        safe_out.status.code(),
        Some(0),
        "Number.isSafeInteger actor should prove VERIFIED:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&safe_out.stdout),
        String::from_utf8_lossy(&safe_out.stderr)
    );

    // Negative control: dropping the overdraft guard must still be FALSIFIED.
    let broken = dir.join("broken_ledger.ts");
    fs::write(
        &broken,
        r#"
interface State { readonly balance: number; }
interface Msg { readonly amount: number; }
export const start: State = { balance: 100 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.balance) && s.balance >= 0;
}
export function handle(s: State, msg: Msg): [State, number] {
  if (!Number.isInteger(msg.amount) || msg.amount <= 0) return [s, s.balance];
  const nb = s.balance - msg.amount;
  return [{ balance: nb }, nb];
}
"#,
    )
    .unwrap();

    let neg_out = Command::new(tts_bin())
        .args(["prove", broken.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(neg_out.status.code(), Some(1));
    let neg_err = format!(
        "{}\n{}",
        String::from_utf8_lossy(&neg_out.stdout),
        String::from_utf8_lossy(&neg_out.stderr)
    );
    assert!(
        neg_err.contains("FALSIFIED"),
        "expected FALSIFIED on broken ledger, got:\n{neg_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn aliased_import_of_start_reports_actor_state_export_error() {
    let dir = fresh_dir("import-start-alias");
    fs::write(
        dir.join("actor.ts"),
        r#"
export const start = { n: 0 };
export function helper(x: number): number { return x + 1; }
export function handle(s: { readonly n: number }, msg: { readonly x: number }) {
  return [{ n: s.n + msg.x }, s.n];
}
"#,
    )
    .unwrap();

    // 1. Importing `start` under a normal alias must blame the exported name `start`, not `initState`.
    let alias_test = dir.join("alias.test.ts");
    fs::write(
        &alias_test,
        r#"
import { start as initState } from "./actor.ts";
export function test_bad(): boolean { return initState.n === 0; }
"#,
    )
    .unwrap();

    let out = Command::new(tts_bin())
        .args(["check", alias_test.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("may not import actor state export start"),
        "expected clear actor state export error, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("reserved name initState"),
        "must not accuse user alias initState of being reserved:\n{stderr}"
    );

    // 2. Importing a valid helper under a reserved local name still reports the reserved local name.
    let reserved_local = dir.join("reserved.test.ts");
    fs::write(
        &reserved_local,
        r#"
import { helper as undefined } from "./actor.ts";
export function test_bad(): boolean { return true; }
"#,
    )
    .unwrap();

    let out2 = Command::new(tts_bin())
        .args(["check", reserved_local.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(1));
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stderr2.contains("may not import under the reserved name undefined"),
        "expected reserved local name error, got:\n{stderr2}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn manifest_restart_unknown_key_surfaces_exact_key_name() {
    let dir = fresh_dir("restart-unknown-key");
    fs::write(
        dir.join("policy.ts"),
        r#"
export const start = { n: 0 };
export function handle(s: { readonly n: number }, _m: { readonly x: number }) {
  return [s, s.n];
}
"#,
    )
    .unwrap();
    fs::create_dir_all(dir.join("box")).unwrap();
    let stamp = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    fs::write(dir.join("box.stamp"), format!("{stamp}\n")).unwrap();
    let empty_sha = stamp;

    // 1. Unknown key inside `restart` object must name the offending key.
    let bad_key_manifest = dir.join("bad-key.json");
    fs::write(
        &bad_key_manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "edge", "program": "policy.ts", "boxes": ["web"] }}],
  "boxes": [{{ "name": "web", "folder": "box", "lockfile": "{empty_sha}", "grant": {{ "read": [], "write": [], "env": [], "net": false }}, "restart": {{ "max": 2 }} }}]
}}"#
        ),
    )
    .unwrap();

    let out = Command::new(tts_box_bin())
        .args(["doctor", bad_key_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(0));
    let err = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        err.contains("unknown key max"),
        "expected unknown key name in diagnostic, got:\n{err}"
    );

    // 2. Non-object, non-"never" value keeps the clear type message.
    let bad_type_manifest = dir.join("bad-type.json");
    fs::write(
        &bad_type_manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "edge", "program": "policy.ts", "boxes": ["web"] }}],
  "boxes": [{{ "name": "web", "folder": "box", "lockfile": "{empty_sha}", "grant": {{ "read": [], "write": [], "env": [], "net": false }}, "restart": "always" }}]
}}"#
        ),
    )
    .unwrap();

    let out2 = Command::new(tts_box_bin())
        .args(["doctor", bad_type_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_ne!(out2.status.code(), Some(0));
    let err2 = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        err2.contains(r#"restart must be "never" or a valid restart object"#),
        "expected generic restart type error, got:\n{err2}"
    );

    let _ = fs::remove_dir_all(&dir);
}
