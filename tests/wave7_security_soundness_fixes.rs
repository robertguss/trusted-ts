//! Wave 7 regression tests for `tts prove` static crossing-taint soundness fixes
//! (`crates/tts-engine/src/compiler/check/meta_taint.rs`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn tts_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tts")
}

fn fresh_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tts-wave7-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_check_and_prove(tag: &str, source: &str) -> (i32, String) {
    let dir = fresh_dir(tag);
    let file = dir.join("actor.ts");
    fs::write(&file, source).expect("write actor.ts");

    let check = Command::new(tts_bin())
        .args(["check", file.to_str().unwrap()])
        .output()
        .expect("run tts check");
    assert!(
        check.status.success(),
        "{tag}: fixture failed tts check: stdout={} stderr={}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );

    let prove = Command::new(tts_bin())
        .args(["prove", file.to_str().unwrap()])
        .output()
        .expect("run tts prove");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&prove.stdout),
        String::from_utf8_lossy(&prove.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
    (prove.status.code().unwrap_or(-1), combined)
}

const TAINT_HDR: &str = r#"
type SecretBrand = { readonly __label?: "secret" };
type SecretStr = string & SecretBrand;
interface Msg { readonly s: SecretStr; readonly flag: boolean; readonly k: number; }
export const start = 0;
"#;

#[test]
fn taint_fixed_point_catches_multi_hop_loops_across_all_loop_forms() {
    let cases: &[(&str, &str)] = &[
        (
            "while-4hop",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let a: string = msg.s;
  let b = "";
  let c = "";
  let d = "";
  let e = "";
  let i = 0;
  while (i < 5) { e = d; d = c; c = b; b = a; i++; }
  return [st + 1, e];
}
"#,
        ),
        (
            "for-4hop",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let a: string = msg.s;
  let b = "";
  let c = "";
  let d = "";
  let e = "";
  for (let i = 0; i < 5; i++) { e = d; d = c; c = b; b = a; }
  return [st + 1, e];
}
"#,
        ),
        (
            "do-while-4hop",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let a: string = msg.s;
  let b = "";
  let c = "";
  let d = "";
  let e = "";
  let i = 0;
  do { e = d; d = c; c = b; b = a; i++; } while (i < 5);
  return [st + 1, e];
}
"#,
        ),
        (
            "for-of-4hop",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let a: string = msg.s;
  let b = "";
  let c = "";
  let d = "";
  let e = "";
  for (const _x of [1, 2, 3, 4, 5]) { e = d; d = c; c = b; b = a; }
  return [st + 1, e];
}
"#,
        ),
    ];

    for (name, body) in cases {
        let (code, out) = run_check_and_prove(name, &format!("{TAINT_HDR}{body}"));
        assert_eq!(code, 1, "{name}: expected TAINT VIOLATION, got: {out}");
        assert!(
            out.contains("TAINT VIOLATION") && out.contains("secret"),
            "{name}: expected taint diagnostic, got: {out}"
        );
    }
}

#[test]
fn taint_switch_fallthrough_and_conditional_break_cannot_erase_secret() {
    let cases: &[(&str, &str)] = &[
        (
            "switch-fallthrough",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let out = "clean";
  switch (msg.k) {
    case 0:
      out = msg.s;
    case 1:
      return [st + 1, out];
    default:
      return [st + 1, "safe"];
  }
}
"#,
        ),
        (
            "switch-if-break-before-clean",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let out = "clean";
  switch (msg.k) {
    case 0:
      out = msg.s;
      if (msg.flag) { break; }
      out = "clean";
    default:
      break;
  }
  return [st + 1, out];
}
"#,
        ),
    ];

    for (name, body) in cases {
        let (code, out) = run_check_and_prove(name, &format!("{TAINT_HDR}{body}"));
        assert_eq!(code, 1, "{name}: expected TAINT VIOLATION, got: {out}");
        assert!(
            out.contains("TAINT VIOLATION") && out.contains("secret"),
            "{name}: expected taint diagnostic, got: {out}"
        );
    }
}

#[test]
fn taint_loop_break_continue_and_labeled_break_cannot_erase_secret() {
    let cases: &[(&str, &str)] = &[
        (
            "for-if-break",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let out = "clean";
  for (let i = 0; i < 2; i++) {
    out = msg.s;
    if (msg.flag) { break; }
    out = "clean";
  }
  return [st + 1, out];
}
"#,
        ),
        (
            "for-if-continue",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let out = "clean";
  for (let i = 0; i < 2; i++) {
    out = msg.s;
    if (msg.flag) { continue; }
    out = "clean";
  }
  return [st + 1, out];
}
"#,
        ),
        (
            "labeled-outer-break",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let out = "clean";
  outer: for (let i = 0; i < 2; i++) {
    for (let j = 0; j < 2; j++) {
      out = msg.s;
      if (msg.flag) { break outer; }
    }
    out = "clean";
  }
  return [st + 1, out];
}
"#,
        ),
    ];

    for (name, body) in cases {
        let (code, out) = run_check_and_prove(name, &format!("{TAINT_HDR}{body}"));
        assert_eq!(code, 1, "{name}: expected TAINT VIOLATION, got: {out}");
        assert!(
            out.contains("TAINT VIOLATION") && out.contains("secret"),
            "{name}: expected taint diagnostic, got: {out}"
        );
    }
}

#[test]
fn taint_try_throw_and_finally_cannot_erase_secret() {
    let cases: &[(&str, &str)] = &[
        (
            "try-throw-before-clean",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let out = "clean";
  try {
    out = msg.s;
    if (msg.flag) { throw "boom"; }
    out = "clean";
  } catch (_e) {
    return [st + 1, out];
  }
  return [st + 1, "safe"];
}
"#,
        ),
        (
            "try-finally-reads-pre-clean-secret",
            r#"
export function handle(st: number, msg: Msg): [number, string] {
  let out = "clean";
  let leak = "clean";
  try {
    out = msg.s;
    if (msg.flag) { throw "boom"; }
    out = "clean";
  } catch (_e) {
    leak = "ok";
  } finally {
    leak = out;
  }
  return [st + 1, leak];
}
"#,
        ),
    ];

    for (name, body) in cases {
        let (code, out) = run_check_and_prove(name, &format!("{TAINT_HDR}{body}"));
        assert_eq!(code, 1, "{name}: expected TAINT VIOLATION, got: {out}");
        assert!(
            out.contains("TAINT VIOLATION") && out.contains("secret"),
            "{name}: expected taint diagnostic, got: {out}"
        );
    }
}

#[test]
fn taint_precision_preserved_for_non_leaking_strong_updates_and_sanitizers() {
    let source = format!(
        "{TAINT_HDR}{}",
        r#"
/** @sanitizer */
function sanitizeSecret(s: SecretStr): string {
  return `redacted:${s.length}`;
}

export function handle(st: number, msg: Msg): [number, string] {
  let out = "clean";
  if (msg.flag) {
    out = msg.s;
  }
  // Unconditional overwrite with no intervening break/throw/return restores clean taint.
  out = "clean";

  let safe = "init";
  try {
    const tmp = msg.s;
    safe = sanitizeSecret(tmp);
  } catch (_e) {
    return [st + 1, safe];
  }
  return [st + 1, `${out}:${safe}`];
}
"#
    );

    let (code, out) = run_check_and_prove("precision-control", &source);
    assert_eq!(
        code, 0,
        "expected non-leaking strong update & sanitizer to pass tts prove, got: {out}"
    );
    assert!(out.contains("VERIFIED"), "expected VERIFIED, got: {out}");
}
