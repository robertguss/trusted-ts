use std::{fs, process::Command};

fn check(case: &str, helper: &str, expected_code: Option<&str>) {
    let file = std::env::temp_dir().join(format!("tts-flow-{}-{case}.ts", std::process::id()));
    fs::write(&file, format!("{helper}\nexport const start = 0;\nexport function handle(s: number, m: number): [number,number] {{ return [s,m]; }}")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tts"))
        .env("PATH", "")
        .args(["check", "--json"])
        .arg(&file)
        .output()
        .unwrap();
    fs::remove_file(file).unwrap();
    let json = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(i32::from(expected_code.is_some())),
        "{case}: {json}"
    );
    if let Some(code) = expected_code {
        assert!(
            json.contains(&format!("\"code\":\"{code}\"")),
            "{case}: {json}"
        );
    }
}

#[test]
fn checks_reads_and_tracks_stable_guarded_indices() {
    check(
        "update",
        "function f(a: number[], i: number): number { a[i]++; return 0; }",
        Some("TS2322"),
    );
    check(
        "compound",
        "function f(a: Record<string, number>, i: string): number { a[i] *= 2; return 0; }",
        Some("TS2322"),
    );
    check(
        "guard",
        "function f(a: number[], i: number): number { if (a[i] !== undefined) return a[i] + 1; return 0; }",
        None,
    );
    check(
        "literal",
        "function f(a: number[]): number { if (a[0] === undefined) return 0; return a[0]; }",
        None,
    );
    check(
        "changed",
        "function f(a: number[], i: number): number { if (a[i] === undefined) return 0; i++; return a[i]; }",
        Some("TS2322"),
    );
    check(
        "optional_short",
        "function f(x: { n: number } | null): number { if (!x?.n) return x.n ?? 0; return 1; }",
        Some("TS18048"),
    );
    check(
        "optional_builtin",
        "function f(x: string | null): number { if (x?.length) return x; return 0; }",
        Some("TS2322"),
    );
    check(
        "optional",
        "function f(x: { a?: { n: number } } | null): number { if (x?.a) return x.a.n; return 0; }",
        None,
    );
}

#[test]
fn checks_dead_code_without_using_its_exits() {
    check(
        "dead",
        "function f(): number { return 1; const x: number = 'bad'; return x; }",
        Some("TS2322"),
    );
    check(
        "dead_return",
        "function f(): number { return later(); } function later() { return 1; return 'bad'; }",
        None,
    );
}

#[test]
fn infers_transitive_forward_returns() {
    check(
        "forward",
        "function f(): number { return g(); } function g() { return h(); } function h() { return 42; }",
        None,
    );
    check(
        "forward_bad",
        "function f(): number { return g(); } function g() { return 'bad'; }",
        Some("TS2322"),
    );
}

#[test]
fn preserves_handler_and_label_completions() {
    check(
        "catch",
        "function f(b: boolean): number { let x: number | string = 1; try { if (b) { x = 'bad'; throw 0; } x = 2; } catch { return x; } return 1; }",
        Some("TS2322"),
    );
    check(
        "finally",
        "function f(b: boolean): number { let x: number | string = 1; try { if (b) { x = 'bad'; return 0; } x = 2; } finally { const n: number = x; } return 1; }",
        Some("TS2322"),
    );
    check(
        "finally_break",
        "function f(): number { let x: number | string = 1; while (true) { try { break; } finally { x = 'bad'; } } return x; }",
        Some("TS2322"),
    );
    check(
        "override",
        "function f(): number { return g(); } function g() { try { return 'bad'; } finally { return 1; } }",
        None,
    );
    check(
        "label",
        "function f(b: boolean): number { let x: number | string = 0; outer: while (true) { while (true) { if (b) { x = 'bad'; break outer; } break; } x = 1; break; } return x; }",
        Some("TS2322"),
    );
    check(
        "continue",
        "function f(): number { outer: while (true) { do { continue outer; } while (false); break; } }",
        None,
    );
}
