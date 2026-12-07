mod common;

use std::{fs, path::Path, process::Command};

use common::{TTS, source};

fn run(path: &Path, args: &[&str], status: i32) -> String {
    let out = Command::new(TTS).args(args).arg(path).output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(status), "{text}");
    text
}

#[test]
fn subset_import_refusals_are_not_type_errors() {
    let entry = source("entry.test", "");
    fs::write(entry.with_file_name("dep.ts"), "export const n = 1;").unwrap();
    for import in ["import './dep.ts';", "import * as dep from './dep.ts';"] {
        fs::write(
            &entry,
            format!("{import}\nexport function test_ok() {{ return true; }}"),
        )
        .unwrap();
        let json = run(&entry, &["check", "--json"], 1);
        assert!(
            json.contains(r#""source":"tts""#) && !json.contains(r#""source":"tsc""#),
            "{json}"
        );
        run(&entry, &["test"], 2);
    }
    fs::write(
        entry.with_file_name("dep.ts"),
        "export const bad: number = 'no';",
    )
    .unwrap();
    fs::write(
        &entry,
        "import './dep.ts';\nexport function test_ok() { return true; }",
    )
    .unwrap();
    assert!(run(&entry, &["test"], 1).contains("TS2322"));
}

#[test]
fn missing_import_uses_original_file_and_utf16_location() {
    let entry = source("colon: name.test", "");
    for separator in ["\n", "\r\n", "\r", "\u{2028}", "\u{2029}"] {
        fs::write(
            &entry,
            format!("// first{separator}/*😀*/ import './missing.ts';"),
        )
        .unwrap();
        let json = run(&entry, &["check", "--json"], 1);
        assert!(
            json.contains(r#"colon: name.test.ts","line":2,"col":15,"code":"TS2882""#),
            "{json}"
        );
    }
    fs::write(&entry, "import {x} from './missing.ts';").unwrap();
    assert!(run(&entry, &["test"], 1).contains("TS2307"));
    fs::write(&entry, "\rexport function test_ok( {").unwrap();
    assert!(run(&entry, &["test"], 1).contains("TS1005"));
}

#[test]
fn doctor_reports_external_tsc_without_requiring_it() {
    for (bin, ok) in [
        (
            concat!(env!("CARGO_MANIFEST_DIR"), "/node_modules/.bin/tsc"),
            true,
        ),
        ("/nonexistent/tts-test-tsc", false),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_tts-box"))
            .args(["doctor", "--json"])
            .env("TTS_TSC", bin)
            .output()
            .unwrap();
        let json = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{json}");
        assert!(
            json.contains(&format!(r#""name":"tsc","ok":{ok},"detail":"{bin}"#)),
            "{json}"
        );
    }
}
