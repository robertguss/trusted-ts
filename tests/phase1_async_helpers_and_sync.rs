//! Phase 1 async-helper and typed capability synchronization integration tests.

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::TTS;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "phase1-async-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, rel: &str, text: &str) -> PathBuf {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tts_dx_bin() -> PathBuf {
    let path = Path::new(env!("CARGO_BIN_EXE_tts")).with_file_name("tts-dx");
    static BUILT: std::sync::Once = std::sync::Once::new();
    BUILT.call_once(|| {
        let target_dir = Path::new(env!("CARGO_BIN_EXE_tts"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo target dir");
        let status = Command::new("cargo")
            .args(["build", "--locked", "--bin", "tts-dx", "--target-dir"])
            .arg(target_dir)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .expect("build tts-dx");
        assert!(status.success(), "cargo build --bin tts-dx failed");
    });
    static NEXT_COPY: AtomicUsize = AtomicUsize::new(0);
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "tts-dx-copy-{}-{}",
        std::process::id(),
        NEXT_COPY.fetch_add(1, Ordering::Relaxed)
    ));
    for _ in 0..20 {
        let _ = fs::remove_file(&copy);
        fs::copy(&path, &copy).expect("copy tts-dx");
        if fs::metadata(&copy).map(|m| m.len()).ok() == fs::metadata(&path).map(|m| m.len()).ok() {
            return copy;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    copy
}

fn run(cmd: &Path, args: &[&str]) -> (i32, String, String) {
    let mut command = Command::new(cmd);
    command.args(args);
    let mut out = command.output();
    for _ in 0..200 {
        if !matches!(&out, Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        out = command.output();
    }
    let out = out.unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn run_lines(cmd: &str, args: &[&str], lines: &[&str]) -> Vec<String> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut replies = Vec::new();
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        for line in lines {
            writeln!(stdin, "{line}").unwrap();
            stdin.flush().unwrap();
            let mut reply = String::new();
            stdout.read_line(&mut reply).unwrap();
            replies.push(reply.trim_end().to_string());
        }
    }
    assert!(child.wait().unwrap().success());
    replies
}

fn assert_parity(dir: &TempDir) {
    let entry = dir.0.join("actor.ts");
    let script = [
        r#"{"id":1,"op":"spawn","kind":"actor","name":"a"}"#,
        r#"{"id":2,"op":"send","to":"a","msg":{"n":3}}"#,
        r#"{"id":3,"op":"send","to":"a","msg":{"from":"timer","tag":"__k1"}}"#,
        r#"{"id":4,"op":"send","to":"a","msg":{"from":"timer","tag":"__k2"}}"#,
    ];
    let entry_s = entry.to_str().unwrap();
    let node = run_lines("node", &["contract/node-driver.mjs", entry_s], &script);
    let tts = run_lines(TTS, &["run", entry_s], &script);
    assert_eq!(node, tts);
}

fn check_refusal(path: &Path, expected: &str) {
    let (code, _, err) = run(Path::new(TTS), &["check", path.to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains(expected), "{err}");
}

#[test]
fn async_helpers_cross_module_nested_try_and_node_parity() {
    let dir = TempDir::new();
    dir.write(
        "helpers.ts",
        r#"
export const offset = 4;
function plus(n: number): number { return n + 1; }
export async function inner(n: number): Promise<number> {
  return plus(n + offset);
}
"#,
    );
    dir.write(
        "actor.ts",
        r#"
import { inner } from "./helpers.ts";
interface Caps { timer(afterMs: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
async function outer(n: number, caps: Caps): Promise<number> {
  try {
    const stepped = await inner(n);
    const fired = await caps.timer(1);
    if ("error" in fired) { throw fired.error; }
    return stepped + 10;
  } catch (err) {
    return 99;
  } finally {
    await caps.timer(1);
  }
}
export async function handle(state: number, msg: { readonly n: number }, caps: Caps): Promise<[number, number]> {
  const answer = await outer(msg.n, caps);
  return [state, answer];
}
"#,
    );
    assert_parity(&dir);
}

#[test]
fn async_helper_refusals_and_json_hints() {
    let dir = TempDir::new();
    let prelude = "export const start = 0;\n";
    let handle = "export async function handle(state: number, msg: number): Promise<[number, number]> { const x = await a(); return [state, x]; }\n";
    for (name, body, expected) in [
        (
            "self",
            "async function a(): Promise<number> { return await a(); }\n",
            "recursive async helper a is not allowed",
        ),
        (
            "mutual",
            "async function a(): Promise<number> { return await b(); }\nasync function b(): Promise<number> { return await a(); }\n",
            "recursive async helper",
        ),
        (
            "unawaited",
            "async function a(): Promise<number> { return 1; }\n",
            "",
        ),
    ] {
        let src = if name == "unawaited" {
            format!(
                "{prelude}async function a(): Promise<number> {{ return 1; }}\nexport async function handle(state: number, msg: number): Promise<[number, number]> {{ a(); return [state, 0]; }}\n"
            )
        } else {
            format!("{prelude}{body}{handle}")
        };
        let file = dir.write(&format!("{name}.ts"), &src);
        check_refusal(
            &file,
            if expected.is_empty() {
                "must be called with await"
            } else {
                expected
            },
        );
    }

    let sync = dir.write(
        "sync.ts",
        "async function a(): Promise<number> { return 1; }\nfunction b(): number { return a(); }\nexport const start = 0;\nexport async function handle(state: number, msg: number): Promise<[number, number]> { return [state, b()]; }\n",
    );
    check_refusal(&sync, "may not be called from synchronous function");

    let bad = dir.write("json.ts", "export const start = 0;\nexport function handle(s: number, m: number) { return [s, m as number]; }\n");
    let (code, out, _) = run(Path::new(TTS), &["check", "--json", bad.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(out.contains(r#""hint":"remove the type assertion and narrow at runtime with typeof, Array.isArray, in, or explicit null/undefined checks"#), "{out}");
}

#[test]
fn async_helper_depth_and_site_caps_are_enforced() {
    let dir = TempDir::new();
    let mut deep = String::new();
    for i in 0..17 {
        let body = if i == 16 {
            "1".to_string()
        } else {
            format!("await h{}()", i + 1)
        };
        deep.push_str(&format!(
            "async function h{i}(): Promise<number> {{ const x = {body}; return x; }}\n"
        ));
    }
    deep.push_str("export const start = 0;\nexport async function handle(state: number, msg: number): Promise<[number, number]> { const x = await h0(); return [state, x]; }\n");
    check_refusal(&dir.write("deep.ts", &deep), "expansion depth exceeds 16");

    let mut many = String::from(
        "async function h(): Promise<number> { return 1; }\nexport const start = 0;\nexport async function handle(state: number, msg: number): Promise<[number, number]> {\n",
    );
    for i in 0..129 {
        many.push_str(&format!("  const x{i} = await h();\n"));
    }
    many.push_str("  return [state, x0];\n}\n");
    check_refusal(&dir.write("many.ts", &many), "expansion sites exceed 128");
}

#[test]
fn unused_async_helper_bodies_and_bogus_caps_are_refused() {
    let dir = TempDir::new();
    let start = "export const start = 0;\n";
    let async_handle = "export async function handle(state: number, msg: number): Promise<[number, number]> { return [state, msg]; }\n";
    let sync_handle = "export function handle(state: number, msg: number): [number, number] { return [state, msg]; }\n";
    for (name, helper, handle, expected) in [
        (
            "dead_var_async",
            "async function dead(): Promise<number> { var x = 1; return x; }\n",
            async_handle,
            "var is not allowed",
        ),
        (
            "dead_class_async",
            "async function dead2(): Promise<number> { class C {} return 1; }\n",
            async_handle,
            "ClassDeclaration is not allowed",
        ),
        (
            "dead_var_sync",
            "async function dead(): Promise<number> { var x = 1; return x; }\n",
            sync_handle,
            "var is not allowed",
        ),
        (
            "dead_class_sync",
            "async function dead2(): Promise<number> { class C {} return 1; }\n",
            sync_handle,
            "ClassDeclaration is not allowed",
        ),
    ] {
        let file = dir.write(&format!("{name}.ts"), &format!("{start}{helper}{handle}"));
        check_refusal(&file, expected);
    }

    let bogus = dir.write(
        "bogus_caps.ts",
        &format!("interface BogusCaps {{ badMethod(): number; }}\n{start}{sync_handle}"),
    );
    let (code, _, _) = run(Path::new(TTS), &["check", bogus.to_str().unwrap()]);
    assert_eq!(code, 1);

    let malformed = dir.write(
        "malformed_caps.ts",
        &format!(
            "interface MalformedCaps {{ http(req: {{ readonly origin: string }}): Promise<number>; }}\n{start}{sync_handle}"
        ),
    );
    check_refusal(&malformed, "Caps.http req requires string field method");
}

#[test]
fn tts_dx_sync_is_deterministic_checkable_and_valid_typescript() {
    let dir = TempDir::new();
    let manifest = Path::new("examples/payments-webhook/manifest.json");
    let dx = tts_dx_bin();
    let out_a = dir.write("a.ts", "");
    let out_b = dir.0.join("b.ts");
    let ma = manifest.to_str().unwrap();
    let (code_a, _, err_a) = run(&dx, &["sync", &format!("--out={}", out_a.display()), ma]);
    assert_eq!(code_a, 0, "{err_a}");
    let (code_b, _, err_b) = run(&dx, &["sync", &format!("--out={}", out_b.display()), ma]);
    assert_eq!(code_b, 0, "{err_b}");
    assert_eq!(fs::read(&out_a).unwrap(), fs::read(&out_b).unwrap());
    let text = fs::read_to_string(&out_a).unwrap();
    assert!(text.contains("TTS_MANIFEST_SHA256"));
    assert!(text.contains("export interface WebhookCaps"));
    assert!(!text.contains("interface ListenCaps"));

    let check_arg = format!("--out={}", out_a.display());
    let (check_code, _, check_err) = run(&dx, &["sync", "--check", &check_arg, ma]);
    assert_eq!(check_code, 0, "{check_err}");
    fs::write(&out_a, b"drift\n").unwrap();
    let (drift_code, _, _) = run(&dx, &["sync", "--check", &check_arg, ma]);
    assert_eq!(drift_code, 1);
    let (usage_code, _, _) = run(&dx, &["sync", "--bogus", ma]);
    assert_eq!(usage_code, 2);
}

#[test]
fn payments_webhook_dogfood_checks_tests_and_proves() {
    let actor = "examples/payments-webhook/actor.ts";
    let test = "examples/payments-webhook/actor.test.ts";
    let (code, _, err) = run(Path::new(TTS), &["check", actor, test]);
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = run(Path::new(TTS), &["test", test]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("4 passed"), "{out}");
    let (code, out, err) = run(
        Path::new(TTS),
        &[
            "prove",
            "--jobs=2",
            "examples/payments-webhook/manifest.json",
        ],
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("VERIFIED"), "{out}");
}
