#[path = "common/boxes.rs"]
mod boxes;
mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use boxes::{BOX, beside, installed, pack, runtime};
use tts::compiler::compile_file;
use tts_kernel::names::Names;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-ergonomics-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(dir: &Path, rel: &str, content: &str) -> PathBuf {
    let p = dir.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, content).unwrap();
    p
}

#[test]
fn bundler_refuses_cycles_missing_files_bare_imports_and_invalid_module_exports() {
    let dir = TempDir::new();

    // 1. Cyclic import a.ts -> b.ts -> a.ts
    let a = write_file(
        &dir.0,
        "cyc_a.ts",
        "import { g } from \"./cyc_b.ts\";\nexport function f(): number { return g(); }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, f()]; }\n",
    );
    write_file(
        &dir.0,
        "cyc_b.ts",
        "import { f } from \"./cyc_a.ts\";\nexport function g(): number { return f(); }\n",
    );
    let err = compile_file(&a, &mut Names::default()).err().unwrap();
    assert!(err.contains("cyclic import"), "got: {err}");

    // 2. Bare specifier
    let bare = write_file(
        &dir.0,
        "bare.ts",
        "import { readFileSync } from \"node:fs\";\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }\n",
    );
    let err = compile_file(&bare, &mut Names::default()).err().unwrap();
    assert!(err.contains("not allowed"), "got: {err}");

    // 3. Missing file
    let missing = write_file(
        &dir.0,
        "missing.ts",
        "import { x } from \"./nope.ts\";\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }\n",
    );
    let err = compile_file(&missing, &mut Names::default()).err().unwrap();
    assert!(err.contains("cannot load imported module"), "got: {err}");

    // 4. Default import
    write_file(
        &dir.0,
        "ok_mod.ts",
        "export function h(): number { return 1; }\n",
    );
    let def_imp = write_file(
        &dir.0,
        "def_imp.ts",
        "import h from \"./ok_mod.ts\";\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }\n",
    );
    let err = compile_file(&def_imp, &mut Names::default()).err().unwrap();
    assert!(
        err.contains("default and namespace imports are not allowed"),
        "got: {err}"
    );

    // 5. Non-exported symbol
    write_file(
        &dir.0,
        "priv_mod.ts",
        "function secret(): number { return 1; }\n",
    );
    let unexp = write_file(
        &dir.0,
        "unexp.ts",
        "import { secret } from \"./priv_mod.ts\";\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, secret()]; }\n",
    );
    let err = compile_file(&unexp, &mut Names::default()).err().unwrap();
    assert!(err.contains("does not export secret"), "got: {err}");

    // 6. Non-primitive exported const and exported let in imported module are refused
    write_file(&dir.0, "const_mod.ts", "export const k = { a: 1 };\n");
    let bad_mod = write_file(
        &dir.0,
        "bad_mod.ts",
        "import { k } from \"./const_mod.ts\";\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }\n",
    );
    let err = compile_file(&bad_mod, &mut Names::default()).err().unwrap();
    assert!(
        err.contains("top-level const must hold a primitive literal"),
        "got: {err}"
    );
    write_file(&dir.0, "let_mod.ts", "export let k = 1;\n");
    let bad_let_mod = write_file(
        &dir.0,
        "bad_let_mod.ts",
        "import { k } from \"./let_mod.ts\";\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }\n",
    );
    let err_let = compile_file(&bad_let_mod, &mut Names::default())
        .err()
        .unwrap();
    assert!(
        err_let.contains("imported modules may export only"),
        "got: {err_let}"
    );
}

#[test]
fn tts_log_end_emits_exact_file_line_col_across_imported_modules_without_polluting_stdout() {
    let dir = TempDir::new();
    write_file(
        &dir.0,
        "sub/boom.ts",
        "function derefNull(x) {\n  return x.prop;\n}\nfunction badAdd(x) {\n  return 1 + x;\n}\nfunction badParse(text: string): number {\n  return JSON.parse(text);\n}\nexport function trigger(mode: string): number {\n  if (mode === \"err\") {\n    return derefNull(null);\n  }\n  if (mode === \"parse\") {\n    return badParse(\"{\");\n  }\n  if (mode === \"throw\") {\n    throw mode;\n  }\n  return badAdd(true);\n}\n",
    );
    let entry = write_file(
        &dir.0,
        "main.ts",
        "import { trigger } from \"./sub/boom.ts\";\nexport const start = 0;\nexport function handle(s: number, msg: string) {\n  return [s, trigger(msg)];\n}\n",
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_tts"))
        .arg("run")
        .arg(&entry)
        .env("TTS_LOG_END", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let reqs = [
        r#"{"id":1,"op":"spawn","kind":"main","name":"w1"}"#,
        r#"{"id":2,"op":"send","to":"w1","msg":"err"}"#,
        r#"{"id":3,"op":"spawn","kind":"main","name":"w2"}"#,
        r#"{"id":4,"op":"send","to":"w2","msg":"unsup"}"#,
        r#"{"id":5,"op":"spawn","kind":"main","name":"w3"}"#,
        r#"{"id":6,"op":"send","to":"w3","msg":"parse"}"#,
        r#"{"id":7,"op":"spawn","kind":"main","name":"w4"}"#,
        r#"{"id":8,"op":"send","to":"w4","msg":"throw"}"#,
    ];
    let mut stdout_lines = Vec::new();
    for req in reqs {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        stdout_lines.push(line.trim_end().to_string());
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        stdout_lines[1],
        r#"{"id":2,"error":"ended","reason":"error"}"#
    );
    assert_eq!(
        stdout_lines[3],
        r#"{"id":4,"error":"ended","reason":"unsupported"}"#
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("tts end w1: error at ") && stderr.contains("sub/boom.ts:2:"),
        "expected sub/boom.ts:2:<col> in stderr, got: {stderr}"
    );
    assert!(
        stderr.contains("tts end w2: unsupported at ") && stderr.contains("sub/boom.ts:5:"),
        "expected sub/boom.ts:5:<col> in stderr, got: {stderr}"
    );
    for (actor, line) in [("w3", 8), ("w4", 18)] {
        let want = format!("tts end {actor}: error at ");
        let found = stderr.lines().find(|l| l.starts_with(&want));
        assert!(
            found.is_some_and(|l| l.contains(&format!("sub/boom.ts:{line}:"))),
            "expected {want}…sub/boom.ts:{line}:<col> in stderr, got: {stderr}"
        );
    }
}

#[test]
fn box_stderr_ring_buffer_caps_flood_to_4096_bytes_and_mcp_supports_imported_types() {
    let dir = TempDir::new();

    // 1. Live locked box flooding > 128 KiB + trailing marker to stderr, then exiting!
    let noisy_box = installed(&pack(
        "noisy",
        r#","type":"module","exports":"./index.js""#,
        &[(
            "index.js",
            "import { writeSync } from 'node:fs';\nexport const loud = () => {\n  const pad = 'X'.repeat(8192);\n  for (let i = 0; i < 16; i++) writeSync(2, pad);\n  writeSync(2, 'TAIL_MARKER_4096\\n');\n  process.exit(1);\n};\n",
        )],
    ));
    let stamp = fs::read_to_string(beside(&noisy_box, ".stamp")).unwrap();
    let asker_path = write_file(
        &dir.0,
        "asker.ts",
        r#"
type In =
  | { from: "caller"; msg: string }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string };
function extractErr(m: { ok?: number; error?: string }): string {
  return m.error ?? "ok";
}
export const start = 0;
export function handle(s: number, msg: In) {
  if (msg.from === "caller") {
    return [s + 1, { ask: { box: "noisy", fn: "loud", args: [], tag: 1 } }];
  }
  return [s, { reply: extractErr(msg) }];
}
"#,
    );
    let host_manifest = write_file(
        &dir.0,
        "host_manifest.json",
        &format!(
            r#"{{
  "processes": [
    {{ "name": "asker", "program": {:?}, "boxes": ["noisy"] }}
  ],
  "boxes": [
    {{ "name": "noisy", "folder": {:?}, "lockfile": {:?}, "grant": {{"read":[],"write":[],"env":[],"net":false}} }}
  ]
}}"#,
            asker_path,
            noisy_box,
            stamp.trim_end()
        ),
    );

    let run_host = |log_stderr: bool| -> (String, String) {
        let mut cmd = Command::new(BOX);
        cmd.args(["host", host_manifest.to_str().unwrap()]);
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            cmd.env("XDG_RUNTIME_DIR", runtime());
        }
        if log_stderr {
            cmd.env("TTS_BOX_LOG_STDERR", "1");
        } else {
            cmd.env_remove("TTS_BOX_LOG_STDERR");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            writeln!(stdin, r#"{{"id":1,"op":"send","to":"asker","msg":"go"}}"#).unwrap();
            stdin.flush().unwrap();
            let mut reply = String::new();
            stdout.read_line(&mut reply).unwrap();
            drop(stdin);
            let mut err_buf = String::new();
            use std::io::Read;
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err_buf)
                .unwrap();
            let status = child.wait().unwrap();
            assert!(status.success(), "host failed ({status}): {err_buf}");
            (reply.trim_end().to_string(), err_buf)
        }
    };

    let (reply_logged, stderr_logged) = run_host(true);
    assert_eq!(reply_logged, r#"{"id":1,"reply":"box_dead"}"#);
    assert!(
        stderr_logged.starts_with("box noisy: ") && stderr_logged.contains("TAIL_MARKER_4096"),
        "expected prefixed trailing stderr, got len={}: {stderr_logged}",
        stderr_logged.len()
    );
    // Prefix "box noisy: " (11 bytes) + <= 4096 buffered bytes + newline <= 4120 bytes!
    assert!(
        stderr_logged.len() <= 4120,
        "stderr ring buffer exceeded 4 KiB cap: len={}",
        stderr_logged.len()
    );

    let (reply_silent, stderr_silent) = run_host(false);
    assert_eq!(reply_silent, r#"{"id":1,"reply":"box_dead"}"#);
    assert!(
        stderr_silent.is_empty(),
        "expected silent stderr, got: {stderr_silent}"
    );

    // 2. `tts-box mcp` with imported types
    write_file(
        &dir.0,
        "types/api.ts",
        "export type ToolInput = { query: string; limit?: number };\n",
    );
    let tool_entry = write_file(
        &dir.0,
        "search_tool.ts",
        "import { type ToolInput } from \"./types/api.ts\";\ntype In = { from: \"caller\"; msg: ToolInput };\nexport const start = 0;\nexport function handle(s: number, msg: In) {\n  return [s + 1, { reply: `${msg.msg.query}:${msg.msg.limit ?? 10}` }];\n}\n",
    );
    let manifest_path = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{
  "processes": [
    {{ "name": "search", "program": {:?}, "boxes": [] }}
  ],
  "boxes": []
}}"#,
            tool_entry
        ),
    );

    let mut mcp = Command::new(env!("CARGO_BIN_EXE_tts-box"))
        .args(["mcp", manifest_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = String::new();
    {
        let mut stdin = mcp.stdin.take().unwrap();
        let mut reader = BufReader::new(mcp.stdout.take().unwrap());
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}"#).unwrap();
        stdin.flush().unwrap();
        reader.read_line(&mut stdout).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"search","arguments":{{"query":"rust"}}}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        reader.read_line(&mut stdout).unwrap();
    }
    let status = mcp.wait().unwrap();
    assert!(status.success());
    assert!(stdout.contains(r#""name":"search""#), "{stdout}");
    assert!(stdout.contains("rust:10"), "{stdout}");
}
