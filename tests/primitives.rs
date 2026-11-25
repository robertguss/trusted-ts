mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use tts::compiler::compile;
use tts_kernel::bytecode::{Builtin, Function, Op, Program};
use tts_kernel::names::Names;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-primitives-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_lines(program_src: &str, flags: &[&str], requests: &[&str]) -> Vec<String> {
    let dir = TempDir::new();
    let prog_path = dir.0.join("prog.ts");
    std::fs::write(&prog_path, program_src).expect("write prog.ts");

    let mut child = Command::new(env!("CARGO_BIN_EXE_tts"))
        .arg("run")
        .args(flags)
        .arg(&prog_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn tts");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut out = Vec::with_capacity(requests.len());
    for req in requests {
        writeln!(stdin, "{req}").expect("write request");
        stdin.flush().expect("flush");
        let mut line = String::new();
        reader.read_line(&mut line).expect("read reply");
        out.push(line.trim_end().to_string());
    }
    drop(stdin);
    let status = child.wait().expect("wait tts");
    assert!(status.success());
    out
}

#[test]
fn map_survives_commits_tombstone_compaction_cycles_and_1_fuel_preemption() {
    let src = r#"
type Node = { id: number; children: Map<string, Node> };
export const start: Node = { id: 1, children: new Map<string, Node>() };

export function handle(state: Node, msg: { step: number }) {
  if (msg.step === 1) {
    state.children.set("self", state);
    let i = 0;
    while (i < 120) {
      state.children.set("k" + i, { id: i, children: new Map<string, Node>() });
      if (i % 3 !== 0) {
        state.children.delete("k" + i);
      }
      i = i + 1;
    }
    return [state, state.children.size];
  }
  const me = state.children.get("self");
  const same = me === state;
  const k30 = state.children.get("k30");
  let k30Id = -1;
  if (k30) {
    k30Id = k30.id;
  }
  return [state, { same, size: state.children.size, k30: k30Id }];
}
"#;
    let reqs = [
        r#"{"id":1,"op":"spawn","kind":"prog","name":"a1"}"#,
        r#"{"id":2,"op":"send","to":"a1","msg":{"step":1}}"#,
        r#"{"id":3,"op":"send","to":"a1","msg":{"step":2}}"#,
    ];
    let full = run_lines(src, &[], &reqs);
    let preempted = run_lines(src, &["--fuel=1"], &reqs);
    assert_eq!(full, preempted);
    assert_eq!(full[1], r#"{"id":2,"reply":41}"#);
    assert_eq!(
        full[2],
        r#"{"id":3,"reply":{"same":true,"size":41,"k30":30}}"#
    );
}

#[test]
fn map_in_reply_returns_bad_reply_without_losing_committed_state() {
    let src = r#"
type State = { m: Map<string, number> };
export const start: State = { m: new Map<string, number>() };

export function handle(state: State, msg: string) {
  state.m.set(msg, state.m.size + 1);
  if (msg === "leak_direct") {
    return [state, state.m];
  }
  if (msg === "leak_nested") {
    return [state, { nested: [state.m] }];
  }
  return [state, state.m.size];
}
"#;
    let replies = run_lines(
        src,
        &[],
        &[
            r#"{"id":1,"op":"spawn","kind":"prog","name":"m1"}"#,
            r#"{"id":2,"op":"send","to":"m1","msg":"leak_direct"}"#,
            r#"{"id":3,"op":"send","to":"m1","msg":"leak_nested"}"#,
            r#"{"id":4,"op":"send","to":"m1","msg":"ok"}"#,
        ],
    );
    assert_eq!(replies[1], r#"{"id":2,"error":"bad_reply"}"#);
    assert_eq!(replies[2], r#"{"id":3,"error":"bad_reply"}"#);
    assert_eq!(replies[3], r#"{"id":4,"reply":3}"#);
}

#[test]
fn error_and_unsupported_boundaries_for_map_and_builtins() {
    let src = r#"
function dynSize(x) { return x.size; }
function dynSlice(x, a) { return x.slice(a); }
function dynPop(x) { return x.pop(); }
function dynSet(m, k, v) { return m.set(k, v); }
function dynPropSet(m) { m.foo = 1; return 0; }
function dynIdxRead(m) { return m[0]; }
function dynStartsWith(s, n) { return s.startsWith(n); }
function dynCharCodeAt(s, i) { return s.charCodeAt(i); }
function dynNewMap(arg) { return new Map(arg).size; }

export const start = 0;
export function handle(s: number, msg: string) {
  if (msg === "size_on_arr") {
    return [s, dynSize([1, 2]) === undefined];
  }
  if (msg === "null_recv_before_arg") {
    return [s, dynSlice(null, 1 + "bad")];
  }
  if (msg === "wrong_recv_pop") {
    return [s, dynPop(42)];
  }
  if (msg === "map_non_string_key") {
    const m = new Map<string, number>();
    return [s, dynSet(m, 123, 1)];
  }
  if (msg === "map_prop_write") {
    const m = new Map<string, number>();
    return [s, dynPropSet(m)];
  }
  if (msg === "map_idx_read") {
    const m = new Map<string, number>();
    return [s, dynIdxRead(m)];
  }
  if (msg === "sw_non_string_needle") {
    return [s, dynStartsWith("abc", 1)];
  }
  if (msg === "cca_non_number_pos") {
    return [s, dynCharCodeAt("abc", "0")];
  }
  if (msg === "new_map_bad_pair") {
    return [s, dynNewMap([[1, 2]])];
  }
  return [s, dynNewMap(null)];
}
"#;
    let check_case = |msg: &str, expected: &str| {
        let r = run_lines(
            src,
            &[],
            &[
                r#"{"id":1,"op":"spawn","kind":"prog","name":"x"}"#,
                &format!(r#"{{"id":2,"op":"send","to":"x","msg":"{msg}"}}"#),
            ],
        );
        assert_eq!(r[1], expected, "case {msg}");
    };

    check_case("size_on_arr", r#"{"id":2,"reply":true}"#);
    check_case("ok_null_init", r#"{"id":2,"reply":0}"#);
    check_case(
        "null_recv_before_arg",
        r#"{"id":2,"error":"ended","reason":"error"}"#,
    );
    check_case(
        "wrong_recv_pop",
        r#"{"id":2,"error":"ended","reason":"error"}"#,
    );
    check_case(
        "map_non_string_key",
        r#"{"id":2,"error":"ended","reason":"unsupported"}"#,
    );
    check_case(
        "map_prop_write",
        r#"{"id":2,"error":"ended","reason":"unsupported"}"#,
    );
    check_case(
        "map_idx_read",
        r#"{"id":2,"error":"ended","reason":"unsupported"}"#,
    );
    check_case(
        "sw_non_string_needle",
        r#"{"id":2,"error":"ended","reason":"unsupported"}"#,
    );
    check_case(
        "cca_non_number_pos",
        r#"{"id":2,"error":"ended","reason":"unsupported"}"#,
    );
    check_case(
        "new_map_bad_pair",
        r#"{"id":2,"error":"ended","reason":"unsupported"}"#,
    );
}

#[test]
fn compiler_refuses_invalid_map_and_method_syntax_and_verifier_checks_new_opcodes() {
    let cases = [
        "export const start = 0; export function handle(s: number, m: string) { return [s, m.slice]; }",
        "export const start = 0; export function handle(s: number, m: number[]) { return [s, m.pop]; }",
        "export const start = 0; export function handle(s: number, m: number[]) { return [s, m.pop(1)]; }",
        "export const start = 0; export function handle(s: number, m: string) { return [s, m.slice(0, 1, 2)]; }",
        "export const start = 0; export function handle(s: number, m: string) { return [s, m.indexOf()]; }",
        "export const start = 0; export function handle(s: number, m: string) { return [s, m.charCodeAt()]; }",
        "export const start = 0; export function handle(s: number, m: number) { const x = new Map(1, 2); return [s, m]; }",
        "export const start = 0; export function handle(s: number, m: number) { const x = new Array(1); return [s, m]; }",
        "export const start = 0; export function handle(s: number, m: Map<string, number>) { return [s, 0]; }",
    ];
    for src in cases {
        assert!(
            compile(src, &mut Names::default()).is_err(),
            "expected compile refusal for: {src}"
        );
    }

    let mut bad_prog = Program {
        functions: vec![Function {
            name: "handle".to_string(),
            code: vec![Op::NewMap(2), Op::Return],
            params: 2,
            slots: 2,
            frame: 5,
            file: 0,
            spans: Vec::new(),
            handlers: Vec::new(),
        }],
        handle: 0,
        ..Program::default()
    };
    assert!(!bad_prog.verify_stack_safety());

    bad_prog.functions[0].code = vec![Op::Undefined, Op::Builtin(Builtin::Pop, 3), Op::Return];
    assert!(!bad_prog.verify_stack_safety());

    bad_prog.functions[0].code = vec![
        Op::NewMap(0),
        Op::Undefined,
        Op::Undefined,
        Op::Builtin(Builtin::MapSet, 2),
        Op::Return,
    ];
    bad_prog.functions[0].frame = 6;
    assert!(!bad_prog.verify_stack_safety());
    bad_prog.functions[0].frame = 7;
    assert!(bad_prog.verify_stack_safety());
}
