mod common;

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tts::compiler::compile_file_with_meta;
use tts_kernel::names::Names;

const BOX: &str = env!("CARGO_BIN_EXE_tts-box");
const WORKER: &str = r#"import type { WorkerCaps } from "./.tts/caps.ts";
export const start = 0;
export async function handle(s: number, m: { from: "peer"; peer: string; msg: string }, caps: WorkerCaps): Promise<[number, { reply: string }]> {
  const t = await caps.timer(1);
  return [s, {reply: "ok" in t ? m.msg : ""}];
}"#;

fn fixture(sender: &str, worker: &str, processes: &str) -> PathBuf {
    let path = common::source("sender", sender);
    let dir = path.parent().unwrap();
    fs::write(dir.join("worker.ts"), worker).unwrap();
    fs::write(
        dir.join("manifest.json"),
        format!(r#"{{"processes":[{processes}],"boxes":[]}}"#),
    )
    .unwrap();
    dir.to_owned()
}

fn run(dir: &Path, cmd: &str, args: &[&str], status: i32) -> String {
    let output = Command::new(cmd)
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(status), "{diagnostic}");
    diagnostic.into_owned()
}

#[test]
fn sync_bootstraps_generated_imports_without_reading_or_writing_stale_definitions() {
    let dir = fixture(
        "",
        WORKER,
        r#"{"name":"sender","program":"sender.ts","peers":["relay"]},{"name":"relay","program":"relay.ts","peers":["worker"]},{"name":"worker","program":"worker.ts","timer":true}"#,
    );
    fs::write(dir.join("relay.ts"), r#"import type { WorkerPeerReply } from "./.tts/caps.ts";
export const start = 0;
export function handle(s: number, m: { from: "peer"; peer: string; msg: string }): [number, { reply: WorkerPeerReply }] {
  return [s, {reply: m.msg}];
}"#).unwrap();
    let check = ["sync", "--check", "manifest.json"];
    assert!(run(&dir, BOX, &check, 1).contains("missing"));
    assert!(!dir.join(".tts").exists());
    run(&dir, BOX, &["sync", "--out=fresh.ts", "manifest.json"], 0);
    assert!(!dir.join(".tts").exists());
    let caps = dir.join(".tts/caps.ts");
    let expected = fs::read(dir.join("fresh.ts")).unwrap();
    assert!(String::from_utf8_lossy(&expected).contains("RelayPeerReply"));
    fs::create_dir(dir.join(".tts")).unwrap();
    fs::write(&caps, "not valid TypeScript!").unwrap();
    assert!(run(&dir, BOX, &check, 1).contains("out of date"));
    assert_eq!(fs::read_to_string(&caps).unwrap(), "not valid TypeScript!");
    run(&dir, BOX, &["sync", "manifest.json"], 0);
    assert_eq!(fs::read(&caps).unwrap(), expected);
    run(&dir, BOX, &check, 0);
}

#[test]
fn equivalent_peer_responses_share_a_validator_not_labels() {
    let dir = fixture(
        r#"import type { SenderCaps } from "./.tts/caps.ts";
export const start = 0;
export async function handle(s: number, m: string, caps: SenderCaps): Promise<[number, string]> {
  const a = await caps.peer("worker", m);
  return [s, "ok" in a ? a.ok.value : ""];
}"#,
        "",
        r#"{"name":"sender","program":"sender.ts","peers":["worker","other"]},{"name":"worker","program":"worker.ts"},{"name":"other","program":"other.ts"}"#,
    );
    for (name, fields) in [
        ("worker", "value: Secret; flag?: boolean"),
        ("other", "flag?: boolean; value: Secret"),
    ] {
        fs::write(dir.join(format!("{name}.ts")), format!(r#"
type Secret = string & {{readonly __label?: "{name}"}};
type Body = {{ {fields} }};
export const start = 0;
export function handle(s: number, m: {{from:"peer";peer:string;msg:string}}): [number, {{reply: Body}}] {{
  return [s, {{reply: {{value:m.msg}}}}];
}}"#)).unwrap();
    }
    run(&dir, BOX, &["sync", "manifest.json"], 0);
    let sender = dir.join("sender.ts");
    let (_, meta) = compile_file_with_meta(&sender, &mut Names::default()).unwrap();
    let answers = &meta.caps_ans_schemas["peer"];
    let mut labels = BTreeSet::new();
    answers.reachable_labels(answers.root, &mut HashSet::new(), &mut labels);
    assert_eq!(labels, BTreeSet::from(["other".into(), "worker".into()]));
    // Different but overlapping object shapes must still be rejected.
    let other = dir.join("other.ts");
    fs::write(
        &other,
        fs::read_to_string(&other)
            .unwrap()
            .replace("value: Secret", "value: number")
            .replace("value:m.msg", "value:m.msg.length"),
    )
    .unwrap();
    run(&dir, BOX, &["sync", "manifest.json"], 0);
    let error = compile_file_with_meta(&sender, &mut Names::default())
        .err()
        .unwrap();
    assert!(error.contains("cannot be told apart"), "{error}");
}

#[test]
fn peer_accepts_both_reply_and_stop_as_success_values() {
    let dir = fixture(
        r#"import type { SenderCaps } from "./.tts/caps.ts";
export const start = 0;
export async function handle(s: number, m: {from:"caller"; msg:string}, caps: SenderCaps): Promise<[number,{reply:number}]> {
  const a = await caps.peer("worker", m.msg);
  if ("error" in a) return [s,{reply:-1}];
  return [s,{reply:"stopped" in a.ok ? a.ok.stopped : a.ok.kept}];
}"#,
        r#"export const start = 0;
export function handle(s: number, m: {from:"peer";peer:string;msg:string}): [number,{reply:{kept:number}} | {stop:{stopped:number}}] {
  if (m.msg === "stop") return [s,{stop:{stopped:72}}];
  return [s,{reply:{kept:41}}];
}"#,
        r#"{"name":"sender","program":"sender.ts","peers":["worker"]},{"name":"worker","program":"worker.ts"}"#,
    );
    run(&dir, BOX, &["sync", "manifest.json"], 0);
    let sender = dir.join("sender.ts");
    run(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        common::TTS,
        &["check", sender.to_str().unwrap()],
        0,
    );
    let mut host = Command::new(BOX)
        .current_dir(&dir)
        .args(["host", "manifest.json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = host.stdin.take().unwrap();
    let mut output = BufReader::new(host.stdout.take().unwrap());
    for (id, msg, expected) in [(1, "stay", 41), (2, "stop", 72)] {
        writeln!(
            input,
            r#"{{"id":{id},"op":"send","to":"sender","msg":"{msg}"}}"#
        )
        .unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert!(line.contains(&format!(r#""reply":{expected}"#)), "{line}");
    }
    drop(input);
    assert!(host.wait().unwrap().success());
}
