//! Regression tests for Wave 6 load, chaos, and concurrency fixes:
//! 1. Static backward liveness pruning in `tts-engine` CPS compilation (`prune_dead_cps_captures`)
//!    replaces dead captured slots (such as `SLOT_MSG` when `msg` is not referenced after `await`)
//!    with `Op::Undefined` so concurrent suspended `async` turns do not retain megabytes of dead
//!    request bodies inside `state.__tts_frames` and hit `End::Memory`.
//! 2. Genuinely live slots across multiple sequential `await`s, loops, and `try`/`catch` handlers
//!    remain preserved with exact values.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn tts_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts"))
}

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tts-wave6-fix-{name}-{}-{}",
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
fn cps_dead_slot_pruning_prevents_concurrent_large_payload_oom() {
    let dir = fresh_dir("cps-dead-slot-oom");
    let actor = dir.join("uploader.ts");
    fs::write(
        &actor,
        r#"
interface State { readonly done: number; }
interface Req { readonly from: "caller"; readonly msg: { readonly payload: string }; }
type TimerAns = { readonly ok: true } | { readonly error: string };
interface Caps {
  timer(afterMs: number): Promise<TimerAns>;
}
export const start: State = { done: 0 };
export async function handle(
  s: State,
  msg: Req,
  caps: Caps,
): Promise<[State, { readonly reply: number }]> {
  const len = msg.msg.payload.length;
  const _t = await caps.timer(1);
  return [{ done: s.done + 1 }, { reply: len }];
}
"#,
    )
    .unwrap();

    // Tight 2 MiB cap + 512 KiB line: 12 concurrent suspended turns with 160 KiB payloads
    // (= 320 KiB UTF-16 each = 3.84 MiB total if dead `msg` were retained in `__tts_frames`!).
    // With dead-slot pruning, each suspended frame holds only `len` (8 bytes) instead of `msg`.
    let mut child = Command::new(tts_bin())
        .args([
            "run",
            "--line=524288",
            "--alloc=1048576",
            "--cap=2097152",
            actor.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts run");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut read_line = || -> String {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "tts run exited unexpectedly");
        line
    };

    writeln!(
        stdin,
        r#"{{"id":1,"op":"spawn","kind":"uploader","name":"u"}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    assert!(read_line().contains(r#""ok":true"#));

    let payload = "A".repeat(160 * 1024);
    let mut tags = Vec::new();
    // Open 12 concurrent suspended turns simultaneously before resuming ANY of them!
    for i in 0..12u64 {
        let id = 100 + i;
        writeln!(
            stdin,
            r#"{{"id":{id},"op":"send","to":"u","msg":{{"from":"caller","msg":{{"payload":"{payload}"}}}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let reply = read_line();
        assert!(
            reply.contains(r#""timer""#),
            "turn {i} should suspend on timer without End::Memory, got: {reply}"
        );
        let tag_start = reply.find(r#""tag":""#).expect("timer tag") + 7;
        let tag_end = reply[tag_start..].find('"').unwrap() + tag_start;
        tags.push(reply[tag_start..tag_end].to_string());
    }

    // Resume all 12 suspended turns and confirm every single one replies 163840!
    for (i, tag) in tags.iter().enumerate() {
        let id = 200 + i as u64;
        writeln!(
            stdin,
            r#"{{"id":{id},"op":"send","to":"u","msg":{{"from":"timer","tag":"{tag}"}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
        let reply = read_line();
        assert!(
            reply.contains(r#""reply":163840"#),
            "resume {i} failed: {reply}"
        );
    }

    drop(stdin);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cps_live_slots_across_sequential_awaits_loops_and_try_catch_remain_preserved() {
    let dir = fresh_dir("cps-live-slots");
    let actor = dir.join("multi.ts");
    fs::write(
        &actor,
        r#"
interface State { readonly total: number; }
interface Req { readonly from: "caller"; readonly msg: { readonly tag: string; readonly n: number; readonly fail: boolean }; }
type TimerAns = { readonly ok: true } | { readonly error: string };
interface Caps {
  timer(afterMs: number): Promise<TimerAns>;
}
export const start: State = { total: 0 };
export async function handle(
  s: State,
  msg: Req,
  caps: Caps,
): Promise<[State, { readonly reply: string }]> {
  let acc = 0;
  let caught = "no";
  const prefix = msg.msg.tag;
  try {
    for (let i = 0; i < msg.msg.n; i++) {
      await caps.timer(1);
      acc += i + 1;
    }
    if (msg.msg.fail) {
      throw "boom";
    }
  } catch (e) {
    caught = `${prefix}:caught:${e}`;
  }
  await caps.timer(1);
  return [{ total: s.total + acc }, { reply: `${msg.msg.tag}:${acc}:${caught}` }];
}
"#,
    )
    .unwrap();

    let mut child = Command::new(tts_bin())
        .args(["run", actor.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts run");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut next_id = 1u64;
    let mut call = |line: String| -> String {
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut out = String::new();
        reader.read_line(&mut out).unwrap();
        out
    };

    assert!(
        call(format!(
            r#"{{"id":{},"op":"spawn","kind":"multi","name":"m"}}"#,
            next_id
        ))
        .contains(r#""ok":true"#)
    );
    next_id += 1;

    // Drive a message through 3 loop awaits + throw/catch + post-try await.
    let mut reply = call(format!(
        r#"{{"id":{},"op":"send","to":"m","msg":{{"from":"caller","msg":{{"tag":"alpha","n":3,"fail":true}}}}}}"#,
        next_id
    ));
    next_id += 1;
    while reply.contains(r#""timer""#) {
        let tag_start = reply.find(r#""tag":""#).expect("timer tag") + 7;
        let tag_end = reply[tag_start..].find('"').unwrap() + tag_start;
        let tag = reply[tag_start..tag_end].to_string();
        reply = call(format!(
            r#"{{"id":{},"op":"send","to":"m","msg":{{"from":"timer","tag":"{tag}"}}}}"#,
            next_id
        ));
        next_id += 1;
    }
    assert!(
        reply.contains(r#""reply":"alpha:6:alpha:caught:boom""#),
        "expected preserved live locals across loop, try/catch, and sequential awaits, got: {reply}"
    );

    drop(stdin);
    assert_eq!(child.wait().unwrap().code(), Some(0));
    let _ = fs::remove_dir_all(&dir);
}
