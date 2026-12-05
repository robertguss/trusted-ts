mod common;

use std::{fs, path::Path, process::Command};

use common::{TTS, source};

fn run(args: &[&str], path: &Path, status: i32) -> String {
    let out = Command::new(TTS).args(args).arg(path).output().unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        out.status.code(),
        Some(status),
        "{}\n{stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    stderr
}

#[test]
fn mock_closes_over_declaration_scope_and_mutates_live_binding() {
    let actor = source(
        "actor",
        r#"
interface Caps { peer(to: "worker", msg: string): Promise<{ ok: string } | { error: string }>; }
export const start = 0;
export async function handle(state: number, msg: string, caps: Caps): Promise<[number, string]> {
  const answer = await caps.peer("worker", msg);
  return [state, "ok" in answer ? answer.ok : answer.error];
}
"#,
    );
    let test = actor.with_file_name("scope.test.ts");
    fs::write(
        &test,
        r#"
import { handle } from "./actor.ts";
export async function test_scope(): Promise<boolean> {
  let name = "initial";
  const caps = { peer(_: string, msg: string) {
    name += msg;
    return Promise.resolve({ ok: name });
  } };
  name = "outer";
  {
    const name = "inner";
    const [_, answer] = await handle(0, name, caps);
    if (answer !== "outerinner" || name !== "inner") return false;
  }
  return name === "outerinner";
}
"#,
    )
    .unwrap();
    run(&["test", "--compare-node"], &test, 0);
}

#[test]
fn rejected_mock_unwinds_at_restored_await_even_through_suspending_finally() {
    let actor = source(
        "actor",
        r#"
interface Caps { timer(ms: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
async function read(msg: number, caps: Caps): Promise<number> {
  const saved = msg + 1;
  try {
    await caps.timer(1);
    return 0;
  } catch (err) {
    if (err !== "offline") throw err;
    return saved;
  } finally {
    await caps.timer(2);
  }
}
export async function handle(state: number, msg: number, caps: Caps): Promise<[number, number]> {
  const answer = await read(msg, caps);
  return [state, answer];
}
"#,
    );
    let test = actor.with_file_name("catch.test.ts");
    fs::write(
        &test,
        r#"
import { handle } from "./actor.ts";
export async function test_catch(): Promise<boolean> {
  let sequence = 0;
  const [_, out] = await handle(0, 10, { async timer(ms: number): Promise<{ok: true}> {
    sequence = sequence * 10 + ms;
    if (ms === 1) throw "offline";
    return { ok: true };
  } });
  return sequence === 12 && out === 11;
}
export async function test_rethrow(): Promise<boolean> {
  let sequence = 0;
  try {
    await handle(0, 10, { timer(ms: number): Promise<never> {
      sequence = sequence * 10 + ms;
      if (ms === 1) throw "offline";
      throw undefined;
    } });
    return false;
  } catch (err) {
    return err === undefined && sequence === 12;
  }
}
"#,
    )
    .unwrap();
    run(&["test", "--compare-node"], &test, 0);
}

#[test]
fn promise_erasure_is_limited_to_test_await_or_return() {
    let good = source(
        "good.test",
        r#"
export async function test_good(): Promise<boolean> {
  const x = await (Promise.resolve(7));
  return (Promise.resolve(x === 7));
}
"#,
    );
    run(&["test", "--compare-node"], &good, 0);
    for expr in [
        "Promise.resolve(1) === Promise.resolve(1)",
        "!!Promise.resolve(false)",
    ] {
        let bad = source(
            "bad.test",
            &format!("export async function test_bad(): Promise<boolean> {{ return {expr}; }}"),
        );
        assert!(run(&["test", "--no-typecheck"], &bad, 2).contains("Promise"));
    }
}

#[test]
fn imported_actor_await_is_checked_as_actor_code() {
    let actor = source(
        "actor",
        r#"
export const start = 0;
export async function handle(state: number, msg: number): Promise<[number, number]> {
  const n = await Promise.resolve(1);
  return [state, n + msg];
}
"#,
    );
    let test = actor.with_file_name("actor.test.ts");
    fs::write(
        &test,
        r#"
import { handle } from "./actor.ts";
export async function test_bad(): Promise<boolean> {
  const [_, n] = await handle(0, 1);
  return n === 2;
}
"#,
    )
    .unwrap();
    let diagnostic = "await receiver must be a Caps parameter";
    assert!(run(&["check"], &actor, 1).contains(diagnostic));
    assert!(run(&["test", "--no-typecheck"], &test, 2).contains(diagnostic));
}
