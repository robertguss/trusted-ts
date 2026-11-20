mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use common::{TTS, source};
use tts::engine::region::{MAX_BYTES, RESERVE};

#[test]
fn a_used_up_range_still_serves_every_process_and_says_so() {
    let mut engine = Command::new(TTS)
        .args(["run", "--total=2199023255552", "contract/smoke/counter.ts"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = engine.stdin.take().unwrap();
    let mut output = BufReader::new(engine.stdout.take().unwrap());
    let mut ask = |line: String| {
        writeln!(input, "{line}").unwrap();
        let mut reply = String::new();
        output.read_line(&mut reply).unwrap();
        reply.trim_end().to_string()
    };
    let blocks = RESERVE / MAX_BYTES;
    for n in 0..=blocks {
        let spawn = format!(
            r#"{{"id":{n},"op":"spawn","kind":"counter","name":"c{n}","cap":{MAX_BYTES}}}"#
        );
        assert_eq!(ask(spawn), format!(r#"{{"id":{n},"ok":true}}"#));
    }
    for n in [0, blocks] {
        let add = format!(r#"{{"id":{n},"op":"send","to":"c{n}","msg":{{"kind":"add","n":5}}}}"#);
        assert_eq!(ask(add), format!(r#"{{"id":{n},"reply":5}}"#));
    }
    drop(input);
    let said = String::from_utf8(engine.wait_with_output().unwrap().stderr).unwrap();
    assert_eq!(said.matches("used up").count(), 1, "{said}");
}

#[test]
fn run_refuses_to_start_when_the_range_cannot_be_reserved() {
    let program = source(
        "p",
        "export const start = 0;\nexport function handle(state, msg: number) { return [state, msg]; }",
    );
    let limited = Command::new("sh")
        .args([
            "-c",
            r#"ulimit -v 16777216; exec "$0" run "$1" < /dev/null"#,
            TTS,
        ])
        .arg(program)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&limited.stderr);
    assert_eq!(limited.status.code(), Some(2), "{said}");
    assert!(said.contains("reserve"), "{said}");
}
