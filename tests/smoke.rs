mod common;

use std::fs;
use std::path::Path;

use common::Session;

fn used(line: &str) -> Option<(&str, &str, &str)> {
    let (before, rest) = line.split_once(r#""used":"#)?;
    let (value, after) = rest.split_once(r#","queued""#)?;
    Some((before, value, after))
}

fn replay(part: &str, flags: &[&str]) {
    let lines =
        |suffix: &str| fs::read_to_string(format!("contract/smoke/{part}{suffix}")).unwrap();
    let (requests, expected) = (lines(".jsonl"), lines(".expected.jsonl"));
    let programs = [
        Path::new("contract/smoke/counter.ts"),
        Path::new("contract/smoke/echo.ts"),
        Path::new("contract/smoke/guarded.ts"),
        Path::new("contract/smoke/daily.ts"),
        Path::new("contract/smoke/async_workflow.ts"),
    ];
    let mut session = Session::start(flags, &programs);
    for (request, expected) in requests.lines().zip(expected.lines()) {
        let reply = session.ask(request);
        match (used(expected), used(&reply)) {
            (Some((before, bound, after)), Some((got_before, value, got_after))) => {
                let bound: usize = bound
                    .trim_start_matches(r#"{"max":"#)
                    .trim_end_matches('}')
                    .parse()
                    .unwrap();
                assert!(
                    value.parse::<usize>().unwrap() <= bound,
                    "{request} gave {reply}"
                );
                assert_eq!((got_before, got_after), (before, after), "{request}");
            }
            _ => assert_eq!(reply, expected, "{request}"),
        }
    }
}

#[test]
fn the_common_part_of_the_smoke_test_passes() {
    replay("common", &[]);
}

#[test]
fn the_limits_part_of_the_smoke_test_passes() {
    let flags = [
        "--cap=4194304",
        "--total=8388608",
        "--mailbox=64",
        "--line=256",
        "--poll-lines=64",
        "--poll-bytes=262144",
        "--alloc=131072",
        "--depth=100",
        "--json-depth=6",
        "--names=6",
    ];
    replay("limits", &flags);
}
