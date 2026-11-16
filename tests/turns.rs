mod common;

use std::path::Path;

use common::{Session, source};

const WORKER: &str = r#"
export const start = { runs: 0 };
function square(x) { return x * x; }
export function handle(state, msg) {
  state.runs = state.runs + 1;
  if (msg.kind === "spin") { while (true) {} }
  if (msg.kind === "hog") { const held = []; while (true) { held.push([state.runs, "held"]); } }
  let total = 0;
  let i = 1;
  while (i <= msg.to) {
    const before = total;
    total = before + square(i) % 7;
    i = i + 1;
  }
  return [state, [total, state.runs]];
}
"#;

fn ask(session: &mut Session, id: usize, body: &str) -> String {
    session.ask(&format!(r#"{{"id":{id},{body}}}"#))
}

fn started() -> Session {
    let (worker, counter) = (
        source("worker", WORKER),
        Path::new("contract/smoke/counter.ts"),
    );
    let mut session = Session::start(&[], &[&worker, counter]);
    for (id, kind, name) in [
        (1, "worker", "spinner"),
        (2, "worker", "job"),
        (3, "worker", "hog"),
        (4, "counter", "counter"),
    ] {
        let cap = if name == "hog" {
            r#","cap":1048576"#
        } else {
            ""
        };
        assert_eq!(
            ask(
                &mut session,
                id,
                &format!(r#""op":"spawn","kind":"{kind}","name":"{name}"{cap}"#)
            ),
            format!(r#"{{"id":{id},"ok":true}}"#)
        );
    }
    session.write(r#"{"id":5,"op":"send","to":"spinner","msg":{"kind":"spin"}}"#);
    session
}

fn count(session: &mut Session, from: usize, to: usize) {
    for n in from..=to {
        let reply = ask(
            session,
            100 + n,
            r#""op":"send","to":"counter","msg":{"kind":"add","n":1}"#,
        );
        assert_eq!(reply, format!(r#"{{"id":{},"reply":{n}}}"#, 100 + n));
    }
}

#[test]
fn a_counter_answers_while_a_spinner_never_returns() {
    let mut session = started();
    count(&mut session, 1, 2000);
    session.write(r#"{"id":6,"op":"send","to":"spinner","msg":{"kind":"spin"}}"#);
    let stats = ask(&mut session, 7, r#""op":"stats","name":"spinner""#);
    assert!(
        stats.contains(r#""state":"ready""#) && stats.ends_with(r#""queued":1,"handled":0}}"#),
        "{stats}"
    );
}

#[test]
fn a_hog_ends_with_memory_and_the_counter_goes_on() {
    let mut session = started();
    count(&mut session, 1, 10);
    session.write(r#"{"id":8,"op":"send","to":"hog","msg":{"kind":"hog"}}"#);
    session.write(r#"{"id":9,"op":"send","to":"hog","msg":{"kind":"hog"}}"#);
    assert_eq!(
        session.read(),
        r#"{"id":8,"error":"ended","reason":"memory"}"#
    );
    assert_eq!(
        session.read(),
        r#"{"id":9,"error":"ended","reason":"memory"}"#
    );
    count(&mut session, 11, 1000);
    assert_eq!(
        ask(&mut session, 10, r#""op":"stats""#),
        r#"{"id":10,"stats":{"live":3,"ended":1,"reserved":12582912}}"#
    );
}

#[test]
fn a_long_job_that_calls_a_helper_finishes_beside_a_spinner() {
    let mut session = started();
    session.write(r#"{"id":11,"op":"send","to":"job","msg":{"kind":"sum","to":200000}}"#);
    let first = ask(
        &mut session,
        101,
        r#""op":"send","to":"counter","msg":{"kind":"add","n":1}"#,
    );
    assert_eq!(first, r#"{"id":101,"reply":1}"#);
    assert_eq!(session.read(), r#"{"id":11,"reply":[400001,1]}"#);
}

#[test]
fn page_tables_stay_small_beside_many_small_processes() {
    let mut session = Session::start(&[], &[Path::new("contract/smoke/counter.ts")]);
    for n in 0..2000 {
        let spawn = format!(r#""op":"spawn","kind":"counter","name":"c{n}","cap":65536"#);
        assert_eq!(
            ask(&mut session, n, &spawn),
            format!(r#"{{"id":{n},"ok":true}}"#)
        );
        let add = format!(r#""op":"send","to":"c{n}","msg":{{"kind":"add","n":{n}}}"#);
        assert_eq!(
            ask(&mut session, n, &add),
            format!(r#"{{"id":{n},"reply":{n}}}"#)
        );
    }
    let tables = session.status("VmPTE:");
    assert!(tables < 2000, "page tables {tables} kB");
}
