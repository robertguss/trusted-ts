mod common;

use std::path::Path;

use common::{Session, source};

const WORKER: &str = r#"
export const start = { runs: 0 };
function square(x) { return x * x; }
export function handle(state, msg: { kind: string; to?: number }) {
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

fn wide(calls: usize) -> String {
    let locals: String = (0..600).map(|n| format!("let a{n} = 0;")).collect();
    format!(
        "export const start = 0;
function wide(n) {{
  if (n < 0) {{ {locals} }}
  if (n === 0) {{ return 0; }}
  return wide(n - 1);
}}
export function handle(state, msg: number) {{
  wide({calls});
  return [state + 1, state];
}}"
    )
}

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

fn resident_after_two_adds_and_a_misfit_each(burst: bool) -> usize {
    let mut session = Session::start(&[], &[Path::new("contract/smoke/counter.ts")]);
    for n in 0..2000 {
        let spawn = format!(r#""op":"spawn","kind":"counter","name":"c{n}","cap":65536"#);
        assert_eq!(
            ask(&mut session, n, &spawn),
            format!(r#"{{"id":{n},"ok":true}}"#)
        );
    }
    for n in 0..2000 {
        let send = |msg: &str| format!(r#"{{"id":{n},"op":"send","to":"c{n}","msg":{msg}}}"#);
        let add = send(r#"{"kind":"add","n":1}"#);
        let lines = [add.clone(), add, send("7")];
        let replies = [
            format!(r#"{{"id":{n},"reply":1}}"#),
            format!(r#"{{"id":{n},"reply":2}}"#),
            format!(r#"{{"id":{n},"error":"bad_message","at":[]}}"#),
        ];
        if burst {
            session.raw(format!("{}\n", lines.join("\n")).as_bytes());
        }
        for (line, reply) in lines.iter().zip(replies) {
            if !burst {
                session.write(line);
            }
            assert_eq!(session.read(), reply);
        }
    }
    session.status("VmRSS:")
}

#[test]
fn a_process_that_handled_a_burst_holds_no_more_memory_once_idle() {
    let (burst, single) = (
        resident_after_two_adds_and_a_misfit_each(true),
        resident_after_two_adds_and_a_misfit_each(false),
    );
    assert!(
        burst < single + 2048,
        "resident after bursts {burst} kB, after single messages {single} kB"
    );
}

#[test]
fn a_busy_process_does_not_pile_up_memory_waiting_to_be_cleared() {
    let mut session = Session::of(&[], &wide(800));
    for id in 1..=60 {
        session.write(&format!(r#"{{"id":{id},"op":"send","to":"p","msg":0}}"#));
    }
    for id in 1..=60 {
        assert_eq!(
            session.read(),
            format!(r#"{{"id":{id},"reply":{}}}"#, id - 1)
        );
    }
    let peak = session.status("VmHWM:");
    assert!(peak < 32 << 10, "peak resident memory {peak} kB");
}

#[test]
fn a_crash_loop_does_not_pile_up_memory_waiting_to_be_cleared() {
    let (crash, worker) = (source("crash", &wide(100_000)), source("worker", WORKER));
    let mut session = Session::start(&["--total=33554432"], &[&crash, &worker]);
    let spawn = ask(
        &mut session,
        1,
        r#""op":"spawn","kind":"worker","name":"spinner""#,
    );
    assert_eq!(spawn, r#"{"id":1,"ok":true}"#);
    session.write(r#"{"id":2,"op":"send","to":"spinner","msg":{"kind":"spin"}}"#);
    for n in 0..150 {
        let spawn = format!(r#""op":"spawn","kind":"crash","name":"c{n}""#);
        assert_eq!(ask(&mut session, 3, &spawn), r#"{"id":3,"ok":true}"#);
        assert_eq!(
            ask(
                &mut session,
                4,
                &format!(r#""op":"send","to":"c{n}","msg":0"#)
            ),
            r#"{"id":4,"error":"ended","reason":"memory"}"#
        );
    }
    let peak = session.status("VmHWM:");
    assert!(peak < 96 << 10, "peak resident memory {peak} kB");
}
