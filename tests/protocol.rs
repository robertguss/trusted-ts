mod common;

use std::path::Path;
use std::process::{Command, Stdio};

use common::{Session, TTS, source};

const BOX: &str = r#"
export const start = { kept: [0], n: 0 };
function spin() { while (true) {} }
export function handle(state, msg: string | number | number[][] | { keep: boolean; items: number[] }) {
  state.n = state.n + 1;
  if (msg === "spin") { spin(); }
  if (msg === "end") { return 0; }
  if (msg === "ring") { const ring = [state.n]; ring.push(ring); return [state, ring]; }
  if (msg === "long") { return [state, "0123456789012345678901234567890123456789"]; }
  if (msg === "void") { return [state, { gone: undefined, list: [undefined, state.n] }]; }
  if (msg.keep === true) { state.kept = msg.items; return [state, msg.items.length]; }
  return [state, state.n];
}
"#;

fn spawn(name: &str, cap: &str) -> String {
    format!(r#"{{"id":1,"op":"spawn","kind":"p","name":"{name}"{cap}}}"#)
}

fn send(id: usize, to: &str, msg: &str) -> String {
    format!(r#"{{"id":{id},"op":"send","to":"{to}","msg":{msg}}}"#)
}

#[test]
fn every_error_code_has_its_trigger() {
    let flags = [
        "--json-depth=4",
        "--line=120",
        "--mailbox=2",
        "--total=200000",
        "--names=5",
        "--cap=65536",
    ];
    let mut session = Session::of(&flags, BOX);
    let long = format!(r#"{{"id":1,"op":"stats","pad":"{}"}}"#, "x".repeat(120));
    let table = [
        (
            r#"{"id":1,"op":"jump"}"#,
            r#"{"id":1,"error":"unknown_op"}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"q","name":"a"}"#,
            r#"{"id":1,"error":"unknown_kind"}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p","name":"p"}"#,
            r#"{"id":1,"error":"name_taken"}"#,
        ),
        (
            r#"{"id":1,"op":"send","to":"q","msg":1}"#,
            r#"{"id":1,"error":"unknown_name"}"#,
        ),
        (
            r#"{"id":1,"op":"stats","name":"q"}"#,
            r#"{"id":1,"error":"unknown_name"}"#,
        ),
        (
            r#"{"id":1,"op":"stats","name":5}"#,
            r#"{"id":1,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"send","to":"p"}"#,
            r#"{"id":1,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"send","to":["p"],"msg":1}"#,
            r#"{"id":1,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p","name":"a","cap":1.5}"#,
            r#"{"id":1,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p","name":"a","cap":null}"#,
            r#"{"id":1,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p"}"#,
            r#"{"id":1,"error":"bad_request"}"#,
        ),
        (r#"{"id":1,"op":5}"#, r#"{"id":1,"error":"bad_request"}"#),
        (r#"{"id":1}"#, r#"{"id":1,"error":"bad_request"}"#),
        (
            r#"{"id":1.5,"op":"stats"}"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":"1","op":"stats"}"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":9007199254740994,"op":"stats"}"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (r#"{"op":"stats"}"#, r#"{"id":null,"error":"bad_request"}"#),
        (
            r#"{"id":1,"op":"stats"} x"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"stats","x":01}"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"stats","x":"\x"}"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"stats","x":tru}"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"stats",}"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (
            "\u{feff}{\"id\":1,\"op\":\"stats\"}",
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        ("5", r#"{"id":null,"error":"bad_request"}"#),
        ("", r#"{"id":null,"error":"bad_request"}"#),
        (
            r#"{"id":1,"op":"send","to":"p","msg":[[[[1]]]]}"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (
            r#"{"id":1,"op":"stats","x":[[{"y":{}}]]}"#,
            r#"{"id":null,"error":"bad_request"}"#,
        ),
        (long.as_str(), r#"{"id":null,"error":"too_large"}"#),
        (
            r#" { "id" : 1e0 , "id" : -0 , "op" : "stats" , "x" : [ true , false , null , -1.5E+2 , "é\n\/" ] } "#,
            r#"{"id":0,"stats":{"live":1,"ended":0,"reserved":65536}}"#,
        ),
        (
            r#"{"id":9007199254740992,"op":"send","to":"p","msg":[[1]]}"#,
            r#"{"id":9007199254740992,"reply":1}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p","name":"a","cap":126272}"#,
            r#"{"id":1,"ok":true}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p","name":"b","cap":1}"#,
            r#"{"id":1,"error":"no_memory"}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p","name":"b","cap":500}"#,
            r#"{"id":1,"error":"no_memory"}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p","name":"b","cap":1e300}"#,
            r#"{"id":1,"error":"no_memory"}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p","name":"b","cap":1024,"cap":1}"#,
            r#"{"id":1,"error":"no_memory"}"#,
        ),
        (
            r#"{"id":1,"op":"spawn","kind":"p","name":"\ud800","cap":500}"#,
            r#"{"id":1,"error":"no_memory"}"#,
        ),
    ];
    for (request, reply) in table {
        assert_eq!(session.ask(request), reply, "{request}");
    }
    for invalid in [b"\x01".as_slice(), b"\xff", b"\xed\xa0\x80"] {
        session.raw(
            &[
                br#"{"id":1,"op":"stats","x":""#.as_slice(),
                invalid,
                b"\"}\n",
            ]
            .concat(),
        );
        assert_eq!(session.read(), r#"{"id":null,"error":"bad_request"}"#);
    }
    assert_eq!(
        session.ask(&spawn("c", r#","cap":4096"#)),
        r#"{"id":1,"ok":true}"#
    );
    assert_eq!(
        session.ask(&spawn("d", r#","cap":4096"#)),
        r#"{"id":1,"ok":true}"#
    );
    assert_eq!(
        session.ask(&spawn("e", r#","cap":4096"#)),
        r#"{"id":1,"error":"no_memory"}"#
    );
    assert_eq!(
        session.ask(&send(2, "a", r#""end""#)),
        r#"{"id":2,"error":"ended","reason":"error"}"#
    );
    assert_eq!(
        session.ask(&spawn("e", r#","cap":4096"#)),
        r#"{"id":1,"ok":true}"#
    );
    assert_eq!(
        session.ask(&spawn("f", r#","cap":4096"#)),
        r#"{"id":1,"error":"no_memory"}"#
    );
    session.write(&send(3, "c", r#""spin""#));
    assert!(
        session
            .ask(r#"{"id":4,"op":"stats"}"#)
            .contains(r#""live":4,"ended":1,"reserved":77824"#)
    );
    session.write(&send(5, "c", "5"));
    session.write(&send(6, "c", "6"));
    assert_eq!(
        session.ask(&send(7, "c", "7")),
        r#"{"id":7,"error":"mailbox_full"}"#
    );
    assert_eq!(session.ask(&send(8, "d", "8")), r#"{"id":8,"reply":1}"#);
}

#[test]
fn a_message_that_does_not_fit_the_cap_is_refused() {
    let mut session = Session::of(&["--cap=4096"], BOX);
    session.write(&send(1, "p", r#""spin""#));
    for id in 2..8 {
        session.write(&send(id, "p", &format!("\"{}\"", "y".repeat(400))));
    }
    session.write(r#"{"id":9,"op":"stats","name":"p"}"#);
    let replies: Vec<String> = std::iter::repeat_with(|| session.read())
        .take_while(|reply| !reply.contains("stats"))
        .collect();
    assert!(!replies.is_empty() && replies.len() < 6, "{replies:?}");
    assert!(
        replies
            .iter()
            .all(|reply| reply.ends_with(r#""error":"mailbox_full"}"#)),
        "{replies:?}"
    );
}

#[test]
fn keys_no_program_names_are_held_and_charged_by_the_process() {
    let keeper = r#"
export const start = { kept: 0 };
export function handle(state, msg: "show" | [{ zz: number; aa: number; bb: number; kept: number }, { zz: number }]) {
  if (msg === "show") { return [state, state.kept]; }
  state.kept = msg[0];
  return [state, msg[1]];
}
"#;
    let mut session = Session::of(&["--cap=4096"], keeper);
    assert_eq!(
        session.send(r#"[{"zz":1,"aa":2,"bb":3,"zz":4,"kept":5},{"zz":6}]"#),
        r#""reply":{"zz":6}"#
    );
    assert_eq!(
        session.send(r#""show""#),
        r#""reply":{"zz":4,"aa":2,"bb":3,"kept":5}"#
    );
    let long = "k".repeat(3000);
    assert_eq!(
        session.send(&format!(r#"[{{"{long}":1}},0]"#)),
        r#""error":"mailbox_full""#
    );
    for request in 0..20000 {
        session.write(&format!(
            r#"{{"id":1,"op":"send","to":"nobody","msg":{{"{long}{request}":1}}}}"#
        ));
        assert_eq!(session.read(), r#"{"id":1,"error":"unknown_name"}"#);
    }
    let resident = session.status("VmRSS:");
    assert!(resident < 16384, "resident {resident} kB");
}

#[test]
fn a_process_that_ends_answers_every_queued_request_in_order() {
    let mut session = Session::of(&[], BOX);
    session.write(&send(1, "p", r#""spin""#));
    assert!(
        session
            .ask(r#"{"id":5,"op":"stats"}"#)
            .contains(r#""live":1"#)
    );
    for id in 2..=4 {
        session.write(&send(id, "p", "0"));
    }
    let stats = session.ask(r#"{"id":5,"op":"stats","name":"p"}"#);
    assert!(
        stats.contains(r#""state":"ready""#) && stats.ends_with(r#""queued":3,"handled":0}}"#),
        "{stats}"
    );
    let mut session = Session::of(&[], BOX);
    session.write(&send(1, "p", r#""end""#));
    for id in 2..=4 {
        session.write(&send(id, "p", "0"));
    }
    let replies: Vec<String> = (0..4).map(|_| session.read()).collect();
    let ended = |id: usize| format!(r#"{{"id":{id},"error":"ended","reason":"error"}}"#);
    assert_eq!(replies, [ended(1), ended(2), ended(3), ended(4)]);
    assert_eq!(session.ask(&send(9, "p", "0")), ended(9));
}

#[test]
fn replies_that_cannot_be_written_leave_the_state_committed() {
    let mut session = Session::of(&["--line=48"], BOX);
    assert_eq!(session.send(r#""void""#), r#""reply":{"list":[null,1]}"#);
    assert_eq!(session.send(r#""ring""#), r#""error":"bad_reply""#);
    assert_eq!(session.send(r#""long""#), r#""error":"too_large""#);
    assert_eq!(session.send("0"), r#""reply":4"#);
    assert_eq!(
        session
            .ask(r#"{"id":5,"op":"stats","name":"p"}"#)
            .split(r#""handled":"#)
            .nth(1),
        Some("2}}")
    );
}

#[test]
fn a_state_larger_than_half_the_cap_ends_with_memory_at_commit() {
    let items = format!("[{}]", vec!["1"; 3000].join(","));
    let keep = format!(r#"{{"keep":true,"items":{items}}}"#);
    let mut session = Session::of(&["--cap=65536"], BOX);
    assert_eq!(session.send(&keep), r#""reply":3000"#);
    let mut session = Session::of(&["--cap=40000"], BOX);
    assert_eq!(session.send(&keep), r#""error":"ended","reason":"memory""#);
}

#[test]
fn kinds_are_named_by_file_stems_and_refusals_exit_with_2() {
    let (one, two) = (source("one", BOX), source("two", BOX));
    let mut session = Session::start(&[], &[&one, &two]);
    for kind in ["one", "two"] {
        assert_eq!(
            session.ask(&format!(
                r#"{{"id":1,"op":"spawn","kind":"{kind}","name":"{kind}"}}"#
            )),
            r#"{"id":1,"ok":true}"#
        );
    }
    session.write(&send(2, "one", r#""spin""#));
    session.write(r#"{"id":3,"op":"stats"}"#);
    session.raw(br#"{"id":4,"op":"send","to":"two","msg":1}"#);
    let (rest, status) = session.finish();
    assert_eq!(
        (rest.as_str(), status),
        (
            "{\"id\":3,\"stats\":{\"live\":2,\"ended\":0,\"reserved\":8388608}}\n",
            Some(0)
        )
    );

    let refused = |arguments: &[&str]| {
        let run = Command::new(TTS)
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            run.status.code(),
            String::from_utf8_lossy(&run.stdout).to_string(),
            String::from_utf8_lossy(&run.stderr).to_string(),
        )
    };
    let twin = source("one", BOX);
    let (status, output, error) = refused(&["run", one.to_str().unwrap(), twin.to_str().unwrap()]);
    assert!(
        status == Some(2)
            && output.is_empty()
            && error.contains("the kind one.ts is defined twice"),
        "{error}"
    );
    let broken = source(
        "broken",
        "export const start = 0;\nexport function handle(state, msg: number) {\n  for (const k in state) {}\n}\n",
    );
    let (status, output, error) = refused(&["run", broken.to_str().unwrap()]);
    assert_eq!((status, output.as_str()), (Some(2), ""));
    assert_eq!(
        error,
        format!("{}:3:3: ForInStatement is not allowed\n", broken.display())
    );
    let nested = source(
        "nested",
        &format!(
            "export const start = 0;\nexport function handle(state, msg: number) {{\n  return [state, {}1{}];\n}}\n",
            "(".repeat(50000),
            ")".repeat(50000)
        ),
    );
    let (status, output, error) = refused(&["run", nested.to_str().unwrap()]);
    assert_eq!((status, output.as_str()), (Some(2), ""));
    assert_eq!(
        error,
        format!(
            "{}:3:272: the program is nested too deeply\n",
            nested.display()
        )
    );
    for arguments in [
        &["run", "missing.ts"][..],
        &["run", "--fuel=0"],
        &["run", "--poll-lines=0"],
        &["run", "--poll-bytes=0"],
        &["run", "--speed=1"],
        &["walk"],
        &["check"],
    ] {
        assert_eq!(refused(arguments).0, Some(2), "{arguments:?}");
    }
    let (status, output, _) = refused(&["--version"]);
    assert!(
        status == Some(0)
            && output.len() == 41
            && output
                .trim_end()
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit()),
        "{output}"
    );
}

#[test]
fn check_passes_only_what_tsc_and_the_language_rules_both_pass() {
    let check = |file: &Path| {
        let run = Command::new(TTS).arg("check").arg(file).output().unwrap();
        (
            run.status.code(),
            String::from_utf8_lossy(&run.stderr).to_string(),
        )
    };
    let typed = "export const start: number = 0;\nexport function handle(state: number, msg: number): [number, number] {\n";
    assert_eq!(check(Path::new("contract/smoke/echo.ts")).0, Some(0));
    let mistyped = source(
        "mistyped",
        &format!("{typed}  return [state, msg + \"\"];\n}}\n"),
    );
    assert_eq!(check(&mistyped).0, Some(1));
    let looping = source(
        "looping",
        &format!("{typed}  for (const _k in {{ a: 1 }}) {{}}\n  return [state, msg];\n}}\n"),
    );
    assert_eq!(
        check(&looping),
        (
            Some(1),
            format!(
                "{}:3:3: ForInStatement is not allowed\n  hint: use for (const key of Object.keys(obj)) and index the object with key\n",
                looping.display()
            )
        )
    );
}

#[test]
fn stop_drains_live_work_with_stopped_reason_and_preserves_generational_fairness() {
    // 1. Stopping a spinning live process drains active + queued requests in arrival order with
    //    `reason: "stopped"`, followed by `{"id":...,"ok":true}`, and frees name + reservation.
    let mut session = Session::of(&["--cap=65536", "--names=2"], BOX);
    session.write(&send(10, "p", r#""spin""#));
    assert!(
        session
            .ask(r#"{"id":99,"op":"stats"}"#)
            .contains(r#""live":1"#)
    );
    session.write(&send(11, "p", "1"));
    session.write(&send(12, "p", "2"));
    session.write(r#"{"id":13,"op":"stop","name":"p"}"#);
    let got: Vec<String> = (0..4).map(|_| session.read()).collect();
    assert_eq!(
        got,
        [
            r#"{"id":10,"error":"ended","reason":"stopped"}"#,
            r#"{"id":11,"error":"ended","reason":"stopped"}"#,
            r#"{"id":12,"error":"ended","reason":"stopped"}"#,
            r#"{"id":13,"ok":true}"#,
        ]
    );
    assert_eq!(
        session.ask(r#"{"id":14,"op":"stats"}"#),
        r#"{"id":14,"stats":{"live":0,"ended":0,"reserved":0}}"#
    );
    assert_eq!(
        session.ask(r#"{"id":15,"op":"stop","name":"p"}"#),
        r#"{"id":15,"error":"unknown_name"}"#
    );

    // 2. Generational ready-queue fairness: within one poll batch, spawn `victim` (slot 0, gen 0),
    //    wake it, stop it, and spawn `reborn` (slot 0, gen 1) beside `peer` (slot 1, gen 0).
    //    `reborn` needs 2 turns at `--fuel=5` to finish `"work"`, while `peer` needs 1 turn for `"ping"`.
    //    Stale `(slot 0, gen 0)` must be ignored so `reborn` does not get two ready-queue entries
    //    and finish `"work"` ahead of `peer`'s `"ping"`.
    let fair_src = source(
        "fair",
        r#"export const start = 0;
export function handle(state: number, msg: "work" | "ping") {
  if (msg === "work") {
    let i = 0;
    while (i < 2) {
      i = i + 1;
    }
    return [state + 1, "done"];
  }
  return [state + 1, "pong"];
}
"#,
    );
    let mut fair = Session::start(&["--fuel=8", "--poll-lines=64"], &[&fair_src]);
    let batch = concat!(
        r#"{"id":1,"op":"spawn","kind":"fair","name":"victim"}"#,
        "\n",
        r#"{"id":2,"op":"spawn","kind":"fair","name":"peer"}"#,
        "\n",
        r#"{"id":3,"op":"send","to":"victim","msg":"work"}"#,
        "\n",
        r#"{"id":4,"op":"stop","name":"victim"}"#,
        "\n",
        r#"{"id":5,"op":"spawn","kind":"fair","name":"reborn"}"#,
        "\n",
        r#"{"id":6,"op":"send","to":"reborn","msg":"work"}"#,
        "\n",
        r#"{"id":7,"op":"send","to":"peer","msg":"ping"}"#,
        "\n",
    );
    fair.raw(batch.as_bytes());
    let replies: Vec<String> = (0..7).map(|_| fair.read()).collect();
    assert_eq!(replies[0], r#"{"id":1,"ok":true}"#);
    assert_eq!(replies[1], r#"{"id":2,"ok":true}"#);
    assert_eq!(replies[2], r#"{"id":3,"error":"ended","reason":"stopped"}"#);
    assert_eq!(replies[3], r#"{"id":4,"ok":true}"#);
    assert_eq!(replies[4], r#"{"id":5,"ok":true}"#);
    // `peer` (id 7) must finish its 1-turn `"ping"` BEFORE `reborn` (id 6) finishes its 2-turn `"work"`.
    assert_eq!(replies[5], r#"{"id":7,"reply":"pong"}"#, "{replies:?}");
    assert_eq!(replies[6], r#"{"id":6,"reply":"done"}"#, "{replies:?}");
}

#[test]
fn one_million_short_lived_actor_cycles_succeed_under_small_names_cap() {
    use std::fmt::Write as _;
    let tiny = source(
        "tiny",
        "export const start = 0;\nexport function handle(state: number, msg: number) { return [state + msg, state + msg]; }\n",
    );
    let mut session = Session::start(
        &["--names=1024", "--cap=16384", "--total=67108864"],
        &[&tiny],
    );
    // Run 1,000,000 sequential short-lived actor lifecycles (500 concurrent actors x 2,000 rounds)
    // under `--names=1024` (`~976x` over the name limit): spawn + send -> await replies -> stop.
    const BATCH: usize = 500;
    const ROUNDS: usize = 2000;
    let mut buf = String::with_capacity(BATCH * 140);
    let mut req_id: usize = 1;
    for round in 0..ROUNDS {
        buf.clear();
        for i in 0..BATCH {
            let actor_num = round * BATCH + i;
            writeln!(
                buf,
                r#"{{"id":{req_id},"op":"spawn","kind":"tiny","name":"t{actor_num}"}}"#
            )
            .unwrap();
            req_id += 1;
            if i == 0 {
                writeln!(
                    buf,
                    r#"{{"id":{req_id},"op":"send","to":"t{actor_num}","msg":7}}"#
                )
                .unwrap();
                req_id += 1;
            }
        }
        session.raw(buf.as_bytes());
        for _ in 0..(BATCH + 1) {
            let line = session.read();
            assert!(
                line.ends_with(r#""ok":true}"#) || line.ends_with(r#""reply":7}"#),
                "unexpected spawn/send failure at round {round}: {line}"
            );
        }
        buf.clear();
        for i in 0..BATCH {
            let actor_num = round * BATCH + i;
            writeln!(
                buf,
                r#"{{"id":{req_id},"op":"stop","name":"t{actor_num}"}}"#
            )
            .unwrap();
            req_id += 1;
        }
        session.raw(buf.as_bytes());
        for _ in 0..BATCH {
            let line = session.read();
            assert!(
                line.ends_with(r#""ok":true}"#),
                "unexpected stop failure at round {round}: {line}"
            );
        }
    }
    let stats = session.ask(r#"{"id":9999999,"op":"stats"}"#);
    assert_eq!(
        stats,
        r#"{"id":9999999,"stats":{"live":0,"ended":0,"reserved":0}}"#
    );
    let resident = session.status("VmRSS:");
    assert!(resident < 32768, "resident {resident} kB");
}
