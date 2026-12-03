mod common;

use common::{Lab, Session};
use tts::engine::interp::Step;
use tts_kernel::End;
use tts_kernel::arena::Buddy;
use tts_kernel::region::Region;
use tts_kernel::value::Value;

const COSTS: &str = r#"
export const start = 0;
function deep(n, a, b, c) {
  if (n === 0) {
    while (true) {}
  }
  return deep(n - 1, a, b, c);
}
export function handle(state, msg: number) {
  if (msg === 0) { return { a: 1, b: 2, c: 3, d: 4, e: 5 }; }
  if (msg === 1) { return [1, 2, 3, 4, 5, 6, 7]; }
  if (msg === 2) { return "seventeen letters"; }
  if (msg === 3) { return "" + 12345678; }
  if (msg === 4) { const o = {}; o.a = 1; return o; }
  if (msg === 5) { const o = { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8, i: 9, j: 10 }; o.k = 1; return o; }
  if (msg === 6) { const a = []; let i = 0; while (i < 1000) { a.push(i); i = i + 1; } return a; }
  if (msg === 7) { const a = [1, 2, 3, 4, 5, 6, 7, 8]; a.push(9); return a; }
  if (msg === 8) { return []; }
  return deep(100, 1, 2, 3);
}
"#;

#[test]
fn values_and_frames_cost_no_more_than_the_contract_allows() {
    let bounds = [
        (0.0, 32 + 32 * 5),
        (1.0, 32 + 32 * 7),
        (2.0, 32 + 2 * 17),
        (3.0, 32 + 32 + 2 * 8),
        (4.0, 32 + 64),
        (5.0, 32 + 32 * 10 + 64),
        (6.0, 32 + 64 + 128 * 1000),
        (7.0, 32 + 32 * 8 + 64 + 128),
        (8.0, 32),
    ];
    for (msg, bound) in bounds {
        let mut lab = Lab::new(COSTS, 1 << 20);
        let before = lab.used();
        lab.run(msg).unwrap();
        let cost = lab.used() - before;
        assert!(
            cost > 0 && cost <= bound,
            "case {msg} cost {cost}, over {bound}"
        );
    }
    let mut lab = Lab::new(COSTS, 1 << 20);
    let before = lab.used();
    lab.start(9.0);
    assert!(matches!(
        lab.machine.run(&lab.program, &mut 100000),
        Step::Paused
    ));
    let frames = lab.used() - before;
    assert!(
        frames > 100 * 8 && frames <= 101 * (256 + 16 * 4) + 256 + 16 * 2,
        "frames cost {frames}"
    );
}

#[test]
fn recursion_ends_with_stack_and_gives_its_frames_back() {
    let mut lab = Lab::new(
        "export const start = 0;\nfunction f(n) { return 1 + f(n + 1); }\nexport function handle(state, msg: number) { return f(0); }",
        1 << 22,
    );
    assert_eq!(lab.run(0.0), Err(End::Stack));
    let pending = format!("{}f(n + 1){}", "(1 + ".repeat(60), ")".repeat(60));
    let wide = format!(
        "export const start = 0;\nfunction f(n) {{ if (n < 0) {{ return 0; }} return {pending}; }}\nexport function handle(state, msg: number) {{ if (msg === 0) {{ return f(0); }} let i = 0; while (i < 100000) {{ f(-2); i = i + 1; }} return i; }}"
    );
    let mut lab = Lab::new(&wide, 1 << 22);
    assert_eq!(lab.run(0.0), Err(End::Stack));
    let mut lab = Lab::new(&wide, 1 << 22);
    let before = lab.used();
    assert_eq!(lab.run(1.0), Ok(Value::number(100000.0)));
    assert_eq!(lab.used(), before);
}

#[test]
fn an_empty_array_made_over_old_stack_words_starts_empty() {
    let program = r#"
export const start = 0;
function deep(n) {
  if (n === 0) { return 0.5; }
  return deep(n - 1) + 0.25;
}
export function handle(state, msg: number) {
  const sum = deep(msg);
  const fill = [];
  while (fill.length < 12) {
    const row = [];
    while (row.length < 60000) { row.push(0.5); }
    fill.push(row);
  }
  const kept = [];
  while (kept.length < 2000) {
    const fresh = [];
    fresh.push(kept.length);
    kept.push(fresh);
  }
  let wrong = 0;
  let i = 0;
  while (i < 2000) {
    if (kept[i][0] !== i) { wrong = wrong + 1; }
    i = i + 1;
  }
  return [state, [sum, wrong, fill.length, fill[0][0]]];
}
"#;
    let mut session = Session::of(&["--depth=2000000", "--cap=13631488"], program);
    assert_eq!(session.send("420000"), r#""reply":[105000.5,0,12,0.5]"#);
}

#[test]
fn memory_ends_are_contained_and_give_the_reservation_back() {
    let hog = r#"
export const start = { items: [], text: "x" };
export function handle(state, msg: string) {
  if (msg === "hold") { return [state, 1]; }
  if (msg === "big") { return [state, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20].length]; }
  if (msg === "double") { while (true) { state.text = state.text + state.text; } }
  while (true) { state.items.push([msg]); }
}
"#;
    let mut session = Session::of(&["--alloc=128", "--cap=65536"], hog);
    let reserved = r#"{"id":1,"op":"stats"}"#;
    assert_eq!(
        session.ask(reserved),
        r#"{"id":1,"stats":{"live":1,"ended":0,"reserved":65536}}"#
    );
    assert_eq!(
        session.send(r#""big""#),
        r#""error":"ended","reason":"memory""#
    );
    assert_eq!(
        session.ask(reserved),
        r#"{"id":1,"stats":{"live":0,"ended":1,"reserved":0}}"#
    );
    assert_eq!(
        session.ask(r#"{"id":2,"op":"stats","name":"p"}"#),
        r#"{"id":2,"stats":{"state":"ended","cap":65536,"used":0,"queued":0,"handled":0,"reason":"memory"}}"#
    );
    for (msg, reply) in [
        ("\"double\"", r#""error":"ended","reason":"memory""#),
        ("\"grow\"", r#""error":"ended","reason":"memory""#),
    ] {
        let mut session = Session::of(&[], hog);
        assert_eq!(session.send("\"hold\""), r#""reply":1"#);
        assert_eq!(session.send(msg), reply);
        assert_eq!(
            session.ask(reserved),
            r#"{"id":1,"stats":{"live":0,"ended":1,"reserved":0}}"#
        );
    }
}

#[test]
fn blocks_pack_from_the_bottom_and_merge_back_into_the_whole() {
    let mut buddy = Buddy::new(1 << 20);
    let small: Vec<usize> = (0..16).map(|_| buddy.take(4096).unwrap()).collect();
    assert_eq!(small, (0..16).map(|at| at * 4096).collect::<Vec<_>>());
    let big = buddy.take(300_000).unwrap();
    assert_eq!(big, 1 << 19);
    assert_eq!(buddy.take(1 << 19), None);
    buddy.give(small[3], 4096);
    assert_eq!(buddy.take(1), Some(small[3]));
    for at in small {
        buddy.give(at, 4096);
    }
    buddy.give(big, 300_000);
    assert_eq!(buddy.take(1 << 20), Some(0));
    assert_eq!(buddy.take(1), None);
}

#[test]
fn a_region_hands_out_no_more_than_it_holds() {
    let page = tts_kernel::region::page_bytes();
    let mut region = Region::map(page, 0).unwrap();
    assert_eq!(region.bump(page / 8 - 12), Ok(0));
    assert_eq!(region.reserve_stack(13), Err(End::Memory));
    assert_eq!(region.reserve_stack(12), Ok(()));
    assert_eq!(region.bump(1), Err(End::Memory));
}

#[test]
fn repeated_string_literals_in_a_loop_reuse_one_allocation_per_turn() {
    let program = r#"
export const start = { seen: "init", count: 0 };
export function handle(state, msg: string) {
  let i = 0;
  let hits = 0;
  while (i < 200000) {
    if (msg === "stop") {
      hits = hits + 1;
    } else if (msg !== "other") {
      hits = hits + 2;
    }
    i = i + 1;
  }
  state.seen = "done";
  state.count = state.count + hits;
  return [state, [state.seen, state.count]];
}
"#;
    let mut session = Session::of(&["--cap=65536", "--fuel=50000"], program);
    assert_eq!(session.send(r#""stop""#), r#""reply":["done",200000]"#);
    assert_eq!(session.send(r#""go""#), r#""reply":["done",600000]"#);
}
