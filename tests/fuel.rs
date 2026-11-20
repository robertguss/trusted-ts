mod common;

use common::{Lab, Session};

const PROGRAM: &str = r#"
type Node = { value: number; next: Node | null };
type State = { total: number; chain: Node | null; notes: string[] };

export const start: State = { total: 0, chain: null, notes: [] };

function square(x: number): number {
  return x * x;
}

function fib(n: number): number {
  if (n < 2) {
    return n;
  }
  return fib(n - 1) + fib(n - 2);
}

function sumOfSquares(to: number): number {
  let total = 0;
  let i = 1;
  while (i <= to) {
    const before = total;
    const step = square(i);
    total = before + step;
    i = i + 1;
  }
  return total;
}

export function handle(state: State, msg: { kind: string; n?: number }): [State, number | string | State | (Node | null)[]] {
  if (msg.kind === "squares") {
    state.total = state.total + sumOfSquares(msg.n);
    return [state, state.total];
  }
  if (msg.kind === "fib") {
    return [state, fib(msg.n)];
  }
  if (msg.kind === "chain") {
    let i = 0;
    while (i < msg.n) {
      state.chain = { value: i, next: state.chain };
      state.notes.push("link " + i);
      i = i + 1;
    }
    return [state, [state.chain, state.chain]];
  }
  if (msg.kind === "text") {
    let text = "";
    let i = 0;
    while (i < msg.n) {
      text = text + i + ",";
      i = i + 1;
    }
    return [state, text];
  }
  return [state, state];
}
"#;

const MESSAGES: [&str; 6] = [
    r#"{"kind":"squares","n":50}"#,
    r#"{"kind":"fib","n":12}"#,
    r#"{"kind":"chain","n":20}"#,
    r#"{"kind":"text","n":30}"#,
    r#"{"kind":"squares","n":7}"#,
    r#"{"kind":"all"}"#,
];

#[test]
fn every_fuel_budget_gives_the_same_replies() {
    let replies = |fuel: &str| {
        let mut session = Session::of(&[fuel], PROGRAM);
        MESSAGES.map(|msg| session.send(msg))
    };
    let unlimited = replies("--fuel=9223372036854775807");
    assert!(
        unlimited[0].ends_with("42925") && unlimited[1].ends_with("144"),
        "{unlimited:?}"
    );
    for fuel in ["--fuel=1", "--fuel=7", "--fuel=10000"] {
        assert_eq!(replies(fuel), unlimited, "{fuel}");
    }
}

#[test]
fn ten_million_steps_or_calls_leave_the_region_as_it_began() {
    let loops = r#"
export const start = 0;
function one(x) { return x + 1; }
export function handle(state, msg: number) {
  let i = 0;
  let total = 0;
  while (i < 10000000) {
    if (msg === 1) { total = one(total); } else { total = total + i % 7 - 1 / 3; }
    i = i + 1;
  }
  return total;
}
"#;
    for (msg, expected) in [(0.0, 26666660.6697093), (1.0, 10000000.0)] {
        let mut lab = Lab::new(loops, 1 << 16);
        let before = (lab.machine.region.heap_bytes(), lab.used());
        assert_eq!(lab.run(msg).unwrap().as_number(), Some(expected));
        assert_eq!((lab.machine.region.heap_bytes(), lab.used()), before);
    }
}

#[test]
fn push_and_index_append_both_charge_linear_fuel() {
    let program = r#"
export const start = 0;
export function handle(state, msg: number) {
  const a = [];
  let i = 0;
  if (msg === 0) {
    while (i < 40000) {
      a.push(i);
      i = i + 1;
    }
  } else {
    while (i < 40000) {
      a[a.length] = i;
      i = i + 1;
    }
  }
  return a.length;
}
"#;
    for msg in [0.0, 1.0] {
        let mut lab = Lab::new(program, 1 << 22);
        lab.start(msg);
        let mut fuel = 600_000;
        let step = lab.machine.run(&lab.program, &mut fuel);
        assert!(
            matches!(step, tts::engine::interp::Step::Returned(v) if v.as_number() == Some(40000.0)),
            "msg {msg} did not finish in one linear fuel budget (remaining fuel {fuel})"
        );
    }
}
