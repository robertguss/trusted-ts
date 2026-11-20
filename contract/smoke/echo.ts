type State = { seen: number; last: string; items: number[] };
type Loop = { next: Loop | null };
type Msg =
  | { kind: "say"; text: string }
  | { kind: "number"; n: number }
  | { kind: "nothing" }
  | { kind: "sum"; to: number }
  | { kind: "dive"; depth: number }
  | { kind: "loop" }
  | { kind: "back"; b?: number; __proto__?: number; v?: number[][][][] }
  | { kind: "fill"; n: number }
  | { kind: "grow" }
  | { kind: "long"; n: number }
  | { kind: "double"; times: number };
type Reply = undefined | number | string | (number | string)[] | Loop | Msg[];

export const start: State = { seen: 0, last: "", items: [] };

function sum(to: number): number {
  let total = 0;
  let i = 1;
  while (i <= to) {
    total = total + i;
    i = i + 1;
  }
  return total;
}

function dive(depth: number): number {
  if (depth === 0) {
    return 0;
  }
  return 1 + dive(depth - 1);
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "say") {
    state.seen = state.seen + 1;
    state.last = msg.text;
    return [state, "heard " + msg.text + " (" + state.seen + ")"];
  }
  if (msg.kind === "number") {
    return [state, [msg.n, "" + msg.n, msg.n / 3]];
  }
  if (msg.kind === "nothing") {
    return [state, undefined];
  }
  if (msg.kind === "sum") {
    return [state, sum(msg.to)];
  }
  if (msg.kind === "dive") {
    return [state, dive(msg.depth)];
  }
  if (msg.kind === "loop") {
    state.seen = state.seen + 1;
    const node: Loop = { next: null };
    node.next = node;
    return [state, node];
  }
  if (msg.kind === "back") {
    return [state, [msg]];
  }
  if (msg.kind === "fill") {
    const items: number[] = [];
    let i = 0;
    while (i < msg.n) {
      items.push(i);
      i = i + 1;
    }
    state.items = items;
    return [state, items.length];
  }
  if (msg.kind === "grow") {
    while (true) {
      state.items.push(0);
    }
  }
  if (msg.kind === "long") {
    state.seen = state.seen + 1;
    let text = "";
    let i = 0;
    while (i < msg.n) {
      text = text + "x";
      i = i + 1;
    }
    return [state, text];
  }
  if (msg.kind === "double") {
    let text = "x";
    let i = 0;
    while (i < msg.times) {
      text = text + text;
      i = i + 1;
    }
    return [state, text.length];
  }
  return [state, state.seen];
}
