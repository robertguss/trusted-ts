type Bag = { kept: number; gone?: number | undefined; inner: (number | undefined)[] };
type State = { calls: number; hole: number | undefined };
type Msg = { kind: string; extra?: number };
type Item = number | boolean | undefined | Bag | Item[];
type Reply = undefined | State | Bag | Item[];

export const start: State = { calls: 0, hole: undefined };

function nothing(): undefined {
  return;
}

function silent(n: number): number | undefined {
  if (n > 0) {
    return n;
  }
}

function pick(a: number, b?: number): number | undefined {
  if (a < 0) {
    return a;
  }
  return b;
}

export function handle(state: State, msg: Msg): [State, Reply] | [State] {
  state.calls = state.calls + 1;
  if (msg.kind === "bare") {
    return [state, undefined];
  }
  if (msg.kind === "short") {
    return [state];
  }
  if (msg.kind === "list") {
    return [state, [undefined, 1, nothing(), silent(0), silent(2), pick(1), pick(1, 2), state.hole]];
  }
  if (msg.kind === "bag") {
    return [state, { kept: 1, gone: undefined, inner: [undefined] }];
  }
  if (msg.kind === "extra") {
    return [state, [msg.extra, msg.extra === undefined, state.calls]];
  }
  if (msg.kind === "nests") {
    return [state, [[], [[]], [undefined], [[undefined, 1]]]];
  }
  if (msg.kind === "fill") {
    state.hole = state.calls;
  }
  return [state, state];
}
