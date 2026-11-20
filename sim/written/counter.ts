type State = { value: number; history: number[]; ops: number };
type Msg =
  | { kind: "add"; n: number }
  | { kind: "subtract"; n: number }
  | { kind: "reset"; to?: number }
  | { kind: "history"; last?: number }
  | { kind: "get" };
type Reply = { value: number; ops: number } | { history: number[] };

export const start: State = { value: 0, history: [], ops: 0 };

function apply(state: State, delta: number): number {
  state.value = state.value + delta;
  state.history.push(state.value);
  state.ops = state.ops + 1;
  return state.value;
}

function tail(items: number[], count: number): number[] {
  const out: number[] = [];
  let i = items.length - count;
  if (i < 0) {
    i = 0;
  }
  while (i < items.length) {
    const item = items[i];
    if (item !== undefined) {
      out.push(item);
    }
    i = i + 1;
  }
  return out;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "add") {
    apply(state, msg.n);
    return [state, { value: state.value, ops: state.ops }];
  }
  if (msg.kind === "subtract") {
    apply(state, -msg.n);
    return [state, { value: state.value, ops: state.ops }];
  }
  if (msg.kind === "reset") {
    state.value = 0;
    if (msg.to !== undefined) {
      state.value = msg.to;
    }
    return [state, { value: state.value, ops: state.ops }];
  }
  if (msg.kind === "history") {
    if (msg.last === undefined) {
      return [state, { history: state.history }];
    }
    return [state, { history: tail(state.history, msg.last) }];
  }
  return [state, { value: state.value, ops: state.ops }];
}
