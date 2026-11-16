type State = { count: number; history: number[] };
type Box = { value: number };
type Msg =
  | { kind: "add"; n: number }
  | { kind: "get" }
  | { kind: "history" }
  | { kind: "open"; box: Box };

export const start: State = { count: 0, history: [] };

export function handle(state: State, msg: Msg): [State, number | number[]] {
  if (msg.kind === "add") {
    state.count = state.count + msg.n;
    state.history.push(state.count);
    return [state, state.count];
  }
  if (msg.kind === "history") {
    return [state, state.history];
  }
  if (msg.kind === "open") {
    return [state, msg.box.value];
  }
  return [state, state.count];
}
