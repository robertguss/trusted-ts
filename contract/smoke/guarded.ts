type Note = string & { readonly __label?: "untrusted" };
type State = { balance: number; log: number[] };
type Msg =
  | { kind: "add"; n: number; note?: Note }
  | { kind: "get" }
  | { kind: "log" };

export const start: State = { balance: 0, log: [] };

export function invariant(state: State): boolean {
  return state.balance >= 0 && state.log.length <= 4;
}

export function handle(state: State, msg: Msg): [State, number | number[]] {
  if (msg.kind === "add") {
    state.balance += msg.n;
    state.log.push(state.balance);
    return [state, state.balance];
  }
  if (msg.kind === "log") {
    return [state, state.log];
  }
  return [state, state.balance];
}
