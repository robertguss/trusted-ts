type SecretBrand = { readonly __label?: "secret" };
type Secret = string & SecretBrand;
type State = { balance: number; history: number[] };
type Msg =
  | { op: "tx"; delta: number; memo?: Secret }
  | { op: "balance" }
  | { op: "history" };

export const start: State = { balance: 50, history: [50] };

export function invariant(state: State): boolean {
  return state.balance >= 0 && state.history.length <= 4;
}

export function handle(state: State, msg: Msg): [State, number | number[]] {
  if (msg.op === "tx") {
    state.balance += msg.delta;
    state.history.push(state.balance);
    return [state, state.balance];
  }
  if (msg.op === "history") {
    return [state, state.history];
  }
  return [state, state.balance];
}
