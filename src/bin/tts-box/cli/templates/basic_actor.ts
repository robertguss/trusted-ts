export interface State {
  count: number;
}

export type Msg =
  | { readonly op: "inc" }
  | { readonly op: "reset" }
  | { readonly op: "status" };

export interface CallerIn {
  readonly from: "caller";
  readonly msg: Msg;
}

export interface Reply {
  readonly ok: boolean;
  readonly count: number;
}

export const start: State = { count: 0 };

export function invariant(state: State): boolean {
  return Number.isInteger(state.count) && state.count >= 0 && state.count <= 1000000000;
}

/** Increment, reset, or query a bounded counter actor. */
export function handle(state: State, envelope: CallerIn): [State, { readonly reply: Reply }] {
  if (envelope.msg.op === "inc") {
    const nextCount = state.count < 1000000000 ? state.count + 1 : 1000000000;
    const next: State = { count: nextCount };
    return [next, { reply: { ok: true, count: next.count } }];
  }
  if (envelope.msg.op === "reset") {
    const resetState: State = { count: 0 };
    return [resetState, { reply: { ok: true, count: 0 } }];
  }
  return [state, { reply: { ok: true, count: state.count } }];
}
