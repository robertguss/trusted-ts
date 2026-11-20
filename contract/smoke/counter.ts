type State = { count: number; history: number[] };
type Box = { value: number };
type Slot = { box: Box };
type Loose = { box: Box | null };
type Msg =
  | { kind: "add"; n: number }
  | { kind: "get" }
  | { kind: "history" }
  | { kind: "open"; box: Box };

export const start: State = { count: 0, history: [] };

function empty(slot: Loose) {
  slot.box = null;
}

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
    const slot: Slot = { box: msg.box };
    if (msg.box.value < 0) {
      empty(slot);
    }
    return [state, slot.box.value];
  }
  return [state, state.count];
}
