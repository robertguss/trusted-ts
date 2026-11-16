type Entry = { z: number; a: number; m?: number };
type Msg = { kind: string };
type State = { made: Entry; seen: Msg[] };

export const start: State = { made: { z: 1, a: 2 }, seen: [] };

export function handle(state: State, msg: Msg): [State, State | (Entry | Msg | number)[]] {
  if (msg.kind === "all") {
    return [state, state];
  }
  const fresh: Entry = { z: 1, a: 2 };
  fresh.m = 3;
  fresh.z = 4;
  state.made.m = state.seen.length;
  state.seen.push(msg);
  return [state, [fresh, state.made, msg, state.seen.length]];
}
