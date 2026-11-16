type Box = { length: number; items: number[] };
type Msg = { length: number };

export const start: Box = { length: 0, items: [] };

export function handle(state: Box, msg: Msg): [Box, (number | Msg)[]] {
  const before = state.length;
  state.length = msg.length;
  state.items.push(state.length);
  msg.length = state.items.length;
  return [state, [before, state.length, state.items.length, msg]];
}
