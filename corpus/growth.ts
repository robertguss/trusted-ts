type State = { items: number[]; rows: number[][] };
type Msg =
  | { kind: "push"; n: number }
  | { kind: "set"; n: number }
  | { kind: "read"; index: number }
  | { kind: "rows"; n: number }
  | { kind: "sum" };

export const start: State = { items: [], rows: [] };

export function handle(state: State, msg: Msg): [State, (number | undefined)[] | number[][]] {
  const items = state.items;
  if (msg.kind === "push") {
    let last = 0;
    let i = 0;
    while (i < msg.n) {
      last = items.push(items.length * 0.5);
      i = i + 1;
    }
    return [state, [last, items.length]];
  }
  if (msg.kind === "set") {
    let i = 0;
    while (i < msg.n) {
      items[items.length] = -i;
      items[0] = i;
      i = i + 1;
    }
    return [state, [items.length, items[0], items[items.length - 1]]];
  }
  if (msg.kind === "read") {
    return [state, [items[msg.index], items[items.length], items.length]];
  }
  if (msg.kind === "rows") {
    let i = 0;
    while (i < msg.n) {
      const row = [i];
      state.rows.push(row);
      row.push(state.rows.length * 2);
      i = i + 1;
    }
    return [state, state.rows];
  }
  let total = 0;
  let i = 0;
  while (i < items.length) {
    const item = items[i];
    if (item !== undefined) {
      total = total + item;
    }
    i = i + 1;
  }
  return [state, [total, items.length]];
}
