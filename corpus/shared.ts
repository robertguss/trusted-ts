type Box = { n: number };
type Ring = { value: number; next: Ring | null };
type State = { a: Box; b: Box | null; boxes: Box[]; ring: Ring | null };
type Msg =
  | { kind: "tie" }
  | { kind: "bump" }
  | { kind: "ring" }
  | { kind: "walk"; steps: number }
  | { kind: "show" }
  | { kind: "all" };
type Reply = boolean | number | string | State | (number | boolean)[] | (Box | null | Box[])[];

export const start: State = { a: { n: 0 }, b: null, boxes: [], ring: null };

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "tie") {
    state.b = state.a;
    state.boxes.push(state.a);
    state.boxes.push({ n: 100 });
    state.boxes.push(state.a);
    return [state, state.a === state.b];
  }
  if (msg.kind === "bump") {
    state.a.n = state.a.n + 1;
    const b = state.b;
    const first = state.boxes[0];
    const last = state.boxes[2];
    if (b === null || first === undefined || last === undefined) {
      return [state, "untied"];
    }
    return [state, [b.n, first.n, last.n, b === state.a, first === last, state.boxes[1] === first]];
  }
  if (msg.kind === "ring") {
    const one: Ring = { value: 1, next: null };
    const two: Ring = { value: 2, next: one };
    one.next = two;
    state.ring = one;
    return [state, 2];
  }
  if (msg.kind === "walk") {
    let at: Ring | null = state.ring;
    let total = 0;
    let i = 0;
    while (i < msg.steps && at !== null) {
      total = total + at.value;
      at = at.next;
      i = i + 1;
    }
    return [state, [total, at === state.ring]];
  }
  if (msg.kind === "show") {
    return [state, [state.a, state.b, state.boxes]];
  }
  return [state, state];
}
