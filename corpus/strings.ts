type Msg = { a: string; b: string };

export const start: string[] = [];

export function handle(state: string[], msg: Msg): [string[], (boolean | string | number)[]] {
  const a = msg.a;
  const b = msg.b;
  state.push(a + b);
  return [
    state,
    [
      a < b,
      a <= b,
      a > b,
      a >= b,
      a === b,
      a !== b,
      a + b,
      a.length,
      b.length,
      (a + b).length,
      a + 1.5,
      2 + b,
      !a,
      a || b,
      a && b,
      state.length,
    ],
  ];
}
