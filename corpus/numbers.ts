type State = { count: number };
type Msg = { n: number };

export const start: State = { count: 0 };

function twice(n: number): number {
  return n + n;
}

export function handle(state: State, msg: Msg): [State, (number | string)[]] {
  state.count = state.count + 1;
  const n = msg.n;
  return [
    state,
    [
      n,
      "" + n,
      "" + -n,
      n / 3,
      "" + n / 3,
      n * 1e21,
      "" + n * 1e21,
      n / 1e7,
      "" + n / 1e7,
      twice(n) - n,
      "" + (0.1 + n),
      state.count + ": " + n,
    ],
  ];
}
