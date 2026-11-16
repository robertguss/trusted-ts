type V = number | string | boolean | null | number[] | { k: number };
type State = { nan: number; zero: number };
type Msg = { v: V };

export const start: State = { nan: 0, zero: -0 };

export function handle(state: State, msg: Msg): [State, (V | V[])[]] {
  const before = state.nan;
  const nan = state.zero / state.zero;
  state.nan = nan;
  const zero = state.zero;
  const v = msg.v;
  return [
    state,
    [
      before,
      nan,
      "" + nan,
      nan === nan,
      nan !== nan,
      nan < 1,
      nan >= 1,
      !nan,
      nan || "falsy",
      nan && "truthy",
      nan + 1,
      zero,
      "" + zero,
      1 / zero,
      "" + 1 / zero,
      zero === 0,
      !zero,
      0 * -1,
      "" + 1 / (0 * -1),
      -zero,
      "" + 1 / -zero,
      !v,
      v || "other",
      v && "then",
      v === v,
      [v],
    ],
  ];
}
