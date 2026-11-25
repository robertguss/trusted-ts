export type EntryVal = number | string | boolean | null;
export type Pair = [string, EntryVal];
export type Nested = (number | (number | number[])[])[];

export interface Bag {
  readonly alpha: number;
  readonly beta: string;
  readonly extra?: boolean;
}

export interface Msg {
  readonly pairs: Pair[];
  readonly nums: number[];
  readonly nested: Nested;
  readonly text: string;
  readonly bag: Bag;
  readonly optArr?: number[] | null;
  readonly optNested?: Nested | null;
  readonly optStr?: string | null;
}

export interface State {
  readonly turns: number;
}

export const start: State = { turns: 0 };

export function handle(state: State, msg: Msg): [State, string] {
  const built = Object.fromEntries(msg.pairs);
  const roundTrip = Object.fromEntries(Object.entries(msg.bag));
  const cleanProbe: { safe?: boolean } = {};

  const rev = msg.nums.toReversed();
  const undefIdx: number | undefined = msg.nums.length === 999 ? 1 : undefined;

  const out = {
    built,
    builtKeys: Object.keys(built),
    builtVals: Object.values(built),
    roundTrip,
    roundTripKeys: Object.keys(roundTrip),
    protoClean: !("safe" in cleanProbe),
    numsBefore: msg.nums,
    rev,
    arrAt: [
      msg.nums.at(0) ?? null,
      msg.nums.at(1) ?? null,
      msg.nums.at(-1) ?? null,
      msg.nums.at(-3) ?? null,
      msg.nums.at(99) ?? null,
      msg.nums.at(-99) ?? null,
      msg.nums.at(1.9) ?? null,
      msg.nums.at(-1.9) ?? null,
      msg.nums.at(-0.4) ?? null,
      msg.nums.at(-0) ?? null,
      msg.nums.at(0 / 0) ?? null,
      msg.nums.at(1 / 0) ?? null,
      msg.nums.at(-1 / 0) ?? null,
    ],
    nestedBefore: msg.nested,
    flatDefault: msg.nested.flat(),
    flat0: msg.nested.flat(0),
    flat1: msg.nested.flat(1),
    flat2: msg.nested.flat(2),
    flatFloat: msg.nested.flat(1.8),
    flatNeg: msg.nested.flat(-2),
    flatNaN: msg.nested.flat(0 / 0),
    flatNegInf: msg.nested.flat(-1 / 0),
    flatInf: msg.nested.flat(1 / 0),
    flatUndef: msg.nested.flat(undefIdx),
    strAt: [
      msg.text.at(0) ?? null,
      msg.text.at(1) ?? null,
      msg.text.at(-1) ?? null,
      msg.text.at(-2) ?? null,
      msg.text.at(99) ?? null,
      msg.text.at(-99) ?? null,
      msg.text.at(1.7) ?? null,
      msg.text.at(-1.7) ?? null,
      msg.text.at(-0.3) ?? null,
      msg.text.at(0 / 0) ?? null,
      msg.text.at(1 / 0) ?? null,
      msg.text.at(-1 / 0) ?? null,
    ],
    chars: [
      msg.text.charAt(0),
      msg.text.charAt(2),
      msg.text.charAt(-1),
      msg.text.charAt(-0.4),
      msg.text.charAt(99),
      msg.text.charAt(1.8),
      msg.text.charAt(0 / 0),
      msg.text.charAt(1 / 0),
      msg.text.charAt(-1 / 0),
    ],
    substrings: [
      msg.text.substring(1, 4),
      msg.text.substring(4, 1),
      msg.text.substring(-3, 2),
      msg.text.substring(2),
      msg.text.substring(0 / 0, 100),
      msg.text.substring(2, 0 / 0),
      msg.text.substring(1.9, 4.9),
      msg.text.substring(-5, -1),
      msg.text.substring(1, undefIdx),
    ],
    optAt: msg.optArr?.at(-1) ?? null,
    optFlat: msg.optNested?.flat() ?? null,
    optFlat2: msg.optNested?.flat(2) ?? null,
    optRev: msg.optArr?.toReversed() ?? null,
    optStrAt: msg.optStr?.at(0) ?? null,
    optCharAt: msg.optStr?.charAt(1) ?? null,
    optSub: msg.optStr?.substring(1, 3) ?? null,
  };

  return [{ turns: state.turns + 1 }, JSON.stringify(out)];
}
