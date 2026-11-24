export interface Bag {
  readonly alpha: number;
  readonly beta: number;
  readonly extra?: number;
}

export type Msg =
  | {
      readonly kind: "compute";
      readonly nums: number[];
      readonly rows: number[][];
      readonly maybeNums?: number[];
      readonly scale: number;
      readonly bag: Bag;
      readonly rawJson: string;
    }
  | {
      readonly kind: "tags";
      readonly sample: number | string | boolean | null | number[] | Bag;
      readonly opt?: string;
    };

export interface State {
  readonly turns: number;
}

export const start: State = { turns: 0 };

export function touchVoid(items: number[]): void {
  items.push(99);
  items.pop();
}

export function summarizeRows(rows: number[][], offset: number): number[] {
  return rows.map((row: number[], rIdx: number): number =>
    row
      .filter((v: number): boolean => v >= 0)
      .reduce((acc: number, v: number): number => acc + v + offset + rIdx, 0),
  );
}

export function handle(state: State, msg: Msg): [State, string] {
  if (msg.kind === "tags") {
    const m = new Map<string, number>();
    m.set("k", 1);
    const tags = [
      typeof msg.sample,
      typeof msg.opt,
      typeof true,
      typeof 42,
      typeof "txt",
      typeof null,
      typeof [1],
      typeof { a: 1 },
      typeof m,
    ];
    return [{ turns: state.turns + 1 }, JSON.stringify(tags)];
  }

  const copy = msg.nums.slice(0);
  touchVoid(copy);
  const factor = msg.scale;
  let bonus = 2;
  bonus += 1;

  const mapped = copy.map((x: number, idx: number): number => x * factor + idx + bonus);
  const evens = mapped.filter((x: number): boolean => x % 2 === 0);
  const reduced = mapped.reduce((acc: number, x: number, idx: number): number => {
    let step = x - idx;
    if (step < 0) {
      step = step + 0;
    }
    return acc + step;
  }, 10);
  const firstBig = mapped.find((x: number): boolean => x > 15);
  const firstBigIdx = mapped.findIndex((x: number): boolean => x > 15);
  const hasNeg = copy.some((x: number): boolean => x < 0);
  const allSafe = copy.every((x: number): boolean => Number.isSafeInteger(x));
  const optMapped = msg.maybeNums?.map((n: number): number => n + bonus);
  const rowSums = summarizeRows(msg.rows, bonus);

  const bagVals = Object.values(msg.bag);
  const bagEntries = Object.entries(msg.bag);
  const parsed = JSON.parse(msg.rawJson);
  const isNegZero = typeof parsed === "number" && parsed === 0 && 1 / parsed < 0;

  const out = {
    mapped,
    evens,
    reduced,
    firstBig: firstBig === undefined ? null : firstBig,
    firstBigIdx,
    hasNeg,
    allSafe,
    optMapped: optMapped === undefined ? null : optMapped,
    rowSums,
    bagKeys: Object.keys(msg.bag),
    bagVals,
    bagEntries,
    parsedTag: typeof parsed,
    isNegZero,
    parsed,
  };
  return [{ turns: state.turns + 1 }, JSON.stringify(out)];
}
