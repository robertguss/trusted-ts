interface State {
  total: number;
  batches: number;
  peak: number;
}

type Msg =
  | { readonly op: "sum_for"; readonly nums: number[] }
  | { readonly op: "scan_while"; readonly limit: number; readonly step: number }
  | { readonly op: "tally_of"; readonly items: number[] }
  | { readonly op: "auto_count"; readonly scores: number[]; readonly threshold: number };

interface Reply {
  readonly ok: boolean;
  readonly added: number;
  readonly total: number;
  readonly peak: number;
}

export const start: State = {
  total: 0,
  batches: 0,
  peak: 0,
};

export function invariant(state: State): boolean {
  return (
    Number.isInteger(state.total) &&
    Number.isInteger(state.batches) &&
    Number.isInteger(state.peak) &&
    state.total >= 0 &&
    state.total <= 1000000000 &&
    state.batches >= 0 &&
    state.batches <= 1000000000 &&
    state.peak >= 0 &&
    state.peak <= 1000000
  );
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.op === "sum_for") {
    let acc = 0;
    let localPeak = state.peak;
    /**
     * @invariant i >= 0 && i <= msg.nums.length
     * @invariant Number.isInteger(acc) && acc >= 0 && acc <= 1000000000
     * @invariant Number.isInteger(localPeak) && localPeak >= 0 && localPeak <= 1000000
     */
    for (let i = 0; i < msg.nums.length; i++) {
      const raw = msg.nums[i] ?? 0;
      if (Number.isInteger(raw) && raw > 0 && raw <= 1000000) {
        if (acc + raw <= 1000000000) {
          acc += raw;
        }
        if (raw > localPeak) {
          localPeak = raw;
        }
      }
    }
    const nextTotal = state.total + acc <= 1000000000 ? state.total + acc : 1000000000;
    const nextBatches = state.batches + 1 <= 1000000000 ? state.batches + 1 : 1000000000;
    const next: State = { total: nextTotal, batches: nextBatches, peak: localPeak };
    return [next, { ok: true, added: acc, total: next.total, peak: next.peak }];
  }

  if (msg.op === "scan_while") {
    if (
      !Number.isInteger(msg.limit) ||
      msg.limit < 0 ||
      msg.limit > 10000000 ||
      !Number.isInteger(msg.step) ||
      msg.step < 1 ||
      msg.step > 100
    ) {
      return [state, { ok: false, added: 0, total: state.total, peak: state.peak }];
    }
    let cursor = 0;
    let steps = 0;
    /** @invariant Number.isInteger(cursor) && cursor >= 0 && Number.isInteger(steps) && steps >= 0 && steps <= 10000000 */
    while (cursor < msg.limit) {
      cursor += msg.step;
      if (steps + 1 <= 10000000) {
        steps += 1;
      }
    }
    const nextTotal = state.total + steps <= 1000000000 ? state.total + steps : 1000000000;
    const nextBatches = state.batches + 1 <= 1000000000 ? state.batches + 1 : 1000000000;
    const next: State = { total: nextTotal, batches: nextBatches, peak: state.peak };
    return [next, { ok: true, added: steps, total: next.total, peak: next.peak }];
  }

  if (msg.op === "tally_of") {
    let sum = 0;
    /** @invariant Number.isInteger(sum) && sum >= 0 && sum <= 1000000000 */
    for (const item of msg.items) {
      if (Number.isInteger(item) && item > 0 && item <= 100000 && sum + item <= 1000000000) {
        sum += item;
      }
    }
    const nextTotal = state.total + sum <= 1000000000 ? state.total + sum : 1000000000;
    const nextBatches = state.batches + 1 <= 1000000000 ? state.batches + 1 : 1000000000;
    const next: State = { total: nextTotal, batches: nextBatches, peak: state.peak };
    return [next, { ok: true, added: sum, total: next.total, peak: next.peak }];
  }

  let hits = 0;
  for (let idx = 0; idx < msg.scores.length; idx++) {
    const s = msg.scores[idx] ?? 0;
    if (s >= msg.threshold && hits + 1 <= 1000000) {
      hits += 1;
    }
  }
  const nextTotal = state.total + hits <= 1000000000 ? state.total + hits : 1000000000;
  const nextBatches = state.batches + 1 <= 1000000000 ? state.batches + 1 : 1000000000;
  const nextPeak = hits > state.peak ? hits : state.peak;
  const next: State = { total: nextTotal, batches: nextBatches, peak: nextPeak };
  return [next, { ok: true, added: hits, total: next.total, peak: next.peak }];
}
