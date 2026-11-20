type State = { samples: number[]; capacity: number; recorded: number };
type Msg =
  | { kind: "record"; value: number }
  | { kind: "min" }
  | { kind: "max" }
  | { kind: "mean" }
  | { kind: "last"; n: number }
  | { kind: "summary" };
type Reply =
  | { recorded: number; kept: number; dropped: boolean }
  | { value: number | null }
  | { samples: number[] }
  | { count: number; min: number | null; max: number | null; mean: number | null };

export const start: State = { samples: [], capacity: 5, recorded: 0 };

function smallest(samples: number[]): number | null {
  let best: number | null = null;
  let i = 0;
  while (i < samples.length) {
    const sample = samples[i];
    if (sample !== undefined && (best === null || sample < best)) {
      best = sample;
    }
    i = i + 1;
  }
  return best;
}

function largest(samples: number[]): number | null {
  let best: number | null = null;
  let i = 0;
  while (i < samples.length) {
    const sample = samples[i];
    if (sample !== undefined && (best === null || sample > best)) {
      best = sample;
    }
    i = i + 1;
  }
  return best;
}

function average(samples: number[]): number | null {
  if (samples.length === 0) {
    return null;
  }
  let sum = 0;
  let i = 0;
  while (i < samples.length) {
    const sample = samples[i];
    if (sample !== undefined) {
      sum = sum + sample;
    }
    i = i + 1;
  }
  return sum / samples.length;
}

function newest(samples: number[], count: number): number[] {
  const out: number[] = [];
  let i = samples.length - count;
  if (i < 0) {
    i = 0;
  }
  while (i < samples.length) {
    const sample = samples[i];
    if (sample !== undefined) {
      out.push(sample);
    }
    i = i + 1;
  }
  return out;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "record") {
    let dropped = false;
    if (state.samples.length >= state.capacity) {
      state.samples = newest(state.samples, state.capacity - 1);
      dropped = true;
    }
    state.samples.push(msg.value);
    state.recorded = state.recorded + 1;
    return [state, { recorded: state.recorded, kept: state.samples.length, dropped }];
  }
  if (msg.kind === "min") {
    return [state, { value: smallest(state.samples) }];
  }
  if (msg.kind === "max") {
    return [state, { value: largest(state.samples) }];
  }
  if (msg.kind === "mean") {
    return [state, { value: average(state.samples) }];
  }
  if (msg.kind === "last") {
    return [state, { samples: newest(state.samples, msg.n) }];
  }
  return [
    state,
    {
      count: state.samples.length,
      min: smallest(state.samples),
      max: largest(state.samples),
      mean: average(state.samples),
    },
  ];
}
