type SecretBrand = { readonly __label?: "secret" };
type Secret = string & SecretBrand;

type State = {
  available: number;
  locked: number;
  settled: number;
  totalDeposited: number;
  txCount: number;
};

type Msg =
  | { op: "deposit"; amount: number; memo?: Secret }
  | { op: "lock"; amount: number }
  | { op: "release"; amount: number }
  | { op: "refund"; amount: number }
  | { op: "inspect" };

type Reply = {
  ok: boolean;
  available: number;
  locked: number;
  settled: number;
  audit: string;
};

/** @sanitizer */
function redactMemo(memo: Secret): string {
  if (memo.length === 0) {
    return "empty";
  }
  return "[redacted]";
}

export const start: State = {
  available: 100,
  locked: 0,
  settled: 0,
  totalDeposited: 100,
  txCount: 0,
};

export function invariant(state: State): boolean {
  return (
    Number.isInteger(state.available) &&
    Number.isInteger(state.locked) &&
    Number.isInteger(state.settled) &&
    Number.isInteger(state.totalDeposited) &&
    Number.isInteger(state.txCount) &&
    state.available >= 0 &&
    state.available <= 1000000000 &&
    state.locked >= 0 &&
    state.locked <= 1000000000 &&
    state.settled >= 0 &&
    state.settled <= 1000000000 &&
    state.totalDeposited >= 0 &&
    state.txCount >= 0 &&
    state.totalDeposited <= 1000000000 &&
    state.txCount <= 1000000000 &&
    state.available + state.locked + state.settled === state.totalDeposited
  );
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (state.txCount + 1 <= 1000000000) {
    state.txCount += 1;
  }
  if (msg.op === "deposit") {
    const tag = msg.memo !== undefined ? redactMemo(msg.memo) : "none";
    if (
      Number.isInteger(msg.amount) &&
      msg.amount > 0 &&
      msg.amount <= 1000000 &&
      state.totalDeposited + msg.amount <= 1000000000
    ) {
      state.available += msg.amount;
      state.totalDeposited += msg.amount;
      return [
        state,
        {
          ok: true,
          available: state.available,
          locked: state.locked,
          settled: state.settled,
          audit: tag,
        },
      ];
    }
    return [
      state,
      {
        ok: false,
        available: state.available,
        locked: state.locked,
        settled: state.settled,
        audit: tag,
      },
    ];
  }
  if (msg.op === "lock") {
    if (Number.isInteger(msg.amount) && msg.amount > 0 && msg.amount <= state.available) {
      state.available -= msg.amount;
      state.locked += msg.amount;
      return [
        state,
        {
          ok: true,
          available: state.available,
          locked: state.locked,
          settled: state.settled,
          audit: "locked",
        },
      ];
    }
    return [
      state,
      {
        ok: false,
        available: state.available,
        locked: state.locked,
        settled: state.settled,
        audit: "rejected",
      },
    ];
  }
  if (msg.op === "release") {
    if (Number.isInteger(msg.amount) && msg.amount > 0 && msg.amount <= state.locked) {
      state.locked -= msg.amount;
      state.settled += msg.amount;
      return [
        state,
        {
          ok: true,
          available: state.available,
          locked: state.locked,
          settled: state.settled,
          audit: "released",
        },
      ];
    }
    return [
      state,
      {
        ok: false,
        available: state.available,
        locked: state.locked,
        settled: state.settled,
        audit: "rejected",
      },
    ];
  }
  if (msg.op === "refund") {
    if (Number.isInteger(msg.amount) && msg.amount > 0 && msg.amount <= state.locked) {
      state.locked -= msg.amount;
      state.available += msg.amount;
      return [
        state,
        {
          ok: true,
          available: state.available,
          locked: state.locked,
          settled: state.settled,
          audit: "refunded",
        },
      ];
    }
    return [
      state,
      {
        ok: false,
        available: state.available,
        locked: state.locked,
        settled: state.settled,
        audit: "rejected",
      },
    ];
  }
  return [
    state,
    {
      ok: true,
      available: state.available,
      locked: state.locked,
      settled: state.settled,
      audit: "inspect",
    },
  ];
}
