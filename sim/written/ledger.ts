type Account = { id: string; owner: string; balance: number; closed: boolean };
type State = { accounts: Account[]; transactions: number };
type Msg =
  | { kind: "open"; id: string; owner: string; initial?: number }
  | { kind: "deposit"; id: string; amount: number }
  | { kind: "withdraw"; id: string; amount: number }
  | { kind: "transfer"; from: string; to: string; amount: number }
  | { kind: "balance"; id: string }
  | { kind: "close"; id: string };
type Reply =
  | { ok: true; balance: number }
  | { ok: true; closed: string; refunded: number }
  | { ok: false; error: string };
type Result = [State, Reply];

export const start: State = { accounts: [], transactions: 0 };

function findAccount(state: State, id: string): Account | null {
  let i = 0;
  while (i < state.accounts.length) {
    const account = state.accounts[i];
    if (account !== undefined && account.id === id) {
      return account;
    }
    i = i + 1;
  }
  return null;
}

function failure(state: State, error: string): Result {
  return [state, { ok: false, error }];
}

function openAccount(state: State, id: string, owner: string, initial: number): Result {
  if (findAccount(state, id) !== null) {
    return failure(state, "exists");
  }
  if (initial < 0) {
    return failure(state, "negative_amount");
  }
  state.accounts.push({ id, owner, balance: initial, closed: false });
  return [state, { ok: true, balance: initial }];
}

function moveMoney(state: State, id: string, delta: number): Result {
  const account = findAccount(state, id);
  if (account === null) {
    return failure(state, "unknown_account");
  }
  if (account.closed) {
    return failure(state, "closed");
  }
  if (account.balance + delta < 0) {
    return failure(state, "insufficient_funds");
  }
  account.balance = account.balance + delta;
  state.transactions = state.transactions + 1;
  return [state, { ok: true, balance: account.balance }];
}

function transferMoney(state: State, from: string, to: string, amount: number): Result {
  if (amount <= 0) {
    return failure(state, "bad_amount");
  }
  if (from === to) {
    return failure(state, "same_account");
  }
  const source = findAccount(state, from);
  const target = findAccount(state, to);
  if (source === null || target === null) {
    return failure(state, "unknown_account");
  }
  if (source.closed || target.closed) {
    return failure(state, "closed");
  }
  if (source.balance < amount) {
    return failure(state, "insufficient_funds");
  }
  source.balance = source.balance - amount;
  target.balance = target.balance + amount;
  state.transactions = state.transactions + 1;
  return [state, { ok: true, balance: source.balance }];
}

function closeAccount(state: State, id: string): Result {
  const account = findAccount(state, id);
  if (account === null) {
    return failure(state, "unknown_account");
  }
  if (account.closed) {
    return failure(state, "closed");
  }
  const refunded = account.balance;
  account.balance = 0;
  account.closed = true;
  return [state, { ok: true, closed: account.owner, refunded }];
}

export function handle(state: State, msg: Msg): Result {
  if (msg.kind === "open") {
    let initial = 0;
    if (msg.initial !== undefined) {
      initial = msg.initial;
    }
    return openAccount(state, msg.id, msg.owner, initial);
  }
  if (msg.kind === "deposit") {
    if (msg.amount <= 0) {
      return failure(state, "bad_amount");
    }
    return moveMoney(state, msg.id, msg.amount);
  }
  if (msg.kind === "withdraw") {
    if (msg.amount <= 0) {
      return failure(state, "bad_amount");
    }
    return moveMoney(state, msg.id, -msg.amount);
  }
  if (msg.kind === "transfer") {
    return transferMoney(state, msg.from, msg.to, msg.amount);
  }
  if (msg.kind === "close") {
    return closeAccount(state, msg.id);
  }
  const account = findAccount(state, msg.id);
  if (account === null) {
    return failure(state, "unknown_account");
  }
  return [state, { ok: true, balance: account.balance }];
}
