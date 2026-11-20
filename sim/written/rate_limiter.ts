type Client = { client: string; times: number[]; denied: number };
type State = { limit: number; windowMs: number; clients: Client[] };
type Msg =
  | { kind: "request"; client: string; now: number }
  | { kind: "status"; client: string; now: number }
  | { kind: "reset"; client: string }
  | { kind: "configure"; limit: number; windowMs: number };
type Reply =
  | { allowed: true; remaining: number }
  | { allowed: false; retryAfter: number }
  | { used: number; remaining: number; denied: number }
  | { configured: boolean; limit: number; windowMs: number };

export const start: State = { limit: 3, windowMs: 1000, clients: [] };

function clientFor(state: State, name: string): Client {
  let i = 0;
  while (i < state.clients.length) {
    const entry = state.clients[i];
    if (entry !== undefined && entry.client === name) {
      return entry;
    }
    i = i + 1;
  }
  const fresh: Client = { client: name, times: [], denied: 0 };
  state.clients.push(fresh);
  return fresh;
}

function prune(entry: Client, now: number, windowMs: number): number {
  const live: number[] = [];
  let i = 0;
  while (i < entry.times.length) {
    const time = entry.times[i];
    if (time !== undefined && time > now - windowMs) {
      live.push(time);
    }
    i = i + 1;
  }
  entry.times = live;
  return live.length;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "configure") {
    const valid = msg.limit >= 1 && msg.windowMs >= 1;
    if (valid) {
      state.limit = msg.limit;
      state.windowMs = msg.windowMs;
    }
    return [state, { configured: valid, limit: state.limit, windowMs: state.windowMs }];
  }
  const entry = clientFor(state, msg.client);
  if (msg.kind === "reset") {
    entry.times = [];
    entry.denied = 0;
    return [state, { used: 0, remaining: state.limit, denied: 0 }];
  }
  const used = prune(entry, msg.now, state.windowMs);
  if (msg.kind === "status") {
    return [state, { used, remaining: state.limit - used, denied: entry.denied }];
  }
  if (used >= state.limit) {
    const oldest = entry.times[0];
    entry.denied = entry.denied + 1;
    if (oldest === undefined) {
      return [state, { allowed: false, retryAfter: state.windowMs }];
    }
    return [state, { allowed: false, retryAfter: oldest + state.windowMs - msg.now }];
  }
  entry.times.push(msg.now);
  return [state, { allowed: true, remaining: state.limit - used - 1 }];
}
