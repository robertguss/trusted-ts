type Value = string | number | boolean | null;
type Entry = { key: string; value: Value; version: number };
type State = { pairs: Entry[]; writes: number };
type Msg =
  | { kind: "set"; key: string; value: Value }
  | { kind: "get"; key: string }
  | { kind: "delete"; key: string }
  | { kind: "list"; prefix?: string }
  | { kind: "clear" };
type Reply =
  | { ok: true; version: number; created: boolean }
  | { ok: true; value: Value; version: number }
  | { ok: true; removed: boolean; size: number }
  | { ok: true; names: string[]; size: number }
  | { ok: false; error: string };

export const start: State = { pairs: [], writes: 0 };

function indexOfKey(pairs: Entry[], key: string): number {
  let i = 0;
  while (i < pairs.length) {
    const entry = pairs[i];
    if (entry !== undefined && entry.key === key) {
      return i;
    }
    i = i + 1;
  }
  return pairs.length;
}

function lookup(pairs: Entry[], key: string): Entry | null {
  const entry = pairs[indexOfKey(pairs, key)];
  if (entry === undefined) {
    return null;
  }
  return entry;
}

function hasPrefix(key: string, prefix: string): boolean {
  return key >= prefix && key < prefix + "~";
}

function dropAt(pairs: Entry[], position: number): Entry[] {
  const kept: Entry[] = [];
  let i = 0;
  while (i < pairs.length) {
    const entry = pairs[i];
    if (entry !== undefined && i !== position) {
      kept.push(entry);
    }
    i = i + 1;
  }
  return kept;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "set") {
    if (msg.key === "") {
      return [state, { ok: false, error: "empty_key" }];
    }
    state.writes = state.writes + 1;
    const existing = lookup(state.pairs, msg.key);
    if (existing === null) {
      state.pairs.push({ key: msg.key, value: msg.value, version: 1 });
      return [state, { ok: true, version: 1, created: true }];
    }
    existing.value = msg.value;
    existing.version = existing.version + 1;
    return [state, { ok: true, version: existing.version, created: false }];
  }
  if (msg.kind === "get") {
    const entry = lookup(state.pairs, msg.key);
    if (entry === null) {
      return [state, { ok: false, error: "missing" }];
    }
    return [state, { ok: true, value: entry.value, version: entry.version }];
  }
  if (msg.kind === "delete") {
    const position = indexOfKey(state.pairs, msg.key);
    if (position === state.pairs.length) {
      return [state, { ok: true, removed: false, size: state.pairs.length }];
    }
    state.pairs = dropAt(state.pairs, position);
    state.writes = state.writes + 1;
    return [state, { ok: true, removed: true, size: state.pairs.length }];
  }
  if (msg.kind === "clear") {
    const before = state.pairs.length;
    state.pairs = [];
    return [state, { ok: true, removed: before > 0, size: 0 }];
  }
  const names: string[] = [];
  let i = 0;
  while (i < state.pairs.length) {
    const entry = state.pairs[i];
    if (entry !== undefined && (msg.prefix === undefined || hasPrefix(entry.key, msg.prefix))) {
      names.push(entry.key);
    }
    i = i + 1;
  }
  return [state, { ok: true, names, size: names.length }];
}
