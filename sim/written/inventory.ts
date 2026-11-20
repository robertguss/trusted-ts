type Item = { sku: string; onHand: number; reserved: number; threshold: number };
type State = { items: Item[] };
type Msg =
  | { kind: "define"; sku: string; threshold?: number }
  | { kind: "restock"; sku: string; qty: number }
  | { kind: "reserve"; sku: string; qty: number }
  | { kind: "release"; sku: string; qty: number }
  | { kind: "availability"; sku: string }
  | { kind: "alerts" };
type Reply =
  | { ok: true; onHand: number; reserved: number; available: number }
  | { ok: true; skus: string[] }
  | { ok: false; error: string };

export const start: State = { items: [] };

function findItem(state: State, sku: string): Item | null {
  let i = 0;
  while (i < state.items.length) {
    const item = state.items[i];
    if (item !== undefined && item.sku === sku) {
      return item;
    }
    i = i + 1;
  }
  return null;
}

function available(item: Item): number {
  return item.onHand - item.reserved;
}

function snapshot(item: Item): Reply {
  return { ok: true, onHand: item.onHand, reserved: item.reserved, available: available(item) };
}

function lowStock(state: State): string[] {
  const low: string[] = [];
  let i = 0;
  while (i < state.items.length) {
    const item = state.items[i];
    if (item !== undefined && available(item) <= item.threshold) {
      low.push(item.sku);
    }
    i = i + 1;
  }
  return low;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "alerts") {
    return [state, { ok: true, skus: lowStock(state) }];
  }
  if (msg.kind === "define") {
    if (findItem(state, msg.sku) !== null) {
      return [state, { ok: false, error: "exists" }];
    }
    let threshold = 5;
    if (msg.threshold !== undefined) {
      threshold = msg.threshold;
    }
    const item: Item = { sku: msg.sku, onHand: 0, reserved: 0, threshold };
    state.items.push(item);
    return [state, snapshot(item)];
  }
  const item = findItem(state, msg.sku);
  if (item === null) {
    return [state, { ok: false, error: "unknown_sku" }];
  }
  if (msg.kind === "availability") {
    return [state, snapshot(item)];
  }
  if (msg.qty <= 0) {
    return [state, { ok: false, error: "bad_quantity" }];
  }
  if (msg.kind === "restock") {
    item.onHand = item.onHand + msg.qty;
  } else if (msg.kind === "reserve") {
    if (available(item) < msg.qty) {
      return [state, { ok: false, error: "insufficient_stock" }];
    }
    item.reserved = item.reserved + msg.qty;
  } else {
    if (item.reserved < msg.qty) {
      return [state, { ok: false, error: "over_release" }];
    }
    item.reserved = item.reserved - msg.qty;
  }
  return [state, snapshot(item)];
}
