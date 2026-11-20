type Line = { sku: string; price: number; qty: number };
type State = { lines: Line[]; coupon: string | null };
type Msg =
  | { kind: "add"; sku: string; price: number; qty: number }
  | { kind: "remove"; sku: string }
  | { kind: "update"; sku: string; qty: number }
  | { kind: "coupon"; code: string }
  | { kind: "checkout" }
  | { kind: "view" };
type Reply =
  | { ok: true; lines: number; subtotal: number }
  | { ok: true; coupon: string }
  | { ok: true; subtotal: number; discount: number; total: number; items: number }
  | { ok: false; error: string };

export const start: State = { lines: [], coupon: null };

function findLine(state: State, sku: string): Line | null {
  let i = 0;
  while (i < state.lines.length) {
    const line = state.lines[i];
    if (line !== undefined && line.sku === sku) {
      return line;
    }
    i = i + 1;
  }
  return null;
}

function without(lines: Line[], sku: string): Line[] {
  const kept: Line[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line !== undefined && line.sku !== sku) {
      kept.push(line);
    }
    i = i + 1;
  }
  return kept;
}

function subtotal(state: State): number {
  let sum = 0;
  let i = 0;
  while (i < state.lines.length) {
    const line = state.lines[i];
    if (line !== undefined) {
      sum = sum + line.price * line.qty;
    }
    i = i + 1;
  }
  return sum;
}

function itemCount(state: State): number {
  let count = 0;
  let i = 0;
  while (i < state.lines.length) {
    const line = state.lines[i];
    if (line !== undefined) {
      count = count + line.qty;
    }
    i = i + 1;
  }
  return count;
}

function discountFor(code: string | null, amount: number): number {
  if (code === "SAVE10") {
    return amount / 10;
  }
  if (code === "HALF") {
    return amount / 2;
  }
  if (code === "FLAT5" && amount >= 5) {
    return 5;
  }
  return 0;
}

function summary(state: State): Reply {
  return { ok: true, lines: state.lines.length, subtotal: subtotal(state) };
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "add") {
    if (msg.qty <= 0 || msg.price < 0) {
      return [state, { ok: false, error: "bad_item" }];
    }
    const existing = findLine(state, msg.sku);
    if (existing === null) {
      state.lines.push({ sku: msg.sku, price: msg.price, qty: msg.qty });
    } else {
      existing.qty = existing.qty + msg.qty;
      existing.price = msg.price;
    }
    return [state, summary(state)];
  }
  if (msg.kind === "remove") {
    if (findLine(state, msg.sku) === null) {
      return [state, { ok: false, error: "not_in_cart" }];
    }
    state.lines = without(state.lines, msg.sku);
    return [state, summary(state)];
  }
  if (msg.kind === "update") {
    const line = findLine(state, msg.sku);
    if (line === null) {
      return [state, { ok: false, error: "not_in_cart" }];
    }
    if (msg.qty < 0) {
      return [state, { ok: false, error: "bad_quantity" }];
    }
    if (msg.qty === 0) {
      state.lines = without(state.lines, msg.sku);
    } else {
      line.qty = msg.qty;
    }
    return [state, summary(state)];
  }
  if (msg.kind === "coupon") {
    if (discountFor(msg.code, 100) === 0) {
      return [state, { ok: false, error: "invalid_coupon" }];
    }
    state.coupon = msg.code;
    return [state, { ok: true, coupon: msg.code }];
  }
  const sub = subtotal(state);
  const discount = discountFor(state.coupon, sub);
  if (msg.kind === "checkout") {
    if (state.lines.length === 0) {
      return [state, { ok: false, error: "empty_cart" }];
    }
    const receipt: Reply = { ok: true, subtotal: sub, discount, total: sub - discount, items: itemCount(state) };
    state.lines = [];
    state.coupon = null;
    return [state, receipt];
  }
  return [state, { ok: true, subtotal: sub, discount, total: sub - discount, items: itemCount(state) }];
}
