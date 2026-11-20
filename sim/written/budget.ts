type Category = { name: string; cap: number | null; spent: number; count: number };
type State = { categories: Category[]; total: number };
type Msg =
  | { kind: "record"; category: string; amount: number }
  | { kind: "cap"; category: string; limit: number }
  | { kind: "uncap"; category: string }
  | { kind: "summary" };
type Reply =
  | { ok: true; spent: number; remaining: number | null; over: boolean }
  | { ok: true; category: string; cap: number | null }
  | { ok: true; total: number; categories: Category[]; overBudget: string[] }
  | { ok: false; error: string };

export const start: State = { categories: [], total: 0 };

function categoryFor(state: State, name: string): Category {
  let i = 0;
  while (i < state.categories.length) {
    const category = state.categories[i];
    if (category !== undefined && category.name === name) {
      return category;
    }
    i = i + 1;
  }
  const fresh: Category = { name, cap: null, spent: 0, count: 0 };
  state.categories.push(fresh);
  return fresh;
}

function remainingOf(category: Category): number | null {
  if (category.cap === null) {
    return null;
  }
  return category.cap - category.spent;
}

function isOver(category: Category): boolean {
  return category.cap !== null && category.spent > category.cap;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "summary") {
    const overBudget: string[] = [];
    let i = 0;
    while (i < state.categories.length) {
      const category = state.categories[i];
      if (category !== undefined && isOver(category)) {
        overBudget.push(category.name);
      }
      i = i + 1;
    }
    return [state, { ok: true, total: state.total, categories: state.categories, overBudget }];
  }
  if (msg.kind === "record") {
    if (msg.amount <= 0) {
      return [state, { ok: false, error: "bad_amount" }];
    }
    const category = categoryFor(state, msg.category);
    category.spent = category.spent + msg.amount;
    category.count = category.count + 1;
    state.total = state.total + msg.amount;
    return [state, { ok: true, spent: category.spent, remaining: remainingOf(category), over: isOver(category) }];
  }
  const target = categoryFor(state, msg.category);
  if (msg.kind === "cap") {
    if (msg.limit <= 0) {
      return [state, { ok: false, error: "bad_cap" }];
    }
    target.cap = msg.limit;
  } else {
    target.cap = null;
  }
  return [state, { ok: true, category: target.name, cap: target.cap }];
}
