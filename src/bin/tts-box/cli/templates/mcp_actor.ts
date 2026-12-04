export interface NoteItem {
  readonly id: number;
  readonly title: string;
}

export type ToolCall =
  | { readonly op: "add"; readonly title: string }
  | { readonly op: "list" };

export interface CallerIn {
  readonly from: "caller";
  readonly msg: ToolCall;
}

export interface State {
  total: number;
}

export interface ToolReply {
  readonly ok: boolean;
  readonly error?: string;
  readonly total: number;
  readonly notes: NoteItem[];
}

type NoteRequest =
  | { store: "notes"; op: "putIfAbsent"; key: string; value: string }
  | { store: "notes"; op: "list"; limit: number; includeValues: boolean };

interface Caps {
  kv(req: NoteRequest): Promise<
    { error: string } | { ok: { inserted: boolean; current: string } | { keys: string[]; entries?: [string, string][] } }
  >;
}

export const start: State = { total: 0 };

export function invariant(state: State): boolean {
  return Number.isInteger(state.total) && state.total >= 0 && state.total <= 1_000_000_000;
}

export function noteKey(id: number): string {
  return `0000000000${id}`.slice(-10);
}

export function readNotes(entries: [string, string][]): NoteItem[] {
  const count = Math.min(entries.length, 1000);
  let json = "[";
  /** @invariant Number.isInteger(i) && i >= 0 && i <= count */
  for (let i = 0; i < count; i++) {
    const entry = entries[i];
    if (entry !== undefined) {
      json += JSON.stringify({ id: parseInt(entry[0], 10), title: entry[1] }) + ",";
    }
  }
  if (json.length === 1) {
    return [];
  }
  try {
    const notes: NoteItem[] = JSON.parse(json.slice(0, -1) + "]");
    return Array.isArray(notes) ? notes : [];
  } catch {
    return [];
  }
}

export async function handle(
  state: State,
  envelope: CallerIn,
  caps: Caps,
): Promise<[State, { readonly reply: ToolReply }]> {
  const msg = envelope.msg;
  let next: State = state;
  if (msg.op === "add" && msg.title.length > 0 && state.total < 1_000_000_000) {
    const total = state.total + 1;
    const saved = await caps.kv({ store: "notes", op: "putIfAbsent", key: noteKey(total), value: msg.title });
    if ("error" in saved) {
      return [state, { reply: { ok: false, error: saved.error, total: state.total, notes: [] } }];
    }
    if ("inserted" in saved.ok && saved.ok.inserted) {
      next = { total };
    }
  }
  const listed = await caps.kv({ store: "notes", op: "list", includeValues: true, limit: 1000 });
  if ("error" in listed) {
    return [next, { reply: { ok: false, error: listed.error, total: next.total, notes: [] } }];
  }
  const entries = "entries" in listed.ok ? listed.ok.entries ?? [] : [];
  return [next, { reply: { ok: true, total: next.total, notes: readNotes(entries) } }];
}
