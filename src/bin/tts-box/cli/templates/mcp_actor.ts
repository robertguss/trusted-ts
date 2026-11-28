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
  notes: NoteItem[];
}

export interface ToolReply {
  readonly ok: boolean;
  readonly total: number;
  readonly notes: NoteItem[];
}

export const start: State = { total: 0, notes: [] };

export function invariant(state: State): boolean {
  return (
    Number.isInteger(state.total) &&
    state.total >= 0 &&
    state.total <= 1000000000 &&
    state.notes.length <= 32 &&
    state.notes.length <= state.total
  );
}

/** Add and list bounded notes exposed as an MCP tool. */
export function handle(
  state: State,
  envelope: CallerIn,
): [State, { readonly reply: ToolReply }] {
  if (envelope.msg.op === "add" && envelope.msg.title.length > 0 && state.total < 1000000000) {
    const nextTotal = state.total + 1;
    const item: NoteItem = { id: nextTotal, title: envelope.msg.title };
    const nextNotes = state.notes.length < 32 ? [...state.notes, item] : state.notes;
    const next: State = { total: nextTotal, notes: nextNotes };
    return [next, { reply: { ok: true, total: next.total, notes: next.notes } }];
  }
  return [state, { reply: { ok: true, total: state.total, notes: state.notes } }];
}
