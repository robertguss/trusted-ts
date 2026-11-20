type Note = { id: number; text: string; tags: string[]; edits: number };
type State = { notes: Note[]; nextId: number };
type Msg =
  | { kind: "create"; text: string; tags?: string[] }
  | { kind: "append"; id: number; text: string }
  | { kind: "tag"; id: number; tag: string }
  | { kind: "bytag"; tag: string }
  | { kind: "get"; id: number }
  | { kind: "count" };
type Reply =
  | { ok: true; id: number }
  | { ok: true; note: Note }
  | { ok: true; ids: number[]; count: number }
  | { ok: true; notes: number; tagged: number }
  | { ok: false; error: string };

export const start: State = { notes: [], nextId: 1 };

function findNote(state: State, id: number): Note | null {
  let i = 0;
  while (i < state.notes.length) {
    const note = state.notes[i];
    if (note !== undefined && note.id === id) {
      return note;
    }
    i = i + 1;
  }
  return null;
}

function hasTag(note: Note, tag: string): boolean {
  let i = 0;
  while (i < note.tags.length) {
    if (note.tags[i] === tag) {
      return true;
    }
    i = i + 1;
  }
  return false;
}

function addTags(note: Note, tags: string[]): number {
  let i = 0;
  while (i < tags.length) {
    const tag = tags[i];
    if (tag !== undefined && tag !== "" && !hasTag(note, tag)) {
      note.tags.push(tag);
    }
    i = i + 1;
  }
  return note.tags.length;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "create") {
    if (msg.text === "") {
      return [state, { ok: false, error: "empty_text" }];
    }
    const note: Note = { id: state.nextId, text: msg.text, tags: [], edits: 0 };
    if (msg.tags !== undefined) {
      addTags(note, msg.tags);
    }
    state.notes.push(note);
    state.nextId = state.nextId + 1;
    return [state, { ok: true, id: note.id }];
  }
  if (msg.kind === "bytag") {
    const ids: number[] = [];
    let i = 0;
    while (i < state.notes.length) {
      const note = state.notes[i];
      if (note !== undefined && hasTag(note, msg.tag)) {
        ids.push(note.id);
      }
      i = i + 1;
    }
    return [state, { ok: true, ids, count: ids.length }];
  }
  if (msg.kind === "count") {
    let tagged = 0;
    let i = 0;
    while (i < state.notes.length) {
      const note = state.notes[i];
      if (note !== undefined && note.tags.length > 0) {
        tagged = tagged + 1;
      }
      i = i + 1;
    }
    return [state, { ok: true, notes: state.notes.length, tagged }];
  }
  const target = findNote(state, msg.id);
  if (target === null) {
    return [state, { ok: false, error: "not_found" }];
  }
  if (msg.kind === "append") {
    target.text = target.text + " " + msg.text;
    target.edits = target.edits + 1;
  } else if (msg.kind === "tag") {
    if (hasTag(target, msg.tag)) {
      return [state, { ok: false, error: "already_tagged" }];
    }
    addTags(target, [msg.tag]);
  }
  return [state, { ok: true, note: target }];
}
