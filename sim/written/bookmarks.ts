type Bookmark = { url: string; title: string; folder: string };
type State = { folders: string[]; marks: Bookmark[] };
type Msg =
  | { kind: "folder"; name: string }
  | { kind: "add"; url: string; title: string; folder?: string }
  | { kind: "move"; url: string; folder: string }
  | { kind: "lookup"; url: string }
  | { kind: "list"; folder: string }
  | { kind: "folders" };
type Reply =
  | { ok: true; folders: string[] }
  | { ok: true; mark: Bookmark }
  | { ok: true; marks: Bookmark[] }
  | { ok: false; error: string };

export const start: State = { folders: ["inbox"], marks: [] };

function folderExists(state: State, name: string): boolean {
  let i = 0;
  while (i < state.folders.length) {
    if (state.folders[i] === name) {
      return true;
    }
    i = i + 1;
  }
  return false;
}

function markFor(state: State, url: string): Bookmark | null {
  let i = 0;
  while (i < state.marks.length) {
    const mark = state.marks[i];
    if (mark !== undefined && mark.url === url) {
      return mark;
    }
    i = i + 1;
  }
  return null;
}

function inFolder(state: State, name: string): Bookmark[] {
  const picked: Bookmark[] = [];
  let i = 0;
  while (i < state.marks.length) {
    const mark = state.marks[i];
    if (mark !== undefined && mark.folder === name) {
      picked.push(mark);
    }
    i = i + 1;
  }
  return picked;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "folders") {
    return [state, { ok: true, folders: state.folders }];
  }
  if (msg.kind === "folder") {
    if (msg.name === "" || folderExists(state, msg.name)) {
      return [state, { ok: false, error: "bad_folder" }];
    }
    state.folders.push(msg.name);
    return [state, { ok: true, folders: state.folders }];
  }
  if (msg.kind === "list") {
    if (!folderExists(state, msg.folder)) {
      return [state, { ok: false, error: "unknown_folder" }];
    }
    return [state, { ok: true, marks: inFolder(state, msg.folder) }];
  }
  if (msg.kind === "add") {
    let folder = "inbox";
    if (msg.folder !== undefined) {
      folder = msg.folder;
    }
    if (!folderExists(state, folder)) {
      return [state, { ok: false, error: "unknown_folder" }];
    }
    if (markFor(state, msg.url) !== null) {
      return [state, { ok: false, error: "duplicate_url" }];
    }
    const mark: Bookmark = { url: msg.url, title: msg.title, folder };
    state.marks.push(mark);
    return [state, { ok: true, mark }];
  }
  const existing = markFor(state, msg.url);
  if (existing === null) {
    return [state, { ok: false, error: "unknown_url" }];
  }
  if (msg.kind === "move") {
    if (!folderExists(state, msg.folder)) {
      return [state, { ok: false, error: "unknown_folder" }];
    }
    existing.folder = msg.folder;
  }
  return [state, { ok: true, mark: existing }];
}
