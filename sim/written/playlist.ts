type Track = { id: string; title: string };
type Mode = "off" | "one" | "all";
type State = { queue: Track[]; index: number; mode: Mode };
type Msg =
  | { kind: "add"; id: string; title: string }
  | { kind: "next" }
  | { kind: "previous" }
  | { kind: "move"; from: number; to: number }
  | { kind: "mode"; mode: Mode }
  | { kind: "current" }
  | { kind: "list" };
type Reply =
  | { ok: true; track: Track | null; index: number }
  | { ok: true; queue: Track[]; mode: Mode }
  | { ok: true; length: number }
  | { ok: false; error: string };

export const start: State = { queue: [], index: 0, mode: "off" };

function playing(state: State): Reply {
  const track = state.queue[state.index];
  if (track === undefined) {
    return { ok: true, track: null, index: state.index };
  }
  return { ok: true, track, index: state.index };
}

function hasTrack(state: State, id: string): boolean {
  let i = 0;
  while (i < state.queue.length) {
    const track = state.queue[i];
    if (track !== undefined && track.id === id) {
      return true;
    }
    i = i + 1;
  }
  return false;
}

function reorder(queue: Track[], from: number, to: number): Track[] {
  const moved = queue[from];
  const rest: Track[] = [];
  let i = 0;
  while (i < queue.length) {
    const track = queue[i];
    if (track !== undefined && i !== from) {
      rest.push(track);
    }
    i = i + 1;
  }
  const out: Track[] = [];
  i = 0;
  while (i <= rest.length) {
    if (i === to && moved !== undefined) {
      out.push(moved);
    }
    const track = rest[i];
    if (track !== undefined) {
      out.push(track);
    }
    i = i + 1;
  }
  return out;
}

function indexOfTrack(queue: Track[], target: Track | undefined): number {
  let i = 0;
  while (i < queue.length) {
    if (queue[i] === target) {
      return i;
    }
    i = i + 1;
  }
  return 0;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "add") {
    if (hasTrack(state, msg.id)) {
      return [state, { ok: false, error: "duplicate_track" }];
    }
    state.queue.push({ id: msg.id, title: msg.title });
    return [state, { ok: true, length: state.queue.length }];
  }
  if (msg.kind === "mode") {
    state.mode = msg.mode;
    return [state, { ok: true, queue: state.queue, mode: state.mode }];
  }
  if (msg.kind === "list") {
    return [state, { ok: true, queue: state.queue, mode: state.mode }];
  }
  if (msg.kind === "current") {
    return [state, playing(state)];
  }
  if (state.queue.length === 0) {
    return [state, { ok: false, error: "empty_queue" }];
  }
  if (msg.kind === "next") {
    if (state.mode === "one") {
      return [state, playing(state)];
    }
    if (state.index + 1 < state.queue.length) {
      state.index = state.index + 1;
    } else if (state.mode === "all") {
      state.index = 0;
    } else {
      return [state, { ok: false, error: "end_of_queue" }];
    }
    return [state, playing(state)];
  }
  if (msg.kind === "previous") {
    if (state.index > 0) {
      state.index = state.index - 1;
    } else if (state.mode === "all") {
      state.index = state.queue.length - 1;
    }
    return [state, playing(state)];
  }
  const last = state.queue.length - 1;
  if (msg.from < 0 || msg.from > last || msg.to < 0 || msg.to > last || msg.from % 1 !== 0 || msg.to % 1 !== 0) {
    return [state, { ok: false, error: "bad_position" }];
  }
  const current = state.queue[state.index];
  state.queue = reorder(state.queue, msg.from, msg.to);
  state.index = indexOfTrack(state.queue, current);
  return [state, playing(state)];
}
