type Entry = { player: string; score: number; submissions: number };
type State = { board: Entry[] };
type Msg =
  | { kind: "submit"; player: string; score: number }
  | { kind: "top"; k: number }
  | { kind: "rank"; player: string }
  | { kind: "size" };
type Reply =
  | { ok: true; best: number; improved: boolean; rank: number }
  | { ok: true; top: Entry[] }
  | { ok: true; player: string; rank: number; score: number; behind: number }
  | { ok: true; players: number }
  | { ok: false; error: string };

export const start: State = { board: [] };

function positionOf(board: Entry[], player: string): number {
  let i = 0;
  while (i < board.length) {
    const entry = board[i];
    if (entry !== undefined && entry.player === player) {
      return i;
    }
    i = i + 1;
  }
  return board.length;
}

function rankOf(board: Entry[], score: number): number {
  let better = 0;
  let i = 0;
  while (i < board.length) {
    const entry = board[i];
    if (entry !== undefined && entry.score > score) {
      better = better + 1;
    }
    i = i + 1;
  }
  return better + 1;
}

function reinsert(board: Entry[], moved: Entry): Entry[] {
  const out: Entry[] = [];
  let placed = false;
  let i = 0;
  while (i < board.length) {
    const entry = board[i];
    if (entry !== undefined && entry !== moved) {
      if (!placed && moved.score > entry.score) {
        out.push(moved);
        placed = true;
      }
      out.push(entry);
    }
    i = i + 1;
  }
  if (!placed) {
    out.push(moved);
  }
  return out;
}

function firstK(board: Entry[], k: number): Entry[] {
  const out: Entry[] = [];
  let i = 0;
  while (i < board.length && i < k) {
    const entry = board[i];
    if (entry !== undefined) {
      out.push(entry);
    }
    i = i + 1;
  }
  return out;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "size") {
    return [state, { ok: true, players: state.board.length }];
  }
  if (msg.kind === "top") {
    if (msg.k < 0) {
      return [state, { ok: false, error: "bad_k" }];
    }
    return [state, { ok: true, top: firstK(state.board, msg.k) }];
  }
  if (msg.kind === "rank") {
    const entry = state.board[positionOf(state.board, msg.player)];
    if (entry === undefined) {
      return [state, { ok: false, error: "unknown_player" }];
    }
    const leader = state.board[0];
    let behind = 0;
    if (leader !== undefined) {
      behind = leader.score - entry.score;
    }
    return [state, { ok: true, player: entry.player, rank: rankOf(state.board, entry.score), score: entry.score, behind }];
  }
  if (msg.score < 0) {
    return [state, { ok: false, error: "negative_score" }];
  }
  let entry = state.board[positionOf(state.board, msg.player)];
  let improved = false;
  if (entry === undefined) {
    entry = { player: msg.player, score: msg.score, submissions: 1 };
    improved = true;
  } else {
    entry.submissions = entry.submissions + 1;
    if (msg.score > entry.score) {
      entry.score = msg.score;
      improved = true;
    }
  }
  state.board = reinsert(state.board, entry);
  return [state, { ok: true, best: entry.score, improved, rank: rankOf(state.board, entry.score) }];
}
