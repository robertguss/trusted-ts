type Choice = { name: string; votes: number };
type State = { choices: Choice[]; voters: string[]; open: boolean };
type Msg =
  | { kind: "cast"; voter: string; choice: string }
  | { kind: "close" }
  | { kind: "tally" }
  | { kind: "status" };
type Reply =
  | { ok: true; total: number }
  | { ok: true; closed: boolean; voters: number }
  | { ok: true; winner: string | null; tie: boolean; counts: Choice[] }
  | { ok: false; error: string };

export const start: State = {
  choices: [
    { name: "red", votes: 0 },
    { name: "green", votes: 0 },
    { name: "blue", votes: 0 },
  ],
  voters: [],
  open: true,
};

function hasVoted(state: State, voter: string): boolean {
  let i = 0;
  while (i < state.voters.length) {
    if (state.voters[i] === voter) {
      return true;
    }
    i = i + 1;
  }
  return false;
}

function findChoice(state: State, name: string): Choice | null {
  let i = 0;
  while (i < state.choices.length) {
    const choice = state.choices[i];
    if (choice !== undefined && choice.name === name) {
      return choice;
    }
    i = i + 1;
  }
  return null;
}

function topVotes(state: State): number {
  let best = 0;
  let i = 0;
  while (i < state.choices.length) {
    const choice = state.choices[i];
    if (choice !== undefined && choice.votes > best) {
      best = choice.votes;
    }
    i = i + 1;
  }
  return best;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "cast") {
    if (!state.open) {
      return [state, { ok: false, error: "closed" }];
    }
    if (hasVoted(state, msg.voter)) {
      return [state, { ok: false, error: "already_voted" }];
    }
    const choice = findChoice(state, msg.choice);
    if (choice === null) {
      return [state, { ok: false, error: "unknown_choice" }];
    }
    choice.votes = choice.votes + 1;
    state.voters.push(msg.voter);
    return [state, { ok: true, total: state.voters.length }];
  }
  if (msg.kind === "close") {
    const wasOpen = state.open;
    state.open = false;
    if (!wasOpen) {
      return [state, { ok: false, error: "already_closed" }];
    }
    return [state, { ok: true, closed: true, voters: state.voters.length }];
  }
  if (msg.kind === "status") {
    return [state, { ok: true, closed: !state.open, voters: state.voters.length }];
  }
  const best = topVotes(state);
  let winner: string | null = null;
  let leaders = 0;
  let i = 0;
  while (i < state.choices.length) {
    const choice = state.choices[i];
    if (choice !== undefined && choice.votes === best && best > 0) {
      winner = choice.name;
      leaders = leaders + 1;
    }
    i = i + 1;
  }
  if (leaders > 1) {
    winner = null;
  }
  return [state, { ok: true, winner, tie: leaders > 1, counts: state.choices }];
}
