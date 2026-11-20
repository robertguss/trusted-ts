type Status = "open" | "in_progress" | "review" | "done" | "closed";
type Comment = { author: string; text: string };
type Ticket = { id: number; title: string; assignee: string | null; status: Status; comments: Comment[] };
type State = { tickets: Ticket[]; nextId: number };
type Msg =
  | { kind: "create"; title: string }
  | { kind: "assign"; id: number; user: string }
  | { kind: "transition"; id: number; to: Status }
  | { kind: "comment"; id: number; author: string; text: string }
  | { kind: "show"; id: number };
type Reply = { ok: true; ticket: Ticket } | { ok: false; error: string };

export const start: State = { tickets: [], nextId: 100 };

function findTicket(state: State, id: number): Ticket | null {
  let i = 0;
  while (i < state.tickets.length) {
    const ticket = state.tickets[i];
    if (ticket !== undefined && ticket.id === id) {
      return ticket;
    }
    i = i + 1;
  }
  return null;
}

function canMove(from: Status, to: Status): boolean {
  if (from === "open") {
    return to === "in_progress" || to === "closed";
  }
  if (from === "in_progress") {
    return to === "review" || to === "open" || to === "closed";
  }
  if (from === "review") {
    return to === "done" || to === "in_progress";
  }
  if (from === "done") {
    return to === "closed" || to === "open";
  }
  return false;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "create") {
    if (msg.title === "") {
      return [state, { ok: false, error: "empty_title" }];
    }
    const ticket: Ticket = { id: state.nextId, title: msg.title, assignee: null, status: "open", comments: [] };
    state.tickets.push(ticket);
    state.nextId = state.nextId + 1;
    return [state, { ok: true, ticket }];
  }
  const found = findTicket(state, msg.id);
  if (found === null) {
    return [state, { ok: false, error: "unknown_ticket" }];
  }
  if (msg.kind === "assign") {
    if (found.status === "closed") {
      return [state, { ok: false, error: "ticket_closed" }];
    }
    found.assignee = msg.user;
    return [state, { ok: true, ticket: found }];
  }
  if (msg.kind === "transition") {
    if (!canMove(found.status, msg.to)) {
      return [state, { ok: false, error: "illegal_transition" }];
    }
    if (msg.to === "in_progress" && found.assignee === null) {
      return [state, { ok: false, error: "needs_assignee" }];
    }
    found.status = msg.to;
    return [state, { ok: true, ticket: found }];
  }
  if (msg.kind === "comment") {
    if (msg.text === "") {
      return [state, { ok: false, error: "empty_comment" }];
    }
    found.comments.push({ author: msg.author, text: msg.text });
  }
  return [state, { ok: true, ticket: found }];
}
