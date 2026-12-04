import {
  canTransition,
  clampSeverity,
  redactInternalNote,
  isValidSlug,
  type BoardCmd,
  type BoardReply,
  type Ticket,
  type TicketStatus,
} from "./lib/triage.ts";

type State = {
  open: number;
  inProgress: number;
  done: number;
  totalCreated: number;
  nextId: number;
};

type In = { from: "peer"; peer: string; msg: BoardCmd };

type Out = { reply: BoardReply };

export const start: State = {
  open: 0,
  inProgress: 0,
  done: 0,
  totalCreated: 0,
  nextId: 1,
};

export function invariant(state: State): boolean {
  return (
    Number.isInteger(state.open) &&
    Number.isInteger(state.inProgress) &&
    Number.isInteger(state.done) &&
    Number.isInteger(state.totalCreated) &&
    Number.isInteger(state.nextId) &&
    state.open >= 0 &&
    state.inProgress >= 0 &&
    state.done >= 0 &&
    state.totalCreated >= 0 &&
    state.nextId >= 1 &&
    state.totalCreated <= 1_000_000_000 &&
    state.open + state.inProgress + state.done === state.totalCreated &&
    state.nextId === state.totalCreated + 1
  );
}

type Request =
  | { store: "tickets"; op: "get"; key: string }
  | { store: "tickets"; op: "putIfAbsent"; key: string; value: string }
  | { store: "tickets"; op: "cas"; key: string; expected: string | null; value: string }
  | { store: "tickets"; op: "list"; prefix: string; limit: number; includeValues: boolean };

type Answer =
  | { error: string }
  | { ok: { value: string | null } | { inserted: boolean; current: string }
    | { swapped: boolean; current: string | null } | { keys: string[]; entries?: [string, string][] } };

interface Caps {
  kv(req: Request): Promise<Answer>;
}

function ticketKey(prefix: string, id: number): string {
  return prefix + `0000000000${id}`.slice(-10);
}

function ticketStatus(raw: string): TicketStatus | null {
  if (raw.startsWith('{"status":"open",')) return "open";
  if (raw.startsWith('{"status":"in_progress",')) return "in_progress";
  if (raw.startsWith('{"status":"done",')) return "done";
  return null;
}

function parseTicket(raw: string): Ticket | null {
  try {
    const ticket: Ticket = JSON.parse(raw);
    return ticket;
  } catch {
    return null;
  }
}

function failed(state: State, error: string): [State, Out] {
  return [state, { reply: { ok: false, error } }];
}

function ticketReply(state: State, ticket: Ticket): [State, Out] {
  return [state, { reply: {
    ok: true, ticket, open: state.open, inProgress: state.inProgress, done: state.done,
  } }];
}

export async function handle(state: State, msg: In, caps: Caps): Promise<[State, Out]> {
  const cmd = msg.msg;
  if (!isValidSlug(cmd.project)) {
    return failed(state, "invalid_project_slug");
  }
  const prefix = `t:${cmd.project}:`;
  if (cmd.op === "create") {
    if (cmd.title.length === 0) {
      return failed(state, "empty_title");
    }
    if (state.totalCreated >= 1_000_000_000) {
      return failed(state, "counter_limit");
    }
    const auditNote = cmd.note !== undefined ? redactInternalNote(cmd.note) : "none";
    const ticket: Ticket = {
      status: "open", id: state.nextId, title: cmd.title, severity: clampSeverity(cmd.severity), auditNote,
    };
    const saved = await caps.kv({
      store: "tickets", op: "putIfAbsent", key: ticketKey(prefix, ticket.id), value: JSON.stringify(ticket),
    });
    if ("error" in saved) {
      return failed(state, saved.error);
    }
    if (!("inserted" in saved.ok) || !saved.ok.inserted) {
      return failed(state, "ticket_exists");
    }
    state.open += 1;
    state.totalCreated += 1;
    state.nextId += 1;
    return ticketReply(state, ticket);
  }
  if (cmd.op === "advance") {
    if (!Number.isInteger(cmd.id) || cmd.id < 1 || cmd.id > 1_000_000_000) {
      return failed(state, "unknown_ticket");
    }
    const key = ticketKey(prefix, cmd.id);
    const found = await caps.kv({ store: "tickets", op: "get", key });
    if ("error" in found) {
      return failed(state, found.error);
    }
    if (!("value" in found.ok) || found.ok.value === null) {
      return failed(state, "unknown_ticket");
    }
    const raw = found.ok.value;
    const status = ticketStatus(raw);
    if (status === null || !canTransition(status, cmd.to)) {
      return failed(state, "illegal_transition");
    }
    const next: State = {
      open: state.open - (status === "open" ? 1 : 0) + (cmd.to === "open" ? 1 : 0),
      inProgress: state.inProgress - (status === "in_progress" ? 1 : 0) + (cmd.to === "in_progress" ? 1 : 0),
      done: state.done + (cmd.to === "done" ? 1 : 0),
      totalCreated: state.totalCreated,
      nextId: state.nextId,
    };
    if (!invariant(next)) {
      return failed(state, "counter_drift");
    }
    const value = `{"status":"${cmd.to}",` + raw.slice(`{"status":"${status}",`.length);
    const ticket = parseTicket(value);
    if (ticket === null) {
      return failed(state, "invalid_ticket_data");
    }
    const saved = await caps.kv({ store: "tickets", op: "cas", key, expected: raw, value });
    if ("error" in saved) {
      return failed(state, saved.error);
    }
    if (!("swapped" in saved.ok) || !saved.ok.swapped) {
      return failed(state, "ticket_changed");
    }
    return ticketReply(next, ticket);
  }
  const listed = await caps.kv({ store: "tickets", op: "list", prefix, limit: 1000, includeValues: true });
  if ("error" in listed) {
    return failed(state, listed.error);
  }
  const entries = "entries" in listed.ok ? listed.ok.entries ?? [] : [];
  let json = "[";
  const count = Math.min(entries.length, 1000);
  /** @invariant Number.isInteger(i) && i >= 0 && i <= count */
  for (let i = 0; i < count; i++) {
    const value = entries[i]?.[1] ?? "null";
    json += (i === 0 ? "" : ",") + value;
  }
  json += "]";
  let tickets: Ticket[] = [];
  try {
    tickets = JSON.parse(json);
  } catch {
    return failed(state, "invalid_ticket_data");
  }
  return [state, { reply: {
    ok: true, tickets, open: state.open, inProgress: state.inProgress, done: state.done,
  } }];
}
