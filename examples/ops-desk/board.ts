import {
  canTransition,
  clampSeverity,
  redactInternalNote,
  type BoardCmd,
  type BoardReply,
  type Ticket,
} from "./lib/triage.ts";

type State = {
  tickets: Ticket[];
  open: number;
  inProgress: number;
  done: number;
  totalCreated: number;
  nextId: number;
};

type In = { from: "peer"; peer: string; msg: BoardCmd };

type Out = { reply: BoardReply };

export const start: State = {
  tickets: [],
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
    state.tickets.length <= 12 &&
    state.totalCreated === state.tickets.length &&
    state.open + state.inProgress + state.done === state.totalCreated &&
    state.nextId === state.totalCreated + 1
  );
}

function findTicket(tickets: Ticket[], id: number): Ticket | null {
  for (const ticket of tickets) {
    if (ticket.id === id) {
      return ticket;
    }
  }
  return null;
}

export function handle(state: State, msg: In): [State, Out] {
  const cmd = msg.msg;
  switch (cmd.op) {
    case "create": {
      if (cmd.title.length === 0) {
        return [state, { reply: { ok: false, error: "empty_title" } }];
      }
      if (state.tickets.length >= 12) {
        return [state, { reply: { ok: false, error: "board_full" } }];
      }
      const auditNote = cmd.note !== undefined ? redactInternalNote(cmd.note) : "none";
      const ticket: Ticket = {
        id: state.nextId,
        title: cmd.title,
        severity: clampSeverity(cmd.severity),
        status: "open",
        auditNote,
      };
      state.tickets.push(ticket);
      state.open += 1;
      state.totalCreated += 1;
      state.nextId += 1;
      return [
        state,
        {
          reply: {
            ok: true,
            ticket,
            open: state.open,
            inProgress: state.inProgress,
            done: state.done,
          },
        },
      ];
    }
    case "advance": {
      const found = findTicket(state.tickets, cmd.id);
      if (found === null) {
        return [state, { reply: { ok: false, error: "unknown_ticket" } }];
      }
      if (!canTransition(found.status, cmd.to)) {
        return [state, { reply: { ok: false, error: "illegal_transition" } }];
      }
      if (found.status === "open") {
        if (state.open < 1) {
          return [state, { reply: { ok: false, error: "counter_drift" } }];
        }
        state.open -= 1;
      } else if (found.status === "in_progress") {
        if (state.inProgress < 1) {
          return [state, { reply: { ok: false, error: "counter_drift" } }];
        }
        state.inProgress -= 1;
      }
      if (cmd.to === "open") {
        state.open += 1;
      } else if (cmd.to === "in_progress") {
        state.inProgress += 1;
      } else {
        state.done += 1;
      }
      found.status = cmd.to;
      return [
        state,
        {
          reply: {
            ok: true,
            ticket: found,
            open: state.open,
            inProgress: state.inProgress,
            done: state.done,
          },
        },
      ];
    }
    default: {
      return [
        state,
        {
          reply: {
            ok: true,
            tickets: state.tickets,
            open: state.open,
            inProgress: state.inProgress,
            done: state.done,
          },
        },
      ];
    }
  }
}
