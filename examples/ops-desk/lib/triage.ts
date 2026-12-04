export type InternalBrand = { readonly __label?: "internal" };
export type InternalNote = string & InternalBrand;

export type TicketStatus = "open" | "in_progress" | "done";

export type Ticket = {
  id: number;
  title: string;
  severity: number;
  status: TicketStatus;
  auditNote: string;
};

export type CreateTaskBody = {
  title: string;
  severity?: number;
  note?: InternalNote;
};

export type BoardCmd =
  | { project: string; op: "create"; title: string; severity: number; note?: InternalNote }
  | { project: string; op: "advance"; id: number; to: TicketStatus }
  | { project: string; op: "list" };

export type BoardReply =
  | { ok: true; ticket: Ticket; open: number; inProgress: number; done: number }
  | { ok: true; tickets: Ticket[]; open: number; inProgress: number; done: number }
  | { ok: false; error: string };

/** @sanitizer */
export function redactInternalNote(note: InternalNote): string {
  if (note.length === 0) {
    return "none";
  }
  return `[redacted:${note.length}c]`;
}

export function clampSeverity(severity: number): number {
  if (!Number.isInteger(severity)) {
    return 2;
  }
  return Math.min(4, Math.max(1, severity));
}

export function slaMsForSeverity(severity: number): number {
  switch (clampSeverity(severity)) {
    case 1:
      return 15;
    case 2:
      return 50;
    case 3:
      return 100;
    default:
      return 250;
  }
}

export function canTransition(from: TicketStatus, to: TicketStatus): boolean {
  switch (from) {
    case "open":
      return to === "in_progress" || to === "done";
    case "in_progress":
      return to === "done" || to === "open";
    default:
      return false;
  }
}

export function isValidSlug(slug: string): boolean {
  if (slug.length === 0 || slug.length > 32) {
    return false;
  }
  return !slug.includes(":") && !slug.includes("/") && !slug.includes(" ");
}
