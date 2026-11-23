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

export type BoardCmd =
  | { op: "create"; title: string; severity: number; note?: InternalNote }
  | { op: "advance"; id: number; to: TicketStatus }
  | { op: "list" };

export type BoardReply =
  | { ok: true; ticket: Ticket; open: number; inProgress: number; done: number }
  | { ok: true; tickets: Ticket[]; open: number; inProgress: number; done: number }
  | { ok: false; error: string };

export function redactInternalNote(note: InternalNote): string {
  if (note.length === 0) {
    return "none";
  }
  return `[redacted:${note.length}c]`;
}

export function clampSeverity(severity: number): number {
  if (severity < 1) {
    return 1;
  }
  if (severity > 4) {
    return 4;
  }
  if (severity === 1 || severity === 2 || severity === 3 || severity === 4) {
    return severity;
  }
  return 2;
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
  if (slug.indexOf(":") !== -1 || slug.indexOf("/") !== -1 || slug.indexOf(" ") !== -1) {
    return false;
  }
  return true;
}

// Parse simple `key=value` lines (e.g. `title=Fix OOM\nseverity=1\nnote=internal`) without JSON.parse/split/trim.
export function extractField(body: string, name: string): string {
  const prefix = `${name}=`;
  if (body.startsWith(prefix)) {
    const nl = body.indexOf("\n", prefix.length);
    return nl === -1 ? body.slice(prefix.length) : body.slice(prefix.length, nl);
  }
  const needle = `\n${prefix}`;
  const at = body.indexOf(needle);
  if (at === -1) {
    return "";
  }
  const valueStart = at + needle.length;
  const nl = body.indexOf("\n", valueStart);
  return nl === -1 ? body.slice(valueStart) : body.slice(valueStart, nl);
}

export function parseSmallSeverity(raw: string): number {
  switch (raw) {
    case "1":
      return 1;
    case "2":
      return 2;
    case "3":
      return 3;
    case "4":
      return 4;
    default:
      return 2;
  }
}
