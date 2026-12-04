export type InternalBrand = { readonly __label?: "internal" };
export type InternalPayload = string & InternalBrand;

export interface WebhookBody {
  readonly event: string;
  readonly title: string;
  readonly labels: string[];
  readonly internalPayload?: InternalPayload;
}

export interface RelayedAlert {
  readonly id: number;
  readonly event: string;
  readonly card: string;
  readonly priorityHits: number;
  readonly redactedPayload: string;
  readonly notifyStatus: number;
}

export interface OutboundAlertJson {
  readonly id: number;
  readonly event: string;
  readonly card: string;
  readonly priorityHits: number;
  readonly redactedPayload: string;
}

export type CallerCmd =
  | { readonly op: "status" }
  | { readonly op: "history"; readonly limit?: number };

/** @sanitizer */
export function sanitizePayload(payload: InternalPayload): string {
  if (payload.length === 0) {
    return "redacted:empty";
  }
  return `redacted:${payload.length}c`;
}

export function isPriorityLabel(tag: string): boolean {
  return (
    tag === "critical" ||
    tag === "sev1" ||
    tag === "security" ||
    tag === "p0" ||
    tag === "urgent"
  );
}
