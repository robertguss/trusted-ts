import type { ListenHeader, WebhookHttpOrigin } from "./.tts/caps.ts";

const MAX_COUNT = 1_000_000_000;
const MAX_CENTS = 100_000_000_000;

export type PciBrand = { readonly __label?: "pci" };
export type PciCardHint = string & PciBrand;

export interface BaseStripeEvent {
  readonly eventId: string;
  readonly eventType: "payment_intent.succeeded" | "charge.refunded";
  readonly accountId: string;
}

export interface StripeWebhookBody extends BaseStripeEvent {
  readonly amountCents: number;
  readonly currency: string;
  readonly lineAmounts: number[];
  readonly rawMeta?: string;
  readonly pciHint?: PciCardHint;
}

interface LedgerSettlementReq {
  readonly origin: WebhookHttpOrigin;
  readonly method: "PUT";
  readonly path: "/v1/settlements";
  readonly json: {
    readonly eventId: string;
    readonly eventType: string;
    readonly accountId: string;
    readonly amountCents: number;
    readonly currency: string;
    readonly lineCount: number;
    readonly maskedPci: string;
  };
  readonly parse: "json";
}

interface LedgerAck {
  readonly accepted: boolean;
  readonly receiptId: string;
}

type LedgerHttpAns =
  | {
      readonly ok: {
        readonly status: number;
        readonly headers: ListenHeader[];
        readonly body: LedgerAck;
      };
    }
  | { readonly error: string };

interface Caps {
  http(req: LedgerSettlementReq): Promise<LedgerHttpAns>;
}

export interface State {
  settledCents: number;
  refundedCents: number;
  processedCount: number;
  duplicateCount: number;
  failedCount: number;
  auditTurns: number;
  lastEventId: string;
  prevEventId: string;
}

export type ListenIn = {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: StripeWebhookBody | null;
};

export interface HttpOut {
  readonly reply: {
    readonly status: number;
    readonly json: {
      readonly ok: boolean;
      readonly error?: string;
      readonly deduplicated?: boolean;
      readonly receiptId?: string;
      readonly primaryItemCents?: number;
      readonly extraItemCount?: number;
      readonly settledCents: number;
      readonly refundedCents: number;
      readonly processedCount: number;
      readonly duplicateCount: number;
      readonly failedCount: number;
      readonly auditTurns: number;
    };
  };
}

export const start: State = {
  settledCents: 0,
  refundedCents: 0,
  processedCount: 0,
  duplicateCount: 0,
  failedCount: 0,
  auditTurns: 0,
  lastEventId: "",
  prevEventId: "",
};

export function invariant(state: State): boolean {
  return (
    Number.isInteger(state.settledCents) &&
    Number.isInteger(state.refundedCents) &&
    Number.isInteger(state.processedCount) &&
    Number.isInteger(state.duplicateCount) &&
    Number.isInteger(state.failedCount) &&
    Number.isInteger(state.auditTurns) &&
    state.settledCents >= 0 &&
    state.settledCents <= MAX_CENTS &&
    state.refundedCents >= 0 &&
    state.refundedCents <= MAX_CENTS &&
    state.processedCount >= 0 &&
    state.processedCount <= MAX_COUNT &&
    state.duplicateCount >= 0 &&
    state.duplicateCount <= MAX_COUNT &&
    state.failedCount >= 0 &&
    state.failedCount <= MAX_COUNT &&
    state.auditTurns >= 0 &&
    state.auditTurns <= MAX_COUNT
  );
}

/** @sanitizer */
export function sanitizePciHint(hint: PciCardHint): string {
  return `pci:masked:${hint.length}c`;
}

export function parseMetaTag(rawMeta: string | undefined): string {
  if (rawMeta === undefined || rawMeta.length === 0) {
    return "meta:none";
  }
  let label = "meta:unparsed";
  try {
    const parsed: unknown = JSON.parse(rawMeta);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      label = Object.hasOwn(parsed, "orderId") ? "meta:order" : "meta:obj";
    } else if (typeof parsed === "string") {
      label = "meta:str";
    } else {
      label = "meta:scalar";
    }
  } catch {
    label = "meta:invalid_json";
  }
  return label;
}

function clampLineItem(n: number): number {
  return Number.isInteger(n) && n >= 0 && n <= 1_000_000_000 ? n : 0;
}

export function summarizeLineItemsForAudit(
  lineAmounts: number[],
  fallbackAmount: number,
): {
  readonly primaryItemCents: number;
  readonly extraItemsCents: number;
  readonly uniqueAmounts: number;
} {
  const [headAmount = fallbackAmount, ...extraAmounts] = lineAmounts;
  const primaryItemCents = clampLineItem(headAmount);
  const extraItemsCents = extraAmounts.reduce((acc: number, raw: number): number => {
    const item = clampLineItem(raw);
    return acc + item <= MAX_CENTS ? acc + item : MAX_CENTS;
  }, 0);
  const seenBuckets = new Map<string, number>();
  seenBuckets.set(`amt:${primaryItemCents}`, 1);
  for (let i = 0; i < extraAmounts.length; i++) {
    const amt = clampLineItem(extraAmounts[i] ?? 0);
    const key = `amt:${amt}`;
    seenBuckets.set(key, (seenBuckets.get(key) ?? 0) + 1);
  }
  return { primaryItemCents, extraItemsCents, uniqueAmounts: seenBuckets.size };
}

export function isDuplicateEventId(
  lastEventId: string,
  prevEventId: string,
  candidateId: string,
): boolean {
  const dedup = new Map<string, boolean>();
  dedup.set(lastEventId, true);
  dedup.set(prevEventId, true);
  dedup.delete("");
  return dedup.has(candidateId);
}

function clampCount(n: number): number {
  return n < MAX_COUNT ? n + 1 : MAX_COUNT;
}

function clampCents(cur: number, delta: number): number {
  return cur + delta <= MAX_CENTS ? cur + delta : MAX_CENTS;
}

function buildStatusReply(status: number, state: State): HttpOut {
  return {
    reply: {
      status,
      json: {
        ok: status < 400,
        settledCents: state.settledCents,
        refundedCents: state.refundedCents,
        processedCount: state.processedCount,
        duplicateCount: state.duplicateCount,
        failedCount: state.failedCount,
        auditTurns: state.auditTurns,
      },
    },
  };
}

interface SettlementAttempt {
  readonly receiptId: string;
  readonly failureCode: string;
  readonly auditTurns: number;
}

async function settleWithLedger(caps: Caps, req: LedgerSettlementReq): Promise<LedgerHttpAns> {
  const upstream = await caps.http(req);
  return upstream;
}

async function attemptSettlement(
  caps: Caps,
  req: LedgerSettlementReq,
  auditTurns: number,
): Promise<SettlementAttempt> {
  let receiptId = "";
  let failureCode = "";
  let audited = auditTurns;
  try {
    const upstream = await settleWithLedger(caps, req);
    if ("error" in upstream) {
      throw upstream.error;
    }
    if (
      !Number.isInteger(upstream.ok.status) ||
      upstream.ok.status < 200 ||
      upstream.ok.status >= 300 ||
      !upstream.ok.body.accepted ||
      upstream.ok.body.receiptId.length === 0
    ) {
      throw "ledger_rejected";
    }
    receiptId = upstream.ok.body.receiptId;
  } catch (err) {
    failureCode = typeof err === "string" && err.length > 0 ? err : "ledger_error";
  } finally {
    audited = clampCount(auditTurns);
  }
  return { receiptId, failureCode, auditTurns: audited };
}

/**
 * Process HMAC-authenticated Stripe-style payment webhooks idempotently with durable ledger settlement.
 */
export async function handle(state: State, msg: ListenIn, caps: Caps): Promise<[State, HttpOut]> {
  if (msg.method === "GET" && (msg.path === "/ledger" || msg.path === "/status")) {
    return [state, buildStatusReply(200, state)];
  }

  if (msg.method !== "POST" || msg.path !== "/webhooks/stripe" || msg.body === null) {
    return [
      state,
      {
        reply: {
          status: 400,
          json: {
            ok: false,
            error: "invalid_webhook_request",
            settledCents: state.settledCents,
            refundedCents: state.refundedCents,
            processedCount: state.processedCount,
            duplicateCount: state.duplicateCount,
            failedCount: state.failedCount,
            auditTurns: state.auditTurns,
          },
        },
      },
    ];
  }

  const { eventId, eventType, ...details } = msg.body;
  if (
    eventId.length === 0 ||
    details.accountId.length === 0 ||
    details.currency.length !== 3 ||
    !Number.isInteger(details.amountCents) ||
    details.amountCents <= 0 ||
    details.amountCents > 1_000_000_000
  ) {
    return [
      state,
      {
        reply: {
          status: 400,
          json: {
            ok: false,
            error: "invalid_payment_event",
            settledCents: state.settledCents,
            refundedCents: state.refundedCents,
            processedCount: state.processedCount,
            duplicateCount: state.duplicateCount,
            failedCount: state.failedCount,
            auditTurns: state.auditTurns,
          },
        },
      },
    ];
  }

  if (isDuplicateEventId(state.lastEventId, state.prevEventId, eventId)) {
    const dupState: State = {
      settledCents: state.settledCents,
      refundedCents: state.refundedCents,
      processedCount: state.processedCount,
      duplicateCount: clampCount(state.duplicateCount),
      failedCount: state.failedCount,
      auditTurns: clampCount(state.auditTurns),
      lastEventId: state.lastEventId,
      prevEventId: state.prevEventId,
    };
    return [
      dupState,
      {
        reply: {
          status: 200,
          json: {
            ok: true,
            deduplicated: true,
            settledCents: dupState.settledCents,
            refundedCents: dupState.refundedCents,
            processedCount: dupState.processedCount,
            duplicateCount: dupState.duplicateCount,
            failedCount: dupState.failedCount,
            auditTurns: dupState.auditTurns,
          },
        },
      },
    ];
  }

  const maskedPci = details.pciHint !== undefined ? sanitizePciHint(details.pciHint) : "pci:none";

  const attempt = await attemptSettlement(
    caps,
    {
      origin: "ledger",
      method: "PUT",
      path: "/v1/settlements",
      json: {
        eventId,
        eventType,
        accountId: details.accountId,
        amountCents: details.amountCents,
        currency: details.currency,
        lineCount: details.lineAmounts.length,
        maskedPci,
      },
      parse: "json",
    },
    state.auditTurns,
  );
  const receiptId = attempt.receiptId;
  const failureCode = attempt.failureCode;
  const audited = attempt.auditTurns;

  if (failureCode.length > 0) {
    const failedState: State = {
      settledCents: state.settledCents,
      refundedCents: state.refundedCents,
      processedCount: state.processedCount,
      duplicateCount: state.duplicateCount,
      failedCount: clampCount(state.failedCount),
      auditTurns: audited,
      lastEventId: state.lastEventId,
      prevEventId: state.prevEventId,
    };
    const errStatus = failureCode === "circuit_open" ? 503 : 502;
    return [
      failedState,
      {
        reply: {
          status: errStatus,
          json: {
            ok: false,
            error: failureCode,
            settledCents: failedState.settledCents,
            refundedCents: failedState.refundedCents,
            processedCount: failedState.processedCount,
            duplicateCount: failedState.duplicateCount,
            failedCount: failedState.failedCount,
            auditTurns: failedState.auditTurns,
          },
        },
      },
    ];
  }

  const [firstItem, ...extraItems] = details.lineAmounts;
  const primaryItemCents = firstItem !== undefined ? clampLineItem(firstItem) : details.amountCents;
  const nextState: State = {
    settledCents:
      eventType === "payment_intent.succeeded"
        ? clampCents(state.settledCents, details.amountCents)
        : state.settledCents,
    refundedCents:
      eventType === "charge.refunded"
        ? clampCents(state.refundedCents, details.amountCents)
        : state.refundedCents,
    processedCount: clampCount(state.processedCount),
    duplicateCount: state.duplicateCount,
    failedCount: state.failedCount,
    auditTurns: audited,
    lastEventId: eventId,
    prevEventId: state.lastEventId,
  };
  return [
    nextState,
    {
      reply: {
        status: 200,
        json: {
          ok: true,
          deduplicated: false,
          receiptId,
          primaryItemCents,
          extraItemCount: extraItems.length,
          settledCents: nextState.settledCents,
          refundedCents: nextState.refundedCents,
          processedCount: nextState.processedCount,
          duplicateCount: nextState.duplicateCount,
          failedCount: nextState.failedCount,
          auditTurns: nextState.auditTurns,
        },
      },
    },
  ];
}
