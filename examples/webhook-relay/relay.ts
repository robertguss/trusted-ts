import {
  isPriorityLabel,
  sanitizePayload,
  type CallerCmd,
  type OutboundAlertJson,
  type RelayedAlert,
  type WebhookBody,
} from "./lib/types.ts";

type FormatterAns =
  | { readonly ok: string }
  | { readonly error: string; readonly code?: string; readonly text?: string };

interface NotifyAck {
  readonly accepted: boolean;
  readonly deliveryId?: string;
}

type NotifyHttpAns =
  | {
      readonly ok: {
        readonly status: number;
        readonly headers: [string, string][];
        readonly body: NotifyAck;
      };
    }
  | { readonly error: string };

interface NotifyHttpReq {
  readonly origin: "notify";
  readonly method: "POST";
  readonly path: "/alerts";
  readonly json: OutboundAlertJson;
  readonly parse: "json";
}

interface Caps {
  ask(box: "formatter", fn: "formatAlert", args: [string, string[]]): Promise<FormatterAns>;
  http(req: NotifyHttpReq): Promise<NotifyHttpAns>;
}

interface State {
  totalRelayed: number;
  totalFailed: number;
  priorityTotal: number;
  nextId: number;
  history: RelayedAlert[];
}

type In =
  | { readonly from: "caller"; readonly msg: CallerCmd }
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: WebhookBody | null;
    };

interface CallerReply {
  readonly ok: boolean;
  readonly error?: string;
  readonly totalRelayed: number;
  readonly totalFailed: number;
  readonly priorityTotal: number;
  readonly alerts?: RelayedAlert[];
}

interface HttpReply {
  readonly status: number;
  readonly json: {
    readonly ok: boolean;
    readonly error?: string;
    readonly alert?: RelayedAlert;
    readonly deliveryId?: string;
    readonly totalRelayed?: number;
    readonly totalFailed?: number;
    readonly priorityTotal?: number;
  };
}

type Out = { readonly reply: CallerReply } | { readonly reply: HttpReply };

export const start: State = {
  totalRelayed: 0,
  totalFailed: 0,
  priorityTotal: 0,
  nextId: 1,
  history: [],
};

export function invariant(state: State): boolean {
  return (
    Number.isInteger(state.totalRelayed) &&
    Number.isInteger(state.totalFailed) &&
    Number.isInteger(state.priorityTotal) &&
    Number.isInteger(state.nextId) &&
    state.totalRelayed >= 0 &&
    state.totalRelayed <= 1000000000 &&
    state.totalFailed >= 0 &&
    state.totalFailed <= 1000000000 &&
    state.priorityTotal >= 0 &&
    state.priorityTotal <= 1000000000 &&
    state.nextId === state.totalRelayed + 1 &&
    state.history.length <= 16 &&
    state.history.length <= state.totalRelayed
  );
}

function recordFailure(state: State): State {
  const nextFailed = state.totalFailed < 1000000000 ? state.totalFailed + 1 : 1000000000;
  return {
    totalRelayed: state.totalRelayed,
    totalFailed: nextFailed,
    priorityTotal: state.priorityTotal,
    nextId: state.nextId,
    history: state.history,
  };
}

/**
 * Triage HMAC-authenticated webhooks via a locked formatter box, dispatch sanitized notifications, and serve history over MCP.
 */
export async function handle(state: State, msg: In, caps: Caps): Promise<[State, Out]> {
  if (msg.from === "caller") {
    if (msg.msg.op === "status") {
      return [
        state,
        {
          reply: {
            ok: true,
            totalRelayed: state.totalRelayed,
            totalFailed: state.totalFailed,
            priorityTotal: state.priorityTotal,
          },
        },
      ];
    }
    const rawLimit = msg.msg.limit;
    const recent =
      rawLimit !== undefined &&
      Number.isInteger(rawLimit) &&
      rawLimit >= 0 &&
      rawLimit < state.history.length
        ? state.history.slice(state.history.length - rawLimit)
        : state.history;
    return [
      state,
      {
        reply: {
          ok: true,
          totalRelayed: state.totalRelayed,
          totalFailed: state.totalFailed,
          priorityTotal: state.priorityTotal,
          alerts: recent,
        },
      },
    ];
  }

  if (msg.method === "GET" && msg.path === "/health") {
    return [
      state,
      {
        reply: {
          status: 200,
          json: {
            ok: true,
            totalRelayed: state.totalRelayed,
            totalFailed: state.totalFailed,
            priorityTotal: state.priorityTotal,
          },
        },
      },
    ];
  }

  if (msg.method !== "POST" || (msg.path !== "/webhooks" && msg.path !== "/webhook")) {
    return [state, { reply: { status: 404, json: { ok: false, error: "not_found" } } }];
  }

  if (msg.body === null || msg.body.event.length === 0 || msg.body.title.length === 0) {
    return [state, { reply: { status: 400, json: { ok: false, error: "invalid_webhook" } } }];
  }

  if (state.totalRelayed >= 1000000000) {
    return [
      state,
      { reply: { status: 503, json: { ok: false, error: "relay_capacity_reached" } } },
    ];
  }

  const webhook = msg.body;
  let priorityHits = 0;
  /**
   * @invariant i >= 0 && i <= webhook.labels.length
   * @invariant Number.isInteger(priorityHits) && priorityHits >= 0 && priorityHits <= 1000000
   */
  for (let i = 0; i < webhook.labels.length; i++) {
    const label = webhook.labels[i] ?? "";
    if (isPriorityLabel(label) && priorityHits + 1 <= 1000000) {
      priorityHits += 1;
    }
  }

  const fmtRes = await caps.ask("formatter", "formatAlert", [webhook.title, webhook.labels]);
  if ("error" in fmtRes) {
    return [
      recordFailure(state),
      { reply: { status: 502, json: { ok: false, error: `formatter:${fmtRes.error}` } } },
    ];
  }

  const redactedPayload =
    webhook.internalPayload !== undefined ? sanitizePayload(webhook.internalPayload) : "none";
  const alertId = state.nextId;
  const outbound: OutboundAlertJson = {
    id: alertId,
    event: webhook.event,
    card: fmtRes.ok,
    priorityHits,
    redactedPayload,
  };

  const notifyRes = await caps.http({
    origin: "notify",
    method: "POST",
    path: "/alerts",
    json: outbound,
    parse: "json",
  });
  if ("error" in notifyRes) {
    return [
      recordFailure(state),
      { reply: { status: 502, json: { ok: false, error: `notify:${notifyRes.error}` } } },
    ];
  }
  if (
    !Number.isInteger(notifyRes.ok.status) ||
    notifyRes.ok.status < 200 ||
    notifyRes.ok.status >= 300 ||
    !notifyRes.ok.body.accepted
  ) {
    return [
      recordFailure(state),
      { reply: { status: 502, json: { ok: false, error: "notify_rejected" } } },
    ];
  }

  const record: RelayedAlert = {
    id: alertId,
    event: webhook.event,
    card: fmtRes.ok,
    priorityHits,
    redactedPayload,
    notifyStatus: notifyRes.ok.status,
  };
  const nextRelayed = state.totalRelayed + 1;
  const nextPriority =
    state.priorityTotal + priorityHits <= 1000000000
      ? state.priorityTotal + priorityHits
      : 1000000000;
  const nextHistory = state.history.length < 16 ? [...state.history, record] : state.history;
  const nextState: State = {
    totalRelayed: nextRelayed,
    totalFailed: state.totalFailed,
    priorityTotal: nextPriority,
    nextId: nextRelayed + 1,
    history: nextHistory,
  };
  const deliveryId = notifyRes.ok.body.deliveryId;
  const jsonOut =
    deliveryId !== undefined
      ? { ok: true, alert: record, deliveryId }
      : { ok: true, alert: record };
  return [nextState, { reply: { status: 200, json: jsonOut } }];
}
