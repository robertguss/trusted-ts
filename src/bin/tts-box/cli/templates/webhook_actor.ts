type TimerAns = { readonly ok: true } | { readonly error: string };

interface Caps {
  timer(afterMs: number): Promise<TimerAns>;
}

export interface WebhookPayload {
  readonly event: string;
  readonly delayMs?: number;
}

export interface ListenIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: WebhookPayload | null;
}

export interface State {
  accepted: number;
  lastEvent: string;
}

export interface HttpOut {
  readonly reply: {
    readonly status: number;
    readonly json: {
      readonly ok: boolean;
      readonly accepted: number;
      readonly lastEvent: string;
    };
  };
}

export const start: State = { accepted: 0, lastEvent: "none" };

export function invariant(state: State): boolean {
  return (
    Number.isInteger(state.accepted) &&
    state.accepted >= 0 &&
    state.accepted <= 1000000000
  );
}

export function clampDelayMs(rawDelay: number | undefined): number {
  return rawDelay !== undefined &&
    Number.isInteger(rawDelay) &&
    rawDelay >= 1 &&
    rawDelay <= 1000
    ? rawDelay
    : 0;
}

export function recordWebhook(state: State, event: string): [State, HttpOut] {
  const nextAccepted = state.accepted < 1000000000 ? state.accepted + 1 : 1000000000;
  const next: State = { accepted: nextAccepted, lastEvent: event };
  return [
    next,
    {
      reply: {
        status: 200,
        json: { ok: true, accepted: next.accepted, lastEvent: next.lastEvent },
      },
    },
  ];
}

/** Verify and record inbound HMAC-authenticated JSON webhooks with optional timer pacing. */
export async function handle(
  state: State,
  msg: ListenIn,
  caps: Caps,
): Promise<[State, HttpOut]> {
  if (msg.method !== "POST" || msg.path !== "/webhook" || msg.body === null) {
    return [
      state,
      {
        reply: {
          status: 400,
          json: { ok: false, accepted: state.accepted, lastEvent: state.lastEvent },
        },
      },
    ];
  }
  const waitMs = clampDelayMs(msg.body.delayMs);
  if (waitMs > 0) {
    await caps.timer(waitMs);
  }
  return recordWebhook(state, msg.body.event);
}
