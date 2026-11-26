const MAX_REQUESTS = 1_000_000_000;
const MAX_CODE_POINT = 0x10_ffff;

export interface GatewayPayload {
  readonly resource: string;
  readonly weight?: number;
  readonly payloadBytes?: number;
}

interface BackendRespBody {
  readonly ok: boolean;
  readonly upstreamNode: string;
  readonly echoedTraceparent?: string;
}

type BackendHttpAns =
  | {
      readonly ok: {
        readonly status: number;
        readonly headers: [string, string][];
        readonly body: BackendRespBody;
      };
    }
  | { readonly error: string };

interface BackendPutReq {
  readonly origin: "backend";
  readonly method: "PUT";
  readonly path: "/v1/dispatch";
  readonly json: {
    readonly resource: string;
    readonly weight: number;
  };
  readonly parse: "json";
}

interface Caps {
  http(req: BackendPutReq): Promise<BackendHttpAns>;
}

export interface GatewayState {
  totalRequests: number;
  upstreamOk: number;
  upstreamErrors: number;
  circuitFastFails: number;
  lastSizeBucket: number;
}

export interface ListenIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: GatewayPayload | null;
}

export interface GatewayOut {
  readonly reply: {
    readonly status: number;
    readonly json: {
      readonly ok: boolean;
      readonly error?: string;
      readonly firstCodePoint?: number;
      readonly sizeBucket: number;
      readonly normalizedWeight?: number;
      readonly upstreamNode?: string;
      readonly echoedTraceparent?: string;
      readonly totalRequests: number;
      readonly upstreamOk: number;
      readonly upstreamErrors: number;
      readonly circuitFastFails: number;
    };
  };
}

export const start: GatewayState = {
  totalRequests: 0,
  upstreamOk: 0,
  upstreamErrors: 0,
  circuitFastFails: 0,
  lastSizeBucket: 0,
};

export function invariant(state: GatewayState): boolean {
  return (
    Number.isInteger(state.totalRequests) &&
    Number.isInteger(state.upstreamOk) &&
    Number.isInteger(state.upstreamErrors) &&
    Number.isInteger(state.circuitFastFails) &&
    Number.isInteger(state.lastSizeBucket) &&
    state.totalRequests >= 0 &&
    state.totalRequests <= MAX_REQUESTS &&
    state.upstreamOk >= 0 &&
    state.upstreamOk <= MAX_REQUESTS &&
    state.upstreamErrors >= 0 &&
    state.upstreamErrors <= MAX_REQUESTS &&
    state.circuitFastFails >= 0 &&
    state.circuitFastFails <= MAX_REQUESTS &&
    state.lastSizeBucket >= 0 &&
    state.lastSizeBucket <= 32
  );
}

export function normalizeWeight(raw: number | undefined): {
  readonly ok: boolean;
  readonly weight: number;
} {
  if (raw === undefined) {
    return { ok: true, weight: 1 };
  }
  if (Object.is(raw, -0) || Object.is(raw, Number.NaN)) {
    return { ok: false, weight: 0 };
  }
  if (!Number.isInteger(raw) || raw < 0 || raw > 10_000) {
    return { ok: false, weight: 0 };
  }
  return { ok: true, weight: raw };
}

export function computePayloadBucket(bytesEstimate: number | undefined): number {
  if (bytesEstimate === undefined || !Number.isInteger(bytesEstimate) || bytesEstimate <= 0) {
    return 0;
  }
  const capped = bytesEstimate <= 0x7fff_ffff ? bytesEstimate : 0x7fff_ffff;
  return 32 - Math.clz32(capped);
}

export function inspectResourceCodePoint(resource: string): {
  readonly valid: boolean;
  readonly astral: boolean;
  readonly codePoint: number;
} {
  if (resource.length === 0 || resource.length > 48 || resource.includes("/")) {
    return { valid: false, astral: false, codePoint: 0 };
  }
  const cp = resource.codePointAt(0) ?? 0;
  return {
    valid: cp >= 0x21 && cp <= MAX_CODE_POINT,
    astral: cp > 0xffff,
    codePoint: cp,
  };
}

export function renderIconGlyph(iconCodePoint: number | undefined): string {
  if (
    iconCodePoint !== undefined &&
    Number.isInteger(iconCodePoint) &&
    iconCodePoint >= 0x21 &&
    iconCodePoint <= MAX_CODE_POINT
  ) {
    return String.fromCodePoint(iconCodePoint);
  }
  return String.fromCodePoint(0x1f680);
}

function incBounded(cur: number): number {
  return cur < MAX_REQUESTS ? cur + 1 : MAX_REQUESTS;
}

/**
 * Terminate mTLS/HSTS/CORS edge requests, propagate W3C traceparent + X-Request-Id, and broker resilient mTLS backend calls.
 */
export async function handle(
  state: GatewayState,
  msg: ListenIn,
  caps: Caps,
): Promise<[GatewayState, GatewayOut]> {
  if (msg.method === "GET" && msg.path === "/gateway/status") {
    const st: GatewayState = {
      totalRequests: incBounded(state.totalRequests),
      upstreamOk: state.upstreamOk,
      upstreamErrors: state.upstreamErrors,
      circuitFastFails: state.circuitFastFails,
      lastSizeBucket: state.lastSizeBucket,
    };
    return [
      st,
      {
        reply: {
          status: 200,
          json: {
            ok: true,
            sizeBucket: st.lastSizeBucket,
            totalRequests: st.totalRequests,
            upstreamOk: st.upstreamOk,
            upstreamErrors: st.upstreamErrors,
            circuitFastFails: st.circuitFastFails,
          },
        },
      },
    ];
  }

  if (
    (msg.method !== "POST" && msg.method !== "PUT") ||
    msg.path !== "/v1/gateway/dispatch" ||
    msg.body === null ||
    msg.body.resource.length === 0
  ) {
    const badRouteState: GatewayState = {
      totalRequests: incBounded(state.totalRequests),
      upstreamOk: state.upstreamOk,
      upstreamErrors: state.upstreamErrors,
      circuitFastFails: state.circuitFastFails,
      lastSizeBucket: state.lastSizeBucket,
    };
    return [
      badRouteState,
      {
        reply: {
          status: 400,
          json: {
            ok: false,
            error: "invalid_gateway_request",
            sizeBucket: badRouteState.lastSizeBucket,
            totalRequests: badRouteState.totalRequests,
            upstreamOk: badRouteState.upstreamOk,
            upstreamErrors: badRouteState.upstreamErrors,
            circuitFastFails: badRouteState.circuitFastFails,
          },
        },
      },
    ];
  }

  const rawW = msg.body.weight ?? 1;
  if (Object.is(rawW, -0) || !Number.isInteger(rawW) || rawW < 0 || rawW > 10_000) {
    const rejectState: GatewayState = {
      totalRequests: incBounded(state.totalRequests),
      upstreamOk: state.upstreamOk,
      upstreamErrors: state.upstreamErrors,
      circuitFastFails: state.circuitFastFails,
      lastSizeBucket: state.lastSizeBucket,
    };
    return [
      rejectState,
      {
        reply: {
          status: 422,
          json: {
            ok: false,
            error: "invalid_weight",
            sizeBucket: rejectState.lastSizeBucket,
            totalRequests: rejectState.totalRequests,
            upstreamOk: rejectState.upstreamOk,
            upstreamErrors: rejectState.upstreamErrors,
            circuitFastFails: rejectState.circuitFastFails,
          },
        },
      },
    ];
  }

  const upstream = await caps.http({
    origin: "backend",
    method: "PUT",
    path: "/v1/dispatch",
    json: {
      resource: msg.body.resource,
      weight: rawW,
    },
    parse: "json",
  });

  if ("error" in upstream) {
    const errState: GatewayState = {
      totalRequests: incBounded(state.totalRequests),
      upstreamOk: state.upstreamOk,
      upstreamErrors: incBounded(state.upstreamErrors),
      circuitFastFails:
        upstream.error === "circuit_open"
          ? incBounded(state.circuitFastFails)
          : state.circuitFastFails,
      lastSizeBucket: state.lastSizeBucket,
    };
    const status = upstream.error === "circuit_open" ? 503 : 502;
    return [
      errState,
      {
        reply: {
          status,
          json: {
            ok: false,
            error: upstream.error,
            sizeBucket: errState.lastSizeBucket,
            totalRequests: errState.totalRequests,
            upstreamOk: errState.upstreamOk,
            upstreamErrors: errState.upstreamErrors,
            circuitFastFails: errState.circuitFastFails,
          },
        },
      },
    ];
  }

  if (
    !Number.isInteger(upstream.ok.status) ||
    upstream.ok.status < 200 ||
    upstream.ok.status >= 300 ||
    !upstream.ok.body.ok
  ) {
    const badUpstreamState: GatewayState = {
      totalRequests: incBounded(state.totalRequests),
      upstreamOk: state.upstreamOk,
      upstreamErrors: incBounded(state.upstreamErrors),
      circuitFastFails: state.circuitFastFails,
      lastSizeBucket: state.lastSizeBucket,
    };
    return [
      badUpstreamState,
      {
        reply: {
          status: 502,
          json: {
            ok: false,
            error: "backend_status_error",
            sizeBucket: badUpstreamState.lastSizeBucket,
            totalRequests: badUpstreamState.totalRequests,
            upstreamOk: badUpstreamState.upstreamOk,
            upstreamErrors: badUpstreamState.upstreamErrors,
            circuitFastFails: badUpstreamState.circuitFastFails,
          },
        },
      },
    ];
  }

  const firstCp = msg.body.resource.codePointAt(0) ?? 0;
  const bucket = computePayloadBucket(msg.body.payloadBytes);
  const okState: GatewayState = {
    totalRequests: incBounded(state.totalRequests),
    upstreamOk: incBounded(state.upstreamOk),
    upstreamErrors: state.upstreamErrors,
    circuitFastFails: state.circuitFastFails,
    lastSizeBucket: bucket,
  };
  const echoed = upstream.ok.body.echoedTraceparent ?? "none";
  return [
    okState,
    {
      reply: {
        status: 200,
        json: {
          ok: true,
          firstCodePoint: firstCp,
          sizeBucket: bucket,
          normalizedWeight: rawW,
          upstreamNode: upstream.ok.body.upstreamNode,
          echoedTraceparent: echoed,
          totalRequests: okState.totalRequests,
          upstreamOk: okState.upstreamOk,
          upstreamErrors: okState.upstreamErrors,
          circuitFastFails: okState.circuitFastFails,
        },
      },
    },
  ];
}
