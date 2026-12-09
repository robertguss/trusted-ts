const MAX_COUNTER = 1_000_000_000;
const MAX_FORWARD_HEADERS = 32;

export type SecretBrand = { readonly __label?: "internal_secret" };
export type SecretToken = string & SecretBrand;

export interface BoxReq {
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body?: string;
  readonly bodyBase64?: string;
}

export interface BoxResp {
  readonly status: number;
  readonly headers: [string, string][];
  readonly body?: string;
  readonly bodyBase64?: string;
}

type BoxAns =
  | { readonly ok: BoxResp }
  | { readonly error: string; readonly code?: string; readonly text?: string };

interface Caps {
  ask(box: "web", fn: "handleHttp", args: [BoxReq]): Promise<BoxAns>;
}

export interface PolicyState {
  totalRequests: number;
  proxiedOk: number;
  blocked: number;
  boxErrors: number;
}

export type CallerCmd =
  | { readonly op: "status"; readonly auditToken?: SecretToken }
  | { readonly op: "probe"; readonly path?: string };

export type PolicyIn =
  | { readonly from: "caller"; readonly msg: CallerCmd }
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: string;
    };

export type HttpReply =
  | {
      readonly status: number;
      readonly headers?: [string, string][];
      readonly body: string;
    }
  | {
      readonly status: number;
      readonly headers?: [string, string][];
      readonly bodyBase64: string;
    }
  | {
      readonly status: number;
      readonly json: {
        readonly ok: boolean;
        readonly error?: string;
        readonly blocked?: number;
        readonly boxErrors?: number;
      };
    };

export interface CallerReply {
  readonly ok: boolean;
  readonly status?: number;
  readonly error?: string;
  readonly auditTag?: string;
  readonly totalRequests: number;
  readonly proxiedOk: number;
  readonly blocked: number;
  readonly boxErrors: number;
}

export type PolicyOut = { readonly reply: HttpReply } | { readonly reply: CallerReply };

export const start: PolicyState = {
  totalRequests: 0,
  proxiedOk: 0,
  blocked: 0,
  boxErrors: 0,
};

export function invariant(state: PolicyState): boolean {
  return (
    Number.isInteger(state.totalRequests) &&
    Number.isInteger(state.proxiedOk) &&
    Number.isInteger(state.blocked) &&
    Number.isInteger(state.boxErrors) &&
    state.totalRequests >= 0 &&
    state.totalRequests <= MAX_COUNTER &&
    state.proxiedOk >= 0 &&
    state.proxiedOk <= MAX_COUNTER &&
    state.blocked >= 0 &&
    state.blocked <= MAX_COUNTER &&
    state.boxErrors >= 0 &&
    state.boxErrors <= MAX_COUNTER
  );
}

/** @sanitizer */
export function redactAuditToken(token: SecretToken): string {
  return token.length === 0 ? "none" : `redacted:${token.length}c`;
}

export function isAllowedPath(rawPath: string): boolean {
  if (!rawPath.startsWith("/") || rawPath.includes("..") || rawPath.includes("//")) {
    return false;
  }
  return true;
}

export function isSensitiveHeader(name: string): boolean {
  return (
    name === "authorization" ||
    name === "Authorization" ||
    name === "proxy-authorization" ||
    name === "Proxy-Authorization" ||
    name === "x-internal-token" ||
    name === "X-Internal-Token" ||
    name === "x-api-key" ||
    name === "X-API-KEY"
  );
}

export function sanitizeHeaders(headers: [string, string][]): [string, string][] {
  const clean: [string, string][] = [];
  /**
   * @invariant i >= 0 && i <= headers.length
   */
  for (let i = 0; i < headers.length; i++) {
    const pair = headers[i];
    if (pair !== undefined && clean.length < MAX_FORWARD_HEADERS && !isSensitiveHeader(pair[0])) {
      clean.push(pair);
    }
  }
  return clean;
}

function incBounded(n: number): number {
  return n < MAX_COUNTER ? n + 1 : MAX_COUNTER;
}

export async function handle(
  state: PolicyState,
  msg: PolicyIn,
  caps: Caps,
): Promise<[PolicyState, PolicyOut]> {
  if (msg.from === "caller") {
    if (msg.msg.op === "probe") {
      const targetPath = msg.msg.path ?? "/";
      const ans = await caps.ask("web", "handleHttp", [
        { method: "GET", path: targetPath, headers: [] },
      ]);
      if ("error" in ans) {
        const errState: PolicyState = {
          totalRequests: incBounded(state.totalRequests),
          proxiedOk: state.proxiedOk,
          blocked: state.blocked,
          boxErrors: incBounded(state.boxErrors),
        };
        return [
          errState,
          {
            reply: {
              ok: false,
              error: ans.error,
              totalRequests: errState.totalRequests,
              proxiedOk: errState.proxiedOk,
              blocked: errState.blocked,
              boxErrors: errState.boxErrors,
            },
          },
        ];
      }
      const okState: PolicyState = {
        totalRequests: incBounded(state.totalRequests),
        proxiedOk: incBounded(state.proxiedOk),
        blocked: state.blocked,
        boxErrors: state.boxErrors,
      };
      return [
        okState,
        {
          reply: {
            ok: true,
            status: ans.ok.status,
            totalRequests: okState.totalRequests,
            proxiedOk: okState.proxiedOk,
            blocked: okState.blocked,
            boxErrors: okState.boxErrors,
          },
        },
      ];
    }
    const auditTag =
      msg.msg.auditToken !== undefined ? redactAuditToken(msg.msg.auditToken) : "none";
    return [
      state,
      {
        reply: {
          ok: true,
          auditTag,
          totalRequests: state.totalRequests,
          proxiedOk: state.proxiedOk,
          blocked: state.blocked,
          boxErrors: state.boxErrors,
        },
      },
    ];
  }

  if (!isAllowedPath(msg.path)) {
    const blockedState: PolicyState = {
      totalRequests: incBounded(state.totalRequests),
      proxiedOk: state.proxiedOk,
      blocked: incBounded(state.blocked),
      boxErrors: state.boxErrors,
    };
    return [
      blockedState,
      {
        reply: {
          status: 403,
          json: {
            ok: false,
            error: "route_denied_by_policy",
            blocked: blockedState.blocked,
          },
        },
      },
    ];
  }

  const safeHeaders = sanitizeHeaders(msg.headers);
  const isBinaryRoute = msg.path.startsWith("/binary");
  const boxReq: BoxReq = isBinaryRoute
    ? { method: msg.method, path: msg.path, headers: safeHeaders, bodyBase64: msg.body }
    : { method: msg.method, path: msg.path, headers: safeHeaders, body: msg.body };

  const ans = await caps.ask("web", "handleHttp", [boxReq]);
  if ("error" in ans) {
    const errState: PolicyState = {
      totalRequests: incBounded(state.totalRequests),
      proxiedOk: state.proxiedOk,
      blocked: state.blocked,
      boxErrors: incBounded(state.boxErrors),
    };
    return [
      errState,
      {
        reply: {
          status: 502,
          json: {
            ok: false,
            error: `box_error:${ans.error}`,
            boxErrors: errState.boxErrors,
          },
        },
      },
    ];
  }

  const okState: PolicyState = {
    totalRequests: incBounded(state.totalRequests),
    proxiedOk: incBounded(state.proxiedOk),
    blocked: state.blocked,
    boxErrors: state.boxErrors,
  };
  const resp = ans.ok;
  const status =
    Number.isInteger(resp.status) && resp.status >= 100 && resp.status <= 599 ? resp.status : 502;
  if (resp.bodyBase64 !== undefined) {
    return [
      okState,
      {
        reply: {
          status,
          headers: resp.headers,
          bodyBase64: resp.bodyBase64,
        },
      },
    ];
  }
  return [
    okState,
    {
      reply: {
        status,
        headers: resp.headers,
        body: resp.body ?? "",
      },
    },
  ];
}
