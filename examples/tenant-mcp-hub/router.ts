import {
  type TenantCmd,
  type TenantRawSecret,
  type TenantReply,
} from "./tenant.ts";

const MAX_CALLS = 1_000_000_000;

type PeerAns =
  | { readonly ok: TenantReply }
  | { readonly error: string };

interface Caps {
  kv(req: { store: "hub_tenants"; op: "putIfAbsent"; key: string; value: string }): Promise<
    { ok: { inserted: boolean; current: string } } | { error: string }
  >;
  peer(to: string, msg: TenantCmd): Promise<PeerAns>;
}

export type HubToolCall =
  | {
      readonly op: "upsert_doc";
      readonly tenant: string;
      readonly title: string;
      readonly tags: string[];
      readonly rawSecret?: TenantRawSecret;
    }
  | {
      readonly op: "search_docs";
      readonly tenant: string;
      readonly queryTag: string;
    }
  | {
      readonly op: "tenant_stats";
      readonly tenant: string;
    }
  | {
      readonly op: "hub_status";
    };

export interface CallerIn {
  readonly from: "caller";
  readonly msg: HubToolCall;
}

export interface HubState {
  totalCalls: number;
  routedCalls: number;
  rejectedCalls: number;
  distinctTenants: number;
}

export interface HubReply {
  readonly ok: boolean;
  readonly error?: string;
  readonly totalCalls: number;
  readonly routedCalls: number;
  readonly rejectedCalls: number;
  readonly activeTenantCount: number;
  readonly loadBand: number;
  readonly tenantResult?: TenantReply;
}

export const start: HubState = {
  totalCalls: 0,
  routedCalls: 0,
  rejectedCalls: 0,
  distinctTenants: 0,
};

export function invariant(state: HubState): boolean {
  return (
    Number.isInteger(state.totalCalls) &&
    Number.isInteger(state.routedCalls) &&
    Number.isInteger(state.rejectedCalls) &&
    state.totalCalls >= 0 &&
    state.totalCalls <= MAX_CALLS &&
    state.routedCalls >= 0 &&
    state.routedCalls <= state.totalCalls &&
    state.rejectedCalls >= 0 &&
    state.rejectedCalls <= state.totalCalls &&
    Number.isInteger(state.distinctTenants) &&
    state.distinctTenants >= 0 &&
    state.distinctTenants <= MAX_CALLS
  );
}

export function isValidTenantSlug(slug: string): boolean {
  if (slug.length === 0 || slug.length > 32) {
    return false;
  }
  return !slug.includes(":") && !slug.includes("/") && !slug.includes(" ");
}

export function computeLoadBand(routedCalls: number): number {
  let band = 0;
  do {
    band += 1;
  } while (band < 2 && routedCalls >= 10);
  return band;
}

function bump(n: number): number {
  return n < MAX_CALLS ? n + 1 : MAX_CALLS;
}

/**
 * Route Streamable HTTP MCP tool calls across isolated per-tenant pool actors (`tenant:<slug>`).
 */
export async function handle(
  state: HubState,
  envelope: CallerIn,
  caps: Caps,
): Promise<[HubState, { readonly reply: HubReply }]> {
  const cmd = envelope.msg;
  const nextTotal = bump(state.totalCalls);

  if (cmd.op === "hub_status") {
    const statusState: HubState = {
      totalCalls: nextTotal,
      routedCalls: state.routedCalls,
      rejectedCalls: state.rejectedCalls,
      distinctTenants: state.distinctTenants,
    };
    return [
      statusState,
      {
        reply: {
          ok: true,
          totalCalls: statusState.totalCalls,
          routedCalls: statusState.routedCalls,
          rejectedCalls: statusState.rejectedCalls,
          activeTenantCount: state.distinctTenants,
          loadBand: computeLoadBand(statusState.routedCalls),
        },
      },
    ];
  }

  if (!isValidTenantSlug(cmd.tenant)) {
    const nextRejected =
      state.rejectedCalls < nextTotal ? bump(state.rejectedCalls) : state.rejectedCalls;
    const rejState: HubState = {
      totalCalls: nextTotal,
      routedCalls: state.routedCalls,
      rejectedCalls: nextRejected,
      distinctTenants: state.distinctTenants,
    };
    return [
      rejState,
      {
        reply: {
          ok: false,
          error: "invalid_tenant_slug",
          totalCalls: rejState.totalCalls,
          routedCalls: rejState.routedCalls,
          rejectedCalls: rejState.rejectedCalls,
          activeTenantCount: state.distinctTenants,
          loadBand: computeLoadBand(rejState.routedCalls),
        },
      },
    ];
  }

  const peerCmd: TenantCmd =
    cmd.op === "upsert_doc"
      ? cmd.rawSecret !== undefined
        ? {
            op: "upsert_doc",
            tenantId: cmd.tenant,
            title: cmd.title,
            tags: cmd.tags,
            rawSecret: cmd.rawSecret,
          }
        : {
            op: "upsert_doc",
            tenantId: cmd.tenant,
            title: cmd.title,
            tags: cmd.tags,
          }
      : cmd.op === "search_docs"
        ? {
            op: "search_docs",
            tenantId: cmd.tenant,
            queryTag: cmd.queryTag,
          }
        : {
            op: "tenant_stats",
            tenantId: cmd.tenant,
          };

  const target = `tenant:${cmd.tenant}`;
  const ans = await caps.peer(target, peerCmd);
  if ("error" in ans) {
    const nextRejected =
      state.rejectedCalls < nextTotal ? bump(state.rejectedCalls) : state.rejectedCalls;
    const errState: HubState = {
      totalCalls: nextTotal,
      routedCalls: state.routedCalls,
      rejectedCalls: nextRejected,
      distinctTenants: state.distinctTenants,
    };
    return [
      errState,
      {
        reply: {
          ok: false,
          error: `tenant_peer:${ans.error}`,
          totalCalls: errState.totalCalls,
          routedCalls: errState.routedCalls,
          rejectedCalls: errState.rejectedCalls,
          activeTenantCount: state.distinctTenants,
          loadBand: computeLoadBand(errState.routedCalls),
        },
      },
    ];
  }

  const nextRouted = state.routedCalls < nextTotal ? bump(state.routedCalls) : state.routedCalls;
  const registry = await caps.kv({ store: "hub_tenants", op: "putIfAbsent", key: cmd.tenant, value: "1" });
  const okState: HubState = {
    totalCalls: nextTotal,
    routedCalls: nextRouted,
    rejectedCalls: state.rejectedCalls,
    distinctTenants: "ok" in registry && registry.ok.inserted ? bump(state.distinctTenants) : state.distinctTenants,
  };
  if ("error" in registry) {
    return [okState, { reply: {
      ok: false, error: registry.error, totalCalls: okState.totalCalls,
      routedCalls: okState.routedCalls, rejectedCalls: okState.rejectedCalls,
      activeTenantCount: okState.distinctTenants, loadBand: computeLoadBand(okState.routedCalls),
    } }];
  }
  return [
    okState,
    {
      reply: {
        ok: ans.ok.ok,
        totalCalls: okState.totalCalls,
        routedCalls: okState.routedCalls,
        rejectedCalls: okState.rejectedCalls,
        activeTenantCount: okState.distinctTenants,
        loadBand: computeLoadBand(okState.routedCalls),
        tenantResult: ans.ok,
      },
    },
  ];
}
