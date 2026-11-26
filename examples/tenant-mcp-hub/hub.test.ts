import {
  computeLoadBand,
  countDistinctTenants,
  invariant as hubInvariant,
  isValidTenantSlug,
  type HubState,
} from "./router.ts";
import {
  computeRetentionTier,
  extractDocTags,
  handle as tenantHandle,
  invariant as tenantInvariant,
  normalizeTagToken,
  sanitizeTenantSecret,
  type TenantState,
} from "./tenant.ts";

function emptyTenantState(): TenantState {
  return {
    latestDoc: null,
    previousDoc: null,
    totalIndexed: 0,
    nextDocId: 1,
  };
}

function emptyHubState(): HubState {
  return {
    totalCalls: 0,
    routedCalls: 0,
    rejectedCalls: 0,
    lastTenant: "",
    prevTenant: "",
  };
}

export function test_do_while_bands_and_slug_validation(): boolean {
  const validSlugs = ["acme", "beta-2", "org99"];
  const invalidSlugs = ["", "bad/slash", "bad:colon", "bad space"];
  return (
    validSlugs.every((s: string): boolean => isValidTenantSlug(s)) &&
    invalidSlugs.every((s: string): boolean => !isValidTenantSlug(s)) &&
    computeLoadBand(0) === 1 &&
    computeLoadBand(15) === 2 &&
    computeRetentionTier(0) === 1 &&
    computeRetentionTier(12) === 2 &&
    normalizeTagToken("  AI_Safety ") === "ai_safety"
  );
}

export function test_tenant_isolation_sanitizer_and_map_tag_index(): boolean {
  const [acme1, out1] = tenantHandle(emptyTenantState(), {
    from: "peer",
    peer: "hub",
    msg: {
      op: "upsert_doc",
      tenantId: "acme",
      title: "Runbook Alpha",
      tags: ["Security", "Infra"],
      rawSecret: "sk_live_super_secret_acme",
    },
  });
  const [acme2, out2] = tenantHandle(acme1, {
    from: "peer",
    peer: "hub",
    msg: {
      op: "upsert_doc",
      tenantId: "acme",
      title: "Incident Playbook",
      tags: ["infra", "infra"],
    },
  });
  const [_acme3, searchRes] = tenantHandle(acme2, {
    from: "peer",
    peer: "hub",
    msg: {
      op: "search_docs",
      tenantId: "acme",
      queryTag: "SECURITY",
    },
  });
  const [beta1, betaOut] = tenantHandle(emptyTenantState(), {
    from: "peer",
    peer: "hub",
    msg: {
      op: "search_docs",
      tenantId: "beta",
      queryTag: "security",
    },
  });
  const dedup = extractDocTags(["Ops", "ops"]);
  const matches = searchRes.reply.matches ?? [];
  const betaMatches = betaOut.reply.matches ?? [];
  return (
    tenantInvariant(acme1) &&
    tenantInvariant(acme2) &&
    tenantInvariant(beta1) &&
    out1.reply.latestDoc !== undefined &&
    out1.reply.latestDoc.redactedSecret === "redacted:acme:25c" &&
    out1.reply.uniqueTags === 2 &&
    out2.reply.uniqueTags === 1 &&
    dedup.uniqueTags === 1 &&
    matches.length === 1 &&
    matches[0]?.title === "Runbook Alpha" &&
    matches[0]?.redactedSecret === "redacted:acme:25c" &&
    betaMatches.length === 0
  );
}

export function test_tenant_registry_dedup_and_hub_invariant(): boolean {
  const validHub: HubState = {
    totalCalls: 5,
    routedCalls: 4,
    rejectedCalls: 1,
    lastTenant: "alpha",
    prevTenant: "zeta",
  };
  const brokenHub: HubState = {
    totalCalls: 1,
    routedCalls: 2,
    rejectedCalls: 0,
    lastTenant: "alpha",
    prevTenant: "",
  };
  return (
    countDistinctTenants("", "") === 0 &&
    countDistinctTenants("alpha", "alpha") === 1 &&
    countDistinctTenants("alpha", "zeta") === 2 &&
    sanitizeTenantSecret("", "alpha") === "redacted:alpha:0c" &&
    hubInvariant(emptyHubState()) &&
    hubInvariant(validHub) &&
    !hubInvariant(brokenHub)
  );
}

export function test_empty_title_rejected_without_mutating_tenant_state(): boolean {
  const [after, out] = tenantHandle(emptyTenantState(), {
    from: "peer",
    peer: "hub",
    msg: {
      op: "upsert_doc",
      tenantId: "acme",
      title: "   ",
      tags: ["ops"],
    },
  });
  return (
    !out.reply.ok &&
    out.reply.error === "empty_title" &&
    after.totalIndexed === 0 &&
    tenantInvariant(after)
  );
}
