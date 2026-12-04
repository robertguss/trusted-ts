import {
  computeLoadBand,
  invariant as hubInvariant,
  isValidTenantSlug,
  type HubState,
} from "./router.ts";
import {
  computeRetentionTier,
  extractDocTags,
  searchStoredDocs,
  invariant as tenantInvariant,
  normalizeTagToken,
  sanitizeTenantSecret,
  type TenantState,
} from "./tenant.ts";

function emptyTenantState(): TenantState {
  return {
    totalIndexed: 0,
    nextDocId: 1,
  };
}

function emptyHubState(): HubState {
  return {
    totalCalls: 0,
    routedCalls: 0,
    rejectedCalls: 0,
    distinctTenants: 0,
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

export function test_parse_rank_and_skip_bad_records(): boolean {
  const matches = searchStoredDocs([
    ["acme:1", '{"docId":1,"title":"Runbook","primaryTag":"security","secondaryTag":"","redactedSecret":"redacted:acme:25c"}'],
    ["acme:2", "bad json"],
    ["acme:3", '{"docId":3,"title":"Playbook","primaryTag":"infra","secondaryTag":"security","redactedSecret":"redacted:acme:none"}'],
    ["acme:4", '{"docId":4,"title":"Other","primaryTag":"ops","secondaryTag":"","redactedSecret":"redacted:acme:none"}'],
  ], " SECURITY ");
  return matches.length === 2
    && matches[0]?.title === "Runbook" && matches[1]?.score === 5
    && extractDocTags(["Ops", "ops"]).uniqueTags === 1;
}

export function test_tenant_registry_dedup_and_hub_invariant(): boolean {
  const validHub: HubState = {
    totalCalls: 5,
    routedCalls: 4,
    rejectedCalls: 1,
    distinctTenants: 4,
  };
  const brokenHub: HubState = {
    totalCalls: 1,
    routedCalls: 2,
    rejectedCalls: 0,
    distinctTenants: 1,
  };
  return (
    sanitizeTenantSecret("", "alpha") === "redacted:alpha:0c" &&
    hubInvariant(emptyHubState()) &&
    hubInvariant(validHub) &&
    !hubInvariant(brokenHub)
  );
}

export function test_tenant_counter_invariant(): boolean {
  return tenantInvariant(emptyTenantState()) && !tenantInvariant({ totalIndexed: 3, nextDocId: 2 });
}
