import {
  invariant,
  isDuplicateEventId,
  parseMetaTag,
  sanitizePciHint,
  summarizeLineItemsForAudit,
  type State,
  type StripeWebhookBody,
} from "./actor.ts";

export function test_interface_extends_and_rest_destructuring_summary(): boolean {
  const sample: StripeWebhookBody = {
    eventId: "evt_001",
    eventType: "payment_intent.succeeded",
    accountId: "acct_live_1",
    amountCents: 4500,
    currency: "USD",
    lineAmounts: [3000, 1000, 500, 1000],
    rawMeta: "{\"orderId\":\"ord_99\"}",
  };
  const { eventId, ...rest } = sample;
  const summary = summarizeLineItemsForAudit(rest.lineAmounts, rest.amountCents);
  const fallback = summarizeLineItemsForAudit([], 1250);
  return (
    eventId === "evt_001" &&
    summary.primaryItemCents === 3000 &&
    summary.extraItemsCents === 2500 &&
    summary.uniqueAmounts === 3 &&
    fallback.primaryItemCents === 1250 &&
    fallback.extraItemsCents === 0 &&
    fallback.uniqueAmounts === 1
  );
}

export function test_map_idempotent_deduplication_window(): boolean {
  return (
    !isDuplicateEventId("", "", "evt_1") &&
    isDuplicateEventId("evt_1", "", "evt_1") &&
    isDuplicateEventId("evt_2", "evt_1", "evt_1") &&
    isDuplicateEventId("evt_2", "evt_1", "evt_2") &&
    !isDuplicateEventId("evt_2", "evt_1", "evt_3") &&
    !isDuplicateEventId("evt_2", "evt_1", "")
  );
}

export function test_metadata_json_parse_try_catch_and_pci_sanitizer(): boolean {
  const orderTag = parseMetaTag("{\"orderId\":\"o-1\"}");
  const objTag = parseMetaTag("{\"note\":true}");
  const badTag = parseMetaTag("{broken-json");
  const emptyTag = parseMetaTag(undefined);
  const masked = sanitizePciHint("4242-xxxx-xxxx-4242");
  const maskedEmpty = sanitizePciHint("");
  return (
    orderTag === "meta:order" &&
    objTag === "meta:obj" &&
    badTag === "meta:invalid_json" &&
    emptyTag === "meta:none" &&
    masked === "pci:masked:19c" &&
    maskedEmpty === "pci:masked:0c"
  );
}

export function test_state_invariant_accepts_valid_and_rejects_negative(): boolean {
  const s0: State = {
    settledCents: 0,
    refundedCents: 0,
    processedCount: 0,
    duplicateCount: 0,
    failedCount: 0,
    auditTurns: 0,
    lastEventId: "",
    prevEventId: "",
  };
  const valid: State = {
    settledCents: 2500,
    refundedCents: 500,
    processedCount: 2,
    duplicateCount: 1,
    failedCount: 0,
    auditTurns: 3,
    lastEventId: "evt_2",
    prevEventId: "evt_1",
  };
  const invalidNeg: State = {
    ...valid,
    settledCents: -1,
  };
  return invariant(s0) && invariant(valid) && !invariant(invalidNeg);
}
