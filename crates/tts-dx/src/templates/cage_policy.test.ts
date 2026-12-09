import {
  invariant,
  isAllowedPath,
  isSensitiveHeader,
  redactAuditToken,
  sanitizeHeaders,
  type PolicyState,
  type SecretToken,
} from "./policy.ts";

export function test_initial_invariant(): boolean {
  const initial: PolicyState = {
    totalRequests: 0,
    proxiedOk: 0,
    blocked: 0,
    boxErrors: 0,
  };
  const bad: PolicyState = {
    totalRequests: -1,
    proxiedOk: 0,
    blocked: 0,
    boxErrors: 0,
  };
  return invariant(initial) && !invariant(bad);
}

export function test_path_guard_blocks_traversal(): boolean {
  return (
    isAllowedPath("/") &&
    isAllowedPath("/api/items") &&
    !isAllowedPath("/../etc/passwd") &&
    !isAllowedPath("//evil") &&
    !isAllowedPath("relative")
  );
}

export function test_header_sanitizer_strips_credentials(): boolean {
  const out = sanitizeHeaders([
    ["Authorization", "Bearer top-secret"],
    ["x-api-key", "secret"],
    ["x-request-id", "req-1"],
  ]);
  return (
    out.length === 1 &&
    out[0] !== undefined &&
    out[0][0] === "x-request-id" &&
    isSensitiveHeader("authorization")
  );
}

export function test_audit_token_redaction(): boolean {
  const emptyTok: SecretToken = JSON.parse("\"\"");
  const realTok: SecretToken = JSON.parse("\"token123\"");
  return redactAuditToken(realTok) === "redacted:8c" && redactAuditToken(emptyTok) === "none";
}
