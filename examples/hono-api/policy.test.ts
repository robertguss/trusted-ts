import {
  invariant,
  isAllowedPath,
  isSensitiveHeader,
  redactAuditToken,
  sanitizeHeaders,
  type PolicyState,
  type SecretToken,
} from "./policy.ts";

export function test_path_allowlist_blocks_traversal_and_unknown_prefixes(): boolean {
  return (
    isAllowedPath("/health") &&
    isAllowedPath("/api/items?limit=5") &&
    isAllowedPath("/binary/echo") &&
    !isAllowedPath("/admin/secret") &&
    !isAllowedPath("/api/../etc/passwd") &&
    !isAllowedPath("/api//double") &&
    !isAllowedPath("relative/path")
  );
}

export function test_header_sanitization_strips_sensitive_credentials(): boolean {
  const cleaned = sanitizeHeaders([
    ["content-type", "application/json"],
    ["Authorization", "Bearer top-secret"],
    ["X-Internal-Token", "internal-only"],
    ["x-request-trace", "abc123"],
  ]);
  return (
    cleaned.length === 2 &&
    cleaned[0]?.[0] === "content-type" &&
    cleaned[1]?.[0] === "x-request-trace" &&
    isSensitiveHeader("authorization") &&
    isSensitiveHeader("X-API-KEY") &&
    !isSensitiveHeader("accept")
  );
}

export function test_redact_audit_token_and_invariant_bounds(): boolean {
  const emptyTok: SecretToken = JSON.parse("\"\"");
  const realTok: SecretToken = JSON.parse("\"secret-token-value\"");
  const initial: PolicyState = {
    totalRequests: 0,
    proxiedOk: 0,
    blocked: 0,
    boxErrors: 0,
  };
  const good: PolicyState = {
    totalRequests: 10,
    proxiedOk: 8,
    blocked: 1,
    boxErrors: 1,
  };
  const bad: PolicyState = {
    totalRequests: -1,
    proxiedOk: 0,
    blocked: 0,
    boxErrors: 0,
  };
  return (
    redactAuditToken(emptyTok) === "none" &&
    redactAuditToken(realTok) === "redacted:18c" &&
    invariant(initial) &&
    invariant(good) &&
    !invariant(bad)
  );
}
