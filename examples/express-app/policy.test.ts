import {
  invariant,
  isAllowedPath,
  isSensitiveHeader,
  redactAuditToken,
  sanitizeHeaders,
  type PolicyState,
  type SecretToken,
} from "./policy.ts";

export function test_express_path_allowlist_blocks_traversal(): boolean {
  return (
    isAllowedPath("/health") &&
    isAllowedPath("/articles/render") &&
    isAllowedPath("/binary/download") &&
    !isAllowedPath("/internal/debug") &&
    !isAllowedPath("/articles/../../etc/shadow") &&
    !isAllowedPath("/articles//bad")
  );
}

export function test_express_header_sanitization_strips_secrets(): boolean {
  const cleaned = sanitizeHeaders([
    ["accept", "text/html"],
    ["Authorization", "Bearer secret"],
    ["X-Session-Secret", "do-not-forward"],
    ["x-client", "browser"],
  ]);
  return (
    cleaned.length === 2 &&
    cleaned[0]?.[0] === "accept" &&
    cleaned[1]?.[0] === "x-client" &&
    isSensitiveHeader("x-session-secret") &&
    !isSensitiveHeader("content-type")
  );
}

export function test_express_audit_token_and_invariant(): boolean {
  const tok: SecretToken = JSON.parse("\"audit-99\"");
  const initial: PolicyState = {
    totalRequests: 0,
    proxiedOk: 0,
    blocked: 0,
    boxErrors: 0,
  };
  const good: PolicyState = {
    totalRequests: 5,
    proxiedOk: 4,
    blocked: 1,
    boxErrors: 0,
  };
  const bad: PolicyState = {
    totalRequests: 1,
    proxiedOk: 0,
    blocked: -2,
    boxErrors: 0,
  };
  return (
    redactAuditToken(tok) === "redacted:8c" &&
    invariant(initial) &&
    invariant(good) &&
    !invariant(bad)
  );
}
