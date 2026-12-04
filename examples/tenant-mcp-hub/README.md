# `tenant-mcp-hub`: Multi-Tenant Streamable HTTP MCP Hub (`v0.19.0`)

`tenant-mcp-hub` is a cross-platform (`boxes: []`, Linux & macOS) multi-tenant AI tool-calling **Streamable HTTP MCP (`2025-03-26`)** service built on `trusted-ts` `v0.19.0` (Engine Contract v17 + Box Contract v19).

## Capabilities Showcased

- **Multi-tenant actor-pool isolation (`pools`: `tenant:*`)**: `router.ts` (`hub`) validates tenant slugs with `do .. while` character checks and dispatches `upsert_doc`, `search_docs`, and `tenant_stats` to isolated per-tenant memory regions (`tenant:<slug>`, `512 KiB` `cap`).
- **Proven crossing taint & explicit sanitizer (`TenantRawSecret`)**: `pools[0]` (`tenant`) declares `"allowLabels": ["tenant_raw"]` so `router.ts` may forward `rawSecret` into `tenant:<slug>`, while `tenant.ts` must redact every secret via `sanitizeTenantSecret` before returning a `TenantReply` across `reply` to `hub` and the MCP caller — verified end-to-end by `tts prove --sarif --cert`.
- **Engine Contract v14–v17 ergonomics**: `do .. while` loops, `Map<string, number>` tag-frequency indexing, inline `.map` / `.filter` / `.every` / `.some` / `.toSorted()` higher-order methods, and `a.with(...)`.
- **Host-edge defense in depth (`manifest.json`)**:
  - `listen[0]` (`mode: "mcp"`, `path: "/mcp"`): Streamable HTTP MCP `2025-03-26` with `Mcp-Session-Id`, loopback `Origin` DNS-rebinding defense, `allowCidrs`, `maxBodyBytes`, bounded per-IP `rateLimit` (`key: "ip", maxKeys: 1024`), and constant-time dual-secret `bearer` rotation (`MCP_HUB_TOKEN` + `MCP_HUB_PREV_TOKEN`).
  - `listen[1]` (`mode: "admin"`): `/healthz`, `/readyz`, and 21-metric Prometheus `/metrics`.

The hub records each distinct tenant in `hub_tenants`. Tenant actors persist sanitized documents in `tenant_docs` under a tenant-specific prefix. Search ranks the first 1,000 documents under that prefix in ID order.

## Verify & Run

```sh
# 1. Type-check, parallel unit test with Node 24 parity, simulate, prove, and run doctor preflight
target/release/tts check --json examples/tenant-mcp-hub/router.ts examples/tenant-mcp-hub/tenant.ts examples/tenant-mcp-hub/hub.test.ts
target/release/tts test --jobs=4 --compare-node examples/tenant-mcp-hub/hub.test.ts
target/release/tts sim --seeds=1..50 examples/tenant-mcp-hub/manifest.json
target/release/tts prove --jobs=2 --sarif=/tmp/mcp-hub.sarif --cert=/tmp/mcp-hub-cert.md examples/tenant-mcp-hub/manifest.json

MCP_HUB_TOKEN="mcp_tok_current" \
MCP_HUB_PREV_TOKEN="mcp_tok_previous" \
  target/release/tts-box doctor --json examples/tenant-mcp-hub/manifest.json

# 2. Serve Streamable HTTP MCP (127.0.0.1:8810/mcp) + Admin telemetry (127.0.0.1:8811/metrics)
MCP_HUB_TOKEN="mcp_tok_current" \
MCP_HUB_PREV_TOKEN="mcp_tok_previous" \
  target/release/tts-box serve --db=/tmp/mcp-hub.db --log-format=json examples/tenant-mcp-hub/manifest.json
```
