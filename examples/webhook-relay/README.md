# `webhook-relay`: End-to-End `v0.9.0` Dogfood App

`webhook-relay` is a zero-trust, durable webhook triage & outbound notification gateway built on `trusted-ts` `v0.9.0` (Engine Contract v8 + Box Contract v11). It exercises **every** capability across strict verification and locked host boundaries together:

- **Zero-opcode `async/await` CPS workflow (`export async function handle`)** orchestrating multi-step box formatting and outbound HTTP dispatch with frame-isolated suspension and transactional `invariant(state)` rollback.
- **Z3 Floyd-Hoare loop induction (`/** @invariant ... */`)** proving priority-label counting inductively without `--unwind` unrolling bloat, paired with phantom `__label` crossing taint declassification (`sanitizePayload`).
- **Offline supply-chain lockfile audit (`tts-box audit --offline`) & zero-network `file:formatter-1.0.0.tgz` box install (`tts-box install`)** running `adapter.mjs` under Landlock and seccomp-BPF with the resource mode selected by `tts-box host`.
- **Host-edge authentication**:
  - `listen[0]` (`mode: "http"`, `parse: "json"`): constant-time `hmac-sha256` verification over raw request bytes (`WEBHOOK_SECRET`) with `stripHeader: true` before JSON parsing or `tts` delivery.
  - `listen[1]` (`mode: "mcp"`, `path: "/mcp"`): constant-time `bearer` authentication (`MCP_TOKEN`) over **Streamable HTTP MCP (`2025-03-26`)** with persistent HTTP/1.1 `keep-alive` and `Mcp-Session-Id` lifecycle.
  - `http[0]` (`notify`): host-brokered `POST /alerts` (`parse: "json"`) with edge-injected `Authorization: Bearer <NOTIFY_TOKEN>` secret header never exposed to `tts` or any box.
- **Write-before-effect SQLite WAL durability (`--db`), offline `tts-box wal status` / `tts-box wal compact`, and deterministic `tts-box replay`**.

## Architecture

- [`boxes/formatter/package/`](boxes/formatter/package/) & [`boxes/formatter/box/`](boxes/formatter/box/) — Self-contained pure alert-card formatter (`formatter-1.0.0.tgz`), `package-lock.json` v3 (`sha512-` integrity), and `adapter.mjs` (`formatAlert(title, labels)`).
- [`lib/types.ts`](lib/types.ts) — Phantom brand `InternalPayload = string & { readonly __label?: "internal" }`, crossing schemas, and pure `sanitizePayload` / `isPriorityLabel` helpers.
- [`relay.ts`](relay.ts) — Main async workflow actor (`export async function handle` + `export function invariant`), verifying webhook payloads, formatting alert cards in the `formatter` box, counting priority labels under `/** @invariant ... */`, dispatching sanitized alerts to `notify`, and serving status/history over Streamable HTTP MCP.
- [`manifest.json`](manifest.json) — Least-privilege Box Contract v11 manifest configuring `relay`, locked `formatter` stamp, `notify` edge-secret origin, HMAC-authenticated `webhook` listener (`127.0.0.1:8788`), and Bearer-authenticated Streamable HTTP `mcp` listener (`127.0.0.1:8789/mcp`).

## Running & Verifying

```sh
# 1. Audit and install the self-contained formatter box (zero network)
target/release/tts-box audit --offline examples/webhook-relay/boxes/formatter/box
target/release/tts-box install \
  examples/webhook-relay/boxes/formatter/box \
  examples/webhook-relay/boxes/formatter/installed

# 2. Type-check, adversarially simulate (100 seeds), and prove in Z3 + emit certificate
target/release/tts check examples/webhook-relay/relay.ts
target/release/tts sim --seeds=1..100 examples/webhook-relay/manifest.json
target/release/tts prove --cert=/tmp/relay-cert.md examples/webhook-relay/manifest.json

# 3. Serve durable HMAC webhook listener + Streamable HTTP MCP 2025-03-26 server
WEBHOOK_SECRET="dev-webhook-secret" \
MCP_TOKEN="dev-mcp-token" \
NOTIFY_TOKEN="dev-notify-token" \
target/release/tts-box serve --db=/tmp/relay.db examples/webhook-relay/manifest.json

# 4. Inspect, compact, and replay the SQLite WAL offline
target/release/tts-box wal status /tmp/relay.db
WEBHOOK_SECRET="x" MCP_TOKEN="x" NOTIFY_TOKEN="x" \
  target/release/tts-box wal compact examples/webhook-relay/manifest.json /tmp/relay.db
WEBHOOK_SECRET="x" MCP_TOKEN="x" NOTIFY_TOKEN="x" \
  target/release/tts-box replay examples/webhook-relay/manifest.json /tmp/relay.db
```
