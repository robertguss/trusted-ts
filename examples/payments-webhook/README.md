# `payments-webhook`: Durable Idempotent Payment Webhook Reference Service (`v0.19.0`)

`payments-webhook` is a cross-platform (`boxes: []`, Linux & macOS) Stripe-style payment webhook processor built on `trusted-ts` `v0.19.0` (Engine Contract v17 + Box Contract v19).

## Capabilities Showcased

- **Async `try` / `catch` / `finally` across `await caps.http(...)`** (`actor.ts`): settles payment & refund events via idempotent `PUT /v1/settlements`, classifies upstream `"circuit_open"` (`503`) vs `5xx`/network errors (`502`) inside `catch`, and updates `auditTurns` across `await` inside `finally`.
- **Engine Contract v15–v17 ergonomics**: `interface StripeWebhookBody extends BaseStripeEvent`, object & array rest destructuring (`{ eventId, eventType, ...details }`, `[headAmount = fallback, ...extraAmounts]`), `a.with(...)`, `Object.hasOwn`, and `JSON.parse` error recovery.
- **Phantom `__label` PCI taint isolation (`PciCardHint`)**: `sanitizePciHint` redacts raw card hints before outbound `ledger` HTTP calls or HTTP responses, proven by `tts prove --sarif --cert`.
- **Host-edge defense in depth (`manifest.json`)**:
  - `listen[0]` (`stripe`): `allowCidrs`, `maxBodyBytes: 65536`, bounded per-IP `rateLimit` (`key: "ip", maxKeys: 1024`), and constant-time dual-secret `hmac-sha256` (`STRIPE_WEBHOOK_SECRET` + `STRIPE_WEBHOOK_PREV_SECRET`, `stripHeader: true`).
  - `http[0]` (`ledger`): edge-injected `Authorization: Bearer <LEDGER_API_TOKEN>`, HTTP/1.1 `keepAlive` pooling, idempotent `retry` (`maxAttempts: 3`), and `circuitBreaker` (`failureThreshold: 2, resetTimeoutMs: 500`).
  - `--db` SQLite WAL durability with online `limits.compactEvery: 10` auto-compaction and read-only `"admin"` `/healthz`, `/readyz`, and 21-metric `/metrics`.

The webhook checks `idempotency` before making a ledger request. A successful settlement stores its receipt against the event ID for 24 hours. With `--db`, the marker survives restarts.

## Verify & Run

```sh
# 1. Type-check, parallel unit test (with Node 24 parity), simulate, prove, and run doctor preflight
target/release/tts check --json examples/payments-webhook/actor.ts examples/payments-webhook/actor.test.ts
target/release/tts test --jobs=4 --compare-node examples/payments-webhook/actor.test.ts
target/release/tts sim --seeds=1..50 examples/payments-webhook/manifest.json
target/release/tts prove --jobs=2 --sarif=/tmp/payments.sarif --cert=/tmp/payments-cert.md examples/payments-webhook/manifest.json

STRIPE_WEBHOOK_SECRET="whsec_current" \
STRIPE_WEBHOOK_PREV_SECRET="whsec_previous" \
LEDGER_API_TOKEN="ledger_tok_live" \
  target/release/tts-box doctor --json examples/payments-webhook/manifest.json

# 2. Run durable daemon with structured JSON logs and online WAL auto-compaction
STRIPE_WEBHOOK_SECRET="whsec_current" \
STRIPE_WEBHOOK_PREV_SECRET="whsec_previous" \
LEDGER_API_TOKEN="ledger_tok_live" \
  target/release/tts-box serve --db=/tmp/payments.db --log-format=json examples/payments-webhook/manifest.json

# 3. Verify WAL integrity + snapshots and replay deterministic state offline
STRIPE_WEBHOOK_SECRET="x" STRIPE_WEBHOOK_PREV_SECRET="x" LEDGER_API_TOKEN="x" \
  target/release/tts-box wal verify --json examples/payments-webhook/manifest.json /tmp/payments.db
STRIPE_WEBHOOK_SECRET="x" STRIPE_WEBHOOK_PREV_SECRET="x" LEDGER_API_TOKEN="x" \
  target/release/tts-box replay examples/payments-webhook/manifest.json /tmp/payments.db
```
