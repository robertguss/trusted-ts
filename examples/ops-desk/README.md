# `ops-desk`: End-to-End `v0.8.0` Dogfood App

`ops-desk` is a zero-trust, durable incident & task triage service built entirely on `trusted-ts` `v0.8.0`. It exposes the same actors over **HTTP/1.1 daemon mode** (`tts-box serve` with `parse: "json"` and `Transfer-Encoding: chunked`) and **stdio MCP** (`tts-box mcp` `2025-03-26`), backed by on-demand per-project pool actors (`board:<slug>`), deterministic host `timer` SLA reminders, SQLite WAL durability (`--db`), offline time-travel `replay`, transactional `invariant()`, phantom `__label` crossing taint redaction, `tts sim`, and Z3 formal verification (`tts prove`).

## Architecture

- [`lib/triage.ts`](lib/triage.ts) — Shared types (`InternalNote = string & { readonly __label?: "internal" }`, `CreateTaskBody`, `BoardCmd`, `BoardReply`) and pure domain helpers (`redactInternalNote`, `clampSeverity`, `slaMsForSeverity`, `canTransition`, `isValidSlug`).
- [`board.ts`](board.ts) — On-demand pool actor (`board:<slug>`). Maintains bounded tickets (`<= 12`) and an inductive accounting invariant (`open + inProgress + done === totalCreated === tickets.length`, `nextId === totalCreated + 1`), redacting `InternalNote` via `redactInternalNote` before any ticket leaves the actor.
- [`desk.ts`](desk.ts) — Front-door static actor serving both `caller`/MCP tool calls and JSON-parsed HTTP/1.1 `listen` (`127.0.0.1:8787`), routing ticket commands via `routeToBoard(...)` (`{ peer: { to: "board:<slug>", ... } }`) and SLA delays via `{ timer: { afterMs, tag } }`.
- [`manifest.json`](manifest.json) — Least-privilege capability manifest granting `desk` only `peers: ["board:*"]` and `timer: true`, setting `"parse": "json"` on `listen[0]` (`http`), granting `board` `allowLabels: ["internal"]`, and zero filesystem/env/outbound network access.

## Running & Verifying

```sh
# 1. Type-check and compile
target/release/tts check examples/ops-desk/desk.ts examples/ops-desk/board.ts

# 2. Type-directed adversarial simulation (100 seeds)
target/release/tts sim --seeds=1..100 examples/ops-desk/manifest.json

# 3. Push-button Z3 formal proof + crossing taint audit + Markdown certificate
target/release/tts prove --cert=/tmp/ops-desk-cert.md examples/ops-desk/manifest.json

# 4. Run as a standalone HTTP/1.1 daemon (survives /dev/null stdin; drains cleanly on SIGTERM)
target/release/tts-box serve --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# 5. Or run as a durable stdio MCP server + HTTP/1.1 listener (127.0.0.1:8787)
target/release/tts-box mcp --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# 6. Offline deterministic state replay from the SQLite WAL
target/release/tts-box replay examples/ops-desk/manifest.json /tmp/ops-desk.db
target/release/tts-box replay examples/ops-desk/manifest.json /tmp/ops-desk.db --to-seq=2
```

### HTTP/1.1 JSON endpoints (when `serve` or `mcp` is running)

```sh
curl http://127.0.0.1:8787/health
curl -X POST http://127.0.0.1:8787/projects/api/tasks \
  -H 'Content-Type: application/json' \
  -d '{"title":"Fix OOM in worker","severity":1}'
curl http://127.0.0.1:8787/projects/api/tasks
```
