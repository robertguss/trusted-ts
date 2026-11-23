# `ops-desk`: End-to-End `v0.7.0` Dogfood App

`ops-desk` is a zero-trust, durable incident & task triage service built entirely on `trusted-ts` `v0.7.0`. It exposes the same actors over **stdio MCP** (`tts-box mcp`) and **inbound HTTP/1.1** (`listen`), backed by on-demand per-project pool actors (`board:<slug>`), deterministic host `timer` SLA reminders, SQLite WAL durability (`--db`), offline time-travel `replay`, transactional `invariant()`, phantom `__label` crossing taint redaction, `tts sim`, and Z3 formal verification (`tts prove`).

## Architecture

- [`lib/triage.ts`](lib/triage.ts) — Shared types (`InternalNote = string & { readonly __label?: "internal" }`, `BoardCmd`, `BoardReply`) and pure domain helpers (`redactInternalNote`, `clampSeverity`, `slaMsForSeverity`, `canTransition`, `isValidSlug`, `extractField`).
- [`board.ts`](board.ts) — On-demand pool actor (`board:<slug>`). Maintains bounded tickets (`<= 12`) and an inductive accounting invariant (`open + inProgress + done === totalCreated === tickets.length`, `nextId === totalCreated + 1`), redacting `InternalNote` via `redactInternalNote` before any ticket leaves the actor.
- [`desk.ts`](desk.ts) — Front-door static actor serving both `caller`/MCP tool calls and HTTP/1.1 `listen` (`127.0.0.1:8787`), routing ticket commands via `{ peer: { to: "board:<slug>", ... } }` and SLA delays via `{ timer: { afterMs, tag } }`.
- [`manifest.json`](manifest.json) — Least-privilege capability manifest granting `desk` only `peers: ["board:*"]` and `timer: true`, granting `board` `allowLabels: ["internal"]`, and zero filesystem/env/outbound network access.

## Running & Verifying

```sh
# 1. Type-check and compile
target/release/tts check examples/ops-desk/desk.ts examples/ops-desk/board.ts

# 2. Type-directed adversarial simulation (100 seeds)
target/release/tts sim --seeds=1..100 examples/ops-desk/manifest.json

# 3. Push-button Z3 formal proof + crossing taint audit + Markdown certificate
target/release/tts prove --cert=/tmp/ops-desk-cert.md examples/ops-desk/manifest.json

# 4. Run as a durable stdio MCP server + HTTP/1.1 listener (127.0.0.1:8787)
target/release/tts-box mcp --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# 5. Or run with the line protocol + HTTP/1.1 listener (keep stdin open on v0.7.0)
target/release/tts-box host --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# 6. Offline deterministic state replay from the SQLite WAL
target/release/tts-box replay examples/ops-desk/manifest.json /tmp/ops-desk.db
target/release/tts-box replay examples/ops-desk/manifest.json /tmp/ops-desk.db --to-seq=2
```

### HTTP/1.1 endpoints (when `host` or `mcp` is running)

```sh
curl http://127.0.0.1:8787/health
curl -X POST http://127.0.0.1:8787/projects/api/tasks \
  --data-binary $'title=Fix OOM in worker\nseverity=1'
curl http://127.0.0.1:8787/projects/api/tasks
```

## Empirical `v0.7.0` Daily-Use Friction Log (Inputs to `v0.8.0`)

Building and running `ops-desk` end-to-end on `v0.7.0` surfaced eight concrete daily-driver blockers:

1. **`tsc --strict` vs. refused `in` operator catch-22 on host envelopes**: Host `peer`/`box`/`http`/`timer` unions share `from` and differ by `ok` vs. `error`. `tsc` rejects `msg.error !== undefined` (`TS2339`), while `tts` refuses `"error" in msg`, forcing `asPeerEnvelope` / `asTimerEnvelope` widening helpers in every actor.
2. **No `JSON.parse` / `JSON.stringify` (or parsed `json` on `listen`)**: `POST /projects/api/tasks` cannot parse a JSON HTTP body in strict TS without calling a Node box, forcing a manual `key=value\n` parser (`extractField`).
3. **Missing everyday pure stdlib & syntax**: No `split`, `trim`, `toLowerCase`, `toUpperCase`, `replace`, `includes`, `Array.join`, `Math.*`, `Number.isInteger`, `parseInt`, `Object.keys`, `for (let i = 0; ...)`, `++`/`--`, `?.`, spread (`{ ...a }`, `[...a]`), `interface`, or `readonly`.
4. **No daemon / HTTP-only mode (`stdin` EOF exits immediately)**: `tts-box host examples/ops-desk/manifest.json < /dev/null` exits `0` immediately even with `listen` bound (`src/bin/tts-box/host.rs`), preventing `systemd` / container deployment without holding `stdin` open.
5. **HTTP/1.1 `listen` gaps**: `Transfer-Encoding: chunked` returns `400 Bad Request`, request/response sizes share `--line` (default 64 KiB), and `Connection: close` is always forced.
6. **MCP `tools/list` schema & metadata gaps**: Discriminated-union `CallerCmd` produces top-level `{"anyOf":[...]}` without `"type":"object"` (which strict MCP clients reject), and tools have no `description` strings.
7. **`tts prove` helper taint precision & non-portable cert paths**: Routing a tainted value through a helper returning `[State, Out]` (`routeToBoard`) triggered false-positive `state.peer`/`reply` taint violations because `meta.rs` only inspects direct `return` literals inside `handle`; `--cert` also wrote an unnormalized absolute path containing `/./` for imported modules.
8. **Manual multi-channel continuation state & float-counter boilerplate**: Serving both MCP and HTTP required a manual `pending[]` table in `State` (no CPS `async/await`), and `tts prove` caught real float-counter boundary bugs (`999999999.5 + 1`, `0.5 - 1`) that would be much clearer to guard with `Number.isInteger`.
