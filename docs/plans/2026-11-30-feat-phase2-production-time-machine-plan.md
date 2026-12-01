---
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
title: "feat: Phase 2 — Production Time Machine, Hash-Chained WAL, Z3-Proved Migrate, and Studio UI"
type: feat
date: 2026-11-30
---

# Phase 2: Production Time Machine, Hash-Chained WAL, Z3-Proved `migrate`, and Studio UI

## Goal Capsule

- **Objective:** Turn `trusted-ts`'s deterministic VM + SQLite WAL into a Production Time Machine that no V8/Node/Deno/Docker runtime can replicate: tamper-evident hash-chained WALs, sub-second offline counterfactual replay (`tts-box shadow`), automated history bisection (`tts-box bisect`), one-command 1 ms incident test synthesis (`tts-box repro`), Z3-proved atomic state migrations (`export function migrate(old: PrevState): State`), and a zero-dependency embedded Time-Travel Debugger UI (`tts-box studio`).
- **Means:** Extend `wal_turns`/`wal_snapshots`/`wal_meta` with compaction-safe per-process SHA-256 hash chains and tail-truncation anchors (`tts-kernel::crypto::sha256_hex`) (KTD1); add zero-opcode Engine Contract v22 `export function migrate(old: PrevState): State` (plus optional `prevInvariant`) proved by Z3 (`tts prove`) and Lean 4 Theorem 6 and applied atomically on snapshot restore (`host/recovery.rs`) (KTD2, KTD3); build `shadow`, `bisect`, and `repro` inside non-core `crates/tts-dx` using in-process `Runtime::headless` for zero-socket `< 500 ms` 10k-turn replay (KTD4); and add companion crate `crates/tts-studio` outside `[population].core` serving an air-gapped single-file loopback UI with counterfactual "Fork from seq #N" execution (KTD5).
- **Authority:** `contract/contract.md` (currently v21) and `contract/boxes.md` (currently v25) win over any other document (`CLAUDE.md`). Master roadmap: `docs/plans/2026-11-30-goat-roadmap.md`. Workspace lints, architecture rules (`.config/architecture.toml`), and structural lints (`.deslop-please.allow`) are mandatory.
- **Execution profile:** Two PRs after owner approval of Engine Contract v22 + Box Contract v26:
  - **PR 2.1 (U1–U6):** Contract v22/v26 diffs, hash-chained WAL + `wal verify` + `@tsmodel` `durability.ts`, Engine v22 `migrate` + Z3 proof + Lean 4 Theorem 6 + atomic recovery migration, and `tts-box shadow`/`bisect`/`repro` in `crates/tts-dx`.
  - **PR 2.2 (U7–U9):** Companion crate `crates/tts-studio` (`tts-box studio <manifest> <db>`), packaging/installer/doctor integration, loopback JSON API + embedded UI, and full cross-platform E2E tests.
- **Stop conditions:** Stop before editing `contract/contract.md` or `contract/boxes.md` until the owner approves the Engine v22 and Box v26 contract diffs; stop if VM opcode count increases above `41`, if any `sorryAx` enters `lean/`, if workspace line coverage drops below `90%`, or if any companion crate (`tts-dx`, `tts-studio`) leaks into `[population].core`.
- **Ownership:** Implementer secures owner approval for Engine v22 + Box v26, branches from `main` after Phase 1 PR #106 merges, executes PR 2.1 with full verification gates, then executes PR 2.2.

---

## Product Contract

### Summary

Phase 2 ships Pillar A of `docs/plans/2026-11-30-goat-roadmap.md` — turning deterministic execution and SQLite WAL persistence into daily Day-2 production superpowers:

1. **Tamper-evident hash-chained WAL (`wal.rs`, `wal_verify.rs`):** Every turn is cryptographically chained per process using `tts_kernel::crypto::sha256_hex`, anchored across snapshots/compactions and guarded against tail truncation via `wal_meta`.
2. **Z3-proved durable state migrations (`migrate`):** Actors can declare `export function migrate(old: PrevState): State` (and optional `export function prevInvariant(old: PrevState): boolean`). `tts prove` discharges crash-freedom and invariant preservation across all valid `PrevState` values, and `tts-box` executes `migrate` atomically on snapshot restore when `State` schemas evolve.
3. **Counterfactual Time Machine (`shadow`, `bisect`, `repro` in `crates/tts-dx`):** Replay 10,000 real production WAL turns through candidate code offline in `< 500 ms` with zero live I/O, binary-search WAL history for the exact turn introducing a bug, and emit a `< 35`-line `repro_seq_<n>.test.ts` runnable in `~1 ms` via `tts test`.
4. **Time-Travel Debugger UI (`tts-box studio` in `crates/tts-studio`):** Zero-dependency loopback web UI for sequence scrubbing, JSON state diffs, capability waterfalls, `__label` crossing inspection, and live offline "Fork from seq #N" counterfactual experiments.

### Problem Frame

After Phase 1 (v0.26.0 + PR #106), `trusted-ts` already records every actor turn, envelope, outbound effect, and periodic state snapshot into SQLite WAL (`src/bin/tts-box/wal.rs`), and verifies replay determinism via `tts-box wal verify`. Four concrete Day-2 gaps remain:

1. **Silent WAL tampering / tail truncation:** `wal_turns` stores raw SQLite rows with no cryptographic chain. An attacker or corrupted backup that deletes trailing rows, drops a workflow turn, or edits an `effect_json` payload while adjusting a snapshot passes SQLite `PRAGMA integrity_check`.
2. **Durable-actor schema-evolution cliff:** `src/bin/tts-box/host/recovery.rs:140-182` passes stored snapshot `state_json` verbatim to `op: "spawn"`. Upgrading an actor's `State` schema (adding a required field or tightening `invariant(state)`) breaks crash recovery with `invariant_violated` or mismatched runtime shapes, with no formally verified upgrade path.
3. **No counterfactual replay or incident synthesis:** `src/bin/tts-box/replay.rs` only dumps final actor states at `--to-seq`. Engineers cannot diff candidate code against a production backup DB offline, binary-search which turn corrupted state, or synthesize a 1 ms regression test from a production incident.
4. **No visual flight recorder:** Inspecting multi-actor async workflows, state transitions, and `__label` crossing boundaries across hundreds of WAL turns requires manual SQLite queries.

### Key Decisions

- **Per-process SHA-256 hash chain with snapshot compaction anchors and `wal_meta` tip heads (KTD1):** Online/offline compaction (`wal.rs:520-560`) prunes turns `seq <= watermark(p)` per process (`watermark(p) < min_pending_seq(p)`), which is always a contiguous prefix per process but non-contiguous globally across processes. A per-process chain anchored at `wal_snapshots.turn_hash` and terminated by `wal_meta['chain_head:<process>']` survives both online and offline compaction while catching mid-chain deletion, mutation, reordering, snapshot forgery, AND tail truncation. Legacy pre-v26 DBs remain readable (`chain: "legacy"`).
- **Zero new VM opcodes for `migrate` (KTD2):** `Program` in `crates/tts-kernel/src/bytecode.rs` adds only `pub migrate: Option<u32>`, `pub prev_invariant: Option<u32>`, `pub state_type: Option<MessageType>`, and `pub prev_state_type: Option<MessageType>` (0 new opcodes; VM stays at 41 opcodes; all 143 Verus proofs and 18 Kani harnesses remain valid). `Runtime::spawn` gains an explicit optional `"migrate": true` boolean (`contract/contract.md` never guesses).
- **Universal vs guarded Z3 migration theorem (KTD3):** When `migrate` is exported, `tts prove` proves two new obligations: `migrate_no_panic` and `migrate_preserves_invariant`. If `export function prevInvariant(old: PrevState): boolean` is present, Z3 proves `forall old: PrevState. prevInvariant(old) => invariant(migrate(old))`; otherwise Z3 proves the stronger `forall old: PrevState. invariant(migrate(old))`. Falsified obligations produce a concrete VM-confirmed counterexample (`spawn` with `"migrate": true`).
- **In-process `Runtime::headless` for `shadow`, `bisect`, `repro`, and `studio` (KTD4):** Because `crates/tts-dx` and `crates/tts-studio` depend directly on `tts-engine`, running `Runtime::headless` in-process avoids child-process IPC overhead, guarantees zero network/box side effects, and achieves `< 500 ms` replay across 10,000 turns while adding **0 core token-lines**.
- **Zero-dependency embedded `crates/tts-studio` companion crate (KTD5):** `crates/tts-studio` sits outside `[population].core` with a one-way dependency rule, binds strictly to `127.0.0.1` by default, opens SQLite strictly read-only (`SQLITE_OPEN_READ_ONLY`), and embeds a single air-gapped HTML/CSS/JS asset via `include_str!` with zero npm/bundler dependencies.

### Requirements

**Hash-Chained Tamper-Evident WAL *(Box Contract v26)***
- R1. `wal_turns` adds `prev_hash TEXT NOT NULL DEFAULT ''` and `row_hash TEXT NOT NULL DEFAULT ''`; `wal_snapshots` adds `turn_hash TEXT NOT NULL DEFAULT ''` and `schema_hash TEXT NOT NULL DEFAULT ''`. `WalStore::open` upgrades legacy v25 tables cleanly via `ALTER TABLE` without losing existing data.
- R2. Every `WalStore::record_turn` computes `row_hash = sha256_hex(...)` over a strictly injective, length-prefixed canonical encoding of `(prev_hash, seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json)` using `tts_kernel::crypto::sha256_hex`, and atomically commits both the `wal_turns` row and `wal_meta['chain_head:<process>']` + `wal_meta['last_seq']` in a single SQLite transaction.
- R3. `save_snapshot`, `prune_online`, and `compact_wal` persist the process's exact `turn_hash` on `wal_snapshots` and maintain `wal_meta['chain_anchor:<process>']` whenever prefix turns are pruned so hash-chain continuity is preserved across arbitrary online/offline compactions.
- R4. `tts-box wal verify [--json]` verifies the full per-process hash chain from genesis or compaction anchor through `chain_head:<process>`, verifies snapshot `turn_hash` bindings, reports `"chain": "verified" | "legacy" | "broken"`, and exits `1` on any mutated column, deleted turn, reordered turn, forged snapshot, or truncated tail.

**Z3-Proved `export function migrate` & Atomic Recovery *(Engine Contract v22 + Box Contract v26)***
- R5. Strict TypeScript actors may optionally export synchronous 1-argument `export function migrate(old: PrevState): State` (and optionally `export function prevInvariant(old: PrevState): boolean`). Both follow strict language rules (`allow.rs`), reject `async`/capabilities/`Caps`, and require explicit parameter/return type annotations valid under §2.8 (`MessageType` / `ShapeSchema`).
- R6. `tts run` line protocol `op: "spawn"` accepts optional `"migrate": true`. When set: the engine requires `program.migrate`, validates the supplied `"state"` JSON against `PrevState` (`bad_state` on mismatch), executes `migrate(old)` in a metered fresh region (`migrate_failed` / `no_memory` on error), enforces `invariant(newState)` (`invariant_violated` on failure), and spawns the process with `newState`. `contract/node-driver.mjs` implements exact parity.
- R7. `tts prove` adds two obligations whenever `migrate` is present: `migrate_no_panic` and `migrate_preserves_invariant` (using `prevInvariant` as precondition if exported, else universal over `PrevState`), confirms any Z3 counterexample in the real VM, emits SARIF rule `TTS006`, includes migration obligations in Markdown certificates (`cert.rs`), and bumps the proof cache format to `tts-prove-cache-v11`.
- R8. `lean/TtsProofs/Verify.lean` adds Theorem 6 (`migrate_preserves_invariant_sound`) with zero `sorryAx` under `AxiomAudit.lean`.
- R9. On startup recovery (`src/bin/tts-box/host/recovery.rs`), `tts-box` compares each restored snapshot's `schema_hash` against the compiled actor's canonical `state_schema_hash`. When drifted (or legacy empty failing `State` validation) and the actor exports `migrate`, `tts-box` spawns with `"migrate": true`, immediately snapshots the migrated state, and atomically persists the migrated snapshot (with updated `schema_hash`) to SQLite before replaying post-snapshot turns or opening listeners. When drifted and no `migrate` is exported (or `migrate` fails), `tts-box` fails closed with exit `2` and an actionable error.
- R10. `specs/durability.ts` (`@tsmodel`) models hash-chain verification across compaction and atomic snapshot migration on schema upgrade, passing `./specs/node_modules/.bin/tsmodel check` with planted-bug failure controls.

**Counterfactual Time Machine CLI (`shadow`, `bisect`, `repro`) *(Box Contract v26, `crates/tts-dx`)***
- R11. Cross-platform `tts-box shadow [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--fail-on-diff] [--json] <candidate-manifest> <prod.db>` replays recorded WAL turns offline through the candidate manifest using in-process `Runtime::headless` with zero sockets/boxes/secrets, applies `migrate` automatically when snapshots lag, handles mid-workflow async effect divergences without crashing, and reports behavioral diffs (reply/status/effect changes, new/fixed errors, new/fixed invariant violations) plus fuel/memory deltas. Exits `0` cleanly (or `1` when `--fail-on-diff` sees any behavioral diff or new error), `2` on usage/input errors.
- R12. Cross-platform `tts-box bisect [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--json] (<predicate>) <manifest> <prod.db>` supports declarative predicates (`--invariant-fail`, `--effect=<kind>`, `--status=<op><code|code>`, `--state-path=<dot.path><op><json-literal>`), binary-searches snapshots + turns in O(log N) (with non-monotonic fallback notice), and reports the first culprit `seq`, actor, pre/post state, triggering envelope, and `tts-box repro --seq=<n>` command.
- R13. Cross-platform `tts-box repro --seq=<n> [--workflow] [--out=<file.test.ts>] <manifest> <prod.db>` reconstructs the exact pre-state at `seq - 1` and emits a deterministic, strict-TS-compliant `< 35`-line test file runnable via `tts test` in `~1 ms`.

**Time-Travel Debugger UI (`tts-box studio`) *(Box Contract v26, `crates/tts-studio`)***
- R14. Companion crate `crates/tts-studio` (binary `tts-studio`) lives outside `[population].core` in `.config/architecture.toml` with one-way dependency rules (`tts-studio -> tts-kernel, tts-engine, tts-prove, tts`), embeds `TTS_COMMIT`, is checked by `tts-box doctor [--json]` (optional when absent, loud failure on commit mismatch), and is packaged by `scripts/package-release.sh`, `scripts/install.sh`, and `packaging/homebrew/trusted-ts.rb`.
- R15. Cross-platform `tts-box studio [--listen=<addr:port>] [--allow-remote] <manifest> <db>` delegates to sibling `tts-studio`, binds strictly to loopback (`127.0.0.1:4319` default, refuses non-loopback without `--allow-remote`), opens `<db>` read-only, serves an embedded zero-dependency HTML/CSS/JS Studio UI at `/`, and exposes JSON endpoints `/api/meta`, `/api/turns`, `/api/state`, `POST /api/fork` (offline counterfactual message/answer injection from any `seq`), and `/api/repro`.

### Acceptance Examples

- **Tamper detection:** Mutating 1 byte of `effect_json` OR deleting the last row of `wal_turns` in a compacted production DB causes `tts-box wal verify --json <manifest> <db>` to exit `1` with `"chain":"broken"` and the exact tampered `process`/`seq`.
- **Planted migration bug:** Writing `export function migrate(old: PrevState): State { return { balance: old.balance - 10, version: 2 }; }` where `invariant(s)` requires `s.balance >= 0` causes `tts prove` to exit `1` (`FALSIFIED` on `migrate_preserves_invariant`) with a concrete `old` counterexample (`balance: 0`) confirmed by the VM (`invariant_violated`), while fixing `migrate` turns `tts prove` `VERIFIED`.
- **Atomic recovery migration:** Starting `tts-box host --db=<v1.db> <v2-manifest.json>` migrates v1 snapshots via `migrate`, persists v2 snapshots with updated `schema_hash`, serves requests seamlessly, and survives a subsequent `SIGKILL` restart without re-running `migrate`.
- **Shadow replay speed & hermeticity:** `tts-box shadow <v2-manifest> <10k-turns.db>` replays 10,000 recorded turns offline in `< 500 ms` with zero network sockets opened and accurately reports every reply diff and new invariant failure.
- **Incident reproducer:** `tts-box bisect --state-path=balance<0 <manifest> <db>` pinpoints seq `#42`; `tts-box repro --seq=42 --out=/tmp/repro_42.test.ts <manifest> <db>` emits a `< 35`-line test file that passes `tts check` and executes in `tts test`.
- **Studio counterfactual fork:** `POST /api/fork` with `{ "process": "webhook", "seq": 5, "msg": { ... } }` returns exact pre/post state, structural diff, and invariant result while leaving `<db>` byte-for-byte untouched.

---

## Implementation Plan

### Workspace & TCB Budget Strategy

```
Audited Core ([population].core):
  crates/tts-kernel   (+~6 token-lines: Program.migrate/prev_invariant/state_type/prev_state_type, 0 new opcodes)
  crates/tts-engine   (+~160 token-lines: migrate/prevInvariant compilation, schema hash, spawn migrate:true)
  crates/tts-prove    (+~180 token-lines: migrate_no_panic + migrate_preserves_invariant, VM confirm, TTS006, cache v11)
  src/bin/tts-box     (+~180 token-lines: hash-chained WAL + wal verify chain + atomic recovery migration + sibling dispatch)
  Total core delta:   ~+525 token-lines (ratcheted explicitly in .config/architecture.toml with Purchase: trailer)

Non-Core Companions (0 core token-lines):
  crates/tts-dx       (+wal_read.rs, shadow.rs, bisect.rs, repro.rs; adds rusqlite dep already in Cargo.lock)
  crates/tts-studio   (new crate: server.rs, api.rs, fork.rs, ui/index.html; std::net + rusqlite + tts-engine/tts-prove)
```

---

### PR 2.1 — Contract v22/v26, Hash-Chained WAL, Z3-Proved `migrate`, and Time Machine CLI (`U1–U6`)

#### U1 — Contract v22 & Box Contract v26 + Reference Driver Parity *(Contract Approval Gate)*
- **Files:**
  - `contract/contract.md`: Bump `v21 -> v22`; document `export function migrate(old: PrevState): State` and optional `export function prevInvariant(old: PrevState): boolean` (§2.4, §2.8, §4, §10.2), `op: "spawn"` `"migrate": true` and error codes (`no_migrate`, `bad_state`, `migrate_failed`), and `tts prove` migration obligations + SARIF `TTS006`.
  - `contract/boxes.md`: Bump `v25 -> v26`; document hash-chained WAL schema (`prev_hash`, `row_hash`, `turn_hash`, `schema_hash`, `chain_head:<p>`, `chain_anchor:<p>`), `wal verify` `"chain"` field, atomic recovery migration, and cross-platform CLI commands `tts-box shadow`, `tts-box bisect`, `tts-box repro`, `tts-box studio`.
  - `contract/fits.mjs`, `contract/fits.test.mjs`, `contract/node-driver.mjs`: Allow `migrate`/`prevInvariant` exports and implement `spawn` `"migrate": true` parity in `node-driver.mjs`.
- **Verification:** `npm test`, `node contract/smoke/run.mjs`, `node contract/compare.mjs corpus`.

#### U2 — Hash-Chained Tamper-Evident WAL & Compaction-Safe Verification
- **Files:**
  - `src/bin/tts-box/wal.rs`:
    - Add `prev_hash`, `row_hash` to `wal_turns` and `turn_hash`, `schema_hash` to `wal_snapshots`; run idempotent `ALTER TABLE` migration in `WalStore::open` for pre-v26 DBs.
    - Add pure injective `compute_turn_hash(prev_hash, seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json) -> String` backed by `tts_kernel::crypto::sha256_hex` and `GENESIS_HASH` (`"0".repeat(64)`).
    - Track `next_seq: u64` and `last_hash: HashMap<String, String>` on `WalStore`; wrap `record_turn` in a single SQLite transaction inserting the turn + updating `wal_meta['chain_head:<process>']` and `wal_meta['last_seq']`.
    - Update `save_snapshot` to record `turn_hash` and `schema_hash`; update `prune_online` and `compact_wal` to write `wal_meta['chain_anchor:<process>'] = "<snap_seq>:<turn_hash>"` when pruning prefix turns.
    - Export `verify_hash_chains(conn, path)` returning `ChainVerdict { status: "verified" | "legacy" | "broken", errors: Vec<String> }`.
  - `src/bin/tts-box/cli/wal_verify.rs`: Call `verify_hash_chains`, include `"chain": ...` in JSON and human output, fail with exit `1` on `"broken"`.
  - `src/bin/tts-box/replay.rs`: Pass `turn_hash` and `schema_hash` through offline `compact_wal` and preserve `chain_anchor:<process>`.
  - `specs/durability.ts` & `specs/tsmodel.lock`: Add `hashChainPreservesIntegrity` rule/property and verify planted-bug failure.
- **Verification:** Unit + integration tests covering: (a) fresh DB chain verified, (b) legacy v25 DB upgrades cleanly, (c) chain verified after online + offline compaction, (d) planted 1-byte `effect_json` mutation fails, (e) deleted mid-chain row fails, (f) deleted tail row fails (`chain_head` mismatch), (g) forged snapshot `turn_hash` fails, (h) `./specs/node_modules/.bin/tsmodel check` passes.

#### U3 — Engine v22 `migrate` + Z3 Formal Proof + Lean 4 Theorem 6
- **Files:**
  - `crates/tts-kernel/src/bytecode.rs`: Add `pub migrate: Option<u32>`, `pub prev_invariant: Option<u32>`, `pub state_type: Option<MessageType>`, `pub prev_state_type: Option<MessageType>` to `Program`; validate `migrate` and `prev_invariant` indices & `params == 1` in `verify_stack_safety()`. **Zero new opcodes.**
  - `crates/tts-engine/src/compiler/` (`parse.rs`, `check/allow.rs`, `check/message.rs`, `meta.rs`, `emit/mod.rs`):
    - Recognize optional `export function migrate(old: PrevState): State` and `export function prevInvariant(old: PrevState): boolean` (refuse `async`, `Caps`, wrong arity, missing type annotations, or `prevInvariant` without `migrate`).
    - Extract `prev_state_type` + `state_type` (`MessageType`) into `Program` and `prev_state_schema: Option<ShapeSchema>` + canonical `state_schema_hash: String` (`tts_kernel::crypto::sha256_hex`) into `ProgramMeta`.
  - `crates/tts-engine/src/runtime/` (`protocol.rs`, `server.rs`):
    - Parse optional `"migrate": boolean` on `spawn` request (`Field::Is(bool)`).
    - In `Runtime::spawn`: when `migrate == true`, check `program.migrate` (`no_migrate`), require `"state"` (`bad_request`), validate `"state"` against `prev_state_type` (`bad_state`), run `migrate(old)` in a metered fresh region (`migrate_failed` / `no_memory`), copy result as new `start` image, and run `invariant` check as usual (`invariant_violated`).
  - `crates/tts-prove/src/` (`symexec.rs`, `cache.rs`, `sarif.rs`, `cert.rs`):
    - When `program.migrate.is_some()`, add obligations `migrate_no_panic` and `migrate_preserves_invariant` using `prev_state_schema` symbolic state + optional `prevInvariant` path precondition.
    - Add `confirm_migrate_in_vm()` to confirm Z3 counterexamples in `Runtime::headless` via `spawn` with `"migrate": true`.
    - Add SARIF rule `TTS006`, include migration status in `cert.rs`, bump `CACHE_SCHEMA_VERSION` to `11` (`tts-prove-cache-v11`).
  - `lean/TtsProofs/Verify.lean` & `lean/TtsProofs/AxiomAudit.lean`: Add Theorem 6 (`migrate_preserves_invariant_sound`) with zero `sorryAx`.
- **Verification:** `cargo kani -p tts-kernel`, `./scripts/verify-verus.sh`, `./scripts/verify-lean.sh`, differential tests vs `contract/node-driver.mjs`, and planted-bug `tts prove` falsification + fix-verified tests.

#### U4 — Atomic Snapshot Migration on Host Recovery
- **Files:**
  - `src/bin/tts-box/host/recovery.rs`:
    - Compile/compute each manifest actor's `(state_schema_hash, has_migrate)` at startup (reusing `tts_engine::compiler::compile_file_with_meta`).
    - When restoring static or pool actor snapshots: if `snap.schema_hash == current_hash`, spawn normally. If `snap.schema_hash != current_hash`:
      - If `has_migrate`: call `spawn` with `"migrate": true`, immediately call `op: "snapshot"` to capture migrated state JSON, and atomically update `wal_snapshots` (`state_json`, `schema_hash`, `turn_hash`) + record `wal_meta['migrated:<process>:<seq>']` in SQLite before replaying post-snapshot turns.
      - Else if `snap.schema_hash.is_empty()` (legacy v25 DB): spawn normally; on success backfill `schema_hash`; on failure refuse loudly with migration guidance.
      - Else (non-empty mismatched `schema_hash` without `migrate`): refuse boot with exit `2` naming the actor and schema drift.
  - `specs/durability.ts` & `specs/tsmodel.lock`: Model atomic snapshot migration + post-migration crash recovery idempotency.
- **Verification:** Integration test simulating v1 actor running turns -> snapshot -> upgrade to v2 actor with Z3-proved `migrate` -> restart -> verify state migrated -> `SIGKILL` -> second restart verifies `migrate` is NOT re-run and state is intact -> negative control without `migrate` refuses cleanly.

#### U5 — Counterfactual Time Machine (`shadow`, `bisect`, `repro`) in `crates/tts-dx`
- **Files:**
  - `crates/tts-dx/Cargo.toml`: Add `rusqlite` (matching root workspace version `0.43.0`, already in `Cargo.lock` — zero new crates fetched!).
  - `crates/tts-dx/src/wal_read.rs`: Read-only SQLite WAL reader (`SQLITE_OPEN_READ_ONLY`, loads snapshots, turns, chain status, and builds in-process `Runtime::headless` from `ManifestSpec`).
  - `crates/tts-dx/src/shadow.rs`:
    - CLI: `tts-dx shadow [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--fail-on-diff] [--json] <candidate-manifest> <prod.db>`
    - Replays recorded turns in-process via `Runtime::headless` (applying `migrate: true` on lagged snapshots, gracefully handling mid-workflow async effect divergences, tracking reply/status/effect/error/invariant diffs + fuel/memory deltas via `op: "stats"`).
  - `crates/tts-dx/src/bisect.rs`:
    - CLI: `tts-dx bisect [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--json] (--invariant-fail | --effect=<kind> | --status=<op><n> | --state-path=<expr>) <manifest> <prod.db>`
    - Pure safe JSON-path/comparison predicate evaluator (zero JS eval), snapshot-accelerated O(log N) binary search with monotonicity check and exact culprit reporting.
  - `crates/tts-dx/src/repro.rs`:
    - CLI: `tts-dx repro --seq=<n> [--workflow] [--out=<file.test.ts>] <manifest> <prod.db>`
    - Captures exact pre-state at `seq - 1` via in-process replay and emits deterministic `< 35`-line strict-TS `test_repro_seq_<n>()` file runnable under `tts test`.
  - `crates/tts-dx/src/lib.rs` & `src/bin/tts-box/main.rs`: Register `shadow`, `bisect`, `repro` in `tts-dx` and forward them cross-platform from `tts-box` via sibling `tts-dx` dispatch (matching `sync`).
- **Verification:** `tests/phase2_time_machine.rs` covering: (a) 10,000-turn offline `shadow` replay benchmark asserting `< 500 ms` and exact diff counts, (b) `bisect` finding planted corruption turn across 200 turns with snapshots, (c) `repro` generating a test that fails on buggy actor and passes `tts test` on fixed actor, (d) async multi-step workflow divergence handling.

#### U6 — Dogfooding, CI Gates & Architecture Ratchet (PR 2.1 Finish)
- **Files:**
  - `tests/phase2_wal_chain_and_migrate.rs`, `tests/phase2_time_machine.rs`: End-to-end tests wired into both Linux `gates` and `macos-tts-and-box` in `.github/workflows/ci.yml`.
  - `.config/architecture.toml`: Update `[size]` to exact measured values with a `Purchase:` trailer documenting Engine v22 `migrate` + Box v26 hash-chained WAL.
- **Verification:** Full gate sweep (`fmt`, `clippy`, `doc`, `build --release --locked`, `test --workspace`, `test --doc`, `llvm-cov >= 90%`, `atlas policy/stages/delta`, `deslop-please`, `contract/smoke`, `contract/compare`, `npm test`, `tsmodel`, `Verus`, `Lean 4`, `Kani`, `sim/run.mjs`).

---

### PR 2.2 — Companion Crate `crates/tts-studio` Time-Travel Debugger UI (`U7–U9`)

#### U7 — Companion Crate `crates/tts-studio` Scaffolding, Packaging & Doctor
- **Files:**
  - `crates/tts-studio/{Cargo.toml,build.rs,src/main.rs,src/lib.rs}`: Non-core companion crate depending on `tts-kernel`, `tts-engine`, `tts-prove`, `tts-dx` (or shared WAL reader), and `rusqlite` (`0.43.0`).
  - `Cargo.toml`: Add `"crates/tts-studio"` to `members` and `default-members`.
  - `.config/architecture.toml`: Add one-way `[crate_graph]` rule for `tts-studio` outside `[population].core`.
  - `src/bin/tts-box/main.rs`: Forward `tts-box studio [...]` cross-platform to sibling `tts-studio`.
  - `src/bin/tts-box/cli/doctor.rs`: Add `tts_studio_binary` check (optional when absent, loud failure on `TTS_COMMIT` mismatch — exact same helper as `tts_dx_binary`).
  - `scripts/package-release.sh`, `scripts/install.sh`, `packaging/homebrew/trusted-ts.rb`, `.github/workflows/{ci.yml,release.yml}`: Package, SHA-256-verify, and smoke-test `tts-studio`.
- **Verification:** `cargo atlas policy`, `cargo atlas stages`, `tts-studio --version` / `--help`, `doctor --json` checks, `sh -n scripts/install.sh`, `bash -n scripts/package-release.sh`.

#### U8 — Loopback Flight Recorder API & Zero-Dep Single-File UI
- **Files:**
  - `crates/tts-studio/src/server.rs`: Minimal `std::net::TcpListener` HTTP/1.1 server bound to `127.0.0.1:4319` (configurable via `--listen=<addr:port>`, refuses non-loopback unless `--allow-remote`, enforces request body cap `1 MiB` and clean `SIGINT`/`SIGTERM` shutdown).
  - `crates/tts-studio/src/api.rs`:
    - `GET /` -> embedded `ui/index.html` with strict CSP (`default-src 'self' 'unsafe-inline'; connect-src 'self'`).
    - `GET /api/meta` -> actors, WAL counts, hash-chain verification status, declared `__label` policies, manifest digest.
    - `GET /api/turns?process=&offset=&limit=` -> paginated turn & workflow waterfall metadata.
    - `GET /api/state?process=<p>&seq=<n>` -> pre-state, post-state, recursive JSON diff, effect payload, and VM fuel/memory stats reconstructed from nearest snapshot `<= seq`.
    - `POST /api/fork` -> restores state at `seq - 1` via in-process `Runtime::headless`, executes user-supplied counterfactual `msg` (and optional recorded capability answers) completely offline, returns `{ ok, preState, postState, stateDiff, reply, invariantOk, fuelUsed }`.
    - `GET /api/repro?seq=<n>` -> returns generated `repro_seq_<n>.test.ts` text.
  - `crates/tts-studio/src/ui/index.html`: Self-contained zero-dependency responsive UI with timeline scrubber, capability waterfall, side-by-side JSON state diff viewer, `__label` crossing inspector, 1-click "Copy Repro Test", and interactive "Fork from seq #N" counterfactual runner.
- **Verification:** Pure Rust unit tests + integration tests exercising every endpoint over `127.0.0.1:0`.

#### U9 — Studio Security, E2E & Cross-Platform Verification
- **Files:**
  - `tests/phase2_studio.rs` + `.github/workflows/ci.yml` (`gates` + `macos-tts-and-box`).
- **Verification:**
  - Refuses `0.0.0.0:4319` without `--allow-remote` (exit `2`).
  - Verifies `<db>` SHA-256 is byte-for-byte unchanged before and after `/api/meta`, `/api/turns`, `/api/state`, `POST /api/fork`, and `/api/repro` (strict read-only guarantee).
  - Verifies `POST /api/fork` with a mutated message produces the expected counterfactual state diff and catches a planted `invariant(state)` violation cleanly.
  - Full workspace gate sweep (`fmt`, `clippy`, `doc`, `test`, `llvm-cov >= 90%`, `atlas`, `deslop-please`).

---

## Risks & Mitigations

| Risk | Mitigation |
|---|---|
| Per-process WAL compaction breaks naive global hash chain | Chain per-process (`prev_hash` -> `row_hash`), anchor snapshots with `turn_hash` + `wal_meta['chain_anchor:<p>']`, and pin tips with `wal_meta['chain_head:<p>']` to catch tail truncation too. |
| Online WAL throughput regression from extra hash/meta write | Perform `INSERT INTO wal_turns` + `wal_meta` update in one SQLite transaction (single fsync in WAL mode) and verify with `scripts/bench/run-benchmarks.mjs`. |
| `shadow` diverges mid-workflow when candidate code changes `await` structure | Track workflow divergence per `(process, workflow_id)`; record `effect_changed` and cleanly skip orphaned `$tts_ans` turns for diverged workflows instead of aborting the whole shadow run. |
| Z3 `migrate` obligation returns `UNKNOWN` on complex loops | Reuse existing `/** @invariant ... */` Floyd-Hoare loop induction (`crates/tts-prove/src/exec/loop_inv.rs`) inside `migrate` automatically. |
| Studio server accidentally exposes production WAL data on LAN | Bind strictly to `127.0.0.1` by default, refuse non-loopback without explicit `--allow-remote`, open SQLite `SQLITE_OPEN_READ_ONLY`, and enforce strict CSP headers. |

---

## Verification & Exit Criteria Checklist

- [ ] **Owner approval obtained** for Engine Contract v22 and Box Contract v26 diffs before editing `contract/`.
- [ ] **Tamper-evident WAL:** Planted 1-byte turn edit, mid-chain delete, tail truncation, and forged snapshot all fail `tts-box wal verify` (exit `1`, `"chain":"broken"`), including after online/offline compaction.
- [ ] **Z3-proved `migrate`:** Planted `migrate` bug violating `invariant(migrate(s))` is falsified by `tts prove` with a VM-confirmed counterexample; fixed `migrate` proves `VERIFIED` and upgrades v1 snapshots atomically on restart.
- [ ] **Formal proofs:** Verus (`143+`), Kani (`18/18`), Lean 4 (including Theorem 6, `0 sorryAx`), and `@tsmodel` (`specs/durability.ts`) all pass.
- [ ] **Time Machine performance & hermeticity:** `tts-box shadow` replays 10,000 recorded turns offline in `< 500 ms` with zero network sockets opened; `tts-box bisect` pinpoints planted corruption turn; `tts-box repro` generates a `< 35`-line test passing `tts test`.
- [ ] **Studio UI:** Loopback-only by default, strictly read-only on `<db>`, and `POST /api/fork` executes offline counterfactuals cleanly on Linux and macOS.
- [ ] **Workspace gates:** `fmt`, `clippy -D warnings`, `doc -D warnings`, `test --workspace`, `llvm-cov >= 90%`, `atlas policy/stages/delta` (`0` refusals), `deslop-please`, `contract/smoke`, `contract/compare`, `npm test`, and Linux + macOS CI green.
