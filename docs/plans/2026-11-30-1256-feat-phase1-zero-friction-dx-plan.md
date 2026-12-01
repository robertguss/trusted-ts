---
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
title: "feat: Phase 1 — Zero-Friction Core DX, Companion Crate Boundary, and Async Helpers"
type: feat
date: 2026-11-30
---

# Phase 1: Zero-Friction Core DX, Companion Crate Boundary, and Async Helpers

## Goal Capsule

- **Objective:** Developers can install `trusted-ts` in one command with working `check`/`test`/`sim`/`prove`, author modular multi-function `async` actors without hand-copying `Caps` wire types or `jq`-pasting box SHA-256 stamps, and recover immediately from strict-TS compiler refusals — while keeping the audited 4-crate core TCB under its `50,500` token-line ceiling.
- **Means:** Establish the sibling non-core companion crate `crates/tts-dx` (KTD1), ship zero-prereq toolchain discovery and installer bundling for `tsgo` and `z3` (KTD2), add compiler-level actionable refusal hints (KTD3), lower non-recursive `async` helper functions via compile-time CPS inlining with zero new VM opcodes (KTD4), and deliver manifest-driven `.tts/caps.ts` codegen plus auto-stamping via `tts-box sync`, `add --manifest`, and `dev` (KTD5, KTD6).
- **Authority:** `contract/contract.md` and `contract/boxes.md` win over any other document (`CLAUDE.md`). Master roadmap: `docs/plans/2026-11-30-goat-roadmap.md`. Workspace lints and architecture rules in `Cargo.toml`, `.config/architecture.toml`, and `.deslop-please.allow` are mandatory.
- **Execution profile:** Two PRs — **PR1** (zero contract changes: `crates/tts-dx` scaffolding, zero-prereq toolchain discovery & packaging, `tts check` stderr refusal hints) and **PR2** (contract-gated: Engine Contract v21 non-recursive `async` helpers + `--json` hint field, Box Contract v25 `tts-box sync` + `add --manifest` + `dev` auto-sync).
- **Stop conditions:** Stop before editing `contract/contract.md` or `contract/boxes.md` until the owner approves the Engine v21 and Box v25 contract diffs; stop if `[population].core` token-lines would exceed `50,500` or workspace line coverage drops below `90%`.
- **Ownership:** Implementer executes PR1 first (green CI + `cargo atlas` + `deslop-please`), secures owner contract approval for PR2, then executes PR2 and updates `trusted-ts-checks`.

---

## Product Contract

### Summary

Phase 1 removes the five day-one friction points that make `trusted-ts` feel harder to adopt than it should be, while putting the workspace crate structure in place for Phases 2 through 6 of `docs/plans/2026-11-30-goat-roadmap.md`. It ships zero-prereq `tsgo`/`z3` discovery and installation, Rust-compiler-grade refusal hints, compile-time inlined non-recursive `async` helper functions, and automatic `.tts/caps.ts` generation and manifest stamp updates (`tts-box sync`, `tts-box add --manifest`, and `tts-box dev` auto-sync).

### Problem Frame

Today, trying `trusted-ts` from a fresh machine exposes four unnecessary paper cuts:
1. After running `scripts/install.sh`, `tts check` fails until Node + `typescript` are installed and `tts prove` fails until `z3` is installed (`crates/tts-engine/src/compiler/parse.rs:60-69`, `crates/tts-prove/src/smt.rs:54-79`).
2. Every actor must hand-copy `KvAns`, `CryptoAns`, `HttpCapAns`, `ListenIn`, and `HttpOut` wire shapes — omitting a single optional field causes silent runtime `{ error: "bad_answer" }` (`docs/ecosystem-compatibility.md:109-125`) — and every `tts-box add` requires manual SHA-256 stamp pasting into `manifest.json`.
3. `contract/contract.md:148` forbids `async` on every function except entry `handle`, forcing workflows like `examples/payments-webhook/actor.ts:222-420` into 200-line monolithic handlers.
4. Refusals like `the property name map is not allowed` (`crates/tts-engine/src/compiler/check/allow.rs:32`) give no rewrite guidance. Meanwhile, `.config/architecture.toml` core token-lines sit at `49,420 / 50,500` (`1,080` lines remaining), so adding DX tooling directly into core crates would break the TCB budget.

### Key Decisions

- **Two-tier plan structure with Phase 1 as Zero-Friction DX Foundation** *(session-settled: user-approved — chosen over jumping straight to Time Machine or writing one mega file-level plan for all 6 phases: establishes companion-crate hygiene and eliminates daily boilerplate before Phases 2–6 build on it)* — Governs R1, R2, R4, R7, R11.
- **Sibling non-core companion crate boundary (`crates/tts-dx`)** — Keeps `[population].core` strictly `<= 50,500` token-lines and `tts-kernel` untouched; `tts-box` invokes sibling `tts-dx` the same way it invokes sibling `tts` — Governs R1, R11.
- **Zero new VM opcodes for `async` helpers** — Non-recursive `async` helpers inline into `handle`'s existing 41-opcode CPS state machine so Lean 4 `StackSafety.lean`, Verus kernel proofs, and Node 24 parity remain intact — Governs R7, R8, R9, R10.
- **Preserve single-line `tts run` refusal format** — Actionable hints appear on `tts check` stderr and as an optional `"hint"` field in `tts check --json` (Engine v21), never breaking `tts run`'s `<file>:<line>:<col>: <what>` contract — Governs R5, R6.

### Requirements

**Companion Workspace Boundary & Packaging**
- R1. The Cargo workspace defines a companion crate `crates/tts-dx` producing binary `tts-dx` outside `.config/architecture.toml`'s `[population].core`, with one-way dependency rules (`tts-dx -> tts-kernel, tts-engine, tts-prove, tts`) and zero dependencies from any core crate onto `tts-dx`.
- R2. `tts`, `tts-box`, and `tts-dx` embed the same `TTS_COMMIT` build hash, and `tts-box doctor [--json]` verifies sibling `tts-dx` presence and commit match alongside `tts`.
- R3. `scripts/package-release.sh`, `scripts/install.sh`, and `packaging/homebrew/trusted-ts.rb` package, SHA-256-verify, and install `tts-dx` alongside `tts` and `tts-box`, and support optional zero-prereq provisioning of pinned `tsgo` (TypeScript 7 native binary) and `z3` into a dedicated toolchain directory (`~/.local/share/trusted-ts/toolchain/bin` or `$TTS_TOOLCHAIN_DIR`).

**Zero-Prerequisite Toolchain Discovery**
- R4. `find_tsc()` (`crates/tts-engine/src/compiler/parse.rs`) and `find_z3()` (`crates/tts-prove/src/smt.rs`) resolve binaries deterministically with explicit env overrides (`TTS_TSC` / `TTS_Z3`), local project binaries (`node_modules/.bin/{tsgo,tsc}`), bundled sibling/toolchain directories (`<exe-dir>/toolchain/bin`, `$TTS_TOOLCHAIN_DIR`, `~/.local/share/trusted-ts/toolchain/bin`), and `PATH` (`tsgo` preferred over `tsc` when compatible with `TSC_FLAGS`), and `tts-box doctor [--json]` reports the resolved paths and versions.

**Actionable Compiler Refusal Diagnostics**
- R5. `tts check <file.ts>...` prints a concise, actionable `  hint: <rewrite>` line immediately after `<file>:<line>:<col>: <what was refused>` for high-frequency refusals (refused prototype property names, `as`/`satisfies`/non-null `!`, `==`/`!=`, `for...in`, closures/arrow functions outside inline array callbacks, `class`/`enum`/generics, `var`/`let` without initialiser, top-level non-const statements, `async`/non-direct `await` misuse, recursive `async` helpers, and unsupported regex features), while `tts run` keeps its exact single-line `<file>:<line>:<col>: <what was refused>` stderr format.
- R6. *(Engine Contract v21)* `tts check --json` includes an optional `"hint": "<string>"` field on `source: "tts"` diagnostics when a rewrite hint applies, omitting the key when none applies and preserving deterministic sorting.

**Non-Recursive `async` Helper Functions *(Engine Contract v21)***
- R7. Strict TypeScript actors may declare non-recursive `async function <name>(...params): Promise<T>` helpers in the entry module or imported local `.ts` modules, and invoke them from `export async function handle` or another `async` helper via `await <helper>(...)` in the same direct statement, single-binding declaration, or simple assignment positions allowed for `await caps.<op>(...)`.
- R8. An `async` helper may accept a `caps` parameter typed as `Caps` (or a valid subset `Caps` interface/type whose declared operations and envelope shapes are compatible with entry `handle`'s `Caps`) and forward `caps` only to `await caps.<op>(...)` or as the `caps` argument of another `await <helper>(...)`.
- R9. Direct or mutual recursion among `async` helpers, calling `handle` from any helper, calling an `async` helper from a synchronous function/`invariant`/`test_*`, invoking an `async` helper without `await`, or exceeding compile-time expansion bounds (`MAX_ASYNC_INLINE_DEPTH = 16`, `MAX_ASYNC_INLINE_SITES = 128`) is refused at compile time with `<file>:<line>:<col>` and an actionable hint.
- R10. Lowered `async` helpers preserve exact Node 24 differential parity (`contract/node-driver.mjs`), `try`/`catch`/`finally` unwinding across `await`, `invariant(state)` checking and rollback on every suspension and terminal return, Wave 6 dead CPS capture pruning, interprocedural `__label` crossing taint propagation (`meta_taint.rs`), and Z3 formal verification (`tts prove`).

**Typed `Caps` Codegen & Auto-Stamping *(Box Contract v25)***
- R11. `tts-box sync [--check] [--out=<path>] <manifest>` (cross-platform POSIX Linux & macOS, delegated to sibling `tts-dx`) parses `<manifest>` and emits a deterministic, zero-runtime-dependency strict TypeScript file (default `<manifest-dir>/.tts/caps.ts`) containing exact canonical wire types (`ListenIn`, `HttpOut`, `KvAns`, `CryptoAns`, `HttpCapAns`, `TimerAns`, `PeerAns`, `BoxAns`) and per-process/per-pool `Caps` interfaces narrowed to the manifest's declared `http` origins, `kv` stores, `crypto` keys, `boxes`, `peers`, and `timer` grants. With `--check`, it exits `0` if up to date, `1` if drifted, and `2` on invalid usage/manifest.
- R12. Every generated `.tts/caps.ts` passes `tts check` and `tsc` with zero diagnostics, uses zero refused property names or disallowed syntax, and can be imported directly by strict actors with `import type { ... } from "./.tts/caps.ts"`.
- R13. *(Linux-only)* `tts-box add <source> <spec>... [--before=...] [--adapter=...] [--manifest=<path> --box=<name>]` atomically updates `boxes[<name>].lockfile` in `<manifest>` to the new canonical SHA-256 stamp (preserving all other manifest formatting) and re-runs `sync` if `<manifest-dir>/.tts/caps.ts` already exists; refusing with exit `2` if only one of `--manifest`/`--box` is supplied or if `<name>` does not exist in `manifest.boxes`.
- R14. `tts-box dev` automatically runs `sync` before `tts check` on startup and whenever `<manifest>` changes if `<manifest-dir>/.tts/caps.ts` exists (or when `--sync` is passed), keeping the last known-good server alive if `sync` or `tts check` fails.

### Acceptance Examples

- AE1. Covers R4: Given `TTS_TSC` unset and a bundled `tsgo` binary inside `$TTS_TOOLCHAIN_DIR`, when a user runs `tts check actor.ts` without Node installed, then `tts` invokes the bundled `tsgo` and exits `0`.
- AE2. Covers R5, R6: Given an actor writing `const x = obj.map;` or `const y = v as number;`, when `tts check --json actor.ts` runs, then the JSON diagnostic includes `"source":"tts"`, `"code":"refused"`, and a non-empty `"hint"` explaining the strict-TS rewrite; when `tts run actor.ts` runs, stderr contains only the single-line `<file>:<line>:<col>: ...` refusal.
- AE3. Covers R7, R8, R10: Given `examples/payments-webhook/actor.ts` refactored to extract `async function settleLedger(caps: Caps, ...)` called via `const ans = await settleLedger(caps, ...)`, when run under `tts run` vs `node contract/node-driver.mjs`, replies match byte for byte, and `tts prove` verifies `init_invariant`, `handle_no_panic`, `inductive_invariant`, and zero `__label` taint leaks.
- AE4. Covers R9: Given `async function a(c: Caps) { return await b(c); }` and `async function b(c: Caps) { return await a(c); }`, when `tts check` runs, compilation fails with a refusal pointing at the cycle and a hint to use a loop instead of async recursion.
- AE5. Covers R11, R12: Given `examples/payments-webhook/manifest.json`, when `tts-box sync manifest.json` runs twice, the generated `.tts/caps.ts` is byte-for-byte identical, passes `tts check`, narrows `http` `origin` to `"ledger"`, and `tts-box sync --check manifest.json` exits `0` (and exits `1` after editing `manifest.json`).
- AE6. Covers R13, R14: Given a Linux box manifest, when `tts-box add box/ hono --manifest=manifest.json --box=web` succeeds, `manifest.json`'s `boxes[web].lockfile` equals the printed stamp without manual `jq` edits, and `tts-box dev` regenerates `.tts/caps.ts` before running `tts check` on manifest edits.

### Success Criteria

- Core token-lines in `cargo atlas delta --policy .config/architecture.toml` stay strictly `<= 50,500` after both PR1 and PR2 land.
- `cargo llvm-cov --workspace --fail-under-lines 90` passes across all workspace crates including `crates/tts-dx`.
- `examples/payments-webhook/actor.ts` shrinks its `handle()` body by extracting at least two `async` helpers and imports generated `Caps` types from `.tts/caps.ts`, while still passing `tts check`, `tts test --compare-node`, `tts sim`, `tts prove --sarif`, and all existing reference-app tests.
- All 41 VM opcodes in `crates/tts-kernel/src/bytecode.rs` remain unchanged (`tts-kernel` diff is zero lines).

### Scope Boundaries

**Deferred for later (Master Roadmap Phases 2–6)**
- Production Time Machine (`shadow`, `bisect`, `repro`, `studio`, Z3-proved `migrate`, hash-chained WAL) — Phase 2.
- Verified Code Mode (`tts eval`, `tts-box codemode`) — Phase 3.
- `tts-box cage`, `tts-box learn` -> `lock`, macOS Seatbelt/microVM — Phase 4.
- `tts-lsp`, `tts prove --emit-test`, `--require-attest`, `tts mcp-dev` — Phase 5.
- WebSockets, `Caps.sql`, durable cron/timers, `tts-box pack --standalone`, OTLP — Phase 6.

**Deferred to Follow-Up Work**
- Importing `.tts/caps.ts` in all five `tts-box init` templates by default (keep existing `init` 4-file/6-file Box Contract v24 tests unchanged in Phase 1; optionally add a follow-up flag or Phase 4 `cage` integration).
- Full `trusted-ts-checks` hosted `verdict.yml` run after PR2 merges.

**Outside this product's identity**
- Allowing arbitrary general `Promise` values, `Promise.all`, closures, or recursive `async` call stacks (would violate deterministic zero-heap-closure CPS lowering and bounded static frame analysis).
- Bundling Node.js itself inside the `tts` release archive (Node 24 stays optional for users who only run strict actors; only `tsgo` and `z3` are provisioned for `check`/`prove`).

### Open Questions

- **Blocking (PR2 merge gate only — does not block PR1):** Owner approval of the exact Engine Contract v21 (`contract/contract.md` §2.7, §2.9, §9) and Box Contract v25 (`contract/boxes.md` §1, §3.5, §3.9, §3.10) diffs before PR2 merges (`CLAUDE.md`).

---

## Planning Contract

### Key Technical Decisions

- KTD1. **Companion crate `crates/tts-dx` sits outside `[population].core` and is invoked as a sibling binary by `tts-box` (session-settled: user-approved architectural boundary).** `.config/architecture.toml` core is at `49,420 / 50,500` token-lines (`1,080` headroom). Making `tts-dx` a sibling workspace crate (`crates/tts-dx`, `[[bin]] name = "tts-dx"` + `src/lib.rs`) with `[crate_graph]` rule `allowed = ["tts-kernel", "tts-engine", "tts-prove", "tts"]` and NO reverse edge from any core crate preserves the audited TCB completely, mirrors the existing `tts-box -> tts` sibling-binary pattern (`src/bin/tts-box/cli/doctor.rs:72-103`), and creates the exact home Phases 2–4 will grow into.
- KTD2. **Deterministic toolchain search order supporting `tsgo` and bundled `z3`.** `find_tsc()` checks: (1) `TTS_TSC` env var, (2) ancestor `node_modules/.bin/tsgo` then `node_modules/.bin/tsc`, (3) bundled toolchain dir (`<exe-dir>/toolchain/bin`, `$TTS_TOOLCHAIN_DIR`, `~/.local/share/trusted-ts/toolchain/bin`) for `tsgo` then `tsc`, (4) `PATH` for `tsgo` then `tsc`. `find_z3()` checks: (1) `TTS_Z3`, (2) bundled toolchain dirs (`<exe-dir>/toolchain/bin/z3`, `$TTS_TOOLCHAIN_DIR/z3`, `~/.local/share/trusted-ts/toolchain/bin/z3`), (3) `PATH` `z3`, (4) `~/.verus/verus-x86-linux/z3`. `scripts/install.sh` gains `--with-toolchain` (default on unless `--no-toolchain`) downloading pinned, SHA-256-verified `tsgo` and `z3` archives into `~/.local/share/trusted-ts/toolchain/bin` (with offline `file://` override for CI testing), while keeping `tts`/`tts-box`/`tts-dx` release tarballs reproducible and lightweight.
- KTD3. **Compact, deterministic hint classifier in `crates/tts-engine/src/compiler/hints.rs` (~120 token-lines).** Rather than threading a `hint: Option<String>` through every `refuse(...)` call site across 10 compiler files, classify refused `what` messages (plus explicit hint tags where ambiguous) in one leaf helper `pub fn refusal_hint(what: &str) -> Option<String>`. `src/main.rs` prints `  hint: {h}` in `tts check` human mode ONLY; `check_diag.rs` attaches `"hint"` to `CheckDiagnostic` for `tts check --json`; `tts run` stderr remains strictly one line (`<file>:<line>:<col>: <what>`). This consumes minimal core token-lines and keeps zero risk of regressing `tts run` protocol tests.
- KTD4. **Compile-time CPS inlining/monomorphization of non-recursive `async` helpers in `crates/tts-engine/src/compiler/emit/cps.rs`.** Keep `async` helpers completely out of `Program.functions` (never emitted as standalone bytecode functions) and inline each `await helper(args...)` site into `handle`'s CPS emitter:
  1. During Pass 1 in `parse.rs`, record `async` helper declarations (across entry and imported modules) in a dedicated `async_helpers` table (separate from sync `local_fns`/`exported_fns`, while still rejecting duplicate names).
  2. Validate every `async` helper signature: plain parameters (no rest, no destructuring, no `await` in defaults), optional `Promise<T>` return type, at most one `Caps`-typed parameter whose declared `CapOp` set is a subset of entry `handle`'s `Caps` (validated by extending `cps_caps.rs` to check helper `Caps` compatibility and allow `Caps` aliases in `async` helper parameter annotations).
  3. Run static cycle detection (DFS with 3-color marking) over `async` helper call edges before codegen; refuse any cycle or call to `handle`, and cap expansion at `MAX_ASYNC_INLINE_DEPTH = 16` and `MAX_ASYNC_INLINE_SITES = 128`.
  4. At an `await helper(a1, ..., an)` site inside `Emitter` (when `self.cps.is_some()`), evaluate non-`caps` arguments into fresh local slots, push an `InlineAsyncFrame` (saving caller `scopes`, `flows`, `caps_name`, `file_id`, `source`, `comments`, `consts`, `functions`, `aliases`, plus a dedicated `ret_slot` and `ret_jumps: Vec<usize>`), bind helper params (mapping the helper's `caps` param name to the active `caps_name`), emit the helper body statements with `return expr;` storing into `ret_slot` and jumping to the inlined epilogue (running any active helper `finally` blocks first!), land `ret_jumps`, restore caller frame context, and leave `ret_slot` as the `await` expression value.
  5. Update `meta_taint.rs` so `eval_function` tracks per-callee `caps_name` when evaluating `async` helper calls, preserving all `CrossingEffect`s and return taint interprocedurally.
- KTD5. **Manifest-driven `.tts/caps.ts` codegen in `crates/tts-dx/src/sync.rs` reusing `tts_engine::sim::manifest_spec` (zero core bloat, zero new Cargo dependencies).** Reuse `tts_engine::sim::manifest_spec::load_manifest_spec` (which already provides `ManifestSpec { raw_bytes, actors, ... }` with every process/pool's `boxes`, `http`, `peers`, `kv`, `crypto`, and `timer` grants and zero external JSON crates) to emit:
  - `export const TTS_MANIFEST_SHA256 = "<64-hex>";` computed over `spec.raw_bytes` via `tts_kernel::crypto::sha256_hex` (zero comments, 100% strict-TS legal, verifiable by `--check`).
  - Canonical shared wire types matching `docs/ecosystem-compatibility.md:109-125` and `contract/boxes.md` §6.3 without generics (strict TS forbids generics): `ListenHeader`, `ListenInText`, `ListenInJson`, `HttpOut`, `KvGetAns`, `KvPutAns`, `KvDeleteAns`, `KvListAns`, `KvAns`, `CryptoSignAns`, `CryptoVerifyAns`, `CryptoHashAns`, `CryptoRandomAns`, `CryptoAns`, `HttpCapAns`, `TimerAns`, `BoxAns`, `PeerAns`.
  - Per-process and per-pool narrowed `Caps` interfaces (e.g. `export interface <PascalName>Caps`) containing only the capabilities granted to that process/pool in `manifest.json`, with literal unions for `origin`, `store`, `key`, `box`, and `to` (e.g. `origin: "ledger" | "stripe"`).
- KTD6. **Span-preserving atomic manifest stamp updates for `tts-box add --manifest=<path> --box=<name>`.** Reuse the exact byte-offset replacement pattern proven in `src/bin/tts-box/cli/dev.rs:243-269` (`render_dev_manifest`) to replace only the target box's `"lockfile"` JSON string literal in `<manifest>`, writing atomically via a sibling temp file + `rename` so human formatting, key order, and whitespace in `manifest.json` are preserved verbatim.

### High-Level Technical Design

#### Component Topology & Sibling Dispatch

```mermaid
flowchart LR
    User["Developer / CI"] --> TTS["tts (core)<br/>check / run / test / sim / prove"]
    User --> BOX["tts-box (core)<br/>init / dev / doctor / add / sync / serve"]
    TTS --> H["compiler/hints.rs<br/>(refusal_hint)"]
    TTS --> CPS["compiler/emit/cps.rs<br/>(inline async helpers)"]
    TTS --> TC["find_tsc / find_z3<br/>(tsgo + bundled toolchain)"]
    BOX -- "sync subcommand &<br/>dev/add auto-sync" --> DX["tts-dx (companion crate)<br/>sync (.tts/caps.ts)"]
    DX --> GEN[".tts/caps.ts<br/>strict-TS narrowed Caps"]
    BOX -- "add --manifest" --> MF["manifest.json<br/>(atomic lockfile stamp update)"]
```

#### Compile-Time `async` Helper CPS Inlining Flow

```mermaid
flowchart TD
    A["Parse module graph (parse.rs)"] --> B["Pass 1: Register sync fns + async_helpers table"]
    B --> C["Validate async helper signatures & Caps subset (cps_caps.rs)"]
    C --> D["3-color DFS cycle check on async call graph"]
    D -- "Cycle / handle call / > depth 16 / > 128 sites" --> E["Compile refusal + rewrite hint"]
    D -- "Acyclic DAG" --> F["Compile export async function handle (emit/cps.rs)"]
    F --> G{"Encounter await expr"}
    G -- "await caps.op(...)" --> H["Emit CPS suspend/resume frame (existing path)"]
    G -- "await helper(args...)" --> I["Eval args -> push InlineAsyncFrame -> switch mod/scope/caps_name"]
    I --> J["Emit helper body (nested awaits suspend directly in handle CPS)"]
    J --> K["Helper return -> store ret_slot + run helper finally + jump epilogue"]
    K --> L["Restore caller frame + prune_dead_cps_captures()"]
    L --> M["Extract meta_taint with per-callee caps_name + Z3 prove"]
```

#### Zero-Prerequisite Toolchain Resolution Chain

```mermaid
flowchart LR
    S1["1. Explicit Env<br/>TTS_TSC / TTS_Z3"] --> S2["2. Project Local (tsc only)<br/>ancestor node_modules/.bin/{tsgo,tsc}"]
    S2 --> S3["3. Bundled Toolchain Dir<br/>&lt;exe-dir&gt;/toolchain/bin<br/>$TTS_TOOLCHAIN_DIR<br/>~/.local/share/trusted-ts/toolchain/bin"]
    S3 --> S4["4. System PATH<br/>tsgo -> tsc / z3"]
    S4 --> S5["5. Legacy Fallback (z3 only)<br/>~/.verus/verus-x86-linux/z3"]
```

### Output Structure

```text
crates/
  tts-dx/
    Cargo.toml
    build.rs
    src/
      lib.rs
      main.rs
      sync.rs
crates/tts-engine/src/compiler/
  hints.rs
  check/
    async_helpers.rs
tests/
  phase1_dx_and_toolchain.rs
  phase1_async_helpers_and_sync.rs
```

### Assumptions

- `typescript@7.0.2` (already pinned in `package.json`) ships `tsgo` / `tsc` supporting all 12 `TSC_FLAGS` in `crates/tts-engine/src/compiler/parse.rs:45-58` plus `--pretty false`; `find_tsc()` verifies executable presence and `tts-box doctor` probes `--version`.
- `cargo atlas` permits workspace members outside `[population].core` when declared in `[crate_graph]` with one-way dependencies into core crates (verified during U1 against `cargo atlas policy` and `cargo atlas stages`).
- `deslop-please --allow .deslop-please.allow` passes with zero new allowlist entries for `crates/tts-dx` and `compiler/hints.rs` / `compiler/check/async_helpers.rs`.
- `tts-box sync` generates valid strict TypeScript without generic type parameters (since `contract/contract.md` §2.7 forbids generics), using concrete per-actor interfaces and concrete union types.

### System-Wide Impact

- **Core TCB budget (`.config/architecture.toml`):** Estimated core additions stay around `~500–650` token-lines (`hints.rs` ~130, `async_helpers.rs` + `cps.rs`/`parse.rs`/`meta_taint.rs` edits ~380, `parse.rs`/`smt.rs`/`doctor.rs`/`add.rs`/`dev.rs`/`main.rs` wiring ~110), keeping `[population].core` safely under `50,500` without raising the ceiling.
- **Cross-platform POSIX parity (Linux + macOS CI):** `tts-dx`, `tts-box sync`, `tts check` hints, `async` helpers, and bundled toolchain discovery work identically on Linux (`x86_64`, `aarch64`) and macOS (`aarch64`). Only `tts-box add --manifest` stays Linux-gated inside `#[cfg(target_os = "linux")]`.
- **Formal verification & coverage:** Zero changes to `crates/tts-kernel` mean all 143 Verus proofs, 18 Kani harnesses, and Lean 4 proofs remain valid without proof churn. All new Rust code in `crates/tts-dx`, `crates/tts-engine`, `crates/tts-prove`, and `src/bin/tts-box` must sustain `>= 90%` workspace line coverage under `cargo llvm-cov`.

### Risks & Dependencies

- **Risk 1 — Core token-line ceiling (`49,420 / 50,500`):** If `async` helper inlining grows past ~600 lines in `tts-engine`, core could cross `50,500`. *Mitigation:* Keep `async_helpers.rs` tight and reuse `Emitter`'s existing scope/finally/CPS slot machinery rather than duplicating statement emission; run `cargo atlas delta` after every unit.
- **Risk 2 — `try`/`catch`/`finally` and cross-module `const`/function scoping during `async` helper inlining:** An inlined helper imported from `./helpers.ts` references `./helpers.ts`'s own `local_fns`, `local_consts`, `local_types`, and `source`/`file_id` (for accurate error/Z3 spans). *Mitigation:* `InlineAsyncFrame` explicitly swaps and restores `context.{functions, consts, aliases, source, comments, file_id}` around the inlined body, and test scenarios explicitly cover imported cross-module `async` helpers with `try`/`catch`/`finally` and module-private `const`s.
- **Risk 3 — `tsgo` CLI flag/diagnostic output differences vs. Node `tsc`:** If a user's `tsgo` formats diagnostic lines differently from `file(line,col): error TSxxxx: msg`, `parse_tsc_line` (`check_diag.rs:65`) could miss diagnostics. *Mitigation:* Unit-test `parse_tsc_line` against both `tsc` and `tsgo` diagnostic outputs and run `tts check --json` tests with a mock `tsgo` shim via `TTS_TSC`.
- **Risk 4 — Contract governance gate for PR2:** PR2 modifies `contract/contract.md` (v20 -> v21) and `contract/boxes.md` (v24 -> v25). *Mitigation:* Keep PR1 100% contract-neutral so PR1 can merge immediately while PR2's contract diffs are reviewed and approved by the owner.

### Sources

- Core TCB policy & current headroom: `.config/architecture.toml` (`49,420 / 50,500` verified via `cargo atlas delta --policy .config/architecture.toml HEAD`).
- Compiler refusal & JSON diagnostics: `crates/tts-engine/src/compiler/diag.rs`, `crates/tts-engine/src/compiler/check_diag.rs`, `crates/tts-engine/src/compiler/check/allow.rs`.
- Async CPS lowering & taint: `crates/tts-engine/src/compiler/parse.rs:208-805`, `crates/tts-engine/src/compiler/check/cps_caps.rs:16-62,712-824`, `crates/tts-engine/src/compiler/emit/cps.rs:77-560`, `crates/tts-engine/src/compiler/check/meta_taint.rs:174-260`, `contract/fits.mjs:520-629`.
- Toolchain discovery & packaging: `crates/tts-engine/src/compiler/parse.rs:45-83`, `crates/tts-prove/src/smt.rs:54-79`, `src/bin/tts-box/cli/doctor.rs:72-148`, `scripts/install.sh`, `scripts/package-release.sh`, `packaging/homebrew/trusted-ts.rb`, `.github/workflows/release.yml`.
- Box manifest, add, and dev sync: `crates/tts-engine/src/sim/manifest_spec.rs:1-90`, `src/bin/tts-box/config/mod.rs:36-126`, `src/bin/tts-box/config/net.rs:31-60`, `src/bin/tts-box/pkg/add.rs:161-270`, `src/bin/tts-box/cli/dev.rs:176-340`, `docs/ecosystem-compatibility.md:101-127`.
- Institutional learning on coverage gates: `docs/solutions/best-practices/the-coverage-gate-cannot-see-code-that-runs-before-exec.md`.

---

## Implementation Units

### PR1: Companion Crate Boundary, Zero-Prereq Toolchain, and `tts check` Hints (Zero Contract Changes)

Waits on: none (ships directly without contract changes).

### U1. Companion Workspace Crate `crates/tts-dx` & Architecture Policy

- **Goal:** Create the non-core companion workspace crate `crates/tts-dx` (binary `tts-dx` + library) with shared `TTS_COMMIT` stamping, wire `.config/architecture.toml` so core TCB stays strictly bounded, and verify sibling `tts-dx` in `tts-box doctor`.
- **Requirements:** R1, R2
- **Dependencies:** none
- **Files:**
  - Create `crates/tts-dx/Cargo.toml`
  - Create `crates/tts-dx/build.rs`
  - Create `crates/tts-dx/src/lib.rs`
  - Create `crates/tts-dx/src/main.rs`
  - Modify `Cargo.toml`
  - Modify `.config/architecture.toml`
  - Modify `src/bin/tts-box/cli/doctor.rs`
  - Modify `.github/workflows/ci.yml`
  - Test `tests/phase1_dx_and_toolchain.rs`
- **Approach:**
  1. Add `"crates/tts-dx"` to `[workspace].members` in root `Cargo.toml`, inheriting `[lints] workspace = true` and `edition = "2024"`, depending only on `tts-kernel`, `tts-engine`, and `tts-prove` (no core crate depends on `tts-dx`).
  2. Mirror root `build.rs` in `crates/tts-dx/build.rs` so `tts-dx --version` prints the exact 40-char `TTS_COMMIT` hash and `tts-dx --help` prints its usage summary.
  3. Add a `[crate_graph]` rule for `tts-dx` in `.config/architecture.toml` allowing `["tts-kernel", "tts-engine", "tts-prove", "tts"]` while keeping `[population].core` strictly `["tts-kernel", "tts-engine", "tts-prove", "tts"]`.
  4. Add a `tts_dx_binary` check in `src/bin/tts-box/cli/doctor.rs` mirroring `check_tts_binary()` (non-required when absent if invoking `doctor` standalone, or required once `tts-dx` is built in workspace — make it required matching `tts_binary` so release builds always stay in lockstep, and update CI build steps to build `--bin tts --bin tts-box --bin tts-dx`).
- **Patterns to follow:** Root `build.rs`, `src/bin/tts-box/cli/doctor.rs:72-103`, `.config/architecture.toml:27-33`.
- **Test scenarios:**
  - `tts-dx --version` outputs a 40-character lowercase hex commit matching `tts --version` and `tts-box --version`.
  - `tts-dx --help` exits `0` with usage text; unknown subcommand exits `2` on stderr.
  - `tts-box doctor --json` includes `"tts_dx_binary"` with `ok: true` when sibling `tts-dx` matches `TTS_COMMIT`.
  - `cargo atlas policy --policy .config/architecture.toml` and `cargo atlas stages` pass with zero violations, and `core_token_lines` stays `<= 50,500`.
- **Verification:** `cargo test --test phase1_dx_and_toolchain`, `cargo atlas policy --policy .config/architecture.toml`, `deslop-please --allow .deslop-please.allow`.

### U2. Zero-Prerequisite Toolchain Discovery (`tsgo`/`tsc` + `z3`) & Release Installer

- **Goal:** Eliminate manual Node/`typescript`/`z3` prerequisite friction by upgrading `find_tsc()` and `find_z3()` to discover `TTS_TSC`/`TTS_Z3` and bundled toolchain directories (`tsgo` + `z3`), and updating release packaging, `install.sh`, and Homebrew to ship `tts-dx` and optionally provision pinned `tsgo` + `z3`.
- **Requirements:** R3, R4
- **Dependencies:** U1
- **Files:**
  - Modify `crates/tts-engine/src/compiler/parse.rs`
  - Modify `crates/tts-prove/src/smt.rs`
  - Modify `src/bin/tts-box/cli/doctor.rs`
  - Modify `scripts/package-release.sh`
  - Modify `scripts/install.sh`
  - Modify `packaging/homebrew/trusted-ts.rb`
  - Modify `.github/workflows/release.yml`
  - Test `tests/phase1_dx_and_toolchain.rs`
- **Approach:**
  1. In `crates/tts-engine/src/compiler/parse.rs`, upgrade `find_tsc()` to follow KTD2's ordered search chain: `TTS_TSC` env override -> ancestor `node_modules/.bin/{tsgo,tsc}` -> bundled toolchain dirs (`<exe-dir>/toolchain/bin`, `$TTS_TOOLCHAIN_DIR`, `~/.local/share/trusted-ts/toolchain/bin`) for `tsgo` then `tsc` -> `PATH` for `tsgo` then `tsc` -> fallback `"tsc"`.
  2. In `crates/tts-prove/src/smt.rs`, upgrade `find_z3()` to check `TTS_Z3` -> bundled toolchain dirs (`<exe-dir>/toolchain/bin/z3`, `$TTS_TOOLCHAIN_DIR/z3`, `~/.local/share/trusted-ts/toolchain/bin/z3`) -> `PATH` `z3` -> `~/.verus/verus-x86-linux/z3`.
  3. Update `scripts/package-release.sh` and `.github/workflows/release.yml` to build, verify `--version`/`--help`, and archive `tts-dx` alongside `tts` and `tts-box`.
  4. Update `scripts/install.sh` to install `tts`, `tts-box`, and `tts-dx` (all SHA-256 verified) and add `--toolchain-dir=<path>` / `--no-toolchain` / `--toolchain-base-url=<url>` supporting SHA-256-verified installation of pinned `tsgo` and `z3` (with `file://` local-fixture support for hermetic testing). Update `packaging/homebrew/trusted-ts.rb` to install `tts-dx` and declare optional/recommended `z3` dependency.
- **Patterns to follow:** `scripts/install.sh:48-135`, `scripts/package-release.sh:61-115`, `crates/tts-prove/src/smt.rs:54-79`.
- **Test scenarios:**
  - Covers AE1: Setting `TTS_TOOLCHAIN_DIR` to a temp directory containing mock executable `tsgo` and `z3` binaries causes `find_tsc()` and `find_z3()` to resolve them even when `PATH` is empty and no `node_modules` exists.
  - Explicit `TTS_TSC` overrides `TTS_TOOLCHAIN_DIR` and `node_modules/.bin/tsc`.
  - Non-executable or missing `TTS_Z3` returns a clear error naming the path.
  - Running `scripts/install.sh --version=v0.25.0 --base-url=file://<tmp-dist> --dir=<tmp-bin> --no-toolchain` installs `tts`, `tts-box`, and `tts-dx` after verifying `SHA256SUMS`, and fails with exit `1` on a 1-byte archive tamper.
  - `tts-box doctor --json` reports the resolved `tsgo`/`tsc` and `z3` paths and versions.
- **Verification:** `cargo test --test phase1_dx_and_toolchain`, `sh -n scripts/install.sh`, `bash -n scripts/package-release.sh`.

### U3. Actionable Compiler Refusal Hints (`tts check` Human Output)

- **Goal:** Give developers clear, idiomatic rewrite hints whenever `tts check` refuses a strict-TS construct, without changing `tts run`'s single-line stderr contract or adding excessive core token-lines.
- **Requirements:** R5
- **Dependencies:** none (can execute in parallel with U1/U2)
- **Files:**
  - Create `crates/tts-engine/src/compiler/hints.rs`
  - Modify `crates/tts-engine/src/compiler/mod.rs`
  - Modify `src/main.rs`
  - Test `tests/phase1_dx_and_toolchain.rs`
- **Approach:**
  1. Add `crates/tts-engine/src/compiler/hints.rs` exposing `pub fn refusal_hint(what: &str) -> Option<String>` matching the high-frequency refusal families from `allow.rs`, `diag.rs`, `parse.rs`, and `cps.rs` (refused prototype property names -> suggest renaming key or using `Map<string, T>`; `as`/`satisfies`/`TSNonNullExpression` -> suggest runtime narrowing with `typeof`/`in`; `==`/`!=` -> suggest `===`/`!==`; `for...in` -> suggest `for (const k of Object.keys(obj))`; arrow/function expressions -> suggest top-level named helper; `class`/`enum`/generics -> suggest plain `interface` + functions / string literal union; `var` -> suggest `const`/`let`; uninitialized `let` -> suggest explicit initialiser; non-direct `await` -> suggest assigning `const res = await caps.<op>(...)` on its own statement; recursive `async` helper -> suggest an iterative loop inside `async handle`).
  2. In `src/main.rs` (`check()`), after printing `{m}` on stderr for a refused file, look up `refusal_hint` on the message body (after `<file>:<line>:<col>: `) and print `  hint: {hint}` on the next stderr line.
  3. Leave `tts run` stderr completely untouched so every existing protocol and contract test continues to pass byte for byte.
- **Patterns to follow:** `crates/tts-engine/src/compiler/check/allow.rs:18-35`, `src/main.rs:63-82`.
- **Test scenarios:**
  - Covers AE2 (human path): `tts check` on refused prototype property (`obj.map`), `as` cast, `==`, `for...in`, `class`, and non-direct `await` prints both `<file>:<line>:<col>: ...` and a `  hint: ...` line on stderr, exiting `1`.
  - `tts run` on the exact same refused file prints ONLY the single `<file>:<line>:<col>: ...` line (no `hint:` line) and exits `2`.
  - Unknown/unclassified refusal messages return `None` from `refusal_hint` cleanly without panicking or emitting an empty `hint:` line.
- **Verification:** `cargo test --test phase1_dx_and_toolchain --test allow_list --test protocol --test ergonomics_and_diag`.

---

### PR2: Engine Contract v21 (`async` Helpers + `--json` Hints) & Box Contract v25 (`sync`, `add --manifest`, `dev` Auto-Sync)

Waits on: PR1 (needed before start — builds on `crates/tts-dx` and `compiler/hints.rs`) and owner approval of the Engine Contract v21 + Box Contract v25 diffs (`CLAUDE.md` contract rule requires owner approval before changing `contract/`).

### U4. Contract v21 & Box Contract v25 Specification Update

- **Goal:** Author and get owner approval for the exact contract clauses in `contract/contract.md` (v20 -> v21) and `contract/boxes.md` (v24 -> v25) plus any minimal `contract/fits.mjs` compatibility check.
- **Requirements:** R6, R7, R8, R9, R10, R11, R12, R13, R14
- **Dependencies:** U1, U2, U3
- **Files:**
  - Modify `contract/contract.md`
  - Modify `contract/boxes.md`
  - Verify `contract/fits.mjs` (modify only if non-entry `async` helpers confuse `programSignature` scanning)
- **Approach:**
  1. Bump `contract/contract.md` to version 21: update §2.7 and §2.9 to specify non-recursive `async` helpers (allowed forms, `caps` subset forwarding, compile-time cycle/depth/site refusals, zero-opcode CPS lowering equivalence) and update §9 to specify the optional `"hint"` field on `tts check --json` diagnostics.
  2. Bump `contract/boxes.md` to version 25: add `tts-box sync [--check] [--out=<path>] <manifest>` (cross-platform POSIX Linux & macOS, §1 and new §3.10), extend `tts-box add` (§1, §3.5) with optional `[--manifest=<path> --box=<name>]` atomic stamp update, and extend `tts-box dev` (§3.9) with automatic pre-check `sync` when `.tts/caps.ts` exists or `--sync` is passed.
  3. Audit `contract/fits.mjs` to ensure an `export async function helper(...)` declared before or after `export async function handle(...)` does not interfere with `programSignature` extracting `handle`'s message and `Caps` types.
- **Execution note:** Present the exact contract diff to the owner for explicit approval before implementing U5–U8, per `CLAUDE.md`.
- **Patterns to follow:** `contract/contract.md:179-211,567`, `contract/boxes.md:17-40`.
- **Test scenarios:**
  - `npm test` (`contract/*.test.mjs`, `sim/*.test.mjs`) passes with an actor fixture containing both an `async` helper before `handle` and an imported `async` helper.
- **Verification:** `npm test`.

### U5. Non-Recursive `async` Helper Validation, CPS Inlining, Taint Propagation, and `--json` Hints

- **Goal:** Allow strict actors to decompose workflows into non-recursive local or imported `async` helper functions compiled into `handle`'s single 41-opcode CPS state machine, and emit optional `"hint"` fields in `tts check --json`.
- **Requirements:** R6, R7, R8, R9, R10
- **Dependencies:** U3, U4
- **Files:**
  - Create `crates/tts-engine/src/compiler/check/async_helpers.rs`
  - Modify `crates/tts-engine/src/compiler/check/mod.rs`
  - Modify `crates/tts-engine/src/compiler/check/cps_caps.rs`
  - Modify `crates/tts-engine/src/compiler/check/allow.rs`
  - Modify `crates/tts-engine/src/compiler/parse.rs`
  - Modify `crates/tts-engine/src/compiler/emit/mod.rs`
  - Modify `crates/tts-engine/src/compiler/emit/cps.rs`
  - Modify `crates/tts-engine/src/compiler/check/meta_taint.rs`
  - Modify `crates/tts-engine/src/compiler/check_diag.rs`
  - Test `tests/phase1_async_helpers_and_sync.rs`
- **Approach:**
  1. In `parse.rs` Pass 1, allow non-entry `async` function declarations (and exports from imported modules, except still refusing `export async function handle` imports) by indexing them in an `async_helpers: Vec<HashMap<&str, AsyncHelperDef>>` table rather than `local_fns`/`context.arity`, while still preventing name collisions with sync functions/consts.
  2. In `crates/tts-engine/src/compiler/check/async_helpers.rs`, validate each reachable `async` helper's signature (plain params, optional `Promise<T>` return type, at most one `Caps`-typed parameter whose ops and envelope shapes are validated by `cps_caps.rs` as a subset of entry `handle`'s `Caps`) and run 3-color DFS cycle detection across `await helper(...)` calls, rejecting cycles, calls to `handle`, sync-to-async calls, unawaited calls, and expansion exceeding `MAX_ASYNC_INLINE_DEPTH = 16` or `MAX_ASYNC_INLINE_SITES = 128`.
  3. In `crates/tts-engine/src/compiler/emit/cps.rs` (and `emit/mod.rs`), extend `parse_await_call` / `emit_await_suspend` to recognize `await helper(args...)`: evaluate non-`caps` arguments into fresh slots, push an `InlineAsyncFrame` capturing caller `scopes`, `flows`, `caps_name`, `file_id`, `source`, `comments`, `consts`, `functions`, `aliases`, `ret_slot`, and `ret_jumps`, emit helper statements (where `return expr;` stores to `ret_slot`, unwinds active helper `finalizers`, and jumps to the inlined epilogue), restore caller frame context, and let existing `prune_dead_cps_captures()` prune dead helper locals.
  4. In `crates/tts-engine/src/compiler/check/meta_taint.rs`, register `async` helpers in `fn_asts` and pass the callee's `caps` parameter name when evaluating `await helper(...)` so `await caps.<op>(...)` inside helpers records `CrossingEffect`s with exact helper file/line/col and propagates tainted return values back to `handle`.
  5. In `crates/tts-engine/src/compiler/check_diag.rs`, add `pub hint: Option<String>` to `CheckDiagnostic`, populate it via `refusal_hint(&diag.message)` for `source == "tts"`, and serialize `,"hint":"..."` in `format_check_json` only when `Some`.
- **Execution note:** Drive implementation with Node 24 differential parity (`contract/node-driver.mjs`) and Z3 `tts prove` taint/invariant tests from the first working vertical slice.
- **Patterns to follow:** `crates/tts-engine/src/compiler/emit/cps.rs:392-560`, `crates/tts-engine/src/compiler/emit/hof.rs` (inline callback return-jump & scope isolation), `crates/tts-engine/src/compiler/check/meta_taint.rs:249-310`.
- **Test scenarios:**
  - Covers AE2 (JSON path): `tts check --json` emits `"hint"` on refused prototype property and `as` cast, omits `"hint"` on `tsc` diagnostics, and remains deterministic regardless of argument order.
  - Covers AE3: Local and imported multi-module `async` helpers calling `await caps.kv(...)` and `await caps.http(...)` match `node contract/node-driver.mjs` byte for byte across concurrent interleaved workflows.
  - Nested `async` helpers (`handle -> helperA -> helperB`) inside `while` and `for...of` loops, plus `try`/`catch`/`finally` throwing inside an `async` helper across an `await` and caught in `handle` (and vice versa), match Node 24 byte for byte.
  - Cross-module `async` helper reading a module-private `const` and calling a module-private sync helper resolves its own module scope cleanly without leaking into `handle`.
  - Covers AE4: Direct self-recursion (`a -> a`), mutual recursion (`a -> b -> a`), calling `async` helper from sync function/`invariant`/`test_*`, calling `async` helper without `await`, passing `caps` to a helper declaring an op absent from `handle`'s `Caps`, and exceeding `MAX_ASYNC_INLINE_DEPTH` or `MAX_ASYNC_INLINE_SITES` are each refused with `<file>:<line>:<col>` and a helpful hint.
  - Taint soundness: A `__label<"secret">` value returned by `await helper(caps)` or sent to `await caps.http(...)` inside a helper without `allowLabels` is caught by `tts prove` (`TAINT_REFUSED`) pointing at the helper's file and line; passing through a sanitizer passes `VERIFIED`.
  - Invariant rollback: Violating `invariant(state)` at an `await` inside an `async` helper rolls back the turn cleanly (`invariant_violated`) leaving prior state untouched.
- **Verification:** `cargo test --test phase1_async_helpers_and_sync --test slice9_async_cps --test slice14_engine_and_tooling`, `node contract/smoke/run.mjs "target/release/tts run"`, `node contract/compare.mjs corpus "target/release/tts run"`.

### U6. `tts-box sync` Typed `.tts/caps.ts` Generator (in `crates/tts-dx`)

- **Goal:** Implement `tts-box sync [--check] [--out=<path>] <manifest>` via sibling `tts-dx` to generate deterministic, zero-boilerplate, strict-TS-compliant `.tts/caps.ts` definitions directly from `manifest.json`.
- **Requirements:** R11, R12
- **Dependencies:** U1, U4
- **Files:**
  - Create `crates/tts-dx/src/sync.rs`
  - Modify `crates/tts-dx/src/lib.rs`
  - Modify `crates/tts-dx/src/main.rs`
  - Modify `src/bin/tts-box/main.rs`
  - Test `tests/phase1_async_helpers_and_sync.rs`
- **Approach:**
  1. In `crates/tts-dx/src/sync.rs`, load `<manifest>` via `tts_engine::sim::manifest_spec::load_manifest_spec` (reusing the existing zero-dependency manifest parser and its `raw_bytes`, `actors`, `boxes`, `http`, `kv`, `crypto`, `peers`, and `timer` fields) and compute `TTS_MANIFEST_SHA256` with `tts_kernel::crypto::sha256_hex(&spec.raw_bytes)`.
  2. Render deterministic strict TypeScript (`BTreeMap`/`BTreeSet` sorted):
     - `export const TTS_MANIFEST_SHA256 = "<hex>";`
     - Canonical wire types matching `docs/ecosystem-compatibility.md:109-125` and `contract/boxes.md` §6.3 (`ListenHeader`, `ListenInText`, `ListenInJson`, `HttpOut`, `KvGetAns`, `KvPutAns`, `KvDeleteAns`, `KvListAns`, `KvAns`, `CryptoSignAns`, `CryptoVerifyAns`, `CryptoHashAns`, `CryptoRandomAns`, `CryptoAns`, `HttpCapAns`, `TimerAns`, `BoxAns`, `PeerAns`).
     - Per-process and per-pool narrowed `Caps` interfaces (`export interface <PascalName>Caps`) emitting only the capability methods granted to that actor (`ask` with `box: "a" | "b"`, `http` with `origin: "x" | "y"`, `kv` with `store: "s1" | "s2"`, `crypto` with `key: "k1" | "k2"`, `peer` with `to: "p1" | string` when pool targets exist, and `timer`).
     - Convert kebab/snake actor names into valid PascalCase TypeScript identifiers and resolve collisions deterministically.
  3. Support `--out=<path>` (default `<manifest-dir>/.tts/caps.ts`, creating `.tts/` if missing and writing atomically via temp file + rename) and `--check` (exiting `0` if file matches generated bytes, `1` if missing or different, `2` on invalid args/manifest).
  4. In `src/bin/tts-box/main.rs`, add `sync` subcommand dispatching to sibling `tts-dx sync ...` (propagating stdout, stderr, and exit code, and updating `HELP`/`USAGE`).
- **Patterns to follow:** `src/bin/tts-box/cli/mcp.rs` (deterministic schema emission from manifest/types), `src/bin/tts-box/cli/init.rs` (atomic file creation and summary output).
- **Test scenarios:**
  - Covers AE5: Running `tts-box sync` on `examples/payments-webhook/manifest.json`, `examples/tenant-mcp-hub/manifest.json`, and `examples/hono-api/manifest.json` produces byte-for-byte deterministic `.tts/caps.ts` files that each pass `tts check` and `tsc` with zero errors.
  - An actor importing `{ type ActorCaps, type ListenInJson, type HttpOut } from "./.tts/caps.ts"` compiles with `tts check`, runs under `tts-box host`, and passes `tts prove`.
  - `--check` exits `0` immediately after `sync`, exits `1` after adding a new `http` origin to `manifest.json`, and exits `1` when `.tts/caps.ts` does not exist yet.
  - Manifests with zero capabilities for an actor omit empty `Caps` interface (or emit only shared wire types) without emitting an invalid empty `Caps` rejected by `cps_caps.rs:816`.
  - Invalid manifest JSON, missing file, duplicate `--out`, or unknown flag exits `2` with diagnostic on stderr.
- **Verification:** `cargo test --test phase1_async_helpers_and_sync`.

### U7. Auto-Stamping `tts-box add --manifest` & `tts-box dev` Auto-Sync

- **Goal:** Eliminate manual `jq` stamp pasting on `tts-box add` and keep `.tts/caps.ts` automatically synchronized inside `tts-box dev` before `tts check` runs.
- **Requirements:** R13, R14
- **Dependencies:** U6
- **Files:**
  - Modify `src/bin/tts-box/pkg/add.rs`
  - Modify `src/bin/tts-box/cli/dev.rs`
  - Modify `src/bin/tts-box/main.rs`
  - Test `tests/phase1_async_helpers_and_sync.rs`
- **Approach:**
  1. In `src/bin/tts-box/pkg/add.rs`, add optional paired flags `--manifest=<path>` and `--box=<name>` (refusing with `Failed::Refused` / exit `2` if only one is passed, if `<manifest>` is unreadable/invalid JSON, or if `<name>` is not found in `manifest.boxes`).
  2. After resolving packages and computing `mark = stamp(...)`, atomically update `boxes[<name>].lockfile` in `<manifest>` using span-preserving JSON replacement (matching `cli/dev.rs:243-269`) written via sibling temp file + `rename`. If `<manifest-dir>/.tts/caps.ts` exists, invoke sibling `tts-dx sync <manifest>` so generated types stay current.
  3. In `src/bin/tts-box/cli/dev.rs`, add optional `--sync` flag; run sibling `tts-dx sync <manifest>` before `tts check` on startup and on `<manifest>` change whenever `--sync` is set OR `<manifest-dir>/.tts/caps.ts` already exists. If `sync` fails, log the error and keep the last known-good `tts-box serve` child running (identical to `tts check` failure handling).
- **Patterns to follow:** `src/bin/tts-box/cli/dev.rs:243-269,296-340`, `src/bin/tts-box/pkg/add.rs:161-270`.
- **Test scenarios:**
  - Covers AE6 (add path, Linux): `tts-box add <src> file:local.tgz --manifest=manifest.json --box=web` updates only `boxes[web].lockfile` to the printed SHA-256 stamp while preserving unrelated manifest keys and whitespace.
  - Passing `--manifest` without `--box` (or vice versa), or naming a nonexistent box, exits `2` without mutating `manifest.json`.
  - Covers AE6 (dev path, cross-platform): In a strict-actor project whose actor imports `./.tts/caps.ts`, adding a new `kv` store to `manifest.json` while `tts-box dev` is running triggers `sync` before `tts check`, reloads cleanly, and keeps the previous server alive if a broken manifest edit fails `sync`.
- **Verification:** `cargo test --test phase1_async_helpers_and_sync --test box --test slice25_init_dev_sse`.

### U8. Reference App Dogfooding (`examples/payments-webhook`) & Full Gate Verification

- **Goal:** Prove Phase 1 end to end on a real production reference app by generating `.tts/caps.ts` for `examples/payments-webhook`, refactoring its 200-line `handle()` into clean `async` helpers, and passing every workspace, formal, coverage, and simulator gate.
- **Requirements:** R7, R8, R10, R11, R12
- **Dependencies:** U5, U6, U7
- **Files:**
  - Modify `examples/payments-webhook/actor.ts`
  - Modify `examples/payments-webhook/actor.test.ts` (if helper exports change)
  - Create `examples/payments-webhook/.tts/caps.ts` (generated by `tts-box sync`)
  - Verify `tests/slice19_reference_apps.rs`
- **Approach:**
  1. Run `tts-box sync examples/payments-webhook/manifest.json` to emit `examples/payments-webhook/.tts/caps.ts`.
  2. Refactor `examples/payments-webhook/actor.ts` to import generated capability wire types where applicable and extract at least two clean `async` helper functions (e.g. `settleWebhookWithLedger(caps, ...)` and `buildSettlementRequest(...)`) so `handle()` is concise and readable while preserving identical observable behavior, invariants, and `__label<"pci">` sanitization.
  3. Verify `tts-box sync --check`, `tts check`, `tts test --compare-node`, `tts sim`, `tts prove --sarif --cert`, and `tests/slice19_reference_apps.rs` all pass.
- **Patterns to follow:** `examples/payments-webhook/actor.ts`, `tests/slice19_reference_apps.rs`.
- **Test scenarios:**
  - `tts-box sync --check examples/payments-webhook/manifest.json` exits `0`.
  - `tts prove --jobs=2 --sarif=/tmp/payments.sarif examples/payments-webhook/manifest.json` reports `VERIFIED` with `0` SARIF results and `pci` sanitizer audited.
  - `tests/slice19_reference_apps.rs` passes without modifying assertions.
- **Verification:** Full Verification Contract below.

---

## Verification Contract

| Gate | Command | Applies To | Pass Signal |
|---|---|---|---|
| Formatting | `cargo fmt --all -- --check` | PR1, PR2 | Exit 0 |
| Clippy | `cargo clippy --workspace --all-targets -- -D warnings` | PR1, PR2 | Exit 0, zero warnings |
| Rustdoc | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace` | PR1, PR2 | Exit 0 |
| Workspace tests | `cargo test --workspace && cargo test --doc` | PR1, PR2 | Exit 0 |
| Coverage gate | `cargo llvm-cov --workspace --fail-under-lines 90` | PR1, PR2 | `>= 90%` lines covered |
| Architecture TCB | `cargo atlas policy --policy .config/architecture.toml` | PR1, PR2 | `PASS`, 0 graph violations |
| Stage order | `cargo atlas stages --policy .config/architecture.toml --json \| jq -e '.violations \| length == 0'` | PR1, PR2 | Exit 0 |
| Core size budget | `cargo atlas delta --policy .config/architecture.toml main` | PR1, PR2 | Core token-lines `<= 50,500`, `tts-kernel` `+0` |
| Structural lint | `deslop-please --allow .deslop-please.allow` | PR1, PR2 | Exit 0, no new allow entries |
| Release build | `cargo build --release --locked --bin tts --bin tts-box --bin tts-dx` | PR1, PR2 | Exit 0, matching 40-char `--version` |
| Contract smoke & corpus | `node contract/smoke/run.mjs "target/release/tts run" && node contract/compare.mjs corpus "target/release/tts run"` | PR1, PR2 | Exit 0, 0 diffs |
| JS reference tests | `npm test` | PR2 | Exit 0 |
| Simulators (debug) | `cargo build && node sim/run.mjs --seeds=1..100 "target/debug/tts run" && node sim/run.mjs --host --seeds=1..30 target/debug/tts-box` | PR2 | Exit 0, 0 failed seeds |
| Examples check/test/sim/prove | `CLAUDE.md` check/test/sim/prove suite + `tts-box sync --check examples/payments-webhook/manifest.json` | PR2 | Exit 0, `VERIFIED`, `0` SARIF errors |
| Formal proofs | `./specs/node_modules/.bin/tsmodel check && ./scripts/verify-verus.sh && ./scripts/verify-lean.sh && cargo kani -p tts-kernel` | PR2 | All verified (`0 sorryAx`, `18/18` Kani, `143` Verus) |
| Packaging dry-run | `scripts/package-release.sh --skip-build --out=/tmp/p1-dist` + `scripts/install.sh --base-url=file:///tmp/p1-dist --no-toolchain` | PR1, PR2 | Exit 0, `SHA256SUMS` verified |

---

## Definition of Done

- **PR1 Done:** U1–U3 complete, all PR1 verification gates green, `tts-kernel` untouched, `[population].core <= 50,500`, zero contract files modified, no temporary/abandoned code left in the working tree.
- **PR2 Done:** Owner has approved Engine Contract v21 and Box Contract v25 diffs, U4–U8 complete, all PR2 verification gates (including `llvm-cov >= 90%`, `cargo atlas`, `deslop-please`, `node-driver.mjs` parity, `tts prove`, Verus/Lean/Kani/tsmodel) green, `examples/payments-webhook` refactored and passing, and no dead-end or experimental code remains in the diff.
