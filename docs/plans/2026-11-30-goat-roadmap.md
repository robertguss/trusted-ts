> [!NOTE]
> **Superseded on 2026-12-01** by [2026-12-01-goat-master-roadmap.md](2026-12-01-goat-master-roadmap.md). Kept for historical reference.

# `trusted-ts` Master 6-Phase Roadmap (v0.26 -> v1.0+)

Date: 2026-11-30
Baseline: Engine Contract v20 (`tts`) + Box Contract v24 (`tts-box`) at `v0.25.0` (commit `92a7fcb`, `49,420 / 50,500` core token-lines)
Active Phase 1 Implementation Plan: `docs/plans/2026-11-30-1256-feat-phase1-zero-friction-dx-plan.md`

---

## 1. North Star & Non-Negotiable Guardrails

**North Star:** Turn `trusted-ts` from a formally verified engine on a workbench into the category-defining TypeScript runtime developers cannot imagine working without — combining a deterministic zero-syscall VM, kernel-enforced npm sandboxes, push-button Z3 + taint proofs, and a full SQLite WAL into capabilities no V8/Node/Deno/Docker runtime can replicate: counterfactual production replay, prompt-injection-proof AI Code Mode, 10-second zero-glue sandboxing, real-time IDE proof squigglies, and self-hosted durable actors.

**Five Guardrails (Held Across Every Phase):**
1. **Stay 100% standard TypeScript & standard npm (`registry.npmjs.org` + `package-lock.json` v3).** No custom language syntax, no custom package registry, and every strict TypeScript program remains valid under standard `tsc` and Node 24 (`contract/node-driver.mjs`).
2. **Keep the `tts` VM tiny forever (`<= 45` opcodes, zero syscalls/I/O).** Currently `41` opcodes in `crates/tts-kernel/src/bytecode.rs`. Language ergonomics (`async` helpers, refusal hints) lower at compile time; real-world I/O stays in `tts-box`.
3. **Preserve the audited core TCB budget (`<= 50,500` core token-lines).** `.config/architecture.toml` tracks `[population].core = ["tts-kernel", "tts-engine", "tts-prove", "tts"]` at `49,420 / 50,500` today (`1,080` lines of headroom). `tts-kernel` stays frozen for DX features. Heavy DX, IDE, UI, and packaging surfaces live in sibling workspace companion crates **outside** `[population].core` with strict one-way dependency rules (`companion -> core`, never `core -> companion`).
4. **Contract-first governance (`CLAUDE.md`).** Work that does not alter `contract/contract.md` or `contract/boxes.md` ships directly. Any phase extending a contract begins with owner approval of the versioned contract diff and corresponding `trusted-ts-checks` pass-line update before implementation lands.
5. **Every proof, check, and red-team probe must earn its keep.** No Z3 check, taint rule, sandbox probe, simulator sweep, `tsmodel` spec, `Verus`/`Kani`/`Lean 4` proof, or coverage gate (`>= 90%` workspace line coverage via `cargo llvm-cov`) is done until a planted fault makes it fail.

---

## 2. Workspace & Companion-Crate Architecture

```mermaid
graph TD
    subgraph Core["Audited Core TCB ([population].core <= 50,500 token-lines)"]
        K["tts-kernel<br/>NaN-box, Buddy, Region, 41-op VM, NFA, Crypto, Seccomp<br/>Verus (143) + Kani (18) + Lean 4 (0 sorryAx)"]
        E["tts-engine<br/>Compiler, CPS, VM, Runtime, Sim, Test Runner"]
        P["tts-prove<br/>Z3 SMT Prover, Crossing Taint, SARIF, Certs"]
        T["tts + tts-box<br/>CLI Facade, Host, WAL, Listeners, Linux Sandbox"]
        K --> E --> P --> T
        K --> P
        K --> T
        E --> T
    end

    subgraph Companions["Sibling Companion Crates (outside [population].core, one-way deps)"]
        DX["tts-dx (Phase 1+)<br/>sync (.tts/caps.ts), shadow, bisect, repro,<br/>cage, learn->lock, codemode helpers"]
        ST["tts-studio (Phase 2)<br/>Zero-dep embedded Time-Travel Debugger & Flight Recorder UI"]
        LSP["tts-lsp (Phase 5)<br/>Live Proof/Taint LSP + tts mcp-dev server"]
        PK["tts-pack (Phase 6)<br/>Standalone self-verifying single-binary packer"]
    end

    T -. "sibling binary dispatch<br/>(same pattern as tts-box -> tts)" .-> DX
    T -. "sibling binary dispatch" .-> ST
    T -. "sibling binary dispatch" .-> PK
    DX --> E
    DX --> P
    DX --> T
    ST --> E
    ST --> T
    LSP --> E
    LSP --> P
    PK --> E
    PK --> P
    PK --> T
```

---

## 3. Master 6-Phase Sequence

| Phase | Name | Primary Deliverables | Contract Boundary | Companion Crates |
|---|---|---|---|---|
| **Phase 1** | **Zero-Friction Core DX & Ergonomics** | Companion crate boundary (`tts-dx`), `tts-box sync` (`.tts/caps.ts`), `tts-box add --manifest` auto-stamping, `dev` auto-sync, non-recursive `async` helpers, actionable refusal hints, zero-prereq installer (`tsgo` + `z3`) | PR1: none; PR2: Engine v21 + Box v25 | `crates/tts-dx` (new) |
| **Phase 2** | **Production Time Machine + Z3-Proved `migrate`** | Hash-chained WAL, `tts-box shadow`, `tts-box bisect`, `tts-box repro`, Z3-proved `export function migrate(old): State` + atomic snapshot migration, `tts-box studio` UI | Engine v22 + Box v26 | `crates/tts-dx`, `crates/tts-studio` (new) |
| **Phase 3** | **Verified Code Mode (`tts eval` / `tts-box codemode`)** | Single-shot `< 1 ms` VM execution for AI-generated TS, edge-injected tool secrets, compile-time `__label` prompt-injection non-interference across tools, transactional rollback + WAL audit trail | Engine v23 + Box v27 | `crates/tts-dx` |
| **Phase 4** | **10-Second Zero-Glue Adoption & macOS Parity** | `tts-box cage .` (built-in Fetch & `VirtualSocket` bridges), `tts-box learn` -> `tts-box lock` kernel policy synthesizer, 2-tier macOS sandboxing (Seatbelt SBPL + optional Linux microVM) | Box v28 | `crates/tts-dx` |
| **Phase 5** | **The Vericoding Flywheel** | `tts prove --emit-test`, `UNKNOWN` loop-invariant suggestions, signed Proof Attestations + `tts-box serve --require-attest`, `tts-lsp`, `tts mcp-dev` | Engine v24 + Box v29 | `crates/tts-lsp` (new) |
| **Phase 6** | **Universal Self-Hosted Platform & Day-2 Ops** | Actor-mediated WebSockets (`listen[].mode: "ws"`), `Caps.kv` TTL & CAS (`ifMatch`), literal-only `Caps.sql`, persisted durable timers & cron, `tts-box pack --standalone`, full MCP (`resources`/`prompts`/approvals), WAL shipping/restore, OTLP traces | Engine v25 + Box v30 | `crates/tts-pack` (new) |

Each phase after Phase 1 receives its own dedicated, file-level `ce-plan` immediately before execution starts so implementation units reflect the live codebase after the preceding phase lands.

---

## 4. Phase-by-Phase Blueprint

### Phase 1 — Zero-Friction Core DX & Ergonomics *(Detailed plan ready now)*
- **Implementation plan:** `docs/plans/2026-11-30-1256-feat-phase1-zero-friction-dx-plan.md`
- **Problem solved:** Eliminates hand-copied `Caps` wire types (`bad_answer` traps), manual `jq` SHA-256 stamp updates, 200-line monolithic `async handle()` functions, cryptic compiler refusals, and multi-step Node/`tsc`/`z3` installation friction, while locking in the companion-crate architecture before core token-lines exhaust `50,500`.
- **Exit criteria:** `tts-dx` companion crate established under `.config/architecture.toml` with core token-lines `< 50,500`; `tts-box sync --check` passes on generated `.tts/caps.ts` for multi-capability manifests; `tts-box add --manifest` updates stamps atomically; `examples/payments-webhook/actor.ts` refactored with non-recursive `async` helpers passing `tts check`, `tts test --compare-node`, `tts sim`, `tts prove`, and `contract/node-driver.mjs` parity; zero-prereq installer provisions `tts`, `tts-box`, `tts-dx`, `tsgo`, and `z3` verified by SHA-256.

### Phase 2 — Production Time Machine + Z3-Proved `migrate` *(Pillar A)*
- **Problem solved:** Makes deterministic VM + SQLite WAL visibly magical for Day-2 production engineering and closes the durable-actor schema-evolution cliff (`src/bin/tts-box/host/recovery.rs:140-158`).
- **Scope:**
  - **Hash-chained tamper-evident WAL (`src/bin/tts-box/wal.rs`):** Extend `wal_turns` with `prev_hash` + `row_hash` (SHA-256 over canonical turn record using `tts_kernel::crypto`) and upgrade `tts-box wal verify` to prove tamper-evidence and zero row deletion/reordering.
  - **`tts-box shadow <new-manifest> <prod-backup.db>` (`crates/tts-dx`):** Offline counterfactual replay of real production WAL turns through candidate actor code using recorded capability answers (zero live I/O), emitting behavioral status/body diffs, new `invariant()` catches/regressions, and fuel/memory deltas.
  - **`tts-box bisect` & `tts-box repro --seq=<n>` (`crates/tts-dx`):** Binary-search WAL history against a predicate and emit a standalone `< 30`-line `incident.test.ts` reproducing the exact turn (pre-state + trigger envelope + recorded capability answer) in `~1 ms` under `tts test`.
  - **Z3-proved durable state migrations (`crates/tts-engine`, `crates/tts-prove`, `src/bin/tts-box/host/recovery.rs`):** Support optional `export function migrate(old: PrevState): State` (Engine v22); `tts prove` discharges `forall s. prevInvariant(s) => invariant(migrate(s))`; `tts-box serve`/`host` runs `migrate` atomically on snapshot restore when snapshot schema version lags.
  - **`tts-box studio <manifest> <db>` (`crates/tts-studio`):** Zero-dependency embedded HTTP UI for sequence scrubbing, JSON state diffs, capability waterfalls, `__label` boundary inspection, and "Fork from seq #N" counterfactual injection.
- **Contract & proof gates:** Engine v22 (`migrate` export + Z3 migration obligation) + Box v26 (hash-chained WAL schema, `shadow`/`bisect`/`repro`/`studio`, recovery migration). Update `@tsmodel` `durability.ts` spec to model snapshot migration and hash-chain verification.
- **Exit criteria:** Planted WAL tampering fails `wal verify`; planted migration bug failing `invariant(migrate(s))` is falsified by `tts prove` with a concrete VM counterexample; `shadow` diffs 10,000 recorded turns offline in `< 500 ms` with zero network sockets opened; `repro` output passes `tts test`.

### Phase 3 — Verified Code Mode (`tts eval` / `tts-box codemode`) *(Pillar B)*
- **Problem solved:** Gives AI agent builders a `< 1 ms`, `8 KiB`, zero-V8-C++-glue TypeScript execution sandbox with compile-time proof against prompt-injection data exfiltration.
- **Scope:**
  - **`tts eval` (Engine v23):** Ephemeral single-shot strict-TS execution against a declared tool/capability schema, returning structured `{ ok, result, fuelUsed, peakBytes }` or `{ error, diagnostics }` under strict `--cap`/`--fuel`/`--alloc` bounds.
  - **`tts-box codemode` (Box v27 + `crates/tts-dx`):** Long-lived host endpoint (stdio + HTTP + MCP tool) accepting LLM-generated strict TS scripts against manifest-declared tools (`http[]`, `kv[]`, `crypto[]`, `boxes[]`, MCP upstream tools), enforcing:
    1. Host-edge secret injection (no token ever enters the VM).
    2. Compile-time `__label` non-interference before executing bytecode: sensitive tool outputs tagged with `__label` cannot flow to unapproved outbound tools or the script's return value unless passed through a manifest-approved sanitizer.
    3. Transactional rollback on failure + hash-chained WAL audit record of every executed script, input, and tool call.
- **Contract & proof gates:** Engine v23 (`tts eval` + script-mode taint checking) + Box v27 (`codemode` manifest block & protocol). Dedicated prompt-injection red-team suite (extending Wave 7's 21 taint exfiltration vectors to multi-tool Code Mode scripts).
- **Exit criteria:** `< 1 ms` median cold eval latency on small scripts; 100% of prompt-injection cross-tool exfiltration probes refused at compile time before instruction 0 executes; zero secrets reachable from VM memory.

### Phase 4 — 10-Second Zero-Glue Adoption & macOS Parity *(Pillar C + macOS)*
- **Problem solved:** Removes the 371-line boilerplate tax to sandbox an existing web app and eliminates the macOS `exit 2` adoption cliff without compromising security honesty.
- **Scope:**
  - **Built-in framework bridges (`src/bin/tts-box/entry.mjs` + `crates/tts-dx`):** Ship verified, stamp-bound built-in WinterCG Fetch and `VirtualSocket` bridges inside `tts-box` so Hono, Express, Fastify, Next.js, Astro, and SvelteKit apps need zero hand-written `adapter.mjs` glue.
  - **`tts-box cage <dir>` (`crates/tts-dx`):** Inspect `package.json`, scaffold minimal starter Z3-verified `policy.ts` + stamped `manifest.json` + `.tts/caps.ts`, and boot an existing app under Landlock + seccomp in one command.
  - **`tts-box learn -- <cmd>` -> `tts-box lock` (`src/bin/tts-box/sandbox/` + `crates/tts-dx`):** Linux `SECCOMP_RET_USER_NOTIF` / trace observation mode that records touched paths, TCP ports, and env vars, flags suspicious transitive-dependency accesses (`~/.npmrc`, `~/.ssh`, `/bin/sh`, IMDS), emits a minimal `manifest.json` `grant` block for human review, and locks it into irrevocable Landlock + seccomp enforcement.
  - **Honest 2-tier macOS sandboxing (`src/bin/tts-box/sandbox/macos/`):**
    - **Tier 1 (`macos-seatbelt`):** Built-in Seatbelt (SBPL) profile enforcing default-deny FS read/write, default-deny or port-scoped network, no arbitrary exec, env scrubbing, and `RLIMIT`s for `tts-box dev` and local boxes — explicitly labeled `macos-seatbelt` in `doctor`/`status` with its boundary vs. Linux Landlock+seccomp+cgroup.
    - **Tier 2 (`--vm` Linux parity on Apple Silicon):** Optional transparent microVM backend (`libkrun` / Apple `container` / Virtualization.framework) running the exact Linux `tts-box` binary with Landlock v6+ + seccomp-BPF + cgroup v2.
- **Contract & proof gates:** Box v28 (`cage`, `learn`/`lock`, built-in bridge modes, explicit macOS Tier 1/Tier 2 contract & `doctor` capability reporting). Red-team escape suite adapted for macOS Seatbelt CI runner.
- **Exit criteria:** Wrapping an untouched Hono and Express app takes 1 command (`tts-box cage .`) and zero hand-written `adapter.mjs` lines; `learn` flags a planted `~/.npmrc` probe in a test dependency; macOS CI runs real Seatbelt-confined box tests instead of only asserting `exit 2`.

### Phase 5 — The Vericoding Flywheel *(Pillar D)*
- **Problem solved:** Turns formal verification from a batch CLI step into a real-time editor + coding-agent loop and makes production cryptographically reject unproved code.
- **Scope:**
  - **`tts prove --emit-test[=<file>]` (`crates/tts-prove`):** Convert any VM-confirmed Z3 counterexample into a deterministic `export function test_z3_cex_<obligation>()` regression test runnable in `1 ms` under `tts test`.
  - **Loop-invariant candidate hints on `UNKNOWN` (`crates/tts-prove/src/exec/loop_inv.rs`):** When a loop fails to discharge automatically, synthesize candidate `/** @invariant ... */` expressions from loop-carried variables and `invariant(state)` conjuncts.
  - **Machine-verifiable Proof Attestations & `--require-attest` (`crates/tts-prove/src/cert.rs` + `src/bin/tts-box/`):** Emit canonical `proof.att.json` (with optional Ed25519 / Sigstore cosign signature) binding SHA-256 digests of `manifest.json`, every transitive `.ts` module, every box `.stamp`, Z3 verdict, taint audit, and OSV audit; `tts-box serve --require-attest=<path>` cryptographically refuses to boot on any 1-byte drift.
  - **`tts-lsp` (`crates/tts-lsp`):** Lightweight LSP server wrapping `tts check --json` and cached `tts prove` (`tts-prove-cache-v10+`) for inline taint-flow squigglies, Z3 counterexample hovers, and 1-click Quick Fixes (sanitizer wrap, regression test insertion, refusal rewrites).
  - **`tts mcp-dev` (`crates/tts-lsp`):** Dedicated vericoding MCP server exposing `check_actor`, `prove_actor`, `sim_actor`, `sync_caps`, `inspect_wal`, and `repro_seq` to coding agents.
- **Contract & proof gates:** Engine v24 (`--emit-test`, attestation schema) + Box v29 (`--require-attest` fail-closed boot enforcement).
- **Exit criteria:** 1-byte mutation to any actor `.ts`, `manifest.json`, or box `.stamp` causes `tts-box serve --require-attest` to refuse boot with exit `2`; LSP returns cached proof diagnostics in `< 100 ms` on warm cache; `--emit-test` generates a failing test that passes once the actor bug is fixed.

### Phase 6 — Universal Self-Hosted Platform & Day-2 Ops *(Pillar E + Ops)*
- **Problem solved:** Completes the self-hosted Durable Objects + Deno successor stack and enterprise Day-2 operations.
- **Scope:**
  - **Actor-mediated WebSockets (`listen[].mode: "ws"`):** Host-managed RFC 6455 upgrade, per-connection rate/frame limits, and hibernating actor messages (`ws_open`/`ws_message`/`ws_close`) enabling 100k concurrent room actors in `< 1 GiB` RAM.
  - **`Caps.kv` TTL & CAS (`ifMatch`) + SQL-injection-impossible `Caps.sql`:** Extend `src/bin/tts-box/host/kv_crypto.rs` with `ttlMs` and optimistic CAS; add per-actor/pool scoped SQLite (`Caps.sql`) where the compiler allows **only static string-literal SQL templates** with bound parameter arrays and `__label` taint checking.
  - **Persisted durable timers & cron (`src/bin/tts-box/host/timer.rs` + `wal.rs`):** Persist absolute `due_epoch_ms` in SQLite WAL (lifting the 24h in-memory cap) and support cron expressions in `schedule[]`.
  - **`tts-box pack --standalone` (`crates/tts-pack`):** Bundle compiled bytecode, manifest, and embedded Proof Attestation into a single self-verifying static binary for strict-actor services.
  - **Full MCP & Day-2 observability:** Add MCP `resources` (read-only actor state, WAL history, Proof Certificate), `prompts`, `notifications`, and host-enforced human-in-the-loop approval gates (`cli/mcp.rs`); add continuous WAL shipping/restore (`tts-box wal ship` / `wal restore`); add zero-dependency OTLP HTTP/JSON span export correlated with existing W3C `traceparent`.
- **Contract & proof gates:** Engine v25 (`Caps.sql` literal-template rule + `Caps.kv` TTL/CAS + WS envelopes) + Box v30 (WS listener, durable timers/cron, MCP resources/approvals, WAL ship/restore, OTLP). Model WS hibernation and durable timer recovery in `@tsmodel`.
- **Exit criteria:** Dynamic SQL string concatenation in `Caps.sql` is a compile-time refusal; durable timer survives `SIGKILL` and fires on schedule after restart; 10,000-socket WebSocket soak stays under RSS/FD budgets; standalone packed binary refuses to run if its embedded attestation is altered.

---

## 5. Planning Cadence

1. Execute **Phase 1** using `docs/plans/2026-11-30-1256-feat-phase1-zero-friction-dx-plan.md`.
2. Capture non-obvious engineering lessons into `docs/solutions/` as each phase ships.
3. Run a fresh, repo-grounded `ce-plan` before starting each subsequent phase (Phases 2 -> 6) so every implementation unit targets the exact post-merge code, contract version, and crate layout.
