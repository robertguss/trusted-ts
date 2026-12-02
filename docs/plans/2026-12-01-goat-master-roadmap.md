# `trusted-ts` Master Architecture Reset & `v1.0` Roadmap

## 1. Purpose & Operating Model

This Master Plan supersedes [2026-11-30-goat-roadmap.md](2026-11-30-goat-roadmap.md) as the **high-level architectural constitution and multi-phase map** from `v0.26.x` to `v1.0.0`.

- **How this roadmap executes**: Committed as the canonical multi-phase roadmap after owner approval on 2026-12-01. **Before coding begins on any phase (`Phase 0` through `Phase 4`), that phase gets its own dedicated, file-and-symbol-level deep implementation plan** grounded against the live repository state after the prior phase lands.
- **Core strategic shift**: Stop accumulating surface-level features and instead raise every existing layer to the **SQLite / TigerBeetle / seL4 standard** — airtight soundness, honest proof claims, zero stubbed DX tools, joyful strict TypeScript authoring, universal container/macOS portability, and a frictionless adoption wedge.

### Six Non-Negotiable Guardrails (Locked Across All Phases)

1. **Two Shipped Binaries Only (`tts` + `tts-box`)**: Embed `tts-engine` in-process inside `tts-box` (eliminating child `tts run` JSON-pipe serialization) and convert `tts-dx` and `tts-studio` into **library-only companion crates** outside `[population].core` linked directly into `tts-box` (eliminating 4-binary sprawl and 3× duplicated SQLite WAL readers while keeping `cargo atlas` TCB boundaries enforced).
2. **Frozen L7 Edge Scope + Minimal Dependencies (`rustls` + `libc`)**: Freeze `listen/` and `net/` feature scope completely (zero new reverse-proxy features), keep direct Cargo runtime dependencies minimal (`libc`, `rusqlite`, `rustls`, `landlock`), and surgically fix + fuzz all HTTP/1.1 wire, TLS, connection-cap, DNS-worker, and pool-poisoning bugs.
3. **Tiny Deterministic VM Forever (`<= 45` opcodes, currently `41`, zero syscalls)**: Language ergonomics lower at compile time in `tts-engine`; all I/O stays host-brokered in `tts-box`.
4. **Zero-Friction Typechecking Trajectory**: Stage 1 bundles SHA-256-verified `tsgo` + `z3` in GitHub Releases (`install.sh` default-on `--with-toolchain` + automated Homebrew hashes) so clean-room installs work immediately; Stage 2 implements a native strict-subset typechecker over `oxc_ast` in `tts-engine` (`tsgo`/`tsc` kept as a CI differential oracle) so `tts` has zero runtime Node/`tsgo` dependency.
5. **100% Proof Honesty & Zero "Checkbox Theater"**: Never claim a theorem proves Rust implementation code when it models an abstract predicate. Every soundness bound fails closed (`UNKNOWN` / refusal, never `VERIFIED`), and no CLI command, template, or proof check merges until it works end-to-end on real `async` capability-using actors and fails on a planted regression.
6. **Contract-First Governance ([CLAUDE.md](../../CLAUDE.md))**: Any phase extending [contract.md](../../contract/contract.md) or [boxes.md](../../contract/boxes.md) begins with explicit owner approval of the versioned contract diff and `trusted-ts-checks` conformance update before implementation lands.

---

## 2. Target Architecture & Phase Progression

### Target Workspace & Binary Topology (Post-Phase 0)

```mermaid
flowchart TD
    subgraph Core["Audited Core TCB (population.core)"]
        K["tts-kernel (lib)<br/>OS-page-aware Arena/Region, NaN-box,<br/>41-op VM, NFA, Crypto, Seccomp<br/>Verus + Kani + Lean 4"]
        W["tts-wal (lib)<br/>WalStore, WalReader,<br/>StrictVerifyReader, HashChain"]
        E["tts-engine (lib)<br/>oxc Parser + Native Typechecker,<br/>CPS, VM, In-Process Runtime, Sim, Test Runner"]
        P["tts-prove (lib)<br/>Sound Z3 Prover, Heap-Aware Taint,<br/>SARIF, Attestations"]
        K --> W
        K --> E --> P
        K --> P
    end

    subgraph Companions["Non-Core Library Crates (outside population.core)"]
        DX["tts-dx (lib)<br/>sync, shadow, bisect,<br/>async repro, cage"]
        ST["tts-studio (lib)<br/>Cached Pooled Time-Travel Server & UI"]
        LSP["tts-lsp (Phase 4)<br/>Live Check/Taint/Proof LSP"]
        W --> DX
        E --> DX
        W --> ST
        E --> ST
        DX --> ST
        E --> LSP
        P --> LSP
    end

    subgraph Binaries["Two Shipped Binaries"]
        B1["tts (bin)<br/>run | check | test | sim | prove | eval"]
        B2["tts-box (bin)<br/>In-Process Engine Host, Async WAL Writer,<br/>Edge Listeners, Portable Sandbox,<br/>sync | shadow | bisect | repro | studio"]
    end

    P --> B1
    E --> B1
    W --> B2
    E --> B2
    P --> B2
    DX --> B2
    ST --> B2
```

### Master Sequence & Promotion Gates

| Phase | Name | Primary Outcomes | Expected Contract Bump | Gate Unlocked |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 0** | **Freeze, Truth Calibration, 2-Bin Host & HTTP Wire Fixes** | Honest proof/audit docs; `tts-dx` + `tts-studio` folded into `tts-box` as lib crates; in-process `tts-engine` inside `tts-box`; unified `tts-wal` reader; surgical HTTP/1.1, `1xx` pool, `503` TLS, DNS-thread & SSE fixes | Box v27 (in-process `tts-engine` & subcommands) | Internal Baseline |
| **Phase 1** | **Soundness, Concurrency & Kernel Hardening** | 16K/64K `linux-aarch64` OS-page alignment; `Region::join` 32-bit guard; per-actor `async` mailbox serialization across `await`; all 9 `tts prove` under-approximations closed; heap-aware `__label` taint + explicit `/** @sanitizer */` | Engine v23 + Box v28 | Trust & Soundness Complete |
| **Phase 2** | **Joyful Strict TypeScript, Real Examples & Zero-Prereq DX** | 94-property ban reduced to prototype-pollution keys; compile-time `obj[k]`/`str[i]` refusal; open wire objects & `Map`/`Set` snapshots; `Caps.kv` `putIfAbsent`/CAS + de-toyed examples; real `async` `repro`, `sync`, `studio`, `dev`; bundled `tsgo`+`z3` + native `oxc_ast` subset typechecker | Engine v24 + Box v29 | **Gate A: Technical Preview** |
| **Phase 3** | **Container/Cloud Portability, macOS Sandbox & WAL Scale** | Direct cgroupfs v2 + container fallback (zero `systemd --user` wall); Landlock `BestEffort` (`Linux >= 5.15`); `macos-seatbelt` local dev parity; non-blocking framed box IPC + per-request fault isolation; dedicated async WAL group-commit thread + `O(1)` `kv.put` + timer-safe snapshots | Box v30 | Production Ops Ready |
| **Phase 4** | **Embeddable Code Mode Wedge, Zero-Glue `cage` & `tts-lsp`** | `tts eval` + `tts-box codemode` + Rust crate & `@trusted-ts/vm` Node N-API SDK; built-in Fetch/`VirtualSocket` bridges + `tts-box cage`; `tts prove --emit-test`; `tts-lsp`; signed `proof.att.json` + `--require-attest` | Engine v25 + Box v31 (**Frozen `v1.0`**) | **Gate B: Broad `v1.0` Launch** |

---

## 3. Phase-by-Phase Blueprint

### Phase 0 — Feature Freeze, Truth Calibration, 2-Binary In-Process Consolidation & HTTP Hardening

**Why first**: Before changing language or prover semantics, we stop feature drift, make every public claim 100% accurate, collapse unnecessary process/binary boundaries, and patch acute network/pool vulnerabilities in `tts-box`.

1. **Documentation & Proof-Claim Calibration**:
   - Sync stale contract/crate counts and `app/` limits across [README.md](../../README.md), [SECURITY.md](../../SECURITY.md), [stability.md](../stability.md), [security-model.md](../security-model.md), [security-audit-v1.0.md](../security-audit-v1.0.md), and [ecosystem-compatibility.md](../ecosystem-compatibility.md) (including removing nonexistent `Caps.crypto` `randomBytes`, fixing stale `ptr::read_volatile` audit text, and adding `shadow`/`bisect`/`repro` to `tts-box --help` in [src/bin/tts-box/main.rs](../../src/bin/tts-box/main.rs)).
   - Clearly distinguish **code-verified proofs** (Verus `verus_kernel!`, Lean [Crossing.lean](../../lean/TtsProofs/Crossing.lean) & [StackSafety.lean](../../lean/TtsProofs/StackSafety.lean), Kani [seccomp.rs](../../crates/tts-kernel/src/seccomp.rs) & [value.rs](../../crates/tts-kernel/src/value.rs)), **finite protocol specs** (`@tsmodel` `specs/*.ts`, removing unmodeled `schedule[]`/`wal_kv` claims until modeled), and **conceptual meta-models** ([Verify.lean](../../lean/TtsProofs/Verify.lean)). Rename "taint non-interference" to **explicit-flow crossing-taint analysis**, and add differential runtime tests covering `-0.0` literals and `> 8`-field `present`-map objects in [tests/lean.rs](../../tests/lean.rs).
2. **2-Binary Consolidation & In-Process `tts-engine` Host**:
   - Remove `crates/tts-dx/src/main.rs` and `crates/tts-studio/src/main.rs`; keep `tts-dx` and `tts-studio` as non-core library crates linked directly into `tts-box` ([Cargo.toml](../../Cargo.toml), [.config/architecture.toml](../../.config/architecture.toml), [package-release.sh](../../scripts/package-release.sh), [install.sh](../../scripts/install.sh)).
   - Replace child `tts run` spawning (`host/`, `replay.rs`, `wal_verify.rs`) with in-process `tts_engine::runtime::Runtime` execution, eliminating redundant `.ts` compilations, pipe context switches on `Caps.kv`/`crypto`/`timer`/`peer`, and intermediate line serialization overhead.
   - Consolidate the 3 duplicated SQLite WAL schema/reader modules into `crates/tts-wal`, removing `shallow-module tts::wal` from [.deslop-please.allow](../../.deslop-please.allow).
3. **Surgical HTTP/1.1, TLS, Pool & Stream Fixes (Scope Frozen)**:
   - **Outbound (`src/bin/tts-box/net/http.rs`, `host/calls.rs`)**: Loop past `1xx` (`100`/`102`/`103`) interim responses before reading the final response so `1xx` headers can never poison `HttpPool`; reject dual `Transfer-Encoding` + `Content-Length`, non-`chunked` `Transfer-Encoding` tokens, and `+`-signed hex chunk lengths; refresh per-syscall socket deadlines against Slowloris drips; and bound live outbound DNS/connect OS threads independently of logical deadline expiry.
   - **Inbound (`src/bin/tts-box/listen/*`, `host/calls.rs`, `entry.mjs`)**: Cap uncounted `503` overload sockets *before* allocating `rustls::ServerConnection`; make chunked-upload parsing incremental (`O(N)` instead of `O(N²)`) and handle `Expect: 100-continue`; upgrade per-IP rate-limit eviction to `O(1)` LRU; promote matched MCP sessions to MRU so `initialize` floods cannot evict active sessions; validate `streamIterable` objects and cap `streamResponse` buffers in `entry.mjs`; and count `held.streams.len()` inside `Host::ask` `waiting` bounds.

**Phase 0 Exit Criteria**: Only `tts` and `tts-box` binaries are produced; zero child `tts run` processes are spawned by `tts-box`; planted `103 Early Hints` pool-poisoning, `8 MiB` chunked upload, `503` TLS flood, and mid-stream SSE validation regression tests pass.

---

### Phase 1 — Soundness, Concurrency & Kernel Hardening (The Trust Foundation)

**Why second**: With a clean in-process host, we lock down every kernel memory, async concurrency, SMT prover, and crossing-taint invariant before expanding language ergonomics.

1. **Kernel OS-Page Alignment & Memory Bounds (`crates/tts-kernel/`)**:
   - Replace hardcoded `PAGE = 4096` assumptions across `arena.rs` and `region.rs` with runtime `max(4096, sysconf(_SC_PAGESIZE))` alignment (updating Verus specs accordingly) so 16 KiB / 64 KiB `linux-aarch64` kernels never panic on `madvise(MADV_DONTNEED)` or zero neighbour actors sharing an OS page.
   - Guard `total <= u32::MAX as usize` in `Region::join` returning `End::Memory`, reconcile `Region::map` `MAX_BYTES + spare` with Verus `Region::addressable()`, add Kani harnesses for `map.rs` hash-table probing and `object.rs` UTF-16 slices, harden `crypto.rs::ct_eq` to branchless bitwise comparison, and expand `kani_regex_nfa` beyond 2-character patterns.
2. **Per-Actor `async` Mailbox Serialization (`contract.md`, `node-driver.mjs`, `tts-engine`, `router.rs`)**:
   - Eliminate silent lost-update races across `await`: while an actor has an active workflow suspended at `await`, newly arriving external/peer/schedule envelopes queue in that actor's bounded mailbox until the workflow completes or rolls back (horizontal concurrency scales via `pools`). Align `cps.rs`, [node-driver.mjs](../../contract/node-driver.mjs), `tts-prove`, `specs/flow.ts`, and [Verify.lean](../../lean/TtsProofs/Verify.lean) on one exact semantics, and trim peak state memory overhead during `invariant` checks.
3. **Close All 9 `tts prove` Soundness Under-Approximations (`crates/tts-prove/`)**:
   - Fail closed (`UnwindPath` -> `UNKNOWN`, never `SymVal::Null`) when `State` or `MessageType` depth exceeds `6`.
   - Guard `SymNum` finite ops against IEEE-754 overflow (`> Number.MAX_VALUE`), model precision loss outside safe integers conservatively, and fix `1.0 / (-0.0)` + `Object.is(-0, +0)`.
   - Model `JSON.parse` with open-world property lookup and mixed arrays (never empty `{}` or `string[]`-only).
   - Over-approximate or emit `UnwindPath` on symbolic keys in `Object.fromEntries` and `{ ...rest }` `ObjOmit`.
   - Preserve `SymArr::Symbolic` `writes`/`pushed` constraints across `.unshift`, `.shift`, `.splice`, `.toSpliced`, and `.with`, and preserve true element types in `SymArr::inferred_origin`.
   - Replace `discover_mod_set`'s bounded `dry_limit = 32, unwind = 2` dry-run with a sound transitive static bytecode + callee slot/heap write-set pass (including optional-field `present` havocing).
   - Reconcile UTF-16 code-unit lengths vs. Z3 Unicode scalar lengths and fix `JSON.stringify` cycle detection across optional/choice fields.
4. **Heap-Aware `__label` Taint & Explicit Sanitizers (`meta_taint.rs`, `meta.rs`)**:
   - Add an abstract heap (`ObjId -> TaintCell`) so nested writes (`out.items.push(secret)`, `out.nested.x = secret`), aliases (`const b = a; b.x = secret`), and helper parameter mutations propagate taint soundly.
   - Require an explicit `/** @sanitizer */` JSDoc tag on functions that strip `__label` brands instead of auto-trusting any helper whose return type omits a parameter label.

**Phase 1 Exit Criteria**: All 9 planted unsoundness witnesses fail `tts prove` (`FALSIFIED` or `UNKNOWN`, never `VERIFIED`); nested/aliased taint-leak probes fail `tts prove`; concurrent webhook load loses `0` settlements; simulated 16K/64K page alignment tests + Verus + Kani + Lean pass cleanly.

---

### Phase 2 — Joyful Strict TypeScript, Real Examples & Zero-Prereq Toolchain *(Unlocks Gate A)*

**Why third**: Once the foundation is sound, we remove the authoring cliffs that make developers bounce, eliminate toy 2-item state hacks in examples, finish `repro`/`sync`/`studio`/`dev` for real, and ship true zero-prerequisite onboarding.

1. **Unlock Natural Strict TypeScript & Real-World JSON (`crates/tts-engine/src/compiler/`)**:
   - **Fix the 94-property-name ban**: Restrict `REFUSED_PROPERTIES` to true prototype hazards (`__proto__`, `constructor`, `prototype`, `__defineGetter__`, `__defineSetter__`, `__lookupGetter__`, `__lookupSetter__`) so `sub` (JWTs), `values`, `keys`, `entries`, `at`, `link`, `search`, `filter`, `sort`, `match`, `with`, `flat`, `trim`, `fromEntries`, etc. work on plain objects, destructuring, and wire schemas.
   - Support quoted string-literal keys (`{ "content-type": "application/json" }`), `return await ...`, `catch (err: unknown)`, standalone `m.keys()`/`m.values()`/`m.entries()`, and compile-time erased type-alias/interface generics.
   - Refuse dynamic plain-object/string bracket indexing (`obj[k]`, `str[i]`) at **compile time** in `tts check` with rewrite hints, report **multiple** `tts` refusals per file instead of stopping at refusal #1, preserve multi-line `tsc` mismatch context, and support opt-in open wire object schemas + deterministic `Map`/`Set` snapshot serialization.
2. **Upgrade `Caps.kv` & De-Toy All Flagship Examples and Templates**:
   - Add atomic `putIfAbsent` / `cas` (`expectedValue`) and optional `ttlMs` to `Caps.kv`, and add `parse: "base64"` + non-UTF-8 fidelity on outbound `Caps.http`.
   - Rewrite [examples/payments-webhook/actor.ts](../../examples/payments-webhook/actor.ts), [examples/tenant-mcp-hub/tenant.ts](../../examples/tenant-mcp-hub/tenant.ts), [examples/ops-desk/board.ts](../../examples/ops-desk/board.ts), and `mcp_actor.ts` to use unbounded `Caps.kv` state without 2-item or 12-ticket caps.
3. **Finish `repro`, `sync`, `bisect`, `shadow`, `studio`, and `dev` to Production Grade**:
   - **Real `tts-box repro`**: Add deterministic async workflow test execution with scripted capability answers in `tts test` so `repro` executes real `async function handle` (and multi-step `--workflow` chains) and asserts the recorded reply/error/invariant outcome.
   - **Real `tts-box sync`**: Emit full `json`/`text`/`base64` `Caps.http` signatures and extract exact typed `Caps.peer` signatures from peer actor ASTs so all examples consume generated `.tts/caps.ts` directly.
   - **Scalable `studio`, `bisect`, `shadow`, and `dev`**: Use SQL `LIMIT/OFFSET`, `GROUP BY`, and snapshot-bounded range queries instead of loading entire WAL tables into RAM; cache compiled `HeadlessHost` actors across Studio requests on a bounded thread pool; surface suspended CPS frame state in diffs; add debounced `AbortController` scrubbing + capability waterfalls + taint badges in Studio UI; and replace `dev.rs`'s 150ms SHA-256 polling loop and naive string splitter with mtime/OS-event watching and `oxc_parser` import discovery.
4. **Zero-Prerequisite Packaging + Native Subset Typechecker**:
   - Upload SHA-256-verified `tsgo-${TARGET}`, `z3-${TARGET}`, and `TOOLCHAIN_SHA256SUMS` in `.github/workflows/release.yml`, default `WITH_TOOLCHAIN=1` in `scripts/install.sh`, auto-populate SHA-256s + `depends_on "z3"` in `packaging/homebrew/trusted-ts.rb`, and remove `current_exe()` ancestor `node_modules` leakage.
   - Implement a native strict-subset typechecker over `oxc_ast` in `tts-engine` (verified differentially against `tsgo` across corpus and simulator suites) so `tts` runs with zero external Node/`tsgo` dependency.

**Phase 2 Exit Criteria (Unlocks Gate A — Technical Preview)**: Clean-room Ubuntu 24.04 & macOS installs (with zero preinstalled Node/Rust/Z3) pass `init` -> `check` -> `test` -> `sim` -> `prove` -> `dev`; JWT/Stripe/GitHub JSON schemas with `sub`/`values`/`keys`/`link` compile cleanly; `repro` reproduces real `async` bugs that fail until fixed.

---

### Phase 3 — Container/Cloud Sandbox Portability, macOS Parity & High-Throughput WAL

**Why fourth**: Before broad production adoption, Linux boxes must run inside standard containers and LTS distros, Mac developers need local box parity, and SQLite WAL `fsync`s must not stall network I/O.

1. **Docker, Kubernetes, Cloud & LTS Kernel Sandbox Portability (`src/bin/tts-box/sandbox/`, `pkg/`)**:
   - Replace mandatory `systemd-run --user` / `systemctl --user` with 3 explicit, `doctor`-reported Linux resource modes: (1) direct cgroupfs v2 subtree writes when delegated, (2) `systemd-run --user` when present, and (3) container-bounded mode (`RLIMIT` + V8 `--max-old-space-size` + seccomp thread cap inside Docker/K8s/Fly.io). Remove the hidden `"addressSpace": 2147483648` bypass from `examples/hono-api/manifest.json` and `examples/express-app/manifest.json`.
   - Switch Landlock from `HardRequirement` on `ABI::V6` (`>= 6.12`) to `CompatLevel::BestEffort` across ABI v1–v6 (supporting Ubuntu 22.04/24.04 LTS, Debian 12, RHEL 9, and AL2023 while reporting active ABI in `doctor` and offering `limits.minLandlockAbi`).
   - Support `mise`/`volta`/distro Node 22+ & npm layouts, include `/etc/ssl/certs` and `/etc/pki` read-only TLS roots where needed, and drop file capabilities before `tts-box run`.
2. **Honest macOS Local Sandbox (`macos-seatbelt`)**:
   - Add default-deny Seatbelt (SBPL) confinement on macOS (blocking `$HOME`/SSH/cloud credentials, workspace writes, child `execve`, and ungranted sockets), labeled `macos-seatbelt` in `doctor`/`status`, so Mac developers can run `hono`/`express` boxes locally without `exit 2`.
3. **Non-Blocking Framed Box IPC & Per-Request Fault Isolation (`entry.mjs`, `host/calls.rs`)**:
   - Replace blocking `writeSync(1, ...)` single-pipe Base64 IPC with non-blocking length-prefixed framing and per-request cancellation/frame-drop so one timed-out or oversized request on a shared box fails only itself rather than `SIGKILL`ing healthy in-flight requests.
4. **Dedicated Async WAL Group-Commit & Timer-Safe Compaction (`crates/tts-wal`, `host/`)**:
   - Move SQLite `synchronous = FULL` batch `fsync` commits onto a dedicated writer thread (waking the poll loop via pipe) so disk flushes never stall network I/O.
   - Replace the `O(N_keys)` `SUM(LENGTH(...))` scan on every `Caps.kv` `put` with `O(1)` incrementally tracked counters.
   - Persist pending `Caps.timer` schedules and suspended frames cleanly in snapshots so long-lived timers never trigger quiescence livelocks, and replace row-by-row `DELETE` loops + `PASSIVE` checkpoints with range `DELETE WHERE seq <= ?` + `RESTART`/`TRUNCATE` checkpoints.

**Phase 3 Exit Criteria**: Unprivileged Docker + Ubuntu 24.04 + macOS CI jobs pass live Hono/Express confinement red-team suites; a 1-hour `Caps.timer` under sustained load compacts in `O(1)`; `c=64` durable Tier D p99 latency drops significantly.

---

### Phase 4 — The Killer Adoption Wedge: Embeddable Verified Code Mode, Zero-Glue `cage` & `tts-lsp` *(Unlocks Gate B / `v1.0.0`)*

**Why fifth**: With a rock-solid, portable, ergonomic core, we package the 5-minute adoption wedge and real-time editor experience that turn `trusted-ts` into a category-defining `v1.0`.

1. **Embeddable Verified Code Mode (`tts eval`, `tts-box codemode`, Rust & `@trusted-ts/vm` Node SDK)**:
   - `tts eval`: `< 1 ms`, `~5 KiB` ephemeral strict-TS execution returning `{ ok, result, fuelUsed, peakBytes }`.
   - `tts-box codemode`: stdio / HTTP / MCP endpoint executing LLM-authored TypeScript across declared tools with host-edge secret injection, compile-time `__label` exfiltration refusal before instruction `0`, transactional rollback, and hash-chained WAL audit trails.
   - Public Rust embedding API + thin Node N-API package (`@trusted-ts/vm`) so AI-agent and SaaS teams can embed verified TypeScript execution into existing Node/Rust stacks without adopting `tts-box serve` as their web server.
2. **Zero-Glue Framework Sandboxing (`tts-box cage`)**:
   - Embed verified WinterCG Fetch (`app.fetch`) and `VirtualSocket` (`IncomingMessage`/`ServerResponse`) bridges directly inside `tts-box` (`entry.mjs`) so Hono, Express, Fastify, Astro, SvelteKit, and Next.js require **zero** hand-written `adapter.mjs` glue, paired with `tts-box cage <dir>` one-command scaffolding.
3. **Vericoding Editor Loop & Cryptographic Boot Attestation (`tts-lsp`, `--emit-test`, `--require-attest`)**:
   - `tts prove --emit-test` (converting VM-confirmed Z3 counterexamples into runnable `tts test` cases) + candidate `/** @invariant ... */` synthesis hints on `UNKNOWN`.
   - Companion crate `crates/tts-lsp`: `< 100 ms` inline diagnostics, refusal Quick Fixes, taint flow traces, and cached Z3 counterexample hovers.
   - Signed Proof Attestations (`proof.att.json` binding SHA-256 digests of `manifest.json`, transitive `.ts` modules, box `.stamp`s, Z3 `VERIFIED` verdicts, taint + OSV audits) enforced fail-closed at startup via `tts-box serve --require-attest=<file>`.

**Phase 4 Exit Criteria (Unlocks Gate B — Broad `v1.0.0` Launch)**: `< 1 ms` cold `tts eval` / `@trusted-ts/vm` execution blocking 100% of prompt-injection exfiltration vectors before instruction `0`; `tts-box cage .` wraps untouched Hono/Express apps with zero `adapter.mjs`; 1-byte mutation fails `--require-attest`; extended 10× seed fuzzing + multi-hour `c=64` chaos soak complete with `0` regressions; freeze `Engine Contract v25` + `Box Contract v31` as **`v1.0.0`**.

---

## 4. Explicitly Cut / Frozen Past `v1.0`

To prevent scope creep from diluting quality, the following are **explicitly out of scope for `v1.0`**:
- Custom RFC 6455 WebSocket server (`listen[].mode: "ws"`).
- Custom `Caps.sql` SQL parser/engine (`Caps.kv` + sandboxed `better-sqlite3`/`pg` boxes already cover relational storage).
- Custom WAL shipping/replication (`wal ship`/`restore`), custom OTLP span exporters, and `tts-pack` single-binary bundlers.
- Any new L7 reverse-proxy features in `listen/` (ACME, HTTP/3, WAF, load balancing).
