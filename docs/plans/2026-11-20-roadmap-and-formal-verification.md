# `trusted-ts` Implementation Roadmap & Verification Plan

Date: 2026-11-20  
Baseline: Engine Contract v1 (`tts`) + Box Contract v3 (`tts-box`) at commit `9dceca7`

---

## 1. North Star & Non-Negotiable Guardrails

**North Star**: Build a TypeScript runtime and capability platform for an era where AI writes implementation code, humans audit only small declarative contracts (`manifest.json`, crossing types, and short `invariant()` functions), and npm packages are quarantined in zero-trust boxes that neutralize supply-chain worms (Shai-Hulud et al.).

**Four Guardrails (Held Across Every Milestone)**:
1. **Stay 100% standard TypeScript & standard npm (`registry.npmjs.org` + `package-lock.json` v3).** No custom language syntax, no custom IDE plugins, and no custom package registry.
2. **Keep the `tts` VM tiny forever (~40–45 opcodes, zero syscalls/I/O).** All real-world capabilities (boxes, HTTP, timers, SQLite durability) live in `tts-box` / `tts-host`. Ergonomic TypeScript features lower to existing bytecodes at compile time.
3. **Respect the Contract Rule (`CLAUDE.md`).** Milestones that do not alter `contract/contract.md` or `contract/boxes.md` ship directly. Milestones that change or extend a contract begin with a contract + pass-line PR in `trusted-ts-checks` approved by the owner before engine code changes.
4. **Every check and proof must earn its keep.** No simulator change, `reach.c` probe, `Atlas` rule, `Kani` harness, `Verus` proof, `tsmodel` spec, or `Lean 4` theorem is done until planting one fault or dropping one rule makes it fail.

---

## 2. Immediate Execution Plan (Milestone 0 — Start Here, Zero Contract Changes)

Milestone 0 fixes the defects uncovered in the audit, splits out the pure memory/BPF kernel crate, and wires the foundational verification gates—all **without changing Contract v1 or Box Contract v3**.

### PR 0.1 — Fix Engine Fuel, String-Literal Loop Allocation & Parser Nesting Guard
- **Contract impact**: None (Contract v1 preserved).
- **Files**: `src/engine/object.rs`, `src/engine/interp.rs`, `src/compiler/emit.rs`, `src/compiler/mod.rs`, `src/overflow.rs`, `src/main.rs`, `tests/fuel.rs`, `tests/region.rs`, `tests/protocol.rs`.
- **Work**:
  1. **`Op::Push` $O(n)$ fuel**: Remove unconditional `*fuel -= len as i64 / 64` from `Op::Push` (`interp.rs:353`) and subtract copy fuel inside `Region::push` (`object.rs:188`) **only when `len == room` reallocates and copies**, covering both `a.push(v)` and `a[a.length] = v`.
  2. **Constant deduplication & per-turn `Op::Text` caching**: Deduplicate `program.numbers`, `program.texts`, and `program.shapes` in `emit.rs`. Cache evaluated `Op::Text` `Value`s once per turn inside `Machine` so first evaluation still charges `Meter::allocate` against `--alloc` (satisfying `contract.md` §5 and `tests/region.rs:51`), while subsequent iterations in a `while` loop allocate zero bytes.
  3. **Safe nesting limit replacing `SIGSEGV`**: Pre-scan token delimiter nesting depth (`(`, `[`, `{`) before `oxc_parser::Parser::parse` (which otherwise overflows the native Rust call stack on 50,000 nested `(` in `tests/protocol.rs:398`) and bound recursion depth in `allow.rs`, `emit.rs`, and `constant()`. Delete `src/overflow.rs` so library callers of `tts::compiler::compile` are protected without `unsafe` signal handlers.
- **Done when**: A 300,000-iteration read-only `while` loop comparing `s === "stop"` succeeds under `--cap=65536`; `a.push(v)` and `a[a.length] = v` consume matching $O(n)$ fuel; `tests/protocol.rs` passes with `overflow.rs` deleted; all 13 CI gates pass.

### PR 0.2 — Harden Seccomp 64-Bit Checks, Dead-Box Pipe Cleanup, CI & `README.md`
- **Contract impact**: None (enforces Box Contract v3 §2.5 more tightly).
- **Files**: `src/bin/tts-box/filter.rs`, `src/bin/tts-box/host.rs`, `tests/common/reach.c`, `tests/lock.rs`, `tests/host.rs`, `.github/workflows/ci.yml`, `README.md`.
- **Work**:
  1. **64-bit seccomp argument validation**: In `filter.rs:290`, assert `high32(arg) == 0` (`offset = 16 + 8 * argument + 4`) on every checked syscall argument, and restrict `SYS_clone` (`filter.rs:25`) to an explicit allow-mask of standard thread flags rather than only checking that `CLONE_THREAD | CLONE_FILES` bits are set. Add a 64-bit high-word probe to `reach.c` and `tests/lock.rs`.
  2. **Dead-box descriptor & buffer release**: Change `Held::input` and `Held::output` in `host.rs` to `Option<...>` (like `Held::error`) and drop `input`, `output`, and `error` inside `Host::kill` (`host.rs:136`) so pipe FDs and 64 KiB+ buffers are freed immediately upon killing a box.
  3. **Hermetic OOM test, PR CI & `README.md`**: Isolate `a_box_that_takes_all_its_memory_is_ended_alone` (`tests/host.rs:481`) from concurrent runs on the same machine, add `pull_request` triggers to `.github/workflows/ci.yml`, and write a concise `README.md` explaining the thesis and architecture.
- **Done when**: The 64-bit high-word probe in `reach.c` succeeds unlocked and gets `EPERM` under `tts-box run` (and passes if the high-word BPF check is temporarily removed); all 13 CI gates pass.

### PR 0.3 — Extract `crates/tts-kernel` & Wire `Atlas`, `Bolero + Kani`, and `@tsmodel/tsmodel`
- **Contract impact**: None (internal workspace refactor + CI gates).
- **Files**: `Cargo.toml`, `crates/tts-kernel/`, `src/`, `.config/architecture.toml`, `specs/`, `.github/workflows/ci.yml`.
- **Work**:
  1. **Break `compiler ↔ engine` circular dependency**: Extract zero-dependency core primitives (`value.rs`, `arena.rs`, core `region.rs`, `object.rs`, `names.rs`, `bytecode.rs`, `image.rs`, and pure cBPF program generation from `filter.rs`—~850 lines) into `crates/tts-kernel` with zero external crates beyond `libc`. Consolidate duplicated protocol constants (such as `MAX_ID = 9_007_199_254_740_992.0`) into one canonical home.
  2. **`flowerornament/atlas` gate**: Commit `.config/architecture.toml` defining the one-way stage DAG (`tts-kernel` → `compiler` & `engine` → `runtime` → `tts-box`), TCB token-line budgets, public surface limits, and single-home `authority` rules; enforce `cargo atlas delta` in CI.
  3. **First `Bolero + Kani` proofs**: Add `#[cfg(kani)]` harnesses in `tts-kernel` proving (a) exact 64-bit equivalence of `filter::program(net, listen)` against a declarative Rust spec across all symbolic `(arch, nr, args: [u64; 6])`, and (b) `Value` NaN-boxing bijections + bounded `Buddy` non-overlap.
  4. **`@tsmodel/tsmodel` protocol gate**: Bring `specs/host-start.ts`, `specs/ask.ts`, and `specs/flow.ts` from `exp/feynman-trial` onto `main`, upgrade from `@leostera/feynman` to `@tsmodel/tsmodel` with code-anchor links to `host.rs` and `sched.rs`, and run `tsmodel check` (including `--without` rule-ablation checks) in CI.
- **Done when**: `cargo atlas delta`, `cargo kani`, `tsmodel check`, and all 13 existing CI gates pass on push and PR.

---

## 3. Milestone 1: Verus Proofs for `crates/tts-kernel` (Zero Contract Changes)

### PR 1.1 — Unbounded Memory & Allocator Proofs with `verus-lang/verus`
- **Contract impact**: None.
- **Files**: `crates/tts-kernel/`, `.github/workflows/ci.yml`.
- **Work**:
  - Using `vstd::raw_ptr::PointsTo` and linear `tracked` permissions (optionally assisted by `asterinas/KVerus`), prove across **unbounded** region/arena sizes up to `RESERVE` (`1 << 40`):
    1. `Buddy::take` and `Buddy::give` never hand out overlapping page ranges and coalesce back to order `MAX`.
    2. `Region::bump` (growing up) and `Region::reserve_stack` (growing down) never alias (`heap + stack <= words`).
    3. `write_str`, `write_array`, `write_object`, `Region::push`, and `Region::put` initialize every word that `layout`, `Copier::scan`, or `Machine` can ever read.
- **Done when**: `verus` verifies `crates/tts-kernel` in CI, and re-introducing the historical `write_array` missing `to[1] = 0` bug causes `verus` to fail compilation.

---

## 4. Milestone 2 (Slice 3): Types at the Crossings (Horizon 1 Part A)

*Requires Contract PR first: Engine Contract v2 + Box Contract v4 in `trusted-ts-checks`.*

### Step 2.1 — Contract & Pass-Line Approval (`trusted-ts-checks`)
- Specify runtime schema validation at all three untrusted crossings:
  1. **Caller → Strict Process**: Validate `msg` against `Msg` in `export function handle(state: State, msg: Msg)` *before* invoking `handle`. On mismatch, reply `{"id":...,"error":"bad_msg"}` and **keep the strict process alive with its state untouched**.
  2. **Strict Process ↔ Box**: Declare typed function signatures per box (in a human-audited `.d.ts` stub referenced by `manifest.json`). Validate outgoing `ask` arguments and incoming box `ok` values; a box answer violating its return type delivers `{"from":"box","tag":...,"error":"bad_answer"}` (never `End::Error` on the strict process).
  3. **Clean void/`undefined` replies**: Allow a strict process under `tts-box host` to reply with `undefined` / void cleanly without triggering `bad_return`.

### PR 2.2 — Crossing Validator Implementation & Adversarial Simulator Upgrade
- Compile allowed `TSType` ASTs (`number`, `string`, `boolean`, `null`, `undefined`, literals, unions, tuples, arrays, exact/optional object properties, and recursive aliases) into compact bytecode/table validators in `Program`.
- Update `tts check`, `tts run`, `tts-box host`, `sim/generate.mjs`, and `sim/host.mjs` (injecting malformed caller `msg`s and type-lying box `ok`s to prove honest processes survive unscathed).

### PR 2.3 — Lean 4 Soundness Proofs (`Charon`/`Aeneas` + `Lean 4`)
- Extract/formalize the safe Rust crossing validator and `emit.rs` frame calculator in **Lean 4** (using `Charon + Aeneas` and `bv_decide`), proving:
  1. Crossing validator termination (including cyclic/recursive types) and soundness against `tts` value types.
  2. Operand-stack height safety (`top <= base + function.frame` at every PC).
  3. Fuel preemption observational equivalence across `Running` and `Committing`.

---

## 5. Milestone 3 (Slice 4): Zero-Trust Supply Chain, Brokered HTTP & v0.4.0 MCP Ship (Horizon 1 Part B)

*Requires Contract PR first: Box Contract v5 in `trusted-ts-checks`.*

### Step 3.1 — Box Contract v5 Approval (`trusted-ts-checks`)
- Define: (a) locked resolution (`tts add` / `tts install`) with `--before` release-age cooldown and `https://registry.npmjs.org/` URL pinning; (b) optional per-box `adapter.mjs` included in stamp calculation; (c) port-scoped Landlock network grants (`connectTcp`, `bindTcp`) + cgroup `TasksMax`/`CPUWeight` + workspace/dotfile/`.git` write-path refusals; (d) host-brokered HTTP capability (`origins` allow-list, post-DNS loopback/LAN/IMDS `169.254.169.254` blocking, and host-injected secret headers).

### PR 3.2 — Armored Package Workflow (`tts add` / `tts install`) & Box `adapter.mjs`
- Implement `tts add <pkg[@version]> [--before=7d] [--adapter=...]` running standard `npm install --package-lock-only --ignore-scripts --before=<cutoff>` **inside `tts-box run --install`** so raw `npm` never runs unlocked on the host.
- Enforce `https://registry.npmjs.org/` (or local `file:*.tgz`) prefixes on every `"resolved"` entry in `src/bin/tts-box/install.rs`.
- Support optional `adapter.mjs` in `entry.mjs` (bridging class/builder/`Buffer` npm packages to JSON functions without touching upstream packages—unlocking ~85–90% of npm) and auto-extract `.d.ts` crossing stubs into `manifest.json` with default-zero grants (`net: false, env: []`).

### PR 3.3 — Granular Box Hardening & Host-Brokered HTTP ("Secrets Never Enter Code")
- Replace boolean `"net"` with Landlock TCP port lists, add `-p TasksMax=64` and `-p CPUWeight=...` in `group.rs`, and refuse write grants covering workspace roots, `$HOME`, `.git`, or agent/CI configs (`CLAUDE.md`, `.github`).
- Build the host-mediated HTTPS capability in `tts-box` that restricts requests to manifest-approved origins, blocks private/loopback/IMDS IPs post-DNS, and injects secret headers at the host edge so neither `.ts` actors nor npm boxes ever hold raw API keys.

### PR 3.4 — `tts-box mcp` Mode & Live Shai-Hulud Red-Team Suite (Ship v0.4.0)
- Add `tts-box mcp <manifest>` (~150 lines) exposing strict processes over stdio as MCP tools with JSON Schemas auto-derived from Slice 3 `Msg` types.
- Add an automated CI red-team suite planting a simulated Shai-Hulud payload inside a boxed dependency and proving install-script execution, `~/.npmrc`/`~/.ssh`/`env` reads, IMDS `169.254.169.254` probes, localhost scans, malformed return payloads, and unauthorized domain exfiltration all fail while honest neighbours stay <=5 ms p99.

---

## 6. Milestone 4 (Slices 5 & 6): Durable Backend Platform & Idiomatic TS (Horizon 2 / v2.0)

1. **Slice 5A — Composable Actor Topology & Supervision** *(modeled first in `@tsmodel/tsmodel` + `tsmodel conform`, adding Quint/Apalache if symbolic bounds require Z3)*:
   - Manifest-granted strict-to-strict `ask` channels (letting 100k tiny tenant actors share one strict router actor + box).
   - Graceful actor exit (`End::Normal` / `stop`) with `--names` slot reclamation, plus bounded-backoff box restart policies.
2. **Slice 5B — Minimal Data Primitives & Zero-Opcode TypeScript Ergonomics**:
   - Engine primitives: prototype-free string-keyed `Map`/dictionary, read-only string methods (`slice`, `startsWith`, `endsWith`, `indexOf`, `charCodeAt`), and array `pop`/`slice`.
   - Compiler-only AST lowerings in `emit.rs` (zero new VM opcodes): local `.ts` `import` bundling, `switch`, `const` destructuring, template literals, `for (const x of arr)`, `+=`/`-=`, `?:`, and CPS lowering of `await caps.<target>.<fn>(...)`.
   - Bounded diagnostic ring-buffer for box `stderr`, PC-to-`line:col` tables on runtime ends, and `aarch64` Linux seccomp support.
3. **Slice 6 — Verified System Capabilities & SQLite WAL Durable Actors (`tts-host`)**:
   - Keep `tts` syscall-free; add `http.listen`, deterministic `timer`, and automatic SQLite WAL envelope/snapshot persistence in `tts-host` (model-checked for crash recovery so every actor gets Durable Objects + deterministic time-travel replay out of the box).

---

## 7. Milestone 5 (Slice 7): Proof-Carrying AI Software Factory (Horizon 3 / v3.0)

1. **PR 7.1 — `export function invariant(state: State): boolean` & Transactional Rollback**: Evaluate `invariant` on `start` and at `Commit`, aborting violating turns while preserving the prior committed state intact.
2. **PR 7.2 — User-Facing `tts sim <app>`**: Type-directed adversarial property fuzzer derived automatically from Slice 3 types and box signatures.
3. **PR 7.3 — Push-Button `tts prove <app>` + Taint Labels + PR Proof Certificates**: Lower `tts` bytecode + Slice 3 types to Z3/cvc5 (grounded in the Lean 4 metatheory) to automatically prove crash-freedom (`no error/unsupported`) and inductive `invariant()` preservation, enforce compile-time crossing taint/tenant labels, and generate 1-page PR Proof & Capability Certificates.

---

## Appendix: Deferred Evaluations

- **`aubepkg/aube`**: Promising external resolver inside `tts-box run --install` (`paranoid: true` adds OIDC `trustPolicy = no-downgrade` and live OSV checks while writing `package-lock.json` v3), **deferred** until after Milestone 3 ships on standard locked `npm` to avoid extra external tool dependencies and symlink-store friction early on. Never embed `aube` as a Cargo library in `tts`.
- **`flux-rs/flux` & `stateright/stateright`**: Skipped to avoid verification tool overlap (`Verus` + `Lean 4/Aeneas` + `@tsmodel/tsmodel` already cover their respective surfaces).
