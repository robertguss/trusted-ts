# Benchmarks & Verification Report (`trusted-ts` v0.27.0)

This document publishes reproducible measurements from the **Gate B Release-Readiness Campaign (`v0.27.0`, commit `b8f66d0`)** — `10×` seed fuzzing & deterministic simulation plus a solo 2-hour `c=64` endurance chaos soak on a dedicated VM — alongside the recorded `v0.26.0` Phase C baseline, 5-category benchmark suite, and real-world bugs uncovered and fixed during both campaigns.

## Gate B Release-Readiness Campaign (`v0.27.0`, commit `b8f66d0`)

Executed end-to-end on a single immutable commit (`b8f66d07351149b7f4023be01f91ae17454b8b19`) on an isolated dedicated `exe.dev` VM (`8` vCPU `x86_64`, `15 GiB` RAM, Linux `7.0.0-1018-exe` with Landlock ABI 8 + seccomp-bpf, Node.js `v24.20.0`, Z3 `4.16.0`), with `tts` and `tts-box` built via `cargo build --release --locked --workspace` (`opt-level = 3`, `lto = "fat"`).

### Gate B 10× Fuzz & Simulation Sweep (Stages 1–5)

| Stage | Command / Scale | Cases / Seeds Executed | Elapsed | Findings |
|---|---|---:|---:|---|
| `01-fuzz-parsers-10x` | `fuzz-parsers.mjs --scale=10 --seed=20261210 --jobs=8` | **40,000** hostile inputs across all **9** parser/protocol boundaries (`check=5,000`, `run=10,000`, `wire=10,000`, `manifest=3,000`, `eval=3,000`, `codemode=3,000`, `lsp=2,500`, `attest=2,000`, `framedIpc=1,500`) | 153.1 s | **0 panics** |
| `02-fuzz-vm-diff-10x` | `fuzz-vm-diff.mjs --count=5000 --start=1 --jobs=8` | **5,000** actors (**36,538** turns, `0` skipped) across Node, `tts --fuel=100000`, and `tts --fuel=13` | 90.0 s | **0 mismatches, 0 panics** |
| `03-fuzz-taint-10x` | `fuzz-taint.mjs --count=10000 --start=1 --jobs=8` | **10,000** actors (`4,289` caught, `5,517` verified clean, `194` other prove fail, `0` skipped) | 102.2 s | **0 soundness bypasses, 0 panics** |
| `04-fuzz-prove-inv-10x` | `fuzz-prove-inv.mjs --count=3000 --start=1 --jobs=8` | **3,000** Z3-proved actors (`2,487` verified & held, `0` falsified, `513` unknown, `0` skipped) | 434.0 s | **0 soundness bypasses, 0 panics** |
| `05-sim-campaign-10x` | `sim-campaign.mjs --vm-seeds=1..20000 --host-seeds=1..5000 --native-seeds=1..5000 --native-steps=50 --jobs=8` | **60,000** seeds: `vm=20,000`, `host=5,000`, `native=7×5,000=35,000` (**1,998,589** native turns, **261,589** misfits rejected) | 2,184.1 s | **0 failures, 0 violations** |

**Stages 1–5 Total**: **58,000** adversarial fuzz inputs + **60,000** deterministic simulation seeds (**1,998,589** native simulated turns) → **0** failures, **0** divergences, **0** soundness bypasses, **0** panics.

### Gate B Solo 2-Hour `c=64` Endurance Chaos Soak (Stage 6)

Run solo on the idle dedicated VM immediately after Stages 1–5 (`node scripts/rigor/soak-endurance.mjs --minutes=120 --concurrency=64 --seed=20261210`) exercising `--require-attest` Ed25519 boot/SIGHUP verification, zero-glue `bridge.json` Hono Fetch box, mixed `/codemode` (benign, `fuelUsed === 0` taint blocks, transactional `Caps.kv` rollbacks), 128 KiB SHA-256 HTTPS uploads, SSE + mid-stream RSTs, malformed TCP fuzz probes, and long-horizon `Caps.timer` compaction survival across 16 randomized `SIGKILL` crashes:

| Metric | Gate B 120-Min `c=64` Solo Chaos Soak (`b8f66d0`) |
|---|---|
| Duration / Concurrency | **120 min (7,200 s)** · **64** concurrent HTTPS keep-alive workers + `/codemode` + SSE/RST + TCP fuzz |
| Honest HTTPS Requests Completed | **1,506,455** (**209 avg RPS** under continuous chaos) |
| Unexpected Errors (outside chaos windows) | **0** (`10,494` expected in-flight drops during chaos windows) |
| 128 KiB Base64 HTTPS Uploads (SHA-256 verified) | **37,681** (**4.60 GiB** raw, `100%` digest match) |
| SSE Streams Completed / Abrupt Mid-Stream RSTs | **3,212** completed + **3,196** mid-stream TCP RSTs |
| Malformed TCP Fuzz Probes Survived | **2,183** |
| Live `/codemode` Traffic | **17,419** total (**5,807** benign OK, **5,806** taint blocked at `fuelUsed === 0`, **5,806** throwing KV writes verified rolled back) |
| Chaos Events Executed & Verified | **107 / 107** (**39×** `SIGHUP` TLS rotations under `--require-attest`, **29×** live box crash restarts, **23×** online `wal backup` + `wal verify`, **16×** `SIGKILL` WAL crash recoveries with monotonic `tenant:ledger` continuity) |
| Long-Horizon `Caps.timer` Compaction Survival | Preserved across all 16 `SIGKILL`s & online compactions (`wal_timers` + `cps_state_json` at `snapSeq = 65`, `0` uncompacted `timer_wf` turns remaining, `5` `edge` snapshots) |
| Host Open File Descriptors (`warmup → final / max`) | **84 → 84** (`max 136` transient during chaos — **0 FD leaks**) |
| `tts-box` Host RSS (`warmup → final / max`, slope) | **17.3 → 23.2 MiB** (`max 23.4 MiB`, `51.11 KiB/min`) |
| Sandboxed Node Box Tree RSS (`warmup → final / max`) | **145.3 → 158.6 MiB** (`max 166.9 MiB`, `2` boxes) |
| WAL Size on Disk (`final / max`, slope) | **15.4 MiB** (`15,743 KiB`, `max 15,937 KiB`, `87.33 KiB/min`) |
| Post-Shutdown `tts-box wal verify --json` | `ok: true`, `integrity: "ok"`, **`chain: "verified"`**, `23,445` retained turns, **`37 / 37`** verified snapshots, **`0`** errors |

### Phase 4 Headline Latency & Verification Measurements (`b8f66d0`)

| Surface | Measurement (`b8f66d0`) | Target |
|---|---|---|
| `@trusted-ts/vm` `evalTs` (compile + typecheck + metered VM) | Cold **`1.20 ms`**, warm (`500` runs) **`p50 = 0.048 ms`** / `p95 = 0.063 ms` / `p99 = 0.076 ms` (`223` fuel, `264 B` peak) | `< 1 ms` warm |
| `@trusted-ts/vm` `__label` prompt-injection exfiltration matrix | **`10 / 10` (100%)** blocked at `fuelUsed === 0`, `peakBytes === 0`, `0` tool calls (`p50 = 0.074 ms`) | `100%` at `fuelUsed == 0` |
| `@trusted-ts/vm` `runCodeMode` cooperative async tools (`200` runs) | **`p50 = 0.109 ms`** / `p95 = 0.132 ms` | `< 1 ms` |
| `tts lsp` in-memory check + taint keystroke diagnostics (`50` edits) | `didOpen = 0.76 ms`; `didChange` **`p50 = 0.14 ms`** / `p95 = 0.27 ms` / `max = 0.52 ms` | `< 100 ms` |
| `tts-box cage` zero-glue wrapping & `--require-attest` tamper matrix | Untouched Hono/Express apps wrapped with `0` `adapter.mjs` lines (`tests/phase4_3_cage_and_bridges.rs`); 1-byte tamper matrix fails closed pre-WAL/socket (`tests/phase4_4_vericoding_lsp_attest.rs`) | Fail-closed, `0` glue |
| Mechanized formal proofs (`b8f66d0` CI) | **Verus `149` verified (`0` errors)** · **Lean 4 `0 sorryAx`** · **Kani `20 / 20`** · **`@tsmodel` `7 / 7`** (`471,988` states, `0` violations) · `cargo atlas` `0` violations · `>= 90%` line coverage | All green |

### Real-World Bug Uncovered & Fixed During Gate B (`#134`)

5. **P0 — Pipelined async-answer mailbox deadlock in `tts-engine` (`crates/tts-engine/src/runtime/{mailbox.rs,sched.rs,server.rs}`)**:
   - *How Gate B caught it*: The first `10×` `fuzz-vm-diff` sweep on `a924742` failed `20 / 100` async seeds under pipelined `tts run` input and `--fuel=13` preemption.
   - *Root cause*: `Process::enqueue` checked `self.async_suspended && is_answer(...)` at enqueue time into a single-slot `Mailbox::resume`. When `tts run` buffered a pipelined batch `[caller A, caller B, timer answer __k1]` before `caller A` finished suspending (or yielded at `--fuel=13`), `__k1` landed in the regular trigger queue behind `caller B`, permanently deadlocking once `caller A` suspended waiting for `__k1`.
   - *Fix (`#134`)*: Replaced the dual-queue heuristic with a single arrival-ordered `VecDeque<Message>` carrying an unconditional `is_answer: bool` tag and `answers: usize` count, bounding triggers by `limit` and answers by `limit.max(1)` plus the process `Meter` while dequeueing matching answers whenever `async_suspended` is true. Verified with dedicated regression tests (`tests/phase1_async_serialization.rs`), `100%` line coverage on `mailbox.rs`, and `5,000 / 5,000` (`36,538` turns, `0` diffs) in `02-fuzz-vm-diff-10x`.

---

## Baseline Reference Campaign (`v0.26.0` Phase C & 5-Category Benchmarks)

### Baseline Test Environment

| Field | Value |
|---|---|
| CPU | 8× AMD EPYC 9554P 64-Core Processor (x86_64) |
| RAM | 31.3 GiB |
| OS / Kernel | Linux 6.12.115 (Landlock + seccomp-bpf enabled) |
| Node.js | `v26.13.1` |
| Solver | Z3 `4.16.0` (64-bit) |
| Binaries | `cargo build --release --locked --bin tts --bin tts-box` (`opt-level = 3`, `lto = "fat"`) |
| Base Commit | `63deaef30b` (post-PR #102) + Phase C TLS/WAL/manifest fixes |

---

## Pillar 1 — Differential, Soundness & Panic-Freedom Fuzzing

Run via `scripts/rigor/fuzz-{taint,prove-inv,vm-diff,parsers}.mjs`:

| Fuzzer | Cases Executed | Scope & Oracle | Elapsed | Findings |
|---|---:|---|---:|---|
| `scripts/rigor/fuzz-taint.mjs` | **1,000** actors (`4,184` canary runs) | Random loops (`while`/`for`/`do..while`/`for..of`), `switch` fallthrough, labeled `break`/`continue`, `try`/`catch`/`finally`/`throw`, `Map`/`Set`/`Object.*`/`Array.*` HOFs, `btoa`/`encodeURIComponent`, async CPS (`437` caught, `523` clean × 8 branch combinations) | 143.5 s | **0 soundness bypasses, 0 panics** |
| `scripts/rigor/fuzz-prove-inv.mjs` | **300** actors | Random Z3-proved stateful actors (`Math.*`, `Number.isInteger`/`isSafeInteger`, conservation, `@invariant` loops, `try`/`catch`, bitwise/mod, `parseInt`); cross-checked with `tts sim` (`10 × 25` turns) + 26 IEEE-754 boundary inputs | 67.9 s | **0 soundness bypasses, 0 panics** |
| `scripts/rigor/fuzz-vm-diff.mjs` | **500** actors (`3,669` turns) | Async CPS + dead/live locals (`prune_dead_cps_captures`), HOFs + `sort` + `Map`/`Set`, Thompson NFA `RegExp`, `btoa`/`atob`/`encodeURIComponent`/`Object.*`, `switch` fallthrough, labeled `break`/`continue`, `try`/`catch`/`finally`, `-0`/IEEE-754; exact parity across Node, `tts --fuel=100000`, and `tts --fuel=13` | 7.4 s | **0 divergences, 0 panics** |
| `scripts/rigor/fuzz-parsers.mjs` | **2,800** baseline (**4,000** at `--scale=1` in `v0.27.0`) | Original 4 targets (`tts check`, `tts run` protocol, `tts-box serve` HTTP+`/mcp` wire + liveness, `tts-box doctor` manifest) — expanded in `v0.27.0` to **9 targets** adding `tts eval`, `tts-box` `/codemode` + stdio, `tts lsp` framing/JSON-RPC, `proof.att.json` canonical verifier, and framed `TTSF` box IPC | 15.6 s *(4-target baseline)* | **0 panics** |

**Pillar 1 Total**: **4,600** adversarial inputs → **0** soundness bypasses, **0** VM/Node/preemption divergences, **0** Rust panics.

---

## Pillar 2 — High-Seed Parallel Deterministic Simulation

Run via `node scripts/rigor/sim-campaign.mjs --jobs=8` (202.8 s total):

| Suite | Seeds | Coverage | Elapsed | Result |
|---|---:|---|---:|---|
| `sim/run.mjs` (VM differential + hostile `spin`/`hog`/`deep`/`grow`/`churn`) | **2,000** (`1..2000`) | Random sync actors, `--fuel=3..10000`, `VmHWM` memory bounds, Node oracle | ~110 s | **2,000 / 2,000 PASS** |
| `sim/run.mjs --host` (Landlock/seccomp + hostile boxes) | **500** (`1..500`) | Real sandboxed Node boxes + `lie`/`hang`/`leave`/`stall`/`garbage`/`flood`/`hog`/`fill` + zero leaked child processes | ~90 s | **500 / 500 PASS** |
| `tts sim` (`corpus/verified_escrow.ts`) | **500** × 50 steps | 25,000 turns, 3,770 misfits rejected | 1.3 s | **PASS (0 violations)** |
| `tts sim` (`corpus/loop_invariant.ts`) | **500** × 50 steps | 25,000 turns, 3,725 misfits rejected | 1.4 s | **PASS (0 violations)** |
| `tts sim` (`examples/webhook-relay/manifest.json`) | **500** × 50 steps | 25,000 turns, 3,706 misfits rejected | 1.4 s | **PASS (0 violations)** |
| `tts sim` (`examples/edge-tls-gateway/manifest.json`) | **500** × 50 steps | 25,000 turns, 3,747 misfits rejected | 1.6 s | **PASS (0 violations)** |
| `tts sim` (`examples/payments-webhook/manifest.json`) | **500** × 50 steps | 25,000 turns, 3,728 misfits rejected | 1.7 s | **PASS (0 violations)** |
| `tts sim` (`examples/ops-desk/manifest.json`) | **500** × 50 steps | 26,281 turns, 3,807 misfits rejected | 1.7 s | **PASS (0 violations)** |
| `tts sim` (`examples/tenant-mcp-hub/manifest.json`) | **500** × 50 steps | 31,527 turns, 3,704 misfits rejected | 2.1 s | **PASS (0 violations)** |

**Pillar 2 Total**: **6,000** seeds (**182,808+** native simulated turns, **26,187** misfits rejected) → **0** failures.

---

## Pillar 3 — Sustained Multi-Tier Endurance Chaos Soak (5-Minute & 30-Minute Dedicated-VM Runs)

Run via `node scripts/rigor/soak-endurance.mjs --minutes=5 --json=/tmp/soak-5m.json` (and `--minutes=30 --steady-minutes=15 --json=/tmp/soak-30m.json` on a dedicated 4-vCPU / 7.7 GiB Linux 6.12.115 exe.dev VM).

**`v0.27.0` Soak Harness Upgrade**: `scripts/rigor/soak-endurance.mjs` now exercises Phase 3 & Phase 4 production features on every run — pre-soak Ed25519 signing (`tts-box attest`) with `--require-attest` enforced across every `tts-box serve` epoch and live `SIGHUP` TLS rotation, a zero-glue `bridge.json` Hono Fetch API box (zero `adapter.mjs`), mixed `/codemode` requests (benign evals, `fuelUsed === 0` taint blocks, and transactional `Caps.kv` rollbacks), a 1-hour suspended `Caps.timer` workflow verified in `wal_timers` + `wal_snapshots.cps_state_json` across online compactions and deterministic `--seed`-scheduled multi-`SIGKILL` restarts, and strict `wal verify --json` (`ok === true`, `integrity === "ok"`, `chain === "verified"`) + bounded RSS/WAL slope assertions (tracking in-process `hostRssKb`, `hostFds`, `boxRssKb`, `boxCount`, and `walKb`).

### Soak Summary

| Metric | 5-Min Baseline (pre-quiesce fix) | **30-Min Dedicated VM (15m steady + 15m chaos, post-fix)** |
|---|---|---|
| Duration / Concurrency | 5 min (300 s) · 16 HTTPS workers + SSE/RST + fuzz | **30 min (1,800 s)** · 15 min uninterrupted steady + 15 min chaos · 16 HTTPS workers |
| Honest HTTPS Requests Completed | 76,634 (255 avg / 695 peak RPS) | **1,120,583** (**623 avg RPS**, **777 peak RPS**, median `p50 = 22.19 ms`, `p95 = 45.76 ms`) |
| Unexpected Errors (outside chaos windows) | 0 | **0** |
| 128 KiB Base64 HTTPS Uploads (SHA-256 verified) | 1,917 (~245 MiB raw) | **28,016** (**3.50 GiB** raw / **4.67 GiB** Base64 over TLS 1.3, 100% digest match) |
| SSE Streams Completed / Abrupt Mid-Stream RSTs | 167 + 167 RSTs | **1,074** completed + **1,074** mid-stream TCP RSTs |
| Malformed TCP Fuzz Probes Survived | 92 | **553** |
| Live Chaos Events Executed & Passed | 13 / 13 | **13 / 13** (5× `SIGHUP` TLS cert rotations `v1→v6`, 3× live box crash recoveries, 3× online `wal backup` + `wal verify`, 2× live `SIGKILL` WAL crash recoveries with monotonic `tenant:ledger` continuity) |
| Host Open File Descriptors (`warmup → final / max`) | 34 → 34 (max 35) | **34 → 34** (max **36** — zero FD leaks) |
| `tts` Engine RSS (`warmup → final / max`) | 5.32 → 5.40 MiB (max 5.43 MiB) | **5.55 → 5.46 MiB** (max **5.83 MiB** — −84 KiB net over 30 min) |
| `tts-box` Host RSS (`warmup → final / max`) | 13–25 MiB pre-`SIGKILL`, 48.0 MiB post-`SIGKILL#2` (max 58.5 MiB) | **11.76 → 11.75 MiB** (max **12.73 MiB** — completely flat even across 2× `SIGKILL`s) |
| Sandboxed Node Box Tree RSS (`first → last / max`) | — | **142.3 → 154.6 MiB** (max **172.4 MiB** — bounded V8 GC plateau) |
| WAL Size on Disk (`final / max`) | 248.7 MiB | **6.23 MiB** (`6,382 KiB` — **40× smaller**, bit-for-bit flat across final ~25.5 min) |
| Post-Shutdown `tts-box wal verify --json` | `integrity: "ok"`, 33 / 33 snapshots, 0 errors | **`integrity: "ok"`**, **84** retained turns (from ~3.3M+ committed turns), **33 / 33** snapshots verified, **0** errors |

---

## Pillar 4 — Reproducible 5-Category Benchmark Suite

Run via `node scripts/bench/run-benchmarks.mjs --json=/tmp/bench-results.json` (total wall time: 96.3 s).

### Suite 1 — Actor Density & Per-Actor Memory Footprint (`tts run`)

Isolated actors (`--cap=16384` per actor) spawned inside a single `tts run` engine process and exercised sequentially:

| Live Isolated Actors | Spawn Time | Spawn Rate | Touch-All Turn Rate | Total Engine RSS | RSS per Actor |
|---:|---:|---:|---:|---:|---:|
| **100** | 3.31 ms | 30,211 /s | 95,238 /s | 4.77 MiB | 48.88 KiB |
| **1,000** | 15.21 ms | 65,746 /s | 42,827 /s | 8.91 MiB | 9.12 KiB |
| **5,000** | 44.12 ms | 113,327 /s | 72,171 /s | 28.50 MiB | 5.84 KiB |
| **10,000** | 95.03 ms | 105,230 /s | 67,852 /s | **52.07 MiB** | **5.33 KiB** |

### Suite 2 — VM vs. Node.js (`v26.13.1`) Microbenchmarks

Same TypeScript actor program executed over the identical NDJSON stdin/stdout protocol on `tts run` (bytecode VM with strict memory isolation) vs. `node` (V8 JIT, unisolated):

| Workload | `tts` p50 | `tts` ops/s | Node p50 | Node ops/s | Notes |
|---|---:|---:|---:|---:|---|
| `empty-turn` | **0.025 ms** | **37,969 /s** | 0.050 ms | 13,080 /s | `tts` **2.9×** higher throughput (lower per-line IPC overhead) |
| `json-1kb` | **0.042 ms** | **23,066 /s** | 0.075 ms | 9,379 /s | `tts` **2.5×** higher throughput |
| `json-32kb` | 0.637 ms | 1,505 /s | **0.445 ms** | 1,590 /s | Near parity (~1.06×) |
| `map-and-sort-200` | 0.365 ms | 2,240 /s | **0.083 ms** | **7,561 /s** | V8 JIT **3.4×** faster on pure CPU-bound JS loops/sorts |
| `regex-email` | **0.030 ms** | **28,696 /s** | 0.052 ms | 15,673 /s | `tts` **1.8×** higher throughput |
| `cps-await-64kb-dead` | 0.440 ms | **2,183 /s** | **0.343 ms** | 2,059 /s | Dead-capture pruning keeps CPS overhead near parity (better p95: 0.56 ms vs 1.05 ms) |
| `redos-25-chars` (`(a+)+$`) | **0.041 ms** | **13,145 /s** | 319.133 ms | 3 /s | `tts` Thompson NFA **7,780×** faster than V8 backtracking |
| `redos-5000-chars` (`(a+)+$`) | **0.950 ms** | **1,043 /s** | *(hangs)* | *(hangs)* | `tts` stays linear O(n); V8 hangs exponentially O(2ⁿ) |

### Suite 3 — HTTP Edge & Sandbox-Tax Ladder (Tiers A–D)

Measures the exact cost of each security and durability layer over HTTP keep-alive:

| Tier | Architecture | c=1 RPS (p50) | c=16 RPS (p50) | c=64 RPS (p50 / p99) | Tree RSS |
|---|---|---:|---:|---:|---:|
| **Tier A** | Bare Node.js + Hono (unisolated) | 6,704 (0.10 ms) | 18,136 (0.73 ms) | 17,086 (2.40 / 33.51 ms) | 108.01 MiB |
| **Tier B** | Pure `tts-box serve` + `tts` HTTP actor (no Node box) | **11,016** (0.08 ms) | **28,999** (0.45 ms) | **26,410** (1.91 / 8.82 ms) | **8.87 MiB** |
| **Tier C** | `tts-box serve` → Landlock/seccomp Hono box (HTTP, no WAL) | 2,234 (0.26 ms) | 7,330 (1.75 ms) | 11,767 (4.43 / 13.99 ms) | 107.20 MiB |
| **Tier D** | Full Prod: TLS 1.3 + SQLite WAL (`synchronous=FULL`) + `Caps.crypto` + `Caps.kv` + Landlock Hono + `better-sqlite3` | 246 (2.63 ms) | 206 (69.99 ms) | 169 (369.94 / 535.39 ms) | 110.36 MiB |

#### Async WAL follow-up at concurrency 64

The Tier D workload was rerun on the 8-vCPU AMD EPYC 9554P VM with Linux 6.12.115 and Node.js v26.13.1, using the original Suite 3 TLS, Hono, `better-sqlite3`, `Caps.kv`, and `Caps.crypto` fixture and HTTP load worker. The c=64 measurement used 64 warm-up requests and 1,000 measured HTTPS POSTs. SQLite WAL used `synchronous = FULL` throughout.

| Tier D at c=64 | RPS | p50 | p95 | p99 | Tree RSS |
|---|---:|---:|---:|---:|---:|
| Recorded pre-3.4 baseline | 169 | 369.94 ms | — | 535.39 ms | 110.36 MiB |
| Dedicated WAL writer | 296 | 201.866 ms | 318.081 ms | 356.074 ms | 108.50 MiB |

**Key Takeaways**:
- **Tier B vs. Tier A**: Pure `tts` HTTP actors achieve **1.60× higher throughput** (29k vs. 18k RPS at `c=16`), **3.8× lower p99 tail latency** at `c=64` (8.8 ms vs. 33.5 ms), and **12.2× lower memory** (8.9 MiB vs. 108.0 MiB) than bare Node.js + Hono.
- **Tier C vs. Tier A (Sandbox Tax)**: Isolating an untrusted npm framework (Hono) inside a Landlock/seccomp child box behind a Z3-proved `tts` policy actor retains **69% of bare Node throughput at `c=64`** (11,767 vs. 17,086 RPS) with identical ~107 MiB RSS and ~1.7–4.4 ms IPC/serialization tax.
- **Tier D (Full Durability Tax)**: Enabling per-turn `PRAGMA synchronous = FULL` SQLite WAL + `Caps.kv` + `better-sqlite3` WAL commits is dominated by host disk `fsync` serialization (~206–246 RPS). Workloads requiring higher write throughput should route stateless reads/hot paths outside durable `--db` turns or batch writes in the sandboxed database.

### Suite 4 — Durable SQLite WAL Throughput & Recovery Scaling

**Throughput impact (`c=16`, pure `tts` HTTP actor)**:
- `--db` disabled: **13,711 RPS** (`p50 = 0.97 ms`, `p95 = 2.13 ms`)
- `--db` enabled (`PRAGMA synchronous = FULL`, `snapshotEvery: 200`, `compactEvery: 500`): **685 RPS** (`p50 = 16.59 ms`, `p95 = 57.33 ms`)

**Recovery & compaction scaling (`snapshotEvery: 200`, `compactEvery: 500`)**:

| Committed Turns | DB Size on Disk | Cold Restart + Recovery | `tts-box wal verify` | `tts-box replay` |
|---:|---:|---:|---:|---:|
| **1,000** | 4,340 KiB | 32.20 ms | 14.57 ms | 8.45 ms |
| **5,000** | 4,332 KiB | 27.43 ms | 7.69 ms | 7.27 ms |
| **15,000** | 4,404 KiB | **27.46 ms** | **17.91 ms** | **14.40 ms** |

With online compaction enabled, WAL disk usage (~4.3 MiB) and cold-restart recovery time (~27 ms) remain **O(1) constant** from 1,000 to 15,000 turns.

### Suite 5 — Formal Prover (`tts prove`) Scaling & Cache Effectiveness

| Example / Corpus | Actors | Cold `--jobs=1` | Cold `--jobs=2` | Cold `--jobs=4` | Warm Proof Cache | Cache Speedup |
|---|---:|---:|---:|---:|---:|---:|
| `examples/ops-desk` | 2 | 5,726 ms | 5,106 ms | 5,116 ms | **366 ms** | **15.7×** |
| `examples/webhook-relay` | 1 | 1,157 ms | 1,157 ms | 1,172 ms | **290 ms** | **4.0×** |
| `examples/payments-webhook` | 1 | 1,825 ms | 2,098 ms | 2,102 ms | **441 ms** | **4.1×** |
| `examples/tenant-mcp-hub` | 2 | 1,119 ms | 854 ms | 865 ms | **497 ms** | **2.3×** |
| `examples/edge-tls-gateway` | 1 | 1,917 ms | 2,076 ms | 2,051 ms | **400 ms** | **4.8×** |
| `corpus/loop_invariant.ts` | 1 | 1,016 ms | — | — | — | — |

---

## Real-World Bugs Uncovered & Fixed in Phase C

Running the sustained multi-tier endurance soak (5-minute chaos + 30-minute uninterrupted-steady/chaos runs) exposed **four real production defects** that unit tests and single-client benchmarks did not catch:

1. **P0 — Large HTTPS request bodies (`> 64 KiB`) hung up (`src/bin/tts-box/listen/tls.rs`)**:
   - *Root cause*: `read_tls_packets()` called `tls.read_tls()` + `process_new_packets()` in a loop without draining `tls.reader()` between packets. Once `rustls`'s 64 KiB internal plaintext buffer filled up (on any HTTPS POST/PUT `> 64 KiB`, such as a 128 KiB Base64 upload), `tls.read_tls()` returned `Ok(0)`, which was misinterpreted as TCP EOF (`socket hang up`).
   - *Fix*: Interleaved draining `tls.reader()` first inside `pump_tls_read()` and guarded `tls.wants_read()` in `read_tls_packets()`. Verified with 28,016 consecutive 128 KiB HTTPS uploads during the 30-minute soak and a dedicated 256 KiB TLS regression test (`tests/rigor_phase_c_fixes.rs`).
2. **P1 — Unbounded host RSS & latency spikes during online WAL compaction under sustained concurrency (`src/bin/tts-box/wal.rs`)**:
   - *Root cause*: `prune_online()` and `wal_status()` called `query_all_turns(&tx, None)`, loading every `envelope_json` and `effect_json` blob (hundreds of MiB under sustained concurrent upload traffic) into Rust heap RAM every `compactEvery` turns, even though neither function inspects payload JSON.
   - *Fix*: Replaced with a metadata-only query (`SELECT seq, workflow_id, process, effect_kind FROM wal_turns ORDER BY seq ASC`) + lightweight workflow stack scan (`pending_workflow_ids_from_meta`). Reduced live soak `hostRss` from **193 MiB → 13–25 MiB (7.7×)** and cut p95 latency during steady-state compaction.
3. **P1 — Online WAL snapshot starvation under uninterrupted async concurrency (`src/bin/tts-box/host/{calls,core,mcp_rpc,recovery}.rs`, `router.rs`, `wal.rs`, `replay.rs`)**:
   - *Root cause*: Uncovered by the 15-minute uninterrupted steady-load phase (`--steady-minutes=15`), where a busy async gateway actor (`edge`) under continuous `concurrency=16` HTTPS load never naturally reached 0 open frames. Because contract-valid async snapshots require 0 open frames (`unwrap_async_snapshot` returns unwrapped user `State`), `edge` took no snapshot after `seq = 50`, leaving 157,000+ unpruned turns (524 MiB in 2 minutes) despite 747 online compaction passes. Also hardened offline `wal compact --keep-snapshots=1` (`replay.rs`) to preserve the active pending-workflow watermark snapshot.
   - *Fix*: Added bounded online-compaction quiescence (`clamp(deadline / 4, 50ms, 250ms)`): when `limits.compactEvery` fires and a live busy actor has accumulated `>= compactEvery` unsnapshotted turns, `tts-box` briefly buffers new inbound traffic for that actor while in-flight workflows drain at full speed, takes a contract-valid 0-open-frame snapshot, prunes all superseded turns, and flushes deferred inbound events (falling back cleanly at the budget deadline if a slow workflow remains open). Reduced steady-state WAL size **40×** (**248.7 MiB → 6.23 MiB** flat over 30 min / 1.12M requests), cut post-`SIGKILL` host RSS **4×** (**48–58.5 MiB → 11.75–12.73 MiB** flat), and raised sustained throughput **2.4×** (**255 → 623 avg RPS**). Covered by `concurrent_async_wal_snapshots_compact_and_survive_offline_keep_one_compaction` in `tests/rigor_phase_c_fixes.rs`.
4. **P2 — `tts prove` / `tts sim` manifest schema drift for `limits.maxLine` (`crates/tts-engine/src/sim/manifest_spec.rs`)**:
   - *Root cause*: `tts-box` accepted `limits.maxLine` (defaulting to `1_048_576`), while `tts-engine`'s `manifest_spec.rs` rejected `"maxLine"` as an unknown key and defaulted `config.line` to `65536`, causing `tts prove` to reject valid `tts-box` manifests with `maxBodyBytes > 65536`.
   - *Fix*: Added `"maxLine"` to `LIMIT_KEYS` and propagated `limits.maxLine` (default `1_048_576`) into `config.line`, with regression coverage in `tests/rigor_phase_c_fixes.rs`.

---

## Reproducing All 4 Pillars

```bash
# Build release binaries
cargo build --release --locked --bin tts --bin tts-box

# Pillar 1: Fuzzing (baseline 1x or Gate B 10x)
node scripts/rigor/fuzz-taint.mjs --count=1000 --jobs=8            # Gate B 10x: --count=10000
node scripts/rigor/fuzz-prove-inv.mjs --count=300 --jobs=8         # Gate B 10x: --count=3000
node scripts/rigor/fuzz-vm-diff.mjs --count=500 --jobs=8           # Gate B 10x: --count=5000
node scripts/rigor/fuzz-parsers.mjs --scale=1 --seed=20261210 --jobs=8  # Gate B 10x: --scale=10

# Pillar 2: High-Seed Parallel Simulation (baseline 1x or Gate B 10x)
node scripts/rigor/sim-campaign.mjs --jobs=8
node scripts/rigor/sim-campaign.mjs --vm-seeds=1..20000 --host-seeds=1..5000 --native-seeds=1..5000 --native-steps=50 --jobs=8

# Pillar 3: Endurance Chaos Soak (smoke, 30-min steady+chaos, or Gate B 120-min c=64 solo soak)
node scripts/rigor/soak-endurance.mjs --minutes=1 --concurrency=16 --seed=20261210
node scripts/rigor/soak-endurance.mjs --minutes=30 --steady-minutes=15 --seed=20261210 --json=/tmp/soak-30m.json
node scripts/rigor/soak-endurance.mjs --minutes=120 --concurrency=64 --seed=20261210 --json=/tmp/soak-120m-c64.json

# Pillar 4: 5-Category Benchmark Suite
node scripts/bench/run-benchmarks.mjs --json=/tmp/bench-results.json
```
