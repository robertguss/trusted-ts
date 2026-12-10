# Benchmarks & Verification Report (`trusted-ts` v0.27.0)

This document publishes reproducible measurements from the 4-pillar **Rigor & Benchmark Campaign** (recorded `v0.26.0` baseline + Phase 3.4 async WAL follow-up and `v0.27.0` Phase 4 rigor harness upgrades across all 9 parser boundaries, `--require-attest`, zero-glue `bridge.json`, `/codemode`, and 1-hour `Caps.timer` compaction survival), along with the real-world production bugs uncovered and fixed during the campaign.

## Test Environment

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

# Pillar 1: Fuzzing
node scripts/rigor/fuzz-taint.mjs --count=1000 --jobs=8
node scripts/rigor/fuzz-prove-inv.mjs --count=300 --jobs=8
node scripts/rigor/fuzz-vm-diff.mjs --count=500 --jobs=8
node scripts/rigor/fuzz-parsers.mjs --scale=1 --seed=20261130 --jobs=8

# Pillar 2: High-Seed Parallel Simulation
node scripts/rigor/sim-campaign.mjs --jobs=8

# Pillar 3: Endurance Chaos Soak (1-min smoke, 5-min check, or 30-min steady+chaos endurance run)
node scripts/rigor/soak-endurance.mjs --minutes=1 --concurrency=16 --seed=20261201
node scripts/rigor/soak-endurance.mjs --minutes=5 --seed=20261201 --json=/tmp/soak-5m.json
node scripts/rigor/soak-endurance.mjs --minutes=30 --steady-minutes=15 --seed=20261201 --json=/tmp/soak-30m.json

# Pillar 4: 5-Category Benchmark Suite
node scripts/bench/run-benchmarks.mjs --json=/tmp/bench-results.json
```
