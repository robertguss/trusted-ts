# `trusted-ts` `v0.13.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.13.0` (Slice 13: Engine Contract v12 / Box Contract v14, pre-1.0). For inbound TLS 1.3 + SQLite WAL + `--log-format=json` throughput (`293–463 req/s`), `SIGHUP` live TLS rotation (`3.44 ms` p50), and online `tts-box wal backup` (`10.38 ms` p50), see [docs/benchmarks-v0.12.0.md](benchmarks-v0.12.0.md); for 1,000-actor memory density (`8.44 KiB / actor`), hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), and offline WAL compaction (`99.4%` reduction), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **TLS / Persistence** | Native inbound & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3), `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`) |
| **Formal Proof Solvers** | Z3 `4.16.0` (64-bit), Verus `0.2026.11.02.8bf68ee`, Lean `4.36.0`, Kani `0.68.0` / CBMC `6.11.0` |

Build the release binaries, install pinned TypeScript dependencies, and run preflight diagnostics before running any benchmark below:

```sh
npm ci
cargo build --release --locked
target/release/tts --version
target/release/tts-box --version
target/release/tts-box doctor --json
```

---

## 2. Zero-Cost Static `Function.handlers[]` Happy Path & Cross-Frame Exception Unwind Latency

Engine Contract v12 compiles `try`/`catch`/`finally` onto static per-function `Function.handlers[]` range tables (`crates/tts-kernel/src/bytecode.rs` + `crates/tts-engine/src/compiler/emit_try.rs`), adding only a single `Op::Throw` instruction (`40 → 41` VM opcodes) with **zero runtime `push_handler`/`pop_handler` stack frames on the non-throwing path**.

Workloads (`target/release/tts run --fuel=2000000 --mailbox=1024`, `7–9` interleaved runs after warmup, including full JSON line-protocol turn dispatch, `invariant(state)` verification, and end-of-turn region copy):

1. **Happy-path arithmetic loop without `try`/`catch`**: `500` turns × `5,000` loop iterations (`2,500,000` iterations total).
2. **Happy-path arithmetic loop inside `try { … } catch { … }`**: Identical `500` turns × `5,000` loop iterations wrapped in a `try`/`catch` block (`0` extra opcodes inside the loop body).
3. **Nested inner `try`/`catch` entered & exited inside loop**: `500` turns × `2,000` loop iterations entering and exiting both an outer and an inner `try`/`catch` on every iteration (`1,000,000` `try` scope entries/exits, costing only a single static `Op::Jump` over `catch`).
4. **Cross-frame `Op::Throw` unwind with nested `finally` cleanups**: `400` turns × `25` rounds = **`10,000` cross-frame exceptions** (`leafThrow` → `midFrame` `try`/`finally` → `handle` `try`/`catch`/`finally`), executing `20,000` `finally` blocks, refunding frame/operand-stack reservations across `2` popped call frames per throw, and checking `s.cleanups === s.caught * 2` in `invariant(state)` on every turn.

| VM Execution Workload (`tts run`, `--release --locked`) | Scale | `min` | Median (`p50`) | `max` | Per-Iteration / Throughput |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **Plain loop baseline (no `try`/`catch`)** | `500` turns × `5,000` iters | `361.1 µs / turn` | **`401.8 µs / turn`** | `517.9 µs / turn` | `72.2 ns / iter` (`min`) |
| **Same loop wrapped in `try { … } catch`** | `500` turns × `5,000` iters | `368.8 µs / turn` | **`433.5 µs / turn`** | `513.9 µs / turn` | `73.8 ns / iter` (`min`; zero handler push/pop) |
| **Inner `try`/`catch` entered every iteration** | `500` turns × `2,000` iters | `188.5 µs / turn` | **`276.8 µs / turn`** | `342.7 µs / turn` | `+3.4 ns / iter` (`min` vs `181.7 µs` plain) |
| **Cross-frame `leafThrow → finally → catch → finally`** | `10,000` unwinds (`20,000` `finally`s) | `1.201 µs / unwind` | **`1.407 µs / unwind`** | `3.257 µs / unwind` | **`710,935 unwinds/s`** (`p50`) |

---

## 3. Parallel Multi-Actor `tts prove --jobs=<n>` & `tts-prove-cache-v2` Speedup

Engine Contract v12 §10.2 adds `--jobs=<n>` (`1..=64`, default `1`) to `tts prove`, spawning up to `min(jobs, actors.len())` scoped worker threads (`std::thread::scope`, zero external concurrency crates), each owning an isolated incremental `Z3Session` (`reset_context()` per actor) and race-safe atomic temp-file + `rename` cache writes (`tts-prove-cache-v2`). Results are reassembled in exact manifest declaration order so human stdout/stderr, `--json`, and `--cert=<file.md>` outputs are **byte-for-byte identical** across `--jobs=1`, `--jobs=2`, and `--jobs=4`.

Workloads (`3–5` cold runs wiping `<cache-dir>` + `5` warm runs hitting `tts-prove-cache-v2`, including full `tsc` typechecking and crossing taint verification on every run):

1. **4-Shard Loop-Invariant + `JSON.parse` `try`/`catch` Manifest** (`4` actors, `16` obligations: `init_invariant`, `loop_invariant` across `for`/`while`/`for…of`/auto-counter, `handle_no_panic` with symbolic `JSON.parse` + `Op::Throw` unwinding, and `inductive_invariant`).
2. **4-Actor Exception + Bounded-Loop Service Manifest** (`4` lightweight actors, `16` obligations exercising `JSON.parse`, cross-function `throw`/`catch` recovery, and `@invariant` `while` loops).
3. **`examples/ops-desk/manifest.json`** (`2` asymmetric actors — multi-module `desk.ts` + compact `board.ts`, `6` obligations).

| Multi-Actor Target | Actors / Obligations | Cold `--jobs=1` (`p50`) | Cold `--jobs=2` (`p50`) | Cold `--jobs=4` (`p50`) | Warm `--cache` (`p50`) | Cold Parallel Speedup | Warm Cache Speedup | `--json` & `--cert` Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **4-Shard Loop + `try`/`catch` Manifest** | `4` / `16` | **`7,208.5 ms`** (`7,071`–`7,289`) | **`3,987.8 ms`** (`1.81x`) | **`2,181.8 ms`** (`2,158`–`2,272`) | **`377.6 ms`** (`cached: 4`) | **`3.30x`** (`3.79x` Z3 phase) | **`19.09x`** | **Byte-identical** |
| **4-Actor Exception Service Manifest** | `4` / `16` | **`828.3 ms`** (`753`–`888`) | **`612.8 ms`** (`1.35x`) | **`479.6 ms`** (`457`–`600`) | **`383.7 ms`** (`cached: 4`) | **`1.73x`** (`4.63x` Z3 phase) | **`2.16x`** | **Byte-identical** |
| **`examples/ops-desk/manifest.json`** | `2` / `6` | **`6,143.7 ms`** (`5,875`–`10,054`) | **`5,872.7 ms`** (`1.05x`) | — (`2` actors) | **`371.0 ms`** (`cached: 2`) | **`1.05x`** (`desk.ts`-bound) | **`16.56x`** | **Byte-identical** |

Notes:
- On balanced multi-actor manifests, `--jobs=4` cuts end-to-end cold `tts prove` wall-clock time from **`7.21 s` to `2.18 s` (`3.30x` faster)** — and subtracting the single shared `~380 ms` `tsc` typecheck pass, the Z3 verification phase scales **`3.79x` across 4 cores** (`6.83 s` → `1.80 s`).
- Combining `--jobs=4` with `--cache=<dir>` (`tts-prove-cache-v2`) drops repeated runs to **`377.6 ms` (`19.09x` faster)** while keeping `FALSIFIED`, `UNKNOWN`, and `TAINT_REFUSED` results strictly uncached.

Reproducible CLI commands:

```sh
rm -rf /tmp/tts-bench-cache /tmp/ops-j1.md /tmp/ops-j2.md

# Verify multi-actor determinism and parallel cold/warm runs on examples/ops-desk
target/release/tts prove --jobs=1 --json --cert=/tmp/ops-j1.md examples/ops-desk/manifest.json
target/release/tts prove --jobs=2 --json --cache=/tmp/tts-bench-cache --cert=/tmp/ops-j2.md examples/ops-desk/manifest.json
cmp -s /tmp/ops-j1.md /tmp/ops-j2.md && echo "certificates byte-for-byte identical"

# Warm cache hit (cached: 2)
target/release/tts prove --jobs=2 --json --cache=/tmp/tts-bench-cache examples/ops-desk/manifest.json

rm -rf /tmp/tts-bench-cache /tmp/ops-j1.md /tmp/ops-j2.md
```

---

## 4. Formal Proof & Safety Audit Summary (`v0.13.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel` (`16`), `tts-engine` (`3`), `tts-prove` (`0`), `tts` (`35`), and `tests/` (`36`; `90` total sites) | **100% documented (`0` undocumented blocks, `0` `unsafe` in `tts-prove`)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`141` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety` (`41` opcodes + `unwindFrames`), `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, multi-chunk `Object`, and `verify_function_stack` handler/stack bounds (`14` harnesses) | **`14 / 14` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 13 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v12 + Box Contract v14 conformance suite (`771ae94dc4ccaad0dd4b3327db7756ee8329cc3c`) | **`16 / 16` checks passed** |
