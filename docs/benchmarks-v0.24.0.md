# `trusted-ts` `v0.24.0` Capabilities, Benchmarks & Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.24.0` (Slice 24 — Engine Contract v20 & Box Contract v23: Host-Brokered Durable `Caps.kv` WAL Stores, Edge-Isolated `Caps.crypto` SHA-256 / `ctEqual` / HMAC-SHA256 with `prevEnv` Rotation & Secret Scrubbing, and 26-Family `/metrics`, pre-1.0). For Slice 23 architecture slimming & Kani `18/18` baselines, see [docs/benchmarks-v0.23.0.md](benchmarks-v0.23.0.md); for Slice 22 `RegExp` ReDoS immunity & Hono/Express bridges, see [docs/benchmarks-v0.22.0.md](benchmarks-v0.22.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU / Memory** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated), 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v26.13.1`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **Contracts** | Engine Contract v20 (`contract/contract.md`) & Box Contract v23 (`contract/boxes.md`) (`41` VM opcodes, `0` new `Builtin` variants, `0` new Cargo dependencies) |
| **Formal Proof & Lint Tools** | Verus `0.2026.11.02.8bf68ee`, Lean `4.36.0`, Kani `0.68.0` / CBMC `6.11.0`, `@tsmodel`, `cargo-llvm-cov`, `cargo-atlas 0.19.0`, `deslop-please` |

---

## 2. Host-Brokered `Caps.kv` & Edge-Isolated `Caps.crypto` Benchmarks

Measured end-to-end over loopback HTTP/1.1 `keep-alive` through `target/release/tts-box serve` (`boxes: []`, strict async CPS actor calling `await caps.kv(…)` / `await caps.crypto(…)`, 256-byte payloads, single connection):

| Capability Operation | Storage Mode | Samples | p50 | p95 | p99 | Throughput |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **`caps.kv` `put` (256 B)** | In-memory (`BTreeMap`, no `--db`) | `300` | **`0.294 ms`** | `0.632 ms` | `1.657 ms` | **`2,761.0 req/s`** |
| **`caps.kv` `get` (256 B)** | In-memory (`BTreeMap`, no `--db`) | `300` | **`0.353 ms`** | `2.836 ms` | `5.032 ms` | **`1,330.5 req/s`** |
| **`caps.kv` `list` (20 keys)** | In-memory (`BTreeMap`, no `--db`) | `200` | **`0.304 ms`** | `3.167 ms` | `11.524 ms` | **`1,232.4 req/s`** |
| **`caps.crypto` `sha256` (256 B)** | Host edge (`tts_kernel::crypto`) | `300` | **`0.322 ms`** | `3.557 ms` | `6.403 ms` | **`1,295.7 req/s`** |
| **`caps.crypto` `hmacSign` (256 B)** | Host edge (`env` secret, scrubbed) | `300` | **`0.299 ms`** | `2.796 ms` | `7.315 ms` | **`1,315.6 req/s`** |
| **`caps.crypto` `hmacVerify` (`prevEnv`)** | Host edge (dual-secret constant-time) | `300` | **`0.275 ms`** | `2.444 ms` | `5.674 ms` | **`1,634.6 req/s`** |
| **`caps.kv` `put` (256 B)** | Durable SQLite WAL (`--db`, `synchronous=FULL`) | `100` | **`8.262 ms`** | `18.524 ms` | `61.218 ms` | **`104.8 req/s`** |
| **`caps.kv` `get` (256 B)** | Durable SQLite WAL (`--db`, `synchronous=FULL`) | `300` | **`3.131 ms`** | `5.405 ms` | `8.159 ms` | **`307.4 req/s`** |
| **`caps.kv` `list` (20 keys)** | Durable SQLite WAL (`--db`, `synchronous=FULL`) | `200` | **`2.169 ms`** | `3.944 ms` | `9.700 ms` | **`420.7 req/s`** |

Note: Under `--db`, every `kv.put` commits both the write-before-effect `wal_turns` record and the atomic `wal_kv` transaction with SQLite `PRAGMA synchronous = FULL` so data survives `SIGKILL` with zero lost writes.

---

## 3. Architecture Budget & Verification Scorecard (`v0.24.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Architecture Budget (`cargo atlas`)** | `cargo atlas policy` & `cargo atlas stages --json` (`0` `.config/architecture.toml` cap edits) | **`48,690 / 50,500` core token-lines (`+959` vs `v0.23.0`, `1,810` headroom, `0` violations)** · public surface `tts 146/200`, `tts-engine 224/250`, `tts-kernel 151/210`, `tts-prove 46/120` |
| **Workspace Line Coverage (`cargo llvm-cov`)** | `cargo llvm-cov --workspace --locked --summary-only --fail-under-lines 90` (`37,212` lines, `45,224` regions, `3,564` functions) | **`91.91%` line coverage (`91.53%` functions, `89.26%` regions)** |
| **VM Opcode & Dependency Discipline** | `crates/tts-kernel/src/bytecode.rs::Op`, workspace `Cargo.toml` | **`41` VM opcodes (`0` new opcodes, `0` new `Builtin` variants, `0` new Cargo dependencies)** |
| **Structural Lint (`deslop-please`)** | `deslop-please --allow .deslop-please.allow` | **`deslop-please: ok` (`0` unallowlisted errors)** |
| **Slice 24 Engine & Box Suites** | `tests/slice24_engine_v20.rs` & `tests/slice24_box_v23_kv_crypto.rs` (`Caps.kv`/`Caps.crypto` parity, `__label` taint, `tts sim`, `tts prove --cache --sarif --cert` v10, `wal_kv` quotas & `SIGKILL` recovery, `prevEnv` HMAC rotation, Linux `/proc/<pid>/environ` secret-scrubbing proof, 26 `/metrics`, zero-FS-grant boxed Node session persistence) | **PASS** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded kernel `Value`, `Buddy`, `Region`, `Object`, `Array`, `Map` invariants | **`143` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety`, `Preemption`, `Verify` (5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`crates/tts-kernel`)** | `crates/tts-kernel/src/**` untouched vs `v0.23.0` (`18/18` harnesses verified) | **`18 / 18` harnesses preserved (`0` kernel code edits)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, `supervision` (`crates/tts-engine/src/runtime/` untouched; only `Host::replied` re-anchored in `tsmodel.lock`) | **`6 / 6` specs passing (`0` stale anchors)** |
| **Smoke, Corpus, Examples & Sim** | `contract/smoke`, `contract/compare.mjs corpus` (`20/20`), `tts test --jobs=4 --compare-node` (`18/18` across 5 examples), `npm test` (`31/31`), `sim/run.mjs` (`1..100` + `--host 1..30`) | **PASS** |
| **External Conformance (`trusted-ts-checks`)** | `slices/24/conformance.mjs` (`29ecdde9318a3db5d6c146a87da62e2f3add2924`) | **`45 / 45` checks passed** (negative control on `v0.23.0`: `42 / 45`, exit `1`, failing only `2m`, `6t`, `6u`) |
