# `trusted-ts` `v0.25.0` Capabilities, Benchmarks & Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.25.0` (Slice 25 — Engine Contract v20 & Box Contract v24: `tts-box init --template=hono|express`, `tts-box dev` Checked Watch-Reload Supervisor, Declarative Actor `sse` & Live Sandboxed Box `streamBox` HTTP Server-Sent Events Streaming, and 28-Family `/metrics`, pre-1.0). For Slice 24 durable `Caps.kv` & edge `Caps.crypto` baselines, see [docs/benchmarks-v0.24.0.md](benchmarks-v0.24.0.md); for Slice 23 architecture slimming & Kani `18/18` baselines, see [docs/benchmarks-v0.23.0.md](benchmarks-v0.23.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU / Memory** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated), 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v26.13.1`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **Contracts** | Engine Contract v20 (`contract/contract.md`, unchanged) & Box Contract v24 (`contract/boxes.md`) (`41` VM opcodes, `0` new `Builtin` variants, `0` new Cargo dependencies, `0` `.rs` edits in `crates/`) |
| **Formal Proof & Lint Tools** | Verus `0.2026.11.02.8bf68ee`, Lean `4.36.0`, Kani `0.68.0` / CBMC `6.11.0`, `@tsmodel`, `cargo-llvm-cov`, `cargo-atlas 0.19.0`, `deslop-please` |

---

## 2. HTTP SSE Streaming & `tts-box dev` Watch-Reload Benchmarks

Measured over loopback HTTP/1.1 through `target/release/tts-box` (`100` events/stream for both declarative actor `sse: [...]` and live Landlock + seccomp `net: false` box `streamBox` async-generator relay; `5` consecutive edit-to-live-HTTP cycles for `tts-box dev` checked actor reload and Linux box `app/*.ts` fast-sync reload):

| Workload (`--release --locked`) | Mode / Isolation | Samples | First-Byte p50 (p95) | Total / Reload p50 (p95 / max) | Throughput |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **Declarative Actor SSE (`sse: [...]`, 100 events/stream)** | `tts-box serve` (`boxes: []`, chunked `text/event-stream`) | `40` streams (`4,000` events) | **`0.849 ms`** (`2.992 ms`) | **`1.292 ms`** (`3.315 ms`) | **`54,167 events/s`** |
| **Sandboxed Box SSE (`streamBox`, 100 events/stream)** | `tts-box serve` (Landlock + seccomp `net: false`, NDJSON pipe) | `25` streams (`2,500` events) | **`0.969 ms`** (`1.769 ms`) | **`1.600 ms`** (`2.584 ms`) | **`55,750 events/s`** |
| **`tts-box dev` Actor `.ts` Hot-Reload** | Watch poll → `tts check` → graceful child restart → HTTP `200` | `5` edits | — | **`683.1 ms`** (`1,007.4 ms` max) | — |
| **`tts-box dev` Box `app/*.ts` Fast-Sync Reload** | Watch poll → `audit --offline` → atomic `app/` + `.stamp` swap → HTTP `200` (zero `npm ci`) | `5` edits | — | **`402.1 ms`** (`450.1 ms` max) | — |

---

## 3. Architecture Budget & Verification Scorecard (`v0.25.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Architecture Budget (`cargo atlas`)** | `cargo atlas policy` & `cargo atlas stages --json` (`0` `.config/architecture.toml` cap edits) | **`49,002 / 50,500` core token-lines (`+312` vs `v0.24.0`, `1,498` headroom, `tts <= 15,000`, `0` violations)** · public surface `tts 146/200`, `tts-engine 224/250`, `tts-kernel 151/210`, `tts-prove 46/120` |
| **Workspace Line Coverage (`cargo llvm-cov`)** | `cargo llvm-cov --workspace --locked --summary-only --fail-under-lines 90` (`37,557` lines, `46,053` regions, `3,670` functions) | **`91.83%` line coverage (`91.14%` functions, `89.18%` regions)** |
| **VM Opcode & Dependency Discipline** | `crates/tts-kernel/src/bytecode.rs::Op`, workspace `Cargo.toml` | **`41` VM opcodes (`0` new opcodes, `0` new `Builtin` variants, `0` new Cargo dependencies, `0` `.rs` edits in `crates/`)** |
| **Structural Lint (`deslop-please`)** | `deslop-please --allow .deslop-please.allow` (`0` new allowlist entries) | **`deslop-please: ok` (`0` unallowlisted errors)** |
| **Slice 25 Init, Dev & SSE Suites** | `tests/slice25_init_and_dev.rs` & `tests/slice25_sse_streaming.rs` (6-file `init --template=hono\|express` through `tts check`/`test`/`prove`, `tts-box dev` checked actor reload + broken-edit fail-closed + Linux box `app/*.ts` fast-sync, declarative `sse` + live `streamBox` async-generator & Web `Response(ReadableStream)` relay, disconnect/crash cleanup, 28 `/metrics`) | **PASS** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded kernel `Value`, `Buddy`, `Region`, `Object`, `Array`, `Map` invariants | **`143` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety`, `Preemption`, `Verify` (5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`crates/tts-kernel`)** | `crates/tts-kernel/src/**` untouched vs `v0.24.0` (`18/18` harnesses verified) | **`18 / 18` harnesses preserved (`0` kernel code edits)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, `supervision` (`0` `tsmodel.lock` edits) | **`6 / 6` specs passing (`0` stale anchors)** |
| **Smoke, Corpus, Examples & Sim** | `contract/smoke`, `contract/compare.mjs corpus` (`20/20`), `tts test --jobs=4 --compare-node` (`18/18` across 5 examples), `npm test` (`31/31`), `sim/run.mjs` (`1..100` + `--host 1..30`) | **PASS** |
| **External Conformance (`trusted-ts-checks`)** | `slices/25/conformance.mjs` (`82386d3c3b2f35e5c8217c314ec7845a5db53097`) | **`48 / 48` checks passed** (negative control on `v0.24.0`: `45 / 48`, exit `1`, failing only `4c`, `6v`, `6w`) |
