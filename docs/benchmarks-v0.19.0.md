# `trusted-ts` `v0.19.0` Reproducible Hardening Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.19.0` (Slice 19 — Pre-1.0 Hardening: Engine Contract v17 / Box Contract v19, zero contract or opcode churn). For outbound `http[].circuitBreaker` fast-fail (`0.189 ms` p50 / `3,826 req/s`, `547.3x` faster than degraded upstream), host-edge `listen[].allowCidrs` (`0.246 ms` p50 `403`), and Engine Contract v17 micro-benchmarks, see [docs/benchmarks-v0.18.0.md](benchmarks-v0.18.0.md); for outbound `http[].retry` recovery latency (`32.416 ms` p50 `503×2 → 200`) and online `limits.compactEvery` WAL auto-compaction (`4.12x`–`5.34x` smaller WAL), see [docs/benchmarks-v0.17.0.md](benchmarks-v0.17.0.md); for outbound `http[].keepAlive` mTLS/CA/HTTP pooling (`0.406 ms` p50 / `2,057 req/s` Custom-CA) and dual-secret `listen[].auth.prevEnv`, see [docs/benchmarks-v0.16.0.md](benchmarks-v0.16.0.md); for host-edge `listen[].cors` preflight (`0.101 ms` p50 / `9,645 req/s`) and parallel `tts test --jobs=8` (`4.83x` VM speedup), see [docs/benchmarks-v0.15.0.md](benchmarks-v0.15.0.md); for inbound mutual TLS (`listen[].tls.clientCa`), edge `listen[].rateLimit` `429` shedding (`0.076 ms` p50), and `tts-box wal verify`, see [docs/benchmarks-v0.14.0.md](benchmarks-v0.14.0.md); for zero-cost static `try`/`catch` loops and parallel `tts prove --jobs=4` (`3.30x` cold / `19.09x` warm), see [docs/benchmarks-v0.13.0.md](benchmarks-v0.13.0.md); for `SIGHUP` live TLS certificate rotation (`3.44 ms` p50) and online `tts-box wal backup` (`10.38 ms` p50), see [docs/benchmarks-v0.12.0.md](benchmarks-v0.12.0.md); for 1,000-actor memory density (`8.44 KiB / actor`) and hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **Edge / Resilience / Persistence** | Symmetric inbound & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3, `listen[].hsts`, dispatch-time `tls_gen` pool guard across `SIGHUP`), header-stage `listen[].allowCidrs` & shared/per-IP `listen[].rateLimit` (`listen/cidr.rs`, `listen/http_wire.rs`, `listen/rate_limit.rs`), per-origin `http[].keepAlive`, `http[].retry` & `http[].circuitBreaker` (`http.rs`, `http_pool.rs`, `http_cb.rs`), `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`, online `limits.compactEvery`) |
| **Formal Proof & Coverage Tools** | Z3 `4.16.0` (64-bit), Verus `0.2026.11.02.8bf68ee`, Lean `4.36.0`, Kani `0.68.0` / CBMC `6.11.0`, `cargo-llvm-cov 0.9.1`, `cargo-atlas 0.19.0` |

Build the release binaries, install pinned TypeScript dependencies, and run preflight diagnostics before running any benchmark below:

```sh
npm ci
cargo build --release --locked
target/release/tts --version
target/release/tts-box --version
target/release/tts-box doctor --json
```

---

## 2. Differential VM Fuzzing Throughput & Fuel-Slice Parity vs Node 24 (`tts run` vs `contract/node-driver.mjs`)

Slice 19 (`tests/slice19_fuzz_and_soak.rs`) exercises deterministic seeded sync + async CPS TypeScript actors (`do … while` across sync functions and `await`, `try`/`catch`/`finally` sync + across `await`, `interface extends`, rest/default destructuring, `Map` mutations & `entries()`, `toSorted(cmp)` & `a.with`, `Object.is`, BMP/astral `codePointAt`/`String.fromCodePoint`, `Math.imul`/`Math.clz32`, mid-suspension `snapshot`s, and `invariant(state)` checks) against `node contract/node-driver.mjs` across tight preemptive `--fuel` slices (`200`, `500`, `1000`) and unpreempted execution (`50000000`).

Workloads (`1,000` interactive JSONL line-protocol operations across `4` synchronous and `2` multi-step `async` CPS actors, measured across `5` runs after warmup):

| Runtime & Fuel-Slice Configuration | JSONL Ops | Wall `min` | Wall `p50` | Wall `p95` | Per-Op (`p50`) | Throughput (`ops/s`) | Differential Parity vs Node 24 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`node contract/node-driver.mjs` (Node `v24.20.0` reference)** | `1,000` | `162.36 ms` | **`173.14 ms`** | `246.71 ms` | `173.14 µs` | `5,775.6 ops/s` | Reference baseline |
| **`target/release/tts run --fuel=200` (tight preemption)** | `1,000` | `74.31 ms` | **`74.95 ms`** (**`2.31x` faster**) | `92.95 ms` | **`74.95 µs`** | **`13,341.8 ops/s`** | **`1,000 / 1,000` byte-identical (`0` divergences)** |
| **`target/release/tts run --fuel=500`** | `1,000` | `57.44 ms` | **`67.96 ms`** (**`2.55x` faster**) | `89.78 ms` | **`67.96 µs`** | **`14,713.9 ops/s`** | **`1,000 / 1,000` byte-identical (`0` divergences)** |
| **`target/release/tts run --fuel=1000`** | `1,000` | `62.42 ms` | **`67.93 ms`** (**`2.55x` faster**) | `95.25 ms` | **`67.93 µs`** | **`14,720.5 ops/s`** | **`1,000 / 1,000` byte-identical (`0` divergences)** |
| **`target/release/tts run --fuel=50000000` (unpreempted)** | `1,000` | `53.60 ms` | **`66.84 ms`** (**`2.59x` faster**) | `75.87 ms` | **`66.84 µs`** | **`14,961.0 ops/s`** | **`1,000 / 1,000` byte-identical (`0` divergences)** |

Notes:
- Even under aggressive `200`-instruction fuel preemption (`--fuel=200`), `tts run` executes the full `1,000`-operation sync + async CPS schedule in **`74.95 ms` `p50` (`13,341.8 ops/s`, `2.31x` faster than Node 24's `173.14 ms` `p50`)** with **`0` byte divergences** (`5,000 / 5,000` replies per fuel setting across all `5` runs). Preemption overhead from `--fuel=50000000` (`66.84 µs/op`) down to `--fuel=500` (`67.96 µs/op`) is only **`+1.12 µs / op` (`+1.7%`)**, and **`+8.11 µs / op` (`+12.1%`)** at `--fuel=200`.

---

## 3. `SIGKILL` Power-Loss WAL Crash-Recovery & Online `limits.compactEvery` Soak (`tts-box serve --db=<file>`)

Box Contract v19 write-before-effect durability commits every turn to SQLite WAL (`synchronous = FULL`) before dispatching external effects or returning HTTP replies, while `limits.compactEvery` atomically prunes superseded pre-snapshot rows inside a single SQLite transaction (`WalStore::prune_online`) followed by non-blocking `PRAGMA wal_checkpoint(PASSIVE)`.

Workload (`5` consecutive `SIGKILL` crash cycles × `100` durable HTTP/1.1 `keep-alive` `POST /commit` turns = **`500` acknowledged `200 OK` writes** under `snapshotEvery: 5, compactEvery: 10` and `--log-format=json`, followed by cold post-`SIGKILL` restart recovery, `tts-box wal verify --json`, and `tts-box replay`):

| Durable Crash-Recovery Stage (`--release --locked`, `synchronous = FULL`) | Samples | `min` | Median (`p50`) | `p95` | `p99` | Throughput / Integrity Result |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Steady-state durable HTTP turn (`snapshotEvery: 5, compactEvery: 10`)** | `500` turns | `0.540 ms` | **`1.790 ms`** | `6.313 ms` | `10.065 ms` | **`415.1 req/s`** (`50` online compactions across `5` cycles) |
| **Post-`SIGKILL` restart-to-listening WAL recovery (`tts-box serve --db`)** | `5` crashes | `7.365 ms` | **`7.846 ms`** | `8.131 ms` | `8.131 ms` | **`0` lost `200 OK` writes** (`500 / 500` turns, `sum = 1,975 / 1,975`) |
| **Post-soak `tts-box wal verify --json`** | `5` runs | `4.566 ms` | **`5.680 ms`** | `7.723 ms` | `7.723 ms` | `ok: true, integrity: "ok", turns: 0, verifiedSnapshots: 1, errors: []` |
| **Post-soak `tts-box replay` state reconstruction** | `5` runs | `4.686 ms` | **`6.045 ms`** | `8.199 ms` | `8.199 ms` | Compacted DB + WAL footprint: **`432,464 B` (`422.3 KiB`)** |

---

## 4. Three Cross-Platform (`boxes: []`) Production Reference Services (`examples/`)

Slice 19 adds three cross-platform (`boxes: []`, Linux & macOS) production reference services in `examples/`, verified end-to-end in `tests/slice19_reference_apps.rs`:
1. **[examples/payments-webhook/](../examples/payments-webhook/README.md)** (`actor.ts`, `actor.test.ts`, `manifest.json`): Stripe-style HMAC-SHA256 (`env` + `prevEnv`) durable payment webhook service with async `try`/`catch`/`finally` across `await caps.http(…)`, `interface extends`, rest destructuring, `Map` idempotent event deduplication, `PciCardHint` (`__label: "pci"`) taint sanitization, outbound `keepAlive` + `retry` + `circuitBreaker`, and `--db` + `limits.compactEvery: 10`.
2. **[examples/tenant-mcp-hub/](../examples/tenant-mcp-hub/README.md)** (`router.ts`, `tenant.ts`, `hub.test.ts`, `manifest.json`): Multi-tenant Streamable HTTP MCP `2025-03-26` hub (`mode: "mcp"`) dispatching across isolated `tenant:*` `pools`, showcasing `do … while`, `Map`, inline HOFs, proven `TenantRawSecret` (`__label: "tenant_raw"`) taint declassification (`sanitizeTenantSecret`), dual-secret `bearer` (`env` + `prevEnv`), `allowCidrs`, and bounded per-IP `rateLimit`.
3. **[examples/edge-tls-gateway/](../examples/edge-tls-gateway/README.md)** (`gateway.ts`, `gateway.test.ts`, `manifest.json`): Zero-downtime symmetric mTLS API gateway (`listen[].tls.clientCa` + `http[].tls` client cert + live `SIGHUP` rotation), TLS-only `hsts`, host-edge `cors`, `allowCidrs`, W3C `traceparent` + `X-Request-Id` propagation, `Object.is` / `codePointAt` / `Math.clz32`, and `/readyz` graceful `SIGTERM` drain.

### 4.1 Static Verification & Parallel Unit-Test Timings (`tts prove --jobs=2`, `tts test --jobs=4`)

Measured across `5` runs per service (`tts prove --jobs=2 --json --sarif=<tmp> --cert=<tmp> --cache=<dir>` with `tts-prove-cache-v7`, and `tts test --jobs=4 [--compare-node] --json` including `tsc` `7.0.2` type-checking):

| Reference Service (`examples/`) | `tts prove` Cold `p50` (`min`) | `tts prove` Warm `--cache` `p50` (`min`) | Cache Speedup | `tts test --jobs=4` VM `p50` (`min`) | `tts test --jobs=4 --compare-node` `p50` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **`payments-webhook`** (`1` async actor, `pci` taint) | **`2,236.3 ms`** (`2,041.0 ms`) | **`493.2 ms`** (`466.0 ms`) | **`4.5x`** | **`411.6 ms`** (`381.3 ms`, `4/4` pass) | **`478.2 ms`** (`4/4` Node parity) |
| **`tenant-mcp-hub`** (`hub` + `tenant:*` pool, `tenant_raw` taint) | **`859.7 ms`** (`832.9 ms`) | **`473.2 ms`** (`430.2 ms`) | **`1.8x`** | **`358.6 ms`** (`357.1 ms`, `4/4` pass) | **`484.8 ms`** (`4/4` Node parity) |
| **`edge-tls-gateway`** (`1` async actor, `clz32`/`codePointAt`/`Object.is`) | **`2,320.7 ms`** (`2,242.4 ms`) | **`453.8 ms`** (`413.5 ms`) | **`5.1x`** | **`398.4 ms`** (`367.3 ms`, `4/4` pass) | **`561.7 ms`** (`4/4` Node parity) |

### 4.2 Live Durable Daemon Request Throughput & Latency (`tts-box serve --db=<file> --log-format=json`)

Measured over `300` sequential HTTP/1.1 / HTTPS `keep-alive` requests after a `20`-request warmup with **full SQLite WAL durability (`synchronous = FULL` + online `limits.compactEvery`)** and structured JSON logging enabled:

| Live Reference Service Workload (`tts-box serve --db`, `synchronous = FULL`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`payments-webhook` — HMAC-SHA256 settlement (`POST /webhooks/stripe` → pooled `PUT /v1/settlements`, `2` WAL fsyncs)** | `300` | **`130.1 req/s`** | `1.425 ms` | **`5.527 ms`** | `20.792 ms` | `29.573 ms` |
| **`payments-webhook` — Idempotent `Map` duplicate (`POST /webhooks/stripe`, `0` upstream HTTP calls, `1` WAL fsync)** | `300` | **`558.8 req/s`** (**`4.30x`**) | `0.557 ms` | **`1.241 ms`** (**`4.45x` faster**) | `4.281 ms` | `6.686 ms` |
| **`tenant-mcp-hub` — Bearer Streamable HTTP MCP `tools/call` (`hub` → `tenant:acme` pool actor, `3` WAL fsyncs)** | `300` | **`225.9 req/s`** | `1.629 ms` | **`3.228 ms`** | `9.518 ms` | `17.939 ms` |
| **`edge-tls-gateway` — Inbound mTLS + HSTS + CORS + `traceparent` → warm pooled mTLS backend (`2` WAL fsyncs)** | `300` | **`194.2 req/s`** | `1.458 ms` | **`3.541 ms`** | `10.468 ms` | `29.837 ms` |

Reproducible CLI commands for all three reference services:

```sh
rm -rf /tmp/s19-cache /tmp/s19-pay.sarif /tmp/s19-hub.sarif /tmp/s19-gw.sarif /tmp/s19-pay-cert.md /tmp/s19-hub-cert.md /tmp/s19-gw-cert.md

# Type-check (--json), parallel unit test with Node 24 parity, simulate, and prove all 3 reference services
target/release/tts check --json \
  examples/payments-webhook/actor.ts examples/payments-webhook/actor.test.ts \
  examples/tenant-mcp-hub/router.ts examples/tenant-mcp-hub/tenant.ts examples/tenant-mcp-hub/hub.test.ts \
  examples/edge-tls-gateway/gateway.ts examples/edge-tls-gateway/gateway.test.ts

target/release/tts test --jobs=4 --compare-node \
  examples/payments-webhook/actor.test.ts \
  examples/tenant-mcp-hub/hub.test.ts \
  examples/edge-tls-gateway/gateway.test.ts

target/release/tts prove --jobs=2 --json --sarif=/tmp/s19-pay.sarif --cert=/tmp/s19-pay-cert.md --cache=/tmp/s19-cache examples/payments-webhook/manifest.json
target/release/tts prove --jobs=2 --json --sarif=/tmp/s19-hub.sarif --cert=/tmp/s19-hub-cert.md --cache=/tmp/s19-cache examples/tenant-mcp-hub/manifest.json
target/release/tts prove --jobs=2 --json --sarif=/tmp/s19-gw.sarif  --cert=/tmp/s19-gw-cert.md  --cache=/tmp/s19-cache examples/edge-tls-gateway/manifest.json

rm -rf /tmp/s19-cache /tmp/s19-pay.sarif /tmp/s19-hub.sarif /tmp/s19-gw.sarif /tmp/s19-pay-cert.md /tmp/s19-hub-cert.md /tmp/s19-gw-cert.md
```

---

## 5. Architecture Budget, `90%+` Line Coverage & Formal Proof Summary (`v0.19.0`)

### 5.1 Post-Slimming Core Workspace Token-Line Budget & Top-File Concentration (`cargo atlas`)

Slice 19 (`#66`) behavior-preservingly slimmed the 4-crate core workspace from `49,141` (`v0.18.0`) down to **`48,076 / 50,500` core token-lines** — reclaiming **`-1,065` token-lines** and expanding policy headroom to **`2,424` token-lines** (`+1,065` vs `v0.18.0`'s `1,359`) with **zero** `.config/architecture.toml` edits, **zero** `crates/tts-engine/src/runtime/` edits (`@tsmodel` `6/6` lock hashes preserved), **zero** new Cargo dependencies, and **`+0` net public declarations** (`tts-kernel` `128/210`, `tts-engine` `219/250`, `tts-prove` `67/120`, `tts` `147/200`):

| Crate | Policy Cap | `v0.17.0` | `v0.18.0` (`#64`) | `v0.19.0` (`#66`–`#68`) | Net vs `v0.18.0` | Headroom | Production Files (`non_test_lines`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`tts-kernel`** | `6,500` | `6,052` | `6,056` | **`6,056`** | `0` | `444` | `14` files (`6,548` non-test lines, incl. Verus specs) |
| **`tts-engine`** | `19,500` | `19,006` | `19,215` | **`18,884`** | **`-331`** | `616` | `44` files (`19,940` non-test lines) |
| **`tts-prove`** | `9,500` | `9,035` | `9,208` | **`8,912`** | **`-296`** | `588` | `17` files (`9,544` non-test lines) |
| **`tts`** | `15,000` | `14,109` | `14,662` | **`14,224`** | **`-438`** | `776` | `42` files (`15,708` non-test lines) |
| **Core Total** | **`50,500`** | **`48,202`** | **`49,141`** | **`48,076`** | **`-1,065`** | **`2,424`** | **`117` files (`51,740` non-test lines)** |

Top 12 core source files by non-test LOC (`cargo atlas concentration --json`):

| Rank | Source File | Non-Test LOC | Top-Level Items | Largest Item (`lines`) | Notes |
| ---: | :--- | ---: | ---: | :--- | :--- |
| 1 | `crates/tts-kernel/src/arena.rs` | `1,360` | `6` | `Buddy` (`1,167`) | Includes inline `verus_kernel!` unbounded buddy allocator proofs |
| 2 | `crates/tts-kernel/src/object.rs` | `1,189` | `2` | `Region` (`891`) | Includes inline `verus_kernel!` `Object`/`Array`/`Str` layout proofs |
| 3 | `crates/tts-prove/src/loop_inv.rs` | `1,081` | `34` | `try_induct_loop` (`224`) | Slimmed from `1,156` (`-75` LOC in `#66`, `< 1,200` cap) |
| 4 | `crates/tts-prove/src/domain.rs` | `1,054` | `28` | `SymCtx` (`489`) | Slimmed from `1,192` (`-138` LOC in `#66`, `< 1,200` cap) |
| 5 | `crates/tts-engine/src/compiler/message.rs` | `1,008` | `33` | `Builder` (`238`) | `MessageType` & `interface extends` structural flattener |
| 6 | `crates/tts-engine/src/compiler/emit.rs` | `990` | `13` | `Emitter` (`768`) | Statement & `do … while` / loop bytecode lowering |
| 7 | `crates/tts-engine/src/compiler/emit_ops.rs` | `980` | `8` | `Emitter` (`847`) | Operator, destructuring & built-in call lowering |
| 8 | `crates/tts-engine/src/compiler/cps_caps.rs` | `947` | `26` | `validate_cap_member` (`313`) | `Caps` interface validation & answer-envelope synthesis |
| 9 | `crates/tts-engine/src/sim/manifest_spec.rs` | `943` | `31` | `load_manifest_spec` (`260`) | Slimmed from `1,012` (`-69` non-test LOC in `#66`) |
| 10 | `src/bin/tts-box/host/mcp_rpc.rs` | `937` | `13` | `Host` (`875`) | Durable turn completion, online compaction & stdio MCP |
| 11 | `crates/tts-prove/src/interp_sym.rs` | `907` | `21` | `run_states` (`313`) | Symbolic bytecode interpreter & `await` resumption |
| 12 | `crates/tts-prove/src/builtins_sym_ext.rs` | `887` | `17` | `step_global_or_ns_builtin` (`239`) | Symbolic `Object.*`, `JSON.*`, string & slice built-ins |

### 5.2 Workspace Line Coverage (`>= 90%` Gate), Safety Audit & Formal Proof Summary (`v0.19.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **VM Opcode Ceiling** | `crates/tts-kernel/src/bytecode.rs::Op` (`<= 45` verification ceiling) | **`41` VM opcodes (`0` new opcodes)** |
| **Line Coverage (`cargo llvm-cov`)** | `cargo llvm-cov --workspace --summary-only --fail-under-lines 90` (`37,305` lines, `65,083` regions, `2,802` functions; CI gate raised `85% → 90%`) | **`90.92%` line coverage (`89.88%` regions, `89.29%` functions)** |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel` (`16`), `tts-engine` (`3`), `tts-prove` (`0`), `tts` (`35`), and `tests/` (`57`; `111` total sites) | **100% documented (`0` undocumented blocks, `0` `unsafe` in `tts-prove`, `http_pool.rs`, `http_cb.rs` & `listen/cidr.rs`)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`141` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety` (`41` opcodes + `unwindFrames` + all Engine Contract v17 built-ins), `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, multi-chunk `Object`, and `verify_function_stack` handler/stack bounds (`14` harnesses) | **`14 / 14` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models (`167,600` states explored) | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 19 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v17 + Box Contract v19 + Pre-1.0 Hardening conformance suite (`44cecc46548fad9232d9ec30f51ba373770a4461`) | **`33 / 33` checks passed** |
