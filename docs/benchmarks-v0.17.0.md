# `trusted-ts` `v0.17.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.17.0` (Slice 17: Architecture Slimming, Engine Contract v16 / Box Contract v18, pre-1.0). For outbound `http[].keepAlive` mTLS/CA/HTTP pooling (`0.406 ms` p50 / `2,057 req/s` Custom-CA), dual-secret `listen[].auth.prevEnv` (`0.001 ms` constant-time parity), and `listen[].maxBodyBytes` `413` edge rejection, see [docs/benchmarks-v0.16.0.md](benchmarks-v0.16.0.md); for host-edge `listen[].cors` preflight (`0.101 ms` p50 / `9,645 req/s`) and parallel `tts test --jobs=8` (`4.83x` VM speedup), see [docs/benchmarks-v0.15.0.md](benchmarks-v0.15.0.md); for inbound mutual TLS (`listen[].tls.clientCa`, `351 req/s` cold / `1,345 req/s` `keep-alive`), edge `listen[].rateLimit` `429` shedding (`0.076 ms` p50 / `16,713 req/s`), and `tts-box wal verify` (`45.64 ms` p50 across `1,000` turns), see [docs/benchmarks-v0.14.0.md](benchmarks-v0.14.0.md); for zero-cost static `try`/`catch` loops, cross-frame exception unwind (`1.41 µs` p50 / `710.9k unwinds/s`), and parallel `tts prove --jobs=4` (`3.30x` cold / `19.09x` warm), see [docs/benchmarks-v0.13.0.md](benchmarks-v0.13.0.md); for `SIGHUP` live TLS certificate rotation (`3.44 ms` p50) and online `tts-box wal backup` (`10.38 ms` p50), see [docs/benchmarks-v0.12.0.md](benchmarks-v0.12.0.md); for 1,000-actor memory density (`8.44 KiB / actor`) and hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **TLS / Retries / Persistence** | Symmetric inbound & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3, `listen[].hsts`), per-origin `http[].keepAlive` pool & idempotent `http[].retry` (`http.rs`, `http_pool.rs`), `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`, online `limits.compactEvery` `PRAGMA wal_checkpoint(PASSIVE)`) |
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

## 2. Outbound `http[].retry` Recovery Latency (`tts-box serve`)

Box Contract v18 §5, §6.5, and §7.3 add optional per-origin `http[].retry` (`{"maxAttempts":2..=5,"initialBackoffMs"?:10..=5000,"maxBackoffMs"?:10..=30000,"retryStatuses"?:[408|429|500|502|503|504,...]}` in `src/bin/tts-box/http.rs`). Only idempotent HTTP methods (`GET`, `HEAD`, `PUT`, `DELETE`) are retried on transient `network_error` or configured status codes within the effective call deadline (`http[].timeoutMs` or `limits.deadline`), using exponential backoff `min(maxBackoffMs, initialBackoffMs * 2^(attempt - 1))` and incrementing `tts_box_http_outbound_retries_total` on `GET /metrics`; `POST` and `PATCH` are never retried automatically.

Workloads (end-to-end `target/release/tts-box serve` over persistent inbound HTTP/1.1 `keep-alive` → strict proxy actor `{ http: … }` → loopback Node 24 upstream with `retry: { maxAttempts: 4, initialBackoffMs: 10, maxBackoffMs: 100 }` — theoretical 2-retry backoff floor `10 ms + 20 ms = 30.0 ms` — after `15`-request warmup):

| Outbound `http[].retry` Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Upstream Hits / `tts_box_http_outbound_retries_total` Delta |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Clean `200` `GET` baseline (`retry` enabled, `keepAlive: false`)** | `300` | **`1,190.3 req/s`** | `0.455 ms` | **`0.733 ms`** | `1.334 ms` | `2.236 ms` | `300` hits (`1.0x`) · **`+0` retries** |
| **Clean `200` `GET` warm pooled baseline (`retry` + `keepAlive: true`)** | `300` | **`1,939.1 req/s`** | `0.250 ms` | **`0.426 ms`** | `0.929 ms` | `1.508 ms` | `300` hits (`+300` `pool_reuses_total`) · **`+0` retries** |
| **Idempotent `GET` `503 × 2 → 200` (`retry`, `keepAlive: false`)** | `100` | **`29.9 req/s`** | `31.859 ms` | **`33.207 ms`** | `34.231 ms` | `37.136 ms` | `300` hits (`3.0x`, `100%` `200 OK`) · **`+200` retries** |
| **Idempotent `GET` `503 × 2 → 200` (`retry` + `keepAlive: true`)** | `100` | **`30.6 req/s`** | `31.594 ms` | **`32.416 ms`** | `33.982 ms` | `35.135 ms` | `300` hits (`+300` `pool_reuses_total`, `100%` `200 OK`) · **`+200` retries** |
| **Idempotent `GET` TCP reset `× 2 → 200` (`retry`, `keepAlive: false`)** | `80` | **`30.0 req/s`** | `31.956 ms` | **`32.999 ms`** | `35.288 ms` | `36.949 ms` | `240` hits (`3.0x`, `100%` `200 OK`) · **`+160` retries** |
| **Non-idempotent `POST` against `503` upstream (`retry` configured)** | `300` | **`1,042.6 req/s`** | `0.502 ms` | **`0.790 ms`** | `1.793 ms` | `3.050 ms` | **`300` hits (`1` hit/req only, `503` returned)** · **`+0` retries** |

Notes:
- Across `503 × 2 → 200` (`10 ms + 20 ms = 30.0 ms` backoff), `tts-box` recovers `100%` of idempotent `GET` calls at **`32.416 ms` `p50` (`+2.416 ms` host + actor + socket overhead)** with `keepAlive: true` and **`33.207 ms` `p50`** unpooled, while non-idempotent `POST` calls to the same `retry`-configured origin execute **exactly `1` upstream attempt (`+0` `tts_box_http_outbound_retries_total`, `0.790 ms` `p50`)**.

---

## 3. Online `limits.compactEvery` SQLite WAL Auto-Compaction (`tts-box serve --db=<file> --log-format=json`)

Box Contract v18 §5, §6.9, §7.3, and §8.2 add optional `limits.compactEvery` (`10..=1_000_000` under `--db=<file>` in `src/bin/tts-box/wal.rs`). Every `compactEvery` committed turns, the host snapshots eligible idle JSON-snapshottable actors, computes the safe pending-workflow retention watermark, deletes superseded `wal_turns` and older `wal_snapshots` (preserving `Map`-state actor turns and open workflows), runs non-blocking `PRAGMA wal_checkpoint(PASSIVE)` (never blocking `VACUUM` online), increments `tts_box_wal_compactions_total`, and emits `"event":"wal_compact"` in `--log-format=json` stderr logs.

Workloads (`target/release/tts-box serve --db=<file> --log-format=json` over persistent HTTP/1.1 `keep-alive`, `384`-byte `POST` body mutating a checksummed sliding-window `ledger` actor per turn, `200` sequential turns and `1,000`-turn steady-state check, followed by clean `SIGTERM` shutdown, `tts-box wal verify --json`, and `tts-box replay`):

| Durable WAL Workload (`tts-box serve --db=<file> --log-format=json`) | Throughput (`req/s`) | Request `p50` (Regular / Compact Turn) | `p95` / `p99` | Live `wal_turns` / `wal_snapshots` | Live `tts_box_wal_bytes` | `wal_compactions_total` | Post-Shutdown `wal verify` / `replay` |
| :--- | ---: | :--- | :--- | :--- | ---: | ---: | :--- |
| **`200` turns — no `compactEvery` (`snapshotEvery: 20`)** | `449.1 req/s` | **`2.037 ms`** (`2.037 ms` / —) | `3.254` / `5.014 ms` | `200` / `10` | `3,732,536 B` (`3.56 MiB`) | `0` | `21.59 ms` / `12.94 ms` (`ok: true`) |
| **`200` turns — `snapshotEvery: 20, compactEvery: 40`** | **`749.7 req/s`** | **`0.891 ms`** (`0.872 ms` / `3.503 ms`) | `3.276` / `7.384 ms` | **`0` / `1`** | **`905,904 B` (`884.7 KiB`, `4.12x` smaller)** | **`5`** (`5` `wal_compact` logs) | **`6.69 ms` (`3.23x` faster)** / `10.33 ms` (**exact match**) |
| **`1,000` turns — no `compactEvery` (`snapshotEvery: 20`)** | `742.0 req/s` | **`0.966 ms`** (`0.966 ms` / —) | `2.726` / `4.644 ms` | `1,000` / `50` | `4,836,904 B` (`4.61 MiB`) | `0` | `80.20 ms` / `7.56 ms` (`ok: true`) |
| **`1,000` turns — `snapshotEvery: 20, compactEvery: 40`** | **`858.6 req/s`** | **`0.827 ms`** (`0.820 ms` / `3.833 ms`) | `2.958` / `4.779 ms` | **`0` / `1`** | **`905,904 B` (`884.7 KiB`, `5.34x` smaller)** | **`25`** (`25` `wal_compact` logs) | **`5.60 ms` (`14.32x` faster)** / `4.80 ms` (**exact match**) |

Notes:
- Non-blocking `PRAGMA wal_checkpoint(PASSIVE)` keeps compaction-turn median latency at **`3.503 ms`–`3.833 ms` (`8.068 ms` max across `1,000` turns)** while capping `tts_box_wal_bytes` at a constant **`905,904 B` (`0 B` growth between `200` and `1,000` turns)**, cutting post-shutdown `tts-box wal verify --json` time by **`3.23x` (`200` turns) to `14.32x` (`1,000` turns)**, and reconstructing byte-for-byte identical `tts-box replay` state (`seq: 200, checksum: 44852564` and `seq: 1000, checksum: 1777488292`).

---

## 4. Engine Contract v16 Ergonomics (`tts run` `41`-Opcode VM vs Node 24)

Engine Contract v16 lowers `try`/`catch`/`finally` across `await caps.<op>(…)` inside `export async function handle` (`cps.rs`, `emit_try.rs`), ECMA-262 `a.fill(value, start?, end?)` (`Builtin::ArrFill`), 2-argument prototype-free `Object.assign(target, source)`, `Math.pow(a, b)`, and 32-bit signed `Math.imul(a, b)` (`Builtin::MathImul`, `StackSafety.lean`, `builtins_sym_s15.rs`, `tts-prove-cache-v6`) onto the existing **`41`-opcode VM** (`0` new opcodes).

Workloads (measured post-`spawn` across `7` interleaved runs after warmup, `target/release/tts run --fuel=50000000 --mailbox=1024 --cap=16777216 --alloc=4194304` vs `node contract/node-driver.mjs`, including JSON line-protocol dispatch, `MessageType` crossing validation, `invariant(state)` verification at every `await` suspension and completion, and end-of-turn region copy):

| Engine Contract v16 Workload | Scale | `tts` `min` | `tts` `p50` | `tts` Per-Unit (`min`) | Node 24 `p50` | Differential Parity |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **`async function handle` `try`/`catch`/`finally` across `await`** | `250` multi-step workflows (`875` turns) | `68.27 µs / wf` | **`70.18 µs / wf`** (**`1.35x` faster**) | `19.51 µs / turn` | `94.84 µs / wf` | **Byte-identical** (`876 / 876` lines) |
| **`a.fill(val, start, end)` hot loop (`32`-elem array, `+/-` bounds)** | `500` turns × `1,000` `.fill` calls | `213.90 µs` | **`218.99 µs`** | **`213.9 ns / fill`** | `56.60 µs` | **Byte-identical** (`501 / 501` lines) |
| **`Object.assign(target, src)` hot loop (`6`-key + `4`-key merge)** | `500` turns × `500` `.assign` calls | `145.74 µs` | **`164.37 µs`** | **`291.5 ns / assign`** | `43.15 µs` | **Byte-identical** (`501 / 501` lines) |
| **`Math.imul(a, b)` + `Math.pow(a, b)` numerical/hash kernel** | `500` turns × `5,000` iters | `1,081.55 µs` | **`1,148.76 µs`** | **`216.3 ns / iter`** | `93.19 µs` | **Byte-identical** (`501 / 501` lines) |

Reproducible CLI commands for `v0.17.0` unit tests, Z3 verification (`tts-prove-cache-v6`), and `doctor`:

```sh
rm -rf /tmp/tts-v0170-demo /tmp/tts-v0170-cache /tmp/tts-v0170.sarif

# Scaffold, run machine-readable check --json, parallel unit tests with Node 24 parity, and cached SARIF proof
target/release/tts-box init /tmp/tts-v0170-demo --template=basic
target/release/tts check --json /tmp/tts-v0170-demo/actor.ts /tmp/tts-v0170-demo/actor.test.ts
target/release/tts test --jobs=4 --json --compare-node /tmp/tts-v0170-demo/actor.test.ts
target/release/tts prove --jobs=2 --json --sarif=/tmp/tts-v0170.sarif --cache=/tmp/tts-v0170-cache examples/ops-desk/manifest.json

rm -rf /tmp/tts-v0170-demo /tmp/tts-v0170-cache /tmp/tts-v0170.sarif
```

---

## 5. Architecture Slimming, Line Coverage & Formal Proof Summary (`v0.17.0`)

### 5.1 Core Workspace Token-Line Budget (`cargo atlas`)

Slice 17 (`#60` + `#61`) paired behavior-preserving deduplication across `tts-engine` and `tts-prove` (`-1,033` core token-lines) with Engine Contract v16 and Box Contract v18 (`+728` core token-lines), reducing total core token-lines by **`-305` net** relative to `v0.16.0` (`48,507 → 48,202 / 50,500`, `2,298` token-lines of headroom) with **zero** `.config/architecture.toml` edits and **zero** new Cargo dependencies:

| Crate | Policy Cap | `v0.16.0` | After Slimming (`#60`) | `v0.17.0` (`#61`) | Net vs `v0.16.0` | Headroom |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`tts-kernel`** | `6,500` | `6,050` | `6,052` | **`6,052`** | `+2` | `448` |
| **`tts-engine`** | `19,500` | `19,498` | `18,900` | **`19,006`** | **`-492`** | `494` |
| **`tts-prove`** | `9,500` | `9,472` | `9,035` | **`9,035`** | **`-437`** | `465` |
| **`tts`** | `15,000` | `13,487` | `13,487` | **`14,109`** | `+622` | `891` |
| **Core Total** | **`50,500`** | **`48,507`** | **`47,474`** | **`48,202`** | **`-305`** | **`2,298`** |

### 5.2 Formal Proof, Coverage & Safety Audit Summary (`v0.17.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **VM Opcode Ceiling** | `crates/tts-kernel/src/bytecode.rs::Op` (`<= 45` verification ceiling) | **`41` VM opcodes (`0` new opcodes)** |
| **Line Coverage (`cargo llvm-cov`)** | `cargo llvm-cov --workspace --summary-only --fail-under-lines 85` (`37,102` lines, `64,542` regions, `2,637` functions) | **`87.60%` line coverage (`86.78%` regions, `85.86%` functions)** |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel` (`16`), `tts-engine` (`3`), `tts-prove` (`0`), `tts` (`35`), and `tests/` (`48`; `102` total sites) | **100% documented (`0` undocumented blocks, `0` `unsafe` in `tts-prove` & `http_pool.rs`)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`141` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety` (`41` opcodes + `unwindFrames` + `ArrFill` / `MathImul` Slice 17 built-ins), `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, multi-chunk `Object`, and `verify_function_stack` handler/stack bounds (`14` harnesses) | **`14 / 14` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models (`167,600` states explored) | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 17 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v16 + Box Contract v18 conformance suite (`d96d57096bd4cdf7de5b3821ae437ba07b666873`) | **`28 / 28` checks passed** |
