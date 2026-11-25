# `trusted-ts` `v0.15.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.15.0` (Slice 15: Engine Contract v14 / Box Contract v16, pre-1.0). For inbound mutual TLS (`listen[].tls.clientCa`, `351 req/s` cold / `1,345 req/s` `keep-alive`), edge `listen[].rateLimit` `429` shedding (`0.076 ms` p50 / `16,713 req/s`), and `tts-box wal verify` (`45.64 ms` p50 across `1,000` turns), see [docs/benchmarks-v0.14.0.md](benchmarks-v0.14.0.md); for zero-cost static `try`/`catch` loops, cross-frame exception unwind (`1.41 µs` p50 / `710.9k unwinds/s`), and parallel `tts prove --jobs=4` (`3.30x` cold / `19.09x` warm), see [docs/benchmarks-v0.13.0.md](benchmarks-v0.13.0.md); for `SIGHUP` live TLS certificate rotation (`3.44 ms` p50) and online `tts-box wal backup` (`10.38 ms` p50), see [docs/benchmarks-v0.12.0.md](benchmarks-v0.12.0.md); for 1,000-actor memory density (`8.44 KiB / actor`) and hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **TLS / Persistence** | Symmetric inbound & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3, WebPki client & custom-CA verifiers), `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`) |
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

## 2. Host-Edge `listen[].cors` Preflight `OPTIONS` Latency & Throughput (`tts-box serve`)

Box Contract v16 §5 and §6.7 add optional `listen[].cors` (`"http"` mode only: `allowedOrigins`, `allowedMethods`, `allowedHeaders`, `maxAgeSeconds` in `src/bin/tts-box/listen/cors.rs`). Browser preflight `OPTIONS` requests carrying `Access-Control-Request-Method` are answered directly at the host edge **before** `auth` and `rateLimit`, returning `HTTP/1.1 204 No Content` (`Access-Control-Allow-Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, `Access-Control-Max-Age`, `Vary: Origin`, `X-Request-Id`) for exact origin/method matches and `HTTP/1.1 403 Forbidden` (`Vary: Origin`, `Connection: close`) otherwise—without requiring credentials, consuming `rateLimit` tokens, or dispatching turns to `tts`.

Workloads (`target/release/tts-box serve`, listener configured with `cors`, `auth: {"type": "bearer"}`, and `rateLimit: {"requestsPerSecond": 1, "burst": 2}`):

1. **Single-socket HTTP/1.1 `keep-alive` preflight `OPTIONS` (`2,000` sequential unauthenticated requests, `Origin: https://app.example.com`, `Access-Control-Request-Method: POST`)**: Verifies `204 No Content`, `Access-Control-Allow-Origin`, `Vary: Origin`, `X-Request-Id` echo, `0` auth failures, `0` rate-limit `429`s, and `0` actor turns.
2. **Sustained 8-connection HTTP/1.1 `keep-alive` preflight `OPTIONS` (`10,000` unauthenticated requests across `8` concurrent sockets)**: Measures sustained single-process edge CORS preflight throughput.
3. **Disallowed-origin preflight `403` rejection (`500` unauthenticated requests, `Origin: https://evil.example.org`)**: Verifies `403 Forbidden` + `Vary: Origin` (`Connection: close`) with no `Access-Control-Allow-Origin` header and `0` actor turns.
4. **Authenticated `POST` with matching `Origin` (`500` `keep-alive` requests)**: Measures full end-to-end bearer-authenticated JSON actor dispatch + `Access-Control-Allow-Origin` & `Vary: Origin` response headers.

| Host-Edge `listen[].cors` Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Actor Turns / Auth & Rate-Limit Impact |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Preflight `OPTIONS` `204` (`1` `keep-alive` socket, no `Authorization`)** | `2,000` | **`6,658 req/s`** | `0.084 ms` | **`0.101 ms`** | `0.213 ms` | **`0.533 ms`** | **`0` turns** (`0` `401`s, `0` `429`s) |
| **Preflight `OPTIONS` `204` (`8` concurrent `keep-alive` sockets, no `Authorization`)** | `10,000` | **`9,645 req/s`** | `0.075 ms` | **`0.584 ms`** | `1.750 ms` | **`3.014 ms`** | **`0` turns** (`0` `401`s, `0` `429`s) |
| **Disallowed-Origin Preflight `403` (`Origin: https://evil.example.org`)** | `500` | **`3,304 req/s`** | `0.216 ms` | **`0.244 ms`** | `0.329 ms` | **`1.040 ms`** | **`0` turns** (`Connection: close`) |
| **Authenticated `POST` `200` + `Access-Control-Allow-Origin` (`keep-alive`)** | `500` | **`4,257 req/s`** | `0.120 ms` | **`0.149 ms`** | `0.489 ms` | **`1.582 ms`** | `500` turns (`Vary: Origin` appended) |

---

## 3. Outbound `http[].tls` Mutual TLS & Custom-CA Roundtrip Latency vs Plaintext HTTP

Box Contract v16 §3.8, §5, §6.5, §6.7, and §7.3 add symmetric outbound `http[].tls` (`{"ca"?,"cert"?,"key"?}` on `https://` origins, opened with `O_NOFOLLOW`, guarding `key` `mode & 0o004 == 0`, protected by workspace write guards, validated by `tts-box doctor`, and reloaded atomically fail-closed on `SIGHUP`), per-origin `http[].timeoutMs` (`100..=300000`), and 14-metric Prometheus `/metrics` (`tts_box_http_outbound_requests_total` and `tts_box_http_outbound_errors_total`).

Workloads (end-to-end `tts-box serve` inbound HTTP/1.1 `keep-alive` → strict proxy actor `{ http: … }` → loopback upstream with `SSL_OP_NO_TICKET` forcing a full cold ECDSA P-256 TLS 1.3 handshake on every outbound connection, `timeoutMs: 5000`, `200` sequential roundtrips after warmup):

| Outbound `http` Capability Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Plaintext `http://` (`allowPrivate: true`) roundtrip** | `200` | **`1,147 req/s`** | `0.475 ms` | **`0.653 ms`** | `1.614 ms` | `2.787 ms` |
| **Outbound `https://` Custom-CA (`http[].tls: { ca }`, full TLS 1.3)** | `200` | **`386 req/s`** | `1.238 ms` | **`1.815 ms`** | `6.453 ms` | `11.322 ms` |
| **Outbound `https://` mTLS + Custom-CA (`http[].tls: { ca, cert, key }`, full TLS 1.3)** | `200` | **`283 req/s`** | `1.620 ms` | **`2.302 ms`** | `9.196 ms` | `14.088 ms` |
| **Untrusted-CA Outbound TLS Rejection (`network_error` envelope)** | `100` | **`489 req/s`** | `0.764 ms` | **`1.143 ms`** | `5.706 ms` | `11.106 ms` |

Notes:
- Full cold outbound TLS 1.3 + custom-CA verification adds **`+1.162 ms` at `p50`** (`0.653 ms` → `1.815 ms`) over plaintext loopback `http://`, and adding mutual-TLS client-certificate presentation + upstream ECDSA P-256 `CertificateVerify` checking adds **`+0.487 ms` at `p50`** (`1.815 ms` → `2.302 ms`).
- Untrusted upstream certificates fail closed during the TLS handshake in **`1.143 ms` p50**, delivering `{ error: "network_error" }` to the actor and incrementing `tts_box_http_outbound_errors_total` alongside `tts_box_http_outbound_requests_total` on `GET /metrics`.

---

## 4. Engine Contract v14 Ergonomics (`tts run` `41`-Opcode VM vs Node 24)

Engine Contract v14 lowers lazy helper default parameters, object/array destructuring default values, exponentiation (`**`, `**=`) and 32-bit bitwise/shift operators (`~`, `&`, `|`, `^`, `<<`, `>>`, `>>>` + compound assignments), `reverse`/`shift`/`unshift`/`reduceRight`, and stable 0-arg and 1-arg inline-comparator `toSorted(cmp?)` and `sort(cmp?)` (`emit_sort.rs`, `builtins_s15.rs`) directly onto the existing **`41`-opcode VM** (`0` new opcodes).

Workloads (`500` turns measured post-`spawn` across `7` interleaved runs after warmup, `target/release/tts run --fuel=50000000 --mailbox=1024 --cap=16777216 --alloc=4194304` vs `node contract/node-driver.mjs`, including JSON line-protocol dispatch, `MessageType` crossing validation, `invariant(state)` verification, and end-of-turn region copy):

| Engine Contract v14 Workload (`500` turns) | Scale / Turn | `tts` `min` | `tts` `p50` | `tts` Per-Unit (`min`) | Node 24 `p50` | Differential Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Stable inline comparator `a.toSorted((x, y) => x.score - y.score)`** | `50` sorts (`32` objs) | `2,018.0 µs` | **`2,787.0 µs`** | `40.36 µs / sort` | `288.9 µs` | **Byte-identical** (`0` heap closures, tie-stable) |
| **In-place `a.sort((x, y) => x - y)` + `unshift` / `reverse` / `shift` / `reduceRight`** | `100` pipelines (`24` nums) | `2,773.9 µs` | **`3,135.3 µs`** | `27.74 µs / pipeline` | `243.0 µs` | **Byte-identical** |
| **32-bit bitwise/shift & exponentiation (`**`, `**=`, `&`, `|`, `^`, `~`, `<<`, `>>>`)** | `5,000` iters | `1,999.3 µs` | **`2,299.6 µs`** | `399.9 ns / iter` | `160.7 µs` | **Byte-identical** |
| **Lazy default parameter & object/array destructuring default values** | `2,500` calls | `1,353.6 µs` | **`1,490.3 µs`** | `541.4 ns / call` | `151.0 µs` | **Byte-identical** |

---

## 5. Parallel `tts test --jobs=<n>` Wall-Clock Speedup (`24` CPU-Bound Unit Tests)

Engine Contract v14 §10.3 adds `tts test --jobs=<n>` (`1..=64`, default `1`; invalid values exit `2`), dispatching discovered `export function test_<name>()` cases across up to `<n>` isolated VM worker threads (`crates/tts-engine/src/test_runner.rs`, `std::thread::scope`, zero external thread-pool crates) while preserving deterministic file and declaration output order.

Workload: `24` CPU-bound unit tests across `4` `.test.ts` files (each running `12` rounds of `12,000`-iteration 32-bit bitwise FNV/xorshift hashing + `48`-element `toSorted((a, b) => a.score - b.score)` comparator sorts under `--fuel=50000000`, `7` runs after warmup on the 8-vCPU host):

| `tts test` Configuration (`24` CPU-Bound Tests, `4` Files) | `--jobs=1` (`p50`) | `--jobs=2` (`p50`) | `--jobs=4` (`p50`) | `--jobs=8` (`p50`) | `--jobs=4` Speedup | `--jobs=8` Speedup | Output Determinism |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Isolated VM Execution (`tts test --no-typecheck --jobs=<n>`)** | **`652.4 ms`** (`643.3 ms` min) | `349.2 ms` (`1.87x`) | **`226.8 ms`** (`171.3 ms` min) | **`135.2 ms`** (`117.1 ms` min) | **`2.88x` p50** (`3.76x` min) | **`4.83x` p50** (`5.49x` min) | **Identical order & verdicts** |
| **Full `tsc` 7.0.2 + VM (`tts test --jobs=<n>`)** | **`1,073.1 ms`** (`1,060.8 ms` min) | `806.1 ms` (`1.33x`) | **`596.6 ms`** (`550.8 ms` min) | **`512.3 ms`** (`475.1 ms` min) | **`1.80x` p50** | **`2.09x` p50** | **Identical order & verdicts** |

Reproducible CLI commands for `v0.15.0` parallel unit tests, Z3 verification (`tts-prove-cache-v4`), and `doctor`:

```sh
rm -rf /tmp/tts-v0150-demo /tmp/tts-v0150-cache /tmp/tts-v0150.sarif

# Scaffold, run machine-readable check --json, parallel unit tests with Node 24 parity, and cached SARIF proof
target/release/tts-box init /tmp/tts-v0150-demo --template=basic
target/release/tts check --json /tmp/tts-v0150-demo/actor.ts /tmp/tts-v0150-demo/actor.test.ts
target/release/tts test --jobs=4 --json --compare-node /tmp/tts-v0150-demo/actor.test.ts
target/release/tts prove --jobs=2 --json --sarif=/tmp/tts-v0150.sarif --cache=/tmp/tts-v0150-cache examples/ops-desk/manifest.json

rm -rf /tmp/tts-v0150-demo /tmp/tts-v0150-cache /tmp/tts-v0150.sarif
```

---

## 6. Formal Proof & Safety Audit Summary (`v0.15.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel` (`16`), `tts-engine` (`3`), `tts-prove` (`0`), `tts` (`35`), and `tests/` (`43`; `97` total sites) | **100% documented (`0` undocumented blocks, `0` `unsafe` in `tts-prove`)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`141` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety` (`41` opcodes + `unwindFrames` + Slice 15 built-ins), `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, multi-chunk `Object`, and `verify_function_stack` handler/stack bounds (`14` harnesses) | **`14 / 14` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 15 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v14 + Box Contract v16 conformance suite (`a2ee70d12e9f2f6076274d932281979fdf9fb139`) | **`22 / 22` checks passed** |
