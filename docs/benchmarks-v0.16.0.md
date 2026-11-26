# `trusted-ts` `v0.16.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.16.0` (Slice 16: Engine Contract v15 / Box Contract v17, pre-1.0). For host-edge `listen[].cors` preflight (`0.101 ms` p50 / `9,645 req/s`) and parallel `tts test --jobs=8` (`4.83x` VM speedup), see [docs/benchmarks-v0.15.0.md](benchmarks-v0.15.0.md); for inbound mutual TLS (`listen[].tls.clientCa`, `351 req/s` cold / `1,345 req/s` `keep-alive`), edge `listen[].rateLimit` `429` shedding (`0.076 ms` p50 / `16,713 req/s`), and `tts-box wal verify` (`45.64 ms` p50 across `1,000` turns), see [docs/benchmarks-v0.14.0.md](benchmarks-v0.14.0.md); for zero-cost static `try`/`catch` loops, cross-frame exception unwind (`1.41 µs` p50 / `710.9k unwinds/s`), and parallel `tts prove --jobs=4` (`3.30x` cold / `19.09x` warm), see [docs/benchmarks-v0.13.0.md](benchmarks-v0.13.0.md); for `SIGHUP` live TLS certificate rotation (`3.44 ms` p50) and online `tts-box wal backup` (`10.38 ms` p50), see [docs/benchmarks-v0.12.0.md](benchmarks-v0.12.0.md); for 1,000-actor memory density (`8.44 KiB / actor`) and hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **TLS / Pooling / Persistence** | Symmetric inbound & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3, WebPki client & custom-CA verifiers), per-origin HTTP/1.1 `http[].keepAlive` pool (`http_pool.rs`), `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`) |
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

## 2. Outbound `http[].keepAlive` Pooling: mTLS, Custom-CA & Plaintext Cold vs Warm Latency (`tts-box serve`)

Box Contract v17 §5, §6.5, §6.7, and §7.3 add optional per-origin `http[].keepAlive` (`false` default, `true` for `{"maxIdle":4,"idleTimeoutMs":30000}`, or `{"maxIdle"?:1..=32,"idleTimeoutMs"?:1000..=300000}` in `src/bin/tts-box/http_pool.rs`). Pooled origins reuse healthy idle TCP and `rustls` TLS/mTLS sockets across turns (returning sockets only when responses carry explicit framing and no `Connection: close`), retry once on a fresh socket if a reused connection hits stale EOF before status bytes on idempotent methods (`GET`/`HEAD`/`PUT`/`DELETE`), increment `tts_box_http_outbound_pool_reuses_total` on `GET /metrics`, and flush all idle pooled connections atomically on `SIGHUP` so rotated `http[].tls` client/CA certificates apply immediately.

Workloads (end-to-end `target/release/tts-box serve` over persistent inbound HTTP/1.1 `keep-alive` → strict proxy actor `{ http: … }` → loopback Node 24 upstream with `SSL_OP_NO_TICKET` on ECDSA P-256 TLS 1.3 certificates so every unpooled connection performs a full handshake, `timeoutMs: 5000`, `250–300` sequential roundtrips after `15`-request warmup):

| Outbound `http` Capability Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | `tts_box_http_outbound_pool_reuses_total` Delta / New Handshakes |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Plaintext `http://` cold (`keepAlive: false`)** | `300` | **`803 req/s`** | `0.417 ms` | **`0.721 ms`** | `3.971 ms` | `7.277 ms` | `+0` reuses (`300` TCP connects) |
| **Plaintext `http://` warm pooled (`keepAlive: true`)** | `300` | **`1,189 req/s`** (`1,961 req/s` steady) | `0.245 ms` | **`0.445 ms`** (`0.364 ms` steady) | `3.256 ms` | `5.555 ms` | **`+300 / 300` (`100%` reuse, `0` new connects)** |
| **Outbound `https://` Custom-CA cold (`tls: { ca }`, `keepAlive: false`)** | `250` | **`601 req/s`** | `1.042 ms` | **`1.373 ms`** | `3.315 ms` | `4.614 ms` | `+0` reuses (`250` full TLS 1.3 handshakes) |
| **Outbound `https://` Custom-CA warm pooled (`tls: { ca }`, `keepAlive: true`)** | `300` | **`2,057 req/s`** (**`3.42x`**) | `0.285 ms` | **`0.406 ms`** (**`3.38x` lower**) | `0.731 ms` | `2.713 ms` | **`+300 / 300` (`100%` reuse, `0` new handshakes)** |
| **Outbound `https://` mTLS + Custom-CA cold (`tls: { ca, cert, key }`, `keepAlive: false`)** | `250` | **`440 req/s`** | `1.440 ms` | **`1.775 ms`** | `5.309 ms` | `8.225 ms` | `+0` reuses (`250` full mTLS 1.3 handshakes) |
| **Outbound `https://` mTLS + Custom-CA warm pooled (`tls: { ca, cert, key }`, `keepAlive: true`)** | `300` | **`902 req/s`** (**`2.05x`**; `1,773 req/s` peak) | `0.280 ms` | **`0.487 ms`** (**`3.65x` lower**) | `4.130 ms` | `9.676 ms` | **`+300 / 300` (`100%` reuse, `0` new handshakes)** |

Notes:
- Enabling `keepAlive: true` eliminates per-request TCP + ECDSA P-256 TLS 1.3 handshakes, cutting outbound custom-CA `p50` roundtrip latency from **`1.373 ms` → `0.406 ms` (`3.38x` faster, `3.42x` higher throughput)** and outbound mutual-TLS `p50` roundtrip latency from **`1.775 ms` → `0.487 ms` (`3.65x` faster)** with **`100%` socket reuse (`+300 / 300` on `tts_box_http_outbound_pool_reuses_total`)**.

---

## 3. Dual-Secret `listen[].auth` (`env` + `prevEnv`) Constant-Time Verification Latency

Box Contract v17 §3.8, §5, and §6.7 add optional `listen[].auth.prevEnv` on `"bearer"` and `"hmac-sha256"` listeners (`src/bin/tts-box/listen/auth.rs`, validated by startup and `tts-box doctor` without printing secret values). Credentials are evaluated against both `env` and `prevEnv` via `black_box`-guarded constant-time comparison (`black_box(ok_cur) | black_box(ok_prev)`) with zero short-circuiting.

Workloads (`target/release/tts-box serve`, `40`-byte Bearer secrets and `40`-byte HMAC-SHA256 keys signing a `181`-byte JSON webhook body, interleaved request-by-request after warmup across both persistent HTTP/1.1 `keep-alive` and single-request `Connection: close` sockets):

| Dual-Secret `listen[].auth` Workload (`env` + `prevEnv`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Actor Turns / Constant-Time Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Bearer `env` match (`200 OK`, `keep-alive`)** | `1,000` | **`5,427 req/s`** | `0.118 ms` | **`0.146 ms`** | `0.273 ms` | `0.916 ms` | `1,000` turns (`env` primary) |
| **Bearer `prevEnv` match (`200 OK`, `keep-alive`)** | `1,000` | **`5,683 req/s`** | `0.117 ms` | **`0.145 ms`** | `0.271 ms` | `0.896 ms` | `1,000` turns (**`0.001 ms` `p50` delta vs `env`**) |
| **HMAC-SHA256 `env` match (`200 OK`, `keep-alive`, `parse: "json"`)** | `1,000` | **`5,516 req/s`** | `0.096 ms` | **`0.143 ms`** | `0.327 ms` | `0.660 ms` | `1,000` turns (`env` primary) |
| **HMAC-SHA256 `prevEnv` match (`200 OK`, `keep-alive`, `parse: "json"`)** | `1,000` | **`5,961 req/s`** | `0.097 ms` | **`0.142 ms`** | `0.273 ms` | `0.862 ms` | `1,000` turns (**`0.001 ms` `p50` delta vs `env`**) |
| **Bearer `Connection: close` (`env` `200` / `prevEnv` `200` / invalid `401`)** | `3 × 500` | `2,812` / `2,630` / **`3,732 req/s`** | `0.210` / `0.207` / `0.170 ms` | **`0.305` / `0.300` / `0.226 ms`** | `0.582` / `0.536` / `0.348 ms` | `1.808` / `3.367` / `1.329 ms` | **`0` turns on `401`** (`+500` `auth_failures_total`) |
| **HMAC-SHA256 `Connection: close` (`env` `200` / `prevEnv` `200` / invalid `401`)** | `3 × 500` | `2,432` / `2,449` / **`3,844 req/s`** | `0.221` / `0.215` / `0.175 ms` | **`0.322` / `0.324` / `0.233 ms`** | `0.704` / `0.656` / `0.392 ms` | `2.243` / `3.158` / `0.832 ms` | **`0` turns on `401`** (`+500` `auth_failures_total`) |

---

## 4. Per-Listener `listen[].maxBodyBytes` `413` Rejection & W3C `traceparent` Forwarding Overhead

Box Contract v17 §5, §6.5, §6.7, and §7.3 add per-listener `listen[].maxBodyBytes` (`1..=--line` on `"http"` and `"mcp"`, refused on `"admin"`), rejecting oversized decoded `Content-Length` or `Transfer-Encoding: chunked` bodies at the host edge with `HTTP/1.1 413 Payload Too Large` before JSON parsing or actor dispatch, alongside W3C Trace Context v`00` `traceparent` validation (`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`, non-zero trace-id and parent-id) correlated in `--log-format=json` stderr logs and forwarded onto outbound `{ http: … }` requests within the workflow.

| Host-Edge Body Cap & Trace Context Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Actor / Upstream Effect |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`maxBodyBytes: 1024` — valid `491`-byte JSON `POST` (`200 OK`, `keep-alive`)** | `500` | **`4,128 req/s`** | `0.097 ms` | **`0.150 ms`** | `0.438 ms` | `2.951 ms` | `500` actor turns |
| **`maxBodyBytes: 1024` — oversized `2,031`-byte `Content-Length` `POST` (`413`)** | `1,000` | **`3,924 req/s`** | `0.171 ms` | **`0.231 ms`** | `0.320 ms` | `1.050 ms` | **`0` actor turns** (`Connection: close`, pre-JSON) |
| **`maxBodyBytes: 1024` — oversized `2,031`-byte `chunked` `POST` (`413`)** | `500` | **`4,279 req/s`** | `0.219 ms` | **`0.227 ms`** | `0.263 ms` | `0.329 ms` | **`0` actor turns** (`Connection: close`, pre-JSON) |
| **Pooled `{ http: … }` roundtrip without `traceparent` (`--log-format=json`)** | `500` | **`1,961 req/s`** | `0.220 ms` | **`0.364 ms`** | `1.039 ms` | `4.799 ms` | Upstream `traceparent: null` |
| **Pooled `{ http: … }` roundtrip with valid W3C `traceparent` (`--log-format=json`)** | `500` | **`1,914 req/s`** | `0.228 ms` | **`0.376 ms`** (`+12 µs`) | `1.471 ms` | `3.951 ms` | Logged in JSON + forwarded verbatim |
| **Pooled `{ http: … }` roundtrip with invalid all-zero `traceparent` (`--log-format=json`)** | `500` | **`1,564 req/s`** | `0.228 ms` | **`0.369 ms`** | `1.101 ms` | `8.453 ms` | Ignored at edge (`traceparent: null`) |

---

## 5. Engine Contract v15 Ergonomics (`tts run` `41`-Opcode VM vs Node 24)

Engine Contract v15 lowers `interface Name extends Parent1, Parent2, …` structural flattening (`message.rs`, `cps_caps.rs`), object and array rest destructuring (`{ a, ...rest }`, `[head, ...tail]`), `m.clear()` plus `for … of` and array spread `[...]` over `m.keys()`, `m.values()`, and `m.entries()`, ES2023 immutable `a.with(index, value)`, and `Math.sqrt(x)` / `Math.sign(x)` (`builtins_s15.rs`, `StackSafety.lean`, `builtins_sym_s15.rs`, `tts-prove-cache-v5`) onto the existing **`41`-opcode VM** (`0` new opcodes).

Workloads (`500` turns measured post-`spawn` across `7` interleaved runs after warmup, `target/release/tts run --fuel=50000000 --mailbox=1024 --cap=16777216 --alloc=4194304` vs `node contract/node-driver.mjs`, including JSON line-protocol dispatch, `interface extends` `MessageType` crossing validation, `invariant(state)` verification, and end-of-turn region copy):

| Engine Contract v15 Workload (`500` turns) | Scale / Turn | `tts` `min` | `tts` `p50` | `tts` Per-Unit (`min`) | Node 24 `p50` | Differential Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Array & object rest destructuring (`[h, s, ...tail]`, `{ a, b, ...rest }`)** | `500` pairs (`12`-elem + `6`-key) | `562.2 µs` | **`628.2 µs`** | `1.12 µs / pair` | `198.8 µs` | **Byte-identical** (`501 / 501` lines) |
| **Immutable `a.with(pos, v).with(neg, v)` (`24`-element array)** | `500` pairs (`1,000` `.with` calls) | `337.1 µs` | **`411.8 µs`** | `337.1 ns / with` | `140.0 µs` | **Byte-identical** (`501 / 501` lines) |
| **`Map` `[...m.keys()]` + `[...m.entries()]` + `for..of m.values()` + `m.clear()`** | `100` cycles (`8`-entry `Map`) | `336.8 µs` | **`365.6 µs`** | `3.37 µs / cycle` | `145.6 µs` | **Byte-identical** (`501 / 501` lines) |
| **`Math.sqrt(x)` & `Math.sign(x)` numerical kernel (`interface extends` msg)** | `5,000` iters | `994.8 µs` | **`1,079.6 µs`** | `199.0 ns / iter` | `125.6 µs` | **Byte-identical** (`501 / 501` lines) |

Reproducible CLI commands for `v0.16.0` unit tests, Z3 verification (`tts-prove-cache-v5`), and `doctor`:

```sh
rm -rf /tmp/tts-v0160-demo /tmp/tts-v0160-cache /tmp/tts-v0160.sarif

# Scaffold, run machine-readable check --json, parallel unit tests with Node 24 parity, and cached SARIF proof
target/release/tts-box init /tmp/tts-v0160-demo --template=basic
target/release/tts check --json /tmp/tts-v0160-demo/actor.ts /tmp/tts-v0160-demo/actor.test.ts
target/release/tts test --jobs=4 --json --compare-node /tmp/tts-v0160-demo/actor.test.ts
target/release/tts prove --jobs=2 --json --sarif=/tmp/tts-v0160.sarif --cache=/tmp/tts-v0160-cache examples/ops-desk/manifest.json

rm -rf /tmp/tts-v0160-demo /tmp/tts-v0160-cache /tmp/tts-v0160.sarif
```

---

## 6. Formal Proof & Safety Audit Summary (`v0.16.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel` (`16`), `tts-engine` (`3`), `tts-prove` (`0`), `tts` (`35`), and `tests/` (`46`; `100` total sites) | **100% documented (`0` undocumented blocks, `0` `unsafe` in `tts-prove` & `http_pool.rs`)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`141` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety` (`41` opcodes + `unwindFrames` + Slice 16 built-ins), `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, multi-chunk `Object`, and `verify_function_stack` handler/stack bounds (`14` harnesses) | **`14 / 14` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 16 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v15 + Box Contract v17 conformance suite (`00fe9df70eecc3480ec7b4da103fa80355f9eee4`) | **`25 / 25` checks passed** |
