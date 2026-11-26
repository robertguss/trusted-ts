# `trusted-ts` `v0.18.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.18.0` (Slice 18: Engine Contract v17 / Box Contract v19, pre-1.0). For outbound `http[].retry` recovery latency (`32.416 ms` p50 `503×2 → 200`) and online `limits.compactEvery` WAL auto-compaction (`4.12x`–`5.34x` smaller WAL, `14.32x` faster `wal verify`), see [docs/benchmarks-v0.17.0.md](benchmarks-v0.17.0.md); for outbound `http[].keepAlive` mTLS/CA/HTTP pooling (`0.406 ms` p50 / `2,057 req/s` Custom-CA), dual-secret `listen[].auth.prevEnv` (`0.001 ms` constant-time parity), and `listen[].maxBodyBytes` `413` edge rejection, see [docs/benchmarks-v0.16.0.md](benchmarks-v0.16.0.md); for host-edge `listen[].cors` preflight (`0.101 ms` p50 / `9,645 req/s`) and parallel `tts test --jobs=8` (`4.83x` VM speedup), see [docs/benchmarks-v0.15.0.md](benchmarks-v0.15.0.md); for inbound mutual TLS (`listen[].tls.clientCa`, `351 req/s` cold / `1,345 req/s` `keep-alive`), edge `listen[].rateLimit` `429` shedding (`0.076 ms` p50 / `16,713 req/s`), and `tts-box wal verify` (`45.64 ms` p50 across `1,000` turns), see [docs/benchmarks-v0.14.0.md](benchmarks-v0.14.0.md); for zero-cost static `try`/`catch` loops, cross-frame exception unwind (`1.41 µs` p50 / `710.9k unwinds/s`), and parallel `tts prove --jobs=4` (`3.30x` cold / `19.09x` warm), see [docs/benchmarks-v0.13.0.md](benchmarks-v0.13.0.md); for `SIGHUP` live TLS certificate rotation (`3.44 ms` p50) and online `tts-box wal backup` (`10.38 ms` p50), see [docs/benchmarks-v0.12.0.md](benchmarks-v0.12.0.md); for 1,000-actor memory density (`8.44 KiB / actor`) and hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **Edge / Resilience / Persistence** | Symmetric inbound & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3, `listen[].hsts`), host-edge `listen[].allowCidrs` & shared/per-IP `listen[].rateLimit` (`listen/cidr.rs`, `listen/rate_limit.rs`), per-origin `http[].keepAlive`, `http[].retry` & `http[].circuitBreaker` (`http.rs`, `http_pool.rs`, `http_cb.rs`), `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`, online `limits.compactEvery`) |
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

## 2. Outbound `http[].circuitBreaker` Fast-Fail vs Upstream Outage & Half-Open Recovery (`tts-box serve`)

Box Contract v19 §5, §6.5, and §7.3 add optional per-origin `http[].circuitBreaker` (`{"failureThreshold":1..=100,"resetTimeoutMs":100..=300000,"halfOpenMaxCalls"?:1..=10}` in `src/bin/tts-box/http_cb.rs`), evaluated at the logical `{ http: … }` call boundary after any configured `http[].retry` exhausts. While **Closed**, `failureThreshold` consecutive logical failures (`network_error`, `timeout`, or HTTP `5xx`; `2xx`/`3xx`/`4xx` reset the streak) open the breaker and emit `"event":"circuit_open"` in JSON logs; while **Open**, calls return `{"from":"http","tag":<tag>,"error":"circuit_open"}` immediately with **zero network I/O**, incrementing `tts_box_http_outbound_circuit_open_total` and reporting `tts_box_http_outbound_circuits_open`; after `resetTimeoutMs`, up to `halfOpenMaxCalls` (default `1`) concurrent **Half-Open** probes test upstream recovery, returning to **Closed** (`"event":"circuit_closed"`) on probe success or immediately re-opening on probe failure.

Workloads (end-to-end `target/release/tts-box serve --log-format=json` over persistent inbound HTTP/1.1 `keep-alive` → strict proxy actor `{ http: … }` → loopback Node 24 upstream after `15`-request warmup):

| Outbound `http[].circuitBreaker` Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Upstream Hits / Breaker Telemetry |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Healthy `200` `GET` baseline (`circuitBreaker` Closed, `keepAlive: false`)** | `300` | **`1,152.5 req/s`** | `0.402 ms` | **`0.706 ms`** | `1.446 ms` | `3.480 ms` | `300` hits · **`+0` `circuit_open_total`** |
| **Healthy `200` `GET` warm pooled (`circuitBreaker` Closed, `keepAlive: true`)** | `300` | **`1,696.2 req/s`** | `0.257 ms` | **`0.515 ms`** | `0.891 ms` | `1.814 ms` | `300` hits (`+300` `pool_reuses_total`) · **`+0` `circuit_open_total`** |
| **Slow failing upstream (`100ms` delay → `503`) without `circuitBreaker`** | `50` | **`9.7 req/s`** | `102.095 ms` | **`103.258 ms`** | `104.760 ms` | `109.840 ms` | `50` hits (`100%` stalled on degraded upstream) |
| **Slow failing upstream (`100ms` → `503`) with `circuitBreaker` once Open (`failureThreshold: 2, resetTimeoutMs: 5000`)** | `500` | **`3,826.0 req/s`** (**`395.6x`**) | `0.130 ms` | **`0.189 ms`** (**`547.3x` faster**) | `0.456 ms` | `0.956 ms` | **`0` upstream hits** (`2` trip hits) · **`+500` `circuit_open_total`** (`circuits_open = 1`) |
| **Half-Open recovery probe round-trip after `resetTimeoutMs: 250` (`503 × 2` → `250ms` → `200 OK`)** | `30` cycles | **`486.6 req/s`** | `1.205 ms` | **`1.905 ms`** | `3.169 ms` | `4.145 ms` | `1` probe hit/cycle (`100%` `200 OK` → Closed, `"circuit_closed"`) |

Notes:
- Once `failureThreshold: 2` consecutive `503` failures trip the origin to **Open**, `tts-box` fast-fails subsequent `{ http: … }` calls at **`0.189 ms` `p50` (`3,826.0 req/s`, `0` upstream hits)** — a **`547.3x` `p50` latency speedup** and **`395.6x` throughput increase** compared to waiting on the `100ms`-degraded upstream (`103.258 ms` `p50`, `9.7 req/s`), preventing `limits.waiting` queue exhaustion and upstream retry storms while recovering cleanly in **`1.905 ms` `p50`** once `resetTimeoutMs: 250` elapses.

---

## 3. Host-Edge `listen[].allowCidrs` & Bounded Per-IP `listen[].rateLimit` (`tts-box serve`)

Box Contract v19 §5, §6.7, and §7.3 add optional `listen[].allowCidrs` (`1..=64` IPv4/IPv6 CIDRs across `"http"`, `"mcp"`, and `"admin"` listeners in `src/bin/tts-box/listen/cidr.rs`) checked against the accepted TCP socket's peer IP address (normalizing IPv4-mapped IPv6 `::ffff:a.b.c.d` and never trusting `X-Forwarded-For`) **before** `cors`, `auth`, and `rateLimit` (`403 Forbidden` with `{"error":"ip_denied"}` + `tts_box_http_ip_denied_total`), alongside bounded per-IP token-bucket `listen[].rateLimit` (`key: "global" | "ip"`, `maxKeys: 16..=65536` default `4096` with oldest-idle IP eviction in `src/bin/tts-box/listen/rate_limit.rs`).

Workloads (`target/release/tts-box serve`, `1,000`–`2,000` sequential requests after warmup, including spoofed `X-Forwarded-For` headers on `allowCidrs` `403` and per-IP `429` runs):

| Host-Edge CIDR & Rate-Limit Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Actor Turns / Telemetry Delta |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`allowCidrs` `403` `ip_denied` fast-reject (`Connection: close`, spoofed `X-Forwarded-For`)** | `1,000` | **`3,454.1 req/s`** | `0.188 ms` | **`0.246 ms`** | `0.374 ms` | `1.036 ms` | **`0` actor turns** · **`+1,000` `ip_denied_total`** |
| **`allowCidrs` `200 OK` allowed peer (`127.0.0.0/8`, HTTP/1.1 `keep-alive`)** | `1,000` | **`5,820.0 req/s`** | `0.093 ms` | **`0.118 ms`** | `0.276 ms` | `0.638 ms` | `1,000` actor turns · `+0` `ip_denied_total` |
| **Global `rateLimit` (`10,000 rps`, `burst: 10,000`, `key: "global"`, `keep-alive`)** | `1,000` | **`5,625.6 req/s`** | `0.090 ms` | **`0.136 ms`** | `0.261 ms` | `0.533 ms` | `1,000` actor turns (`200 OK`) |
| **Per-IP `rateLimit` (`10,000 rps`, `burst: 10,000`, `key: "ip"`, `maxKeys: 1024`, `keep-alive`)** | `1,000` | **`5,503.6 req/s`** | `0.092 ms` | **`0.141 ms`** (`+4.4 µs`) | `0.282 ms` | `0.524 ms` | `1,000` actor turns (`200 OK`, **`+4.4 µs` `p50` vs global**) |
| **Per-IP `rateLimit` `429` shedding (`burst: 5` exhausted, `keep-alive`, `250` spoofed `XFF`s)** | `2,000` | **`9,303.6 req/s`** | `0.056 ms` | **`0.076 ms`** | `0.176 ms` | `0.406 ms` | **`0` actor turns** · **`+2,000` `rate_limited_total`** |

Notes:
- Disallowed peer IPs are rejected at the host edge in **`0.246 ms` `p50` (`3,454.1 req/s` across full TCP `Connection: close` cycles, `0` actor turns)** before CORS, auth, or rate-limit state is touched; on persistent `keep-alive` connections, bounded per-IP `rateLimit` (`key: "ip", maxKeys: 1024`) adds only **`+4.4 µs` `p50` (`0.136 ms` → `0.141 ms`)** over a single global bucket while shedding depleted-IP floods at **`0.076 ms` `p50` (`9,303.6 req/s`, `0` actor turns)** regardless of `X-Forwarded-For` header spoofing.

---

## 4. Engine Contract v17 Ergonomics (`tts run` `41`-Opcode VM vs Node 24)

Engine Contract v17 lowers `do { … } while (<expr>);` statements (across synchronous functions, `/** @invariant ... */` loop induction, and `await caps.<op>(…)` inside `export async function handle`), hexadecimal (`0x`), binary (`0b`), octal (`0o`), and `_`-separated numeric literals, compile-time `Math.*` / `Number.*` constants, ECMA-262 `SameValue` `Object.is(a, b)` (`Builtin::ObjIs`), `s.codePointAt(index)` (`Builtin::StrCodePointAt`), `String.fromCodePoint(codePoint)` (`Builtin::StrFromCodePoint`), and `Math.clz32(x)` (`Builtin::MathClz32`, `StackSafety.lean`, `builtins_sym_s15.rs`, `tts-prove-cache-v7`) onto the existing **`41`-opcode VM** (`0` new opcodes).

Workloads (measured post-`spawn` across `7` interleaved runs after warmup, `target/release/tts run --fuel=50000000 --mailbox=1024 --cap=16777216 --alloc=4194304` vs `node contract/node-driver.mjs`, including JSON line-protocol dispatch, `MessageType` crossing validation, `invariant(state)` verification at every `await` suspension and completion, and end-of-turn region copy):

| Engine Contract v17 Workload | Scale | `tts` `min` | `tts` `p50` | `tts` Per-Unit (`min`) | Node 24 `p50` | Differential Parity |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **`async function handle` `do … while` across `await`** | `250` multi-step workflows (`1,000` turns) | `8.23 µs / wf` | **`12.66 µs / wf`** (**`3.71x` faster**) | `2.06 µs / turn` | `46.99 µs / wf` | **Byte-identical** (`1,001 / 1,001` lines) |
| **`Object.is(a, b)` `SameValue` hot loop (`NaN`, `±0`, primitives)** | `500` turns × `1,000` `Object.is` calls | `55.41 µs` | **`71.34 µs`** | **`55.4 ns / call`** | `14.62 µs` | **Byte-identical** (`501 / 501` lines) |
| **`s.codePointAt` + `String.fromCodePoint` surrogate round-trip** | `500` turns × `250` BMP + astral pairs | `87.43 µs` | **`91.42 µs`** | **`349.7 ns / pair`** | `25.45 µs` | **Byte-identical** (`501 / 501` lines) |
| **`Math.clz32` + `0x`/`0b`/`0o`/`_` literals & `Math.*`/`Number.*` kernel** | `500` turns × `5,000` `do … while` iters | `635.00 µs` | **`702.57 µs`** | **`127.0 ns / iter`** | `26.55 µs` | **Byte-identical** (`501 / 501` lines) |

Reproducible CLI commands for `v0.18.0` unit tests, Z3 verification (`tts-prove-cache-v7`), and `doctor`:

```sh
rm -rf /tmp/tts-v0180-demo /tmp/tts-v0180-cache /tmp/tts-v0180.sarif

# Scaffold, run machine-readable check --json, parallel unit tests with Node 24 parity, and cached SARIF proof
target/release/tts-box init /tmp/tts-v0180-demo --template=basic
target/release/tts check --json /tmp/tts-v0180-demo/actor.ts /tmp/tts-v0180-demo/actor.test.ts
target/release/tts test --jobs=4 --json --compare-node /tmp/tts-v0180-demo/actor.test.ts
target/release/tts prove --jobs=2 --json --sarif=/tmp/tts-v0180.sarif --cache=/tmp/tts-v0180-cache examples/ops-desk/manifest.json

rm -rf /tmp/tts-v0180-demo /tmp/tts-v0180-cache /tmp/tts-v0180.sarif
```

---

## 5. Architecture Budget, Line Coverage & Formal Proof Summary (`v0.18.0`)

### 5.1 Core Workspace Token-Line Budget (`cargo atlas`)

Slice 18 (`#63` + `#64`) delivered Engine Contract v17 (`+320` core token-lines) and Box Contract v19 (`+619` core token-lines) within the existing workspace ceilings (`48,202 → 49,141 / 50,500`, **`1,359` token-lines of headroom** remaining) with **zero** `.config/architecture.toml` edits, **zero** new Cargo dependencies, and **`+0` net public declarations** (`tts-kernel` `128/210`, `tts-engine` `219/250`, `tts-prove` `67/120`, `tts` `147/200`):

| Crate | Policy Cap | `v0.17.0` | After Engine v17 (`#63`) | `v0.18.0` (`#64`) | Net vs `v0.17.0` | Headroom |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`tts-kernel`** | `6,500` | `6,052` | `6,056` | **`6,056`** | `+4` | `444` |
| **`tts-engine`** | `19,500` | `19,006` | `19,149` | **`19,215`** | `+209` | `285` |
| **`tts-prove`** | `9,500` | `9,035` | `9,208` | **`9,208`** | `+173` | `292` |
| **`tts`** | `15,000` | `14,109` | `14,109` | **`14,662`** | `+553` | `338` |
| **Core Total** | **`50,500`** | **`48,202`** | **`48,522`** | **`49,141`** | **`+939`** | **`1,359`** |

### 5.2 Formal Proof, Coverage & Safety Audit Summary (`v0.18.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **VM Opcode Ceiling** | `crates/tts-kernel/src/bytecode.rs::Op` (`<= 45` verification ceiling) | **`41` VM opcodes (`0` new opcodes)** |
| **Line Coverage (`cargo llvm-cov`)** | `cargo llvm-cov --workspace --summary-only --fail-under-lines 85` (`38,052` lines, `66,252` regions, `2,700` functions) | **`87.86%` line coverage (`87.07%` regions, `86.30%` functions)** |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel` (`16`), `tts-engine` (`3`), `tts-prove` (`0`), `tts` (`35`), and `tests/` (`51`; `105` total sites) | **100% documented (`0` undocumented blocks, `0` `unsafe` in `tts-prove`, `http_pool.rs`, `http_cb.rs` & `listen/cidr.rs`)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`141` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety` (`41` opcodes + `unwindFrames` + `ObjIs` / `StrCodePointAt` / `StrFromCodePoint` / `MathClz32` Slice 18 built-ins), `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, multi-chunk `Object`, and `verify_function_stack` handler/stack bounds (`14` harnesses) | **`14 / 14` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models (`167,600` states explored) | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 18 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v17 + Box Contract v19 conformance suite (`4230ef2ec3ab3bbfc38f491eca2447db38123055`) | **`31 / 31` checks passed** |
