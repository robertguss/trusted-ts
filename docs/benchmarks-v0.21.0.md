# `trusted-ts` `v0.21.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.21.0` (Slice 21 — Engine Contract v18 / Box Contract v21, pre-1.0). For Engine Contract v18 (`Set<string>`, labelled `break`/`continue`, `a.toSpliced`/`splice`, `s.isWellFormed`/`toWellFormed`, `Math.fround`) vs Node 24 (`28,048` byte-identical replies), `listen[].routes` baseline prefix dispatch, and `listen[].trustedProxies` right-to-left `X-Forwarded-For` resolution, see [docs/benchmarks-v0.20.0.md](benchmarks-v0.20.0.md); for differential VM fuzzing across `--fuel=200/500/1000` (`14,720.5 ops/s`, `2.55x` faster than Node 24), `SIGKILL` WAL crash-recovery soak under `limits.compactEvery`, and the 3 production reference services (`examples/payments-webhook`, `examples/tenant-mcp-hub`, `examples/edge-tls-gateway`), see [docs/benchmarks-v0.19.0.md](benchmarks-v0.19.0.md); for outbound `http[].circuitBreaker` fast-fail (`0.189 ms` p50 / `3,826 req/s`, `547.3x` faster than degraded upstream), see [docs/benchmarks-v0.18.0.md](benchmarks-v0.18.0.md); for outbound `http[].retry` recovery latency (`32.416 ms` p50 `503×2 → 200`) and online `limits.compactEvery` WAL auto-compaction (`4.12x`–`5.34x` smaller WAL), see [docs/benchmarks-v0.17.0.md](benchmarks-v0.17.0.md); for outbound `http[].keepAlive` mTLS/CA/HTTP pooling (`0.406 ms` p50 / `2,057 req/s` Custom-CA) and dual-secret `listen[].auth.prevEnv`, see [docs/benchmarks-v0.16.0.md](benchmarks-v0.16.0.md); for host-edge `listen[].cors` preflight (`0.101 ms` p50 / `9,645 req/s`) and parallel `tts test --jobs=8` (`4.83x` VM speedup), see [docs/benchmarks-v0.15.0.md](benchmarks-v0.15.0.md); for inbound mutual TLS (`listen[].tls.clientCa`) and `tts-box wal verify`, see [docs/benchmarks-v0.14.0.md](benchmarks-v0.14.0.md); for zero-cost static `try`/`catch` loops and parallel `tts prove --jobs=4` (`3.30x` cold / `19.09x` warm), see [docs/benchmarks-v0.13.0.md](benchmarks-v0.13.0.md); for `SIGHUP` live TLS certificate rotation (`3.44 ms` p50) and online `tts-box wal backup` (`10.38 ms` p50), see [docs/benchmarks-v0.12.0.md](benchmarks-v0.12.0.md); for 1,000-actor memory density (`8.44 KiB / actor`) and hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **Edge / Schedules / Persistence** | Symmetric inbound & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3, `listen[].hsts`, dispatch-time `tls_gen` pool guard), `listen[].routes` longest-segment prefix router with per-route `auth` & `rateLimit` `RouteOverride`s (`Inherit`, `Disabled`, `Override`), fail-closed `SIGHUP` live reload of `listen[].allowCidrs` & `listen[].trustedProxies` alongside TLS, single-flight recurring `schedule[]` triggers (`wal_meta` monotonic tick continuity & headless `listen: []` `serve`), 23-family `/metrics` (`tts_box_schedule_ticks_total` + zero-alloc `HttpDurationHistogram`), per-origin `http[].keepAlive`, `http[].retry` & `http[].circuitBreaker`, `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`, online `limits.compactEvery`) |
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

## 2. Box Contract v21 Per-Route `auth` & `rateLimit` Overrides on `listen[].routes[]` (`tts-box serve`)

Box Contract v21 §5 and §6.7 (`#72`) extend `"http"` `listen[].routes[]` objects with optional `"auth": null | <AuthObj>` and `"rateLimit": null | <RateLimitObj>` (`RouteOverride<T> { Inherit, Disabled, Override(T) }` in `src/bin/tts-box/manifest_net.rs` and `src/bin/tts-box/listen/http_wire.rs`), enabling single-port gateways to serve webhook HMAC endpoints, Bearer APIs, rate-capped endpoints, and public `null`-bypass routes simultaneously while enforcing the exact security evaluation order:
1. Framing + spoof-proof `trustedProxies` `effective_ip` + header-stage `allowCidrs` (`403 ip_denied` before `413 maxBodyBytes`),
2. Host-edge `cors` (`OPTIONS` preflight `204`/`403` before `auth` and `rateLimit`),
3. Longest path-segment prefix match on `path_only`,
4. Effective `auth` verification (`Override(a)`, `Disabled` via `null`, or `Inherit` from listener `auth`), enforcing listener-level `auth` (`401 Unauthorized`) **before** `404 Not Found` (`{"error":"not_found"}`) on unmatched paths when listener `auth` is configured without draining rate-limit tokens or waking `tts`,
5. Dedicated per-route or inherited `rateLimit` token bucket (`429 rate_limited` + `Retry-After`),
6. Body parsing (`"json"` or `"text"`) and actor dispatch.

Workloads (`target/release/tts-box serve` single-port 4-route gateway behind `trustedProxies: ["127.0.0.1/32"]`, `1,500`–`2,000` sequential requests after `30`-request warmup):

| `listen[].routes[]` Multi-Policy Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Policy & Actor Outcome |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`/webhooks` `hmac-sha256` override (`parse: "json"`, `stripHeader`, dedicated global `rateLimit`, `keep-alive`)** | `1,500` | **`5,561.6 req/s`** | `0.096 ms` | **`0.137 ms`** | `0.352 ms` | `0.755 ms` | `1,500` turns on `webhook_actor` (constant-time HMAC) |
| **`/api` inherited dual-secret `bearer` (`env` + `prevEnv`) + per-IP `rateLimit` (`200` `XFF` IPs, `keep-alive`)** | `1,500` | **`7,467.6 req/s`** | `0.092 ms` | **`0.104 ms`** | `0.206 ms` | `0.594 ms` | `1,500` turns on `api_actor` (listener `Inherit`) |
| **`/public` `auth: null, rateLimit: null` public bypass (`parse: "text"`, `keep-alive`)** | `1,500` | **`8,231.9 req/s`** | `0.084 ms` | **`0.103 ms`** | `0.193 ms` | `0.427 ms` | `1,500` turns on `public_actor` (`null` policy bypass) |
| **Unmatched path `401` before `404` (`GET /unmatched/probe`, unauthenticated, `Connection: close`)** | `2,000` | **`4,290.7 req/s`** | `0.171 ms` | **`0.203 ms`** | `0.334 ms` | `0.649 ms` | **`0` actor turns** · **`0` token drain** · **`+2,000` `auth_failures_total`** |
| **Authenticated unmatched path `404 {"error":"not_found"}` (`GET /unmatched/probe`, valid `Bearer`, `keep-alive`)** | `2,000` | **`10,477.8 req/s`** | `0.060 ms` | **`0.073 ms`** | `0.151 ms` | `0.422 ms` | **`0` actor turns** · **`0` token drain** |
| **Per-route `rateLimit` `429` shedding (`/limited` override `burst: 1, rps: 1`, `keep-alive`)** | `2,000` | **`9,837.4 req/s`** | `0.059 ms` | **`0.075 ms`** | `0.154 ms` | `0.458 ms` | **`0` actor turns** · **`+2,000` `rate_limited_total`** · sibling `/api` `200 OK` (`0.207 ms`) |

Notes:
- Single-port multi-policy dispatch executes HMAC-SHA256 JSON webhooks in **`0.137 ms` `p50` (`5,561.6 req/s`)**, dual-secret Bearer JSON API requests in **`0.104 ms` `p50` (`7,467.6 req/s`)**, and `auth: null, rateLimit: null` public routes in **`0.103 ms` `p50` (`8,231.9 req/s`)**, while blocking unauthenticated route-table enumeration with `401` before `404` (`0.203 ms` `p50`, `0` rate-limit token drain) and isolating per-route `429` bursts (`0.075 ms` `p50`, `9,837.4 req/s`) so sibling routes for the same client IP remain unaffected.

---

## 3. Box Contract v21 Live `SIGHUP` Atomic TLS + CIDR Network-Policy Reload (`tts-box serve`)

Box Contract v21 §6.7 (`#72`) extends live `SIGHUP` reload across `tts-box serve`, `tts-box host`, and `tts-box mcp` (including plain HTTP/MCP/admin manifests with zero `tls` entries) to stage both inbound/outbound `rustls` PEM bundles **and** manifest `listen[].allowCidrs` & `listen[].trustedProxies` lists (`src/bin/tts-box/manifest.rs::reload_listen_network_policies` and `src/bin/tts-box/host/recovery.rs`) before mutating live state. Valid reloads swap TLS configs and per-listener CIDR policies atomically in place (`tts_box_reloads_total += 1`, `"event":"reload"`), immediately governing both new handshakes and already-open HTTP/1.1 `keep-alive` connections; any invalid PEM/key, corrupt manifest JSON, missing active listener, or malformed CIDR fails closed across all listeners and origins (`tts_box_reload_failures_total += 1`, `"event":"reload_error"`).

Workloads (`15` consecutive `SIGHUP` reloads per scenario after warmup on live `tts-box serve --log-format=json` daemons):

| `SIGHUP` Live Reload Scenario (`--release --locked`) | Reloads | `min` | Median (`p50`) | `p95` | `max` | Operational & Security Outcome |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Atomic TLS 1.3 ECDSA P-256 cert/key + `allowCidrs` & `trustedProxies` swap** | `15` | `0.191 ms` | **`0.328 ms`** | `1.114 ms` | `1.114 ms` | `tts_box_reloads_total += 15` · `0` dropped conns · open `keep-alive` + new TLS updated |
| **Plain-HTTP CIDR-only swap (`allowCidrs` & `trustedProxies`, zero `tls` entries)** | `15` | `0.064 ms` | **`0.094 ms`** | `0.907 ms` | `0.907 ms` | `tts_box_reloads_total += 15` · immediate `XFF` + `allowCidrs` flip on open `keep-alive` socket |
| **Fail-closed invalid-manifest / invalid-CIDR rollback (`"999.0.0.1/32"`, bad JSON, missing listener)** | `15` | `0.096 ms` | **`0.128 ms`** | `0.264 ms` | `0.264 ms` | **`tts_box_reload_failures_total += 15`** · `"reload_error"` · prior TLS & CIDRs 100% intact |

---

## 4. Box Contract v21 Durable Recurring `schedule[]` Triggers, `wal_meta` Continuity & Headless `SIGTERM` Drain

Box Contract v21 §5, §6.1, §6.2, §6.8, and §6.9 (`#73`) add manifest-declared recurring interval triggers (`"schedule": [{"name","to","everyMs":50..=86400000,"startImmediately"?:bool}]`, `0..=64` entries), delivering `{"from":"schedule","name":"<name>","tick":<n>}` single-flight to static actors, persisting `schedule:<name> -> max_tick` in SQLite `wal_meta` atomically within each write-before-effect WAL turn transaction (`synchronous = FULL`), supporting headless `listen: []` worker daemons on `tts-box serve`, and halting new ticks cleanly on `SIGINT`/`SIGTERM` drain while in-flight workflows finish.

Workloads (`target/release/tts-box serve --db=<file> --log-format=json` with `synchronous = FULL`, `snapshotEvery: 10`, `compactEvery: 20`):

| Durable `schedule[]` & WAL Lifecycle Workload (`--release --locked`) | Scale / Runs | `min` | Median (`p50`) | `p95` | `p99` / `max` | Durability & Continuity Outcome |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`everyMs: 50` single-flight `schedule[]` cadence (`--db` `synchronous = FULL` + `compactEvery: 20`)** | `50` ticks (`49` intervals) | `48.015 ms` | **`50.553 ms`** (`+0.553 ms` WAL+VM) | `51.384 ms` | `53.115 ms` | `schedule_ticks_total = 50` · `wal_compactions_total = 2` (`walTurns = 10`) |
| **Offline `tts-box wal compact --keep-snapshots=1` (`50` schedule turns → `retainedTurns: 0`)** | `7` runs | `15.462 ms` | **`20.375 ms`** | `23.942 ms` | `23.942 ms` | `retainedSnapshots: 1`, `retainedTurns: 0` · `wal_meta` `schedule:rollup = 50` preserved |
| **Post-compaction `tts-box wal verify --json` (`PRAGMA integrity_check` + snapshot replay)** | `7` runs | `8.093 ms` | **`10.088 ms`** | `11.841 ms` | `11.841 ms` | `{"ok":true,"integrity":"ok","turns":0,"snapshots":1,"verifiedSnapshots":1}` |
| **Post-compaction `tts-box replay` + headless `listen: []` restart tick continuity** | `7` runs + restart | `5.560 ms` | **`7.576 ms`** | `10.964 ms` | `10.964 ms` | `seq: 50, sumTicks: 1275` → resumes strictly at **`[51, 52, 53, 54, 55]`** (`seq: 55, sumTicks: 1540`) |
| **Headless `listen: []` worker `SIGTERM` drain (in-flight `5 ms` `async` `caps.timer` workflow)** | `15` runs | `9.003 ms` | **`12.627 ms`** | `20.941 ms` | `20.941 ms` | `exit 0` · `0` post-`SIGTERM` ticks fired · in-flight workflow committed to WAL |

---

## 5. Box Contract v21 23-Family `/metrics` Scrape (`tts_box_schedule_ticks_total` + Duration Histogram)

Box Contract v21 §7.3 (`#73`) expands `GET /metrics` on `"mode": "admin"` listeners to **`23` `# TYPE`-typed Prometheus metric families**, adding `# TYPE tts_box_schedule_ticks_total counter` alongside all 22 Box Contract v20 metric families and the 11-bucket zero-allocation `tts_box_http_request_duration_seconds` histogram (`src/bin/tts-box/listen/http_resp.rs::HttpDurationHistogram`):

| Observability Workload (`--release --locked`) | Samples | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Telemetry & Histogram Result |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`GET /metrics` 23-family Prometheus scrape (`2,481 B` payload, `keep-alive`)** | `1,500` | **`8,712.1 req/s`** | `0.056 ms` | **`0.078 ms`** | `0.178 ms` | `0.843 ms` | **`23` `# TYPE` families** · `tts_box_schedule_ticks_total 32` · `_bucket{le="+Inf"} == _count == 12,203` (`_sum = 0.2621 s`) |
| **Per-request `HttpDurationHistogram::observe` (`[u64; 11]` fixed slots)** | `12,203` | In-line (`0` heap allocs) | — | **`< 0.001 ms`** (`~4 ns`) | — | — | `0` per-request heap allocations · `100%` `_bucket{le="0.005"}` (`21.5 µs` mean server duration) |

Reproducible CLI commands for `v0.21.0` verification, `tts-prove-cache-v8`, and `doctor`:

```sh
rm -rf /tmp/tts-v0210-demo /tmp/tts-v0210-cache /tmp/tts-v0210.sarif

target/release/tts-box init /tmp/tts-v0210-demo --template=basic
target/release/tts check --json /tmp/tts-v0210-demo/actor.ts /tmp/tts-v0210-demo/actor.test.ts
target/release/tts test --jobs=4 --json --compare-node /tmp/tts-v0210-demo/actor.test.ts
target/release/tts prove --jobs=2 --json --sarif=/tmp/tts-v0210.sarif --cache=/tmp/tts-v0210-cache examples/ops-desk/manifest.json

rm -rf /tmp/tts-v0210-demo /tmp/tts-v0210-cache /tmp/tts-v0210.sarif
```

---

## 6. Architecture Budget, `91%+` Line Coverage & Formal Verification Summary (`v0.21.0`)

### 6.1 Core Workspace Token-Line Budget & Top-File Concentration (`cargo atlas`)

Slice 21 (`#72` + `#73`) delivered per-route `auth` & `rateLimit` overrides and fail-closed `SIGHUP` CIDR policy reload (`+169` core token-lines: `49,360 → 49,529`) plus manifest-declared durable single-flight `schedule[]` triggers, headless `serve`, and 23-family `/metrics` (`+325` core token-lines: `49,529 → 49,854`) within the existing **`50,500` core token-line ceiling** (**`49,854 / 50,500`**, **`646` token-lines of headroom** remaining, `0` policy or stage violations) with **zero** `.config/architecture.toml` edits, **zero** `crates/tts-engine/src/runtime/` edits, **zero** new Cargo dependencies, and **`0` net public surface delta** (`tts-kernel` `129/210`, `tts-engine` `219/250`, `tts-prove` `67/120`, `tts` `147/200`):

| Milestone | Core Token-Lines | Policy Cap | Net Delta | Headroom | Public Surface (`tts-kernel` / `tts-engine` / `tts-prove` / `tts`) |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`v0.20.0` (`#71`)** | `49,360` | `50,500` | — | `1,140` | `129/210` · `219/250` · `67/120` · `147/200` |
| **PR 21.1 — Route Overrides & `SIGHUP` CIDRs (`#72`)** | `49,529` | `50,500` | `+169` | `971` | `129/210` · `219/250` · `67/120` · `147/200` |
| **`v0.21.0` — Durable `schedule[]` & 23-Family `/metrics` (`#73`)** | **`49,854`** | **`50,500`** | **`+325` (`+494` vs `v0.20.0`)** | **`646`** | **`129/210` · `219/250` · `67/120` · `147/200`** (`118` core files, `53,553` non-test lines) |

Top 12 core source files by non-test LOC (`cargo atlas concentration --json`, all `< 1,200` non-kernel file cap):

| Rank | Source File | Non-Test LOC | Top-Level Items | Largest Item (`lines`) | Notes |
| ---: | :--- | ---: | ---: | :--- | :--- |
| 1 | `crates/tts-kernel/src/arena.rs` | `1,360` | `6` | `Buddy` (`1,167`) | Includes inline `verus_kernel!` unbounded buddy allocator proofs |
| 2 | `crates/tts-kernel/src/object.rs` | `1,189` | `2` | `Region` (`891`) | Includes inline `verus_kernel!` `Object`/`Array`/`Str` layout proofs |
| 3 | `crates/tts-prove/src/loop_inv.rs` | `1,087` | `34` | `try_induct_loop` (`224`) | Floyd-Hoare `@invariant` & labelled-loop induction (`< 1,200` cap) |
| 4 | `crates/tts-prove/src/domain.rs` | `1,074` | `28` | `SymCtx` (`505`) | Symbolic `State`/`Map`/`Set`/`Array` heap domain (`< 1,200` cap) |
| 5 | `crates/tts-engine/src/sim/manifest_spec.rs` | `1,055` | `35` | `load_manifest_spec` (`262`) | `tts sim` & `tts prove` manifest/`routes`/`schedule` validator |
| 6 | `crates/tts-engine/src/compiler/emit.rs` | `1,025` | `13` | `Emitter` (`799`) | Statement, `do … while` & labelled `break`/`continue` bytecode lowering |
| 7 | `crates/tts-engine/src/compiler/message.rs` | `1,008` | `33` | `Builder` (`238`) | `MessageType` & `interface extends` structural flattener |
| 8 | `src/bin/tts-box/listen/http_wire.rs` | `965` | `12` | `ListenHub` (`603`) | Non-blocking HTTP/1.1 wire state machine, per-route overrides & `trustedProxies` |
| 9 | `crates/tts-engine/src/compiler/emit_ops.rs` | `961` | `7` | `Emitter` (`829`) | Operator, destructuring, `Set` & built-in call lowering |
| 10 | `src/bin/tts-box/host/mcp_rpc.rs` | `957` | `13` | `Host` (`895`) | Durable turn completion, `schedule` completion, online compaction & stdio MCP |
| 11 | `crates/tts-prove/src/builtins_sym_ext.rs` | `948` | `17` | `step_global_or_ns_builtin` (`239`) | Symbolic `Object.*`, `JSON.*`, string & slice built-ins |
| 12 | `crates/tts-engine/src/compiler/cps_caps.rs` | `947` | `26` | `validate_cap_member` (`313`) | `Caps` interface validation & answer-envelope synthesis |

### 6.2 Workspace Line Coverage (`>= 90%` Gate), Safety Audit & Formal Proof Summary (`v0.21.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **VM Opcode Ceiling** | `crates/tts-kernel/src/bytecode.rs::Op` (`<= 45` verification ceiling) | **`41` VM opcodes (`0` new opcodes)** |
| **Line Coverage (`cargo llvm-cov`)** | `cargo llvm-cov --workspace --summary-only --fail-under-lines 90` (`39,010` lines, `68,416` regions, `2,941` functions) | **`91.07%` line coverage (`89.93%` regions, `89.53%` functions)** |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel` (`16`), `tts-engine` (`3`), `tts-prove` (`0`), `tts` (`35`), and `tests/` (`62`; `116` total sites) | **100% documented (`0` undocumented blocks, `0` `unsafe` in `tts-prove`, `http_pool.rs`, `http_cb.rs`, `wal.rs` & `listen/cidr.rs`)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value` (including `Tag::Set` `SET_BIT = 1 << 46` & `as_map_view()`), `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`143` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox` (`Tag::Set`/`Tag::Map`/`Tag::Obj` disjointness & `asMapView`), `Crossing`, `StackSafety` (`41` opcodes + `unwindFrames` + all Engine Contract v18 built-ins), `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, multi-chunk `Object`, `verify_function_stack` handler/stack bounds, and Slice 20 built-ins + `Tag::Set` view (`15` harnesses) | **`15 / 15` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models (`167,600` states explored) | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 21 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v18 + Box Contract v21 conformance suite (`dbc81df3dfc1b48e2cfffcce3b915c0753bed9e0`) | **`39 / 39` checks passed** |
