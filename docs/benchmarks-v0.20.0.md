# `trusted-ts` `v0.20.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.20.0` (Slice 20 — Engine Contract v18 / Box Contract v20, pre-1.0). For differential VM fuzzing across `--fuel=200/500/1000` (`14,720.5 ops/s`, `2.55x` faster than Node 24), `SIGKILL` WAL crash-recovery soak under `limits.compactEvery`, and the 3 production reference services (`examples/payments-webhook`, `examples/tenant-mcp-hub`, `examples/edge-tls-gateway`), see [docs/benchmarks-v0.19.0.md](benchmarks-v0.19.0.md); for outbound `http[].circuitBreaker` fast-fail (`0.189 ms` p50 / `3,826 req/s`, `547.3x` faster than degraded upstream), see [docs/benchmarks-v0.18.0.md](benchmarks-v0.18.0.md); for outbound `http[].retry` recovery latency (`32.416 ms` p50 `503×2 → 200`) and online `limits.compactEvery` WAL auto-compaction (`4.12x`–`5.34x` smaller WAL), see [docs/benchmarks-v0.17.0.md](benchmarks-v0.17.0.md); for outbound `http[].keepAlive` mTLS/CA/HTTP pooling (`0.406 ms` p50 / `2,057 req/s` Custom-CA) and dual-secret `listen[].auth.prevEnv`, see [docs/benchmarks-v0.16.0.md](benchmarks-v0.16.0.md); for host-edge `listen[].cors` preflight (`0.101 ms` p50 / `9,645 req/s`) and parallel `tts test --jobs=8` (`4.83x` VM speedup), see [docs/benchmarks-v0.15.0.md](benchmarks-v0.15.0.md); for inbound mutual TLS (`listen[].tls.clientCa`) and `tts-box wal verify`, see [docs/benchmarks-v0.14.0.md](benchmarks-v0.14.0.md); for zero-cost static `try`/`catch` loops and parallel `tts prove --jobs=4` (`3.30x` cold / `19.09x` warm), see [docs/benchmarks-v0.13.0.md](benchmarks-v0.13.0.md); for `SIGHUP` live TLS certificate rotation (`3.44 ms` p50) and online `tts-box wal backup` (`10.38 ms` p50), see [docs/benchmarks-v0.12.0.md](benchmarks-v0.12.0.md); for 1,000-actor memory density (`8.44 KiB / actor`) and hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **Edge / Resilience / Persistence** | Symmetric inbound & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3, `listen[].hsts`, dispatch-time `tls_gen` pool guard across `SIGHUP`), `listen[].routes` longest-segment prefix router, spoof-proof right-to-left `listen[].trustedProxies`, header-stage `listen[].allowCidrs` & shared/per-IP `listen[].rateLimit` (`listen/cidr.rs`, `listen/http_wire.rs`, `listen/rate_limit.rs`), 22-family `/metrics` with zero-alloc `HttpDurationHistogram` (`listen/http_resp.rs`), per-origin `http[].keepAlive`, `http[].retry` & `http[].circuitBreaker`, `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`, online `limits.compactEvery`) |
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

## 2. Engine Contract v18 Ergonomics (`tts run` `41`-Opcode VM vs Node 24)

Engine Contract v18 (`#69`) adds prototype-free insertion-ordered `Set<string>` (`Tag::Set` NaN-boxed prefix `0xFFFF_4000_0000_0000` over zero-duplication `as_map_view()` `Map` hash-bucket storage, `new Set(iterable?)`, `add`/`has`/`delete`/`clear`/`size`, and `for … of` / `[...]` spread over `s`/`s.values()`/`s.keys()`/`s.entries()`), labelled loop statements (`<label>: while | do … while | for | for … of`) and `break <label>;` / `continue <label>;` (across synchronous functions, `switch`, intervening `try`/`finally` blocks, `/** @invariant ... */` loop induction, and `await caps.<op>(…)` inside `export async function handle`), `a.splice(start, deleteCount?, item?)` (`Builtin::ArrSplice`), ES2023 immutable `a.toSpliced(start, deleteCount?, item?)` (`Builtin::ArrToSpliced`), UTF-16 `s.isWellFormed()` (`Builtin::StrIsWellFormed`) and `s.toWellFormed()` (`Builtin::StrToWellFormed`), IEEE-754 binary32 `Math.fround(x)` (`Builtin::MathFround`), and compile-time-folded `Number.MAX_VALUE` & `Number.MIN_VALUE` (`StackSafety.lean`, `NanBox.lean`, `builtins_sym_s20.rs`, `tts-prove-cache-v8`) onto the existing **`41`-opcode VM** (`0` new opcodes).

Workloads (measured post-`spawn` across `7` interleaved runs after warmup, `target/release/tts run --fuel=50000000 --mailbox=2048 --cap=16777216 --alloc=4194304` vs `node contract/node-driver.mjs`, including JSONL line-protocol dispatch, `MessageType` crossing validation, `invariant(state)` verification at every `await` suspension and completion, and end-of-turn region copy):

| Engine Contract v18 Workload | Scale | `tts` Wall `min` | `tts` Wall `p50` (`Per-Turn` / `Per-Wf`) | `tts` Per-Unit (`min`) | Node 24 Wall `p50` | Differential Parity vs Node 24 |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`Set<string>` dedupe, lookup & iteration loop** (`new Set`, `has`/`add`/`delete`, `values()`, `"__proto__"`) | `500` turns × `100` `Set` ops (`50k` ops) | `21.47 ms` | **`22.71 ms`** (`45.43 µs / turn`) | **`429.5 ns / op`** | `19.60 ms` (`39.20 µs / turn`) | **Byte-identical** (`501 / 501` lines, `0` divergences) |
| **Labelled `break <label>` & `continue <label>` (sync nested `60 × 60` matrix)** | `500` turns | `11.90 ms` | **`13.56 ms`** (`27.12 µs / turn`) | **`23.80 µs / turn`** | `6.78 ms` (`13.56 µs / turn`) | **Byte-identical** (`501 / 501` lines, `0` divergences) |
| **`async function handle` labelled `break` & `continue` across `await` + `finally`** | `250` workflows (`1,000` turns) | `19.21 ms` | **`20.62 ms`** (**`82.50 µs / wf`**, **`1.19x` faster**) | **`19.21 µs / turn`** | `24.45 ms` (`97.81 µs / wf`) | **Byte-identical** (`1,001 / 1,001` lines, `0` divergences) |
| **`a.toSpliced(i, 1, v)` + `a.splice(i, 1, v)` window pipeline** | `500` turns × `400` splice calls (`200k` calls) | `51.25 ms` | **`54.64 ms`** (`109.29 µs / turn`) | **`256.2 ns / call`** | `18.42 ms` (`36.84 µs / turn`) | **Byte-identical** (`501 / 501` lines, `0` divergences) |
| **`s.isWellFormed()` + `s.toWellFormed()` UTF-16 astral & lone-surrogate repair** | `500` turns × `1,500` calls (`750k` calls) | `61.37 ms` | **`71.19 ms`** (`142.38 µs / turn`) | **`81.8 ns / call`** | `31.17 ms` (`62.34 µs / turn`) | **Byte-identical** (`501 / 501` lines, `0` divergences) |
| **`Math.fround(x)` + `Number.MAX_VALUE` / `MIN_VALUE` IEEE-754 binary32 kernel** | `500` turns × `4,002` `fround`s (`2.0M` calls) | `68.58 ms` | **`85.27 ms`** (`170.55 µs / turn`) | **`34.3 ns / fround`** | `12.53 ms` (`25.06 µs / turn`) | **Byte-identical** (`501 / 501` lines, `0` divergences) |

Notes:
- Across all `6` Engine Contract v18 workloads (`3,506` distinct line-protocol replies × `8` runs = **`28,048` compared replies**), `tts run` produces **`0` byte divergences** against Node 24 (`contract/node-driver.mjs`), outperforming Node 24 on multi-step `async` CPS workflows with nested labelled `break`/`continue` and `try`/`finally` across `await` (**`20.62 ms` vs `24.45 ms` `p50`, `1.19x` faster**) while executing prototype-free `Set<string>` lookups/insertions + end-of-turn region copying in **`429.5 ns / op`** and `Math.fround` binary32 rounding in **`34.3 ns / call`**.

---

## 3. Box Contract v20 `listen[].routes` Multi-Actor Prefix Dispatch & Host-Edge `404` Fast-Reject (`tts-box serve`)

Box Contract v20 §5 and §6.7 (`#70`) add optional `listen[].routes` (`1..=64` unique normalized `{"prefix":"/<…>","to":"<process>","parse"?:"text"|"json"}` entries on `"http"` listeners), dispatching requests via **longest path-segment prefix matching** (`"/api"` matches `"/api"`, `"/api/"`, `"/api/v1"`, and `"/api?limit=1"`, never `"/apiv2"`) with per-route `parse` overrides, optional top-level `to` fallback, and host-edge `404 Not Found` (`{"error":"not_found"}`) when unmatched without calling `tts`.

Workloads (`target/release/tts-box serve`, `1,500`–`2,000` sequential HTTP/1.1 `keep-alive` requests after `30`-request warmup):

| `listen[].routes` Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Actor Turns / Routing Result |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Single-actor `to` baseline (`parse: "json"`, `keep-alive`)** | `1,500` | **`3,898.8 req/s`** | `0.093 ms` | **`0.150 ms`** | `0.515 ms` | `2.226 ms` | `1,500` turns (`1` static target) |
| **Multi-actor single-port `routes` dispatch (`/api` JSON, `/api/v2` JSON, `/docs` text, `keep-alive`)** | `1,500` | **`5,910.1 req/s`** | `0.088 ms` | **`0.130 ms`** | `0.282 ms` | `0.588 ms` | `1,500` turns across **`3` actors on `1` port** (zero prefix-table overhead) |
| **Host-edge `404 {"error":"not_found"}` fast-reject (`/apiv2/boundary` & `/unmatched/route`, `keep-alive`)** | `2,000` | **`9,893.8 req/s`** | `0.056 ms` | **`0.063 ms`** (**`2.38x` faster**) | `0.173 ms` | `0.415 ms` | **`0` actor turns** · `+2,000` `http_requests_total` |

Notes:
- Longest-segment prefix dispatch across `3` isolated actors with mixed `"json"` and `"text"` body parsers on a single listener port achieves **`0.130 ms` `p50` (`5,910.1 req/s`)** with zero measurable overhead over single-target `to` (`0.150 ms` `p50`), while unmatched paths and segment-boundary misses (`/apiv2/boundary` vs `/api`) fast-reject at the host edge in **`0.063 ms` `p50` (`9,893.8 req/s`, `0` actor turns)** without waking `tts`.

---

## 4. Box Contract v20 `listen[].trustedProxies` Right-to-Left `X-Forwarded-For`, Header-Stage `403` & Per-IP `rateLimit` (`tts-box serve`)

Box Contract v20 §5 and §6.7 (`#70`) add optional `listen[].trustedProxies` (`1..=64` IPv4/IPv6 CIDRs across `"http"`, `"mcp"`, and `"admin"` listeners in `src/bin/tts-box/listen/cidr.rs::resolve_client_ip`). Whenever `trustedProxies` is omitted or does not match the `::ffff:a.b.c.d`-normalized TCP socket peer IP, `X-Forwarded-For` is ignored completely; when matched, the host scans `X-Forwarded-For` headers **right-to-left** and selects the **first valid IP outside `trustedProxies`** (failing closed to normalized socket peer IP on missing headers, malformed rightmost hops, or all-trusted hops) for header-stage `listen[].allowCidrs` (`403 ip_denied` before `413 maxBodyBytes`) and per-IP `listen[].rateLimit`.

Workloads (`target/release/tts-box serve`, `1,000`–`1,500` requests after warmup):

| `listen[].trustedProxies` Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Security & Telemetry Outcome |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Right-to-left `XFF` (`spoof, 203.0.113.y, 10.10.1.2`) + `allowCidrs` `200 OK` (`keep-alive`)** | `1,500` | **`2,930.5 req/s`** | `0.092 ms` | **`0.170 ms`** | `1.000 ms` | `2.727 ms` | `1,500` actor turns (spoofed leftmost IP ignored) |
| **Header-stage `allowCidrs` `403 ip_denied` fast-reject (`256 B` body > `maxBodyBytes: 64`, `Connection: close`)** | `1,000` | **`2,979.6 req/s`** | `0.177 ms` | **`0.257 ms`** | `0.605 ms` | `1.496 ms` | **`0` actor turns** · **`+1,000` `ip_denied_total`** (`403` before `413`) |
| **Global `rateLimit` (`key: "global"`) under right-to-left `trustedProxies` `XFF` (`keep-alive`)** | `1,500` | **`4,012.8 req/s`** | `0.086 ms` | **`0.135 ms`** | `0.630 ms` | `1.888 ms` | `1,500` actor turns (`200 OK`) |
| **Per-IP `rateLimit` (`key: "ip", maxKeys: 4096`) across `256` proxied client IPs (`keep-alive`)** | `1,500` | **`5,421.2 req/s`** | `0.082 ms` | **`0.149 ms`** (`+13.7 µs`) | `0.207 ms` | `0.597 ms` | `1,500` actor turns (`+13.7 µs` `p50` vs global) |
| **Per-IP `rateLimit` `429` shedding (`256` rotating spoofed leftmost `XFF`s on `192.0.2.66`, `keep-alive`)** | `1,500` | **`9,846.4 req/s`** | `0.054 ms` | **`0.061 ms`** | `0.167 ms` | `0.546 ms` | **`0` actor turns** · **`+1,500` `rate_limited_total`** · honest IP `192.0.2.77` `200 OK` (`0.259 ms`) |

---

## 5. Box Contract v20 22-Family `/metrics` & Zero-Alloc `tts_box_http_request_duration_seconds` Histogram

Box Contract v20 §7.3 (`#70`) expands `GET /metrics` on `"mode": "admin"` listeners to **`22` `# TYPE`-typed Prometheus metric families**, adding `# TYPE tts_box_http_request_duration_seconds histogram` (`src/bin/tts-box/listen/http_resp.rs::HttpDurationHistogram`) with `11` cumulative `_bucket{le="…"}` lines (`0.005`, `0.01`, `0.025`, `0.05`, `0.1`, `0.25`, `0.5`, `1`, `2.5`, `5`, `+Inf`), `_sum`, and `_count` across `"http"`, `"mcp"`, and `"admin"` listeners:

| Observability Workload (`--release --locked`) | Samples | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Histogram & Allocation Result |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`GET /metrics` 22-family Prometheus scrape (`2,386 B` payload, `keep-alive`)** | `1,500` | **`8,989.5 req/s`** | `0.059 ms` | **`0.088 ms`** | `0.149 ms` | `0.431 ms` | `22` `# TYPE` families · `_bucket{le="+Inf"} == _count == 6,592` (`_sum = 0.2332 s`) |
| **Per-request `HttpDurationHistogram::observe` (`[u64; 11]` fixed slots)** | `6,592` | In-line (`0` heap allocs) | — | **`< 0.001 ms`** (`~4 ns`) | — | — | `0` per-request heap allocations · `100%` `_bucket{le="0.005"}` (`35.4 µs` mean server duration) |

Reproducible CLI commands for `v0.20.0` verification, `tts-prove-cache-v8`, and `doctor`:

```sh
rm -rf /tmp/tts-v0200-demo /tmp/tts-v0200-cache /tmp/tts-v0200.sarif

target/release/tts-box init /tmp/tts-v0200-demo --template=basic
target/release/tts check --json /tmp/tts-v0200-demo/actor.ts /tmp/tts-v0200-demo/actor.test.ts
target/release/tts test --jobs=4 --json --compare-node /tmp/tts-v0200-demo/actor.test.ts
target/release/tts prove --jobs=2 --json --sarif=/tmp/tts-v0200.sarif --cache=/tmp/tts-v0200-cache examples/ops-desk/manifest.json

rm -rf /tmp/tts-v0200-demo /tmp/tts-v0200-cache /tmp/tts-v0200.sarif
```

---

## 6. Architecture Budget, `90%+` Line Coverage & Formal Verification Summary (`v0.20.0`)

### 6.1 Core Workspace Token-Line Budget & Top-File Concentration (`cargo atlas`)

Slice 20 (`#69` + `#70`) delivered Engine Contract v18 (`+938` core token-lines: `48,076 → 49,014`) and Box Contract v20 (`+346` core token-lines: `49,014 → 49,360`) well within the existing **`50,500` core token-line ceiling** (**`49,360 / 50,500`**, **`1,140` token-lines of headroom** remaining, `0` policy or stage violations) with **zero** `.config/architecture.toml` edits, **zero** new Cargo dependencies, and **`+1` net public declaration** (`Tag::Set`: `tts-kernel` `129/210`, `tts-engine` `219/250`, `tts-prove` `67/120`, `tts` `147/200`):

| Milestone | Core Token-Lines | Policy Cap | Net Delta | Headroom | Public Surface (`tts-kernel` / `tts-engine` / `tts-prove` / `tts`) |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`v0.19.0` (`#68`)** | `48,076` | `50,500` | — | `2,424` | `128/210` · `219/250` · `67/120` · `147/200` |
| **PR 20.1 — Engine Contract v18 (`#69`)** | `49,014` | `50,500` | `+938` | `1,486` | `129/210` · `219/250` · `67/120` · `147/200` |
| **`v0.20.0` — Box Contract v20 (`#70`)** | **`49,360`** | **`50,500`** | **`+346` (`+1,284` vs `v0.19.0`)** | **`1,140`** | **`129/210` · `219/250` · `67/120` · `147/200`** (`118` core files, `53,022` non-test lines) |

Top 12 core source files by non-test LOC (`cargo atlas concentration --json`, all `< 1,200` non-kernel file cap):

| Rank | Source File | Non-Test LOC | Top-Level Items | Largest Item (`lines`) | Notes |
| ---: | :--- | ---: | ---: | :--- | :--- |
| 1 | `crates/tts-kernel/src/arena.rs` | `1,360` | `6` | `Buddy` (`1,167`) | Includes inline `verus_kernel!` unbounded buddy allocator proofs |
| 2 | `crates/tts-kernel/src/object.rs` | `1,189` | `2` | `Region` (`891`) | Includes inline `verus_kernel!` `Object`/`Array`/`Str` layout proofs |
| 3 | `crates/tts-prove/src/loop_inv.rs` | `1,087` | `34` | `try_induct_loop` (`224`) | Floyd-Hoare `@invariant` & labelled-loop induction (`< 1,200` cap) |
| 4 | `crates/tts-prove/src/domain.rs` | `1,074` | `28` | `SymCtx` (`505`) | Symbolic `State`/`Map`/`Set`/`Array` heap domain (`< 1,200` cap) |
| 5 | `crates/tts-engine/src/compiler/emit.rs` | `1,025` | `13` | `Emitter` (`799`) | Statement, `do … while` & labelled `break`/`continue` bytecode lowering |
| 6 | `crates/tts-engine/src/compiler/message.rs` | `1,008` | `33` | `Builder` (`238`) | `MessageType` & `interface extends` structural flattener |
| 7 | `crates/tts-engine/src/sim/manifest_spec.rs` | `994` | `33` | `load_manifest_spec` (`278`) | `tts sim` & `tts prove` manifest/`routes`/`trustedProxies` validator |
| 8 | `crates/tts-engine/src/compiler/emit_ops.rs` | `961` | `7` | `Emitter` (`829`) | Operator, destructuring, `Set` & built-in call lowering |
| 9 | `src/bin/tts-box/listen/http_wire.rs` | `949` | `10` | `ListenHub` (`618`) | Non-blocking HTTP/1.1 wire state machine, `trustedProxies` & `routes` |
| 10 | `crates/tts-prove/src/builtins_sym_ext.rs` | `948` | `17` | `step_global_or_ns_builtin` (`239`) | Symbolic `Object.*`, `JSON.*`, string & slice built-ins |
| 11 | `crates/tts-engine/src/compiler/cps_caps.rs` | `947` | `26` | `validate_cap_member` (`313`) | `Caps` interface validation & answer-envelope synthesis |
| 12 | `src/bin/tts-box/host/mcp_rpc.rs` | `942` | `13` | `Host` (`880`) | Durable turn completion, online compaction & stdio MCP |

### 6.2 Workspace Line Coverage (`>= 90%` Gate), Safety Audit & Formal Proof Summary (`v0.20.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **VM Opcode Ceiling** | `crates/tts-kernel/src/bytecode.rs::Op` (`<= 45` verification ceiling) | **`41` VM opcodes (`0` new opcodes)** |
| **Line Coverage (`cargo llvm-cov`)** | `cargo llvm-cov --workspace --summary-only --fail-under-lines 90` (`38,434` lines, `67,311` regions, `2,882` functions) | **`90.84%` line coverage (`89.73%` regions, `89.31%` functions)** |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel` (`16`), `tts-engine` (`3`), `tts-prove` (`0`), `tts` (`35`), and `tests/` (`58`; `112` total sites) | **100% documented (`0` undocumented blocks, `0` `unsafe` in `tts-prove`, `http_pool.rs`, `http_cb.rs` & `listen/cidr.rs`)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value` (including `Tag::Set` `SET_BIT = 1 << 46` & `as_map_view()`), `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`143` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox` (`Tag::Set`/`Tag::Map`/`Tag::Obj` disjointness & `asMapView`), `Crossing`, `StackSafety` (`41` opcodes + `unwindFrames` + all Engine Contract v18 built-ins), `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, multi-chunk `Object`, `verify_function_stack` handler/stack bounds, and Slice 20 built-ins + `Tag::Set` view (`15` harnesses) | **`15 / 15` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models (`167,600` states explored) | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 20 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v18 + Box Contract v20 conformance suite (`95213fbaf6c36a0855416f5df35718e37a6207e8`) | **`36 / 36` checks passed** |
