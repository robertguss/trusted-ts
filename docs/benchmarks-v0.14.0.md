# `trusted-ts` `v0.14.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.14.0` (Slice 14: Engine Contract v13 / Box Contract v15, pre-1.0). For zero-cost static `try`/`catch` happy-path loops, cross-frame exception unwind (`1.41 µs` p50 / `710.9k unwinds/s`), and parallel `tts prove --jobs=4` (`3.30x` cold / `19.09x` warm), see [docs/benchmarks-v0.13.0.md](benchmarks-v0.13.0.md); for `SIGHUP` live TLS certificate rotation (`3.44 ms` p50) and online `tts-box wal backup` (`10.38 ms` p50), see [docs/benchmarks-v0.12.0.md](benchmarks-v0.12.0.md); for 1,000-actor memory density (`8.44 KiB / actor`), hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), and offline WAL compaction (`99.4%` reduction), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **TLS / Persistence** | Native inbound, mutual & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3, WebPki client verifier), `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`) |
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

## 2. Mutual TLS (`listen[].tls.clientCa`) vs Server-Only TLS (`tts-box serve`)

Box Contract v15 §5 and §6.7 add optional `listen[].tls.clientCa` (`O_NOFOLLOW` non-symlink PEM CA bundle protected by workspace write guards), enforcing cryptographic X.509 client-certificate verification during the TLS handshake across `"http"`, `"mcp"`, and `"admin"` listeners while echoing validated `X-Request-Id` headers (`^[A-Za-z0-9._-]{1,64}$` or generated `req-<n>`).

Workloads (`target/release/tts-box serve`, ECDSA P-256 CA/server/client certificates, `mode: "http"`, `parse: "json"`, `X-Request-Id` echoed on every `200 OK`):

1. **Cold TLS 1.3 Handshakes (`keepAlive: false, maxCachedSessions: 0`, `200` sequential requests after warmup)**: Full ECDHE + ECDSA server-only handshake vs full mutual TLS handshake (`clientCa` + ECDSA client certificate verification), plus `100` unauthenticated / untrusted-CA handshake rejection probes.
2. **Persistent HTTP/1.1 `keep-alive` over TLS 1.3 (`keepAlive: true, maxSockets: 1`, `500` sequential requests, `100` requests/socket = `5` handshakes)**: Measured both pure in-memory and with synchronous write-before-effect SQLite WAL (`--db`, `snapshotEvery: 25`) + `--log-format=json`.

| Inbound TLS 1.3 Workload (`tts-box serve`, `--release --locked`) | Requests | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Cold TLS 1.3 Handshake — Server-Only TLS** | `200` | **`470 req/s`** | `1.607 ms` | **`1.897 ms`** | `2.896 ms` | `4.315 ms` |
| **Cold TLS 1.3 Handshake — Mutual TLS (`clientCa`)** | `200` | **`351 req/s`** | `1.907 ms` | **`2.507 ms`** | `4.320 ms` | `5.902 ms` |
| **mTLS Handshake Rejection (missing / untrusted client cert)** | `100` | — | `1.434 ms` | **`1.632 ms`** | `2.370 ms` | `3.342 ms` (`0` actor turns) |
| **Persistent `keep-alive` (In-Memory) — Server-Only TLS** | `500` | **`1,140 req/s`** | `0.175 ms` | **`0.254 ms`** | `0.962 ms` | `14.950 ms` |
| **Persistent `keep-alive` (In-Memory) — Mutual TLS (`clientCa`)** | `500` | **`1,345 req/s`** | `0.163 ms` | **`0.203 ms`** | `0.500 ms` | `2.769 ms` |
| **Persistent `keep-alive` (`--db` WAL + JSON log) — Server-Only TLS** | `500` | **`434 req/s`** | `0.625 ms` | **`1.631 ms`** | `3.872 ms` | `13.895 ms` |
| **Persistent `keep-alive` (`--db` WAL + JSON log) — Mutual TLS (`clientCa`)** | `500` | **`454 req/s`** | `0.743 ms` | **`1.473 ms`** | `3.029 ms` | `7.485 ms` |

Notes:
- Full cold mTLS handshakes add **`+0.610 ms` at `p50`** (`1.897 ms` → `2.507 ms`) to verify the client X.509 certificate chain and ECDSA P-256 `CertificateVerify` signature, while unauthenticated or untrusted-CA peers are rejected during the TLS handshake in **`1.632 ms` p50** before a single HTTP byte is parsed or delivered to `tts`.
- Over persistent HTTP/1.1 `keep-alive`, mutual TLS incurs **zero steady-state per-request overhead** (`0.203 ms` p50 in-memory, `1.473 ms` p50 with `synchronous = FULL` SQLite WAL + JSON request-ID logging).

---

## 3. Edge Token-Bucket `listen[].rateLimit` `429` Rejection Latency & Throughput

Box Contract v15 §5, §6.7, and §7.3 add per-listener monotonic token-bucket rate limiting (`{"requestsPerSecond":<>=1>,"burst":<>=1>}` in `src/bin/tts-box/listen/rate_limit.rs`) enforced at the host edge prior to JSON body parsing or `tts` actor dispatch. Excess requests receive `HTTP/1.1 429 Too Many Requests` (`Retry-After: <secs>`, `X-Request-Id`, `{"error":"rate_limited"}`) over persistent `keep-alive` sockets while incrementing `tts_box_http_rate_limited_total` (`12` Prometheus metrics on `/metrics`) and leaving actor fuel/regions untouched.

Workloads (after consuming the initial `burst: 5` tokens at `requestsPerSecond: 1`):

1. **Single-socket HTTP/1.1 `keep-alive` `429` burst (`2,000` sequential requests)**: Measures baseline wire-to-wire edge rejection latency and `X-Request-Id` echo.
2. **Sustained 8-connection HTTP/1.1 `keep-alive` `429` flood (`10,000` requests across `8` concurrent sockets)**: Measures sustained single-process edge shedding throughput.
3. **TLS 1.3 `keep-alive` `429` burst (`2,000` sequential HTTPS requests, `100` reqs/socket)**: Measures encrypted edge `429` rejection latency including periodic TLS 1.3 reconnects.

| Edge `listen[].rateLimit` Workload (`tts-box serve`) | Requests | `429` Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Actor Turns Dispatched |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **HTTP/1.1 `keep-alive` (`1` socket, burst rejection)** | `2,000` | **`8,947 req/s`** | `0.062 ms` | **`0.076 ms`** | `0.169 ms` | **`0.340 ms`** | **`0`** |
| **HTTP/1.1 `keep-alive` (`8` concurrent sockets, sustained)** | `10,000` | **`16,713 req/s`** | `0.049 ms` | **`0.376 ms`** | `0.903 ms` | **`1.413 ms`** | **`0`** |
| **TLS 1.3 `keep-alive` (`1` socket, `100` reqs/conn)** | `2,000` | **`1,556 req/s`** | `0.068 ms` | **`0.131 ms`** | `0.281 ms` | **`4.393 ms`** | **`0` on `1,999` `429`s** (`1` token refilled at `1.0 s`) |

---

## 4. Cross-Platform `tts-box wal verify` (`1,000`-Turn SQLite WAL Database)

Box Contract v15 §1 and §8.2 add `tts-box wal verify <manifest> <db> [--json]` (`src/bin/tts-box/wal_verify.rs`) on Linux and macOS: opening `<db>` read-only, running SQLite `PRAGMA integrity_check`, validating `wal_turns` sequence continuity and JSON framing, spawning `tts run` with **zero boxes and zero network sockets** to deterministically replay every recorded turn from start, and verifying byte-equivalent JSON equality against every stored row in `wal_snapshots`.

Workload: `1,000`-turn bounded-window ledger database (`4,337,192 B` / `4.14 MiB`, `snapshotEvery: 50` → `1,000` `wal_turns` rows and `20` `wal_snapshots` rows, `9` runs after warmup):

| `tts-box wal verify --json` Target | Turns / Snapshots | `min` | Median (`p50`) | `p95` / `max` | Per-Turn Cost / Outcome |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **Full `1,000`-turn WAL (`4.14 MiB`, `snapshotEvery: 50`)** | `1,000` / `20` | `41.07 ms` | **`45.64 ms`** | `51.81 ms` | **`45.6 µs / turn`** (`21,911 turns/s`, `verifiedSnapshots: 20`, `exit 0`) |
| **Post-`wal compact` DB (`retainedSnapshots: 1`)** | `0` / `1` | `3.75 ms` | **`4.03 ms`** | `5.45 ms` | `integrity: "ok"`, `verifiedSnapshots: 1` (`exit 0`) |
| **Tampered snapshot at `snap_seq = 50` (negative control)** | `1,000` / `20` | `38.24 ms` | **`39.33 ms`** | `41.86 ms` | Detects exact state drift at `seq 50` (`verifiedSnapshots: 19`, `exit 1`) |

---

## 5. Engine Contract v13 Ergonomics (`tts run` `41`-Opcode VM vs Node 24)

Engine Contract v13 lowers top-level and cross-module primitive `const` declarations (`start_const.rs`), short-circuiting logical assignments (`??=`, `||=`, `&&=`), `Array.isArray`, prototype-free `Object.hasOwn`, `String.fromCharCode`, and inline `.forEach`/`.flatMap`/`.findLast`/`.findLastIndex` callbacks directly onto the existing **`41`-opcode VM** (`0` new opcodes).

Workloads (`500` turns measured post-`spawn` across `7` interleaved runs after warmup, `target/release/tts run --fuel=10000000 --mailbox=1024` vs `node contract/node-driver.mjs`, including JSON line-protocol turn dispatch, `MessageType` crossing validation, `invariant(state)` verification, and end-of-turn region copy):

| Engine Contract v13 Workload (`500` turns) | Scale / Turn | `tts` `min` | `tts` `p50` | `tts` Per-Iter (`min`) | Node 24 `p50` | Differential Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Top-level & imported primitive `const` folding** | `5,000` iters | `583.7 µs` | **`626.3 µs`** | `116.7 ns / iter` | `64.3 µs` | **Byte-identical** (`0` lookup overhead vs `757.9 µs` literal baseline) |
| **`Array.isArray` + `Object.hasOwn` + `String.fromCharCode`** | `2,000` iters | `636.0 µs` | **`778.3 µs`** | `318.0 ns / iter` | `61.7 µs` | **Byte-identical** |
| **Short-circuiting `??=` / `||=` / `&&=` (local, `a.b`, `a[i]`)** | `2,500` iters | `1,719.6 µs` | **`1,891.0 µs`** | `687.8 ns / iter` | `41.6 µs` | **Byte-identical** |
| **Inline `.flatMap` + `.findLast` + `.findLastIndex` + `.forEach`** | `250` pipelines (`8→16` els) | `1,065.5 µs` | **`1,196.2 µs`** | `4.26 µs / pipeline` | `185.6 µs` | **Byte-identical** (`0` heap closures) |

Reproducible CLI commands for `v0.14.0` diagnostics, SARIF proof logs, and WAL verification:

```sh
rm -rf /tmp/tts-v0140-demo /tmp/tts-v0140-cache /tmp/tts-v0140.sarif

# Scaffold, run machine-readable check --json, unit tests, and parallel cached SARIF 2.1.0 proof
target/release/tts-box init /tmp/tts-v0140-demo --template=basic
target/release/tts check --json /tmp/tts-v0140-demo/actor.ts /tmp/tts-v0140-demo/actor.test.ts
target/release/tts test --compare-node /tmp/tts-v0140-demo/actor.test.ts
target/release/tts prove --jobs=2 --json --sarif=/tmp/tts-v0140.sarif --cache=/tmp/tts-v0140-cache examples/ops-desk/manifest.json

# Record durable WAL turns and verify PRAGMA integrity + full deterministic snapshot replay
node -e 'const {spawn}=require("node:child_process");const p=spawn("target/release/tts-box",["host","--db=/tmp/tts-v0140-demo/wal.db","/tmp/tts-v0140-demo/manifest.json"],{stdio:["pipe","pipe","inherit"]});let n=0,b="";p.stdout.on("data",c=>{b+=c;const ls=b.split("\n");b=ls.pop();for(const l of ls)if(l){if(++n===10)p.stdin.end();else p.stdin.write(JSON.stringify({id:n+1,op:"send",to:"actor",msg:{op:"inc"}})+"\n");}});p.stdin.write(JSON.stringify({id:1,op:"send",to:"actor",msg:{op:"inc"}})+"\n");'
target/release/tts-box wal verify --json /tmp/tts-v0140-demo/manifest.json /tmp/tts-v0140-demo/wal.db

rm -rf /tmp/tts-v0140-demo /tmp/tts-v0140-cache /tmp/tts-v0140.sarif
```

---

## 6. Formal Proof & Safety Audit Summary (`v0.14.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel` (`16`), `tts-engine` (`3`), `tts-prove` (`0`), `tts` (`35`), and `tests/` (`39`; `93` total sites) | **100% documented (`0` undocumented blocks, `0` `unsafe` in `tts-prove`)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`141` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety` (`41` opcodes + `unwindFrames` + Slice 14 built-ins), `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, multi-chunk `Object`, and `verify_function_stack` handler/stack bounds (`14` harnesses) | **`14 / 14` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 14 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v13 + Box Contract v15 conformance suite (`6d31d591f074adf2fcb1d25fb05338a89aff2767`) | **`19 / 19` checks passed** |
