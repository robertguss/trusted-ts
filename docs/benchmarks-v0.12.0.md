# `trusted-ts` `v0.12.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.12.0` (Slice 12: Engine Contract v11 / Box Contract v14, pre-1.0). For baseline 1,000-actor memory density (`8.44 KiB / actor`), hostile-neighbour preemption fairness (`0.049 ms` p50 / `0.159 ms` p99), and offline WAL compaction (`99.4%` reduction), see [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **TLS / Persistence** | Native inbound & outbound `rustls 0.23.46` (`ring`, TLS 1.2 / TLS 1.3), `rusqlite 0.43.0` (bundled SQLite WAL `synchronous = FULL`) |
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

## 2. `tts prove` Persistent Incremental `Z3Session` & Content-Addressed `--cache` Latency

Workload: 5 consecutive cold runs (`cached: 0`, wiping `<cache-dir>` before each run so every obligation executes over the persistent incremental `(push 1)` / `(pop 1)` `Z3Session` in `crates/tts-prove/src/z3_session.rs`) paired with 5 consecutive warm runs (`cached: N`, reading `VERIFIED`-only `SHA-256` content-addressed entries from `crates/tts-prove/src/cache.rs`, while still performing full `tsc` typechecking, module compilation, and crossing taint verification as required by Engine Contract v11 §10.2).

| Target | Actors | Obligations | Cold `p50` (`cached: 0`) | Cold `min` / `max` | Warm `p50` (`cached: N`) | Warm `min` / `max` | Cache Speedup (`p50`) | vs `v0.10.0` (`p50`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `corpus/verified_escrow.ts` | `1` | `3` | **`1,058.6 ms`** | `1,036.4` / `1,163.3 ms` | **`471.3 ms`** (`cached: 1`) | `374.1` / `500.6 ms` | **`2.25x`** | `2.29x` (`1,081.4 ms`) |
| `corpus/loop_invariant.ts` | `1` | `4` | **`2,101.3 ms`** | `1,988.1` / `2,286.8 ms` | **`385.3 ms`** (`cached: 1`) | `362.3` / `532.5 ms` | **`5.45x`** | `8.65x` (`3,333.9 ms`) |
| `examples/webhook-relay/manifest.json` | `1` | `4` | **`1,977.2 ms`** | `1,819.0` / `2,668.8 ms` | **`412.5 ms`** (`cached: 1`) | `369.0` / `529.6 ms` | **`4.79x`** | `7.34x` (`3,025.8 ms`) |
| `examples/ops-desk/manifest.json` | `2` | `6` | **`14,401.7 ms`** | `11,124.7` / `16,063.1 ms` | **`592.6 ms`** (`cached: 2`) | `413.1` / `663.6 ms` | **`24.30x`** | `22.46x` (`13,307.8 ms`) |

Notes:
- Even on a **cold cache (`cached: 0`)**, persistent incremental `Z3Session` cuts `corpus/loop_invariant.ts` proof time by **`37.0%`** (`3,333.9 ms` → `2,101.3 ms`) and `examples/webhook-relay/manifest.json` by **`34.7%`** (`3,025.8 ms` → `1,977.2 ms`) compared to `v0.10.0` per-obligation Z3 process spawning.
- On a **warm cache (`cached: N`)**, multi-actor `examples/ops-desk/manifest.json` drops from **`14.40 s` to `0.59 s` (`24.30x` faster)**, dominated solely by `tsc` startup while preserving byte-for-byte identical `--cert` output and invalidating automatically on any transitive `.ts`, manifest capability/taint, flag, Z3 version, or engine commit change.

Reproducible CLI commands:

```sh
rm -rf /tmp/tts-bench-cache

# Cold run (cached: 0) followed by warm cache hit (cached: 1 or 2)
target/release/tts prove --json --cache=/tmp/tts-bench-cache corpus/loop_invariant.ts
target/release/tts prove --json --cache=/tmp/tts-bench-cache corpus/loop_invariant.ts

target/release/tts prove --json --cache=/tmp/tts-bench-cache examples/ops-desk/manifest.json
target/release/tts prove --json --cache=/tmp/tts-bench-cache examples/ops-desk/manifest.json

WEBHOOK_SECRET=dummy MCP_TOKEN=dummy NOTIFY_TOKEN=dummy \
  target/release/tts prove --json --cache=/tmp/tts-bench-cache examples/webhook-relay/manifest.json
WEBHOOK_SECRET=dummy MCP_TOKEN=dummy NOTIFY_TOKEN=dummy \
  target/release/tts prove --json --cache=/tmp/tts-bench-cache examples/webhook-relay/manifest.json

rm -rf /tmp/tts-bench-cache
```

---

## 3. Native Inbound TLS 1.3 (`rustls`) + `--db` WAL + `--log-format=json` Throughput

Workload: `target/release/tts-box serve --db=<state.sqlite> --log-format=json <manifest.json>` terminating native inbound **TLS 1.3** (`rustls` + ECDSA P-256 leaf cert, `key` mode `0600` opened with `O_NOFOLLOW`) with synchronous write-before-effect SQLite WAL persistence (`synchronous = FULL`, `snapshotEvery: 25`) and structured JSON operational logging (`1,527` stderr log events emitted with `0` secret/auth/key/body leaks) over a persistent `https.Agent({ keepAlive: true, maxSockets: 1 })` connection (`100` requests per keep-alive socket per Box Contract v14 §6.7, including `5` full TLS 1.3 handshakes across `500` sequential requests):

1. **HTTPS HMAC-SHA256 JSON Webhook (`POST /hook`, `mode: "http"`, `parse: "json"`)**: `500` sequential requests verifying constant-time `X-Hub-Signature-256` (`stripHeader: true`) and committing actor state + WAL turn frame on every request.
2. **HTTPS Streamable HTTP MCP `2025-03-26` (`POST /mcp`, `mode: "mcp"`)**: `initialize` handshake issuing `Mcp-Session-Id` followed by `500` sequential `Bearer`-authenticated JSON-RPC 2.0 `tools/call` invocations committing actor state + WAL turn frame on every call.

| Endpoint / Protocol (`TLSv1.3` + `--db` WAL + `--log-format=json`) | Requests | Throughput (`req/s`) | `min` | `p50` | `p95` | `p99` (TLS reconnect) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **HTTPS `keep-alive` HMAC-SHA256 JSON Webhook (`POST /hook`)** | `500` | **`293 req/s`** | `0.732 ms` | **`2.297 ms`** | `7.818 ms` | `45.220 ms` |
| **HTTPS Streamable HTTP MCP (`2025-03-26`) `tools/call` (`POST /mcp`)** | `500` | **`463 req/s`** | `0.611 ms` | **`1.155 ms`** | `4.001 ms` | `44.897 ms` |

---

## 4. Zero-Downtime `SIGHUP` TLS Certificate Rotation & Live Online `tts-box wal backup`

Workload on the live HTTPS + WAL + `--log-format=json` `tts-box serve` daemon above:

1. **Live `SIGHUP` TLS certificate rotation (`5` rotations)**: Atomically swap `active-cert.pem` and `active-key.pem` (`0600`), send `kill -HUP <pid>`, and probe `GET https://localhost:<admin>/readyz` on fresh TLS handshakes until the new X.509 leaf certificate subject is served and `/metrics` increments `tts_box_reloads_total` (`tts_box_reloads_total 5`, `tts_box_reload_failures_total 0`, zero dropped connections).
2. **Live online `tts-box wal backup <db> <dest>` (`5` backups under concurrent HTTPS load)**: Run `target/release/tts-box wal backup <state.sqlite> <backup.sqlite>` (`VACUUM INTO`) while an active HTTPS `POST /hook` client loop is concurrently committing durable WAL turns (`1,008` turns, `40` snapshots, `270,336 B` standalone backup verified via `tts-box replay`).

| Operational Action (While Live Serving) | Runs | `min` | Median (`p50`) | `p95` / `max` | Verification Outcome |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`SIGHUP` live TLS 1.3 certificate rotation** | `5` | `2.049 ms` | **`3.437 ms`** | `4.025 ms` | `tts_box_reloads_total 5`, `0` dropped connections |
| **Online `tts-box wal backup` (`VACUUM INTO` at `1,008` turns)** | `5` | `9.309 ms` | **`10.382 ms`** | `17.951 ms` | Exact `tts-box replay` match (`seq: 1008`, `270.3 KiB`) |

Reproducible operational commands against any running `--db` deployment:

```sh
# Trigger live fail-closed TLS certificate reload without dropping active connections
kill -HUP "$TTS_BOX_PID"
curl --cacert /path/to/ca.pem -fsS https://localhost:8790/readyz
curl --cacert /path/to/ca.pem -fsS https://localhost:8790/metrics | grep -E 'tts_box_reload'

# Capture an atomic online SQLite WAL backup while tts-box serve is actively writing turns
target/release/tts-box wal backup /path/to/state.sqlite /tmp/state-backup.sqlite
target/release/tts-box wal status /tmp/state-backup.sqlite
target/release/tts-box replay manifest.json /tmp/state-backup.sqlite
rm -f /tmp/state-backup.sqlite
```

---

## 5. Formal Proof & Safety Audit Summary (`v0.12.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel`, `tts-engine`, `tts-prove`, `tts`, and `tests/` (`90` sites) | **100% documented (`0` undocumented blocks)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **`141` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety`, `Preemption`, and `Verify` (all 5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, and multi-chunk `Object` (`12` harnesses) | **`12 / 12` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 12 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v11 + Box Contract v14 conformance suite (`51b0c9f6250707e4c374145fc1650ddf60986714`) | **`14 / 14` checks passed** |
