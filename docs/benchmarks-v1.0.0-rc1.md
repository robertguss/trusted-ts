# `trusted-ts` `v1.0.0-rc.1` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) on the `feat/rc1-safety-proofs-redteam` branch (`v1.0.0-rc.1`, Engine Contract v9 / Box Contract v12).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, 1 thread/core, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.97.1 (8bab26f4f 2026-07-14)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v24.20.0`, pinned `node_modules/.bin/tsc` |
| **Formal Proof Solvers** | Z3 `4.16.0` (64-bit), Verus `0.2026.11.02.8bf68ee`, Lean `4.36.0`, Kani `0.68.0` / CBMC `6.11.0` (CaDiCaL `3.0.0`) |

Build the release binaries and install pinned TypeScript dependencies before running any command below:

```sh
npm ci
cargo build --release --locked
target/release/tts --version
target/release/tts-box status
```

---

## 2. 1,000-Actor Memory Density (`tts run`)

Workload: single OS thread (`target/release/tts run --cap=65536 --total=268435456 --names=2048`), spawning `1,000` live stateful TypeScript actors (`{ count: number }`) and executing `1,000` committed state-transition turns (`1` turn per actor), reading resident memory directly from `/proc/<pid>/status` (`VmRSS`).

| Metric | Measured Value | `v1.0.0-rc.1` Target |
| :--- | ---: | ---: |
| Baseline `tts run` process `VmRSS` (`0` actors) | `3,664 KiB` (`3.58 MiB`) | — |
| `VmRSS` after spawning `1,000` live actors | `8,240 KiB` (`8.05 MiB`) | — |
| `VmRSS` after `1,000` committed turns (`live: 1000`) | `8,444 KiB` (`8.25 MiB`) | `< 128,000 KiB` |
| **Total `VmRSS` per live actor** (`VmRSS / 1,000`) | **`8.44 KiB / actor`** | **`< 128 KiB / actor`** |
| **Marginal `VmRSS` per live actor** (`(VmRSS - baseline) / 1,000`) | **`4.78 KiB / actor`** | — |
| Total wall time to spawn `1,000` actors | `47.9 ms` (`47.9 µs / actor`) | — |
| Total wall time for `1,000` committed turns | `34.5 ms` (`34.5 µs / turn`) | — |

Reproducible regression gate:

```sh
cargo test --release --test v1_redteam_and_soak thousand_live_actors_rss_density_and_hostile_preemption_fairness -- --nocapture
```

---

## 3. Hostile-Neighbour Preemption Fairness (`tts run --fuel=2000`)

Workload: one honest stateful counter actor executing `500` sequential request/reply turns on the same OS thread alongside two concurrent hostile actors that never yield voluntarily:

1. `spin`: infinite tight arithmetic loop (`while (true) { acc = acc + 1; }`).
2. `churn`: infinite array-allocation churn (`while (true) { const junk = [...]; junk.push(...); }`) under `--cap=524288`.

| Metric (`500` honest turns under `--fuel=2000`) | Measured Latency | `v1.0.0-rc.1` Target |
| :--- | ---: | ---: |
| Minimum (`min`) | `0.029 ms` | — |
| Median (`p50`) | **`0.049 ms`** | — |
| `p95` | `0.077 ms` | — |
| **`p99`** | **`0.159 ms`** | **`<= 15.0 ms`** |
| Maximum (`max`) | `1.714 ms` | — |

---

## 4. `tts-box serve` HTTP/1.1 Keep-Alive & Streamable HTTP MCP Throughput

Workload: `target/release/tts-box serve --db=<state.sqlite>` with synchronous write-before-effect SQLite WAL persistence (`snapshotEvery: 25`) over a single persistent HTTP/1.1 `keep-alive` connection (`maxSockets: 1`):

- **Webhook listener (`mode: "http"`, `parse: "json"`)**: `500` sequential `POST /hook` requests authenticated with constant-time `hmac-sha256` (`X-Hub-Signature-256` verified and stripped at the host edge before actor delivery), committing state + WAL frame on every request.
- **Streamable HTTP MCP listener (`mode: "mcp"`, `2025-03-26`)**: `initialize` handshake issuing `Mcp-Session-Id` followed by `500` sequential `POST /mcp` JSON-RPC 2.0 `tools/call` invocations committing state + WAL frame on every call.

| Endpoint / Protocol (`--db` WAL enabled) | Requests | Throughput (`req/s`) | `p50` | `p95` | `p99` |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **HTTP/1.1 `keep-alive` HMAC-SHA256 JSON Webhook** | `500` | **`398 req/s`** | `2.371 ms` | `4.057 ms` | `6.636 ms` |
| **Streamable HTTP MCP (`2025-03-26`) `tools/call`** | `500` | **`559 req/s`** | `1.621 ms` | `2.745 ms` | `4.164 ms` |

---

## 5. SQLite WAL Compaction & Deterministic Offline Replay

Workload: SQLite WAL database accumulated across the `1,000` durable actor turns above (`500` webhook turns + `500` MCP turns, `snapshotEvery: 25` producing `40` snapshots and `1,000` turn frames), compacted offline via `tts-box wal compact` and verified via `tts-box replay`.

| Stage / Metric | Measured Value |
| :--- | ---: |
| Combined on-disk bytes before compaction (`.sqlite` + `-wal` + `-shm`) | `4,431,400 B` (`4.23 MiB`) |
| Pre-compaction `wal status` | `turns: 1000`, `snapshots: 40`, `latestSeq: 1000` |
| `tts-box wal compact <manifest> <db>` wall time | **`28.1 ms`** |
| Retained records after compaction | `retainedSnapshots: 1`, `retainedTurns: 0` (`compactedTurns: 1000`, `compactedSnapshots: 39`) |
| Combined on-disk bytes immediately after compaction | **`28,672 B` (`28.0 KiB`)** |
| **On-disk byte reduction** | **`99.4%` (`154.6x` smaller)** |
| Post-compaction `tts-box replay` state | `{"process":"svc","seq":1000,"state":{"events":500,"queries":500,"lastTag":"ev-500"}}` (exact match) |

Reproducible CLI commands (on `examples/webhook-relay` or any `--db` deployment):

```sh
target/release/tts-box wal status <state.sqlite>
target/release/tts-box wal compact <manifest.json> <state.sqlite>
target/release/tts-box replay <manifest.json> <state.sqlite>
```

---

## 6. `tts prove` Z3 `4.16.0` Verification Latencies

Workload: 5 consecutive runs per target of `target/release/tts prove <target>` (including `tsc` typechecking, bytecode + taint metadata compilation, Floyd-Hoare loop & inductive invariant VC generation, and Z3 `4.16.0` SMT solving).

| Target | Actors | Proved Obligations | Taint Violations | `min` | `median` (`p50`) | `max` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `corpus/verified_escrow.ts` | `1` | `3` | `0` | `1,075.3 ms` | **`1,081.4 ms`** | `1,155.7 ms` |
| `corpus/loop_invariant.ts` | `1` | `4` | `0` | `3,296.3 ms` | **`3,333.9 ms`** | `3,488.7 ms` |
| `examples/webhook-relay/manifest.json` | `1` | `4` | `0` | `3,013.6 ms` | **`3,025.8 ms`** | `3,264.6 ms` |
| `examples/ops-desk/manifest.json` | `2` | `6` | `0` | `6,632.3 ms` | **`13,307.8 ms`** | `20,123.0 ms` |

Reproducible proof & certificate commands:

```sh
target/release/tts prove --cert=/tmp/escrow-cert.md corpus/verified_escrow.ts
target/release/tts prove --cert=/tmp/loop-cert.md corpus/loop_invariant.ts
target/release/tts prove --cert=/tmp/ops-desk-cert.md examples/ops-desk/manifest.json
WEBHOOK_SECRET=dummy MCP_TOKEN=dummy NOTIFY_TOKEN=dummy \
  target/release/tts prove --cert=/tmp/relay-cert.md examples/webhook-relay/manifest.json
```

---

## 7. Formal Proof & Safety Audit Summary (`v1.0.0-rc.1`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Workspace `unsafe` Audit** | `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel`, `tts`, and `tests/` | **100% documented (`0` undocumented blocks)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` memory/layout invariants in `crates/tts-kernel` | **Verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety`, `Preemption`, and `Verify` (including Theorem 5 `cps_frame_isolation_sound`) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map` order & resize, `Array` push, and multi-chunk `Object` (`12` harnesses) | **`12 / 12` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, and `supervision` protocol state-space models | **`6 / 6` specs passing (`0` stale anchors)** |
