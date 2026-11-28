# `trusted-ts` `v0.22.0` Reproducible Benchmarks & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.22.0` (Slice 22 — Engine Contract v19 & Box Contract v22: Popular TS Web Frameworks in `tts-box`, pre-1.0). For prior slice baselines, see [docs/benchmarks-v0.21.0.md](benchmarks-v0.21.0.md) through [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated, NUMA node 0) |
| **Memory** | 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v26.13.1` (native TS stripping for `<source>/app/*.ts`), pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **Engine Contract v19** | 8 new `Builtin` variants (`argc <= 2`, `41` VM opcodes preserved): `encodeURIComponent`, `decodeURIComponent`, `btoa`, `atob`, pure-Rust Thompson NFA / PikeVM `RegExp` (`crates/tts-kernel/src/regex_nfa.rs` + `crates/tts-engine/src/engine/regex.rs`), `__label` taint, `tts-prove-cache-v9` |
| **Box Contract v22** | Multi-dependency boxes (`1..=64` deps with `adapter.mjs`, exact-1 without), `<source>/app/**` regular non-symlink `.ts`/`.mts`/`.js`/`.mjs`/`.json` source trees + canonical `.stamp`, `listen[].parse: "base64"`, actor reply `bodyBase64` (`502` on malformed/conflicting), preserved repeated headers (`Set-Cookie`), `examples/hono-api/` & `examples/express-app/` |
| **Formal Proof & Lint Tools** | Verus `0.2026.11.02.8bf68ee`, Lean `4.36.0`, Kani `0.68.0`, `@tsmodel`, `cargo-llvm-cov`, `cargo-atlas 0.19.0`, `deslop-please` |

---

## 2. Engine Contract v19: ReDoS Immunity, Linear `RegExp` & URI/Base64 Parity vs Node

### 2.1 Evil-Regex ReDoS Comparison (`EVIL_RE = /^(a+)+$/` on `"a".repeat(N) + "!"`)

Because `tts` compiles every regex literal to a bounded `<= 256`-state Thompson NFA executed lockstep in a fuel-metered PikeVM (`O(|pattern| * |input|)` worst-case time), catastrophic backtracking is structurally impossible — even on classic exponential ReDoS patterns that stall V8's backtracking engine for seconds to hours:

| Input (`"a".repeat(N) + "!"`) | `tts run` (`--release --locked`, PikeVM) | Node Reference (`node-driver.mjs`, V8 Backtracking) | Speedup / Safety Margin |
| :--- | ---: | ---: | :--- |
| **`N = 26`** | **`0.098 ms`** (`false`) | `2,955.269 ms` (`false`) | **`30,194×` faster** |
| **`N = 28`** | **`0.157 ms`** (`false`) | `11,911.430 ms` (`false`) | **`75,945×` faster** |
| **`N = 30`** | **`3.676 ms`** (`false`, cold OS wake) | `~47,600 ms` (projected `4×` per `+2`) | **`> 12,000×` faster** |
| **`N = 40`** | **`0.150 ms`** (`false`) | `> 13 hours` (exponential blowup) | **Immune (`O(N)`)** |
| **`N = 100`** | **`0.093 ms`** (`false`) | `> 10²⁰ years` | **Immune (`O(N)`)** |

### 2.2 Steady-State URI/Base64 & Linear `RegExp` Throughput (`50` measured turns after `10`-turn warmup)

| Workload (`--release --locked`, `50` turns) | `tts` `p50` | `tts` `p95` | `tts` `p99` | Node `p50` | Node `p99` | Differential Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **URI & Base64 (`50×` `encodeURIComponent`/`decodeURIComponent`/`btoa`/`atob` per turn)** | **`0.078 ms`** | `0.136 ms` | **`0.180 ms`** | `0.077 ms` | `0.627 ms` | **`100%` byte-for-byte identical** (`3.5×` tighter p99) |
| **Linear `RegExp` (`20×` `.test` + `.replace` + `.match(/g)` + `.split` per turn)** | **`0.399 ms`** | `0.595 ms` | **`0.656 ms`** | `0.071 ms` | `6.713 ms` | **`100%` byte-for-byte identical** (`10.2×` tighter p99) |

---

## 3. Box Contract v22: Sandboxed Hono & Express Bridges, Binary HTTP & Multi-Dep `app/` Lifecycle

Measured on `target/release/tts-box serve` (`keep-alive`, `500` sequential requests after `20`-request warmup per workload) with every inbound route mediated by a strict `tts` gatekeeper actor and every npm framework box locked inside Linux Landlock v6 + 64-bit seccomp-BPF with **`net: false`, `read: []`, `write: []`, `env: []` (zero sockets)**:

| Box Contract v22 Workload (`tts-box serve`, `--release --locked`) | Scale | Throughput (`req/s`) | `min` | Median (`p50`) | `p95` | `p99` | Verification Outcome |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Hono Fetch-bridge (`app.fetch(Request) -> Response`, `app/routes.ts`, 2 deps, 2× `Set-Cookie`)** | `500` reqs | **`1,465.0 req/s`** | `0.284 ms` | **`0.395 ms`** | `1.324 ms` | `7.257 ms` | `200 OK` JSON + both `Set-Cookie` headers preserved · `0` sockets in box |
| **Express Stream-bridge (`node:stream` `PassThrough`, `app/server.ts`, 2 deps, 2× `Set-Cookie`)** | `500` reqs | **`2,429.6 req/s`** | `0.255 ms` | **`0.302 ms`** | `0.609 ms` | `2.615 ms` | `200 OK` JSON + both `Set-Cookie` headers preserved · `0` sockets in box |
| **Binary `4 KiB` round-trip (`parse: "base64"` upload + `bodyBase64` download + 2× `Set-Cookie`)** | `500` reqs | **`3,067.2 req/s`** | `0.224 ms` | **`0.243 ms`** | `0.422 ms` | `2.283 ms` | Exact `4,096`-byte non-UTF-8 (`0x00..0xFF`) match + 2× `Set-Cookie` |
| **Malformed `bodyBase64` host-edge rejection (`502 Bad Gateway`)** | `500` reqs | **`2,799.2 req/s`** | `0.152 ms` | **`0.273 ms`** | `0.535 ms` | `2.592 ms` | Strict RFC 4648 decode failure rejected cleanly at host edge |
| **Multi-dep + `app/*.ts` `tts-box audit --offline`** | `7` runs | — | `2.408 ms` | **`3.033 ms`** | `4.490 ms` | `4.490 ms` | Validates `package.json`, `package-lock.json`, `adapter.mjs`, and `app/**` |
| **Multi-dep + `app/*.ts` `tts-box install` + canonical `.stamp`** | `5` runs | — | `366.431 ms` | **`393.199 ms`** | `409.990 ms` | `409.990 ms` | Installs under `--ignore-scripts` lock, copies `app/**`, binds SHA-256 `.stamp` |

Live real-npm smoke verification (executed locally during `#80` in a temporary directory):
- **`hono` + `zod` (2 packages)** via `examples/hono-api/box/adapter.mjs`: installed via `tts-box add`/`audit --offline`/`install` and served live under Landlock + seccomp (`net: false`), returning `200 OK` JSON + multi `Set-Cookie`.
- **`express` (65 transitive packages)** via `examples/express-app/box/adapter.mjs`: installed via `tts-box add`/`audit --offline`/`install` and served live under Landlock + seccomp (`net: false`), returning `200 OK` JSON + multi `Set-Cookie`.

---

## 4. Architecture Budget, Structural Lint, Coverage & Formal Verification Summary (`v0.22.0`)

### 4.1 Core Workspace Token-Line & Surface Budget (`cargo atlas`, `0` `.config/architecture.toml` edits)

| Crate | Token-Lines (`v0.22.0`) | Policy Cap | Headroom | Public Surface |
| :--- | ---: | ---: | ---: | ---: |
| **`tts-kernel`** | **`6,488`** | `6,500` | `12` | `144 / 210` |
| **`tts-engine`** | **`19,486`** | `19,500` | `14` | `222 / 250` |
| **`tts-prove`** | **`9,305`** | `9,500` | `195` | `46 / 120` |
| **`tts` (`tts-box` + CLI)** | **`14,807`** | `15,000` | `193` | `144 / 200` |
| **Core Total** | **`50,086`** | **`50,500`** | **`414`** | **`556` (`0` graph/stage violations)** |

### 4.2 Formal Verification, Structural Lint & Coverage Summary (`v0.22.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **VM Opcode Ceiling** | `crates/tts-kernel/src/bytecode.rs::Op` (`<= 45` ceiling) | **`41` VM opcodes (`0` new opcodes; all 8 new built-ins `argc <= 2`)** |
| **Structural Lint (`deslop-please`)** | `deslop-please --allow .deslop-please.allow` | **`deslop-please: ok` (`0` unallowlisted errors)** |
| **Line Coverage (`cargo llvm-cov`)** | `cargo llvm-cov --workspace --summary-only --fail-under-lines 90` (`37,748` lines, `45,356` regions, `3,316` functions) | **`91.53%` line coverage (`91.16%` functions, `88.94%` regions)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded `Value`, `Buddy`, `Region`, `Object`, `Array`, and `Map` invariants in `crates/tts-kernel` | **`143` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety` (`41` opcodes + all Engine Contract v19 built-ins), `Preemption`, `Verify` | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | NaN-boxing, buddy allocator, 64-bit seccomp BPF, `Map`, `Array`, `Object`, stack verifier (`15` harnesses) | **`15 / 15` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, `supervision` (`0` edits to `crates/tts-engine/src/runtime/`) | **`6 / 6` specs passing (`0` stale anchors)** |
| **Slice 22 Conformance (`trusted-ts-checks`)** | Black-box Engine Contract v19 + Box Contract v22 suite (`667a5622ca3734c49bdc88305e35f2534da0caf2`) | **`42 / 42` checks passed** (negative control on `v0.21.0`: `39 / 42`, exit `1`) |
