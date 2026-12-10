# Changelog

All notable changes to `trusted-ts` (`tts`, `tts-box`, `tts-prove`, `tts-engine`, and `tts-kernel`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). `trusted-ts` is currently in pre-1.0 development (`0.x`), where contracts evolve cleanly under bumped Engine Contract and Box Contract version numbers.

## [0.27.0] - 2026-12-10

**Phase 0–4 Platform Release — Embeddable VM & `@trusted-ts/vm`, Verified Code Mode, Zero-Glue `bridge.json` / `tts-box cage`, Vericoding LSP, Ed25519 Boot Attestation, Cross-Platform Sandboxing, Framed Box IPC & Async WAL Compaction (Engine Contract v25 / Box Contract v32, Pre-1.0)**

`41` VM opcodes preserved (`<= 45` ceiling), `2` core shipped binaries (`tts` + `tts-box`) plus companion `@trusted-ts/vm` Node.js N-API SDK, `0` new external Cargo runtime dependencies added in Phase 4.5.

### Added

- **Embeddable VM, `tts eval`, and `@trusted-ts/vm` (`PR 4.1`, `#129`)**:
  - Added `Meter::peak` peak-byte accounting in `tts-kernel` (with Verus proof, `149` verified), the embeddable `tts-vm` library crate (`Vm`, `CompiledEval`, `Session`, `EvalOptions`, `TaintPolicy`), `tts eval` (`--input`, `--prelude`, `--fuel`, `--cap`, `--allow-reply-labels`), and the zero-dependency Node.js N-API SDK in `packages/vm/` (`evalTs` and cooperative async `runCodeMode`).
  - Blocked `__label` secret exfiltration statically before instruction `0` (`fuelUsed: 0`, `peakBytes: 0`), enforced exact fuel/memory/alloc/depth/input/typecheck bounds, and codified snapshot `__tts_map`/`__tts_set` property refusal (Engine Contract v25 §4.2, §10.4).
- **Verified Code Mode (`PR 4.2`, `#130`)**:
  - Added `tts-box codemode` (stdio NDJSON), HTTP `listen[].mode: "codemode"`, and MCP `execute_code` tool exposure with auto-synthesized `Caps` preambles (`crates/tts-dx/src/codemode.rs`).
  - Added host-edge secret injection, pre-execution `__label` taint refusal (`fuelUsed === 0`), transactional `Caps.kv` overlay rollback on failure (`rolledBack: true`), and hash-chained `kind = "codemode"` WAL audit records verified by `tts-box wal verify` (Box Contract v32 §7.4).
- **Zero-Glue `bridge.json` Bridges & `tts-box cage` (`PR 4.3`, `#131`)**:
  - Added built-in `bridge.json` / `bridge.mjs` Fetch and Node-HTTP bridges (`handleHttp`, `streamHttp`) with zero hand-written `adapter.mjs` boilerplate, canonical bridge stamp binding, and `tts-box dev` fast-sync support.
  - Added `tts-box cage <app-dir>` to scaffold zero-glue sandboxed wrappers for Fetch/Hono, Express, Fastify, and built Next.js apps without mutating source repositories, and updated `tts-box init --template=hono|express` to emit `bridge.json` (Box Contract v32 §3.11).
- **Vericoding Loop (`--emit-test`, `@invariant` Hints, `tts lsp`) & Cryptographic Boot Attestation (`PR 4.4`, `#132`)**:
  - Added `tts prove --emit-test=<dir>` to generate reproducible failing `tts test` counterexample suites, Houdini candidate `/** @invariant ... */` synthesis hints (`candidateInvariants`), and the zero-dependency `tts lsp` server (`crates/tts-lsp`) with fast in-memory diagnostics, background Z3 proving, `textDocument/hover`, and `@invariant` Quick Fix `textDocument/codeAction` (Engine Contract v25 §10.2, §10.5).
  - Added `tts-box attest --keygen`, Ed25519-signed `tts-proof-attestation-v1` generation (`tts-box attest <manifest> --out=<file>`), and fail-closed startup/SIGHUP enforcement (`--require-attest=<file>`, `TTS_ATTEST_PUBKEY` / `TTS_ATTEST_PREV_PUBKEY`) verifying manifest, transitive modules, Z3/taint proofs, and OSV-audited box stamps (Box Contract v32 §3.12).
- **Platform Consolidation, Native Typechecker, Cross-Platform Sandboxing, Framed IPC & Async WAL Compaction (Phases 0–3)**:
  - Consolidated to 2 binaries (`tts` + `tts-box`) with in-process `tts-engine` and core `tts-wal` (`sync`, `shadow`, `bisect`, `repro`, loopback `studio`, hash-chained WAL, `migrate`, `prevInvariant`, `tsmodel` `7/7` specs).
  - Added in-process strict TypeScript typechecking (`tts check` without external `tsc`), SHA-256-verified Z3 toolchain packaging (`scripts/install.sh`), Linux Landlock ABI 1+ / container resource portability, macOS `macos-seatbelt` local sandboxing with physical-footprint watchdog, 20-byte `TTSF` framed box IPC request isolation, dedicated background WAL group-commit writer with commit-acknowledgment fencing, incremental KV quota accounting, and timer-safe online WAL compaction (`wal_timers` + `cps_state_json`).
- **Packaging, CI Matrix, Rigor Upgrades & Documentation Calibration (`PR 4.5`, `#133`)**:
  - Upgraded `scripts/rigor/fuzz-parsers.mjs` to 9 parser/protocol targets (`--scale`, `--count`, `--seed`, `--jobs`) adding `tts eval`, `/codemode` + `codemode` stdio, `tts lsp`, `proof.att.json` verifier, and framed box IPC fuzzing.
  - Upgraded `scripts/rigor/soak-endurance.mjs` with `--seed`, `--require-attest` + `SIGHUP` TLS rotation, zero-glue `bridge.json` Hono box, mixed `/codemode` workload, 1-hour `Caps.timer` compaction/SIGKILL persistence checks, and strict `wal verify --json` + bounded RSS/WAL slope assertions.
  - Added companion `@trusted-ts/vm` N-API tarball packaging (`trusted-ts-vm-${TAG}-${TARGET}.tar.gz`) in `scripts/package-release.sh` and `.github/workflows/release.yml`, expanded Linux & macOS CI contract and N-API test coverage in `.github/workflows/ci.yml`, and calibrated all active documentation to `v0.27.0`.

### Fixed

- **Pipelined async-answer mailbox deadlock & Gate B rigor scale limits (`#134`)**:
  - Fixed a real `tts-engine` mailbox deadlock uncovered by Gate B `10×` `fuzz-vm-diff` (`crates/tts-engine/src/runtime/{mailbox.rs,sched.rs,server.rs}`) where pipelined async answers queued before a caller suspended (or under `--fuel=13` preemption) could land behind regular triggers and deadlock permanently. Replaced the dual-queue heuristic with an arrival-ordered `VecDeque<Message>` tagged unconditionally with `is_answer` and bounded answer/trigger accounting, verified with regression tests (`tests/phase1_async_serialization.rs`).
  - Added `800`-case framed-IPC epochs in `scripts/rigor/fuzz-parsers.mjs`, async-serialization-aware `inFlight` tracking in `scripts/rigor/fuzz-vm-diff.mjs`, and multi-hour `maxRestarts` / chaos cadence scaling in `scripts/rigor/soak-endurance.mjs`.

### Verification

- **Gate B `10×` fuzz & deterministic simulation (`b8f66d0`, dedicated 8-vCPU VM)**: `40,000` hostile parser inputs across 9 targets (`0` panics), `5,000` VM-diff actors / `36,538` turns (`0` mismatches), `10,000` taint actors (`0` bypasses), `3,000` Z3 invariant actors (`0` bypasses), and `60,000` simulation seeds (`vm=20,000`, `host=5,000`, `native=7×5,000` / `1,998,589` turns, `0` violations).
- **Gate B solo 2-hour `c=64` chaos soak (`b8f66d0`)**: `1,506,455` OK HTTPS requests (`209` avg RPS), `37,681` 128 KiB SHA-256 uploads (`4.60 GiB`), `3,212` SSE streams + `3,196` RSTs, `17,419` `/codemode` ops (`5,807` ok / `5,806` taint `fuelUsed === 0` / `5,806` KV rollbacks), `107` chaos events (`16` `SIGKILL`s, `39` `SIGHUP` TLS rotations under `--require-attest`, `29` box crashes, `23` online WAL backups), `hostFds: 84 → 84`, `hostRss: 17.3 → 23.2 MiB`, `wal: 15.4 MiB` with `wal_timers` + `cps_state_json` preserved, `chain: "verified"`, and `0` unexpected errors.
- **Headline latencies & formal proofs (`b8f66d0`)**: `@trusted-ts/vm` `evalTs` `p50 = 0.048 ms` warm (`10/10` `__label` exfiltration vectors blocked at `fuelUsed === 0`), `runCodeMode` `p50 = 0.109 ms`, `tts lsp` `didChange` `p50 = 0.14 ms`; Verus `149` verified (`0` errors), Lean 4 `0 sorryAx`, Kani `20/20`, `@tsmodel` `7/7` (`471,988` states), `>= 90%` line coverage, Linux + macOS `5/5` CI green. See [docs/benchmarks-and-verification.md](docs/benchmarks-and-verification.md).

## [0.26.0] - 2026-11-30

**Pre-1.0 Distribution, Real-World Ecosystem Compatibility & 4-Pillar Rigor Campaign (Engine Contract v20 / Box Contract v24)**

Engine Contract v20 (`contract/contract.md`) is unchanged (`41` VM opcodes, `0` new `Builtin` variants, `0` new Cargo runtime dependencies). Box Contract v24 (`contract/boxes.md`) remains the active box contract; its text now documents the expanded sandbox, asset, memory-observability, and `limits.maxLine` behavior delivered by the ecosystem waves below. `trusted-ts` remains explicitly pre-1.0 while real-world framework and ecosystem validation continues.

### Added

- **Distribution, onboarding & pre-1.0 audit baseline (`#91`, `#92`, `#93`, `#94`)**:
  - Added [docs/stability.md](docs/stability.md) (draft `v1.0` stability policy), [docs/getting-started.md](docs/getting-started.md), and refreshed [README.md](README.md) (`#91`).
  - Added reproducible release packaging ([scripts/package-release.sh](scripts/package-release.sh)), SHA-256-verifying POSIX installation ([scripts/install.sh](scripts/install.sh)), Homebrew formula template ([packaging/homebrew/trusted-ts.rb](packaging/homebrew/trusted-ts.rb)), and SLSA-attested release workflow (`.github/workflows/release.yml`) (`#92`).
  - Published the pre-1.0 full-surface security audit ([docs/security-audit-v1.0.md](docs/security-audit-v1.0.md)) with fresh Kani `18/18` verification (`#93`).
  - Kept the release line explicitly pre-1.0 (`0.x`) until real-world framework and ecosystem testing completes (`#94`).
- **Real-world framework & ecosystem compatibility gauntlet (`#95`, `#96`, `#97`, `#98`, `#99`)**:
  - Added [docs/ecosystem-compatibility.md](docs/ecosystem-compatibility.md), documenting verified meta-frameworks, SSR engines, web frameworks, databases, auth/payments/cloud libraries, production topologies, intentional confinement boundaries, and reproduction commands for the seven live gauntlet waves.
  - Exercised real Next.js, Astro, SvelteKit, TanStack, React Router/Remix, Vue, Nuxt/Nitro, Hono, Express, Fastify, Koa, NestJS, GraphQL, tRPC, MCP SDK, database, queue, auth, payment, cloud, and observability stacks inside Landlock/seccomp boxes.
- **4-Pillar Rigor & Benchmark Campaign (`#102`, `#103`, `#104`)**:
  - Added deterministic differential/prover-soundness/parser fuzzers, a 6,000-seed parallel simulation campaign, a sustained multi-tier endurance chaos soak, and a reproducible 5-category benchmark suite under `scripts/rigor/` and `scripts/bench/`.
  - Published [docs/benchmarks-and-verification.md](docs/benchmarks-and-verification.md) with hardware, methodology, workload topology, reproduction commands, and complete measurements.

### Fixed

- **Waves 1–5 ecosystem compatibility fixes (`#95`, `#96`, `#97`, `#98`, `#99`)**:
  - Enabled SQLite POSIX advisory locks (`fcntl`) inside seccomp boxes, raised `limits.maxLine` to a 1 MiB `tts-box` default with automatically scaled `--alloc`/`--cap`, and expanded `box/app/**` to 256 files / 16 MiB with static and pre-compressed `.br`/`.gz` assets.
  - Forwarded `VirtualSocket` drain behavior, added the default `Host` header, preserved compressed upstream responses, allowed `/proc/self/stat` for `process.memoryUsage()`, and fixed integer invariant proving.
- **Wave 6 load/chaos fix (`#100`)**: Pruned dead CPS frame captures so concurrent large uploads cannot retain dead workflow state and trigger host memory exhaustion.
- **Wave 7 crossing-taint soundness fixes (`#101`)**: Closed four static crossing-taint erasure bypasses across loops, `switch` fallthrough, labeled `break`/`continue`, and `try`/`catch`/`finally` strong updates.
- **TLS large-request hang (`#103`)**: Fixed HTTPS request bodies larger than rustls's 64 KiB plaintext buffer hanging as false TCP EOFs by draining plaintext between encrypted packet reads.
- **Online WAL compaction memory amplification (`#103`)**: Made online compaction and WAL status metadata-only rather than loading every turn payload into host memory, reducing measured live-soak host RSS by `7.7×`.
- **`limits.maxLine` schema parity (`#103`)**: Aligned `tts-engine` `tts sim` / `tts prove` manifest validation and runtime line sizing with `tts-box`'s 1 MiB default and explicit `limits.maxLine` schema.
- **P1 WAL snapshot starvation under uninterrupted async concurrency (`#104`)**: Added bounded online-compaction quiescence (`clamp(deadline / 4, 50ms, 250ms)`) so continuously overlapping async actors briefly stop receiving new inbound work, drain in-flight workflows at full speed, take contract-valid zero-open-frame snapshots, prune superseded WAL turns, and flush deferred inbound events without starving callers. Also protected the active pending-workflow watermark snapshot during offline `wal compact --keep-snapshots=1`.

### Verification

- 4 fuzzers executed **4,600** adversarial inputs with **0** soundness bypasses, **0** VM/Node/preemption divergences, and **0** Rust panics.
- High-seed deterministic simulation executed **6,000** seeds with **0** failures.
- 30-minute dedicated-VM endurance soak (**15** uninterrupted steady minutes + **15** chaos minutes) completed **1,120,583** HTTPS requests with **0** unexpected errors, flat **6.23 MiB** WAL usage (**40× smaller**), and flat **11.75 MiB** host RSS.
- Reproducible benchmark suite covers actor density, VM-vs-Node throughput, HTTP edge/sandbox tiers, durable WAL scaling, and Z3 prover cache scaling in [docs/benchmarks-and-verification.md](docs/benchmarks-and-verification.md).

## [0.25.0] - 2026-11-28

**Slice 25 — Box Contract v24: `init` Framework Templates (`hono`/`express`), `tts-box dev` Watch Supervisor & HTTP SSE Streaming (`sse` + `streamBox`) (Pre-1.0)**

Engine Contract v20 (`contract/contract.md`) is unchanged (`41` VM opcodes, `0` new `Builtin` variants, `0` new Cargo dependencies, `0` `.config/architecture.toml` cap edits, `0` `.deslop-please.allow` additions, `0` `.rs` edits in `crates/`).

### Added

- **`tts-box init --template=hono|express` & `tts-box dev` checked watch-reload supervisor (`#89`)**:
  - Extended `tts-box init <dir> [--template=basic|webhook|mcp|hono|express]` (`src/bin/tts-box/cli/init.rs` + `cli/templates/`) with verified 6-file `hono` and `express` project scaffolds (`policy.ts`, `policy.test.ts`, `manifest.json`, `box/adapter.mjs`, `box/app/{routes,server}.ts`, `README.md`) embedded directly from `examples/hono-api/` and `examples/express-app/` while preserving byte-identical 4-file output for `basic`, `webhook`, and `mcp`.
  - Added `tts-box dev [--db=<file>] [--log-format=plain|json] [--box-src=<name>=<dir>]... <manifest>` (`src/bin/tts-box/cli/dev.rs`): validates all manifest actors via `tts check` before initial start and every edit reload (keeping the previous live server running on syntax/type errors), preserves `--db` SQLite WAL state across reloads, supports Linux fast-sync of box `adapter.mjs` / `app/**` edits via `audit --offline` + atomic staging + `.stamp` recomputation without re-running `npm ci` (falling back to full `tts-box install` on `package-lock.json` changes), and cleanly shuts down its child on `SIGINT`/`SIGTERM`.
- **HTTP Server-Sent Events (`text/event-stream`) streaming & 28-family `/metrics` (`#88`)**:
  - Added declarative actor SSE replies (`{ status, headers?, sse: [{ event?, id?, retry?, data }] }`) and live sandboxed box streaming relay (`{ status, headers?, streamBox: { box, fn, args } }`) across `src/bin/tts-box/{listen/sse.rs, listen/mod.rs, entry.mjs, host/}`, enforcing WHATWG `text/event-stream` chunked framing, `: keep-alive` comments, `HEAD` header-only semantics, CORS & `X-Request-Id` propagation, strict mutual-exclusion and CR/LF validation (`502` on malformed replies or unauthorized boxes), early client-disconnect abort without crashing the box or host, mid-stream box error/crash cleanup, and bounded event/byte/duration limits.
  - Extended `entry.mjs` to stream both `async function*` generators and Web `Response(ReadableStream, { headers: { "content-type": "text/event-stream" } })` over bounded NDJSON `stream`/`chunk`/`end` frames inside Landlock + seccomp `net: false` boxes.
  - Expanded read-only `GET /metrics` from `26` to **`28`** typed Prometheus metric families (`tts_box_sse_streams_active` gauge, `tts_box_sse_events_total` counter).
- **Reproducible `v0.25.0` benchmarks, verbatim Box Contract v24 sync & CI gates**: Synced `contract/boxes.md` verbatim with `trusted-ts-checks` (`82386d3c3b2f35e5c8217c314ec7845a5db53097`, **`48/48`** `slices/25/conformance.mjs`), published `docs/benchmarks-v0.25.0.md`, and wired `slice25_init_and_dev` and `slice25_sse_streaming` into `.github/workflows/ci.yml` (`49,002 / 50,500` core token-lines, `1,498` headroom, `tts <= 15,000`, `91.83%` line coverage, `deslop-please: ok`, Verus `143`, Lean 4 `0 sorryAx`, Kani `18/18`, `@tsmodel` `6/6`).

## [0.24.0] - 2026-11-28

**Slice 24 — Engine Contract v20 & Box Contract v23: Durable `Caps.kv` WAL Stores & Edge-Isolated `Caps.crypto` (Pre-1.0)**

`41` VM opcodes preserved (`0` new opcodes, `0` new `Builtin` variants, `0` new Cargo dependencies, `0` `.config/architecture.toml` cap edits, `0` `crates/tts-engine/src/runtime/` edits).

### Added

- **Engine Contract v20 `Caps.kv` & `Caps.crypto` capabilities, `__label` crossing taint, `tts sim`, and `tts prove` v10 (`#85`)**:
  - Extended `crates/tts-engine/src/compiler/{check/cps_caps.rs, emit/cps.rs}` with `CapOp::Kv` (`store`, `op`, `key`, `value`, `prefix`, `limit`; required string `store` & `op`) and `CapOp::Crypto` (`op`, `data`, `a`, `b`, `key`, `signature`, `encoding`; required string `op`), lowering to `{ kv: { ...req, tag } }` / `{ crypto: { ...req, tag } }` and accepting `from: "kv"` / `from: "crypto"` answer envelopes with byte-for-byte `contract/node-driver.mjs` parity and compile-time exit-2 refusals on unknown or missing fields.
  - Added `CrossingEffect::HostKv` and `CrossingEffect::HostCrypto` across `meta_taint.rs` and `tts-prove/src/taint.rs`, enforcing manifest `kv[].allowLabels` (`kv:<store|*>`) and `crypto[].allowLabels` (`crypto:<key|*>`) non-interference.
  - Extended `crates/tts-engine/src/sim/{manifest_spec,runner,synth}.rs` to validate `kv[]`, `crypto[]`, and per-process/pool allowlists and drive `kv`/`crypto` continuation envelopes in `tts sim`; deduplicated `tts-prove/src/cert.rs` onto `tts_kernel::crypto::sha256_hex`, added `KV` and `Crypto` columns to Proof & Capability Certificates, and bumped proof cache format to `tts-prove-cache-v10`.
- **Box Contract v23 durable SQLite `wal_kv` stores, edge-isolated `Caps.crypto` HMAC rotation, secret scrubbing & 26-family `/metrics` (`#86`)**:
  - Added top-level `kv[]` (`0..=64` stores with `name`, `maxKeys` `1..=1_000_000` default `10_000`, `maxValueBytes` `1..=1_048_576` default `65_536`, `maxTotalBytes` `1..=1_073_741_824` default `16_777_216`, optional `allowLabels`) and `crypto[]` (`0..=64` HMAC-SHA256 grants with `name`, `alg: "hmac-sha256"`, `env`, optional distinct `prevEnv`, optional `allowLabels`) plus per-process and per-pool `kv: [...]` & `crypto: [...]` allowlists across `src/bin/tts-box/{config,router,cli/doctor}.rs`.
  - Implemented durable SQLite `wal_kv` (`CREATE TABLE IF NOT EXISTS wal_kv (store TEXT NOT NULL, k TEXT NOT NULL, v TEXT NOT NULL, PRIMARY KEY (store, k))`) with atomic quota enforcement (`get`/`put`/`delete`/`list`, UTF-8 byte accounting, lexicographic `prefix` scanning, exact errors `denied`/`key_too_long`/`value_too_large`/`quota_exceeded`/`bad_request`), matching in-memory `BTreeMap` fallback when `--db` is omitted, pending-workflow recovery, and `wal backup`/`compact`/`verify`/`replay` compatibility (`src/bin/tts-box/{wal.rs, host/kv_crypto.rs, cli/wal_verify.rs}`).
  - Implemented host-edge `sha256`, `ctEqual`, `hmacSign`, and constant-time non-short-circuiting dual-secret (`env` + `prevEnv`, `hex`/`base64`) `hmacVerify` over `tts_kernel::crypto` (`src/bin/tts-box/host/kv_crypto.rs`), scrubbing all `crypto[].env` and `crypto[].prevEnv` variables from both `tts run` and box child environments and redacting secrets from `Debug`, `doctor`, and `--log-format=json` logs.
  - Expanded read-only `GET /metrics` from `23` to **`26`** typed Prometheus metric families (`tts_box_kv_ops_total` counter, `tts_box_kv_bytes` gauge, `tts_box_crypto_ops_total` counter).
- **Reproducible `v0.24.0` benchmarks, verbatim contract sync & CI gates**: Synced `contract/{contract.md, boxes.md, fits.mjs, node-driver.mjs}` verbatim with `trusted-ts-checks` (`29ecdde9318a3db5d6c146a87da62e2f3add2924`, **`45/45`** `slices/24/conformance.mjs`), published `docs/benchmarks-v0.24.0.md`, and wired `slice24_engine_v20` and `slice24_box_v23_kv_crypto` into `.github/workflows/ci.yml` (`48,690 / 50,500` core token-lines, `1,810` headroom, `91.91%` line coverage, `deslop-please: ok`, Verus `143`, Lean 4 `0 sorryAx`, Kani `18/18`, `@tsmodel` `6/6`).

## [0.23.0] - 2026-11-28

**Slice 23 — Architecture Slimming, `tts-kernel::crypto`, Kani `18/18` & `v0.22.0` Differential/Red-Team Hardening (Pre-1.0)**

Engine Contract v19 (`contract/contract.md`) and Box Contract v22 (`contract/boxes.md`) are preserved unchanged (`41` VM opcodes, `0` new Cargo dependencies, `0` `.config/architecture.toml` cap edits, `0` `crates/tts-engine/src/runtime/` edits).

### Added

- **Shared zero-dependency `tts_kernel::crypto` module (`crates/tts-kernel/src/crypto.rs`, `#83`)**: Lifted pure-Rust `sha256_pair`, `sha256_hex`, `hmac_sha256`, `ct_eq`, `encode_base64`, `decode_base64_strict`, `decode_hex_32`, and `decode_base64_32` (`#[cfg(not(verus_keep_ghost))]`) out of `src/bin/tts-box/{listen/auth.rs, pkg/install.rs}` into `tts-kernel`, establishing a single verified source of truth shared by `tts-box` and future Engine Contract v20 / Box Contract v23 crypto capabilities.
- **Kani formal verification expanded from `15/15` to `18/18` harnesses (`crates/tts-kernel/src/kani_proofs.rs`, `#83`)**:
  - `kani_regex_nfa_compile_bounded_and_valid`: proves panic-freedom, `<= 256` NFA states, `<= 9` captures, and in-bounds `Jump`/`Split`/`Class` targets over symbolic UTF-16 regex patterns and flags.
  - `kani_crypto_sha256_hmac_ct_eq_properties`: proves `ct_eq` soundness, SHA-256 block-boundary split invariance, and RFC 2104 long-key (`> 64` bytes) HMAC key-hashing equivalence.
  - `kani_base64_strict_roundtrip`: proves strict RFC 4648 encode/decode round-trip and canonical trailing-bit rejection.
- **Differential & adversarial red-team hardening suite (`tests/slice23_v022_fuzz_and_redteam.rs`)**:
  - Seeded differential `RegExp` (`.test`/`.match`/`.replace`/`.split` across `i`/`g`/`m`/`s`, captures, replacements) and `encodeURIComponent`/`decodeURIComponent`/`btoa`/`atob` fuzzer comparing `tts run` byte-for-byte against `contract/node-driver.mjs`.
  - Linear-time ReDoS fuel-boundedness property tests across 5 exponential backtracking patterns up to `N = 120`.
  - Adversarial binary HTTP wire fuzzing (`parse: "base64"`, `bodyBase64` non-UTF-8 round-trips `0x00..=0xFF`, non-canonical trailing bits, `body`+`bodyBase64` conflict `502`, CRLF `Set-Cookie` header-injection `502`, pre-decode `maxBodyBytes` `413`).
  - Adversarial `<source>/app/**` security suite (nested symlink escapes, `.env`/`.git` dotfiles, `node_modules`, disallowed extensions, empty `app/`, `app/` without `adapter.mjs`, depth `9`, `65` files, `> 4 MiB`, and post-install `.stamp` tamper detection).
  - NIST FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, RFC 4648 Base64, and `ct_eq` vector/property verification.

### Changed

- **Workspace-wide behavior-preserving architecture slimming (`50,086 → 47,731 / 50,500` core token-lines, `-2,355` reclaimed, `2,769` headroom, `#82`, `#83`)**: Reclaimed `-902` token-lines in `tts-engine` (`19,486 → 18,584 / 19,500`), `-466` in `tts-prove` (`9,305 → 8,839 / 9,500`), and `-987` net across `tts-kernel` + `tts` (`tts-box`) even after adding `crypto.rs` and 3 new Kani harnesses — raising workspace line coverage from `91.53%` to **`91.98%`** while preserving `deslop-please: ok`, `0` `cargo atlas` violations, Verus `143`, Lean 4 `0 sorryAx`, and `@tsmodel` `6/6`.
- **Documentation & CI alignment**: Fixed stale `tts-prove-cache-v8` and pre-refactor module path references across `CLAUDE.md`, `README.md`, `docs/security-model.md`, and `docs/hands-on-testing.md`, wired `slice23_v022_fuzz_and_redteam` into `.github/workflows/ci.yml`, and published `docs/benchmarks-v0.23.0.md`.

## [0.22.0] - 2026-11-28

**Slice 22 — Engine Contract v19 & Box Contract v22: Popular TS Web Frameworks in `tts-box` (Pre-1.0)**

### Added

- **Engine Contract v19 web encoding built-ins & linear-time, ReDoS-proof `RegExp` (`41` VM opcodes preserved, `0` new Cargo dependencies, `#79`)**:
  - Added 8 `Builtin` variants in `crates/tts-kernel/src/bytecode.rs` (all `argc <= 2`, preserving `41` VM opcodes and Lean 4 `StackSafety.lean` `0 sorryAx`): `EncodeUriComponent`, `DecodeUriComponent`, `Btoa`, `Atob`, `RegexTest`, `RegexMatch`, `RegexReplace`, and `RegexSplit`.
  - Implemented exact ECMA-262 UTF-16 `encodeURIComponent(s)` / `decodeURIComponent(s)` and WHATWG Latin-1 `btoa(s)` / `atob(s)` (`crates/tts-engine/src/engine/builtins_s22.rs`) with byte-for-byte Node 24 parity and catchable `End::Error` on lone surrogates, malformed `%` / UTF-8 sequences, code units `> 0x00FF`, and invalid Base64.
  - Implemented a shared pure-Rust Thompson NFA compiler/validator (`crates/tts-kernel/src/regex_nfa.rs`) and fuel-metered PikeVM matcher (`crates/tts-engine/src/engine/regex.rs`) supporting `/pattern/flags` literals, top-level/imported `export const RE = /.../flags;` and local `const` regex folding, flags `i`/`g`/`m`/`s` (`g` refused on `.test()` at compile time), up to `9` capture groups, `.test()`, `.match()`, `.replace()` (`$$`, `$&`, `` $` ``, `$'`, `$1`–`$9`, `$01`–`$09`), and `.split()`, refusing lookarounds, backreferences, named captures, octal escapes, `\p{...}`, `new RegExp(...)`, escaping regex values, `> 256` UTF-16 code units, and `> 256` NFA states loudly at compile time while guaranteeing `O(|pattern| * |input|)` ReDoS immunity (`/^(a+)+$/.test("a".repeat(100) + "!")` in **`0.093 ms`** vs `11,911 ms` on 28 `'a'`s in Node 24 V8).
  - Wired `__label` crossing taint propagation (`crates/tts-engine/src/compiler/check/meta_taint.rs`), concrete folding + sound symbolic Z3 modeling (`crates/tts-prove/src/builtins/s22.rs`, including anchored regex well-formedness & Latin-1 guard propagation), and proof cache bump to `tts-prove-cache-v9`.
- **Box Contract v22 multi-dependency boxes (`1..=64`), local `<source>/app/**` TypeScript/ESM source trees & binary HTTP fidelity (`#80`)**:
  - Extended `src/bin/tts-box/pkg/{lockfile,install,add,audit}.rs`: kept exact-1 dependency when `adapter.mjs` is absent (100% v21 backward compatibility) while supporting `1..=64` lockfile-pinned dependencies when `adapter.mjs` is present (`tts-box add <source> <spec1> [<spec2> ...] [--before=...] [--adapter=...]`, refusing `>= 2` specs without `--adapter`/existing `adapter.mjs`), plus optional `<source>/app/**` regular non-symlink `.ts`/`.mts`/`.js`/`.mjs`/`.json` trees (`1..=64` files, max depth `8`, max `4 MiB`, refusing symlinks, dot-entries, `node_modules`, and `app/` without `adapter.mjs`) copied during `tts-box install`, validated during `tts-box audit`, and bound into canonical `.stamp` digests.
  - Extended `listen[].parse` & `listen[].routes[].parse` with `"base64"` (validated in `doctor`, `sim`, and `prove`) for raw non-UTF-8 binary request uploads and actor HTTP replies with mutually exclusive `"bodyBase64"` (`502 Bad Gateway` on invalid or conflicting Base64) alongside preserved repeated response headers (e.g., multiple `Set-Cookie`) in `src/bin/tts-box/{config,listen}/`.
- **Two sandboxed web-framework reference services & live Shai-Hulud confinement suites (`examples/hono-api/`, `examples/express-app/`, `tests/slice22_frameworks_and_box_v22.rs`, `#80`)**:
  - **`examples/hono-api/`**: Strict Z3-verified `tts` gatekeeper (`policy.ts`, `policy.test.ts`, `manifest.json`) fronting a zero-socket WinterCG Fetch bridge (`box/adapter.mjs`) + native-TS `box/app/routes.ts` (smoke-tested live with real npm `hono` + `zod` inside Landlock + seccomp `net: false`).
  - **`examples/express-app/`**: Strict Z3-verified `tts` gatekeeper (`policy.ts`, `policy.test.ts`, `manifest.json`) fronting a zero-socket Node `IncomingMessage`/`ServerResponse` `node:stream` bridge (`box/adapter.mjs`) + native-TS `box/app/server.ts` (smoke-tested live with real npm `express` — 65 transitive packages — inside Landlock + seccomp `net: false`).
  - Verified live Shai-Hulud-style compromised-middleware confinement inside both Hono and Express boxes (`/etc/shadow` & `~/.ssh` reads, host-only `process.env` secrets, outbound TCP sockets, `child_process`, and memory bombs all blocked while honest routes keep serving `200 OK`).
- **Reproducible `v0.22.0` benchmarks, verbatim contract sync, regex deduplication & CI gates**: Synced `contract/contract.md` (Engine Contract v19) and `contract/boxes.md` (Box Contract v22) verbatim with `trusted-ts-checks` (`667a5622ca3734c49bdc88305e35f2534da0caf2`, **`42/42`** `slices/22/conformance.mjs`), unified regex compilation into `crates/tts-kernel/src/regex_nfa.rs` keeping every crate strictly inside `.config/architecture.toml` caps (**`50,086 / 50,500`** core token-lines, `414` headroom, `0` `.config/architecture.toml` edits, `0` `runtime/` edits, `0` new Cargo dependencies, `deslop-please --allow .deslop-please.allow` `ok`), added `docs/benchmarks-v0.22.0.md`, and wired `slice22_engine_v19`, `slice22_frameworks_and_box_v22`, and both framework examples into `.github/workflows/ci.yml`.

## [0.21.0] - 2026-11-27

**Slice 21 — Box Contract v21 & Engine Contract v18 Preserved (Pre-1.0)**

### Added

- **Per-route `auth` & `rateLimit` overrides on `listen[].routes[]` (Box Contract v21 §5, §6.7)**: Added optional `"auth": null | <AuthObj>` and `"rateLimit": null | <RateLimitObj>` overrides on `"http"` route entries (`RouteOverride<T> { Inherit, Disabled, Override(T) }`), inheriting listener-level policy when omitted, disabling listener-level policy on that route when `null`, or enforcing a route-specific constant-time `bearer` / `hmac-sha256` authenticator (`env`, optional `prevEnv`, `stripHeader`) and/or dedicated global or bounded per-IP token-bucket rate limiter over `effective_ip`; enforced listener-level `auth` (`401 Unauthorized`) before `404 Not Found` (`{"error":"not_found"}`) on unmatched paths without consuming rate-limit tokens or waking `tts`, scrubbed route-level `auth` `env`/`prevEnv` variables from `tts run`'s environment with redacted `Debug`/`doctor`/JSON logging, and validated route overrides in `tts-box doctor [--json]`, `tts sim`, and `tts prove` (`#72`).
- **Fail-closed `SIGHUP` live reload of `listen[].allowCidrs` & `listen[].trustedProxies` alongside TLS (Box Contract v21 §6.7)**: Extended `SIGHUP` handling across `tts-box serve`, `tts-box host`, and `tts-box mcp` (including plain HTTP/MCP/admin manifests without `tls`) to re-read `<manifest>` and stage active listeners' `allowCidrs` and `trustedProxies` together with any `listen[].tls` and `http[].tls` PEM files before mutating live state — atomically swapping TLS configs and per-listener CIDR policies (`tts_box_reloads_total += 1`, `"reload"` log, `http_pool` flush) on success while failing closed across all listeners and outbound origins on any invalid PEM/key, corrupt manifest JSON, missing active listener, or invalid CIDR (`tts_box_reload_failures_total += 1`, `"reload_error"` log, `#72`).
- **Manifest-declared durable recurring `schedule[]` triggers & headless `tts-box serve` (Box Contract v21 §5, §6.1, §6.2, §6.8, §6.9)**: Added optional top-level `schedule` (`0..=64` entries `{"name":"<id>","to":"<process>","everyMs":50..=86400000,"startImmediately"?:bool}`) delivering monotonic 1-based `{"from":"schedule","name":"<name>","tick":<n>}` envelopes single-flight to static `processes` targets (skipping overlapping ticks while in flight and stopping when `to` ends/stops or `SIGINT`/`SIGTERM` drain begins), persisting `schedule:<name> -> max_tick` in `wal_meta` atomically within write-before-effect SQLite WAL turn transactions so monotonic `tick` continuity survives `SIGKILL`, online `limits.compactEvery`, offline `tts-box wal compact`, `tts-box wal backup`, `tts-box wal verify`, and `tts-box replay`, enabling headless `tts-box serve` worker daemons when `listen` is empty and `schedule` is non-empty, and validating `schedule[]` in `tts-box doctor [--json]`, `tts sim`, and `tts prove` (`#73`).
- **23-family Prometheus `/metrics` (`tts_box_schedule_ticks_total`) & `"schedule_tick"` JSON logs (Box Contract v21 §7.3)**: Added `# TYPE tts_box_schedule_ticks_total counter` as the 23rd typed Prometheus metric family on `GET /metrics` and structured `"event":"schedule_tick"` (`schedule`, `to`, `tick`) stderr records under `--log-format=json` / `TTS_BOX_LOG_JSON=1` (`#73`).
- **Reproducible `v0.21.0` benchmarks, verbatim Box Contract v21 sync & CI gates**: Synced `contract/boxes.md` (Box Contract v21; Engine Contract v18 `contract/contract.md`, `contract/node-driver.mjs`, and `contract/fits.mjs` unchanged) verbatim with `trusted-ts-checks` (`dbc81df3dfc1b48e2cfffcce3b915c0753bed9e0`, `39/39` `slices/21/conformance.mjs`), added `docs/benchmarks-v0.21.0.md`, and wired `slice21_route_policy_and_reload` and `slice21_schedule` into Linux and macOS CI (`--fail-under-lines 90` coverage gate, `49,854 / 50,500` core token-lines, `646` headroom, `41` VM opcodes preserved, zero `.config/architecture.toml` edits, zero `crates/tts-engine/src/runtime/` edits, zero new Cargo dependencies).

## [0.20.0] - 2026-11-27

**Slice 20 — Engine Contract v18 & Box Contract v20 (Pre-1.0)**

### Added

- **Engine Contract v18 `Set<string>`, labelled `break`/`continue`, `a.splice`/`a.toSpliced`, `s.isWellFormed`/`s.toWellFormed`, `Math.fround`, and `Number.MAX_VALUE`/`MIN_VALUE` (`41` VM opcodes preserved)**: Added prototype-free insertion-ordered `Set<string>` (`Tag::Set` NaN-boxed reference prefix `0xFFFF_4000_0000_0000` with `SET_BIT = 1 << 46` isolated from `Tag::Obj` and `Tag::Map` over zero-duplication `as_map_view()` `Map` hash-bucket storage, `new Set<string>(iterable?)` in `export const start` and expressions, `s.add(v)` returning `s`, `s.has(v)`, `s.delete(v)`, `s.clear()`, `s.size`, `for … of s` / `[...s]` / `s.values()` / `s.keys()` / `s.entries()`, strict `Map` vs `Set` `error` separation, persistent across turns in `state`, and `bad_reply` when placed in a JSON reply), labelled loop statements (`<label>: while`, `<label>: do … while`, `<label>: for (;;)`, `<label>: for … of`) and `break <label>;` / `continue <label>;` across synchronous functions, `switch`, intervening `try`/`finally` blocks, `/** @invariant ... */` loop induction, and `await caps.<op>(…)` inside `export async function handle` (refusing non-loop labels, duplicate active labels, and cross-callback labels), in-place `a.splice(start, deleteCount?, item?)` (`Builtin::ArrSplice`) and ES2023 immutable `a.toSpliced(start, deleteCount?, item?)` (`Builtin::ArrToSpliced`), UTF-16 `s.isWellFormed()` (`Builtin::StrIsWellFormed`) and `s.toWellFormed()` (`Builtin::StrToWellFormed`), IEEE-754 binary32 `Math.fround(x)` (`Builtin::MathFround`), and compile-time-folded `Number.MAX_VALUE` & `Number.MIN_VALUE` with byte-for-byte Node 24 parity, Verus expanded to `143` verified items, Lean 4 `NanBox.lean` & `StackSafety.lean` proofs (`0 sorryAx`), Kani expanded to `15/15` harnesses (`kani_verifier_slice20_builtins_and_set_view`), `__label` crossing taint propagation, Z3 symbolic semantics (`crates/tts-prove/src/builtins_sym_s20.rs`), and proof cache format bump to `tts-prove-cache-v8` (`#69`).
- **Longest-segment path-prefix routing (`listen[].routes`, Box Contract v20 §5, §6.7)**: Added optional `listen[].routes` (`1..=64` unique normalized `{"prefix":"/<…>","to":"<process>","parse"?:"text"|"json"}` entries on `"http"` listeners, refused on `"mcp"` and `"admin"`), dispatching inbound HTTP/1.1 & HTTPS requests via longest path-segment prefix matching (`"/api"` matches `"/api"`, `"/api/"`, `"/api/v1"`, and `"/api?x=1"` but never `"/apiv2"`) with per-route `parse` overrides, optional top-level `to` fallback, host-edge `404 Not Found` (`{"error":"not_found"}`, `X-Request-Id`, CORS/HSTS, zero actor turns) when unmatched, and full `tts-box doctor`, `tts sim`, and `tts prove` validation (`#70`).
- **Spoof-proof right-to-left `X-Forwarded-For` client IP resolution (`listen[].trustedProxies`, Box Contract v20 §5, §6.7)**: Added optional `listen[].trustedProxies` (`1..=64` IPv4/IPv6 CIDRs across `"http"`, `"mcp"`, and `"admin"` listeners in `src/bin/tts-box/listen/cidr.rs`), ignoring `X-Forwarded-For` completely unless the accepted TCP socket peer IP (`::ffff:a.b.c.d` normalized) matches `trustedProxies`, then scanning `X-Forwarded-For` headers right-to-left and selecting the first valid IP outside `trustedProxies` (failing closed to normalized socket peer IP on missing header, malformed rightmost hop, or all-trusted hops) for header-stage `listen[].allowCidrs` (`403` `ip_denied` before `413` `maxBodyBytes`, CORS, auth, and rate limiting) and per-IP `listen[].rateLimit` (`#70`).
- **22-family Prometheus `/metrics` with `tts_box_http_request_duration_seconds` histogram (Box Contract v20 §7.3)**: Added zero-allocation fixed-bucket `HttpDurationHistogram` (`src/bin/tts-box/listen/http_resp.rs`) exposing `# TYPE tts_box_http_request_duration_seconds histogram` with 11 cumulative `_bucket{le="…"}` lines (`0.005`, `0.01`, `0.025`, `0.05`, `0.1`, `0.25`, `0.5`, `1`, `2.5`, `5`, `+Inf`), `_sum`, and `_count` across `"http"`, `"mcp"`, and `"admin"` listeners (`22` typed Prometheus metric families total, `#70`).
- **Reproducible `v0.20.0` benchmarks, verbatim contract sync & CI gates**: Synced `contract/contract.md` (v18), `contract/boxes.md` (v20), `contract/node-driver.mjs`, and `contract/fits.mjs` verbatim with `trusted-ts-checks` (`95213fbaf6c36a0855416f5df35718e37a6207e8`, `36/36` `slices/20/conformance.mjs`), added `docs/benchmarks-v0.20.0.md`, and wired `slice20_engine_v18` and `slice20_box_v20` into Linux and macOS CI (`--fail-under-lines 90` coverage gate, `49,360 / 50,500` core token-lines, `1,140` headroom, zero `.config/architecture.toml` edits, zero new Cargo dependencies).

## [0.19.0] - 2026-11-26

**Slice 19 — Pre-1.0 Hardening, Differential Fuzzing, `SIGKILL` WAL Soak, `90%+` Coverage Gate & Reference Services**

### Added

- **Three cross-platform (`boxes: []`) production reference services (`examples/payments-webhook/`, `examples/tenant-mcp-hub/`, `examples/edge-tls-gateway/`) & live end-to-end suite (`tests/slice19_reference_apps.rs`)**:
  - `examples/payments-webhook/`: Durable Stripe-style payment webhook service showcasing `export async function handle` + `try`/`catch`/`finally` across `await caps.http(…)`, `interface extends`, object & array rest destructuring, `Map` idempotent event deduplication, `__label` (`pci`) taint sanitization, dual-secret `hmac-sha256` (`env` + `prevEnv`), `allowCidrs`, per-IP `rateLimit`, `maxBodyBytes`, outbound `keepAlive` + idempotent `retry` + `circuitBreaker`, `--db` + online `limits.compactEvery`, and `"admin"` `/metrics`.
  - `examples/tenant-mcp-hub/`: Multi-tenant AI tool-calling Streamable HTTP MCP (`2025-03-26`, `mode: "mcp"`) service dispatching to isolated on-demand `tenant:*` `pools`, showcasing `do … while`, `Map`, inline HOFs (`.map`, `.filter`, `.every`), proven `__label` (`tenant_raw`) crossing taint + explicit `sanitizeTenantSecret` sanitizer (`tts prove --sarif --cert`), dual-secret `bearer` (`env` + `prevEnv`), `allowCidrs`, bounded per-IP `rateLimit`, and `"admin"` `/metrics`.
  - `examples/edge-tls-gateway/`: Zero-downtime HTTPS/mTLS API gateway showcasing inbound `listen[].tls` (`clientCa` mTLS) + `hsts` + `cors` + `allowCidrs`, W3C `traceparent` & `X-Request-Id` propagation, outbound `http[].tls` mTLS + `keepAlive` + `retry` + `circuitBreaker`, `Object.is` / `codePointAt` / `String.fromCodePoint` / `Math.clz32`, live `SIGHUP` certificate/CA rotation, and `/readyz` graceful `SIGTERM` drain.
- **Engine differential fuzzing vs Node 24, `SIGKILL` WAL crash-recovery soak & edge chaos suites (`tests/slice19_fuzz_and_soak.rs`, `tests/slice19_coverage_hardening.rs`)**: Added deterministic seeded sync + async CPS differential VM fuzzing against `contract/node-driver.mjs` across `--fuel=200`, `--fuel=500`, and `--fuel=1000` (`0` divergences), Z3 `tts prove` soundness spot-checks, multi-cycle `SIGKILL` power-loss WAL crash-recovery soak across online `limits.compactEvery` boundaries (`wal verify --json` + `replay` zero-data-loss durability), malformed HTTP/1.1 wire & outbound mTLS/`SIGHUP`/circuit-breaker chaos soak, and `90%+` workspace line coverage (`90.77%` in `#67`, **`90.92%` lines / `89.88%` regions / `89.29%` functions** in `v0.19.0`).
- **Reproducible `v0.19.0` hardening benchmarks, CI `90%` line-coverage gate & Slice 19 conformance**: Added `docs/benchmarks-v0.19.0.md`, raised `.github/workflows/ci.yml` coverage enforcement from `--fail-under-lines 85` to **`--fail-under-lines 90`**, wired `slice19_fuzz_and_soak`, `slice19_coverage_hardening`, and `slice19_reference_apps` into Linux and macOS CI, and verified `33/33` `slices/19/conformance.mjs` against `trusted-ts-checks` (`44cecc46548fad9232d9ec30f51ba373770a4461`; Engine Contract v17, Box Contract v19, and `41` VM opcodes unchanged).

### Changed

- **Core workspace architecture slimming (`49,141 → 48,076 / 50,500` core token-lines, `-1,065` reclaimed)**: Behavior-preserving deduplication across `crates/tts-engine`, `crates/tts-prove`, and `src/bin/tts-box` (`2,424` token-lines of headroom remaining) with **zero** `.config/architecture.toml` edits, **zero** `crates/tts-engine/src/runtime/` edits (`@tsmodel` `6/6` lock hashes preserved), and **zero** new Cargo dependencies (`#66`).

### Fixed

- **Outbound `keepAlive` + `retry` + `SIGHUP` TLS pool generation guard (`src/bin/tts-box/host/calls.rs`, `src/bin/tts-box/http.rs`)**: Captured `tls_gen = http_pool.generation()` when dispatching each outbound `HttpSpec` rather than per retry attempt so a worker retrying across a `SIGHUP` certificate reload can never insert a pre-reload TLS socket into the post-reload connection pool (`#66`).
- **Host-edge `listen[].allowCidrs` header-stage precedence over `maxBodyBytes` & body buffering (`src/bin/tts-box/listen/http_wire.rs`)**: Evaluated `allowCidrs` immediately once HTTP request headers complete (`skip_body = ip_denied`), returning `403 Forbidden` (`{"error":"ip_denied"}`, `Connection: close`, `tts_box_http_ip_denied_total`) without buffering/decoding disallowed peers' request bodies or leaking `413` `maxBodyBytes` (`#66`).

## [0.18.0] - 2026-11-26

**Slice 18 — Engine Contract v17 & Box Contract v19 (Pre-1.0)**

### Added

- **Engine Contract v17 `do … while`, hex/binary/octal & `_` numeric literals, `Math.*`/`Number.*` constants, `Object.is`, `s.codePointAt`, `String.fromCodePoint`, and `Math.clz32` (`41` VM opcodes preserved)**: Added `do { … } while (<expr>);` statements (supporting `break`, `continue`, `try`/`catch`/`finally`, `/** @invariant ... */` Floyd-Hoare loop induction, and `await caps.<op>(…)` suspension/resumption inside `export async function handle`), hexadecimal (`0x`), binary (`0b`), octal (`0o`), and `_`-separated numeric literals (including compile-time-folded top-level primitive `const`s while refusing legacy octal `010` and `BigInt` `1n`), compile-time-folded read-only constants (`Math.PI`, `Math.E`, `Math.LN2`, `Math.LN10`, `Math.SQRT2`, `Number.MAX_SAFE_INTEGER`, `Number.MIN_SAFE_INTEGER`, `Number.EPSILON`, `Number.POSITIVE_INFINITY`, `Number.NEGATIVE_INFINITY`, `Number.NaN`), ECMA-262 `SameValue` `Object.is(a, b)` (`Builtin::ObjIs`), `s.codePointAt(index)` (`Builtin::StrCodePointAt`) and `String.fromCodePoint(codePoint)` (`Builtin::StrFromCodePoint` with catchable out-of-range `error`), and `Math.clz32(x)` (`Builtin::MathClz32`) with byte-for-byte Node 24 parity, Lean 4 `StackSafety.lean` built-in coverage (`0 sorryAx`), crossing `__label` taint propagation across `do … while` and `String.fromCodePoint`, Z3 symbolic semantics (`builtins_sym_s15.rs`), and proof cache format bump to `tts-prove-cache-v7` (`#63`).
- **Per-origin outbound HTTP circuit breakers (`http[].circuitBreaker`, Box Contract v19 §5, §6.5, §7.3)**: Added optional per-origin `http[].circuitBreaker` (`{"failureThreshold":1..=100,"resetTimeoutMs":100..=300000,"halfOpenMaxCalls"?:1..=10}` in `src/bin/tts-box/http_cb.rs`), evaluated at the logical `{ http: … }` call boundary after any configured `http[].retry` exhausts: tripping Closed → Open after `failureThreshold` consecutive logical failures (`network_error`, `timeout`, or `5xx`; `2xx`/`3xx`/`4xx` reset consecutive failures), fast-failing Open calls immediately with `{"from":"http","tag":<tag>,"error":"circuit_open"}` without touching the network, probing recovery after `resetTimeoutMs` with up to `halfOpenMaxCalls` (default `1`) concurrent Half-Open calls, emitting `"circuit_open"` and `"circuit_closed"` JSON log events, and tracking `tts_box_http_outbound_circuit_open_total` and `tts_box_http_outbound_circuits_open` (`#64`).
- **Host-edge CIDR allowlists (`listen[].allowCidrs`), bounded per-IP `listen[].rateLimit` & 21-metric `/metrics` (Box Contract v19 §5, §6.7, §7.3)**: Added optional `listen[].allowCidrs` (`1..=64` IPv4/IPv6 CIDRs across `"http"`, `"mcp"`, and `"admin"` listeners in `src/bin/tts-box/listen/cidr.rs`) checking accepted TCP socket peer IPs (normalizing `::ffff:a.b.c.d` and never trusting `X-Forwarded-For`) before `cors`, `auth`, and `rateLimit` (`403 Forbidden` with `{"error":"ip_denied"}`, `"ip_denied"` JSON log event, and `tts_box_http_ip_denied_total`), extended `listen[].rateLimit` with `key: "global" | "ip"` and bounded `maxKeys: 16..=65536` (default `4096`, oldest-idle IP eviction, spoof-proof peer-IP keying), and expanded `GET /metrics` to `21` typed Prometheus metrics (`#64`).
- **Reproducible `v0.18.0` benchmarks, verbatim contract sync & CI gates**: Synced `contract/contract.md` (v17) and `contract/boxes.md` (v19) verbatim with `trusted-ts-checks` (`31/31` Slice 18 black-box conformance), added `docs/benchmarks-v0.18.0.md` measuring outbound `http[].circuitBreaker` `circuit_open` fast-fail vs upstream outage & half-open recovery, host-edge `listen[].allowCidrs` `403` fast-reject & bounded per-IP vs global `listen[].rateLimit`, and Engine Contract v17 async `do … while` across `await` & pure stdlib hot loops vs Node 24, and wired `slice18_engine_v17` and `slice18_box_v19` into CI (`49,141 / 50,500` core token-lines, `1,359` headroom, zero `.config/architecture.toml` edits, zero new Cargo dependencies).

## [0.17.0] - 2026-11-26

**Slice 17 — Architecture Slimming, Engine Contract v16 & Box Contract v18 (Pre-1.0)**

### Added

- **Engine Contract v16 `try`/`catch`/`finally` across `await`, `Array.prototype.fill`, `Object.assign`, and `Math.pow` / `Math.imul` (`41` VM opcodes preserved)**: Lifted the `await`-in-`try`/`catch`/`finally` restriction inside `export async function handle(state, msg, caps)` so CPS continuation frames preserve active exception handlers, `catch` bindings, return-value slots, and `finally` completion state across capability suspensions while keeping `memory`, `stack`, `unsupported`, and fuel preemption strictly non-catchable; added ECMA-262 `a.fill(value, start?, end?)` (`Builtin::ArrFill`), 2-argument prototype-free `Object.assign(target, source)`, `Math.pow(a, b)`, and 32-bit signed `Math.imul(a, b)` (`Builtin::MathImul`) with byte-for-byte Node 24 parity, Lean 4 `StackSafety.lean` coverage (`0 sorryAx`), crossing `__label` taint propagation across `a.fill`, `Object.assign`, and async `throw` → `catch`, Z3 symbolic verification (`ElemOrigin::Filled`, `builtins_sym_s15.rs`), and proof cache format bump to `tts-prove-cache-v6` (`#60`).
- **Bounded idempotent outbound HTTP retries (`http[].retry`, Box Contract v18 §5, §6.5, §7.3)**: Added optional per-origin `http[].retry` (`{"maxAttempts":2..=5,"initialBackoffMs"?:10..=5000,"maxBackoffMs"?:10..=30000,"retryStatuses"?:[408|429|500|502|503|504,...]}`) retrying strictly idempotent HTTP methods (`GET`, `HEAD`, `PUT`, `DELETE` — never `POST` or `PATCH`) on transient `network_error` or configured status codes with exponential backoff bounded within the call's effective deadline (`http[].timeoutMs` or `limits.deadline`), compatible with `http[].keepAlive` pooling, and incrementing `tts_box_http_outbound_retries_total` (`#61`).
- **Online non-blocking SQLite WAL auto-compaction (`limits.compactEvery`, Box Contract v18 §5, §6.9, §7.3, §8.2)**: Added optional `limits.compactEvery` (`10..=1_000_000`) under `--db=<file>`, periodically ensuring fresh snapshots on eligible idle JSON-snapshottable actors, pruning superseded `wal_turns` outside open pending workflows and older `wal_snapshots` (while retaining all turns for `Map`-state actors), running non-blocking `PRAGMA wal_checkpoint(PASSIVE)`, incrementing `tts_box_wal_compactions_total`, emitting `"event":"wal_compact"` in `--log-format=json` stderr logs, and preserving exact `tts-box wal verify` and `tts-box replay` equivalence (`#61`).
- **TLS-only host-edge HSTS (`listen[].hsts`) & 18-metric `/metrics` (Box Contract v18 §5, §6.7, §7.3)**: Added optional `listen[].hsts` (`false` default, `true` for `max-age=31536000`, or `{"maxAgeSeconds":0..=63072000,"includeSubDomains"?:bool}`; allowed on `"http"`, `"mcp"`, and `"admin"` listeners only when `listen[].tls` is configured) emitting `Strict-Transport-Security` on every HTTPS response including CORS and host-edge errors, and expanded `GET /metrics` to `18` typed Prometheus metrics (`tts_box_http_outbound_retries_total` and `tts_box_wal_compactions_total`, `#61`).
- **Reproducible `v0.17.0` benchmarks, verbatim contract sync & CI gates**: Synced `contract/contract.md` (v16) and `contract/boxes.md` (v18) verbatim with `trusted-ts-checks` (`28/28` Slice 17 black-box conformance), added `docs/benchmarks-v0.17.0.md` measuring outbound `http[].retry` recovery latency, online `limits.compactEvery` WAL auto-compaction & `PRAGMA wal_checkpoint(PASSIVE)` tail latency, and Engine Contract v16 async `try`/`catch`/`finally` & pure stdlib hot loops vs Node 24, and wired `slice17_engine_v16` and `slice17_box_v18` into CI.

### Changed

- **Core workspace slimming (`48,507 → 48,202 / 50,500` core token-lines)**: Behavior-preserving deduplication across `crates/tts-engine` and `crates/tts-prove` (`-1,033` core token-lines in `#60`, `-305` net across `v0.17.0` after `+728` for Box Contract v18 in `#61`) with zero `.config/architecture.toml` changes, zero new Cargo dependencies, and all Verus (`141`), Lean 4 (`0 sorryAx`), Kani (`14/14`), and `@tsmodel` (`6/6`) proofs intact.

## [0.16.0] - 2026-11-26

**Slice 16 — Engine Contract v15 & Box Contract v17 (Pre-1.0)**

### Added

- **Engine Contract v15 `interface extends`, rest destructuring, `Map` iteration/spread & `clear()`, `Array.prototype.with`, and `Math.sqrt` / `Math.sign` (`41` VM opcodes preserved)**: Added compile-time `interface Name extends Parent1, Parent2, …` structural flattening across local and imported `.ts` modules (including `Caps` capability interfaces and `tts-box mcp` closed JSON Schemas, refusing cyclic/generic/non-interface parents and conflicting duplicate property declarations), object and array rest destructuring (`const { a, ...rest } = obj`, `const [head, ...tail] = arr`), `m.clear()` plus `for … of` and array spread `[...]` over `m.keys()`, `m.values()`, and `m.entries()` (refusing standalone map iterator escapes), ES2023 immutable `a.with(index, value)` (with negative indices and catchable out-of-range `error`), and `Math.sqrt(x)` / `Math.sign(x)` with byte-for-byte Node 24 parity, Lean 4 `StackSafety.lean` built-in coverage (`0 sorryAx`), crossing `__label` taint propagation, Z3 symbolic semantics (`builtins_sym_s15.rs`), and proof cache format bump to `tts-prove-cache-v5` (`#57`).
- **Outbound HTTP/1.1 `keep-alive` connection pooling (`http[].keepAlive`) with atomic `SIGHUP` pool flush (Box Contract v17 §5, §6.5, §6.7, §7.3)**: Added optional per-origin `http[].keepAlive` (`false` default, `true` for `{"maxIdle":4,"idleTimeoutMs":30000}`, or `{"maxIdle"?:1..=32,"idleTimeoutMs"?:1000..=300000}` in `src/bin/tts-box/http_pool.rs`), reusing healthy idle TCP and `rustls` TLS/mTLS sockets across turns, retrying once on a fresh connection when a reused socket hits stale EOF before response status bytes on idempotent methods (`GET`/`HEAD`/`PUT`/`DELETE`), incrementing `tts_box_http_outbound_pool_reuses_total` on `/metrics`, and atomically flushing idle pooled sockets on `SIGHUP` so rotated `http[].tls` client/CA certificates take effect immediately (`#58`).
- **Zero-downtime dual-secret `listen[].auth.prevEnv` rotation (Box Contract v17 §3.8, §5, §6.7)**: Added optional `prevEnv` on `"bearer"` and `"hmac-sha256"` listeners (distinct from `env`, validated at startup and by `tts-box doctor` without printing secrets), accepting credentials matching either `env` or `prevEnv` in constant time without short-circuit timing leaks (`#58`).
- **W3C `traceparent` correlation & propagation, per-listener `listen[].maxBodyBytes`, and 16-metric `/metrics` (Box Contract v17 §5, §6.5, §6.7, §7.3)**: Added W3C Trace Context v`00` `traceparent` validation (`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$` with non-zero trace-id and parent-id) on `"http"` and `"mcp"` listeners with `--log-format=json` correlation and automatic forwarding onto outbound `{ http: … }` calls within that workflow (unless overridden by the actor), optional per-listener `listen[].maxBodyBytes` (`1..=--line` on `"http"` and `"mcp"`, refused on `"admin"`) answering `413 Payload Too Large` before body parsing or actor dispatch, and `tts_box_http_outbound_pool_reuses_total` + `tts_box_wal_bytes` on `GET /metrics` (`16` typed Prometheus metrics total, `#58`).
- **Reproducible `v0.16.0` benchmarks & CI gates**: Added `docs/benchmarks-v0.16.0.md` measuring outbound `http[].tls` mTLS + custom-CA and plaintext `http://` cold (`keepAlive: false`) vs warm pooled (`keepAlive: true`) latency/throughput, dual-secret `listen[].auth` (`env` vs `prevEnv` vs `401`) constant-time verification latency, per-listener `listen[].maxBodyBytes` `413` host-edge rejection & W3C `traceparent` forwarding overhead, and Engine Contract v15 `41`-opcode VM workloads vs Node 24, plus Linux and macOS CI gates (`slice16_engine_v15` & `slice16_box_v17`).

## [0.15.0] - 2026-11-25

**Slice 15 — Engine Contract v14 & Box Contract v16 (Pre-1.0)**

### Added

- **Engine Contract v14 zero-opcode defaults, bitwise/exponentiation operators, array methods & stable inline-comparator sorting (`41` VM opcodes preserved)**: Added lazy left-to-right default parameter initialisers on non-entry helper functions (refused on entry `handle` and `invariant`), lazy destructuring default values on object and array bindings, exponentiation (`**`, `**=`) and 32-bit bitwise/shift operators (`~`, `&`, `|`, `^`, `<<`, `>>`, `>>>`, `&=`, `|=`, `^=`, `<<=`, `>>=`, `>>>=`), array `reverse()`, `shift()`, `unshift(v)`, and inline `reduceRight((acc, x, i?) => …, init)`, and stable 0-arg (UTF-16 code-unit order) and 1-arg inline-comparator `toSorted(cmp?)` and `sort(cmp?)` with byte-for-byte Node 24 parity, crossing `__label` taint propagation, Z3 symbolic semantics (`builtins_sym_s15.rs`), and proof cache format bump to `tts-prove-cache-v4` (`#54`).
- **Parallel `tts test --jobs=<n>` (Engine Contract v14 §10.3)**: Added `--jobs=<n>` (`1..=64`, default `1`; invalid values exit `2`) executing unit tests concurrently across isolated VM worker regions while preserving byte-for-byte identical human output and `--json` result ordering relative to `--jobs=1` (`#54`).
- **Host-edge CORS (`listen[].cors`) on `"http"` listeners (Box Contract v16 §5, §6.7)**: Added optional `listen[].cors` (`allowedOrigins`, `allowedMethods`, `allowedHeaders`, `maxAgeSeconds`; refused on `"mcp"` and `"admin"`), handling preflight `OPTIONS` requests with `Access-Control-Request-Method` at the host edge before `auth` and `rateLimit` (`204 No Content` on match, `403 Forbidden` otherwise, with zero actor turns and zero rate-limit token drain) and appending `Access-Control-Allow-Origin` and `Vary: Origin` on matching responses (`#55`).
- **Symmetric outbound `http[].tls` mTLS/CA, per-origin `http[].timeoutMs` & 14-metric `/metrics` (Box Contract v16 §3.8, §5, §6.5, §6.7, §7.3)**: Added optional `http[].tls` (`{"ca"?,"cert"?,"key"?}` on `https://` origins with `O_NOFOLLOW` non-symlink checks, `mode & 0o004 == 0` private-key guards, workspace write-path protection, `tts-box doctor` validation, and atomic fail-closed `SIGHUP` reload alongside `listen[].tls`), optional per-origin `http[].timeoutMs` (`100..=300000`), and `tts_box_http_outbound_requests_total` + `tts_box_http_outbound_errors_total` on `GET /metrics` (`14` typed Prometheus metrics total, `#55`).
- **Reproducible `v0.15.0` benchmarks & CI gates**: Added `docs/benchmarks-v0.15.0.md` measuring host-edge `listen[].cors` preflight latency/throughput, outbound `http[].tls` mTLS + custom-CA vs plaintext `http://` roundtrips, Engine Contract v14 `toSorted` & bitwise/exponentiation VM throughput vs Node 24, and parallel `tts test --jobs=4` wall-clock speedups, plus Linux and macOS CI gates for `tts test --jobs` and Slice 15 integration suites.

## [0.14.0] - 2026-11-25

**Slice 14 — Engine Contract v13 & Box Contract v15 (Pre-1.0)**

### Added

- **Engine Contract v13 zero-opcode daily-driver TypeScript ergonomics (`41` VM opcodes preserved)**: Added compile-time-folded top-level primitive `const` and `export const` declarations (`number`, `-number`, `string`, `boolean`, `null`, `undefined`, importable across local `.ts` modules while refusing non-primitive top-level `const` other than `start`), short-circuiting logical assignment statements (`??=`, `||=`, `&&=` with single-evaluation `a.b` and `a[i]` targets), `Array.isArray(x)`, `Object.hasOwn(obj, key)` (prototype-free own property check), `String.fromCharCode(code)` (`ToUint16` UTF-16 code unit), and inline array `.forEach`, `.flatMap`, `.findLast`, and `.findLastIndex` callbacks with byte-for-byte Node 24 parity, crossing taint propagation, and Z3 symbolic semantics (`#51`).
- **Machine-readable `tts check --json` & `tts prove --sarif=<file>` (Engine Contract v13 §9, §10.2)**: Added `tts check --json <file.ts>…` emitting deterministic single-line JSON diagnostics (`tsc` `TSxxxx` and `tts` `refused` entries with normalized `file`, `line`, `col`, and `message`), added `tts prove --sarif=<file>` emitting deterministic **SARIF 2.1.0** logs (`rules` `TTS001`–`TTS005`, `error` on `FALSIFIED`/`TAINT_REFUSED`, `warning` on `UNKNOWN`, empty `results` on `VERIFIED`, byte-identical across `--jobs=1` and `--jobs=<n>`), and bumped the proof cache format tag to `tts-prove-cache-v3` (`#51`).
- **Mutual TLS (`listen[].tls.clientCa`) with `SIGHUP` CA rotation & `doctor` validation (Box Contract v15 §3.8, §5, §6.7)**: Added optional `listen[].tls.clientCa` (`O_NOFOLLOW` non-symlink PEM CA bundle protected by workspace write guards) requiring and cryptographically verifying client X.509 certificates during the TLS handshake across `"http"`, `"mcp"`, and `"admin"` listeners, rotating atomically and failing closed on `SIGHUP`, and validated by `tts-box doctor` (`#52`).
- **Edge token-bucket `listen[].rateLimit`, `X-Request-Id` correlation & 12-metric `/metrics` (Box Contract v15 §5, §6.7, §7.3)**: Added per-listener monotonic token-bucket rate limiting (`{"requestsPerSecond":<>=1>,"burst":<>=1>}` on `"http"` and `"mcp"`, refused on `"admin"`) answering `429 Too Many Requests` + `Retry-After` + `X-Request-Id` + `{"error":"rate_limited"}` before actor dispatch, added `tts_box_http_rate_limited_total` (`12` typed metrics on `/metrics`) and `"event":"rate_limited"` JSON logs, and added end-to-end `X-Request-Id` echo/generation (`req-<n>`) across `"http"`, `"mcp"`, `"admin"`, and `--log-format=json` (`#52`).
- **Cross-platform `tts-box wal verify` (Box Contract v15 §1, §8.2)**: Added read-only `tts-box wal verify <manifest> <db> [--json]` on Linux and macOS running SQLite `PRAGMA integrity_check`, WAL sequence continuity checks, and deterministic zero-box/zero-network replay verifying every stored snapshot (`#52`).
- **Reproducible `v0.14.0` benchmarks & CI gates**: Added `docs/benchmarks-v0.14.0.md` measuring mutual TLS vs server-only TLS handshakes and `keep-alive` throughput, edge `429` `rateLimit` rejection latency/throughput, `tts-box wal verify` on 1,000-turn WAL databases, and Engine Contract v13 ergonomics vs Node 24, plus Linux and macOS CI smoke checks for `tts check --json`, `tts prove --sarif`, and `tts-box wal verify`.

## [0.13.0] - 2026-11-25

**Slice 13 — Engine Contract v12 & Box Contract v14 (Pre-1.0)**

### Added

- **Engine Contract v12 zero-cost structured exception handling (`try`/`catch`/`finally`, `throw`, `unknown`)**: Added static per-function exception-handler tables (`Function.handlers[]` in `tts-kernel::bytecode`) and a single new VM opcode `Op::Throw` (`40 → 41` opcodes, within the 45-opcode verification ceiling) supporting `try { … } catch [(id)] { … } [finally { … }]`, `try { … } finally { … }`, `throw <expr>`, and local/parameter/return `unknown` type annotations with zero happy-path VM overhead and byte-for-byte Node 24 parity across synchronous handlers, nested calls, loops (`break`/`continue`), `return` (`finally` overrides), inline array callbacks, synchronous `try` blocks inside `export async function handle`, and `tts test` (`#48`, `#49`).
- **Unbreakable non-catchable sandbox fault boundaries & Kani/Lean 4 unwinding proofs**: Enforced that `End::Memory` (`--cap`/`--alloc`), `End::Stack` (`--depth`), `End::Unsupported`, and fuel preemption bypass every `try`/`catch`/`finally` handler while cross-frame unwinding refunds frame/stack reservations identically to normal `leave`. Expanded `tts-kernel` Kani proof harnesses to `14/14` (verifying `verify_function_stack` handler bounds and operand-stack invariants) and proved `unwindFrames` stack-safe in `lean/TtsProofs/StackSafety.lean` (`0 sorryAx`, `#48`, `#49`).
- **Z3 symbolic exception unwinding & crossing taint across `throw`/`catch` (`crates/tts-prove`)**: Added `crates/tts-prove/src/unwind_sym.rs` routing `Op::Throw` and catchable `End::Error` sites (including `JSON.parse` on symbolic strings, `null`/`undefined` dereferences, and cyclic `JSON.stringify`) through static handler tables while keeping `End::Unsupported` strictly uncatchable inside `try`, preserving loop-induction soundness across exception exits, and propagating `__label` taint brands across intra- and inter-procedural `throw` → `catch` flows (`#49`).
- **Parallel multi-actor `tts prove --jobs=<n>` (Engine Contract v12 §10.2)**: Added `--jobs=<n>` (`1..=64`, default `1`; invalid values exit `2`) verifying multi-actor manifests concurrently across isolated `Z3Session` workers (`std::thread::scope`, zero new dependencies), bumped proof cache schema to `tts-prove-cache-v2` with race-safe atomic writes, and preserved byte-for-byte identical human output, `--json` output, and `--cert=<file.md>` Markdown certificates relative to `--jobs=1`.
- **Reproducible `v0.13.0` benchmarks & CI gates**: Added `docs/benchmarks-v0.13.0.md` measuring zero happy-path `try`/`catch` loop overhead, cross-frame exception unwind latency, and cold/warm multi-actor `tts prove --jobs=<n>` speedups.

## [0.12.0] - 2026-11-25

**Slice 12 — Engine Contract v11 & Box Contract v14 (Pre-1.0)**

### Added

- **Engine Contract v11 pure stdlib built-ins**: Added `Object.fromEntries(entries)`, string/array `.at(index)`, array `.flat(depth?)` and `.toReversed()`, and string `.charAt(index)` and `.substring(start, end?)` across the compiler, VM, crossing taint propagation, and Z3 symbolic domain (`#45`).
- **Persistent incremental `Z3Session`, content-addressed `--cache` & `tts prove --json` (Engine Contract v11 §10.2)**: Replaced per-obligation Z3 subprocess spawns with a persistent incremental `(push 1)`/`(pop 1)` SMT-LIB2 session (`crates/tts-prove/src/z3_session.rs`), added SHA-256 content-addressed `VERIFIED`-only proof caching (`--cache=<dir>` / `TTS_PROVE_CACHE`, byte-identical `--cert` output on cache hit), and added deterministic single-line `tts prove --json` output (`#45`).
- **Native inbound TLS 1.2/1.3 & fail-closed `SIGHUP` certificate reload (Box Contract v14 §5, §6.7)**: Added `listen[].tls` (`{"cert":"<path>","key":"<path>"}`) over `rustls` (`ring`) across `"http"`, `"mcp"`, and `"admin"` listeners with `O_NOFOLLOW` non-symlink checks, `mode & 0o004 == 0` private-key permission refusal, workspace write-grant protection on cert/key paths, `https://localhost`/`127.0.0.1`/`[::1]` MCP `Origin` loopback support, and zero-downtime `SIGHUP` certificate rotation (`#46`).
- **Admin `/readyz`, 11-metric `/metrics` & structured `--log-format=json` (Box Contract v14 §6, §7.3)**: Added `GET /readyz` (`200` ready vs `503` draining or degraded box count, keeping `"admin"` listeners open during `SIGINT`/`SIGTERM` drain), added `tts_box_reloads_total` and `tts_box_reload_failures_total` to `/metrics` (`11` typed metrics total), and added `--log-format=plain|json` (`TTS_BOX_LOG_JSON=1`) structured operational stderr logs with strict secret/auth/key/body omission (`#46`).
- **Cross-platform `tts-box doctor` & online `tts-box wal backup` (Box Contract v14 §3.8, §8.2)**: Added `tts-box doctor [--json] [<manifest>]` preflight diagnostics (OS/arch, sibling `tts` commit match, `node`/`tsc`/`z3`, Linux Landlock/seccomp/cgroup v2 or macOS POSIX strict-only mode, actor compilation, TLS PEM/key mode, and secret env presence) and live atomic `tts-box wal backup <db> <dest>` (`VACUUM INTO`) while `host`/`serve`/`mcp` is running (`#46`).
- **Reproducible `v0.12.0` benchmarks & CI release gates**: Added `docs/benchmarks-v0.12.0.md` measuring persistent `Z3Session` + `--cache` speedups, inbound TLS 1.2/1.3 + WAL + JSON-log throughput, `SIGHUP` rotation turnaround, and online `wal backup` latency, alongside Linux and macOS CI gates for `doctor` and cached `tts prove --json`.

## [0.11.0] - 2026-11-24

**Slice 11 — Engine Contract v10 & Box Contract v13 (Pre-1.0)**

### Added

- **Native unit-test runner (`tts test`)**: Added `tts test [--cap] [--alloc] [--depth] [--fuel] [--filter] [--no-typecheck] [--compare-node] [--json] <file.ts | dir>...` (Engine Contract v10 §10.3) with recursive `.test.ts` discovery, isolated region-per-test VM execution, deterministic `--json` summaries, and `--compare-node` Node 24 differential parity (`#43`).
- **Higher-order array callbacks & daily-driver built-ins (Engine Contract v10)**: Added inline array `.map`, `.filter`, `.reduce` (2-arg), `.find`, `.findIndex`, `.some`, and `.every` callbacks (lowered to inline loops over the existing 41-opcode VM with read-only outer lexical capture), plus `Object.values`, `Object.entries`, `typeof`, and `JSON.parse` (`#43`).
- **Cross-platform POSIX `tts-box` (Linux & macOS, Box Contract v13)**: Enabled `tts-box init`, `audit`, `replay`, `wal status`, `wal compact`, `--help`/`-h`, `--version`, and Node-free strict-actor-only (`boxes: []`) `host`, `serve`, and `mcp` on macOS (`x86_64` and `aarch64`) alongside Linux, shipping `tts-box` in `aarch64-apple-darwin` release archives while refusing Linux-only sandbox operations (`run`, `add`, `install`, `status`, and non-empty `boxes`) off Linux with `exit 2` (`requires Linux (Landlock + seccomp)`).
- **4-file `tts-box init` with `actor.test.ts`**: Updated `tts-box init` (`basic`, `webhook`, `mcp`) to scaffold a ready-to-run `actor.test.ts` alongside `actor.ts`, `manifest.json`, and `README.md` passing `tts check`, `tts test --compare-node`, `tts sim`, and `tts prove` out of the box (Box Contract v13 §3.7).

### Changed

- **4-crate Cargo workspace split**: Extracted `crates/tts-engine` (compiler, VM, runtime, simulator, test runner; zero SQLite/TLS/Landlock deps) and `crates/tts-prove` (Z3 SMT verifier, taint analyzer, `--cert` certificates) between `crates/tts-kernel` and root `tts` (`tts` + `tts-box`), enforced by `cargo atlas` (`#42`).

## [0.10.0] - 2026-11-24

**Slice 10 — Engine Contract v9 & Box Contract v12 (Pre-1.0)**

### Added

- **Dual open-source licensing (`MIT OR Apache-2.0`)**: Added `LICENSE-MIT` and `LICENSE-APACHE`, declared `license = "MIT OR Apache-2.0"` across workspace crates, and bumped `tts` and `tts-kernel` to `0.10.0`.
- **CLI `--help` / `-h` support (Engine Contract v9 & Box Contract v12)**: Added human-readable subcommand summaries on standard output (`exit 0`) for both `tts` and `tts-box` while preserving exact 40-character commit hash output on `--version` (`#38`).
- **Project scaffolder (`tts-box init`)**: Added `tts-box init <dir> [--template=basic|webhook|mcp]` (Box Contract v12 §3.7) generating ready-to-run `actor.ts`, `manifest.json`, and `README.md` templates that pass `tts check`, `tts sim`, and `tts prove` out of the box (`#38`).
- **Admin observability listener (`listen[].mode: "admin"`)**: Added read-only HTTP/1.1 `keep-alive` operational endpoints `GET /healthz` (JSON actor/box/workflow/WAL/uptime summary) and `GET /metrics` (Prometheus `0.0.4` text exposition of 9 `# TYPE`-typed `tts_box_*` counters and gauges) with optional constant-time `bearer` or `hmac-sha256` edge `auth` (Box Contract v12 §7.3, `#38`).
- **Expanded Kani & Lean 4 formal proofs**: Added 4 Kani bounded model-checking harnesses in `crates/tts-kernel/src/kani_proofs.rs` (`12/12` total across `tts-kernel`) covering `Map` insertion order/prototype keys/resize, `Array` push bounds, and multi-chunk `Object` consistency, plus Lean 4 Theorem 5 (`cps_frame_isolation_sound` in `lean/TtsProofs/Verify.lean`, `0 sorryAx`) proving lowered `async` CPS continuation frame isolation and rollback (`#39`).
- **Live red-team gauntlet, 1,000-actor soak suite & Slice 10 documentation**: Added `tests/slice10_ux_observability.rs`, `tests/slice10_redteam_and_soak.rs`, reproducible `v0.10.0` benchmarks (`docs/benchmarks-v0.10.0.md`), `SECURITY.md`, `docs/security-model.md`, and `docs/hands-on-testing.md` (`#39`, `#40`).

### Changed

- **Workspace-wide `unsafe` lint enforcement**: Enabled `unsafe_op_in_unsafe_fn = "deny"` and `clippy::undocumented_unsafe_blocks = "deny"` across `tts-kernel`, `tts`, and `tests/` (`100%` documented `// SAFETY:` invariants, `#39`).
- **CI rustdoc & macOS release gates**: Added `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, `cargo test --doc`, CLI `--help` smoke checks, and macOS UX/soak test runs in `.github/workflows/ci.yml`.

## [0.9.0] - 2026-11-24

**Slice 9 — Engine Contract v8 & Box Contract v11**

### Added

- **Zero-opcode `async`/`await` actor workflows**: Lowered `export async function handle(state, msg, caps)` (`caps.ask`, `caps.peer`, `caps.http`, `caps.timer`) via deterministic CPS transformation onto the existing 41-opcode VM with transactional `invariant(state)` checks at every suspension and completion (`#34`).
- **Streamable HTTP MCP (`2025-03-26`)**: Added `listen[].mode: "mcp"` over persistent HTTP/1.1 `keep-alive` with `Mcp-Session-Id` session management, `DELETE` session teardown, and loopback/`allowedOrigins` DNS-rebinding guards (`#35`).
- **Host-edge authentication & secret header injection**: Added constant-time `bearer` and `hmac-sha256` listener `auth` (`stripHeader: true`) and edge-injected outbound `http` secret headers so credentials never enter `tts`, npm boxes, or the SQLite WAL (`#35`).
- **SQLite WAL inspection & offline compaction**: Added `tts-box wal status <db>` and `tts-box wal compact <manifest> <db> [--keep-snapshots=<n>]` with pending-workflow retention watermarks, `wal_checkpoint(TRUNCATE)`, and `VACUUM` (`#35`).
- **Floyd-Hoare loop induction (`@invariant`) & Lean 4 proof**: Added `/** @invariant <expr> */` JSDoc loop obligations and automatic bounded-counter induction in `tts prove` (`src/prove/loop_inv.rs`), backed by Lean 4 `hoare_loop_sound` (`#36`).
- **Supply-chain auditor (`tts-box audit`) & parser fuzzing**: Added `tts-box audit` checking lockfile integrity and OSV `MAL-*`/`GHSA-*`/`CVE-*` advisories (`--offline`, `--osv-file`, `--osv-url`) plus deterministic wire/WAL fuzzing (`tests/fuzz_parsers.rs`) and the `examples/webhook-relay` dogfood app (`#36`, `#37`).

## [0.8.0] - 2026-11-23

**Slice 8 — Engine Contract v7 & Box Contract v10**

### Added

- **Daily-driver TypeScript subset & pure stdlib**: Added `interface`, C-style `for (;;)`, `switch`, optional chaining `?.`, array/object spread `...`, `in`, `++`/`--`, compound assignments, `JSON.stringify`, `Object.keys`, `Math.*`, `Number.*`, `parseInt`, `parseFloat`, and 26 pure string/array/map methods within the 41-opcode VM (`#31`).
- **Standalone HTTP daemon (`tts-box serve`)**: Added `tts-box serve [--db=<file>] <manifest>` with graceful `SIGTERM`/`SIGINT` drain, `Transfer-Encoding: chunked`, `parse: "json"`, and `TTS_BOX_LOG_HTTP` access logging (`#32`).
- **MCP `2025-03-26` tool schemas & macOS `tts` support**: Added root `"type": "object"` closed union schemas, JSDoc tool descriptions, modular `tts-box` host/listen architecture, cross-platform macOS `tts` build gating, and the `examples/ops-desk` daily-driver dogfood app (`#30`, `#32`, `#33`).

## [0.7.0] - 2026-11-23

**Slice 7 — Engine Contract v6 & Box Contract v9**

### Added

- **Transactional state invariants & phantom taint labels**: Added `export function invariant(state)` with pre-turn rollback (`invariant_violated`) and zero-cost `& { readonly __label?: "<tag>" }` phantom brands (`#27`).
- **First-class simulator (`tts sim`)**: Added `tts sim` with type-directed `MessageType` synthesis, malformed-input injection, preemptive `--fuel` equivalence checking, and manifest capability fault fuzzing (`#28`).
- **Z3 SMT verifier (`tts prove`) & Lean 4 `Verify.lean`**: Added push-button Z3 proofs (`init_invariant`, `handle_no_panic`, `inductive_invariant`), crossing taint & explicit sanitizer verification, portable `--cert` Markdown certificates, and Lean 4 `rollback_preserves_invariant`, `inductive_vc_sound`, and `taint_crossing_noninterference` proofs (`#29`).

## [0.6.0] - 2026-11-22

**Slice 6 — Engine Contract v5 & Box Contract v8**

### Added

- **Inbound HTTP/1.1 `listen`, monotonic `timer` & `snapshot`**: Added non-blocking host HTTP/1.1 listeners, deterministic host-scheduled `timer` wakeups (keeping clocks out of `tts`), and the `tts run` `snapshot` command (`#25`).
- **Write-before-effect SQLite WAL durability & `replay`**: Added `--db=<file>` synchronous SQLite WAL turn/snapshot persistence, `@tsmodel` crash-recovery spec (`specs/durability.ts`), and offline time-travel `tts-box replay` (`#26`).

## [0.5.0] - 2026-11-22

**Slices 5A & 5B — Engine Contract v3–v4 & Box Contract v6–v7**

### Added

- **Actor lifecycle, `pools`, `peers` & supervision**: Added `tts run` `stop` with generational `--names` reclamation (`#21`), multi-hop `peer` calls, on-demand `<pool>:<key>` actor pools (100k scale), and bounded-backoff box supervision (`#22`).
- **`Map<string, V>`, TypeScript ergonomics, module bundler & `aarch64`**: Added `Tag::Map` with Verus/Lean proofs and UTF-16 built-ins (41 opcodes, `#23`), templates, destructuring, `for … of`, `??`, `?:`, relative `.ts` module bundling, `<file>:<line>:<col>` diagnostics, and 64-bit `aarch64` seccomp-BPF (`#24`).

## [0.4.0] - 2026-11-21

**Horizon 1 / Slice 4 — Engine Contract v2 & Box Contract v5**

### Added

- **Verified `tts-kernel` & multi-prover foundation**: Extracted `crates/tts-kernel` with `cargo-atlas` stage ratchets, `@tsmodel` specs, Kani harnesses (`#15`), Verus unbounded allocator/region/object proofs (`#16`), and Lean 4 `NanBox`, `Crossing`, `StackSafety`, and `Preemption` proofs (`0 sorryAx`, `#17`).
- **Armored `add`, port-scoped Landlock, brokered HTTPS, `mcp` & Shai-Hulud red-team**: Added `tts-box add` (7-day release-age cooldown, `adapter.mjs`), URL-pinned `install` stamps (`#18`), Landlock v6 `connectTcp`/`bindTcp`, workspace/`$HOME`/`.git` write guards, post-DNS SSRF/IMDS-checked outbound HTTPS (`#19`), stdio `tts-box mcp`, and the Shai-Hulud npm worm red-team suite (`#20`).

## [0.3.0] - 2026-11-19

**Slice 3 — Engine Contract v2 & Box Contract v4**

### Added

- **Preemptible crossing type validator**: Added fuel-metered structural `MessageType` checking (`src/runtime/check.rs`, matching `contract/fits.mjs`) rejecting malformed caller and box payloads with `bad_message` before user code runs, plus Slice 3 R12–R14 benchmarks (`#12`).

## [0.2.0] - 2026-11-18

**Slice 2 — Engine Contract v1 & Box Contract v1–v3**

### Added

- **Locked npm capability boxes (`tts-box`)**: Added `tts-box run`, `install`, `host`, and `status` with Landlock v6+, 64-bit `x86_64` seccomp-BPF, descriptor/core-dump limits, `OOMScoreAdj=1000`, per-box user `systemd` cgroup v2 memory/task/CPU scopes, symlink-aware binary/unit write guards, and the `--host` adversarial box simulator (`#6`–`#10`).

## [0.1.0] - 2026-11-16

**Slice 1 — Engine Contract v1**

### Added

- **Strict TypeScript engine (`tts`)**: Added `tts run`, `tts check`, and `tts --version`, compiling deterministic prototype-free TypeScript to a bytecode VM with buddy-allocated capped process regions, `MADV_DONTNEED` reuse clearing, instruction-fuel preemption fairness, Node 24 differential `corpus/` + `contract/smoke` suites, and the 100-seed adversarial simulator (`#1`–`#5`).
