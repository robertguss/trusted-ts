# Pre-1.0 Full-Surface Security Audit (Baseline at `v0.27.0`)

**Audit Date**: 2026-12-09<br>
**Target Baseline**: `trusted-ts` `v0.27.0` (Pre-1.0 — Engine Contract v25 / Box Contract v32)<br>
**Scope**: Full 9-crate Rust workspace (`tts-kernel`, `tts-wal`, `tts-engine`, `tts-prove`, `tts`, plus 4 non-core library crates `tts-dx`, `tts-studio`, `tts-vm`, and `tts-lsp`, shipping **2 core binaries**: `tts` and in-process `tts-box`), standalone `@trusted-ts/vm` Node.js N-API crate (`packages/vm/`), `entry.mjs` + built-in `bridge.mjs` box runtime, SQLite WAL durability, host HTTP/TLS/SSE/MCP/Code Mode/KV/Crypto edge, Ed25519 boot attestation, Linux Landlock/seccomp/cgroup and macOS Seatbelt sandboxes, supply-chain tooling (`add`/`audit`/`install`/`cage`), and release packaging (`scripts/package-release.sh`, `scripts/install.sh`).

---

## Executive Summary

**Verdict: PASS on current `v0.27.0` Phase 4 surface (0 Critical, 0 High, 0 Open P0 Findings).** This audit is updated continuously across pre-1.0 development and will be re-verified before any future `v1.0.0` cut.

Every trust boundary in `trusted-ts` is backed by defense-in-depth enforcement, zero undocumented `unsafe` blocks (`87` sites in workspace `crates/` and `src/` outside Kani, `2` Kani sites, `74` sites in `tests/`, plus `19` N-API C FFI sites in standalone `packages/vm/native/`, enforced by `[workspace.lints]` `unsafe_op_in_unsafe_fn = "deny"` and `clippy::undocumented_unsafe_blocks = "deny"`), mechanized proofs (**Verus `149` verified**, **Lean 4 `0 sorryAx`**, **Kani `20 / 20`**, **`@tsmodel` `7 / 7`**), `>= 90%` workspace line coverage gate (`cargo llvm-cov`), `deslop-please: ok`, `0` `cargo atlas` violations, and full `contract/*.test.mjs` conformance across Linux and macOS.

---

## 1. Supply-Chain & Workspace Dependency Hygiene

Audited via `cargo metadata --locked --format-version 1` and workspace `Cargo.toml` manifests:

| Crate | Direct Runtime Dependencies | Pinning & Isolation Policy |
| :--- | :--- | :--- |
| **`tts-kernel`** | `libc = "=0.2.191"` (**1**) | Zero other deps; shared pure-Rust `crypto.rs` (SHA-256, HMAC-SHA256, `ct_eq`, strict Base64) and `regex_nfa.rs` (Thompson NFA) live inside `tts-kernel`. |
| **`tts-wal`** | `tts-kernel`, `rusqlite = "=0.43.0"` (`bundled`, `cache`) | Core SQLite WAL persistence (`WalStore`, `WalReader`, `StrictVerifyReader`, group commit, SHA-256 chain) decoupled from CLI/sandbox. |
| **`tts-engine`** | `libc`, `oxc_{allocator,ast,parser,span,syntax}` (`=0.158.0`), `ryu-js = "=1.0.3"` (**7**) | Zero SQLite, TLS, HTTP, or OS-sandbox dependencies; compiles and executes strict TypeScript with zero I/O (both in `tts` and in-process inside `tts-box`). |
| **`tts-prove`** | None (**0** external crates; depends only on `tts-kernel`, `tts-engine`) | `100%` safe Rust (`0` `unsafe` blocks); drives external `z3` over stdin/stdout pipes. |
| **`tts-dx` / `tts-studio` / `tts-vm` / `tts-lsp`** | Internal workspace crates only (**0** new external runtime deps) | Non-core library-only companion crates (`100%` safe Rust, `0` `unsafe` blocks) linked into `tts-box` (`sync`, `shadow`, `bisect`, `repro`, loopback `studio`, Code Mode preamble/policy) and `tts` (`tts eval`, `tts lsp`). |
| **`tts` / `tts-box`** | Above internal crates + `rustls = "=0.23.46"` (`ring`), `rustls-native-certs = "=0.8.5"`, `rustls-pki-types = "=1.16.0"`, Linux-only `landlock = "=0.4.7"` | Exact `=` version pinning on direct third-party runtime dependencies; CycloneDX 1.5 SBOM (`*.sbom.cdx.json`) generated per 2-binary release. |

Release distribution integrity:
- `scripts/package-release.sh` builds the **2 core release binaries (`tts` and `tts-box`)** with `--locked --release` plus the companion `@trusted-ts/vm` N-API tarball (`trusted-ts-vm-<tag>-<target>.tar.gz` via `--locked --profile release-napi`), asserts `tts --version` and `tts-box --version` match the exact 40-char `HEAD` SHA, runs `contract/smoke/run.mjs` and `packages/vm/test/vm.test.mjs`, writes deterministic archives + CycloneDX 1.5 SBOM + `SHA256SUMS`, and verifies `sha256sum -c SHA256SUMS`.
- `scripts/install.sh` verifies SHA-256 against `SHA256SUMS` **before** extracting any file (verified with a tampered-checksum negative control returning `exit 1` with zero extracted files).

---

## 2. Trust Boundary 1 — `tts-kernel` Memory, NaN-Boxing & `unsafe` Audit

All **`163` workspace `unsafe` blocks** (`87` in `crates/` and `src/` outside Kani, `2` in Kani, and `74` in `tests/`, plus `19` N-API C FFI blocks in standalone `packages/vm/native/`) carry `// SAFETY:` proof comments enforced at compile time (`clippy::undocumented_unsafe_blocks = "deny"`):

| Module | `unsafe` Blocks | Audited Scope & Proof Coverage |
| :--- | ---: | :--- |
| `crates/tts-kernel/src/region.rs` | `13` | OS page discovery, aligned `mmap` reservation and `munmap` trimming, `madvise(MADV_DONTNEED)` / POSIX `mmap(MAP_FIXED)` zero-page reset, partial-page zeroing, and heap/stack word accesses. Verus covers region word bounds and buddy block alignment. Kani covers bounded heap/stack separation and buddy allocation. |
| `crates/tts-kernel/src/object.rs` | `6` | Bounded `from_raw_parts` / `copy_nonoverlapping` within allocated `Region` words (Verus marks helper `external`/`external_body` trusted wrappers + Kani covers `kani_object_chunk_set_get_consistency`, `kani_object_utf16_str_join_and_slice`, `kani_array_push_bounds_and_len`, `kani_map_*`). |
| `crates/tts-kernel/src/image.rs` | `1` | UTF-16 slice view over validated `Image` word buffer. |
| `crates/tts-kernel/src/crypto.rs` | `1` | `String::from_utf8_unchecked` in `encode_base64` over ASCII `LUT`/`b'='` (`ct_eq` itself uses safe `core::hint::black_box`). Proved by Kani `kani_crypto_sha256_hmac_ct_eq_properties` + NIST/RFC 4231 vectors. |
| `crates/tts-kernel/src/kani_proofs.rs` | `2` | ASCII conversion and an element-by-element UTF-16 copy model for CBMC (Kani-only). |
| `crates/tts-engine/src/runtime/{io,mod,server}.rs` | `4` | `ManuallyDrop<File>` over `STDIN_FILENO`/`STDOUT_FILENO`, `poll`, and Linux `prctl(PR_SET_THP_DISABLE, 1)` in both `runtime::serve` and `Runtime::headless` (keeping in-process `tts-box` `VmHWM` under `32 MiB`). |
| `crates/tts-prove/**`, `tts-wal/**`, `tts-dx/**`, `tts-studio/**`, `tts-vm/**`, `tts-lsp/**` | **`0`** | `100%` safe Rust. |
| `src/bin/tts-box/sandbox/{lock,filter,cgroup,seatbelt_darwin}.rs` | `31` | Linux sandbox (`21` blocks: Landlock, seccomp, process setup, limits, and cgroup operations) and macOS Seatbelt (`10` blocks: Seatbelt FFI, descriptor closure, resource limits, and `proc_pid_rusage` physical-footprint sampling). 64-bit seccomp BPF verified for both `x86_64` and `aarch64` by `3` Kani harnesses (`cbpf_matches_64bit_spec_in_every_mode_*`, `never_list_is_always_refused_with_enosys`). |
| `src/bin/tts-box/{host,listen,peer,cli/{dev,watch,doctor}}` | `31` | Non-blocking pipe/socket/TLS `read`/`write`/`poll`/`shutdown`, `pipe2`/`FD_CLOEXEC`, `getrandom`/`arc4random_buf` 128-bit session IDs, Linux `inotify` (`6`), self-pipe `SIGINT`/`SIGTERM`/`SIGHUP` handlers, and `tts-box dev` child `SIGTERM`. **`0` `unsafe` blocks** in `attest/**`, `host/{codemode,kv_overlay,kv_crypto}.rs`, `cli/cage.rs`, `listen/{sse,cidr,auth}.rs`, `net/{http,http_pool,http_cb}.rs`, `pkg/**`, and `compiler/**`. |
| `packages/vm/native/src/**` | `19` | Zero-dependency Node-API v8 C FFI wrappers over safe `tts-vm` with `panic = "unwind"` + `catch_unwind` FFI guards. |

**Finding**: No unverified pointer arithmetic, no ambient transmutations, and NaN-tag isolation across `Tag::Obj`, `Tag::Map` (`MAP_BIT = 1 << 47`), and `Tag::Set` (`SET_BIT = 1 << 46`) is mechanized in both Verus and Lean 4 (`NanBox.lean`).

---

## 3. Trust Boundary 2 — Strict TypeScript Compiler, VM Fairness & ReDoS Immunity

- **Strict allow-list ("refused unless listed")**: `crates/tts-engine/src/compiler/check/allow.rs` rejects `eval`, `Function`, prototype access (`__proto__`, `constructor`, `prototype`), classes, `this`, global clocks/env/I/O, dynamic `new RegExp(...)`, regex lookarounds/backreferences, and nesting above contract depth bounds.
- **VM Ceiling & Stack Safety**: **`41` opcodes** (`<= 45` ceiling), verified by static bytecode stack/handler verifier (`crates/tts-kernel/src/bytecode.rs`) and Lean 4 `StackSafety.lean` (`emitter_frame_bound`, `unwindFrames_preserves_inv`, `stepMach_preserves_inv`, `runMachTrace_stack_safe`).
- **Uncatchable Sandbox Faults**: `End::Memory`, `End::Stack`, `End::Unsupported`, and fuel preemption bypass every `try`/`catch`/`finally` handler (verified in `tests/slice13_exceptions.rs`, `tests/slice17_engine_v16.rs`, and `Verify.lean`).
- **CPU Fairness & ReDoS Immunity**:
  - Fuel-metered interpreter, copier, structural message checker, and Thompson NFA PikeVM (`<= 256` states, `<= 9` captures; Kani `kani_regex_nfa_compile_bounded_and_valid`).
  - Measured `0.049 ms` p50 / `0.159 ms` p99 honest-turn latency beside dual infinite-loop + allocation-churn neighbours (`docs/benchmarks-v0.10.0.md`), and `0.093 ms` on `/^(a+)+$/.test("a".repeat(100) + "!")` vs `11,911 ms` on 28 `'a'`s in Node V8 (`docs/benchmarks-v0.22.0.md`, `tests/slice23_v022_fuzz_and_redteam.rs`).
- **Differential & Simulator Assurance**: `contract/smoke` + `contract/compare.mjs corpus` (`20/20`) + `tests/slice19_fuzz_and_soak.rs` + `tests/slice23_v022_fuzz_and_redteam.rs` + `sim/run.mjs --seeds=1..100` (`0` divergences vs Node reference driver).

---

## 4. Trust Boundary 3 — Z3 Prover, Explicit-Flow Taint & Proof Cache

- **Mechanized Soundness (`lean/TtsProofs/Verify.lean`, `0 sorryAx`, standalone abstract transition/VC models)**:
  1. `rollback_preserves_invariant` — transactional rollback preserves `invariant(state)` across arbitrary traces.
  2. `inductive_vc_sound` — `init_invariant` + `handle_no_panic` + `inductive_invariant` imply zero faults and zero rollbacks.
  3. `taint_crossing_noninterference` — the abstract explicit-flow model proves crossing non-interference assuming sanitizers actually redact the protected data. `/** @sanitizer */` authorizes declassification; the prover does not verify redaction. The model excludes implicit control-flow channels.
  4. `hoare_loop_sound` — Floyd-Hoare `/** @invariant ... */` Initiation/Consecution/Body No-Panic obligations imply fault-free loops for arbitrary iteration counts.
  5. `cps_frame_isolation_sound` — `async` CPS frames isolate per-turn `workingState` and restore identically on `invariant_violated`.
  6. `migrate_preserves_invariant_sound` — `migrate_no_panic` + `migrate_preserves_invariant` guarantee guarded schema migration succeeds and preserves `inv`.
  7. `serial_workflow_no_lost_update` — a matching resume commits the active workflow before the next trigger starts on its state.
- **`VERIFIED`-Only Proof Cache (`crates/tts-prove/src/cache/`, `tts-prove-cache-v13`)**:
  - Content-addressed by `SHA-256` over format tag, `TTS_COMMIT`, exact `z3 --version`, `--unwind`, `--timeout`, sorted canonical transitive `.ts` paths + source digests, and actor capability/taint manifest slices.
  - Never caches `FALSIFIED`, `UNKNOWN`, or `TAINT_REFUSED` results (verified by `tests/slice12_prove_and_stdlib.rs` and `tests/phase4_4_vericoding_lsp_attest.rs`).
- **Cryptographic Boot Attestation (`src/bin/tts-box/attest/`)**:
  - `tts-box attest` signs `tts-proof-attestation-v1` with Ed25519 over canonical JSON binding manifest, transitive actor sources, Z3/taint proof obligations, and OSV-audited box stamps; `--require-attest=<file>` verifies fail-closed on startup (before creating WAL DB or binding sockets) and `SIGHUP`, supporting zero-downtime key rotation via `TTS_ATTEST_PUBKEY` / `TTS_ATTEST_PREV_PUBKEY`.

---

## 5. Trust Boundary 4 — Sandbox & Supply-Chain Containment

- **Fail-closed platform gate** (`src/bin/tts-box/pkg/lockfile.rs`, `config/mod.rs`). Box commands and manifests with non-empty `boxes` use Landlock and seccomp on Linux and `macos-seatbelt` on macOS. Unsupported platforms refuse box execution with exit 2. The [security model](security-model.md) describes the macOS same-UID boundary.
- **Pre-Exec Hardening (`src/bin/tts-box/sandbox/{lock,filter,cgroup,seatbelt,seatbelt_darwin}.rs`, `tests/lock.rs`, `tests/phase3_1_linux_sandbox_portability.rs`, `tests/phase3_2_macos_seatbelt.rs`)**:
  - On Linux: refuses execution as `root` (`uid/euid == 0`), clears Linux capabilities before seccomp, refuses TTY on `fd 0..2`, enforces requested `limits.minLandlockAbi` (default ABI 1+, ABI 4+ for npm install & port-scoped TCP grants), applies env allow-listing, `close_range(3, u32::MAX)`, `setsid()`, `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_CORE=0`, `PR_SET_NO_NEW_PRIVS`, 64-bit seccomp-BPF allowlist, and delegated cgroup v2, user systemd, or container resource bounds.
  - On macOS: enforces default-deny `macos-seatbelt` (filesystem, socket, no-fork/exec confinement, scrubbed env, closed FDs, `RLIMIT_CORE=0`) paired with a V8 heap cap and host-side `proc_pid_rusage` physical-footprint watchdog.
- **Write-Path Guards (`src/bin/tts-box/config/mod.rs`, `sandbox/group.rs`)**: Blocks box write grants into `$HOME`, `.git`, workspace files, `listen[].tls`, `http[].tls`, attestation files, and user systemd unit dirs.
- **Supply-Chain, Built-in Bridges & `app/**` Hardening (`src/bin/tts-box/pkg/{add,audit,install,lockfile}.rs`, `cli/cage.rs`, `bridge.mjs`)**:
  - `npm` runs inside the install lock with `--ignore-scripts`, `--no-bin-links`, `--allow-git=none`, `--allow-remote=none`, and a default 7-day release-age cooldown.
  - `optional_app` opens directories/files with `O_NOFOLLOW`, rejecting symlinks, dotfiles (`.env`, `.git`), `node_modules`, disallowed extensions, empty `app/`, depth `> 8`, `> 256` files, and `> 16 MiB` total size (`tests/slice23_v022_fuzz_and_redteam.rs`, `tests/phase4_3_cage_and_bridges.rs`).
  - Canonical `.stamp` SHA-256 binds `package-lock.json`, optional `adapter.mjs` or `bridge.json`, and sorted `app/**` hashes before launch and before every supervisor restart (`specs/supervision.ts`).
  - Verified live against Shai-Hulud-style credential/FS/network/OOM attacks in `tests/mcp_and_shai_hulud.rs`, `tests/slice22_frameworks_and_box_v22.rs`, and `tests/phase4_3_cage_and_bridges.rs`.

---

## 6. Trust Boundary 5 — Network Edge, Secrets, KV/Crypto, SSE & SQLite WAL

| Control | Implementation & Audited Evidence |
| :--- | :--- |
| **TLS / mTLS & `SIGHUP` Reload** | `O_NOFOLLOW` PEM loading rejects symlinks and world-readable private keys (`mode & 0o004 != 0`); `SIGHUP` stages inbound/outbound TLS PEMs + `allowCidrs` + `trustedProxies` atomically, flushes idle `keepAlive` pools with dispatch-time `tls_gen` guards, and fails closed across all listeners/origins on any error (`tests/slice12`, `slice14`, `slice16`, `slice19`, `slice21`). |
| **Spoof-Proof `trustedProxies` & Header-Stage `allowCidrs`** | Ignores `X-Forwarded-For` unless normalized socket peer IP matches `trustedProxies`; scans right-to-left failing closed to socket peer IP on malformed hops; enforces `allowCidrs` (`403` `ip_denied`) on header completion before body decoding/`maxBodyBytes`, CORS, auth, rateLimit, and routes (`tests/slice18`, `slice20`, `slice21`). |
| **Route Policy & Constant-Time Dual-Secret Auth** | `listen[].routes` enforces segment-boundary prefix matching, per-route `auth`/`rateLimit` overrides, listener-level `401` before `404` on unmatched paths, and constant-time non-short-circuiting `env`/`prevEnv` verification via `tts_kernel::crypto::ct_eq` (`tests/slice16`, `slice21`). |
| **Secret Scrubbing (`auth`, `http[]`, & `crypto[]`)** | All `listen[].auth`, `routes[].auth`, `http[].secret_envs`, and `crypto[]` `env`/`prevEnv` variables are scrubbed from child box environments (`host/core.rs`, verified against Linux `/proc/<pid>/environ` in `tests/slice24_box_v23_kv_crypto.rs`), unavailable to in-process `tts-engine`, redacted in `Debug`, `doctor`, and `--log-format=json`, and never written to SQLite WAL. |
| **Outbound HTTP/1.1 & Inbound Hardening** | Outbound `http` handles `1xx` interims cleanly (`101` rejected without pooling), rejects `TE + CL` / non-chunked `TE` / `+`-signed framing, refreshes per-syscall `SO_RCVTIMEO`/`SO_SNDTIMEO`, bounds live worker threads (`LiveWorkerPermit`), enforces post-DNS SSRF/IMDS blocks, idempotent-only retries, and circuit breakers; inbound HTTP/TLS caps `uncounted_open` flood `503`/`Draining` sockets before TLS alloc, drives TLS `503` handshakes without `POLLOUT` spinning, decodes chunked bodies in `O(N)`, supports `Expect: 100-continue`, uses `O(1)` LRU IP rate-limit buckets, and promotes active MCP sessions to MRU (`tests/phase0_consolidation_and_wire.rs`, `tests/slice10`, `slice17`, `slice18`, `slice20`). |
| **Durable `wal_kv`, `schedule[]`, & `SIGKILL` Durability** | Atomic SQLite WAL (`synchronous = FULL`) write-before-effect persistence across `wal_turns`, `wal_snapshots`, `wal_meta` (`schedule:<name>` monotonic ticks), and `wal_kv` (`maxKeys`, `maxValueBytes`, `maxTotalBytes`, `1..=512`-byte keys); turn/snapshot/chain/compaction protocol checked by `@tsmodel` `specs/durability.ts`, and `schedule[]`/`wal_kv`/`migrate` recovery verified by `SIGKILL` integration suites (`tests/durable_actors.rs`, `tests/phase2_wal_chain_and_migrate.rs`, `tests/slice19`, `slice21`, `slice24`), `wal backup` (`VACUUM INTO`), and `wal verify --json`. |
| **HTTP SSE Streaming (`sse` & `streamBox`)** | Strict CR/LF/NUL rejection in SSE `event`/`id` fields and `streamIterable` item validation in `entry.mjs` (`error: "bad_value"` + `<= 1 MiB` buffer cap without crashing box), mutually exclusive body/`bodyBase64`/`sse`/`streamBox`, per-actor box authorization (`502`), `waiting` cap over `open + streams`, immediate disconnect abort, and clean teardown (`tests/slice25_sse_streaming.rs`, `tests/phase0_consolidation_and_wire.rs`). |
| **Verified Code Mode (`codemode`)** | Pre-execution `__label` taint gate blocks secret exfiltration before instruction `0` (`fuelUsed: 0`), host-edge `http[]`/`crypto[]` secrets stay isolated, `Caps.kv` overlay rolls back atomically on throw/fuel/memory/timeout (`rolledBack: true`), and `kind = "codemode"` turns are hash-chained in SQLite WAL and verified by `wal verify` (`tests/phase4_2_codemode.rs`, `contract/box-v32-codemode.test.mjs`). |
| **Checked Watch Reload (`tts-box dev`)** | Runs `tts check` before initial start and every edit reload (never replaces a healthy server on syntax/type error); Linux and macOS box fast-sync runs `audit --offline` + `pkg::lockfile::{optional_entry,optional_app}` (`O_NOFOLLOW` + all `app/**` rules) + atomic `.stamp` update while preserving full platform sandbox isolation (`tests/slice25_init_and_dev.rs`, `tests/phase4_3_cage_and_bridges.rs`). |

---

## 7. Residual Risks & Explicit Non-Goals

Consistent with [SECURITY.md](../SECURITY.md):
1. Compromised host kernel, hardware, or same-UID/`root` host attackers remain outside the user-space sandbox boundary.
2. Microarchitectural / speculative-execution side channels (Spectre/MDS) are not mitigated by the software VM.
3. Operators remain responsible for host disk quotas (`--db` WAL with `limits.compactEvery`) and upstream L3/L4 volumetric DDoS mitigation.

---

## 8. Audit Sign-Off Matrix (`v0.27.0` Phase 4 Pre-1.0)

| Gate | Result |
| :--- | :--- |
| `cargo fmt --check`, `clippy --workspace --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc` | **PASS** |
| `cargo test --workspace --locked` + `cargo test --doc` | **PASS** |
| `cargo llvm-cov --workspace --fail-under-lines 90` | **`>= 90%` lines** |
| `cargo atlas policy` & `stages` (`5` core crates, acyclic `9`-crate DAG) | **PASS (`0` violations)** |
| `deslop-please --allow .deslop-please.allow` | **`ok`** (`0` unallowlisted errors) |
| `./scripts/verify-verus.sh` | **`149` verified (`0` errors)** |
| `./scripts/verify-lean.sh` | **PASS (`0 sorryAx`)** |
| `cargo kani -p tts-kernel` | **`20 / 20` harnesses verified** |
| `./specs/node_modules/.bin/tsmodel check` | **`7 / 7` protocol specs (`0` stale anchors)** |
| `npm test` (full Engine v25 + Box v32 contract suites) & `packages/vm/test/vm.test.mjs` | **PASS** |
| `scripts/package-release.sh` (core + `@trusted-ts/vm`) & `scripts/check-clean-room.sh` | **PASS** |
