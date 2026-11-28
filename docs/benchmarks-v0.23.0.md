# `trusted-ts` `v0.23.0` Hardening, Architecture Slimming & Formal Verification Report

Measured against locked `--release` binaries (`target/release/tts` and `target/release/tts-box`) for `v0.23.0` (Slice 23 — Architecture Slimming, `tts-kernel::crypto`, Kani `18/18` & `v0.22.0` Differential/Red-Team Hardening; Engine Contract v19 and Box Contract v22 preserved unchanged, pre-1.0). For Slice 22 runtime benchmarks (`RegExp` ReDoS immunity, Hono & Express bridges, binary HTTP), see [docs/benchmarks-v0.22.0.md](benchmarks-v0.22.0.md).

## 1. Host & Toolchain Environment

| Component | Measured Configuration |
| :--- | :--- |
| **OS / Kernel** | Linux `6.12.115` `x86_64` |
| **CPU / Memory** | AMD EPYC 9554P 64-Core Processor (8 vCPUs allocated), 31 GiB RAM (`0 B` swap) |
| **Filesystem / Isolation** | Landlock ABI `v6`, Linux `seccomp` 64-bit BPF (`x86_64` / `aarch64`), systemd user cgroup v2 scopes |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)` (edition 2024, `--release --locked`) |
| **Node.js / TypeScript** | Node.js `v26.13.1`, pinned `node_modules/.bin/tsc` (`7.0.2`) |
| **Contracts** | Engine Contract v19 (`contract/contract.md`) & Box Contract v22 (`contract/boxes.md`) preserved unchanged (`41` VM opcodes, `0` new Cargo dependencies) |
| **Formal Proof & Lint Tools** | Verus `0.2026.11.02.8bf68ee`, Lean `4.36.0`, Kani `0.68.0` / CBMC `6.11.0`, `@tsmodel`, `cargo-llvm-cov`, `cargo-atlas 0.19.0`, `deslop-please` |

---

## 2. Core Workspace Architecture Slimming (`cargo atlas`, `0` `.config/architecture.toml` Edits)

Behavior-preserving deduplication across `#82` (`tts-engine`, `tts-prove`) and `#83` (`tts-kernel`, `tts` + extraction of shared `tts_kernel::crypto`) reclaimed **`2,355` core token-lines** while expanding Kani from `15` to `18` harnesses and keeping `crates/tts-engine/src/runtime/` completely untouched (`@tsmodel` `6/6` lock hashes preserved):

| Crate / Metric | `v0.22.0` | `v0.23.0` | Delta | Policy Cap | Headroom | Public Surface |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`tts-engine`** | `19,486` | **`18,584`** | **`-902`** | `19,500` | **`916`** | `222 / 250` |
| **`tts-prove`** | `9,305` | **`8,839`** | **`-466`** | `9,500` | **`661`** | `46 / 120` |
| **`tts-kernel` + `tts` (`tts-box`)** | `21,295` | **`20,308`** | **`-987`** | `21,500` (`6,500` + `15,000`) | **`1,192`** | `151 / 210` · `144 / 200` |
| **Core Total** | **`50,086`** | **`47,731`** | **`-2,355`** | **`50,500`** | **`2,769`** | **`563` (`0` graph/stage violations)** |

---

## 3. Expanded Kani Bounded Model Checking (`18 / 18` Harnesses Verified)

All 18 harnesses in `crates/tts-kernel` verified sequentially with `cargo kani -p tts-kernel` (Kani `0.68.0` / CBMC `6.11.0`, `0` failures, `0` OOMs):

| Harness Group | Harnesses | Highlights (`v0.23.0`) |
| :--- | ---: | :--- |
| **`arena::proofs`** | `2` | `bounded_buddy_never_overlaps_and_coalesces` (`4.38s`), `page_bits_refines_ordered_set` (`0.47s`) |
| **`value::proofs`** | `2` | `number_roundtrip_and_canonical_nan`, `reference_and_singleton_disjointness` (`0.13s`) |
| **`region::proofs`** | `1` | `heap_and_stack_never_alias` (`0.76s`) |
| **`seccomp::proofs`** | `3` | `never_list_is_always_refused_with_enosys` (`65.86s`), `cbpf_matches_64bit_spec_in_every_mode_{x86_64,aarch64}` (concrete program pointers preventing CBMC symbolic-dispatch blowup) |
| **`kani_proofs` (existing)** | `7` | `Map` insert/delete/resize (`27.03s` / `71.77s`), `Array` push (`50.82s`), multi-chunk `Object` (`15.90s`), `verify_function_stack` handler/catch/slice20 built-ins (`7.44s`–`13.93s`) |
| **`kani_proofs` (new in `v0.23.0`)** | **`3`** | `kani_regex_nfa_compile_bounded_and_valid` (`98.92s`), `kani_crypto_sha256_hmac_ct_eq_properties` (`43.09s`), `kani_base64_strict_roundtrip` (`58.84s`) |
| **Total** | **`18 / 18`** | **`0` failures** |

---

## 4. Differential Fuzzing, Adversarial Red-Team & Full Verification Scorecard (`v0.23.0`)

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Differential & Red-Team Suite** | `cargo test --test slice23_v022_fuzz_and_redteam` (`100` seeded regex turns + `80` URI/Base64 turns vs `contract/node-driver.mjs`, `5` ReDoS patterns up to `N = 120`, binary HTTP `parse: "base64"`/`bodyBase64`/CRLF/`413`, `10` `<source>/app/**` traversal/limit refusals + `.stamp` tamper, NIST/RFC `tts_kernel::crypto` vectors) | **`5 / 5` passed (`1.19s`, `0` divergences)** |
| **Workspace Line Coverage (`cargo llvm-cov`)** | `cargo llvm-cov --workspace --summary-only --fail-under-lines 90` (`36,379` lines, `44,201` regions, `3,474` functions) | **`91.98%` line coverage (`91.59%` functions, `89.40%` regions)** |
| **VM Opcode Ceiling** | `crates/tts-kernel/src/bytecode.rs::Op` (`<= 45` ceiling) | **`41` VM opcodes (`0` new opcodes)** |
| **Structural Lint (`deslop-please`)** | `deslop-please --allow .deslop-please.allow` | **`deslop-please: ok` (`0` unallowlisted errors)** |
| **Architecture Policy & Stages (`cargo atlas`)** | `cargo atlas policy` & `cargo atlas stages --json` | **`0` violations (`47,731 / 50,500`, `2,769` headroom)** |
| **Verus (`./scripts/verify-verus.sh`)** | Unbounded kernel `Value`, `Buddy`, `Region`, `Object`, `Array`, `Map` invariants | **`143` verified (`0` errors)** |
| **Lean 4 (`./scripts/verify-lean.sh`)** | `NanBox`, `Crossing`, `StackSafety`, `Preemption`, `Verify` (5 meta-theorems) | **Verified (`0 sorryAx`)** |
| **Kani (`cargo kani -p tts-kernel`)** | Memory, value, seccomp, `Map`/`Array`/`Object`/verifier, `regex_nfa`, `crypto`, Base64 | **`18 / 18` harnesses verified (`0` failures)** |
| **`@tsmodel` (`tsmodel check`)** | `ask`, `durability`, `flow`, `host-start`, `peers`, `supervision` | **`6 / 6` specs passing (`0` stale anchors)** |
| **Smoke, Corpus, Examples & Sim** | `contract/smoke`, `contract/compare.mjs corpus` (`20/20`), `tts test --jobs=4 --compare-node` (all 5 example test suites), `npm test`, `sim/run.mjs` (`1..100` + `--host 1..30`) | **PASS** |
| **External Conformance (`trusted-ts-checks`)** | `slices/22/conformance.mjs` (`667a5622ca3734c49bdc88305e35f2534da0caf2`) | **`42 / 42` checks passed** |
