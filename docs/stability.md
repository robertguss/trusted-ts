# `trusted-ts` Stability & Compatibility Policy (Draft — Pre-1.0)

> **Status: DRAFT (Pre-1.0).** `trusted-ts` is still in active `0.x` development while undergoing real-world Node framework, npm library, and production-app testing. Contracts are **not yet frozen** for `1.0` and will continue evolving cleanly under bumped contract version numbers until real-world ecosystem validation is complete.

This document defines the planned `v1.0` Semantic Versioning (`SemVer 2.0.0`) guarantees, deprecation policy, and `1.0` graduation criteria for `trusted-ts` (`tts` and `tts-box`).

---

## 1. Current Pre-1.0 Contract Baseline (`v0.27.0`)

Before freezing a future **`v1.0`** baseline, `v0.27.0` tracks the following normative contracts:

| Contract | Current Baseline | Specification | Verification Suite |
| :--- | :--- | :--- | :--- |
| **Engine Contract** | **v25** | [contract/contract.md](../contract/contract.md) | `contract/*.test.mjs` + `contract/smoke/` + `contract/compare.mjs` |
| **Box Contract** | **v32** | [contract/boxes.md](../contract/boxes.md) | `contract/box-*.test.mjs` + `tests/slice*.rs` + `tests/phase*.rs` |

Between any future `v1.0.0-rc.1` and `v1.0.0`, only bug fixes, security fixes, documentation improvements, and packaging/release refinements may land; **no breaking changes** to the frozen Engine or Box Contract are permitted without issuing a new release candidate and updating the conformance suite first.

---

## 2. What Is Covered by `1.x` Backwards Compatibility

Across all `1.x.y` releases (`MINOR` and `PATCH` bumps under SemVer 2.0.0):

### 2.1 `tts` Language Subset & Semantics
- Any TypeScript program accepted by `tts check`, `tts eval`, and `tts run` in `v1.0.0` (Engine Contract v25+) continues to compile and produce identical replies, state transitions, error codes, and `invariant(state)` rollbacks in all `1.x` releases.
- New language constructs, built-ins, or `Caps` operations may be **added** in `1.MINOR.0` releases only when they preserve strict `"refused unless listed"` determinism and do not alter the semantics of existing valid programs.
- **Security bug fixes** (e.g., closing a sound-checking hole or rejecting a previously mis-accepted unsafe construct) may tighten acceptance in a `1.x.y` patch release with an explicit note in `CHANGELOG.md` and `SECURITY.md`.

### 2.2 CLI Surface & Exit Codes
- **Subcommands**:
  - `tts`: `run`, `eval`, `check`, `test`, `sim`, `prove`, `lsp`, `--help` / `-h`, `--version`.
  - `tts-box`: `init`, `cage`, `attest`, `codemode`, `dev`, `doctor`, `add`, `audit`, `install`, `run`, `host`, `serve`, `mcp`, `replay`, `sync`, `shadow`, `bisect`, `repro`, `studio`, `status`, `wal status`, `wal compact`, `wal backup`, `wal verify`, `--help` / `-h`, `--version`.
- **Exit Codes**:
  - `0`: success / clean pass / verified.
  - `1`: domain/verification failure (test failure, `tts eval` runtime/taint/typecheck failure, `tts prove` `FALSIFIED` / `UNKNOWN` / `TAINT_REFUSED`, `tts-box audit` OSV advisories found, `tts-box doctor` failing check, `tts-box wal verify` mismatch).
  - `2`: usage error, refusal, missing prerequisite, failed `--require-attest` verification, or an unsupported sandbox command, manifest, or platform-specific flag. Linux uses Landlock and seccomp, and macOS uses `macos-seatbelt`.
- Existing CLI flags (`--json`, `--sarif`, `--cache`, `--cert`, `--emit-test`, `--jobs`, `--compare-node`, `--db`, `--log-format`, `--template`, `--box-src`, `--offline`, `--osv-file`, `--osv-url`, `--keep-snapshots`, `--seeds`, `--cap`, `--alloc`, `--total`, `--fuel`, `--depth`, `--line`, `--timeout`, `--unwind`, `--input`, `--prelude`, `--allow-reply-labels`, `--keygen`, `--out`, `--require-attest`, `--attest-pubkey`, `--attest-pubkey-env`, `--attest-prev-pubkey-env`, `--attest-key-env`, `--no-install`) keep their names, flag syntax, and default behavior throughout `1.x`.

### 2.3 Machine-Readable Wire & Report Schemas
- **Line Protocol** (`tts run`, `tts-box host`, `tts-box codemode`): NDJSON request/reply/crossing envelopes (`spawn`, `send`, `stop`, `snapshot`, `from: "caller" | "listen" | "schedule" | "peer" | "box" | "http" | "timer" | "kv" | "crypto"`) are backwards-compatible across `1.x`. New optional fields may be added additively; existing field names, types, and error strings (`bad_message`, `bad_answer`, `invariant_violated`, `too_large`, `box_dead`, `timeout`, `circuit_open`, `denied`, `quota_exceeded`, etc.) will not change incompatibly.
- **Diagnostics & Reports**:
  - `tts check --json`: `{ "ok": boolean, "diagnostics": [...] }`.
  - `tts eval`: `{ "ok": boolean, "result"|"error", "code"?, "fuelUsed": number, "peakBytes": number }`.
  - `tts test --json`: `{ "passed": number, "failed": number, "tests": [...] }`.
  - `tts prove --json`: `{ "ok": boolean, "cached": number, "actors": [...] }` (including optional `candidateInvariants`).
  - `tts prove --sarif=<file>`: **SARIF 2.1.0** with stable rule IDs `TTS001`–`TTS006`.
  - `tts-box attest`: canonical `tts-proof-attestation-v1` JSON signed with Ed25519.
  - `tts-box doctor --json`, `tts-box wal status`, `tts-box wal backup`, `tts-box wal compact`, `tts-box wal verify --json`, `tts-box audit`: stable JSON keys; new keys are strictly additive.
- **Proof Cache Format (`--cache` / `TTS_PROVE_CACHE`)**: Cache keys include an explicit format version tag (`tts-prove-cache-v13`), exact `TTS_COMMIT`, and exact `z3 --version`. Upgrading `tts` safely misses stale cache entries without corrupting or reusing incompatible entries; **only `VERIFIED`** verdicts are ever cached.

### 2.4 `manifest.json` Schema
- All valid Box Contract v32 manifests (`processes`, `pools`, `boxes`, `listen`, `http`, `kv`, `crypto`, `schedule`, `codemode`, `limits`) continue to validate and run with identical defaults throughout `1.x`.
- Strict unknown-field rejection (`exit 2`) remains enforced for typo safety; new manifest keys introduced in `1.MINOR.0` are always optional with backwards-compatible defaults.

### 2.5 SQLite WAL Schema & Upgrades (`--db`)
- Databases written by any `1.x` release (`wal_turns`, `wal_snapshots`, `wal_timers`, `wal_meta`, `wal_kv`, including `kind = "codemode"` audit turns) remain readable and replayable by all later `1.x` releases (`tts-box serve --db`, `tts-box host --db`, `tts-box mcp --db`, `tts-box codemode --db`, `tts-box replay`, `tts-box shadow`, `tts-box bisect`, `tts-box repro`, `tts-box studio`, `tts-box wal status`, `tts-box wal backup`, `tts-box wal compact`, `tts-box wal verify`).
- Any future `1.MINOR.0` SQLite table additions must be additive (`CREATE TABLE IF NOT EXISTS ...`) so existing databases upgrade seamlessly without destructive migration.
- Operators should still capture an online atomic snapshot (`tts-box wal backup <db> <dest>`) before upgrading production deployments.

### 2.6 Prometheus `/metrics` & Structured Logs
- All **28** typed Prometheus metric families exposed on `mode: "admin"` `GET /metrics` keep their exact `tts_box_*` names, `# TYPE` (`counter`, `gauge`, `histogram`), and histogram bucket boundaries throughout `1.x`. New metric families may be appended in `1.MINOR.0`.
- Structured JSON operational log events (`--log-format=json` / `TTS_BOX_LOG_JSON=1`) preserve `ts`, `level`, `event`, and documented correlation fields (`requestId`, `traceparent`) and **never** emit secret values, auth headers, private keys, or raw request bodies.

### 2.7 Box `.stamp` Integrity & Bridge/Adapter Protocol
- Canonical SHA-256 `.stamp` digests over `package-lock.json`, optional `adapter.mjs` or `bridge.json`, and sorted `app/**` files remain stable throughout `1.x`.
- Framed `TTSF` host IPC, built-in `bridge.mjs` (`fetch` and `node-http`), and direct flag-free `entry.mjs` NDJSON request/reply and SSE streaming framing remain backwards-compatible for existing boxes.

---

## 3. What Is Explicitly Outside the `1.x` Stability Guarantee

- **Internal Rust crate APIs (`tts-kernel`, `tts-wal`, `tts-engine`, `tts-prove`, `tts-dx`, `tts-studio`, `tts-vm`, `tts-lsp`, `tts` library re-exports)**: `publish = false` workspace crates are internal implementation boundaries (`tts`, `tts-box`, and `@trusted-ts/vm` are the public interfaces).
- **Human-readable stderr prose**: Exact diagnostic wording in plain text (outside documented machine-readable error codes and `--json`/`--sarif` fields) may be improved for clarity.
- **Performance tuning & internal bytecode layout**: VM bytecode representation is in-memory only (not a serialized format); the `<= 45` VM opcode verification ceiling (currently `41`) is maintained as an engineering invariant.
- **Supported host OS / kernel minimums**: Linux sandbox features require Landlock ABI 1+ (ABI 4+ for npm installation and TCP port grants) and 64-bit `x86_64`/`aarch64` `seccomp-BPF`, supporting delegated cgroup v2, user systemd, and container resource modes. macOS (`aarch64`) supports `tts`, strict-actor `tts-box`, and local `macos-seatbelt` sandboxed npm boxes with a host-side memory watchdog.

---

## 4. Deprecation & Security Support Policy

- **Deprecation Window**: Any feature slated for removal in `2.0.0` will be documented as deprecated for at least **two minor releases** (or **6 months**, whichever is longer) before removal in a `MAJOR` release.
- **Security Fixes**: The latest `1.x` minor release receives all security patches under the coordinated disclosure timeline in [SECURITY.md](../SECURITY.md).

---

## 5. Pre-1.0 → `v1.0.0` Graduation Checklist

Before tagging a future **`v1.0.0`** (non-prerelease):

1. [ ] **Soak & External Feedback Window**: Run the final `0.x` / release candidate with zero open P0/P1 security, soundness, or contract regressions.
2. [ ] **Multi-Platform Release Artifacts**: Confirm GitHub Actions `.github/workflows/release.yml` publishes attested, checksummed core (`trusted-ts-<tag>-<target>.tar.gz`) and companion `@trusted-ts/vm` (`trusted-ts-vm-<tag>-<target>.tar.gz`) archives for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and `aarch64-apple-darwin` plus `SHA256SUMS` and CycloneDX SBOMs.
3. [ ] **Homebrew Formula Update**: Fill final release SHA-256 digests into [packaging/homebrew/trusted-ts.rb](../packaging/homebrew/trusted-ts.rb).
4. [ ] **Final Pre-Tag Gate**: Pass 100% of CI gates (`fmt`, `clippy`, `doc`, `workspace` tests, `llvm-cov >= 90%`, `cargo atlas`, `deslop-please`, `@tsmodel 7/7`, Verus `149`, Lean 4 `0 sorryAx`, Kani `20/20`, `smoke`, `corpus`, `sim`, `@trusted-ts/vm` N-API tests, and full contract suites) on the exact release commit.
