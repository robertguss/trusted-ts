# trusted-ts

`trusted-ts` runs untrusted or AI-authored TypeScript as lightweight, preemptible, formally verifiable processes on one OS thread (`tts`), paired with zero-trust capability boxes and a durable actor host (`tts-box`).

A runaway, buggy, or compromised actor or npm dependency cannot starve its neighbours, read ungranted files or secrets, violate declared state invariants, leak tainted data across capability boundaries, or escape its declared bounds.

> **New here?** `trusted-ts` is currently **pre-1.0 (`v0.27.x`)**. Follow the 10-minute [Getting Started Guide](docs/getting-started.md), or read the [Draft `v1.0` Stability Policy](docs/stability.md) and [Pre-1.0 Security Audit](docs/security-audit-v1.0.md).

---

## Quick Install & First Project

The release installer installs `tts`, `tts-box`, and verified Z3 4.16.0. Legacy tags through `v0.26.0` have no bundled solver; see [Getting Started](docs/getting-started.md) for legacy pins. With the native checker, strict actors work without Node.js or an external TypeScript checker. The native checker takes under 5 ms in the single-file benchmark.

```sh
# Install prebuilt tts & tts-box (linux-x86_64, linux-aarch64, darwin-arm64) with SHA-256 verification
curl -fsSL https://raw.githubusercontent.com/robertguss/trusted-ts/main/scripts/install.sh | sh

# Verify host toolchain & kernel isolation
tts-box doctor

# Scaffold a verified project (basic | webhook | mcp | hono | express)
tts-box init /tmp/my-service --template=webhook
cd /tmp/my-service

# Check, unit-test, simulate, prove, and run with watch-reload
tts check --json actor.ts actor.test.ts
tts test --jobs=2 actor.test.ts
tts sim --seeds=1..20 manifest.json
tts prove --jobs=2 --sarif=prove.sarif --cert=cert.md manifest.json
WEBHOOK_SECRET="dev-secret" tts-box dev --db=./dev.db manifest.json
```

Prefer building from source? Run `cargo build --release --locked` with the pinned Rust toolchain. Sandboxed npm boxes on Linux and macOS require Node.js 22.18 or newer; installing dependencies with `tts-box add` or `install` also requires npm 11.10 or newer. See [docs/getting-started.md](docs/getting-started.md) for Homebrew, `@trusted-ts/vm`, and production deployment setup.

---

## Architecture at a Glance

`trusted-ts` splits execution across a strict capability boundary in a 9-crate Rust workspace (`tts-kernel`, `tts-wal`, `tts-engine`, `tts-prove`, and `tts` as the 5 core crates, plus 4 non-core library crates `tts-dx`, `tts-studio`, `tts-vm`, and `tts-lsp`) shipping **2 core binaries (`tts` and `tts-box`)** plus the companion `@trusted-ts/vm` Node.js N-API SDK (`packages/vm/`):

1. **`tts` — Strict TypeScript Engine, Embeddable Eval, LSP & Z3 Verifier ([Engine Contract v25](contract/contract.md))**:
   - Compiles a deterministic, prototype-free subset of standard TypeScript (`async`/`await` CPS & helper functions, schema `migrate`, `Caps.kv` & `Caps.crypto`, linear-time ReDoS-proof `RegExp` literals, `Map`/`Set`, `interface extends`, structured `try`/`catch`/`finally`, inline array HOFs, and pure stdlib built-ins) to a **`41`-opcode** bytecode VM with zero runtime I/O or syscalls.
   - Multiplexes thousands of isolated actors on one OS thread (`8.44 KiB` total `VmRSS` / `4.78 KiB` marginal per actor at 1,000 actors) with buddy-allocated virtual-memory regions, fuel preemption, structural message validation, and transactional `export function invariant(state)` rollback.
   - Ships native tooling: `tts eval` (metered single-shot strict TypeScript execution with pre-execution `__label` taint enforcement, `fuelUsed`/`peakBytes` telemetry, also embedded in Node.js via `@trusted-ts/vm` `evalTs` / `runCodeMode`), `tts check --json`, isolated-region `tts test --jobs=<n> --compare-node`, adversarial `tts sim`, zero-dependency `tts lsp` (in-memory diagnostics, background Z3 proofs, hover, and `@invariant` Quick Fixes), and push-button Z3 `tts prove` (`--jobs`, `VERIFIED`-only `--cache`, SARIF 2.1.0 `--sarif` `TTS001`–`TTS006`, `--emit-test` failing counterexample suite generation, Houdini candidate `/** @invariant ... */` hints, Floyd-Hoare loop proofs, heap-aware `__label` crossing taint checks with explicit `/** @sanitizer */` declarations, and `--cert` Markdown Proof & Capability Certificates).
2. **`tts-box` — Cross-Platform Actor Host, Verified Code Mode, Boot Attestation & Sandboxed npm Boxes ([Box Contract v32](contract/boxes.md))**:
   - **Cross-platform (Linux & macOS)**: embeds `tts-engine` in-process (zero child `tts run` pipes) and provides `init` (`basic`, `webhook`, `mcp`, `hono`, `express`), zero-glue `cage` (wrapping existing Fetch/Hono/Express/Fastify/Next.js apps via `bridge.json` without mutating source), `attest` & `--require-attest=<file>` (Ed25519-signed `tts-proof-attestation-v1` boot verification binding manifest, actor modules, Z3/taint obligations, and OSV-audited box stamps), `codemode` (stdio, `listen[].mode: "codemode"`, and MCP `execute_code` with host-edge secret injection, pre-execution `__label` taint, transactional `Caps.kv` rollback, and `kind = "codemode"` WAL audit records), `dev` checked watch-reload supervisor, `doctor`, OSV supply-chain `audit`, `sync`, `shadow`, `bisect`, `repro`, `studio` (loopback time-travel debugger), strict-actor `serve` / `host` / `mcp` (`boxes: []`, zero runtime `node` requirement), durable SQLite WAL (`--db`, background group commit, timer-safe online `limits.compactEvery`, `wal status`/`backup`/`compact`/`verify`, offline `replay`), durable `kv[]` stores with incremental quotas, edge-isolated `crypto[]` HMAC rotation (`env`/`prevEnv`, scrubbed from engine and boxes), declarative `sse` streaming, single-flight `schedule[]`, native TLS 1.2/1.3 + mTLS, fail-closed `SIGHUP` TLS + CIDR reload, `routes` with per-route `auth` & `rateLimit`, spoof-proof `trustedProxies`, `allowCidrs`, `cors`, `hsts`, outbound `http[]` pooling/retry/circuit-breaker/SSRF defense, Streamable HTTP MCP `2025-03-26`, and **28-family** Prometheus `/metrics`.
   - **Sandboxed npm boxes on Linux and macOS** (`add`, `install`, `run`, `status`, `cage`, non-empty `boxes`). Run Hono, Express, Fastify, Next.js, and other npm packages with lockfile-pinned dependencies, built-in `bridge.json` / `bridge.mjs` Fetch and Node-HTTP bridges (zero custom `adapter.mjs` required), disabled install scripts, release-age cooldown, and canonical stamps. Linux uses Landlock and seccomp-BPF with delegated cgroup v2, user systemd, or container bounds. macOS uses the local `macos-seatbelt` sandbox with a host-side memory watchdog. Framed host IPC isolates individual request timeouts and oversized replies. Reinstall boxes created before framed IPC to update their entry files.

---

## Core Guarantees & Formal Verification

| Guarantee | Mechanism | Verified Evidence |
| :--- | :--- | :--- |
| **Memory & NaN-box safety** | Disjoint buddy-allocated actor regions, `MADV_DONTNEED` zeroing, `100%` documented `unsafe` (`deny` workspace lints) | **Verus `149` verified** (`0` errors) · **Lean 4 `0 sorryAx`** (`NanBox.lean`, `StackSafety.lean`) · **Kani `20 / 20`** |
| **CPU fairness & ReDoS immunity** | Preemptive fuel metering across loops, copies & checks; linear-time Thompson NFA / PikeVM regexes (`<= 256` states) | `0.159 ms` p99 beside dual hostile neighbours · **`75,945×` faster** than Node V8 on `/^(a+)+$/` (`0.157 ms` vs `11,911 ms`) |
| **Invariants & taint non-interference** | Transactional `invariant(state)` rollback + Z3 inductive/loop/migrate proofs + explicit-flow static `__label` crossing taint (excluding implicit control-flow channels) | **Lean 4 `Verify.lean` (`7` abstract-model meta-theorems)** · `tts prove` (`--emit-test`, `--sarif`, `--cert`, `VERIFIED`-only cache) · `tts lsp` |
| **Host & WAL protocol correctness** | Commit-acknowledgment fencing under SQLite `synchronous = FULL`, suspended timer recovery, single-flight schedules, transactional Code Mode KV rollback, bounded box supervision | **`@tsmodel` `7 / 7`** model-checked specs (`0` stale anchors) · `SIGKILL` recovery & `schedule`/`wal_kv`/`codemode`/`migrate` tests |
| **Supply-chain, boot attestation & kernel confinement** | Linux Landlock ABI 1+ (4+ for npm install & port-scoped TCP) + 64-bit seccomp-BPF + cgroup/container bounds, macOS `macos-seatbelt`, Ed25519 `tts-box attest` / `--require-attest`, OSV `audit`, `--ignore-scripts`, `.stamp` verification | **Kani seccomp proofs (`3/3`)** · Shai-Hulud worm red-team suites (`tests/mcp_and_shai_hulud.rs`, `slice22`, `slice23`, `phase4_*`) |
| **Conformance & architecture discipline** | Engine Contract v25 and Box Contract v32, authored size caps, `>= 90%` coverage gate | `trusted-ts-checks` conformance · `cargo llvm-cov` · `deslop-please` · `cargo atlas` |

---

## Measured Performance Highlights

Reproducible methodology and hardware details are published in [docs/benchmarks-and-verification.md](docs/benchmarks-and-verification.md) (and historical slice reports [v0.25.0](docs/benchmarks-v0.25.0.md) through [v0.10.0](docs/benchmarks-v0.10.0.md)):

| Workload (`--release --locked`, Linux `6.12` `x86_64`) | Measured Result |
| :--- | :--- |
| **HTTP SSE Streaming (`100` events/stream, `text/event-stream`)** | Declarative actor `sse`: **`0.849 ms`** first-byte p50 (**`54,167 events/s`**) · Sandboxed box `streamBox` (Landlock + seccomp `net: false`): **`0.969 ms`** first-byte p50 (**`55,750 events/s`**) |
| **`tts-box dev` Checked Watch-Reload** | Actor `.ts` edit (`tts check` → restart → HTTP `200`): **`683.1 ms` p50** · Linux box `app/*.ts` fast-sync (zero `npm ci`): **`402.1 ms` p50** |
| **Host-Brokered `Caps.kv` & Edge `Caps.crypto`** | In-memory `kv.put`: **`0.294 ms` p50 (`2,761 req/s`)** · Durable `--db` `kv.put` (`FULL`): **`8.262 ms` p50** · `crypto.hmacVerify` (`prevEnv`): **`0.275 ms` p50 (`1,635 req/s`)** |
| **Sandboxed Web Frameworks (`0` box sockets)** | **Hono Fetch bridge**: **`0.395 ms` p50 (`1,465 req/s`)** · **Express Stream bridge**: **`0.302 ms` p50 (`2,430 req/s`)** |
| **Actor Density & Preemption Fairness** | **`8.44 KiB`** total `VmRSS` / **`4.78 KiB`** marginal per live actor (`1,000` actors) · **`0.049 ms` p50 / `0.159 ms` p99** beside hostile neighbours |

---

## Reference Examples

| Example | Highlights |
| :--- | :--- |
| [examples/hono-api/](examples/hono-api/README.md) | Sandboxed WinterCG Fetch-bridge (`Hono` + `zod`) behind a Z3-verified `tts` gatekeeper (`policy.ts`), `0` sockets, Shai-Hulud confined |
| [examples/express-app/](examples/express-app/README.md) | Sandboxed zero-socket `node:stream` (`Express` + `marked`) behind a Z3-verified `tts` gatekeeper, binary HTTP, Shai-Hulud confined |
| [examples/payments-webhook/](examples/payments-webhook/README.md) | Cross-platform (`boxes: []`) Stripe-style webhook service with async `try`/`catch`/`finally`, HMAC `prevEnv` rotation, `keepAlive`/`retry`/`circuitBreaker`, `compactEvery` |
| [examples/tenant-mcp-hub/](examples/tenant-mcp-hub/README.md) | Cross-platform multi-tenant Streamable HTTP MCP `2025-03-26` hub routing to isolated `tenant:*` `pools` with proven `__label` declassification |
| [examples/edge-tls-gateway/](examples/edge-tls-gateway/README.md) | Cross-platform HTTPS/mTLS gateway with inbound/outbound mTLS, live `SIGHUP` rotation, HSTS, CORS, `allowCidrs`, W3C `traceparent`, and `/readyz` drain |
| [examples/webhook-relay/](examples/webhook-relay/README.md) | End-to-end async workflow + `/** @invariant ... */` loop proof + boxed `formatter` + HMAC webhooks + Streamable HTTP MCP + WAL replay |
| [examples/ops-desk/](examples/ops-desk/README.md) | Dual-mode durable HTTP/1.1 (`tts-box serve`) + stdio MCP (`tts-box mcp`) + time-travel `tts-box replay` |

---

## Documentation & Specifications

- [docs/getting-started.md](docs/getting-started.md) — 10-minute quickstart: install, scaffold, test, prove, `dev`, and production checklist
- [docs/stability.md](docs/stability.md) — Draft `v1.0` stability & SemVer policy (contracts remain pre-1.0 during ecosystem testing)
- [docs/security-audit-v1.0.md](docs/security-audit-v1.0.md) — Pre-1.0 full-surface security audit across kernel, VM, prover, sandbox, network, and WAL
- [docs/security-model.md](docs/security-model.md) — Defense-in-depth architecture, audited `unsafe` inventory, and formal proof mapping
- [docs/benchmarks-and-verification.md](docs/benchmarks-and-verification.md) — 4-pillar fuzzing, simulation, endurance, and benchmark campaign report
- [docs/hands-on-testing.md](docs/hands-on-testing.md) — 15-minute copy-paste evaluation playbook & verification checklist
- [contract/contract.md](contract/contract.md) — Normative Engine Contract v25 specification
- [contract/boxes.md](contract/boxes.md) — Normative Box Contract v32 specification
- [SECURITY.md](SECURITY.md) — Supported versions, coordinated vulnerability disclosure policy, and threat-model boundaries
- [CHANGELOG.md](CHANGELOG.md) — Chronological release history (`v0.1.0` through `v0.27.0`)
- [CLAUDE.md](CLAUDE.md) — Contributor architecture layout and complete local CI verification commands

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option. Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in `trusted-ts` is dual-licensed as above without additional terms or conditions.
