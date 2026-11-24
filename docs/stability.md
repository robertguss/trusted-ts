# `1.0` Contract Freeze, Stability & SemVer Policy

Starting with `v1.0.0-rc.1` (**Engine Contract v9** in [contract/contract.md](../contract/contract.md) and **Box Contract v12** in [contract/boxes.md](../contract/boxes.md)), `trusted-ts` freezes its `1.0` user-facing language, wire protocols, manifest schemas, verification semantics, and CLI contracts across all `1.x` releases.

Where any prose summary differs from the normative contracts, [contract/contract.md](../contract/contract.md) (§1–§11) and [contract/boxes.md](../contract/boxes.md) (§1–§9) are authoritative.

---

## 1. Semantic Versioning Commitments (`1.x`)

- **Patch releases (`1.0.z`)**: Bug fixes, security patches, dependency security updates, error-message clarity improvements, and performance/solver optimizations that require **no** contract version bump and preserve byte-for-byte wire and semantic compatibility.
- **Minor releases (`1.y.0`, `y >= 1`)**: Strictly **additive**, backward-compatible capabilities introduced under an explicitly bumped Engine Contract version (`> 9`) or Box Contract version (`> 12`) with maintainer approval. Every TypeScript program, manifest, WAL database, and protocol client valid under `1.0.0` continues to work unchanged across all `1.x` releases.
- **Major releases (`2.0.0`)**: Required for any incompatible change to accepted `1.0` TypeScript syntax or Node 24 runtime parity, JSON line/HTTP/MCP/admin wire schemas, manifest validation rules, CLI flags/exit codes, or tighter default resource bounds.

> **Internal Rust Crate API Note**: `tts` and `tts-kernel` are workspace crates (`publish = false`) backing the `tts` and `tts-box` binaries. The `1.x` SemVer stability guarantee governs the **`tts` and `tts-box` binaries, TypeScript language subset, manifests, SQLite WAL format, and wire protocols**, not internal Rust module layouts (`src/*`), which remain governed by `.config/architecture.toml` and `cargo atlas`.

---

## 2. Frozen `1.0` Surface

### 2.1 `tts` Engine Surface (Engine Contract v9 §1–§11)

1. **`tts run` JSON Line Protocol (§4, §11.1)**:
   - Request and reply JSON shapes, field names, key ordering, and turn-commit ordering for `spawn`, `send`, `stop`, `stats`, and `snapshot`.
   - Error and termination reason codes (`bad_request`, `bad_message`, `invariant_violated`, `ended`, `mailbox_full`, `bad_reply`, `too_large`, `error`, `stack`, `memory`, `unsupported`, `stopped`) and exact `bad_message` path diagnostics.
2. **Strict TypeScript Subset & Node 24 Parity (§2, §3, §9, §11.2)**:
   - Every TypeScript program accepted by `tts check` (`tsc` `7.0.2` with `contract/tsconfig.strict.json`) and `tts run` under `1.0`—including relative `.ts` imports, `type` and `interface` declarations, `Map<string, V>`, `for (;;)`, `for … of`, `switch`, `?.`, array/object `...` spread, `in`, destructuring, template literals, `JSON.stringify`, 26 pure stdlib methods/globals, `export function invariant(state)`, and lowered `export async function handle(state, msg, caps)` workflows—retains compile-time acceptance and byte-for-byte Node 24 (`contract/node-driver.mjs` / `contract/fits.mjs`) runtime parity across `1.x`.
3. **41-Opcode VM Ceiling & Resource Bounds (§5, §6, §11.3)**:
   - The bytecode VM stays within the **45-opcode formal-verification ceiling** (frozen at **41 opcodes** in `1.0`, with zero-opcode CPS lowering for `async` workflows).
   - Per-process memory accounting upper bounds (§5) and default `tts run` limits (`--cap=4194304`, `--total=1073741824`, `--mailbox=64`, `--line=65536`, `--poll-lines=64`, `--poll-bytes=262144`, `--alloc=1048576`, `--depth=10000`, `--json-depth=64`, `--names=100000`) will never tighten or regress in `1.x`. (`--fuel` remains engine-tunable and observationally invisible except as scheduling delay.)
4. **Deterministic `tts sim`, `tts prove` & CLI Conventions (§1, §10, §11.4)**:
   - Exit codes across `tts` subcommands: `0` (all checks/seeds/proofs pass), `1` (type/check failure, failing simulation seed, falsified/unproved Z3 obligation, or crossing taint violation), `2` (invalid CLI usage, missing Z3, or refused source/manifest).
   - `tts --version` prints **only** the 40-character hexadecimal build commit hash followed by `\n` on `stdout` (`exit 0`).
   - `tts --help` and `tts -h` print a human-readable subcommand usage summary on `stdout` (`exit 0`, empty `stderr`).
   - `tts sim` deterministic seed schedules, preemptive `--fuel` equivalence checks, `tts prove` phantom `__label` crossing taint & explicit sanitizer rules, Floyd-Hoare `/** @invariant ... */` loop induction obligations (**Initiation**, **Consecution**, **Body No-Panic**, **Post-Loop**), transactional `invariant(state)` rollback semantics, and `--cert=<file.md>` certificate sections.

### 2.2 `tts-box` Sandbox, Host, MCP, Admin & WAL Surface (Box Contract v12 §1–§9)

1. **CLI Subcommands & Exit Codes (§1)**:
   - `tts-box run`, `add`, `install`, `audit`, `init` (`--template=basic|webhook|mcp`), `host`, `serve`, `mcp`, `replay`, `wal status`, `wal compact`, `status`, `--help` / `-h` (`exit 0` on `stdout`), and `--version` (40-character SHA + `\n` on `stdout`, `exit 0`).
   - Refusals print `tts-box: <reason>` on `stderr`, write nothing to `stdout`, start no box, and exit `2`; `audit` exits `0` when clean and `1` when OSV advisories match; `add`/`install` exit `1` on underlying `npm` failure.
2. **Sandbox Lock & Supply-Chain Integrity (§2, §3, §4)**:
   - Landlock v6+ path, `connectTcp`/`bindTcp` port, and IPC isolation; 64-bit `x86_64`/`aarch64` seccomp-BPF allow-list; cgroup v2 (`MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `CPUWeight`) and descriptor/address-space bounds; `$HOME`/`.git`/workspace/unit-folder write guards.
   - URL-pinned + SHA-512 lockfile enforcement, `--ignore-scripts`, default 7-day release-age cooldown in `tts-box add`, `.stamp` integrity binding (`package-lock.json` + optional `adapter.mjs`), and JSON line box call/answer envelopes.
3. **Manifest Schema, Host Protocols & Edge Auth (§5, §6)**:
   - `manifest.json` structure (`flags`, `processes`, `pools`, `listen`, `boxes`, `http`, `limits`) and actor message envelopes (`caller`, `box`, `peer`, `http`, `listen`, `timer`).
   - Persistent HTTP/1.1 `keep-alive` framing (`Content-Length` and `Transfer-Encoding: chunked`), `parse: "json"`, constant-time `bearer` and `hmac-sha256` listener `auth` (`stripHeader`), outbound `http` secret header injection and post-DNS private/IMDS blocking, and graceful `SIGTERM`/`SIGINT` drain.
4. **Stdio MCP, Streamable HTTP MCP `2025-03-26` & Admin Observability (§7)**:
   - Stdio `tts-box mcp` and `listen[].mode: "mcp"` JSON-RPC 2.0 methods (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`), closed JSON Schema derivation (including root `"type": "object"` on object unions and `$defs`/`$ref`), `Mcp-Session-Id` lifecycle (`POST` / `DELETE`), and loopback/`allowedOrigins` `Origin` guards.
   - Read-only `listen[].mode: "admin"` endpoints: `GET /healthz` (`{"ok":true,"liveActors":…,"endedActors":…,"boxes":…,"pendingWorkflows":…,"walTurns":…,"uptimeSeconds":…}`) and `GET /metrics` (`text/plain; version=0.0.4`) exposing all 9 frozen `# TYPE`-typed `tts_box_*` metrics (`tts_box_http_requests_total`, `tts_box_http_auth_failures_total`, `tts_box_mcp_calls_total`, `tts_box_actors_live`, `tts_box_actors_ended`, `tts_box_box_restarts_total`, `tts_box_pending_workflows`, `tts_box_wal_turns`, `tts_box_wal_snapshots`).
5. **SQLite WAL Durability, Compaction & Deterministic Replay (§6.9, §8)**:
   - `--db=<file>` write-before-effect persistence across `host`/`serve`/`mcp`, `tts-box wal status` JSON output, `tts-box wal compact` retention semantics and JSON output, and offline zero-box/zero-network `tts-box replay` JSON state lines.

---

## 3. Permitted Additive Evolution in `1.x`

Under a bumped contract version (`Contract version >= 10` or `Box contract version >= 13`) approved by the maintainer, minor `1.x` releases may add:

- Previously refused TypeScript syntax forms or pure deterministic standard-library functions lowered within the **45-opcode formal-verification cap**, provided every valid `1.0` program compiles and executes identically.
- Optional manifest fields or listener/capability options whose omission preserves exact `1.0` behaviour.
- New `tts-box` subcommands, `tts-box init` templates, or optional CLI flags.
- Additional Prometheus metrics on `GET /metrics` alongside the 9 frozen `1.0` metrics (consumers must ignore unknown metric lines).
- Stronger Z3 SMT encodings or loop-induction heuristics in `tts prove` that prove strictly more valid programs without weakening soundness (`Verify.lean`).

---

## 4. `v1.0.0-rc.1` → `v1.0.0` GA Graduation Policy

`v1.0.0-rc.1` is the feature-frozen release candidate for `v1.0.0`. Promotion from `v1.0.0-rc.1` to `v1.0.0` General Availability requires all of the following gates to hold simultaneously:

1. **Zero contract-breaking changes**: No edits to frozen wire schemas, language semantics, or manifest schemas between the final RC and `v1.0.0` (only bug/doc fixes if discovered during RC evaluation; any code fix produces `v1.0.0-rc.2` and resets the RC verification run).
2. **100% green automated & formal verification**: All CI gates (`.github/workflows/ci.yml`), `>= 85%` workspace line coverage, `cargo atlas` stage/size ratchets, `@tsmodel` (`6/6`), Verus (`141` verified, `0` errors), Lean 4 (`0 sorryAx`), and Kani (`12/12` harnesses) pass on the release commit.
3. **External black-box conformance**: `trusted-ts-checks` `slices/10/conformance.mjs` passes **`8/8`** checks against the `--release --locked` binaries.
4. **Zero open P0/P1 security or soundness issues**: No unresolved sandbox escape, Z3/VM soundness mismatch, WAL data-loss bug, or `unsafe` memory-safety defect.
5. **Maintainer hands-on sign-off**: Completion of the 15-minute interactive verification walkthrough and Go/No-Go checklist in [docs/hands-on-rc-testing.md](hands-on-rc-testing.md).
