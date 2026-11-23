# trusted-ts

`trusted-ts` runs untrusted or AI-authored TypeScript as lightweight, preemptible, verifiable processes on one OS thread (`tts`), paired with zero-trust capability boxes and a durable actor host (`tts-box`).

A runaway, buggy, or compromised process or npm dependency cannot starve its neighbours, read ungranted files or secrets, violate declared state invariants, leak tainted data across capability boundaries, or escape its declared bounds.

## Why

Modern TypeScript software increasingly combines machine-generated application logic with deep npm dependency trees exposed to supply-chain attacks. Conventional JS runtimes give every module ambient authority over memory, CPU, filesystem, environment variables, and network sockets.

`trusted-ts` splits execution across a strict capability boundary:

1. **`tts` (Strict TypeScript Engine & Verifier)**: Compiles a deterministic, prototype-free subset of standard TypeScript (Contract v7: local `.ts` module bundling, `interface` and `type` aliases, `Map<string, V>`, C-style `for` and `for … of`, `switch`, optional chaining `?.`, array/object spread `...`, `in`, `JSON.stringify`, destructuring, templates, `??`, `?:`, and 26 pure stdlib built-ins) to the same tiny 41-opcode bytecode VM with zero runtime I/O or syscalls. Thousands of isolated processes share one OS thread (~50 KB RSS per idle process), each inside its own buddy-allocated virtual-memory region with instruction-fuel preemption, runtime message-type validation, transactional `export function invariant(state)` rollback, first-class adversarial fuzzing (`tts sim`), and push-button Z3 formal verification with stdlib modeling, interprocedural crossing taint checking, and portable `--cert` proof certificates (`tts prove`).
2. **`tts-box` (Locked npm Boxes, Durable Host, HTTP Daemon & MCP Server)**: Resolves (`tts-box add` with a 7-day release-age cooldown and optional `adapter.mjs`) and installs (`tts-box install`) unmodified npm packages inside locked Linux sandboxes enforced by Landlock v6+ filesystem/TCP-port/IPC scopes, a 64-bit `x86_64`/`aarch64` seccomp-BPF allow-list, descriptor limits, `OOMScoreAdj=1000`, and per-box `systemd` cgroup v2 groups (`MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `CPUWeight`). `tts-box serve`, `tts-box host`, and `tts-box mcp` (Box Contract v10) mediate strict actor topologies: on-demand actor `pools` (`<pool>:<key>`), bounded multi-hop `peer` calls, bounded-backoff box supervision, inbound HTTP/1.1 `listen` (with `Transfer-Encoding: chunked`, `listen[].parse: "json"`, and `TTS_BOX_LOG_HTTP` structured stderr logging), host-brokered outbound HTTPS with edge-injected secret headers and post-DNS SSRF/IMDS blocking, deterministic host `timer` wakeups, MCP `2025-03-26` tool `description` metadata (manifest `description` with leading `handle` JSDoc fallback) and root `"type": "object"` schemas, SQLite WAL durability (`--db`), and offline deterministic time-travel state reconstruction (`tts-box replay`).

## Guarantees

- **CPU fairness**: Preemptive fuel accounting yields long-running loops and deep state copies without starving neighbouring processes (`<= 5 ms` p99 neighbour latency under hostile load).
- **Bounded memory**: Each strict process runs inside a buddy-allocated region capped by `--cap` and `--alloc`; each npm box runs alone in its own cgroup v2 memory/pids/cpu group (or `RLIMIT_AS` bound) and open-descriptor cap.
- **Typed crossings**: Incoming caller messages, `listen` requests, `peer` calls, `http` responses, `timer` wakeups, and box envelopes are validated against `handle`'s declared `msg` type before user code executes; misfits return `bad_message` (or `bad_answer`) while leaving process state untouched.
- **Transactional invariants & formal proofs**: `export function invariant(state)` rolls back violating turns without losing committed state; `tts sim` fuzzes types, fuel slices, and capability faults; `tts prove` discharges `init_invariant`, `handle_no_panic`, and `inductive_invariant` in Z3, checks phantom `__label` crossing taint flows, and emits Markdown Proof & Capability Certificates (`--cert`).
- **Zero ambient authority**: Strict code has no `eval`, globals, clocks, prototype mutation, or I/O. Boxed npm packages have install scripts disabled (`--ignore-scripts`), URL-pinned lockfiles, workspace/HOME/`.git` write guards, and zero network/file/env access unless explicitly granted.
- **Write-before-effect durability**: With `--db=<file>`, committed turns are written to SQLite WAL (`synchronous = FULL`) before outbound effects leave the host, preventing duplicate already-answered `box`/`http` calls across `SIGKILL` crashes and enabling offline `tts-box replay`.

## Quickstart

Platform support & requirements:
- **`tts`** (`run`, `check`, `sim`, `prove`) builds and runs on **Linux and macOS** (`x86_64` and `aarch64`), with Node `24.20.0`, the pinned Rust toolchain (`rust-toolchain.toml`), and Z3 (`z3` on `PATH` or `TTS_Z3`) for `tts prove`.
- **`tts-box`** (`serve`, `mcp`, `host`, `replay`, `add`, `install`, `run`, `status`) requires **Linux** (`x86_64` or `aarch64`) with Landlock v6+ and user `systemd` with memory cgroup v2 delegation (`systemd-run --user`).

```sh
npm ci
cargo build --release

# Verify host sandbox support
target/release/tts-box status

# Type-check and validate strict TypeScript programs
target/release/tts check corpus/*.ts

# Run adversarial simulation and Z3 formal verification + certificate generation
target/release/tts sim --seeds=1..200 corpus/verified_escrow.ts
target/release/tts prove --cert=/tmp/escrow-cert.md corpus/verified_escrow.ts

# Run smoke test and reference differential suite against Node 24
node contract/smoke/run.mjs "target/release/tts run"
node contract/compare.mjs corpus "target/release/tts run"
```

### Running the end-to-end durable MCP + HTTP example (`examples/ops-desk`)

```sh
# Check, simulate, and prove the multi-actor ops-desk manifest
target/release/tts check examples/ops-desk/desk.ts examples/ops-desk/board.ts
target/release/tts sim --seeds=1..100 examples/ops-desk/manifest.json
target/release/tts prove --cert=/tmp/ops-desk-cert.md examples/ops-desk/manifest.json

# Serve as a standalone durable HTTP/1.1 daemon (`127.0.0.1:8787`, drains cleanly on SIGTERM)
target/release/tts-box serve --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# Or serve as a durable stdio MCP server (for Claude / T3 Code) + HTTP/1.1 listener
target/release/tts-box mcp --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# Or serve the line protocol + HTTP/1.1 listener (`127.0.0.1:8787`)
target/release/tts-box host --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# Deterministically reconstruct historical actor state offline from the WAL
target/release/tts-box replay examples/ops-desk/manifest.json /tmp/ops-desk.db
```

### Adding, installing, and running a boxed npm package

```sh
# Resolve a package under the install lock (7-day release-age cooldown by default)
target/release/tts-box add boxes/plain-src file:plain-1.0.0.tgz

# Install a locked npm package (and optional adapter.mjs) into a box folder under Landlock + seccomp
target/release/tts-box install examples/boxes/plain/box examples/boxes/plain/installed

# Run a manifest of strict processes alongside their granted boxes
target/release/tts-box host examples/ask/manifest.json

# Or expose the manifest's strict processes as stdio MCP tools
target/release/tts-box mcp examples/ask/manifest.json
```

## Verification Gates

Every change must pass all runtime, simulator, architectural, protocol-model, and formal symbolic verification gates (`.github/workflows/ci.yml`):

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo llvm-cov --workspace --fail-under-lines 85
cargo build --release
target/release/tts-box status
target/release/tts check corpus/*.ts
target/release/tts sim --seeds=1..200 corpus/verified_escrow.ts
target/release/tts prove --cert=/tmp/escrow-cert.md corpus/verified_escrow.ts
node contract/smoke/run.mjs "target/release/tts run"
node contract/compare.mjs corpus "target/release/tts run"
cargo build
node sim/run.mjs --seeds=1..100 "target/debug/tts run"
node sim/run.mjs --host --seeds=1..30 target/debug/tts-box
npm test
cargo atlas policy --policy .config/architecture.toml
cargo atlas stages --policy .config/architecture.toml --json | jq -e '.violations | length == 0'
./specs/node_modules/.bin/tsmodel check
./scripts/verify-verus.sh
./scripts/verify-lean.sh
cargo kani -p tts-kernel
```

## Specifications & Roadmap

- [contract/contract.md](contract/contract.md) — Engine contract v7 (`tts` language subset, stdlib built-ins, memory bounds, message checking, `invariant()`, `tts sim`, `tts prove`, portable `--cert` certificates, and line protocol)
- [contract/boxes.md](contract/boxes.md) — Box contract v10 (`tts-box` Landlock/seccomp lock, cgroup v2 bounds, manifests, `pools`/`peers`, `serve`, `listen` JSON/`chunked` + `TTS_BOX_LOG_HTTP`, `http`, `timer`, `--db` SQLite WAL, `mcp` `2025-03-26`, and `replay`)
- [slices/1/pass-line.md](slices/1/pass-line.md) — Slice 1 latency, memory, and isolation pass line
- [examples/ops-desk/README.md](examples/ops-desk/README.md) — End-to-end `v0.8.0` dogfood app over `tts-box serve` (JSON/`chunked` HTTP/1.1), durable `--db`/`replay`, and `tts-box mcp` (`2025-03-26`)
- [docs/plans/2026-11-20-roadmap-and-formal-verification.md](docs/plans/2026-11-20-roadmap-and-formal-verification.md) — Implementation & formal verification roadmap through `v0.8.0`
