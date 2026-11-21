# trusted-ts

`trusted-ts` runs untrusted or AI-authored TypeScript as lightweight, preemptible processes on one OS thread (`tts`), paired with zero-trust capability boxes for existing npm packages (`tts-box`).

A runaway, buggy, or compromised process or npm dependency cannot starve its neighbours, read ungranted files or secrets, or escape its declared bounds.

## Why

Modern TypeScript software increasingly combines machine-generated application logic with deep npm dependency trees exposed to supply-chain attacks. Conventional JS runtimes give every module ambient authority over memory, CPU, filesystem, environment variables, and network sockets.

`trusted-ts` splits execution across a strict capability boundary:

1. **`tts` (Strict TypeScript Engine)**: Compiles a deterministic, prototype-free subset of standard TypeScript directly to compact bytecode with zero runtime I/O or syscalls. Thousands of isolated processes share a single OS thread (~50 KB RSS per idle process), each inside its own capped virtual-memory region with instruction-fuel preemption, transactional state commits, and runtime message-type validation before `handle(state, msg)` runs.
2. **`tts-box` (Locked npm Boxes & Host)**: Installs and runs unmodified npm packages inside locked Linux sandboxes enforced by Landlock filesystem/IPC scopes, a 64-bit `x86_64` seccomp-BPF allow-list, descriptor limits, `OOMScoreAdj=1000`, and per-box `systemd` cgroup v2 memory groups (`MemorySwapMax=0`). Strict processes interact with boxes solely through typed JSON `ask` / answer envelopes mediated by `tts-box host`.

## Guarantees

- **CPU fairness**: Preemptive fuel accounting yields long-running loops and deep state copies without starving neighbouring processes (`<= 5 ms` p99 neighbour latency under hostile load).
- **Bounded memory**: Each strict process runs inside a buddy-allocated region capped by `--cap` and `--alloc`; each npm box runs alone in its own cgroup v2 memory limit (or `RLIMIT_AS` bound) and open-descriptor cap.
- **Typed crossings**: Incoming caller messages and box envelopes are validated against the declared `msg` type of `export function handle(state, msg: Msg)` before user code executes; misfits return `bad_message` (or `bad_answer`) while leaving process state untouched.
- **Zero ambient authority**: Strict code has no `eval`, globals, prototype mutation, or I/O. Boxed npm packages have install scripts disabled (`--ignore-scripts`), read only their box directory plus system shared libraries and explicitly granted paths, and have networking disabled unless granted.

## Quickstart

Requirements: Linux `x86_64` with Landlock v6+, user `systemd` with memory cgroup v2 delegation (`systemd-run --user`), Node `24.20.0`, and the pinned Rust toolchain (`rust-toolchain.toml`).

```sh
npm ci
cargo build --release

# Verify host sandbox support
target/release/tts-box status

# Type-check and validate strict TypeScript programs
target/release/tts check corpus/*.ts

# Run smoke test and reference differential suite against Node
node contract/smoke/run.mjs "target/release/tts run"
node contract/compare.mjs corpus "target/release/tts run"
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

- [contract/contract.md](contract/contract.md) — Engine contract (`tts` language subset, semantics, memory bounds, message checking, and line protocol)
- [contract/boxes.md](contract/boxes.md) — Box contract (`tts-box` Landlock/seccomp lock, cgroup v2 bounds, manifests, and host protocol)
- [slices/1/pass-line.md](slices/1/pass-line.md) — Slice 1 latency, memory, and isolation pass line
- [docs/plans/2026-11-20-roadmap-and-formal-verification.md](docs/plans/2026-11-20-roadmap-and-formal-verification.md) — Implementation & formal verification roadmap
