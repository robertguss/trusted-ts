# trusted-ts

This repository holds `tts`, an engine that runs a small, strict subset of TypeScript as many cheap processes on one thread. A runaway process cannot starve its neighbour.

## What the engine is built to

- `contract/contract.md` is the agreement between the engine and its checks (Engine Contract v12). `contract/node-driver.mjs` is the reference for what a program means.
- `contract/boxes.md` is the box contract (Box Contract v14), the agreement between `tts-box` and its checks.
- `contract/smoke/` is the public smoke test. `contract/compare.mjs` compares a runtime's replies with the reference's.
- `slices/1/pass-line.md` is what the owner approved for slice 1. The checks in the repository `trusted-ts-checks` measure the verdict on this engine against it.

`contract/` and `slices/1/pass-line.md` are copied from the checks repository `trusted-ts-checks` at commit `771ae94dc4ccaad0dd4b3327db7756ee8329cc3c`.

## Rules for any session working here

- A session may read and change `trusted-ts-checks` and run its verdict workflow. The owner dropped the wall between the engine and its checks on 2026-11-16.
- Change `contract/` or `slices/1/pass-line.md` only after the owner approves the change. A fault found in either goes to the owner in words, and the engine is not bent around it.
- Where the contract and anything else differ, the contract wins.
- The engine behaves as JavaScript does or refuses loudly. It never guesses.

## Layout

- `LICENSE-MIT` and `LICENSE-APACHE` license the 4-crate workspace (`tts-kernel` → `tts-engine` → `tts-prove` → `tts`, `v0.13.0`) under `MIT OR Apache-2.0`. Root `Cargo.toml` enforces `[workspace.lints]` (`unsafe_op_in_unsafe_fn = "deny"` and `clippy::undocumented_unsafe_blocks = "deny"`) across all crates and tests.
- `crates/tts-kernel/` holds the zero-cycle core shared by the compiler, engine, runtime, prover, and box launcher: NaN-boxed `Value`, power-of-two `Buddy` allocator, process `Region` and `Image`, `Names`, `Object`/`Array`/`Map` layouts, bytecode `Program`/`Op`/`Builtin`/`Handler` (`41` VM opcodes), structural `MessageType`, `MAX_ID`, and the 64-bit `x86_64`/`aarch64` `seccomp` BPF program builder (`seccomp.rs`, `seccomp_arch.rs`), evaluator, Verus unbounded allocator/memory/object/map proofs (`verus_kernel!`, `141` verified), and `14/14` Kani formal proof harnesses (`#[cfg(kani)]` across `value.rs`, `arena.rs`, `region.rs`, `seccomp.rs`, and `crates/tts-kernel/src/kani_proofs.rs`). It depends only on `libc`.
- `crates/tts-engine/` builds the strict TypeScript compiler, bytecode VM, line-protocol runtime, and simulator over `tts-kernel` (depending only on `tts-kernel`, `libc`, `oxc_*`, and `ryu-js`, with zero SQLite/TLS/Landlock dependencies):
  - `crates/tts-engine/src/compiler/` turns an entry TypeScript file and its local `.ts` imports (`bundle.rs`, `parse.rs`) into bytecode, or refuses it. `allow.rs` holds the language rules of section 2 of the contract and the nesting guard, `emit.rs`, `emit_expr.rs`, `emit_ops.rs`, `emit_hof.rs`, and `emit_try.rs` lower statements, expressions, inline array higher-order callbacks, and `try`/`catch`/`finally` + `throw` (via static per-function `Function.handlers[]` tables and `Op::Throw`) to bytecode, `cps.rs` and `cps_caps.rs` lower `export async function handle(state, msg, caps)` to deterministic zero-opcode CPS over the 41-opcode VM with `Caps`-derived answer envelopes, `loop_meta.rs` parses pure `/** @invariant ... */` JSDoc loop annotations, `message.rs` keeps the message type of `handle` and enforces section 2.8 across modules, and `meta.rs`, `meta_taint.rs`, and `meta_taint_expr.rs` extract `State` shape schemas, phantom `__label` taint flows (including intra- and inter-procedural `throw` → `catch` propagation), and sanitizer call sites for `tts prove`.
  - `crates/tts-engine/src/engine/` runs bytecode inside one capped memory region per process (`interp.rs`, `builtins.rs`, `builtins_ext.rs`, `json_parse.rs`, `copy.rs`, `number.rs`), unwinding `Op::Throw` and catchable `End::Error` faults over static handler tables while keeping `memory`, `stack`, `unsupported`, and fuel preemption uncatchable, and copies the state into a fresh region at the end of each turn. With `TTS_LOG_UNSUPPORTED` set, `interp.rs` logs each `unsupported` end's section 3.6 situation and function name to standard error; with `TTS_LOG_END` set, `sched.rs` logs `tts end <name>: <reason> at <file>:<line>:<col>` to standard error.
  - `crates/tts-engine/src/runtime/` (`mod.rs`, `server.rs`, `sched.rs`) serves the line protocol: it reads requests, takes turns between processes, checks each message against its type in `check.rs` before `handle` runs, enforces `export function invariant(state)` with transactional rollback across synchronous and `async` workflow steps, and commits each turn before its reply is written.
  - `crates/tts-engine/src/sim/` implements first-class `tts sim` type-directed message synthesis, preemptive fuel equivalence checking, and manifest capability fault fuzzing (`synth.rs`, `runner.rs`, `manifest_spec.rs`).
  - `crates/tts-engine/src/test_runner.rs` implements native `tts test` file/directory discovery, isolated region-per-test VM execution, `--compare-node` Node 24 differential checking, and `--json` reporting.
- `crates/tts-prove/` implements push-button `tts prove` Z3 SMT verification (`init_invariant`, Floyd-Hoare `loop_invariant` via `loop_inv.rs` for `/** @invariant ... */` and bounded counters, `handle_no_panic`, `inductive_invariant` over persistent incremental `z3_session.rs` frames, symbolic exception unwinding in `unwind_sym.rs`, and symbolic built-ins in `builtins_sym.rs`, `builtins_sym_ext.rs`, and `builtins_sym_s12.rs`), deterministic parallel multi-actor verification (`--jobs=<n>`, `1..=64`), content-addressed `VERIFIED`-only proof caching (`tts-prove-cache-v2`) and `--json` reporting (`cache.rs`), crossing taint enforcement (`taint.rs`), VM counterexample confirmation (`symexec.rs`), and Markdown proof/capability certificates (`cert.rs`), depending only on `tts-kernel` and `tts-engine`.
- `src/lib.rs` re-exports `tts-engine` (`compiler`, `engine`, `runtime`, `sim`, `test_runner`) and `tts-prove` (`prove`); `src/main.rs` is the command line (`tts run`, `check`, `test`, `sim`, `prove`, `--help`, `--version`) for `trusted-ts` `v0.13.0`.
- `src/bin/tts-box/` is the POSIX cross-platform tool `tts-box` (`init`, `doctor`, `audit`, `replay`, `wal status`/`compact`/`backup`, `--help`/`-h`, `--version`, and strict-actor-only `host`/`serve`/`mcp` build and run on Linux and macOS; `add`, `filter`, `grant`, `group`, `install`, and `lock` are gated on `#[cfg(target_os = "linux")]`, and `run`/`add`/`install`/`status` and non-empty `boxes` refuse with `exit 2` off Linux). `init.rs` scaffolds 4-file strict TypeScript projects (`actor.ts`, `actor.test.ts`, `manifest.json`, `README.md` via `tts-box init <dir> [--template=basic|webhook|mcp]`). `doctor.rs` runs cross-platform host/toolchain and optional `<manifest>` preflight checks (`tts-box doctor [--json] [<manifest>]`). `lockfile.rs` holds cross-platform lockfile/adapter structural checks and program write-guard discovery. `lock.rs` and `filter.rs` lock a program before it starts (including Landlock `connectTcp`/`bindTcp` port grants and TCP-only seccomp filtering), and `lock.rs` sets the limits on address space and open descriptors that its flags give. `add.rs` resolves a package under the install lock with a release-age cooldown and writes `package.json`, `package-lock.json` and optional `adapter.mjs`. `audit.rs` validates `package.json` and `package-lock.json` against section 3.1 and queries OSV advisories (`tts-box audit`, supporting `--offline`, `--osv-file`, and `--osv-url`). `install.rs` computes the box stamp (binding `adapter.mjs` when present) and fills a box folder with npm under the install lock. `entry.mjs` answers calls inside the box, loading `./adapter.mjs` when present. `http.rs` implements host-brokered HTTP/HTTPS with edge-injected secret headers and post-DNS private/IMDS address blocking. `mcp.rs` derives closed JSON Schemas (including root `"type": "object"` for object/union-of-object caller messages, `$defs`/`$ref` for recursive types, and manifest `description` with leading `handle` JSDoc fallback) from `MessageType` for stdio and HTTP MCP. `router.rs` tracks static and on-demand `pools` actors alongside bounded multi-hop strict `peer` call frames. `supervise.rs` implements bounded exponential-backoff box supervision and pre-restart `.stamp` verification. `listen/` (`listen/mod.rs`, `listen/auth.rs`, `listen/http_wire.rs`, `listen/mcp_http.rs`, `listen/tls.rs`, `listen/log.rs`) serves non-blocking persistent HTTP/1.1 `keep-alive` and optional TLS 1.2/1.3 listeners in the host (`mode: "http"` with `Transfer-Encoding: chunked` and `parse: "json"`, `mode: "mcp"` serving Streamable HTTP MCP `2025-03-26` with `Mcp-Session-Id` sessions and loopback `Origin` guards, `mode: "admin"` serving `/healthz`, `/readyz`, and 11-metric Prometheus `/metrics`, constant-time `bearer` and `hmac-sha256` edge `auth` with `stripHeader`, fail-closed `SIGHUP` TLS certificate reload, graceful `SIGTERM`/`SIGINT` drain, and `--log-format=plain|json` / `TTS_BOX_LOG_JSON=1` operational logging), `timer.rs` schedules deterministic monotonic `timer` wakeups without adding clocks to `tts`, `wal.rs` persists write-before-effect actor turns and snapshots in SQLite WAL (`--db=<file>`) plus online atomic `VACUUM INTO` backups (`tts-box wal backup <db> <dest>`), and `replay.rs` implements offline deterministic state reconstruction (`tts-box replay`) plus WAL inspection and safe compaction (`tts-box wal status`, `tts-box wal compact`). `host/` (`host/mod.rs`, `host/calls.rs`, `host/mcp_rpc.rs`, `host/recovery.rs`) runs the strict processes, pools, listeners, timers, WAL recovery, and boxes that a manifest names, serving the host line protocol (`tts-box host`), standalone HTTP/HTTPS daemon mode (`tts-box serve`), or stdio JSON-RPC 2.0 MCP tools (`tts-box mcp`). `manifest.rs` reads the manifest, enforces `$HOME`, `.git`, and `listen[].tls` workspace write guards, and chooses how each box's memory is bounded: a memory group, or an address-space limit when the manifest names one. `group.rs` holds what a memory group needs: the launcher's check of its own group (`memory.max`, `memory.swap.max`, `pids.max` and `cpu.weight`), the command that starts a box in a scope of the user's systemd, and the folders that no write grant may reach.
- `.config/architecture.toml` declares the 4-crate workspace graph (`tts-kernel` → `tts-engine` → `tts-prove` → `tts`), single-home type authorities, size/surface ratchets, and forward-only stage order checked by `cargo atlas`.
- `specs/` holds the `@tsmodel/tsmodel` executable protocol models (`host-start.ts`, `ask.ts`, `flow.ts`, `peers.ts`, `supervision.ts`, `durability.ts`) anchored to `crates/tts-engine/src/runtime/` and `src/bin/tts-box/` via `tsmodel.lock`.
- `lean/` holds the Lean 4 (`v4.36.0`) soundness proof package (`TtsProofs`): 64-bit NaN-boxing/header bitvector proofs (`NanBox.lean`), crossing validator termination & soundness over cyclic `MessageType`s (`Crossing.lean`), 41-opcode bytecode frame & operand-stack safety (`StackSafety.lean`), turn/commit fuel-preemption observational equivalence (`Preemption.lean`), and the 5 meta-theorems in `Verify.lean` (`rollback_preserves_invariant`, `inductive_vc_sound`, `taint_crossing_noninterference`, `hoare_loop_sound`, and Theorem 5 `cps_frame_isolation_sound`), audited for zero `sorryAx` via `AxiomAudit.lean`.
- `tests/` holds the integration, red-team, soak, and fuzz suites (including `tests/fuzz_parsers.rs` deterministic parser/WAL fuzzing, `tests/mcp_and_shai_hulud.rs` Shai-Hulud worm containment, `tests/slice8_daily_driver.rs`, `tests/slice9_webhook_relay_e2e.rs`, `tests/slice10_ux_observability.rs`, `tests/slice10_redteam_and_soak.rs`, `tests/slice11_engine_and_test_runner.rs` HOF/builtins/`tts test` differential suite, `tests/slice11_cross_platform_box.rs` 4-file `init` & Node-free strict hosting checks, `tests/slice12_prove_and_stdlib.rs` Engine Contract v11 stdlib, `Z3Session`, and `--cache` checks, `tests/slice12_ops_tls_and_doctor.rs` Box Contract v14 TLS/`SIGHUP`/`doctor`/`readyz`/backup checks, `tests/slice13_exceptions.rs` Engine Contract v12 structured exception handling & uncatchable fault checks, and `tests/slice13_prove_and_jobs.rs` symbolic exception unwinding & parallel `--jobs=<n>` determinism checks), and `corpus/` the programs whose replies are compared with Node's.
- `examples/boxes/plain/` holds a package and the box folder that installs it. `examples/ask/` holds a minimal strict process that asks that box, with its manifest. `examples/ops-desk/` holds the `v0.8.0` dual-mode HTTP/1.1 daemon (`tts-box serve`) + MCP (`tts-box mcp`) durable dogfood app. `examples/webhook-relay/` holds the `v0.9.0` end-to-end zero-trust webhook triage & notification relay exercising `export async function handle`, `/** @invariant ... */` loop induction, `tts-box audit --offline`, boxed `formatter`, HMAC-SHA256 webhooks, edge-secret outbound HTTP, Streamable HTTP MCP `2025-03-26`, and `tts-box wal status`/`compact` + `replay`.
- `sim/` holds the simulator and measurements. `generate.mjs` turns a seed into programs, engine flags and a schedule of requests, `misfit.mjs` mutates a share of messages so they do not fit their declared type, and `run.mjs` checks one engine run of them. `host.mjs` does both for `tts-box host`, with the packages in `sim/boxes/` installed as boxes. `drive.mjs` sends a schedule and gathers the replies for either. `measure.mjs` runs the slice 3 measurements (R12, R13, R14), and `sim/written/` holds the agent-written programs for R13.
- `SECURITY.md`, `CHANGELOG.md`, and `docs/` hold pre-1.0 security, benchmark, and operational guides (`docs/security-model.md`, `docs/benchmarks-v0.13.0.md`, `docs/benchmarks-v0.12.0.md`, `docs/benchmarks-v0.10.0.md`, `docs/hands-on-testing.md`; contracts are pre-1.0 and evolve under bumped contract versions), alongside `docs/solutions/` (including `docs/solutions/aube-osv-evaluation.md`). Read `docs/solutions/` before changing the area they cover.

## Build and test

Rust is pinned in `rust-toolchain.toml` and `typescript` in `package.json`. Run `npm ci` once, since `tts check` and the tests use `node_modules/.bin/tsc`.

Every gate must pass before a pull request, and `.github/workflows/ci.yml` runs the same gates on each push:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
cargo test --workspace
cargo test --doc
cargo llvm-cov --workspace --fail-under-lines 85
cargo build --release --locked
target/release/tts --version
target/release/tts-box --version
target/release/tts --help
target/release/tts-box --help
target/release/tts-box status
target/release/tts-box doctor --json
target/release/tts check corpus/*.ts examples/ops-desk/desk.ts examples/ops-desk/board.ts examples/webhook-relay/relay.ts
target/release/tts sim --seeds=1..200 corpus/verified_escrow.ts
target/release/tts sim --seeds=1..100 examples/ops-desk/manifest.json
target/release/tts sim --seeds=1..100 examples/webhook-relay/manifest.json
target/release/tts prove --cert=/tmp/escrow-cert.md corpus/verified_escrow.ts
target/release/tts prove --cert=/tmp/loop-cert.md corpus/loop_invariant.ts
target/release/tts prove --cert=/tmp/ops-desk-cert.md examples/ops-desk/manifest.json
target/release/tts prove --cert=/tmp/relay-cert.md examples/webhook-relay/manifest.json
target/release/tts prove --json --cache=/tmp/ci-prove-cache examples/ops-desk/manifest.json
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

One test file runs with `cargo test --test <name>`, where the name is a file in `tests/`.

The verdict on a pushed commit is measured on a hosted runner in about ten minutes: `gh workflow run verdict.yml -R robertguss/trusted-ts-checks -f engine_commit=<40-character commit>`. Download the `results` artifact of that run and render it with `node slices/1/harness/report.mjs <results.json>` in the checks repository.

The simulator runs honest generated programs beside hostile neighbours and fails a seed when an honest reply differs from the reference's, when the engine exits with an error or writes to standard error, or when its peak resident memory passes 16 MiB plus three times `--total`. Run it on the debug build, whose assertions are the second check. `--seeds=<first>..<last>` picks the seeds, and a failed seed keeps its programs in the folder it prints.

With `--host` the simulator runs strict askers that each own one box. An honest asker's reply holds every answer its box gave, and must equal what the same functions give in Node. A hostile box hangs, exits, floods, takes memory, fills TCP connections or writes a line that is not an answer, and its asker must still get exactly one reply. A seed also fails when a box outlives the host, when a living box is not alone in a memory group of the manifest's limit, or when the host's peak resident memory passes 32 MiB.

A box runs in a memory group by default, so `cargo test` and the host simulator need a running systemd of the user and `systemd-run` on `PATH`. The host looks for that systemd under `/run/user/<uid>` when its environment names neither `XDG_RUNTIME_DIR` nor `DBUS_SESSION_BUS_ADDRESS`, and the launcher tests do the same for the scopes they start themselves.

A corpus program is `corpus/<name>.ts` with its requests in `corpus/<name>.jsonl`, and follows section 7 of the contract. Add `--verbose` to `compare.mjs` to see each difference. The runtime drops work in flight at the end of its input, so piping a script into `tts run` loses replies: keep the input open, as `compare.mjs` does.
