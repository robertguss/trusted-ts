# Defense-in-Depth Security Model (`v0.11.0`)

`trusted-ts` is engineered to run untrusted or AI-authored TypeScript business logic alongside unmodified third-party npm packages without granting ambient authority over CPU, memory, files, secrets, or network sockets.

Every security guarantee is enforced at a minimal architectural boundary across the 4-crate workspace (`tts-kernel` → `tts-engine` → `tts-prove` → `tts`), backed by workspace-wide `unsafe` lints, mechanized formal proofs, and live adversarial red-team suites. For vulnerability reporting and supported versions, see [SECURITY.md](../SECURITY.md).

---

## 1. End-to-End Guarantee & Enforcement Matrix

| Threat / Failure Class | Security Guarantee | Primary Enforcement Layer | Mechanized Proof / Regression Gate |
| :--- | :--- | :--- | :--- |
| **Ambient JS/TS authority (`eval`, prototypes, globals, I/O)** | Strict actors cannot invoke syscalls, read clocks/env/files, or mutate prototypes (`__proto__`, `constructor`). | `tts-engine` allow-list compiler (`compiler/allow.rs`, `emit_hof.rs`) + zero-I/O 41-opcode VM (`engine/interp.rs`, `json_parse.rs`) + `Map`/`Object` key layout (`crates/tts-kernel`). | `StackSafety.lean`, Kani `kani_map_insert_get_delete_order_preserved`, `contract/smoke/run.mjs`. |
| **Memory corruption, NaN-tag spoofing, or cross-actor aliasing** | Each strict actor (and each `tts test` unit test) executes in a disjoint capped region (`--cap`, `--alloc`, `--total`); recycled pages read zero. | `tts-kernel` `Value` NaN-boxing (`value.rs`), `Buddy` allocator (`arena.rs`), `Region` (`region.rs`, `MADV_DONTNEED`), and copying GC (`engine/copy.rs`). | Verus (`141` verified items), `NanBox.lean`, Kani (`7` memory/value/object/array/map harnesses). |
| **CPU starvation (`while(true)`, deep copies, cyclic inputs)** | Runaway computation, structural type checks, `JSON.parse`, and state copies preempt cleanly on `--fuel` without altering turn results. | Fuel-metered interpreter (`interp.rs`), incremental copier (`copy.rs`), and iterative `MessageType` validator (`runtime/check.rs`). | `Preemption.lean`, `Crossing.lean`, `tts sim`, `tests/slice10_redteam_and_soak.rs` (`0.159 ms` p99). |
| **Malformed inputs, broken invariants, or async state corruption** | Malformed messages return `bad_message` before `handle` runs; `invariant(state)` violations roll back state across sync and `async` CPS turns. | `runtime/check.rs`, `compiler/cps.rs`, `runtime/sched.rs`, and `tts-prove` (`symexec.rs`, `loop_inv.rs`). | `Crossing.lean`, `Verify.lean` (`rollback_preserves_invariant`, `inductive_vc_sound`, `hoare_loop_sound`, `cps_frame_isolation_sound`), Z3 (`tts prove`). |
| **Cross-tenant or secret data exfiltration from actors** | `__label`-branded values cannot cross unpermitted `reply`, `stop`, `ask`, `http`, `peer`, or `timer` sinks without an audited sanitizer; edge secrets never enter `tts`. | Static crossing taint analyzer (`compiler/meta_taint.rs`, `tts-prove/src/taint.rs`) + host-edge `stripHeader` & outbound header injection (`listen/auth.rs`, `http.rs`). | `Verify.lean` (`taint_crossing_noninterference`), `--cert` audit table, `serve_edge_auth_smuggling_dns_rebinding_and_zero_secret_leakage`. |
| **Malicious npm install scripts, typosquats, or lockfile tampering** | Install scripts never execute; recent releases wait out cooldown; tampered tarballs/adapters or OSV `MAL-*`/`CVE-*` packages are rejected. | `tts-box add` (7-day cooldown), `tts-box audit` (cross-platform OSV + §3.1 structural checks in `lockfile.rs`), `tts-box install` (`--ignore-scripts` inside install lock + SHA-256 `.stamp`). | `tests/mcp_and_shai_hulud.rs`, `supply_chain_malicious_postinstall_and_osv_mal_advisory_blocked`. |
| **Sandbox escape or unsandboxed box execution** | On Linux, boxes run unprivileged (`no_new_privs`, `OOMScoreAdj=1000`, `RLIMIT_CORE=0`) under Landlock v6+, 64-bit seccomp-BPF, and cgroup v2; off Linux (macOS), box commands and non-empty `boxes` refuse immediately (`exit 2`). | `src/bin/tts-box/lock.rs` (Landlock v6+), `filter.rs` + `tts-kernel::seccomp`, `group.rs` (`systemd` cgroup v2), `lockfile.rs` + `manifest.rs` (`check_boxes_supported`, `$HOME`/`.git` write guards). | Kani (`3` 64-bit seccomp BPF harnesses), `tests/lock.rs`, `tests/slice11_cross_platform_box.rs`, `runtime_box_escape_ssrf_imds_seccomp_oom_and_flood_gauntlet`. |
| **SSRF, cloud IMDS theft, HTTP smuggling, or MCP DNS rebinding** | Outbound `http` blocks private/loopback/link-local/IMDS IPs post-DNS; inbound HTTP/MCP enforces framing, constant-time auth, and `Origin` checks. | `src/bin/tts-box/http.rs`, `listen/http_wire.rs`, `listen/auth.rs`, and `listen/mcp_http.rs`. | `tests/fuzz_parsers.rs`, `tests/slice10_redteam_and_soak.rs`, `tests/slice9_server_mcp_wal.rs`. |
| **Duplicate side effects or corrupted state across `SIGKILL`** | Turns commit to SQLite WAL (`synchronous = FULL`) before effects leave the host; `wal compact` preserves pending workflows and exact `replay` state. | `src/bin/tts-box/wal.rs`, `host/recovery.rs`, and `replay.rs`. | `@tsmodel` `specs/durability.ts`, `tests/durable_actors.rs`, `fuzz_sqlite_wal_recovery_corruption_and_compaction_equivalence`. |

---

## 2. Architectural Defense Layers

1. **Layer 1 — Zero-Authority TypeScript Compiler & Verifier (`crates/tts-engine/src/compiler/`, `crates/tts-prove/`)**:
   - Rejects every TypeScript construct not explicitly listed in Engine Contract v10 §2 ("refused unless listed").
   - Lowers `export async function handle(state, msg, caps)` and inline array `.map`/`.filter`/`.reduce`/`.find`/`.findIndex`/`.some`/`.every` callbacks into deterministic bytecode without adding VM opcodes or mutable shared closures.
   - Discharges state invariants, Floyd-Hoare `@invariant` loop obligations, runtime panic freedom, and phantom `__label` taint non-interference in Z3 before deployment (`tts prove --cert=...`).
2. **Layer 2 — Verified Micro-VM & Region Kernel (`crates/tts-kernel/`, `crates/tts-engine/src/engine/`, `crates/tts-engine/src/runtime/`)**:
   - Multiplexes thousands of actors on a single OS thread (`8.44 KiB` total `VmRSS` per live actor at 1,000 actors) with zero runtime heap sharing between actors (and executes each `tts test` function in an isolated region).
   - Enforces structural `MessageType` conformance at every boundary before bytecode executes and rolls back uncommitted region writes on `invariant_violated` or resource exhaustion.
3. **Layer 3 — Linux Capability Sandbox & Strict Off-Linux Refusal (`src/bin/tts-box/lock.rs`, `filter.rs`, `group.rs`, `lockfile.rs`)**:
   - **POSIX strict-actor boundary (Linux & macOS)**: Strict-actor-only hosting (`boxes: []` or omitted `boxes` on `host`, `serve`, `mcp`) and offline/auditing tools (`init`, `audit`, `replay`, `wal status`/`compact`) enforce Layers 1, 2, and 4 identically on Linux and macOS without requiring `node` on `PATH`.
   - **Fail-closed npm box boundary**: macOS lacks Linux Landlock v6+ and 64-bit seccomp-BPF, so `tts-box` **never** falls back to unsandboxed or weakened execution — `tts-box run`, `add`, `install`, `status`, and any manifest with non-empty `boxes` refuse immediately with `exit 2` (`requires Linux (Landlock + seccomp)`).
   - On Linux, `tts-box run` refuses execution as `root`, with Linux capabilities, on a TTY, or on kernels with Landlock ABI `< 6`, then applies environment scrubbing, `close_range(3, u32::MAX)`, `setsid()`, `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_CORE=0` + `/proc/self/coredump_filter=0`, `nice(19)`, `oom_score_adj=1000`, `PR_SET_NO_NEW_PRIVS`, Landlock v6 filesystem + TCP port + IPC scoping, 64-bit `x86_64`/`aarch64` seccomp-BPF syscall filtering, and `systemd-run --user` cgroup v2 (`MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `CPUWeight`) isolation.
4. **Layer 4 — Host Edge, Brokered Capabilities & Write-Before-Effect WAL (`src/bin/tts-box/host/`, `listen/`, `http.rs`, `wal.rs`)**:
   - Terminates inbound HTTP/1.1, Streamable HTTP MCP (`2025-03-26`), and read-only `admin` (`/healthz`, `/metrics`) connections in non-blocking Rust state machines.
   - Verifies `bearer` and `hmac-sha256` signatures in constant time, strips auth headers before actor delivery, injects outbound `http` secret headers at the edge, blocks post-DNS SSRF/IMDS targets, and records durable turns to SQLite WAL before dispatching external effects.

---

## 3. Audited `unsafe` Inventory

Workspace `Cargo.toml` enforces strict `unsafe` hygiene across `tts-kernel`, `tts-engine`, `tts-prove`, `tts`, and all integration tests:

```toml
[workspace.lints.rust]
unsafe_op_in_unsafe_fn = "deny"

[workspace.lints.clippy]
undocumented_unsafe_blocks = "deny"
```

Every `unsafe` block in the repository carries an explicit `// SAFETY:` proof obligation comment (`0` undocumented blocks across `82` total sites):

| Crate / Target | `unsafe` Sites | Exact Scope & Invariant Justification |
| :--- | ---: | :--- |
| **`crates/tts-kernel`** | `16` | `region.rs` (`9`): `mmap` virtual range reservation, `munmap`, `madvise(MADV_DONTNEED)`, and in-bounds heap/stack word pointer reads/writes guarded by Verus & Kani `Region` bounds.<br>`object.rs` (`6`): bounded `from_raw_parts` / `copy_nonoverlapping` within allocated `Region` words.<br>`image.rs` (`1`): UTF-16 string slice view over validated `Image` word buffer. |
| **`crates/tts-engine`** | `3` | `runtime/io.rs` (`2`): `ManuallyDrop<File>` over `STDIN_FILENO`/`STDOUT_FILENO` and non-blocking `poll` in `tts run`.<br>`runtime/mod.rs` (`1`): Linux `prctl(PR_SET_THP_DISABLE)`. |
| **`crates/tts-prove`** | `0` | `100%` safe Rust (Z3 SMT-LIB2 emission, loop invariant encoding, taint analysis, and `--cert` generation). |
| **`src/` (`tts` & `tts-box`)** | `32` | `src/bin/tts-box/lock.rs`, `filter.rs`, `group.rs` (`14`, Linux-only): Linux sandbox syscalls (`SYS_landlock_create_ruleset`, `SYS_capget`, `getuid`/`geteuid`, `isatty`, `SYS_close_range`, `setsid`, `prctl`, `setpriority`, `prlimit64`, `SYS_seccomp`, `sysconf`).<br>`src/bin/tts-box/{peer,host,listen}` (`18`, POSIX + unit tests): non-blocking pipe/socket `read`/`write`/`poll`/`shutdown(SHUT_WR)`, `pipe2` / POSIX `pipe`+`fcntl(FD_CLOEXEC)`, `getrandom` / `arc4random_buf` for 128-bit `Mcp-Session-Id` nonces, and `SIGINT`/`SIGTERM` self-pipe signal handler. |
| **`tests/`** | `31` | Test-harness child process signal delivery (`libc::kill` with `SIGKILL`/`SIGTERM`), `openpty`/`dup2` launcher refusal tests (`tests/lock.rs`), and `setsockopt(SO_LINGER)` TCP abort tests (`tests/fuzz_parsers.rs`). |

No `unsafe` block is used anywhere in the TypeScript parser, compiler, CPS lowerer, Z3 verifier, crossing validator, JSON parser, or OSV auditor.

---

## 4. Formal Verification & Red-Team Evidence

1. **Verus Unbounded Kernel Proofs (`./scripts/verify-verus.sh`) — `141` verified, `0` errors**:
   - Proves functional correctness and absence of arithmetic overflow or out-of-bounds word access across `Meter`, NaN-boxed `Value`, power-of-two `Buddy` allocator (`arena.rs`), `Region` (`region.rs`), `Object`/`Array`/`Str` (`object.rs`), and `Map` (`map.rs`).
2. **Lean 4 Mechanized Soundness Proofs (`./scripts/verify-lean.sh`, Lean `v4.36.0`) — `0 sorryAx`**:
   - Audited automatically by `lean/AxiomAudit.lean` so no theorem depends on `sorryAx`.
   - Modules: `NanBox.lean` (64-bit NaN-tag disjointness & rebasing), `Crossing.lean` (termination and soundness of fuel-sliced cyclic `MessageType` checking), `StackSafety.lean` (41-opcode operand-stack & call-frame bounds), `Preemption.lean` (observational equivalence of preempted turns and incremental region copying), and **5 meta-theorems in `Verify.lean`**:
     1. `rollback_preserves_invariant` — runtime pre-turn rollback preserves `invariant(state)` on arbitrary traces.
     2. `inductive_vc_sound` — Z3 `init_invariant` + `handle_no_panic` + `inductive_invariant` imply zero faults and zero rollbacks across all valid traces.
     3. `taint_crossing_noninterference` — static `__label` taint checking with redacting sanitizers enforces relational non-interference at every crossing sink.
     4. `hoare_loop_sound` — Floyd-Hoare `/** @invariant ... */` Initiation, Consecution, and Body No-Panic obligations imply fault-free loop execution for arbitrary iteration counts.
     5. `cps_frame_isolation_sound` — lowered `async` CPS continuation frames isolate per-turn `workingState` from sibling suspended frames, unwrap cleanly to `seq = 0`, and restore identically on `invariant_violated` rollback.
3. **Kani Bounded Model Checking (`cargo kani -p tts-kernel`, Kani `0.68.0` / CBMC `6.11.0`) — `12/12` harnesses verified**:
   - `value.rs` (`2`): `number_roundtrip_and_canonical_nan`, `reference_and_singleton_disjointness`.
   - `arena.rs` (`2`): `page_bits_refines_ordered_set`, `bounded_buddy_never_overlaps_and_coalesces`.
   - `region.rs` (`1`): `heap_and_stack_never_alias`.
   - `seccomp.rs` (`3`): `cbpf_matches_64bit_spec_in_every_mode_x86_64`, `cbpf_matches_64bit_spec_in_every_mode_aarch64`, `never_list_is_always_refused_with_enosys`.
   - `kani_proofs.rs` (`4`): `kani_map_insert_get_delete_order_preserved`, `kani_map_resize_preserves_entries`, `kani_array_push_bounds_and_len`, `kani_object_chunk_set_get_consistency`.
4. **Z3 SMT Verifier & Proof Certificates (`tts prove --cert=...`, Z3 `4.16.0`)**:
   - Verifies application actors and manifests end-to-end and emits portable SHA-256-bound Markdown Proof & Capability Certificates.
5. **`@tsmodel` Protocol State-Space Models (`./specs/node_modules/.bin/tsmodel check`) — `6/6` models passing**:
   - Exhaustively model-checks `host-start.ts`, `ask.ts`, `flow.ts`, `peers.ts`, `supervision.ts`, and `durability.ts`, locked to Rust implementation anchors via `tsmodel.lock`.
6. **Parser Fuzzing, Supply-Chain Worm & Live Sandbox Red-Team Suites**:
   - [tests/fuzz_parsers.rs](../tests/fuzz_parsers.rs): adversarial fuzzing across HTTP/1.1, chunked encoding, edge auth, Streamable HTTP MCP, and SQLite WAL corruption/compaction.
   - [tests/mcp_and_shai_hulud.rs](../tests/mcp_and_shai_hulud.rs): live Shai-Hulud npm worm red-team suite verifying total containment of secret, filesystem, network, and resource attacks.
   - [tests/slice10_redteam_and_soak.rs](../tests/slice10_redteam_and_soak.rs) & [docs/benchmarks-v0.10.0.md](benchmarks-v0.10.0.md): live postinstall/OSV `MAL-*` blocking, SSRF/IMDS & DNS-rebinding defenses, seccomp/Landlock/cgroup OOM containment, zero secret leakage, 1,000-actor memory density (`8.44 KiB/actor`), and hostile-neighbour preemption fairness (`0.159 ms` p99).
