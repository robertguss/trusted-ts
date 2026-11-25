# Security Policy

This document describes supported release lines, how to privately report security vulnerabilities in `trusted-ts` (`tts`, `tts-box`, `tts-prove`, `tts-engine`, and `tts-kernel`), platform requirements for security enforcement, and the trust boundaries of the `trusted-ts` security model.

For the full defense-in-depth architecture, `unsafe` audit inventory, and formal proof mapping, see [docs/security-model.md](docs/security-model.md).

## Supported Versions

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `0.12.x` | Yes | Current pre-1.0 release line (Slice 12: Engine Contract v11 / Box Contract v14). Receives all security fixes. |
| `< 0.12.0` (`0.1.0`–`0.11.0`) | No | Superseded pre-1.0 development checkpoints. Upgrade to `0.12.x`. |

## Reporting a Vulnerability

**Do not open public GitHub issues or pull requests for suspected security vulnerabilities.**

Please report security issues privately through **GitHub Security Advisories** on the canonical repository:

- **Reporting URL**: <https://github.com/robertguss/trusted-ts/security/advisories/new>

Include in your report:

1. Affected binary/crate (`tts`, `tts-box`, `tts-prove`, `tts-engine`, or `tts-kernel`) and exact build commit (`tts --version` / `tts-box --version`).
2. Operating system, CPU architecture, Linux kernel version, `tts-box doctor --json` / `tts-box status` output (if applicable), and Node.js version.
3. Minimal reproduction (`actor.ts`, `manifest.json`, CLI invocation, or wire payload) demonstrating the invariant, sandbox, crossing, or parser bypass.
4. Impact assessment (which guarantee below is violated).

### Coordinated Disclosure Policy & Response Targets

- **Initial acknowledgement**: Within **48 hours** of submission.
- **Triage & reproduction verdict**: Within **5 business days**, including severity classification and remediation plan.
- **Patch & coordinated disclosure**: Critical sandbox/VM/auth escapes target remediation within **14 days** (up to **30–90 days** for complex architectural issues, coordinated with the reporter). Reporters are credited in the published GitHub Security Advisory and `CHANGELOG.md` unless anonymity is requested.

## Platform Requirements for Security Enforcement

- **POSIX cross-platform (`tts` & strict-actor `tts-box` on Linux and macOS, `x86_64` and `aarch64`)**: `tts` (`run`, `check`, `test`, `sim`, `prove`) and strict-actor-only `tts-box` (`init`, `doctor`, `audit`, `replay`, `wal status`/`compact`/`backup`, `--help`/`-h`, `--version`, and `host`/`serve`/`mcp` manifests with `boxes: []` or omitted `boxes`, including optional `listen[].tls` and `--log-format=plain|json`) are supported on **Linux and macOS** (`x86_64` and `aarch64` / Apple Silicon) with pinned `rustc` (`rust-toolchain.toml`), Node.js `24.20.0` (optional at runtime for strict-only `host`/`serve`/`mcp`), and Z3 (`4.x`, for `tts prove`).
- **Linux-only sandboxed npm boxes (`tts-box run`, `add`, `install`, `status`, and non-empty `boxes`)**: Executing or installing npm boxes requires **Linux** (`x86_64` or `aarch64`) on a kernel supporting **Landlock ABI v6 or newer** (`tts-box status` must print `landlock 6` or higher), 64-bit `seccomp-BPF`, and (for per-box memory/task/CPU isolation without an explicit `addressSpace` override) **cgroup v2** with a reachable user `systemd` session (`systemd-run --user`) delegating `memory`, `pids`, and `cpu` controllers. **macOS never runs an unsandboxed npm box**: off Linux, `tts-box run`, `add`, `install`, `status`, and any manifest with non-empty `boxes` refuse immediately before starting any process with `tts-box: … requires Linux (Landlock + seccomp)` (`exit 2`). `tts-box run` also refuses to start if invoked as `root` (`uid == 0` / `euid == 0`), while holding Linux capabilities, with a TTY on file descriptors `0`–`2`, or on a kernel whose Landlock ABI is below `v6`.

## Threat-Model Boundaries

### What `tts` Guarantees

- **Zero ambient authority & deterministic execution**: Strict TypeScript processes compile to a fixed bytecode VM with no filesystem, socket, clock, environment, `eval`, dynamic `Function`, or prototype-chain access.
- **Memory & stack isolation**: Each process executes inside its own capped region (`--cap`, `--alloc`, `--total`, `--depth`) carved from a reserved virtual range with Verus- and Kani-verified NaN-boxing, buddy allocation, and zeroed reuse (`MADV_DONTNEED`).
- **Preemptive CPU fairness**: Instruction-fuel accounting preempts tight loops, allocations, deep copies, and cyclic structural message checks so hostile actors cannot starve honest neighbours on the shared OS thread.
- **Crossing validation, transactional invariants, taint non-interference & `VERIFIED`-only proof caching**: Every inbound message and capability answer is structurally checked against `MessageType` before user code runs; `export function invariant(state)` rolls back violating turns transactionally; `tts prove` statically verifies `__label` crossing taint flows and discharges loop/state invariants in Z3. When `--cache=<dir>` (`TTS_PROVE_CACHE`) is enabled, `tts prove` caches **only `VERIFIED` actor results** (never `FALSIFIED`, `UNKNOWN`, or `TAINT_REFUSED`), content-addressed by `SHA-256` over the cache format tag, `TTS_COMMIT`, exact `z3 --version`, `--unwind`, `--timeout`, sorted canonical module source paths + `SHA-256` digests of all transitive `.ts` modules, and the actor's manifest capability/taint slice.

### What `tts-box` Guarantees

- **Supply-chain containment (`add`, `audit`, `install`)**: Lockfiles require HTTPS/file tarball URLs and SHA-512 integrity pins, `npm` runs inside the install lock with `--ignore-scripts` and a default 7-day release-age cooldown, `tts-box audit` rejects OSV `MAL-*`/`GHSA-*`/`CVE-*` advisories, and `.stamp` digests bind `package-lock.json` and optional `adapter.mjs` before startup and every supervisor restart.
- **Kernel sandbox (`run`)**: Unmodified npm boxes run as unprivileged sessions (`PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG = SIGKILL`, core dumps disabled, `OOMScoreAdj = 1000`, `nice 19`, `close_range(3..)`) confined by Landlock v6+ path/TCP-port/IPC rules, workspace/`$HOME`/`.git`/`listen[].tls`/systemd-unit write-path guards, a 64-bit `x86_64`/`aarch64` seccomp-BPF syscall allow-list (blocking 32-bit/x32 ABI confusion, `io_uring`, `ptrace`, namespaces, and non-TCP sockets when port-scoped), and per-box `systemd` cgroup v2 bounds (`MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `CPUWeight`).
- **Inbound TLS key hygiene, fail-closed `SIGHUP` reload & structured log redaction**: Optional `listen[].tls` (`rustls` TLS 1.2/1.3) opens `cert` and `key` with `O_NOFOLLOW`, rejecting symlinks, non-regular files, and world-readable private keys (`mode & 0o004 != 0` on Unix) while never printing private key bytes on failure. Live `SIGHUP` certificate reload fails closed: if any listener's updated cert/key fails validation, every listener retains its previous valid TLS config and increments `tts_box_reload_failures_total`. Structured operational logs (`--log-format=json` / `TTS_BOX_LOG_JSON=1`) and `tts-box doctor` strictly omit secret environment variable values, auth header tokens/signatures, private key bytes, and raw request bodies.
- **Host-edge authentication, SSRF/DNS-rebinding defense & secret isolation**: Inbound `bearer` and `hmac-sha256` listener credentials are verified in constant time at the host edge and stripped (`stripHeader: true`) before actor delivery; Streamable HTTP MCP (`2025-03-26`) enforces `Origin` HTTP/HTTPS loopback and `allowedOrigins` checks against DNS rebinding; outbound `http` grants resolve DNS and block loopback, RFC1918, link-local, CGNAT, and cloud IMDS (`169.254.169.254`) addresses unless `allowPrivate: true`, injecting outbound secret headers at the host edge so raw secrets never enter `tts`, any box, or the SQLite WAL.
- **Write-before-effect durability & atomic online backups (`--db`, `wal backup`)**: Committed actor turns and workflow steps are persisted to SQLite WAL (`synchronous = FULL`) before outbound side effects are dispatched, preventing duplicate replay of already-answered `box`/`http` effects after `SIGKILL`, and `tts-box wal backup <db> <dest>` captures transactionally consistent snapshots online via `VACUUM INTO` while refusing existing/symlink `<dest>` paths.

### Explicit Out-of-Scope Non-Goals

The following conditions lie outside the `trusted-ts` security boundary:

1. **Compromised host kernel, hardware, or `root` / same-UID host attacker**: `trusted-ts` relies on uncompromised Linux kernel Landlock/seccomp/cgroup enforcement and host OS user isolation. An attacker with `root`, `CAP_SYS_ADMIN`/`CAP_SYS_PTRACE`, or direct write access to the `tts`/`tts-box` binaries, `--db` SQLite files, or host environment outside a box can bypass user-space and sandbox guarantees.
2. **Microarchitectural & non-authentication timing side channels**: Inbound `bearer` and `hmac-sha256` MAC/token comparisons use constant-time byte comparison, and `--fuel` preemption bounds scheduling delay, but `trusted-ts` does not mitigate speculative-execution CPU attacks (Spectre/MDS) or fine-grained execution-time / memory-traffic side channels observable across co-resident strict actors or boxes.
3. **Availability against host-wide disk exhaustion or upstream network outages**: While memory, descriptors, tasks, request line sizes, waiting queues, and deadlines are bounded, operators remain responsible for provisioning disk quotas for `--db` SQLite WAL storage (`tts-box wal compact`) and TLS/reverse-proxy rate limiting on public interfaces.
