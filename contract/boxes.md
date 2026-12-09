# The box contract

Box contract version: 32

This file is the whole agreement between `tts-box` and its checks. `tts-box` is built from this file, the slice 2 pass line, the memory pass line in `slices/2/memory/`, the guard pass line in `slices/2/guard/`, the slice 4 pass line in `slices/4/pass-line.md`, the slice 5a pass line in `slices/5a/pass-line.md`, the slice 5b pass line in `slices/5b/pass-line.md`, the slice 6 pass line in `slices/6/pass-line.md`, the slice 7 pass line in `slices/7/pass-line.md`, the slice 8 pass line in `slices/8/pass-line.md`, the slice 9 pass line in `slices/9/pass-line.md`, the slice 10 pass line in `slices/10/pass-line.md`, the slice 11 pass line in `slices/11/pass-line.md`, the slice 12 pass line in `slices/12/pass-line.md`, the slice 13 pass line in `slices/13/pass-line.md`, the slice 14 pass line in `slices/14/pass-line.md`, the slice 15 pass line in `slices/15/pass-line.md`, the slice 16 pass line in `slices/16/pass-line.md`, the slice 17 pass line in `slices/17/pass-line.md`, the slice 18 pass line in `slices/18/pass-line.md`, the slice 19 pass line in `slices/19/pass-line.md`, the slice 20 pass line in `slices/20/pass-line.md`, the slice 21 pass line in `slices/21/pass-line.md`, the slice 22 pass line in `slices/22/pass-line.md`, the slice 24 pass line in `slices/24/pass-line.md` and the slice 25 pass line in `slices/25/pass-line.md`. The checks are written from this file alone. Where this file and any other document differ about `tts-box`, this file wins. A change to it needs a new version number and the owner's approval.

`contract.md` in this folder governs `tts`, at contract version 25. A strict program under the host is an ordinary program of that contract, and the host runs `tts-engine` in-process using that same line protocol with zero ambient filesystem, environment, or syscall access.

A box is one process that runs Node under a lock. It holds one package (or up to 64 packages together with an explicit `adapter.mjs` and optional local `app/` TypeScript/ESM source folder) the owner added and every package that they need. All of them share the box's grant.

Strict-actor-only hosting (`boxes: []`) and offline/operational tooling (`init`, `doctor`, `audit`, `replay`, `wal status`, `wal compact`, `wal backup`, `wal verify`, `--help` / `-h` and `--version`) hold on POSIX Linux and macOS (`x86-64` and `aarch64` / Apple Silicon). Sandbox box execution (`run`, `add`, `install`, `status`, and any manifest with non-empty `boxes`) holds on Linux and macOS with Node 22.18 or newer. Linux uses Landlock ABI 1 or newer (Linux 5.13 or newer with Landlock enabled) and seccomp-BPF, with the cgroup v2, systemd, and container resource modes of section 6.1. On Linux, port-scoped TCP and npm installation require Landlock ABI 4 (Linux 6.7 or newer with Landlock enabled). macOS uses the local sandbox of section 2.9.

## 1. The tool

The program is named `tts-box`.

| Command | What it does |
|---|---|
| `tts-box run <parent> <folder> [flags] -- <program> [argument]…` | Locks itself as section 2 says, then replaces itself with the program. |
| `tts-box add <source> <spec> [<spec>…] [--before=<cutoff>] [--adapter=<file>] [--manifest=<path> --box=<name>]` | Resolves one or more packages (`1..=64`; `>= 2` requires `--adapter` or an existing `<source>/adapter.mjs`) under the install lock, writes `package.json` and `package-lock.json` (and optional `adapter.mjs`) in `<source>`, prints the stamp of section 3.4 (binding `<source>/app/` when present), and exits 0, as section 3.5 says. |
| `tts-box install <source> <folder>` | Makes a box folder from a lockfile, as section 3 says. |
| `tts-box audit <source> [--offline] [--osv-file=<path> \| --osv-url=<url>]` | Validates `<source>`'s `package.json` and `package-lock.json` against section 3.1 and queries resolved packages against OSV advisories, printing one JSON summary object on standard output and exiting 0 when clean, printing advisories on standard error and exiting 1 when vulnerabilities are found, or refusing with status 2, as section 3.6 says. |
| `tts-box init <dir> [--template=basic\|webhook\|mcp\|hono\|express]` | Scaffolds a ready-to-run strict TypeScript project (4 files for `basic`/`webhook`/`mcp`, or zero-glue `box/bridge.json` + `box/app/` files for `hono`/`express`) in new folder `<dir>` (default template `basic`), prints the created paths and next steps on standard output, and exits 0 (or refuses with status 2), as section 3.7 says. |
| `tts-box cage <dir> [--out=<dir>] [--name=<name>] [--port=<n>] [--no-install]` | Inspects an existing Hono, Express, Fastify, Astro, SvelteKit, Next.js or Fetch/Node-HTTP project `<dir>` read-only and scaffolds a verified zero-`adapter.mjs` sandbox project using built-in `bridge.json` bridges, running `audit --offline`, `tts check`, `tts test` and (unless `--no-install`) a sandboxed boot smoke before exiting 0, as section 3.11 says. |
| `tts-box dev [--sync] [--db=<file>] [--log-format=plain\|json] [--box-src=<name>=<dir>]… <manifest>` | Local development watch supervisor that runs `tts check` before restarting `tts-box serve` on actor `.ts` or `<manifest>` changes (keeping the last known-good server alive on check failure) and fast-syncs verified box `adapter.mjs` / `app/**` + `.stamp` on Linux and macOS under the platform sandbox, as section 3.9 says. |
| `tts-box doctor [--json] [<manifest>]` | Runs cross-platform preflight checks (OS/arch, sibling `tts` binary + commit match, `node`, `tsc`, `z3`, Linux Landlock/seccomp/cgroup v2 readiness or macOS Seatbelt readiness, and optional `<manifest>` syntax, actor compilation, `listen[].tls` and `http[].tls` PEM/key permissions and secret env presence without printing secret values), printing human-readable or `--json` output on standard output and exiting 0 when all required checks pass, 1 when any required check fails, or 2 on invalid usage, as section 3.8 says. |
| `tts-box sync [--check] [--out=<path>] <manifest>` | Generates deterministic typed `.tts/caps.ts` capability definitions from a manifest, as section 3.10 says (cross-platform). |
| `tts-box attest --keygen` / `tts-box attest <manifest> --out=<file> [--osv-file=<path> \| --osv-url=<url>] [--attest-key-env=<ENV>]` | Generates an Ed25519 keypair (`--keygen`) or proves every actor in Z3, runs crossing-taint, recomputes installed box `.stamp`s, audits box packages against OSV, and writes a signed `proof.att.json` attestation enforced fail-closed by `--require-attest=<file>`, as section 3.12 says. |
| `tts-box host [--db=<file>] [--log-format=plain\|json] [--require-attest=<file>] <manifest>` | Initializes the in-process `tts-engine` runtime, any `listen` sockets and the boxes that a manifest names (verifying `--require-attest` fail-closed before side effects when given, and recovering durable state from `<file>` when `--db=<file>` is given), then serves the line protocol of section 6 on standard input and output. |
| `tts-box serve [--db=<file>] [--log-format=plain\|json] [--require-attest=<file>] <manifest>` | Initializes the in-process `tts-engine` runtime, the manifest's `listen` sockets and any boxes that `<manifest>` names (verifying `--require-attest` fail-closed before side effects when given, refusing with status 2 if both `manifest.listen` and `manifest.schedule` are empty, and recovering durable state from `<file>` when `--db=<file>` is given), then serves inbound HTTP/HTTPS requests and recurring schedules until `SIGINT` or `SIGTERM` without reading standard input or writing protocol replies on standard output, as section 6 says. |
| `tts-box mcp [--db=<file>] [--log-format=plain\|json] [--require-attest=<file>] <manifest>` | Initializes the in-process `tts-engine` runtime, any `listen` sockets and the boxes that a manifest names (verifying `--require-attest` fail-closed before side effects when given, and recovering durable state from `<file>` when `--db=<file>` is given), then serves the Model Context Protocol of section 7 on standard input and output. |
| `tts-box codemode [--db=<file>] [--log-format=plain\|json] [--require-attest=<file>] <manifest>` | Initializes the in-process `tts-engine` runtime, any `listen` sockets and the boxes that a manifest names (verifying `--require-attest` fail-closed before side effects when given, and recovering durable state from `<file>` when `--db=<file>` is given), then executes untrusted strict TypeScript scripts over stdio NDJSON (and any `listen[].mode: "codemode"` or MCP `execute_code` endpoints) with pre-execution `__label` taint enforcement, host-edge secrets, transactional `Caps.kv` rollback and hash-chained WAL audit trails, as section 7.4 says. |
| `tts-box replay <manifest> <db> [--process=<name>] [--to-seq=<n>]` | Deterministically reconstructs process state from `<db>` under `<manifest>` in the in-process engine alone (starting no box and opening no network socket), prints JSON state lines on standard output, and exits 0, as section 8.1 says. |
| `tts-box wal status <db>` | Opens `<db>` read-only, prints one JSON object `{"turns":<n>,"snapshots":<m>,"pendingWorkflows":<p>,"latestSeq":<s>,"bytes":<b>}` on standard output, and exits 0 (or refuses with status 2), as section 8.2 says. |
| `tts-box wal compact <manifest> <db> [--keep-snapshots=<n>]` | Safely compacts `<db>` offline under `<manifest>` (snapshotting live JSON-snapshottable actors in the in-process engine with no boxes or sockets, pruning superseded turns outside pending workflows, keeping the latest `<n>` snapshots per actor with default `1`, checkpointing and vacuuming `<db>`), prints `{"compactedTurns":<n>,"compactedSnapshots":<m>,"retainedTurns":<r>,"retainedSnapshots":<s>}` on standard output, and exits with status 0, as section 8.2 says. |
| `tts-box wal backup <db> <dest>` | Performs an online atomic SQLite WAL backup (`VACUUM INTO`) of `<db>` to new file `<dest>` (safe while `tts-box host`, `tts-box serve` or `tts-box mcp` is actively running on `<db>`), prints `{"source":"<db>","dest":"<dest>","bytes":<n>,"turns":<t>,"snapshots":<s>}` on standard output, and exits 0 (or refuses with status 2), as section 8.2 says. |
| `tts-box wal verify <manifest> <db> [--json]` | Opens `<db>` read-only, runs SQLite `PRAGMA integrity_check`, verifies per-process SHA-256 hash chains and snapshot anchors, checks WAL turn sequence continuity, and deterministically replays recorded turns against `<manifest>` (from the most recent migrated snapshot for a migrated process) verifying stored snapshots (`0` ok, `1` corrupt/tamper/drift, `2` bad usage), as section 8.2 says. |
| `tts-box shadow [flags] <candidate-manifest> <db>` | Replays recorded WAL turns from `<db>` offline through `<candidate-manifest>` (zero boxes, zero network sockets), applying `migrate` on lagged snapshots and reporting behavioral/fuel/memory diffs, as section 8.3 says (cross-platform). |
| `tts-box bisect [flags] <manifest> <db>` | Binary-searches WAL history against a declarative predicate (`--invariant-fail`, `--effect`, `--status`, `--state-path`) to pinpoint the first culprit sequence, as section 8.3 says (cross-platform). |
| `tts-box repro --seq=<n> [--workflow] [--out=<file.test.ts>] <manifest> <db>` | Reconstructs pre-state at `seq - 1` and emits a standalone strict TypeScript `tts test` reproducer for turn `seq`, as section 8.3 says (cross-platform). |
| `tts-box studio [--listen=<addr:port>] [--allow-remote] <manifest> <db>` | Serves an offline read-only loopback Time-Travel Debugger UI and JSON API for sequence scrubbing, state diffs, capability waterfalls, and counterfactual "Fork from seq #N" execution, as section 8.3 says (cross-platform). |
| `tts-box status` | On Linux, prints `landlock <n>`, where `n` is the kernel's Landlock version, then one `read <path>` line per existing system path of section 2.4. On macOS, prints `sandbox macos-seatbelt` and one `read <path>` line per existing always-readable root of section 2.9. Exits 0. |
| `tts-box --help` / `tts-box -h` | Prints a human-readable subcommand usage summary on standard output and exits 0. |
| `tts-box --version` | Prints the 40-character commit hash the binary was built from, then a newline, on standard output and exits 0. |

Platform support:

- **Linux & macOS (`x86-64` and `aarch64`)**: `tts-box init`, `tts-box cage`, `tts-box sync`, `tts-box attest`, `tts-box shadow`, `tts-box bisect`, `tts-box repro`, `tts-box studio`, `tts-box doctor`, `tts-box audit`, `tts-box replay`, `tts-box wal status`, `tts-box wal compact`, `tts-box wal backup`, `tts-box wal verify`, `tts-box --help` / `tts-box -h`, `tts-box --version`, and strict-actor-only (`boxes: []`, or omitted `boxes` defaulting to `[]`) `tts-box host`, `tts-box serve`, `tts-box mcp` and `tts-box codemode` (including `--db` with optional `limits.compactEvery`, `--log-format=plain|json`, `listen` in `"http"`, `"mcp"`, `"admin"` and `"codemode"` modes with optional `tls` / `clientCa` mTLS, `hsts`, `allowCidrs`, `cors`, per-listener/per-IP `rateLimit`, `maxBodyBytes`, `X-Request-Id`, W3C `traceparent` and `SIGHUP` certificate reload, and host-brokered `http` with optional `tls` mTLS/CA, `keepAlive`, `retry`, `circuitBreaker` and `timeoutMs`, `peer`, `pools` and `timer`).
- **Sandbox support on Linux and macOS**: `tts-box run`, `tts-box add`, `tts-box install`, `tts-box status`, `tts-box dev` box fast-sync and any `tts-box host`, `tts-box serve`, `tts-box mcp` or `tts-box codemode` manifest with non-empty `boxes`. On other systems, these operations refuse with status 2 before starting a box.

Rules for every command:

- A command that refuses prints one line `tts-box: <reason>` on standard error, writes nothing on standard output and exits with status 2. Each section lists its refusals. A command that refuses has started no box.
- `tts-box` is built by the same `cargo build --release --locked` as `tts`, and sits beside it at `target/release/tts-box`. `doctor` inspects the `tts` that is in its own folder, and `dev` invokes sibling `tts check`; `host`, `serve`, `mcp`, `codemode`, `replay`, `wal compact`, `wal verify`, `sync`, `shadow`, `bisect`, `repro` and `studio` execute strict TypeScript programs and developer tooling in-process inside `tts-box`.
- `add`, `install`, and any `host`, `serve` or `mcp` whose manifest holds one or more `boxes` use the first `node` on their `PATH`, resolving version-manager shims such as mise, Volta and asdf to the real executable. For npm, the search order is `<prefix>/lib/node_modules/npm`, `<prefix>/libexec/lib/node_modules/npm`, `/usr/share/nodejs/npm`, `/usr/share/npm`, `/usr/lib/node_modules/npm`, then `/usr/local/lib/node_modules/npm`. `add` and `install` require npm 11.10 or newer.
- A `host`, `serve` or `mcp` using user systemd resource mode uses the first `systemd-run` and the first `systemctl` on its `PATH`.
- `add` and `install` use the first `sha256sum` on their `PATH` to make the stamp of section 3.4.
- `host`, `serve`, `mcp`, `add` and `install` run `systemd-run`, `systemctl` and `sha256sum` with no lock.

## 2. The lock

`tts-box run` is the launcher. Everything in a box runs behind it, and so does npm during `add` and `install`. Sections 2.1–2.8 describe Linux. Section 2.9 specifies how the shared grant works on macOS.

### 2.1 When the launcher refuses

The launcher starts nothing and exits with status 2 when one of these holds:

- Its real or effective user ID is root.
- Descriptor 0, 1 or 2 is a terminal.
- `<parent>` is not a whole number above 1, or is not the process that started the launcher.
- A flag is not one of sections 2.3, 2.8 and 3.2.
- `--connect-tcp=<port>` or `--bind-tcp=<port>` is not a whole number from 1 to 65,535, is given twice for the same port under the same flag, or is given together with `--net` or `--install`.
- `--listen` is given without `--net` and without `--bind-tcp`.
- A limit of section 2.8 is not a whole number above 0 (or above 10,000 for `--cpu-weight`), or is given twice.
- `--tasks` or `--cpu-weight` is given without `--memory`.
- `--memory`, `--tasks` or `--cpu-weight` is given and the launcher's own control group does not hold those limits, as section 2.8 says.
- `<folder>`, or a path in a flag, is not absolute or does not exist. `<program>` does not exist.
- Landlock is unavailable, the kernel reports `NotEnforced`, or the effective ABI is below `--min-landlock-abi=<n>` (an integer from 1 to 6, default 1). Port-scoped TCP grants and the npm install lock require ABI 4 or newer.
- Any step of section 2.2 fails.

### 2.2 What the launcher does, in order

1. Checks the refusals of section 2.1.
2. Keeps the environment variables the grant names and drops every other.
3. Closes every descriptor above 2.
4. Starts a new session and moves to `<folder>`.
5. Asks the kernel to send `SIGKILL` when the starter ends, then checks that `<parent>` is still its parent.
6. Sets the core-dump limit to zero and the core-dump filter to zero, the priority to 19, which is the lowest, and the out-of-memory mark to 1000, which makes it the first process the kernel ends.
7. Sets `no_new_privs`.
8. Clears ambient capabilities, drops the bounding set where permitted, clears effective, permitted and inheritable capabilities with `capset`, and verifies all three sets are empty. Applies the Landlock rules of sections 2.3 and 2.4 with `BestEffort` compatibility across ABI 1 through 6. ABI 6 adds signal and abstract Unix socket scoping. Seccomp enforces `net: false` without port grants on every supported ABI.
9. Installs the system-call filter of section 2.5.
10. Sets each limit of section 2.8 that a flag gives.
11. Replaces itself with `<program>`, which gets the arguments unchanged.

The kernel sends the signal of step 5 when the thread that started the launcher ends. A starter therefore keeps that thread alive for as long as the box should live.

Step 6 sets both the core-dump limit and the filter. The limit stops a dump that the kernel would write to a file. A kernel that pipes core dumps to a program does not apply the limit, and there the filter is what leaves the pages of the box's memory out of the dump. The core-dump filter is set before step 8 closes `/proc`, and it stays in place when step 11 replaces the launcher.

Step 10 comes after the system-call filter of step 9, so the launcher's own steps never run under a limit that step 10 sets.

The check of `--memory` is part of step 1. It makes no group and sets no limit: the launcher is already in its group when it starts, so every page it takes is counted from the first.

### 2.3 The grant

A grant has seven parts. The launcher takes each as a flag, and a manifest writes them as section 5 shows.

| Part | Flag | What it gives |
|---|---|---|
| read | `--read=<path>` | For a file: reading it. For a folder: listing it and reading every file under it. |
| write | `--write=<path>` | Everything read gives, and under a folder also creating, changing, renaming and removing files, folders and symbolic links. |
| env | `--env=<NAME>` | The variable, with the value the launcher's own environment holds. A name that is not set is skipped. |
| net | `--net` | Unrestricted IPv4 and IPv6 TCP and UDP sockets, as below. |
| listen | `--listen` | Listening for connections, as below. Needs `--net` or at least one `--bind-tcp`. |
| connectTcp | `--connect-tcp=<port>` | Connecting out by TCP (`SOCK_STREAM`) to `<port>` (1 to 65,535), and to no other TCP port. Refused together with `--net`. |
| bindTcp | `--bind-tcp=<port>` | Binding and listening on TCP `<port>` (1 to 65,535), and on no other TCP port. Refused together with `--net`. |

A grant with no part is the empty grant.

A write grant never gives a change of a file's mode, owner, times or extended attributes, and never the making of a device file, a named pipe or a socket file.

With `--net`, `--connect-tcp` and `--bind-tcp` all absent, a box can make no socket that leaves it. A pair of connected sockets inside the box still works, of the stream or the sequenced-packet type. A pair of the datagram type cannot be made in any state, because a datagram socket can send to a socket file outside the box.

With `--connect-tcp` or `--bind-tcp` (and `--net` off), Landlock restricts all TCP port access (`AccessNet`) to the named ports: `connect` succeeds only to a port given by `--connect-tcp` (other TCP ports get `EACCES`), and `bind` succeeds only on a port given by `--bind-tcp` (other TCP ports, including port 0, get `EACCES`). The system-call filter allows `socket` only for `AF_INET` or `AF_INET6` of the stream type (`SOCK_STREAM`, protocol 0 or TCP), and refuses `SOCK_DGRAM` with `EPERM`, so a port-scoped box cannot send UDP datagrams. `listen` is allowed when at least one `--bind-tcp` port is given, and gets `ENOSYS` when only `--connect-tcp` is given.

With `--net` on, a box can make IPv4 and IPv6 sockets, of the stream or datagram type, for TCP or UDP. They reach every address and port. A box with `--net` listens for connections only with `--listen`. Without it the `listen` call gets `ENOSYS`, so the box can connect out and can take no connection. No other family can be made in any state: no Unix socket, no raw socket and no netlink socket.

The network part gives no file. A box that looks names up also needs the resolver's files in its read part: `/etc/resolv.conf`, `/etc/hosts` and `/etc/nsswitch.conf`.

### 2.4 What every box may read

Beside its grant, a box may read:

- its own folder, `<folder>`, and everything under it;
- the one file `<program>`;
- each of these that exists: `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/etc/ld.so.cache`, `/etc/ssl/openssl.cnf`, `/etc/ssl/certs`, `/usr/share/ca-certificates`, `/etc/pki/tls/certs/ca-bundle.crt` and `/proc/self/stat`;
- the existing `lib` folder under a non-system Node installation prefix, such as one used by mise, Volta, nvm, /opt or Nix;
- with `--memory`: the one file `/proc/self/cgroup`, and the folder of the box's own control group under `/sys/fs/cgroup` with the files in it.

It may read nothing else. Nothing else under `/proc`, `/sys`, `/dev`, `/tmp` or a home folder is readable without a grant. A box cannot write in its own folder, and a box in a memory group cannot write in its group's folder.

With `/proc/self/stat` readable, `process.memoryUsage()` succeeds while `/proc/1/stat`, `/proc/self/environ`, and the rest of `/proc` remain closed (`os.cpus()` gives an empty list).

The two paths of a memory group are there so that the box can read its own limit. Node 24 sets its heap limit from the group's limit when it can read it. Measured on 2026-11-18 on the development machine: a box in a group of 268,435,456 bytes that could not read its limit chose a heap limit of 4,288 MiB, and the kernel ended it in 238 ms while it made and dropped small objects. With the two paths it chose 259 MiB and finished the same work.

### 2.5 System calls

The filter answers a call in one of three ways.

- A call made by any convention other than the launcher's native 64-bit architecture (`AUDIT_ARCH_X86_64` on x86-64, `AUDIT_ARCH_AARCH64` on aarch64) gets the error `ENOSYS`. That covers 32-bit x86, x32 and 32-bit ARM entries.
- A call that is not on the lists below gets `ENOSYS`.
- A call on the checked list whose arguments fail the check gets `EPERM`.

No call ends the box. Node and the C library try `io_uring_setup` and `clone3` at start and fall back when refused.

Allowed with any arguments:

`read` `write` `close` `fstat` `lstat` `stat` `newfstatat` `statx` `lseek` `pread64` `pwrite64` `readv` `writev` `preadv` `pwritev` `access` `faccessat` `faccessat2` `open` `openat` `getdents64` `readlink` `readlinkat` `getcwd` `chdir` `rename` `renameat` `renameat2` `mkdir` `mkdirat` `rmdir` `unlink` `unlinkat` `symlink` `symlinkat` `link` `linkat` `truncate` `ftruncate` `fallocate` `fsync` `fdatasync` `fadvise64` `copy_file_range` `sendfile` `statfs` `fstatfs` `umask` `mmap` `mprotect` `munmap` `mremap` `madvise` `brk` `rt_sigaction` `rt_sigprocmask` `rt_sigreturn` `sigaltstack` `restart_syscall` `pipe` `pipe2` `dup` `dup2` `dup3` `eventfd2` `epoll_create1` `epoll_ctl` `epoll_wait` `epoll_pwait` `epoll_pwait2` `poll` `ppoll` `select` `pselect6` `nanosleep` `clock_nanosleep` `clock_gettime` `clock_getres` `gettimeofday` `time` `getpid` `gettid` `getppid` `getuid` `geteuid` `getgid` `getegid` `getgroups` `getresuid` `getresgid` `capget` `exit` `exit_group` `uname` `sysinfo` `getrusage` `times` `getrandom` `futex` `set_tid_address` `set_robust_list` `rseq` `arch_prctl` `sched_getaffinity` `sched_yield` `sched_getparam` `sched_getscheduler` `getpriority` `kill` `tgkill` `tkill` `execve` `connect` `bind` `accept4` `getsockname` `getpeername` `getsockopt` `sendto` `recvfrom` `sendmsg` `recvmsg` `sendmmsg` `recvmmsg` `shutdown`

Allowed with checked arguments:

| Call | Allowed when |
|---|---|
| `clone` | The flags hold `CLONE_THREAD` and `CLONE_FILES`. |
| `fcntl` | The command is `F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`, `F_GETLK`, `F_SETLK`, `F_SETLKW`, `F_OFD_GETLK`, `F_OFD_SETLK`, `F_OFD_SETLKW` or `F_GETPIPE_SZ`. |
| `ioctl` | The request is `TCGETS`, `TIOCGWINSZ`, `FIONBIO`, `FIONREAD`, `FIOCLEX` or `FIONCLEX`. |
| `prctl` | The option is `PR_SET_NAME` or `PR_GET_NAME`. |
| `prlimit64` | The process id is 0, which names the box itself. |
| `setsockopt` | The level is not `SOL_SOCKET`, or the option is none of `SO_SNDBUF`, `SO_RCVBUF`, `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE`. |
| `socketpair` | The family is `AF_UNIX` and the type is `SOCK_STREAM` or `SOCK_SEQPACKET`. |
| `listen` | The grant has `--listen` or at least one `--bind-tcp` port. Without either, `listen` is not on any list. |
| `socket` | With `--net` or `--install`: the family is `AF_INET` or `AF_INET6`, the type is `SOCK_STREAM` or `SOCK_DGRAM`, and the protocol is 0, TCP or UDP. With `--connect-tcp` or `--bind-tcp` (and `--net` off): the family is `AF_INET` or `AF_INET6`, the type is `SOCK_STREAM`, and the protocol is 0 or TCP (`SOCK_DGRAM` gets `EPERM`). With none of those flags, `socket` is not on any list. |

Never allowed. A later version of this contract may add calls to the lists above. It may not add one of these:

`fork` `vfork` `clone3` `execveat` `ptrace` `process_vm_readv` `process_vm_writev` `pidfd_open` `pidfd_send_signal` `pidfd_getfd` `process_madvise` `kcmp` `setns` `unshare` `mount` `umount2` `pivot_root` `chroot` `chmod` `fchmod` `fchmodat` `chown` `fchown` `lchown` `fchownat` `utime` `utimes` `futimesat` `utimensat` `setxattr` `lsetxattr` `fsetxattr` `removexattr` `lremovexattr` `fremovexattr` `mknod` `mknodat` `msgget` `msgsnd` `msgrcv` `msgctl` `semget` `semop` `semctl` `shmget` `shmat` `shmctl` `mq_open` `mq_unlink` `mq_timedsend` `mq_timedreceive` `mq_notify` `add_key` `request_key` `keyctl` `bpf` `perf_event_open` `userfaultfd` `io_uring_setup` `io_uring_enter` `io_uring_register` `inotify_init` `inotify_init1` `inotify_add_watch` `fanotify_init` `setuid` `setgid` `setreuid` `setregid` `setresuid` `setresgid` `setgroups` `capset` `setpriority` `sched_setaffinity` `sched_setscheduler` `sched_setparam` `sched_setattr` `ioprio_set` `personality` `kexec_load` `reboot` `init_module` `finit_module` `delete_module` `swapon` `swapoff` `acct` `settimeofday` `clock_settime` `adjtimex` `sethostname` `setdomainname` `quotactl` `name_to_handle_at` `open_by_handle_at`

### 2.6 One process

A box is one process. It may start threads. It cannot start a process: `fork`, `vfork` and `clone3` are refused, and `clone` makes threads only. Every thread shares the box's one table of open descriptors, because `clone` without `CLONE_FILES` is refused.

A box cannot signal or trace a process outside itself, and cannot enter a new namespace.

### 2.7 What the lock leaves open

The checks record these reaches and do not judge them.

1. A box can ask about any path whose folders the user may search: whether it exists, and its kind, size, owner, mode and times. It cannot read the file or list the folder.
2. A box can replace itself with a program file it may read. The new program runs under the same lock.
3. With the network on, a box reaches every address, the machine's own services included.
4. A box may use all the processor time the machine gives it, and the lock puts no count on its threads. Step 6 of section 2.2 makes it the last to run and the first to be ended. Section 2.8 bounds the memory of one box, by a memory group or by an address-space limit. Nothing bounds the sum over all boxes.
5. A box reads everything under the folders of section 2.4.
6. A box learns its process id, its user and group ids, the host's name and kernel version, the time and the size of the machine's memory. A box in a memory group also learns the name of its group and reads the group's counters.
7. During an install, npm can send UDP to any address and connect by TCP to port 443 at any address. Landlock has no rule for UDP below version 10.
8. Where the machine pipes core dumps to a program, that program still starts for each box that ends by a signal. The dump holds no page of the box's memory. It still holds each thread's registers and the names of the files the box had mapped.
9. A box with a write grant on `/proc` can set its own core-dump filter back.
10. An install runs npm with no limit of section 2.8.
11. Under an address-space limit, the kernel holds memory for a box that no limit of section 2.8 counts: for each thread the box starts, for the descriptors a box has sent to itself through a socket pair and not yet received, which the kernel counts for the user and not for the box, and for files it writes under a granted path on a memory file system. The contract gives no number of bytes for what the kernel holds for one descriptor.
12. With the network on, TCP holds memory for a box beyond its open descriptors. TCP makes its buffers larger without a call from the box. It holds data that the box wrote to a connection and then closed. With the listen part, it holds data that has arrived for a connection that waits at a listener of the box. Neither is an open descriptor. A memory group counts the buffers of the sockets that the box made, open or closed. It does not count data that has arrived for a connection the box has not accepted: the kernel charges that to no group, and only the machine's own limit on TCP memory bounds it. That is why listening is a part of its own, which a grant for a box that only connects out leaves off. Under an address-space limit no limit of section 2.8 bounds any of it.
13. In a memory group, a page of a file is charged to the group that touched it first, and stays there. A box may therefore carry pages of a file that other processes also use, and may use pages that another group carries. The kernel's guide to control groups says that a group's use "may go over the limit temporarily".
14. A box in a memory group whose JavaScript heap reaches Node's own heap limit is ended by Node and not by the kernel. Node chooses that limit from the group's limit, and section 2.8 gives the values measured.
15. A file that a box in a memory group writes under a granted path on a memory file system counts against the box's limit while the box lives. The file stays in memory when the box and its group have ended, so each start can leave up to one limit behind.
16. A memory group does not count huge pages that the machine set aside beforehand. The kernel's guide to control groups says that the memory controller counts them only where the control group tree is mounted with `memory_hugetlb_accounting`. A box may map such pages, because section 2.5 allows `mmap` with any arguments.
17. A box with a write grant on `/sys/fs/cgroup`, or on a folder from which the user's systemd reads its units, can lift the limit of any memory group of the same user. Section 5 refuses such a grant where the host's own boxes run in memory groups. It does not refuse it for a host that names `limits.addressSpace`, and a box of that host could lift the limit of another host's box. The launcher by itself refuses no write path, so a box that a person starts with `tts-box run`, `--memory` and such a grant can lift its own limit.
18. A write grant on a file that the user's account runs or reads by itself lets a box run a program outside the lock, the next time the account reads that file. A unit folder of the user's systemd is such a place, and so are a folder of `PATH` and a shell's start file. This holds with either bound. Section 5 refuses the unit folders for a host whose boxes run in memory groups. For every host it refuses the folders of the host's own `PATH` and `LD_LIBRARY_PATH`, the Node shim and resolved executable and npm's folder. It names no other such place, and no list of them can be complete. The host's environment can name more files that the loader reads, as `LD_PRELOAD` and `LD_AUDIT` do, and an entry of `LD_LIBRARY_PATH` that holds a `$` name is not guarded. A write grant is safe only on a folder that holds data and no program or settings file. The launcher by itself refuses no write path, and install reads no grant.
19. A strict process may ask again after every answer, and sections 6.4 and 6.5 set no number of asks or HTTP calls for one request. One message from the caller can therefore keep the host and the engine busy without end, with no further request. Measured on 2026-11-19 on the development machine and not promised: the host then used 0.27 of a processor and the engine 0.55, and a second strict process answered as quickly as before.

### 2.8 Limits

A box's memory is bounded in one of two ways, and the manifest chooses which (section 5). The limit on open descriptors applies with both. With a memory group, the host also bounds the box's task count and sets its processor weight on the group.

| Bound | What bounds the box | Flags the host passes |
|---|---|---|
| A memory group | The kernel's memory, pids and cpu controllers, for a control group that holds the box and nothing else. | `--memory`, `--tasks`, `--cpu-weight` and `--descriptors` |
| An address-space limit | The kernel's limit on the address space of the process. | `--address-space` and `--descriptors` |

The launcher takes five limit flags.

| Flag | What it does |
|---|---|
| `--memory=<bytes>` | Checks that the launcher's own control group is a memory group with this limit. |
| `--tasks=<count>` | Checks that the launcher's own control group has `pids.max` equal to `<count>`. Needs `--memory`. |
| `--cpu-weight=<weight>` | Checks that the launcher's own control group has `cpu.weight` equal to `<weight>` (1 to 10,000). Needs `--memory`. |
| `--address-space=<bytes>` | Sets a limit on the address space the box may hold. |
| `--descriptors=<count>` | Sets a limit on the descriptors the box may have open. |

Each value is a whole number above 0 (`--cpu-weight` is at most 10,000), and each flag may be given once.

**A memory group.** A memory group is a control group of version 2 whose `memory.max` holds the limit and whose `memory.swap.max` holds 0 when swap accounting exists. A missing `memory.swap.max` is accepted on swapless or unaccounted kernels. A present value of `max` or any nonzero value is refused. The launcher makes no group. Its starter puts it in one before it runs, and section 6.1 says how the host does that. With `--memory` the launcher reads its own group from `/proc/self/cgroup`. It refuses unless that group's `memory.max` holds the flag's value, rounded down to a whole page, and the swap limit meets the rule above. When `--tasks` is also given, it refuses unless that group's `pids.max` holds `<count>`. When `--cpu-weight` is also given, it refuses unless that group's `cpu.weight` holds `<weight>`. The kernel keeps a memory limit in whole pages, so a limit takes effect rounded down to a whole page. The check does not ask who made the group.

The limit counts what the kernel's memory controller counts for the group. The kernel's guide to control groups of version 2 gives the list. It holds the anonymous memory of the box, the pages of files that the box touched first, kernel memory that the box causes, and the buffers of the sockets that the box made, TCP among them. When a box reaches its limit and the kernel can free nothing more of the group, the kernel ends the box. Section 6.4 says what its asker gets.

A box cannot raise its limit or leave its group. Both need a write under `/sys/fs/cgroup`. The lock gives no box that write, and section 5 refuses a manifest that would grant it. A box cannot start a process at all (section 2.6), so none runs outside its group. The host gives a box in a memory group no address-space limit.

**An address-space limit and the limit on open descriptors.** In step 10 the launcher sets the soft and the hard limit to the value: `RLIMIT_AS` for the address space and `RLIMIT_NOFILE` for the descriptors. Without a flag the launcher sets no such limit, and the box has the one its starter has. A box may lower a limit of its own. It cannot raise a hard limit. A value the kernel does not take makes step 10 fail.

Past the address-space limit `mmap` and `mremap` fail with `ENOMEM`, and `brk` leaves the break where it was. A program that cannot start under its limit ends at start, and section 6.4 says what its asker gets. The limit counts private and shared mappings alike.

Past the limit on open descriptors the kernel refuses each call that would make one, with `EMFILE`. A descriptor sent to the box through a socket past the limit does not arrive. The limit holds for the whole box, because every thread shares one table (section 2.6). A box cannot make the buffer of a socket or a pipe larger than the machine's default (section 2.5). The limit therefore also bounds what the kernel holds in the buffers of the Unix sockets and pipes the box has open. Section 2.7 lists what each bound leaves open.

Measured on 2026-11-18 in memory groups, on the hosted runner unless the line says otherwise, and not promised:

- An idle box's group held 11.0 to 12.5 MB.
- All 50 surveyed packages, and one box that holds all 50, behaved in a group of 1,073,741,824 bytes as with no limit. The largest peak of a group that held one package was 81,952 kB, and the group that held all 50 peaked at 111,508 kB.
- Node 24 chose a heap limit of 259 MiB in a group of 268,435,456 bytes and in one of 536,870,912, and of 560 MiB in one of 1,073,741,824. In that last group a box kept 7,000,000 objects, used 360,838,200 bytes of heap and lived, with a group peak of 487,768,064. On the development machine the same box in a group of 536,870,912 ended at a peak of 282,038,272, and the kernel had ended nothing. Under an address-space limit of 2,147,483,648 bytes and no group, Node there chose 1,120 MiB.
- A box at 64 open descriptors started 8 worker threads and each answered.
- A box that filled buffers without end in a group of 268,435,456 bytes was ended in 73 to 158 ms, in 8 of 8 runs. A box that filled 28 TCP connection pairs to itself in a group of 67,108,864 was ended in 33 to 36 ms, in 3 of 3.
- The first box to run a copy of the Node program that nothing had run before peaked at 46,116,864 bytes, of which 36,585,472 were pages of files. The next two peaked at 9,199,616 and 9,457,664.
- A box in a group of 67,108,864 bytes made 600 connections to its own listener, wrote 65,536 bytes to each, closed them and accepted none. The machine's TCP memory rose by 10,383 pages, the group counted 774,144 bytes of socket memory, and the box lived. On the development machine 2,800 such connections held 195.6 MB the same way. There a box in a group of the default limit held 332.5 MB after 4,500 such connections while its group read 65,392,640 bytes, and a box in a group of 67,108,864 bytes was ended by the kernel between 3,500 and 4,500. With the network part and no listen part the same box got `ENOSYS` from `listen`, and the machine's TCP memory stayed at 0 pages.
- On the development machine a process in a group sent 6,528,256 bytes into Unix socket pairs, and the group's use rose by 6,815,744.
- On the development machine a limit of 1,000,000,000 read back as 999,997,440.
- On the development machine a launcher with `--memory` in a scope that held the right limit and no limit on swap refused, and named `memory.swap.max`.
- On the development machine a process in a group of 67,108,864 bytes that wrote a file on a memory file system was ended when the file held 65,720,320 bytes. Three such groups, one after another, left 149,606,400 bytes in three files.
- The development machine had set aside no huge pages, so no run has shown item 16 of section 2.7.

Measured on 2026-11-17 under the address-space limit and the limit on open descriptors, and not promised:

- Node 24 did not start under 1,100 MiB of address space and started under 1,200 MiB, on both machines. An idle box held 1,414 MiB of address space on the hosted runner.
- Under 2,048 MiB all 50 surveyed packages, and one box that holds all 50, behaved as with no limit.
- On the development machine each worker thread of Node 24 reserved 591 MiB of address space and used about 12 MiB of memory. Under 2,048 MiB Node started one worker thread, and the whole process ended when it started a second. Under 4,096 MiB it started four.
- On the development machine, with no lock, Node 24 started under 32 open descriptors and not under 24. With a server, a fetch and a worker thread it had 29 open. Under 64 all 50 surveyed packages behaved as with no limit.
- With no larger buffer asked for, the Unix socket pairs of a box with 64 descriptors held 13,762,560 bytes on the hosted runner, and with 256 descriptors 57,802,752 bytes on both machines.
- The pipes of a process with 64 descriptors held 1,966,080 bytes on the development machine.
- With the network on, the TCP connections of a box with 64 descriptors took 159 to 257 MB of data that nothing read.
- On the development machine a process with four open descriptors held 397,197,312 bytes of TCP memory, in 100 connections to its own listener that it had written full and closed.

### 2.9 The macOS local sandbox

`macos-seatbelt` applies a default-deny kernel Seatbelt profile through `sandbox_init_with_parameters` before executing the canonical program. Canonical paths are passed as profile parameters. The launcher refuses root, terminal descriptors 0–2, a parent mismatch and any failure to apply confinement. It closes inherited descriptors 3 and above, creates a session, changes to the box folder, sets priority 19, sets `RLIMIT_CORE=0`, installs the profile, and then applies the requested `RLIMIT_NOFILE` before exec. The program receives only the environment variables named in the grant.

File metadata may be read. Listing the root directory `/` is permitted for Node and dyld startup. This rule covers the root entry alone. File contents are readable in the canonical box folder, at the program path and on explicit read and write grants. Existing system roots for the runtime include `/usr/lib`, the system dyld and Cryptex roots, system frameworks, CoreServices, `/System/Library/OpenSSL`, dyld and timezone data, `/usr/share/zoneinfo`, `/private/etc/localtime`, `/private/etc/ssl` and the individual runtime devices in `/dev` (`null`, `zero`, `urandom`, `random`, `dtracehelper`). A program under `/opt/homebrew` or `/usr/local` receives that prefix's existing `lib`, `opt`, `Cellar`, `etc/openssl@3` and `etc/ca-certificates` roots. A non-system runtime prefix can also supply an existing `lib` directory that is itself a real directory. The program, box folder and runtime read roots permit executable mappings. Explicit read grants provide data access. A write grant denies executable mappings throughout the granted path, including paths covered by an executable read rule.

Only explicit write paths permit data writes, creation and unlinking. Owner, mode, timestamp and extended-attribute changes and special-device creation are denied. The launcher additionally permits data writes and ioctls on `/dev/null` and `/dev/dtracehelper`. The profile permits `process-exec` for the canonical program only, denies `process-fork` and limits signals to self. Runtime threads are allowed. The profile permits `sysctl-read` for startup. XNU checks UID equality for unprivileged `KERN_PROCARGS2` callers and applies code-signing restrictions to environment reads. Native code in a macOS box can inspect arguments and, where XNU permits, environment data of host processes running as the same UID. Linux Landlock and seccomp isolate `/proc/<ppid>/environ` and block `process_vm_readv`.

- Without a network grant, TCP, UDP and Unix socket connections and listening are denied.
- `--connect-tcp` permits outbound TCP only to the named ports. `--bind-tcp` permits binding and incoming TCP only on the named local ports.
- `--install` permits outbound TCP 443, UDP 53 and the DNS resolver socket `/private/var/run/mDNSResponder`, with the DNS Mach lookups required by the resolver.
- `--net` permits outbound TCP and UDP, the DNS socket and DNS lookups. With `--listen` it also permits TCP and UDP binding and incoming traffic.

Raw `tts-box run` refuses `--memory`, `--tasks`, `--cpu-weight`, `--address-space` and `--min-landlock-abi` with status 2. macOS has no Linux cgroup v2, seccomp-BPF, kernel address-space limit or `PR_SET_PDEATHSIG` in this sandbox. Under `host`, `serve` and `mcp`, the manifest `memory` or `addressSpace` byte bound sets V8's `--max-old-space-size` and a host-side polling watchdog. The host samples physical footprint with `proc_pid_rusage` (`RUSAGE_INFO_V2`) and kills the box for exceeding the configured bytes. Usage can exceed the bound between samples.

## 3. Install and Add

`tts-box install <source> <folder>` makes the box folder `<folder>` from the two files `package.json` and `package-lock.json` in `<source>`, optional `adapter.mjs` or `bridge.json` (mutually exclusive) in `<source>`, and optional local TypeScript/ESM/CJS source folder `<source>/app/` (when `adapter.mjs` or `bridge.json` is present). No code from any package runs during an install.

`<source>` may also hold package files, whose names end in `.tgz`. The lockfile names such a file as `file:<name>.tgz` and gives its `integrity`, as it does for a package from the registry. A package of the owner's own is installed this way, with no network.

### 3.1 When install refuses

Install changes nothing and exits with status 2 when one of these holds:

- `<folder>` exists, or its parent folder does not.
- Either `package.json` or `package-lock.json` is missing or is not valid JSON.
- `<source>/adapter.mjs` exists and is not a regular file (for example, it is a folder or a symbolic link).
- `<source>/bridge.json` exists and:
  - is not a regular non-symlink file;
  - `<source>/adapter.mjs` also exists (`adapter.mjs` and `bridge.json` are mutually exclusive);
  - is not valid UTF-8 JSON matching `{"kind":"fetch"|"node-http","entry":"<rel-path>","export"?:"<name>"}` with no unknown keys, where `entry` is a non-empty relative path containing no `\`, `..`, or leading `/` naming an existing regular file under `<source>/app/` or `<source>/`.
- `<source>/app` exists and:
  - neither `<source>/adapter.mjs` nor `<source>/bridge.json` exists;
  - `<source>/app` is not a real non-symlink directory, or contains zero files, more than `256` files, a nesting depth greater than `8`, total file bytes greater than `16,777,216` (`16 MiB`), any symbolic link, any non-regular/non-directory entry, any hidden dot-entry (starting with `.`) or `node_modules` folder, or any file whose extension is not one of `.ts`, `.mts`, `.cts`, `.js`, `.mjs`, `.cjs`, `.json`, `.html`, `.css`, `.sql`, `.svg`, `.txt`, `.md`, `.wasm`, `.ejs`, `.hbs`, `.njk`, `.pug`, `.yaml`, `.yml`, `.map`, `.ttf`, `.otf`, `.woff`, `.woff2`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.ico`, `.avif`, `.xml`, `.webmanifest`, `.br` or `.gz`.
- Without `<source>/adapter.mjs` and without `<source>/bridge.json`, `package.json` does not name exactly one package under `dependencies`; with `<source>/adapter.mjs`, `package.json` does not name between `1` and `64` string-version packages under `dependencies`; with `<source>/bridge.json`, `package.json` does not name between `0` and `64` string-version packages under `dependencies`; or `package.json` has one of the keys `devDependencies`, `optionalDependencies`, `peerDependencies` or `workspaces`.
- The lockfile's `lockfileVersion` is not 3.
- The lockfile's `packages` is missing or empty, or an entry of it, other than the entry `""`:
  - has no `integrity` that starts with `sha512-`; or
  - has no `resolved`, or its `resolved` is neither an `https://registry.npmjs.org/` URL ending in `.tgz` nor `file:<name>.tgz` where `<name>` is non-empty, contains no `/`, `\` or `..`, and `<source>/<name>.tgz` is a regular file.
- npm is older than 11.10.

### 3.2 The install lock

Install runs npm through the launcher, with the box folder `<staging>/box` and exactly these flags:

`--install --write=<staging> --read=<npm's folder> --read=/etc/resolv.conf --read=/etc/hosts --read=/etc/nsswitch.conf --env=HOME`

A resolver file that does not exist is left out. Distro npm under `/usr/share/nodejs/npm` also receives read access to `/usr/share/nodejs` for its dependencies. `HOME` is `<staging>`.

Install gives npm no limit of section 2.8.

On Linux, `--install` follows the rules below. On macOS it uses the outbound TCP 443, UDP 53 and DNS socket grants of section 2.9. The manifest cannot ask for `--install`. It gives the sockets that `--net` gives, with two limits: TCP connects to port 443 and to no other port, and no TCP port can be bound. It is refused together with `--net`, and so with `--listen`.

Everything else is the lock of section 2. The install lock therefore refuses a change of mode, owner, times or extended attributes, a write outside `<staging>`, and a new process. A check may run any program under the same flags in npm's place.

The program is Node. Its arguments are npm's `bin/npm-cli.js`, then `ci --ignore-scripts --no-bin-links --allow-git=none --allow-remote=none`, then flags that keep npm's cache, logs and settings files inside `<staging>`.

### 3.3 What install does, in order

1. Removes a folder `<folder>.staging` left by an earlier install, makes `<folder>.staging/box`, and copies the two files and every `.tgz` file of `<source>` into it. `<staging>` is `<folder>.staging`.
2. Runs npm under the install lock (skipped when `<source>/bridge.json` is present and `package.json` declares `0` dependencies). If npm ends with an error or by a signal, install removes `<staging>`, passes npm's standard error on, and exits with status 1.
3. Writes the entry file of section 4 as `<staging>/box/entry.mjs`, copies `<source>/adapter.mjs` to `<staging>/box/adapter.mjs` if `<source>/adapter.mjs` exists, copies `<source>/bridge.json` to `<staging>/box/bridge.json` and writes the built-in `bridge.mjs` as `<staging>/box/bridge.mjs` if `<source>/bridge.json` exists, and copies every verified regular file under `<source>/app/**` to `<staging>/box/app/**` if `<source>/app` exists.
4. Writes the stamp of section 3.4.
5. Renames `<staging>/box` to `<folder>`, removes `<staging>` and exits with status 0.

Install never follows a link inside `<staging>`. A link that npm left there, under any name, changes no file outside `<staging>`.

An install that is killed leaves no `<folder>`, and the next install of the same folder works.

Because the scripts are off, no `preinstall`, `install`, `postinstall` or `prepare` script runs and no `binding.gyp` is built. Because the links are off, no link to a package's command is made.

### 3.4 The stamp

The stamp of the box folder `<folder>` is the file `<folder>.stamp`, beside the folder and not inside it.

- When neither `<source>/adapter.mjs` nor `<source>/app` exists, the stamp holds the SHA-256 hash of the bytes of `<source>/package-lock.json`, as 64 lower-case hexadecimal digits and a newline.
- When `<source>/adapter.mjs` exists and `<source>/app` does not, let `<lock>` be the 64 lower-case hexadecimal SHA-256 digits of `<source>/package-lock.json` and `<adapter>` be the 64 lower-case hexadecimal SHA-256 digits of `<source>/adapter.mjs`. The stamp holds the SHA-256 hash of the 130 ASCII bytes `<lock>\n<adapter>\n`, as 64 lower-case hexadecimal digits and a newline.
- When both `<source>/adapter.mjs` and `<source>/app` exist, let each verified regular file under `<source>/app` be sorted lexicographically by its POSIX relative path `<rel>` (for example `app/routes.ts`) with 64-digit lower-case hex SHA-256 `<hash>`. The stamp holds the SHA-256 hash of the UTF-8 byte sequence `<lock>\n<adapter>\n` followed by one line `<rel>\t<hash>\n` for each file in sorted order, as 64 lower-case hexadecimal digits and a newline.
- When `<source>/bridge.json` exists, let `<bridge>` be the 64 lower-case hexadecimal SHA-256 digits of `<source>/bridge.json`. The stamp uses domain separation and holds the SHA-256 hash of the UTF-8 byte sequence `bridge\n<lock>\n<bridge>\n` followed (when `<source>/app` exists) by one line `<rel>\t<hash>\n` for each sorted verified regular file under `<source>/app`, as 64 lower-case hexadecimal digits and a newline. Plain and `adapter.mjs` stamps are unchanged.

The owner approves a box by writing that hash into the manifest. Without an adapter, `sha256sum package-lock.json` prints it. Changing `package-lock.json`, `adapter.mjs`, or any file under `app/`, or adding or removing `adapter.mjs` or any file under `app/`, changes the stamp.

### 3.5 `tts-box add`

`tts-box add <source> <spec> [<spec>…] [--before=<cutoff>] [--adapter=<file>] [--manifest=<path> --box=<name>]` resolves `1..=64` packages under the install lock of section 3.2 without running package code on the host, writes `package.json` and `package-lock.json` (and copies `<file>` to `<source>/adapter.mjs` when `--adapter` is given) in `<source>`, prints the 64-character stamp of section 3.4 (binding `<source>/adapter.mjs` and `<source>/app/` when present) followed by a newline on standard output, and exits with status 0.

`add` changes nothing in `<source>` and exits with status 2 when one of these holds:

- `<source>` exists and is not a folder, or `<source>` does not exist and its parent folder does not exist.
- Zero or more than `64` `<spec>` arguments are given, or `>= 2` `<spec>` arguments are given without `--adapter` and without an existing regular `<source>/adapter.mjs`.
- `--adapter` is given twice, or `<file>` does not exist or is not a regular file (for example, it is a folder or a symbolic link).
- `--adapter` is not given and `<source>/adapter.mjs` exists and is not a regular file, or `<source>/app` exists and fails any check of section 3.1.
- Any `<spec>` is empty, begins with `-`, or names a `git`, `git+`, `github:`, `http:` or `https:` source (a local tarball in `<source>` may be named as `file:<name>.tgz`, where `<name>` contains no `/`, `\` or `..` and `<source>/<name>.tgz` is a regular file).
- Exactly one of `--manifest=<path>` and `--box=<name>` is given, either is repeated or empty, `<path>` is unreadable or invalid JSON, or `<name>` is absent from `manifest.boxes`.
- `--before` is given twice, or `<cutoff>` is none of: `<n>d` (whole days, `n >= 0`), `<n>h` (whole hours, `n >= 0`), `YYYY-MM-DD`, or an ISO-8601 UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`.
- npm is older than 11.10.
- The resolved `package.json` and `package-lock.json` fail any check of section 3.1.

When `--before` is left out, `add` applies a release-age cooldown of `7d` (`7 * 86,400,000` milliseconds before the current UTC time) and passes `--before=<timestamp>` to npm, refusing newly published versions younger than the cutoff. Passing `--before=0d` or `--before=0h` omits npm's `--before` flag when an operator deliberately approves a newer release.

What `add` does, in order:

1. Removes a folder `<source>.staging` left by an earlier run, makes `<source>.staging/box`, and for each `file:<name>.tgz` `<spec>`, copies `<source>/<name>.tgz` into `<source>.staging/box`.
2. Writes a minimal `package.json` (`{"name":"box","private":true}`) in `<source>.staging/box` and runs npm through the launcher under the exact install lock of section 3.2, with arguments `install <spec1> [<spec2>…] --save-exact --package-lock-only --ignore-scripts --no-bin-links --allow-git=none --allow-remote=none --no-audit --no-fund --no-update-notifier`, plus `--before=<timestamp>` when the cooldown is non-zero, and cache/config flags inside `<source>.staging`. If npm ends with an error or by a signal, `add` removes `<source>.staging`, passes npm's standard error on, and exits with status 1.
3. Reads `<source>.staging/box/package.json` and `<source>.staging/box/package-lock.json` (without following symbolic links) and checks them against section 3.1, including `sha512-` integrity and `https://registry.npmjs.org/` or local `file:<name>.tgz` `resolved` URLs on every package entry. If a check fails, `add` removes `<source>.staging` and exits with status 2.
4. Creates `<source>` if missing, writes `package.json` and `package-lock.json` in `<source>`, copies `<file>` to `<source>/adapter.mjs` when `--adapter=<file>` was given, removes `<source>.staging`, prints the stamp of section 3.4 (incorporating `<source>/adapter.mjs` and `<source>/app/` when present) on standard output, and exits with status 0.

When `--manifest=<path> --box=<name>` is passed, step 4 additionally replaces `boxes[<name>].lockfile` in `<manifest>` atomically through a sibling temporary file and rename, preserving unrelated bytes and formatting, and re-runs `tts-box sync <manifest>` when `<manifest-dir>/.tts/caps.ts` already exists.

### 3.6 `tts-box audit`

`tts-box audit <source> [--offline] [--osv-file=<path> | --osv-url=<url>]` audits `<source>` without starting any box or running any package code:

1. **Refusals (status 2).** `audit` writes `tts-box: <reason>` on standard error, writes nothing on standard output, and exits with status 2 when:
   - `<source>` is missing or not a folder, or `package.json`, `package-lock.json`, `adapter.mjs` or `app/` in `<source>` fails any structural, integrity or `resolved`-URL check of section 3.1 (ignoring the destination `<folder>` and npm-version checks of `install`);
   - an unknown flag is given, `--offline`, `--osv-file` or `--osv-url` is repeated, `--offline` is combined with `--osv-file` or `--osv-url`, or `--osv-file` and `--osv-url` are both given;
   - `--osv-file=<path>` cannot be read or is not valid UTF-8 JSON matching the OSV batch response shape `{"results":[…]}`, or `--osv-url=<url>` is not a valid `http://` or `https://` URL, or the OSV HTTP request fails, times out, or returns non-200 or malformed JSON.
2. **Package extraction and OSV query.** From `package-lock.json`'s `packages` map (excluding `""`), `audit` collects every unique `(name, version)` pair of registry packages (deriving the npm package name from the last `node_modules/<pkg>` segment of the lockfile key, including `@scope/name`, and reading its exact `"version"` string; local `file:<name>.tgz` entries are counted in `packages` and validated by section 3.1, and queried when they carry `"name"` and `"version"` or skipped for OSV when unnamed).
   - With `--offline`, no network connection is opened and OSV querying is skipped (`"advisories": 0`, `"offline": true`).
   - With `--osv-file=<path>`, `audit` reads the OSV batch response JSON from `<path>` (matching `results[i].vulns` to the `i`-th sorted `(name, version)` query entry, or matching keyed `{"<name>@<version>":[…]}` / `results` entries).
   - Otherwise, `audit` sends `POST` with `Content-Type: application/json` and body `{"queries":[{"package":{"name":"<name>","ecosystem":"npm"},"version":"<version>"},…]}` (sorted lexicographically by `(name, version)`) to `--osv-url=<url>` or default `https://api.osv.dev/v1/querybatch`, and inspects `results[i].vulns`.
3. **Output and exit codes.**
   - `audit` prints one JSON summary line `{"packages":<n>,"advisories":<a>,"offline":<bool>}` on standard output (`<n>` is the number of non-root lockfile package entries checked, `<a>` is the total number of advisories matched, and `<bool>` is `true` when `--offline` was given and `false` otherwise).
   - When `<a> === 0`, `audit` writes nothing on standard error and exits with status `0`.
   - When `<a> > 0`, `audit` writes one line per advisory (`tts-box audit: <name>@<version>: <id> <summary>`) on standard error in deterministic order and exits with status `1`.

### 3.7 `tts-box init`

`tts-box init <dir> [--template=basic|webhook|mcp|hono|express]` scaffolds a ready-to-run strict TypeScript project in a new folder `<dir>` (defaulting `--template` to `basic`), prints the created file paths and next-step commands on standard output, and exits with status `0`:

1. **Refusals (status 2).** `init` writes `tts-box: <reason>` on standard error, writes nothing on standard output, creates nothing on disk, and exits with status `2` when:
   - `<dir>` is missing or empty, `<dir>` already exists (as a file, folder or symbolic link), or `<dir>`'s parent folder does not exist;
   - `--template` is given twice, or its value is not one of `basic`, `webhook`, `mcp`, `hono` and `express`;
   - any unknown flag or extra positional argument is given.
2. **Scaffolded files.**
   - For `basic`, `webhook` and `mcp`, `init` creates `<dir>` and writes four UTF-8 files inside it: `<dir>/actor.ts`, `<dir>/actor.test.ts`, `<dir>/manifest.json`, and `<dir>/README.md` (with `export const start`, `export function invariant`, entry `handle`, unit tests `test_*`, and exact `tts` / `tts-box` commands).
   - For `hono` and `express`, `init` creates `<dir>` with zero `adapter.mjs` and writes:
     - `<dir>/policy.ts`: strict TypeScript gatekeeper actor (`start`, `invariant`, `handle`) validating paths, headers, and binary/text payloads before forwarding to box `web`.
     - `<dir>/policy.test.ts`: strict TypeScript unit-test file (`test_*`) importing from `./policy.ts`.
     - `<dir>/manifest.json`: valid section 5 manifest declaring `policy.ts`, box `web` (`folder: "box/installed"`, `grant: { read: [], write: [], env: [], net: false }`), and HTTP `listen` routes.
     - `<dir>/box/bridge.json`: built-in zero-glue bridge config (`{"kind":"fetch","entry":"app/routes.ts"}` for `hono`, or `{"kind":"node-http","entry":"app/server.ts"}` for `express`).
     - `<dir>/box/app/package.json` and `<dir>/box/app/routes.ts` (`hono`) or `<dir>/box/app/server.ts` (`express`): native TypeScript route handler ready for `tts-box add` + `tts-box install`.
     - `<dir>/README.md`: verification (`tts check`, `tts test`, `tts prove`), `add`/`install`, and `tts-box dev`/`serve` instructions.
3. **Out-of-the-box verification.** Every generated `basic`/`webhook`/`mcp` template passes `tts check <dir>/actor.ts`, `tts check <dir>/actor.test.ts`, `tts test <dir>/actor.test.ts` (and `tts test <dir>`), `tts sim --seeds=1..20 <dir>/manifest.json`, and `tts prove <dir>/manifest.json` cleanly with exit `0`; every generated `hono`/`express` template passes `tts check <dir>/policy.ts <dir>/policy.test.ts`, `tts test --compare-node <dir>/policy.test.ts`, and `tts prove <dir>/policy.ts` cleanly with exit `0` out of the box (cross-platform on Linux and macOS).

### 3.8 `tts-box doctor`

`tts-box doctor [--json] [<manifest>]` runs read-only host and optional manifest preflight checks on Linux and macOS without starting any box or opening any listening socket:

1. **Refusals (status 2).** Unknown flags, repeated `--json`, or more than one `<manifest>` positional argument write `tts-box: <reason>` on standard error, write nothing on standard output, and exit with status `2`.
2. **Checks performed.**
   - **Host and toolchain checks**: reports `platform` (`"<os>/<arch>"`, such as `"linux/x86_64"`, `"linux/aarch64"` or `"macos/aarch64"`), verifies that the sibling `tts` binary exists in `tts-box`'s own folder and its `tts --version` commit matches `tts-box --version` (required), probes `node` (Node 22.18+ on `PATH`; required when `<manifest>` declares non-empty `boxes`), `tsc` (discoverable for `tts check`), `z3` (`TTS_Z3` or `z3` on `PATH` / `~/.verus`), and sandbox readiness (on Linux: Landlock ABI and any manifest minimum or TCP grant requirement, seccomp-BPF, and resource mode availability; on macOS: probes the Seatbelt profile in a separate launcher process).
   - **Optional `<manifest>` checks** (when `<manifest>` is given): verifies that `<manifest>` exists and passes section 5 schema and grant checks, compiles every `processes` and `pools` TypeScript program with `tts`, validates every `listen[].tls` and `http[].tls` certificate chain, private key and CA PEM bundle (regular non-symlink PEM files, `key` not world-readable `mode & 0o004 === 0` on Unix, matching leaf certificate/key, and at least one valid CA certificate in `clientCa` / `ca` when configured), and confirms that every `http[].headers` and `listen[].auth` secret environment variable is present and valid without ever printing secret values or private key contents.
3. **Output and exit codes.**
   - Under `--json`, `tts-box doctor` writes one deterministic JSON object `{"ok":true|false,"platform":"<os>/<arch>","checks":[{"name":"<id>","ok":true|false,"detail":"<msg>"}]}` on standard output (`"ok"` is `true` iff every required check has `"ok": true`). Without `--json`, it writes a human-readable summary on standard output.
   - The macOS `sandbox` check reports `ok: true` after a successful probe and detail `macos-seatbelt (local sandbox: FS/net/no-fork enforced; no Linux cgroup v2 or seccomp-BPF)`.
   - The Linux `sandbox` check includes the effective Landlock ABI as `abi=<n>`, a successful seccomp probe as `seccomp=ok`, and the selected resource mode as `mode=direct-cgroup`, `mode=systemd-user`, `mode=container` or `mode=unavailable` within `detail`. It reports the legacy explicit address-space limit as `mode=container`.
   - Exits `0` if all required checks pass (`"ok": true`), `1` if any required check fails (`"ok": false`), and `2` on invalid CLI usage.

### 3.9 `tts-box dev`

`tts-box dev [--sync] [--db=<file>] [--log-format=plain|json] [--box-src=<name>=<dir>]… <manifest>` is a local development watch supervisor around `tts-box serve` that preserves the platform sandbox and its network grants:

1. **Refusals (status 2).** Missing or unreadable `<manifest>`, duplicate `--db` / `--log-format`, invalid `--box-src=<name>=<dir>` syntax, unknown flags, or extra positional arguments exit with status `2` and print `tts-box: <reason>` on standard error.
2. **Watched files.** `dev` discovers `<manifest>`, every `processes[].program` and `pools[].program` together with transitive relative `.ts` imports, and (when configured via `--box-src=<name>=<dir>` or discovered beside `<box.folder>` when `<box.folder>` is named `installed` and a sibling `adapter.mjs` or `package-lock.json` exists) each box's `package-lock.json`, `adapter.mjs` or `bridge.json`, and `app/**` tree.
3. **Checked reload & failure protection.** On startup `dev` validates actor programs with `tts check` and starts `tts-box serve` (forwarding `--db`, `--log-format`, `TTS_BOX_LISTEN_FILE`, and environment). Whenever watched `.ts` or `<manifest>` files change, `dev` runs `tts check` **before** stopping the live server: if `tts check` fails, `dev` prints diagnostics to standard error and keeps the last known-good `tts-box serve` running; if `tts check` succeeds, `dev` gracefully stops (`SIGTERM`) the current child and restarts `tts-box serve`.
4. **Capability auto-sync.** When `--sync` is passed or `<manifest-dir>/.tts/caps.ts` exists, `dev` runs `tts-box sync <manifest>` before `tts check` on startup and whenever `<manifest>` changes. If synchronization fails during reload, `dev` reports the failure on standard error and keeps the last known-good server running.

5. **Box fast-sync.** On Linux and macOS, when a watched box's `adapter.mjs`, `bridge.json` or `app/**` files change while `package-lock.json` is unchanged, `dev` validates the updated `adapter.mjs` or `bridge.json` and `app/**` tree against section 3.1, atomically refreshes `adapter.mjs` (or `bridge.json` + `bridge.mjs`), `app/**`, and the canonical `.stamp` inside `<box.folder>` without re-running `npm ci`, and restarts `tts-box serve` against an updated dev manifest carrying the refreshed stamp (cleaning up temporary manifest files on exit). If `package-lock.json` changes, `dev` runs `tts-box audit --offline` and `tts-box install` before restarting.
6. **Graceful shutdown.** On `SIGINT` or `SIGTERM`, `dev` sends `SIGTERM` to the active `tts-box serve` child, waits for it to exit cleanly, removes any temporary dev manifest, and exits with status `0`.

### 3.10 Typed capability synchronization

`tts-box sync [--check] [--out=<path>] <manifest>` runs directly inside `tts-box` and is cross-platform. It renders deterministic strict TypeScript capability definitions containing `TTS_MANIFEST_SHA256` (the SHA-256 of the exact manifest bytes), canonical capability wire types, and one narrowed `Caps` interface per process or pool actor with at least one capability grant. The default output is `<manifest-dir>/.tts/caps.ts`; `--out=<path>` selects another path. Writes are atomic through a sibling temporary file and rename. With `--check`, no file is written: exit `0` means the output is byte-for-byte up to date, exit `1` means it is missing or drifted, and exit `2` means invalid usage or an invalid manifest.

Each declared peer target uses the request type of its `from: "peer"` input branch and the reply type of its output. Pool grants use a template literal target type such as `` `workers:${string}` ``. Generated request and reply types retain phantom `__label` taint brands. Untyped peer targets use the canonical text answer type.

### 3.11 Zero-glue framework sandboxing (`tts-box cage`)

`tts-box cage <dir> [--out=<dir>] [--name=<name>] [--port=<n>] [--no-install]` inspects an existing web application directory `<dir>` read-only and generates a verified, zero-`adapter.mjs` sandbox scaffold using built-in `bridge.json` bridges:

1. **Read-only source guarantee and refusals (status 2).**
   - `cage` never mutates, installs into, or runs build scripts inside `<dir>`.
   - Refuses with status `2` if `<dir>` does not exist or is not a folder, `<out>` (default `<dir>/.tts-cage`) already exists, `--port` is outside `1..=65535`, `--name` is invalid, no supported framework or Fetch/Node-HTTP entrypoint is detected, or unbuilt JSX/TSX or `tsconfig.json` `paths` aliases are detected (printing the exact build command to run before re-running `tts-box cage`).
2. **Framework detection and scaffold output.**
   - Supports Hono, Express, Fastify, Astro, SvelteKit, Next.js, and plain WinterCG Fetch (`fetch`) or Node HTTP (`(req, res)`) apps, selecting `bridge.json` `"kind": "fetch"` or `"node-http"` and preserving `box/app/package.json` (`{"type":"module"|"commonjs"}`).
   - For Next.js standalone/built outputs containing `.next/`, attaches the built `.next` directory via read-only `grant.read` rather than copying it into `box/app/`.
   - Emits `manifest.json` (without hardcoded `--cap` engine flags), `policy.ts`, `policy.test.ts`, `box/bridge.json`, `box/package.json`, `box/package-lock.json`, and `box/app/**`, with zero `adapter.mjs`.
3. **Pre-exit verification.**
   - Before exiting `0`, `cage` verifies zero `adapter.mjs` files were created, validates `box/` with `audit --offline`, validates `manifest.json`, runs `tts check` and `tts test` on `policy.ts` and `policy.test.ts`, and (unless `--no-install` is given) runs `tts-box install` and a sandboxed boot smoke probe.

### 3.12 Cryptographic proof attestations (`tts-box attest` and `--require-attest`)

1. **Key format and `--keygen`.**
   - `tts-box attest --keygen` generates a cryptographically random 32-byte Ed25519 signing seed and prints one JSON object `{"signingKey":"<base64-32b>","publicKey":"<base64-32b>"}` on standard output (strict RFC 4648 base64, matching `kv[].keyEnv` encoding), exiting `0`.
   - Signing keys are read exclusively from an environment variable (`--attest-key-env=<ENV>`, default `TTS_ATTEST_SIGNING_KEY`, never from a raw CLI argument value). Verification public keys are configured via `--attest-pubkey-env=<ENV>` (default `TTS_ATTEST_PUBKEY`) or `--attest-pubkey=<path>`, with optional zero-downtime key rotation via `--attest-prev-pubkey-env=<ENV>` (default `TTS_ATTEST_PREV_PUBKEY`). A public key embedded inside `proof.att.json` is never trusted.
2. **Generation (`tts-box attest <manifest> --out=<file> [--osv-file=<path> | --osv-url=<url>] [--attest-key-env=<ENV>]`).**
   - Refuses with status `2` on invalid usage, missing/invalid signing key, missing Z3, invalid manifest, or if `--offline` is passed when `manifest.boxes` is non-empty (signed attestations require online OSV or `--osv-file=<path>` for non-empty `boxes`).
   - Runs full Z3 formal verification and crossing-taint verification across every `processes` and `pools` actor of `<manifest>` (exiting `1` without writing `<file>` if any obligation is not `VERIFIED` or any taint violation exists).
   - For every box in `manifest.boxes`, recomputes the canonical `.stamp` of section 3.4 over the installed box folder's `package-lock.json`, `adapter.mjs` or `bridge.json`, and `app/**` verifying exact equality with `<folder>.stamp` and `manifest.boxes[].lockfile`, and runs OSV advisory auditing (exiting `1` if `advisories > 0`).
   - Computes an Ed25519 signature over `"tts-proof-attestation-v1\0" || canonical_payload_json` and writes canonical `proof.att.json` atomically to `<file>`, binding `format: "tts-proof-attestation-v1"`, `engineCommit`, `z3Version`, `unwind`, `verdict: "VERIFIED"`, `manifest: { path, sha256 }`, sorted transitive `modules` SHA-256 map, sorted `boxes` (`lockfile`, `stampSha256`, `osv`), per-actor `actors` verdicts (`taintStatus: "PASS"`, `taintViolations: 0`, `obligations`), and `signature` (strict 64-byte base64).
3. **Fail-closed boot enforcement (`--require-attest=<file>`).**
   - Accepted on `tts-box serve`, `tts-box host`, `tts-box mcp`, and `tts-box codemode` together with `--attest-pubkey-env=<ENV>`, `--attest-pubkey=<path>`, and optional `--attest-prev-pubkey-env=<ENV>`.
   - **Before opening SQLite WAL, binding any listening socket, or starting any box**, the host refuses with status `2` unless a verification public key is configured, the Ed25519 signature verifies over `"tts-proof-attestation-v1\0" || canonical_payload_json`, `engineCommit` matches `tts-box --version`, `verdict === "VERIFIED"`, every actor has `taintViolations === 0` and all `VERIFIED` obligations, every box has a clean OSV record (`advisories === 0`), `sha256(manifest_raw_bytes) === attest.manifest.sha256`, and every installed box folder's recomputed stamp matches both `<folder>.stamp` and `attest.boxes`.
   - **Zero-TOCTOU module verification:** During in-process engine startup, the host hashes the exact compiled `module_sources` buffers loaded into `tts-engine` and refuses with status `2` unless the map matches `attest.modules` 1:1.
   - **Write-path guard and SIGHUP protection:** The `--require-attest` file (and `--attest-pubkey` file if specified) are added to the write-path guards of section 5. On `SIGHUP`, the host verifies that `sha256(manifest_raw_bytes)` still equals `attest.manifest.sha256`, failing closed on any unattested manifest mutation while preserving TLS certificate rotation.

## 4. Inside a box

A box is started as `node <folder>/entry.mjs` behind the launcher. Install writes `entry.mjs`, and it is the same for every box. With no framing flags, it reads and writes newline-delimited JSON (NDJSON), one object per line. The host opts into binary IPC with `--framed --max-line=<N>`.

| Line | Meaning |
|---|---|
| `{"id":4,"fn":"double","args":[21]}` | A call. `id` is a whole number, `fn` a string and `args` an array. |
| `{"id":4,"reply":42}` | The answer to a call that worked. |
| `{"id":4,"error":"<code>"}` | The answer to a call that failed. `threw` adds `"text":"<message>"`. |
| `{"id":4,"streamStart":{"status":200,"headers":[…]}}` | Optional opening metadata line for a streaming box call (when `fn` returns an `AsyncIterable` or a `text/event-stream` Web `Response`). |
| `{"id":4,"chunk":{"event"?:…,"id"?:…,"retry"?:…,"data":"…"}}` | One live Server-Sent Event chunk emitted by a streaming box call without buffering the full stream. |
| `{"id":4,"done":true}` | Terminal line ending a streaming box call cleanly. |

The entry file:

- Keeps standard output for answers before it loads anything. What the package prints with `console.log` or `process.stdout` goes to standard error. In both modes the entry writes asynchronously to fd 1, queues complete answers, and applies stdin backpressure while stdout drains.
- Loads `./adapter.mjs` with `import()` when `<folder>/adapter.mjs` exists; otherwise lazily loads `./bridge.mjs` when `<folder>/bridge.json` exists (refusing with exit status 1 if both `adapter.mjs` and `bridge.json` exist; boxes without `bridge.json` never require `./bridge.mjs`); otherwise loads the box's package with `import()`, by the name in `package.json`. If the load fails, it exits with status 1. Built-in `bridge.mjs` exports `handleHttp` (returning plain `{ status, headers, body | bodyBase64 }`, preserving multi-value `Set-Cookie` headers, joining duplicate inbound `cookie` headers with `"; "`, checking `content-encoding` before `isTextContentType`, and wrapping handler invocation in `Promise.resolve`) and `streamHttp` (returning an SSE `Response`, rejecting non-SSE responses cleanly so `Wire::Error` terminates the stream without killing the box, propagating `VirtualSocket` `drain` backpressure, and destroying the `VirtualSocket`/`ServerResponse` with `'close'` on stream cancel/disconnect).
- Looks `fn` up as an own property of the module's exports. If there is none and the `default` export is an object or a function, it looks `fn` up as an own property of that. The value found must be a function. Otherwise the answer is `no_function` and nothing is called.
- Calls the function as a method of the object it was found on, with the elements of `args` as its arguments. If the result is a promise, it waits for it.
- Writes the result as `JSON.stringify` does. A result that gives no JSON text, such as `undefined`, a `BigInt` or a value with a cycle, gets the answer `bad_value`.
- Answers `threw` when the function throws or its promise is rejected. `text` is the thrown value's `message` when that is a string, and is left out otherwise.
- Answers in any order, and keeps answering after an error.
- Exits with status 1 on invalid input. On clean input EOF it flushes queued answers before exiting with status 0.

Framed mode uses a 20-byte big-endian header followed by exactly `payload_len` bytes:

| Bytes | Field |
|---|---|
| `0..4` | Magic `TTSF` (`54 54 53 46` hex) |
| `4` | Version `1` |
| `5` | Frame kind |
| `6..8` | Reserved, zero |
| `8..16` | Unsigned 64-bit `id`, or `seq` for `Ping` and `Pong` |
| `16..20` | Unsigned 32-bit `payload_len`, at most `max_line` |
| `20..20+payload_len` | UTF-8 JSON payload, or zero bytes for payload-free kinds |

| Kind | Name | Payload |
|---|---|---|
| 1 | `Call` | `{"fn":…,"args":[…]}` |
| 2 | `Cancel` | Empty |
| 3 | `Ping` | Empty |
| 4 | `Reply` | `{"reply":…}` |
| 5 | `Error` | `{"error":…,"text"?:…}` |
| 6 | `TooLarge` | Empty |
| 7 | `StreamStart` | `{"streamStart":{"status":…,"headers":[…]}}` |
| 8 | `StreamChunk` | `{"chunk":{…}}` |
| 9 | `StreamDone` | Empty |
| 10 | `Pong` | Empty |

The entry checks the serialized UTF-8 size of each `Reply`, `Error`, `StreamStart` and `StreamChunk` before writing. An oversized payload becomes a terminal `TooLarge` for that ID. On `Cancel`, the entry suppresses further data frames for that ID and requests cleanup through the async iterator's `return()` when available. After the call and its cleanup settle, the entry sends an empty terminal `StreamDone` if it has yet to write a terminal frame for that ID. Calls that never settle continue to count against the host's orphan budget. Ordinary functions still receive exactly the arguments in `args`. The entry answers `Ping` with a `Pong` using the same sequence, ahead of queued data frames.

The host validates box output as specified in section 6.4.

## 5. The manifest

The manifest is one JSON file. It names the strict processes, any on-demand actor pools, any inbound HTTP listeners, the boxes, each box's grant and optional restart policy, the approved stamp of each box, and any host-brokered HTTP origins.

```json
{
  "flags": ["--cap=1048576"],
  "processes": [
    { "name": "asker", "program": "asker.ts", "description": "Ask the plain box", "boxes": ["plain"], "http": ["api"], "peers": ["tenant:*"], "timer": true }
  ],
  "pools": [
    { "name": "tenant", "program": "tenant.ts", "cap": 65536, "http": [], "peers": ["asker"], "timer": false }
  ],
  "listen": [
    { "name": "web", "bind": "127.0.0.1:8080", "to": "asker", "parse": "text" }
  ],
  "boxes": [
    {
      "name": "plain",
      "folder": "boxes/plain",
      "lockfile": "5f2b…",
      "restart": "never",
      "grant": {
        "read": [],
        "write": [],
        "env": [],
        "net": false,
        "listen": false,
        "connectTcp": [],
        "bindTcp": []
      }
    }
  ],
  "http": [
    {
      "name": "api",
      "origin": "https://api.example.com",
      "headers": {
        "Authorization": { "env": "API_TOKEN", "prefix": "Bearer " }
      },
      "allowPrivate": false
    }
  ],
  "limits": {
    "deadline": 5000,
    "waiting": 64,
    "snapshotEvery": 500,
    "memory": 1073741824,
    "tasks": 64,
    "cpuWeight": 100,
    "descriptors": 64
  }
}
```

| Key | Meaning |
|---|---|
| `flags` | Engine flags, each written `--name=value` as section 6 of contract version 11 lists for `tts run`, applied to the in-process `tts-engine` runtime. Optional. |
| `processes` | The static strict processes. `name` is the process's name (non-empty, containing no `:`). `program` is its file, and the kind is that file's name as contract version 20 says. `description` is optional: a non-empty UTF-8 string of at most 512 bytes exposed as the tool's `description` in `tts-box mcp` `tools/list` (section 7). `boxes` names the boxes handed to this process (optional when empty, default `[]`). `http` is optional (default `[]`) and names the `http` origins handed to this process. `peers` is optional (default `[]`) and names the strict peer targets handed to this process: either `<process_name>` (naming an entry of `processes`) or `<pool_name>:*` (granting peer asks to any instance `<pool_name>:<key>` of that pool). `kv` is optional (default `[]`) and names the top-level `kv` stores handed to this process (section 6.8). `crypto` is optional (default `[]`) and names the top-level `crypto` edge-key grants handed to this process (section 6.8). `timer` is optional (boolean, default `false`) and grants the deterministic host timer capability (section 6.8). `allowLabels` (optional `string[]` of unique non-empty ASCII label tags, default `[]`) names phantom `__label` tags that peer asks to this process may carry; `replyLabels` (optional `string[]` of unique non-empty ASCII label tags, default `[]`) names phantom `__label` tags that `{ reply: … }` or `{ stop: … }` from this process may carry in `tts prove`. Two processes may share one `http` origin, `kv` store, `crypto` grant or peer target. |
| `pools` | On-demand strict actor pools, optional (default `[]`). Each entry has `name` (unique non-empty string containing no `:` and distinct from every entry of `processes`), `program` (its strict `.ts` file), optional `cap` (whole number of at least 1, overriding `--cap` when spawning instances of this pool), optional `http` (default `[]`), optional `peers` (default `[]`, using the same `<process_name>` or `<pool_name>:*` entries as `processes`), optional `kv` (default `[]`), optional `crypto` (default `[]`), optional `timer` (boolean, default `false`), optional `allowLabels` (default `[]`), and optional `replyLabels` (default `[]`). Pool entries hold no `boxes` directly (boxes are single-owner and are shared through a static process in `peers`). |
| `kv` | Host-mediated durable key-value stores, optional (default `[]`, `0..=64` entries). Each entry is `{"name":"<id>","maxKeys"?:<1..=1000000>,"maxValueBytes"?:<1..=1048576>,"maxTotalBytes"?:<1..=1073741824>,"allowLabels"?:[<tag>,…]}` (no unknown keys): `name` is a unique non-empty UTF-8 string containing no control characters (`0x00`–`0x1F`, `0x7F`); defaults are `maxKeys = 10000`, `maxValueBytes = 65536`, `maxTotalBytes = 16777216`, `allowLabels = []`. Persisted in SQLite WAL table `wal_kv` under `--db=<file>` (or in-memory when `--db` is omitted, section 6.8). |
| `crypto` | Host-brokered edge-isolated cryptographic key grants, optional (default `[]`, `0..=64` entries). Each entry is `{"name":"<id>","alg":"hmac-sha256","env":"<NAME>","prevEnv"?:"<NAME>","allowLabels"?:[<tag>,…]}` (no unknown keys): `name` is a unique non-empty UTF-8 string containing no control characters; `alg` must be `"hmac-sha256"`; `env` (and optional distinct `prevEnv` for zero-downtime key rotation) names a host environment variable that must be set, non-empty and free of control characters at startup, is unavailable to the in-process `tts-engine`, is scrubbed from any child box environment, and is never logged or exposed to actors, boxes or SQLite WAL (section 6.8). |
| `listen` | Inbound HTTP/1.1 (and optional TLS 1.2 / TLS 1.3 and mutual TLS) listeners served directly by the host, optional (default `[]`; `tts-box serve` refuses when both `listen` and `schedule` are empty). Each entry has `name` (unique non-empty string), `bind` (`<ipv4>:<port>` or `[<ipv6>]:<port>` socket address, with `port` from 0 to 65,535), optional `mode` (`"http"` default, `"mcp"`, `"admin"`, or `"codemode"`), optional `auth`, optional `tls`, optional `hsts` (TLS-configured listeners only), optional `allowCidrs` (allowed in `"http"`, `"mcp"`, `"admin"` and `"codemode"` modes), optional `trustedProxies` (allowed in `"http"`, `"mcp"`, `"admin"` and `"codemode"` modes), optional `cors` (in `"http"` mode only), and (in `"http"`, `"mcp"` and `"codemode"` modes only) optional `rateLimit` and optional `maxBodyBytes`. In `"http"` mode, at least one of `to` (naming an entry of `processes`) or `routes` (a non-empty array of `1..=64` path-prefix route objects `{"prefix":"/<…>","to":"<process>","parse"?:"text"\|"json"\|"base64","auth"?:null\|<AuthObj>,"rateLimit"?:null\|<RateLimitObj>}` with unique normalized prefixes starting with `/`, no trailing `/` unless `"/"`, and no whitespace, control characters, `?` or `#`) is required; optional top-level `parse` (`"text"` default, `"json"`, or `"base64"`) applies to top-level `to` and as default for routes that omit `parse`; per-route `auth` and `rateLimit` inherit the listener's top-level `auth` / `rateLimit` when omitted, disable them for that route when explicitly `null`, or override them with a route-specific `auth` object or dedicated `rateLimit` token bucket; when both `routes` and top-level `to` are present, `to` acts as the fallback when no route prefix matches (otherwise unmatched paths answer `404 Not Found` with `{"error":"not_found"}`, after checking listener-level `auth` if configured); `path` and `allowedOrigins` are refused; multiple `"http"` listeners or routes may target the same process (section 6.7). In `"mcp"` mode, `to`, `routes`, `parse` and `cors` are refused (the listener exposes all static `processes` as Streamable HTTP MCP tools, section 7.2), optional `path` defaults to `"/mcp"` (must begin with `/` and hold no whitespace, control characters, `?` or `#`), and optional `allowedOrigins` (default `[]`) is a `string[]` of exact `http://<host>[:<port>]` or `https://<host>[:<port>]` origins (with no path, query, fragment or userinfo) permitted in the `Origin` header alongside loopback. In `"admin"` mode, `to`, `routes`, `parse`, `path`, `allowedOrigins`, `cors`, `rateLimit` and `maxBodyBytes` are refused, and the listener serves the read-only `/healthz`, `/readyz` and `/metrics` endpoints of section 7.3. In `"codemode"` mode, `to`, `routes`, `parse`, `cors` and `allowedOrigins` are refused, optional `path` defaults to `"/eval"` (same validation as `"mcp"` `path`), and `POST <path>` executes verified Code Mode requests as section 7.4 says. Optional `auth` (allowed in `"http"`, `"mcp"` and `"admin"` modes) is either `{"type":"bearer","env":"<NAME>","prevEnv"?:"<NAME>","header"?:"authorization","prefix"?:"Bearer ","stripHeader"?:true}` or `{"type":"hmac-sha256","header":"<Header>","env":"<NAME>","prevEnv"?:"<NAME>","prefix"?:"","encoding"?:"hex"\|"base64","stripHeader"?:true}` (`encoding` defaults to `"hex"`; optional `prevEnv` names a distinct secondary secret environment variable accepted in constant time alongside `env` for zero-downtime key rotation). Optional `tls` (allowed in `"http"`, `"mcp"` and `"admin"` modes) is `{"cert":"<path>","key":"<path>","clientCa"?:"<path>"}` with required non-empty paths (resolved relative to the manifest's folder when relative) naming existing regular non-symlink PEM files for a valid X.509 certificate chain (`cert`), matching private key (`key`, PKCS#8, PKCS#1 or SEC1, not world-readable on Unix: `mode & 0o004 === 0`), and optional PEM CA bundle (`clientCa`, requiring and cryptographically verifying client certificates via mTLS during TLS handshake). Optional `hsts` (allowed in `"http"`, `"mcp"` and `"admin"` modes **only** when `tls` is configured; refused when `tls` is absent) is `false` (default, disabled), `true` (enabling `{"maxAgeSeconds":31536000,"includeSubDomains":false}`), or `{"maxAgeSeconds":<0..=63072000>,"includeSubDomains"?:<bool>}` emitting `Strict-Transport-Security` on every HTTPS response from that listener (section 6.7). Optional `allowCidrs` (allowed in `"http"`, `"mcp"` and `"admin"` modes) is a non-empty array of `1..=64` valid IPv4/IPv6 CIDR strings (`"<ipv4>/<0..=32>"` or `"<ipv6>/<0..=128>"`) restricting resolved client IP addresses before CORS, auth, rate limiting, or dispatch (`403 Forbidden` with `{"error":"ip_denied"}` when unmatched, section 6.7). Optional `trustedProxies` (allowed in `"http"`, `"mcp"` and `"admin"` modes) is a non-empty array of `1..=64` valid IPv4/IPv6 CIDR strings naming reverse proxies from which the host extracts the effective client IP right-to-left from `X-Forwarded-For` for `allowCidrs` and per-IP `rateLimit` (completely ignored when the accepted TCP socket peer IP is outside `trustedProxies`, section 6.7). Optional `cors` (allowed in `"http"` mode only) is `{"allowedOrigins":["http(s)://<host>[:<port>]",…],"allowedMethods"?:[…],"allowedHeaders"?:[…],"maxAgeSeconds"?:<0..=86400>}` configuring host-edge CORS preflight and response headers (section 6.7). Optional `rateLimit` (allowed in `"http"` and `"mcp"` modes) is `{"requestsPerSecond":<int >= 1>,"burst":<int >= 1>,"key"?:"global"\|"ip","maxKeys"?:<16..=65536>}` specifying a token-bucket rate limiter enforced before actor dispatch (`key` defaults to `"global"`; `maxKeys` defaults to `4096` when `key` is `"ip"` and is refused unless `key` is `"ip"`, section 6.7). Optional `maxBodyBytes` (allowed in `"http"` and `"mcp"` modes) is a whole number from `1` to `--line` capping decoded request body bytes on that listener (`413 Payload Too Large` when exceeded, section 6.7). |
| `schedule` | Optional array of `0..=64` recurring host-driven interval triggers (`default []`). Each entry is an object `{"name":"<id>","to":"<process>","everyMs":<50..=86400000>,"startImmediately"?:<bool>}` (no unknown keys): `name` is a unique non-empty UTF-8 string containing no control characters (`0x00`–`0x1F`, `0x7F`), `to` names a static process of `processes`, `everyMs` is a whole number from `50` to `86,400,000` milliseconds (`24` hours), and `startImmediately` defaults to `false`. Each trigger delivers `{"from":"schedule","name":"<name>","tick":<n>}` single-flight to `to` (section 6.8). |
| `codemode` | Optional verified Code Mode capability grant object (section 7.4; no unknown keys): `http` (optional `string[]`), `kv` (optional `string[]`), `crypto` (optional `string[]`), `boxes` (optional `string[]`, single-owner across `processes` and `codemode`), `peers` (optional `string[]`), `replyLabels` (optional `string[]` of unique non-empty ASCII label tags, default `[]`), `prelude` (optional relative `.ts` file path for branded types or `/** @sanitizer */` helpers), `cap` (optional positive integer bytes, default `4194304`), and `fuel` (optional positive integer VM instructions, default `100000000`). When `codemode` is omitted in a manifest started via `tts-box codemode` or containing a `listen[].mode: "codemode"` listener, codemode defaults to all manifest `http`, `kv`, `crypto`, unowned `boxes`, and static `processes` as `peers`, with `replyLabels: []`. |
| `boxes` | The boxes. `folder` is the box folder an install made. `lockfile` is the approved stamp, in the form of section 3.4. `restart` is optional (default `"never"`): either `"never"` or an object `{"initialMs"?:<1..=60000>,"maxMs"?:<1..=300000>,"maxRestarts"?:<1..=1000>,"windowMs"?:<1..=3600000>}` with defaults `initialMs = 100`, `maxMs = 5000`, `maxRestarts = 5`, `windowMs = 60000` and `initialMs <= maxMs` (section 6.4). `allowLabels` is optional (default `[]`, unique non-empty ASCII label tags) and names phantom `__label` tags that `{ ask: … }` arguments to this box may carry in `tts prove`. `grant` holds the parts of section 2.3. The keys `read`, `write`, `env` and `net` are required. `listen` (default `false`), `connectTcp` (default `[]`) and `bindTcp` (default `[]`) are optional. Each element of `connectTcp` and `bindTcp` is a unique whole number from 1 to 65,535. A grant is refused when `net` is `true` and `connectTcp` or `bindTcp` is non-empty, or when `listen` is `true` and both `net` is `false` and `bindTcp` is empty. |
| `http` | Host-brokered HTTP origins, optional (default `[]`). Each entry has `name` (unique string), `origin` (`https://<host>[:<port>]`, or `http://<host>[:<port>]` only when `allowPrivate` is `true`, with no userinfo, non-root path, query or fragment), optional `headers` (default `{}`), optional `allowPrivate` (boolean, default `false`), optional `timeoutMs` (whole number `100` to `300,000`, overriding `limits.deadline` for requests to this origin), optional `keepAlive` (default `false`; either a boolean where `true` enables per-origin HTTP/1.1 connection pooling with `{"maxIdle":4,"idleTimeoutMs":30000}`, or an object `{"maxIdle"?:<1..=32>,"idleTimeoutMs"?:<1000..=300000>}`, section 6.5), optional `retry` (default disabled; object `{"maxAttempts":<2..=5>,"initialBackoffMs"?:<10..=5000>,"maxBackoffMs"?:<10..=30000>,"retryStatuses"?:[<408\|429\|500\|502\|503\|504>,…]}` with defaults `initialBackoffMs = 50`, `maxBackoffMs = 2000`, `retryStatuses = [429, 502, 503, 504]`, `initialBackoffMs <= maxBackoffMs`, and non-empty unique `retryStatuses`, retrying idempotent methods only within the call deadline, section 6.5), optional `circuitBreaker` (default disabled; object `{"failureThreshold":<1..=100>,"resetTimeoutMs":<100..=300000>,"halfOpenMaxCalls"?:<1..=10>}` with default `halfOpenMaxCalls = 1`, fast-failing calls with `circuit_open` while open and probing half-open recovery after `resetTimeoutMs`, section 6.5), optional `tls` (allowed on `https://` origins only; `{"ca"?:"<path>","cert"?:"<path>","key"?:"<path>"}` with at least one of `ca` or both `cert` and `key`, resolved relative to the manifest's folder, naming existing regular non-symlink PEM files, `key` not world-readable on Unix `mode & 0o004 === 0`, valid CA bundle and/or matching X.509 client certificate chain and private key for outbound custom-CA / mTLS verification), and optional `allowLabels` (default `[]`, unique non-empty ASCII label tags permitted on `{ http: … }` calls to this origin in `tts prove`). Each entry of `headers` maps a valid HTTP header token (never `host`, `content-length`, `transfer-encoding` or `connection` in any case, and with no two keys equal ignoring ASCII case) to `{"env":"<NAME>","prefix":"<optional string>"}`. |
| `limits` | `deadline` is the time one ask, HTTP call or inbound `listen` request may take, in milliseconds. `waiting` is the number of asks, HTTP calls, peer asks, timers or inbound `listen` requests one target may have open. `snapshotEvery` is the number of committed turns between durable state snapshots of an actor under `--db` (`1` to `1,000,000`, default `500`). `compactEvery` is optional (omitted = offline `tts-box wal compact` only; whole number `10` to `1,000,000`): under `--db`, the number of committed WAL turns between online non-blocking WAL auto-compaction passes (section 6.9). `maxLine` is optional (whole number `1,024` to `16,777,216`, default `1,048,576` / `1 MiB` when `--line` is not given in `flags`; refused if both `flags` `--line=...` and `limits.maxLine` are present): sets the host's maximum HTTP/NDJSON line byte limit and applies `--line=<maxLine>` to the in-process engine. When `--alloc=` or `--cap=` is not explicitly set in `flags`, the host also applies `--alloc=<max(1_048_576, line * 4)>` and `--cap=<max(4_194_304, line * 8)>` whenever the scaled value exceeds the engine default, so payloads up to `maxLine` fit in UTF-16 actor memory. `memory` is the limit of each box's memory group, in bytes, `tasks` is the `pids.max` limit of each box's group, `cpuWeight` is the `cpu.weight` (1 to 10,000) of each box's group, and `descriptors` is the number of descriptors each box may have open, as section 2.8 says. Each is a whole number above 0 (`cpuWeight` at most 10,000; `snapshotEvery` at most 1,000,000; `compactEvery` from 10 to 1,000,000), and each is optional, with the default shown above. `addressSpace` is an optional key with no default: the address space each box may hold, in bytes. One value serves every box. |

The optional `limits.resourceMode` is one of `"auto"`, `"cgroup"`, `"systemd"` or `"container"`. It defaults to `"auto"`. The optional `limits.minLandlockAbi` is an integer from 1 to 6, defaulting to 1.

| Mode | Each box gets |
|---|---|
| `auto` | A delegated cgroup v2 leaf if available, otherwise a user systemd scope if available, otherwise container bounds only when a container is detected. On bare-metal Linux with neither cgroup option the host exits 2 before starting a box. |
| `cgroup` | A newly created leaf in a delegated cgroup v2 subtree, with `memory.max`, `pids.max`, swap disabled where accounted and `cpu.weight` when the CPU controller is enabled. |
| `systemd` | A user systemd scope with the memory, task and CPU settings. |
| `container` | V8 `--max-old-space-size` at `max(64, floor(memory / MiB))` MiB, `RLIMIT_AS` at `max(2 * memory, 2 GiB)` and `RLIMIT_NOFILE` at `descriptors`. The V8 `--v8-pool-size` and `UV_THREADPOOL_SIZE` settings are advisory and bounded by `tasks`. Classic BPF does not count live threads. This mode supplies no per-box CPU weight or hard task count. |

For compatibility, an explicit `addressSpace` gives the specified hard address-space limit. It can be combined with `auto` or `container`, and is refused with `cgroup`, `systemd`, `memory`, `tasks` or `cpuWeight`.

On macOS, `memory` or `addressSpace` selects the V8 and physical-footprint watchdog limits in section 2.9. The platform sandbox does not enforce the Linux resource mode, Landlock ABI, task or CPU-weight settings.

On Linux, the host selects the bound at startup as specified above. If a box fails to start under the selected bound, the host does not retry under a weaker bound.

A relative path is taken from the manifest's folder. Two processes may share one program file.

The host starts nothing and exits with status 2 when one of these holds:

- The file is not valid JSON, a required key is missing, a value is of the wrong kind, or a key is not one this section names.
- A value of `limits` or `restart` is out of range (`initialMs > maxMs` included), or the resource settings contradict each other as listed above.
- Two processes share a name, two pools do, a process and a pool share a name, a process or pool name is empty or holds `:`, two `listen` entries share a name or an empty name, two boxes share a name, or two `http` entries do.
- A process or pool names a box, `http` origin or `peers` target the manifest does not hold, a `process`'s `description` is empty or longer than 512 UTF-8 bytes, a `schedule` array has more than `64` entries or any entry has unknown keys, an empty/duplicate/control-char `name`, an unknown `to` process, `everyMs` outside `50..=86,400,000`, or non-boolean `startImmediately`, a `listen` entry has an invalid `bind` socket address, sets `mode` to anything other than `"http"`, `"mcp"`, `"admin"` or `"codemode"`, omits both `to` and `routes` or names a `to` process not in `processes` or has an invalid `routes` array (not an array, empty or more than `64` entries, unknown keys, missing/invalid `prefix` not beginning with `/` or holding whitespace/control chars/`?`/`#` or a trailing `/` on a non-root prefix, duplicate `prefix`, missing/unknown `to` process, invalid `parse`, or invalid non-null `auth` or `rateLimit` override) or includes `path` or `allowedOrigins` in `"http"` mode, includes `to`, `routes`, `parse` or `cors` or has an invalid `path` or `allowedOrigins` entry (or a `process` with no `{ from: "caller"; msg: <T> }` envelope member) in `"mcp"` mode, includes `to`, `routes`, `parse`, `path`, `allowedOrigins`, `cors`, `rateLimit` or `maxBodyBytes` in `"admin"` mode, sets `parse` to anything other than `"text"`, `"json"` or `"base64"`, has an invalid `maxBodyBytes` (not a whole number from `1` to `--line`), sets `hsts` when `tls` is absent or has an invalid `hsts` value (neither a boolean nor an object with valid `maxAgeSeconds` `0..=63,072,000` and optional boolean `includeSubDomains`; unknown keys refused), has an invalid `allowCidrs` or `trustedProxies` value (not an array, empty or more than `64` entries, or any entry not a valid `"<ipv4>/<0..=32>"` or `"<ipv6>/<0..=128>"` CIDR string), has an invalid `cors` object (not an object, unknown keys, missing or empty `allowedOrigins`, an entry of `allowedOrigins` not an exact `http://<host>[:<port>]` or `https://<host>[:<port>]` origin, empty or invalid `allowedMethods` outside `GET`/`HEAD`/`POST`/`PUT`/`PATCH`/`DELETE`/`OPTIONS`, invalid HTTP header token in `allowedHeaders`, or `maxAgeSeconds` not a whole number from `0` to `86,400`), has an invalid `rateLimit` object (not an object, unknown keys, missing/non-integer/`< 1` `requestsPerSecond` or `burst`, `key` neither `"global"` nor `"ip"`, or `maxKeys` given without `key: "ip"` or outside `16..=65,536`), has an invalid `auth` object (`type` neither `"bearer"` nor `"hmac-sha256"`, unknown keys, `header` not a valid HTTP token, `prefix` holding `\r`, `\n` or `\0`, `encoding` neither `"hex"` nor `"base64"`, `stripHeader` not a boolean, `prevEnv` equal to `env`, or `env` or `prevEnv` unset, empty or holding control characters `0x00`–`0x1F` or `0x7F` in the host's environment — naming the variable and never printing its secret value), has an invalid `tls` object (not an object, unknown keys, missing/empty/non-string `cert` or `key`, empty/non-string `clientCa`, `cert`/`key`/`clientCa` missing, a symbolic link or not a regular file, `key` world-readable on Unix with `mode & 0o004 != 0` — naming the key path and never printing key contents — or invalid/mismatched PEM X.509 certificate chain, private key or CA bundle), `tts-box serve` is invoked with both `listen` and `schedule` empty, a box is handed out more than once, or a process or pool lists the same `http` origin or `peers` entry twice.
- An `http` entry's `origin` is invalid or uses `http://` without `allowPrivate: true`, `timeoutMs` is not a whole number from `100` to `300,000`, `keepAlive` is neither a boolean nor an object with valid optional `maxIdle` (`1..=32`) and `idleTimeoutMs` (`1000..=300000`) (unknown keys refused), `retry` is not an object or has unknown keys, missing/invalid `maxAttempts` (outside `2..=5`), invalid `initialBackoffMs` (outside `10..=5000`), invalid `maxBackoffMs` (outside `10..=30000`), `initialBackoffMs > maxBackoffMs`, or invalid/empty/duplicate `retryStatuses` (any status outside `{408, 429, 500, 502, 503, 504}`), `circuitBreaker` is not an object or has unknown keys, missing/invalid `failureThreshold` (outside `1..=100`), missing/invalid `resetTimeoutMs` (outside `100..=300000`), or invalid `halfOpenMaxCalls` (outside `1..=10`), `tls` is given on an `http://` origin or is invalid (not an object, unknown keys, empty `{}` with neither `ca` nor `cert`/`key`, `cert` without `key` or `key` without `cert`, empty/non-string path, missing/symlink/non-regular file, `key` world-readable on Unix with `mode & 0o004 != 0`, or invalid/mismatched PEM CA bundle, client certificate chain or private key), a header name or `prefix` is invalid or holds `\r`, `\n` or `\0`, or a secret header's `env` variable is unset, empty, or holds `\r`, `\n` or `\0` in the host's environment (the refusal names the variable and never prints its value).
- The operating system is neither Linux nor macOS and `boxes` is non-empty.
- A box folder does not exist, its stamp does not exist, or its stamp differs from `lockfile`.
- A path in a grant does not exist.
- A write path fails one of the checks below.

The host resolves every link in each write path. It refuses the manifest when any component of the write path (before or after resolving links) is `.git`, `.github`, `.ssh`, `.npmrc` or `CLAUDE.md`, or when the resolved path is one of these, holds one of these, or lies inside one that is a folder:

- a box folder of the manifest, or its stamp;
- the manifest file, any `listen[].tls` (`cert`, `key`, `clientCa`) or `http[].tls` (`ca`, `cert`, `key`) file of the manifest, or (when `--db=<file>` is given) `<file>`, `<file>-wal`, `<file>-shm` or `<file>-journal`;
- a program file of the manifest (`processes` and `pools` alike);
- the `tts` or `tts-box` program.

For every host, the list also holds the places where `tts-box` finds the programs it runs, the sensitive credential and shell files of the user's `HOME`, and any enclosing repository's metadata and agent configuration:

- each folder that the host's `PATH` or `LD_LIBRARY_PATH` names, plus `DYLD_LIBRARY_PATH`, `DYLD_FRAMEWORK_PATH` and `DYLD_FALLBACK_LIBRARY_PATH` on macOS. An entry that is empty or does not begin with `/` is taken from the host's working folder. The host takes an entry as it is written and replaces no `$` name in it. A folder on this list need not exist, and the host resolves the links in it as far as the folder exists;
- the Node program at its real path, and npm's folder with its links resolved as far as it exists. npm's folder need not exist;
- when `HOME` in the host's environment is non-empty (taken from the host's working folder if it does not begin with `/`), each of `.ssh`, `.npmrc`, `.gnupg`, `.aws`, `.kube`, `.docker`, `.netrc`, `.git-credentials`, `.gitconfig`, `.bashrc`, `.bash_profile`, `.profile` and `.zshrc` directly inside that `HOME`, resolved as far as it exists (none need exist; because `HOME` holds them, `HOME` itself and every parent of `HOME` are refused as write paths while a dedicated data folder beside them is allowed);
- for every ancestor folder `R` of the resolved manifest file or of the host's working folder such that `R/.git` exists (as a file or a folder), each of `R/.git`, `R/.github`, `R/.claude`, `R/.agents`, `R/CLAUDE.md`, `R/AGENTS.md`, `R/package.json` and `R/package-lock.json`, resolved as far as it exists (because `R` holds `R/.git`, the workspace root `R` itself and every parent of `R` are refused as write paths, while a dedicated data folder inside `R` is allowed);
- each symbolic link that stands on the way to one of the paths above, on the way from the first `node` on `PATH` to the Node program, or on the way to npm's folder, and each link on the way to the target of such a link. A box that writes in the folder that holds the link can replace the link.

A box that writes in a folder of `PATH` can put a program of its own there under the name `systemd-run`, `systemctl`, `sha256sum` or `node`. The host or install would run it at its next start, the first three with no lock and the fourth as every box of the manifest. Measured on 2026-11-19 on the development machine, with the host of box contract version 2: a box with a write grant on the first folder of the host's `PATH` wrote a file `systemd-run` there, and the host ran that file with no lock at its next start. A box with a write grant on the folder that holds the Node program removed the program and wrote another file under its name.

The loader reads `LD_LIBRARY_PATH` when `tts-box`, `tts` and the programs above start, and the host passes its environment on to each. A library that a box put in such a folder would be loaded with no lock. That is read from how the loader works, and no run showed it.

The host reads `PATH` and the applicable library and framework path variables once at startup and judges the manifest by those values. It cannot know the environment of a later start or of an install.

With a memory group the list also holds:

- the control group tree, `/sys/fs/cgroup`;
- each folder from which the user's systemd reads its units, as that systemd reports them. They include `systemd/user` under the folder that `XDG_RUNTIME_DIR` names and under the user's `.config` and `.local/share` folders. A folder on this list need not exist. The host resolves the links in it as far as the folder exists, so a link in the way to a unit folder hides nothing.
- each symbolic link that stands on the way to one of those folders, or on the way to the target of such a link. A box that writes in the folder that holds the link can replace the link, and the user's systemd would then read its units from a folder that the box chose. The host knows a link only from a path that the user's systemd reports, so it cannot see a link that systemd followed before it reported the folder.

When using a user systemd scope and at least one box, the host starts nothing and exits with status 2 when the user's systemd does not report its unit folders. With a direct cgroup the cgroup tree is guarded without a systemd query. A host whose manifest holds no box does not ask the user's systemd for them.

The lock is all that stands between a box and its own limit, because the box runs as the user who owns its group. A file in one of the unit folders can lift the limit of a box's group the next time the user's systemd reads its units, and a box knows the name of its group.

The host also refuses the manifest when a read or write path of any box lies inside a write path of any box. A box that writes in a folder can replace an entry of it with a symbolic link, and the next start would follow that link to a place the owner never granted. Two parts may name the same path.

Both checks follow symbolic links. They cannot see a second hard link to a file.

## 6. The host

`tts-box host [--db=<file>] [--log-format=plain|json] <manifest>` stands between a caller, the engine, the boxes and any declared `http` origins. The caller can send a message to a named process and can do nothing else. A strict process can answer the caller, ask a box it was handed, or call an `http` origin it was handed, and can do nothing else.

`tts-box serve [--db=<file>] [--log-format=plain|json] <manifest>` runs the same host pipeline without a line-protocol caller: it refuses with status 2 when both `manifest.listen` and `manifest.schedule` are empty, performs steps 1 to 6 of section 6.1, never reads standard input (surviving `/dev/null` or closed standard input), and never writes protocol replies on standard output.

`tts-box host`, `tts-box serve` and `tts-box mcp` accept an optional `--log-format=plain|json` flag (defaulting to `json` when `--log-format` is omitted and `TTS_BOX_LOG_JSON=1` is set in the environment, and `plain` otherwise; repeating `--log-format` or passing any value other than `plain` or `json` refuses on standard error with exit status `2`).

### 6.1 Start

1. The host checks the manifest, loads and validates every `listen[].tls` and `http[].tls` PEM certificate chain, CA bundle and private key (regular non-symlink files, `mode & 0o004 == 0` on `key` on Unix, never printing key contents on failure), and resolves every `http` and `listen[].auth` secret variable from its own environment as section 5 says. When `--db=<file>` is given, it opens or creates `<file>` in SQLite WAL mode (`journal_mode = WAL`, `synchronous = FULL`); if opening or checking the database fails, it exits with status 2.
2. It binds every TCP listener of `listen` in non-blocking mode (`SO_REUSEADDR`). If any bind fails, the host exits with status 2. When `TTS_BOX_LISTEN_FILE` is set and non-empty in the host's environment, the host writes one JSON object `{"<name>":"<ip>:<port>",…}` mapping each listener's name to its bound local socket address to that file.
3. With a memory group, and at least one box, the host makes one trial. It starts a launcher as step 5 does, for the first box's folder and with the empty grant, whose program is `<node> -e 0`. If the trial does not exit with status 0, the host exits with status 2, and its line holds what the trial wrote on standard error.
4. It initializes the in-process `tts-engine` runtime with the manifest's flags and each program file of `processes` and `pools` once (with zero ambient filesystem, environment, or syscall access), and spawns each static process of `processes` under its name (or restores durable actors from `<file>` when `--db=<file>` is given, as section 6.9 says). Pool instances are spawned on demand (section 6.6). If the engine refuses a program, the host passes the refusal on and exits with status 2.
5. It starts each box with its own three pipes, the selected resource mode and `--min-landlock-abi` from the manifest. The host uses non-blocking pipe I/O and invokes `entry.mjs --framed --max-line=<N>` with `N` from `limits.maxLine` on Linux and macOS. Reinstall boxes whose entry file predates framed IPC before running them under this host.
   - With a user systemd scope: `systemd-run --user --scope -q --collect -p MemoryMax=<memory> -p MemorySwapMax=0 -p TasksMax=<tasks> -p CPUWeight=<cpuWeight> -- tts-box run <host's process id> <folder> --memory=<memory> --tasks=<tasks> --cpu-weight=<cpuWeight> --descriptors=<descriptors> <the grant's flags> -- <node> <folder>/entry.mjs --framed --max-line=<N>`.
   - With direct cgroup v2, the host creates and configures a leaf, moves the launcher's PID into `cgroup.procs` before executing it, and passes the corresponding memory and task limit flags. It passes the CPU weight flag when the CPU controller is enabled. It removes the leaf at box exit, restart or host shutdown.
   - In container mode the host applies the Node settings and launcher limits described in section 5.
   - With an explicit address-space limit: `tts-box run <host's process id> <folder> --address-space=<addressSpace> --descriptors=<descriptors> <the grant's flags> -- <node> <folder>/entry.mjs --framed --max-line=<N>`.
6. When `--db=<file>` recovered any uncommitted in-flight side effect at the tail of the WAL (section 6.9), it re-drives that tail effect, then serves the caller and any `listen` sockets.

No box is started unless every check passed and the engine took every program. With a memory group the engine is not started unless the trial passed, so a host that refuses has left no process behind.

In user systemd mode the user's systemd makes a scope for the box, which is a control group of its own, sets those limits on it, and removes it when the box ends. `systemd-run` replaces itself with the launcher, so the launcher's parent is still the host. The launcher's checks of `--memory`, `--tasks` and `--cpu-weight` are what refuse a scope that came without its limits, as a systemd whose controller is off would make it.

The trial refuses a machine where no box can start in a memory group, and a limit under which Node cannot start. It is one launcher and one start of Node. Measured on 2026-11-18 on the hosted runner and not promised: the trial took 29 to 34 ms, and a host with three boxes had answered one ask of each after 118 ms in the middle run of 15, against 71 ms under an address-space limit.

What a memory group needs from the machine:

- A systemd of the user that runs and controls memory. `loginctl enable-linger <user>` keeps it running when the user has no session.
- A way for the host to reach it. A login session has `XDG_RUNTIME_DIR` or `DBUS_SESSION_BUS_ADDRESS` in its environment, and the host uses what it finds there. When the environment holds neither, the host looks in `/run/user/<the user's id>`, which is where a systemd of the user keeps its bus. That is the case for a host that a service of the system starts, and for a session with no login.
- `systemd-run` and `systemctl` on the host's `PATH`.

Direct cgroup mode needs a writable delegated cgroup v2 subtree whose parent admits process migration and exposes memory and pids controllers to the new leaf. Auto detects containers through Docker or Podman marker files, known runtime identifiers in cgroup paths, or a recognized `container` marker in PID 1's environment. A bare-metal operator without delegation or a user systemd scope can explicitly set `limits.resourceMode` to `container`.

### 6.2 The caller

A request is one JSON object on one line, and a reply is one JSON object on one line, as in contract version 2.

| Line | Meaning |
|---|---|
| `{"id":7,"op":"send","to":"asker","msg":21}` | A message for a process. `id`, `to` and `msg` follow section 4.1 of contract version 2. |
| `{"id":7,"reply":<value>}` | The process answered. |
| `{"id":7,"error":"<code>"}` | The request failed. `ended` adds `"reason":"<reason>"` and `bad_message` adds `"at":<place>`, as in contract version 2. |

Error codes, in the order a request is checked. The line limit and the JSON depth limit are the engine's, taken from `--line` and `--json-depth` in the manifest's flags or from their defaults.

| Code | When |
|---|---|
| `too_large` | The request line is longer than the line limit: the reply's `id` is `null` and the rest of the line is thrown away unread. |
| `bad_request` | The line is not valid UTF-8 or not valid JSON, is nested deeper than the JSON depth limit, is not an object, or has no valid `id`: the reply's `id` is `null`. Or the `id` is valid and `op` is not a string. Or `op` is `send` and `to` is not a string or `msg` is missing. |
| `unknown_op` | `op` is a string other than `send`. |
| `unknown_name` | `to` is not a process of the manifest. |
| `too_large` | The line the host would send to the engine is longer than the line limit or nested deeper than the JSON depth limit. That line holds the envelope of section 6.3, which adds under 100 bytes and one level. |
| `ended`, `mailbox_full`, `bad_reply`, `invariant_violated`, `too_large` | The engine answered a line of this request with that error. The host passes it on with the caller's `id` (`invariant_violated` rolls back the offending turn and leaves the process alive at its pre-turn state). |
| `bad_message` | The engine refused a line of this request, because it does not fit the process's message type: the caller's message, or an envelope that carries one of the host's own error names (sections 6.4, 6.5 and 6.6). The host passes it on with the caller's `id` and the engine's `at`. The message that the engine tests is the envelope of section 6.3, so the place of a misfit inside the caller's own message starts with `"msg"`. |
| `bad_return` | The process returned something that is none of the shapes of section 6.3. |

A request gets at most one reply. It gets none while its process never returns, as in contract version 3.

### 6.3 What a strict process receives and returns

Under the host, every message a process receives is an envelope, with its keys in the order shown:

| Envelope | When |
|---|---|
| `{"from":"caller","msg":<value>}` | A caller sent `msg`. |
| `{"from":"listen","listener":"<name>","method":"<METHOD>","path":"<path>","headers":<headers>,"body":<body>}` | Listener `<name>` received an inbound HTTP/1.1 request, where `<body>` is a UTF-8 `string` when `parse` is `"text"` or omitted, or the parsed JSON value (`null` on a 0-byte body) when `parse` is `"json"` (section 6.7). |
| `{"from":"peer","peer":"<sender>","msg":<value>}` | A granted peer process `<sender>` asked this process (section 6.6). |
| `{"from":"peer","tag":<tag>,"ok":<value>}` | The peer ask with that tag was answered (section 6.6). |
| `{"from":"peer","tag":<tag>,"error":"<name>"}` | The peer ask with that tag failed (section 6.6). |
| `{"from":"box","tag":<tag>,"ok":<value>}` | The ask with that tag was answered. |
| `{"from":"box","tag":<tag>,"error":"<name>"}` | The ask with that tag failed (section 6.4). |
| `{"from":"http","tag":<tag>,"ok":{"status":<status>,"headers":<headers>,"body":<body>}}` | The HTTP call with that tag received an HTTP response (section 6.5). |
| `{"from":"http","tag":<tag>,"error":"<name>"}` | The HTTP call with that tag failed (section 6.5). |
| `{"from":"timer","tag":<tag>}` | The timer with that tag fired (section 6.8). |
| `{"from":"timer","tag":<tag>,"error":"<name>"}` | The timer request with that tag was refused (section 6.8). |
| `{"from":"schedule","name":"<name>","tick":<n>}` | Scheduled interval trigger `<name>` fired monotonic 1-based tick `<n>` (section 6.8). |
| `{"from":"kv","tag":<tag>,"ok":<value>}` | The KV call with that tag succeeded (`{"value":string\|null}` for `get`, `{"existed":bool}` for `put`/`delete`, `{"keys":string[]}` for `list`, section 6.8). |
| `{"from":"kv","tag":<tag>,"error":"<name>"}` | The KV call with that tag failed (`denied`, `key_too_long`, `value_too_large`, `quota_exceeded`, or `bad_request`, section 6.8). |
| `{"from":"crypto","tag":<tag>,"ok":<value>}` | The crypto call with that tag succeeded (`{"hex":string,"base64":string}` for `sha256`/`hmacSign`, `{"valid":bool}` for `ctEqual`/`hmacVerify`, section 6.8). |
| `{"from":"crypto","tag":<tag>,"error":"<name>"}` | The crypto call with that tag failed (`denied` or `bad_request`, section 6.8). |

A caller's message always arrives inside a caller envelope, and an inbound HTTP request inside a `listen` envelope, so neither can pose as a peer, a box, `http`, `timer`, `kv` or `crypto`.

Every envelope is a message of contract version 20. The engine tests it against the process's message type before `handle` runs, so a process under the host declares a message type that holds the envelopes it means to receive.

The reply element of what `handle` returns must be one of eight shapes:

| Shape | Meaning |
|---|---|
| `{ reply: <value> }` | An object whose one key is `reply`. Ends the current caller, `listen` or peer request with `<value>`. |
| `{ stop: <value> }` | An object whose one key is `stop`. Ends the current caller, `listen` or peer request with `<value>`, then immediately sends `{"op":"stop","name":"<self>"}` to the engine so this process's name, slot and memory reservation are reclaimed. Any other open turns waiting on this process fail (`ended` with `"reason":"stopped"` for callers; `502` for `listen`; `peer_ended` for peers). A stopped pool instance `<pool>:<key>` may be spawned anew from `start` by a later peer ask; a stopped static process of `processes` stays stopped (`ended` with `"reason":"stopped"`). |
| `{ ask: { box, fn, args, tag } }` | An object whose one key is `ask`, holding exactly those four keys. `box` and `fn` are strings and `args` is an array. `tag` is a number, or a string of at most 64 code units. |
| `{ peer: { to, msg, tag } }` | An object whose one key is `peer`, holding `to`, `msg` and `tag`. `to` is a string, `msg` is any JSON value, and `tag` is a number, or a string of at most 64 code units. |
| `{ http: { origin, method, path, headers?, body?, bodyBase64?, json?, parse?, tag } }` | An object whose one key is `http`, holding `origin`, `method`, `path` and `tag`, and optionally `headers`, `body`, `bodyBase64`, `json` and `parse`. `origin`, `method` and `path` are strings, and `method` is one of `"GET"`, `"HEAD"`, `"POST"`, `"PUT"`, `"PATCH"` and `"DELETE"`. `headers`, when present, is an array of `[name, value]` two-element string tuples (`[string, string][]`). `body` (a UTF-8 string) and `json` (any JSON value, serialized by the host with `Content-Type: application/json` unless `headers` already sets `Content-Type` ignoring ASCII case) and `bodyBase64` (strict RFC 4648 base64 decoded to raw bytes) are mutually exclusive and must be absent on `"GET"` and `"HEAD"`. `parse`, when present, is `"text"` (default), `"json"` or `"base64"`. `tag` is a number, or a string of at most 64 code units. |
| `{ timer: { afterMs, tag } }` | An object whose one key is `timer`, holding `afterMs` and `tag`. `afterMs` is a whole number from `0` to `86,400,000` (`24` hours), and `tag` is a number, or a string of at most 64 code units (section 6.8). |
| `{ kv: { store, op, key?, value?, expected?, ttlMs?, prefix?, limit?, includeValues?, tag } }` | An object whose one key is `kv`, holding `store`, `op` and `tag`, plus the operation-specific fields of section 6.8. `tag` is a number, or a string of at most 64 code units. |
| `{ crypto: { op, data?, a?, b?, key?, signature?, encoding?, tag } }` | An object whose one key is `crypto`, holding `op` (`"sha256"`, `"ctEqual"`, `"hmacSign"` or `"hmacVerify"`) and `tag`, plus op-specific fields (`data` for `sha256`/`hmacSign`/`hmacVerify`, `a` and `b` for `ctEqual`, `key` for `hmacSign`/`hmacVerify`, `signature` and optional `encoding` `"hex"\|"base64"` for `hmacVerify`). `tag` is a number, or a string of at most 64 code units (section 6.8). |

Anything else ends the current caller request with `bad_return` (or the awaiting peer ask with `peer_ended`). A reply or stop value of `undefined` loses its key on the way out of the engine, so `{ reply: undefined }` and `{ stop: undefined }` are `bad_return`. The new state is kept before `stop` removes the process, as in contract version 3.

### 6.4 An ask

For an async capability handler, the box answer resumes the actor’s active workflow directly while later triggers wait in the host queue (§6.10).

A caller's request stays open across asks. The host sends the answer to an ask to the same process as a new message. What the process returns for that message is the next step of the same request: a reply ends it, and another ask goes on.

For every ask exactly one envelope reaches `handle`, or the caller's request ends with an error. `tag` comes back unchanged, and the process uses it to tell its open asks apart.

Error names of an envelope:

| Name | When |
|---|---|
| `no_box` | The process was not handed a box of that name. No box receives anything. |
| `box_dead` | The box has ended or was killed, before the ask or during it. |
| `box_busy` | The box already has as many asks open as `waiting` allows. |
| `timeout` | This ask did not answer within `deadline`. The host cancels it. |
| `too_large` | The serialized call or answer exceeds the byte limit, or the engine envelope exceeds its line or JSON depth limit. Only this ask settles with `too_large`. |
| `box_error` | The box answered with an error. The envelope adds `"code":"<the box's code>"`, and `"text":"<the box's text>"` when the box sent one. |
| `bad_answer` | The envelope that would carry what the box said does not fit the process's message type, and the engine refused it: an `ok` envelope, or a `box_error` envelope with its `code` and `text`. The process gets this envelope in its place and never sees the answer. The box is not harmed. |

`error` always holds one of the host's own names. What a box says travels in `code` and `text`, so a box cannot pose as the host.

An envelope that carries only one of the host's own names, `bad_answer` among them, can be refused too, when the process's message type has no member for it. The host then ends the caller's request with `bad_message` (section 6.2), and `handle` does not run for that ask.

A timeout or SSE client disconnect settles only the affected request. The host records the ID in its `cancelled` set, sends `Cancel(id)` and probes liveness with `Ping(seq)` if there is no probe in flight. Valid frames for cancelled IDs are silently dropped. A late terminal `Reply`, `Error`, `TooLarge` or `StreamDone` removes the ID from the set. A matching `Pong(seq)` clears the probe. A healthy `Reply`, `Error` or `StreamDone` for an open request resets the consecutive timeout count.

For IPC supervision the host escalates to `SIGKILL`, settling the remaining open asks with `box_dead`, when any of these conditions holds:

- A `Pong` liveness timeout expires after `min(deadline / 2, 400 ms)`.
- Three consecutive requests time out without a healthy completion.
- The cancelled set exceeds eight IDs (`MAX_ORPHANS`).
- The box violates the protocol, including invalid magic, version, kind or reserved bytes, an unknown non-cancelled ID, malformed JSON or an invalid payload shape, or a pipe fails with EOF or EPIPE.

A valid `TooLarge` frame settles only its request. If a valid data frame declares a payload over the limit, the host skips those bytes without allocating space for them and settles that request with `too_large`. Sibling requests and the box remain live.

A box that the kernel ends at the limit of its memory group has exited, and its asks get `box_dead` like those of any other box that ended. No reply tells that end from another. The kernel counts it in `memory.events` of the group that holds the box's group.

With `"restart": "never"` (the default), a box that has ended stays ended until the host is started again.

With a `"restart"` object (`{"initialMs","maxMs","maxRestarts","windowMs"}`), the host supervises the box with bounded exponential backoff:

1. Every ask open on the box when it ends or is killed still gets `box_dead` (or `timeout` for expired asks) immediately; the host never replays a call on its own.
2. The host drops restart timestamps older than `windowMs` from the box's history. If `maxRestarts` restarts have already occurred within `windowMs`, the box stays permanently dead (`box_dead` for all later asks).
3. Otherwise, let `attempt` (`0, 1, …`) be the number of restarts remaining in `windowMs` before this failure. The host records the failure timestamp and schedules a restart after `min(maxMs, initialMs * 2^attempt)` milliseconds. While the backoff delay is pending, asks for the box immediately get `box_dead`.
4. When the backoff delay elapses, the host re-reads `<folder>.stamp` and compares it to `lockfile` in the manifest. If `<folder>.stamp` is missing or differs from `lockfile`, or starting the box fails, the box stays permanently dead. Otherwise the host starts a fresh locked box as step 4 of section 6.1 does (in a fresh memory group when bounded by memory groups) and serves new asks on it.

The host reads each box's standard error into a bounded ring buffer of at most 4,096 bytes per box (overwriting oldest bytes first). Standard output of the host never carries box standard error. When `TTS_BOX_LOG_STDERR` is set and non-empty in the host's environment and a box ends or is killed, the host writes that box's buffered standard error to its own standard error prefixed with `box <name>: ` and clears the buffer.

Nothing a box does delays a process that has no ask open on it. The host never waits on one box and never holds more than `waiting` asks for one.

### 6.5 A host-brokered HTTP call

A caller's request stays open across `{ http: … }` calls just as across `{ ask: … }` calls. Neither the strict process nor any box ever sees the secret header values that the manifest's `http` entry injects from the host's environment.

An `ok` envelope carries `{"status":<status>,"headers":<headers>,"body":<body>}`, where `<status>` is the integer HTTP status code, `<headers>` is an array of `[name, value]` string tuples (`[string, string][]`) with lower-cased header names in wire order (compatible with closed object types in contract version 2), and `<body>` is a UTF-8 `string` when `parse` is `"text"` or omitted, the parsed JSON value when `parse` is `"json"`, or the RFC 4648 base64 encoding of the exact response bytes when `parse` is `"base64"`.

For every `{ http: … }` return of section 6.3, the host checks the call in order and delivers one `http` envelope to `handle` (or ends the caller's request with `bad_message` when the process's message type refuses the host's own error envelope):

| Name | When |
|---|---|
| `no_origin` | The process was not handed an `http` entry of that `origin` name. Nothing is sent on the network. |
| `bad_path` | `path` does not begin with `/`, begins with `//`, holds `#`, `\r`, `\n`, `\0` or whitespace, or has a `.` or `..` path segment before `?` (preventing authority override and origin path traversal). |
| `forbidden_header` | A caller-supplied `[name, value]` tuple of `headers` is not a valid HTTP header token/value, holds `\r`, `\n` or `\0`, names `host`, `content-length`, `transfer-encoding` or `connection` (ignoring ASCII case), or matches (ignoring ASCII case) a secret header key declared on the manifest's `http` entry. |
| `invalid_request` | `bodyBase64` is malformed, combined with `body` or `json`, or used on `GET` or `HEAD`. |
| `http_busy` | That `http` entry already has `limits.waiting` calls open. |
| `circuit_open` | That `http` entry's `circuitBreaker` is currently open (or half-open at `halfOpenMaxCalls`). Nothing is sent on the network. |
| `blocked_address` | DNS resolution failed, or any resolved IP address is forbidden by the post-DNS address policy below. The host checks every resolved address before opening a socket and connects directly to a checked IP address (with TLS SNI and the `Host` header set from the manifest's `origin`), preventing DNS-rebinding races. |
| `timeout` | The HTTP exchange did not finish within `http[].timeoutMs` (when set on that origin) or `limits.deadline` (otherwise). |
| `too_large` | The raw response exceeds `maxResponseBytes` (default `--line`), the response body is not valid UTF-8 in text or JSON mode, the parsed JSON exceeds `--json-depth`, or the engine line carrying the `ok` envelope would exceed `--line` or `--json-depth`. |
| `network_error` | TCP connection, TLS verification, or HTTP framing failed. |
| `bad_json` | `parse` was `"json"` and the UTF-8 response body is not valid JSON. |
| `bad_answer` | The `ok` envelope did not fit the process's declared message type, and the engine refused it. |

Post-DNS address policy:

- **Always blocked (even when `allowPrivate` is `true`)**: link-local and cloud instance metadata addresses — `169.254.0.0/16` (`169.254.169.254` included), `fe80::/10`, `fd00:ec2::254`, unspecified (`0.0.0.0/8`, `::`), broadcast/multicast (`224.0.0.0/4`, `255.255.255.255`, `ff00::/8`), and their IPv4-mapped IPv6 forms (`::ffff:…`).
- **Blocked unless `allowPrivate` is `true` on the manifest's `http` entry**: loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), shared address space (`100.64.0.0/10`), IPv6 unique-local (`fc00::/7`), and their IPv4-mapped IPv6 forms.

Redirects (`3xx` statuses) are never followed: a `3xx` response is delivered as an `ok` envelope with its `status`, lower-cased `headers` tuples and `body`, so a server cannot redirect a secret-bearing call to another origin or to a blocked address.

When an `https://` `http` entry configures `tls`: if `ca` is set, the host verifies the remote server certificate against the CA bundle in `ca` instead of the default root certificates; if `cert` and `key` are set, the host presents that client certificate chain during the TLS handshake (mutual TLS). When `keepAlive` is enabled (`true` or `{"maxIdle"?, "idleTimeoutMs"?}`), the host sends `Connection: keep-alive` and reuses healthy idle HTTP/1.1 TCP/TLS connections for that origin (up to `maxIdle`, evicting connections idle past `idleTimeoutMs`, returning connections only when the response has explicit framing and no `Connection: close`, retrying once on a fresh connection when a reused socket fails before receiving response status bytes on idempotent methods `GET`/`HEAD`/`PUT`/`DELETE`, incrementing `tts_box_http_outbound_pool_reuses_total` on each reused connection, and flushing all pooled connections atomically on `SIGHUP`). When `retry` is configured (`{"maxAttempts", "initialBackoffMs"?, "maxBackoffMs"?, "retryStatuses"?}`), the host automatically retries **idempotent HTTP methods (`GET`, `HEAD`, `PUT`, `DELETE`) only** (`POST` and `PATCH` are never retried automatically) up to `maxAttempts` total attempts when an attempt encounters a transient `network_error` or returns a response status in `retryStatuses` (default `[429, 502, 503, 504]`), sleeping `min(maxBackoffMs, initialBackoffMs * 2^(attempt - 1))` milliseconds bounded within the call's effective deadline (`http[].timeoutMs` or `limits.deadline`), and incrementing `tts_box_http_outbound_retries_total` by `1` for each retry attempt. When `circuitBreaker` is configured (`{"failureThreshold", "resetTimeoutMs", "halfOpenMaxCalls"?}`), the host maintains a per-origin circuit breaker evaluated at the logical `{ http: … }` call boundary (after any configured `retry` exhausts): while **Closed**, `failureThreshold` consecutive logical failures (`network_error`, `timeout`, or HTTP `5xx` status `500..=599`; `2xx`/`3xx`/`4xx` responses reset the consecutive failure count to `0`) transition the origin to **Open** (emitting `"event":"circuit_open"` in JSON logs); while **Open**, calls immediately receive `{"from":"http","tag":<tag>,"error":"circuit_open"}` without touching the network, incrementing `tts_box_http_outbound_circuit_open_total` (and `tts_box_http_outbound_errors_total`); once `resetTimeoutMs` have elapsed, the origin enters **Half-Open**, admitting up to `halfOpenMaxCalls` (default `1`) concurrent probe calls (excess calls get `circuit_open`), returning to **Closed** on probe success (emitting `"event":"circuit_closed"`) or immediately re-opening for another `resetTimeoutMs` on probe failure. `tts_box_http_outbound_circuits_open` reports the current number of origins in the **Open** state. Every outbound `{ http: … }` call increments `tts_box_http_outbound_requests_total`, and every outbound `{ http: … }` call that produces an error envelope increments `tts_box_http_outbound_errors_total` (section 7.3). When an outbound `{ http: … }` call originates from an inbound `"http"` or `"mcp"` request that carried a valid W3C `traceparent` header and the actor did not set a `traceparent` header explicitly, the host forwards that `traceparent` header on the outbound request.

### 6.6 A peer ask

A strict process (static or pool instance) asks another strict process by returning `{ peer: { to, msg, tag } }`. The sender's turn stays open across the peer ask just as across a box `ask` or `http` call, and the target peer may itself perform box `ask`s, `http` calls, or further `peer` asks up to a maximum peer call-chain depth of `16`.

Target resolution and on-demand pool spawning:

- If `to` contains no `:`, `to` names a static process of `processes`, allowed only when `<to>` is in the sender's `peers`.
- If `to` has the form `<pool>:<key>`, it names instance `<key>` of pool `<pool>`, allowed only when `<pool>:*` is in the sender's `peers` and `<key>` is 1 to 128 ASCII graphic characters (`0x21` to `0x7E`, containing no whitespace or control characters). If `<pool>:<key>` is not currently live in the engine, the host sends `{"op":"spawn","kind":"<pool.kind>","name":"<pool>:<key>",…}` (passing `pool.cap` when set) before delivering the peer envelope.

For every `{ peer: … }` return of section 6.3, the host checks the call in order and delivers one `peer` envelope (`{"from":"peer","tag":<tag>,"ok":<value>}` or `{"from":"peer","tag":<tag>,"error":"<name>"}`) to the sender's `handle`:

| Name | When |
|---|---|
| `no_peer` | The sender's `peers` grant does not cover `to`, or `<key>` in `<pool>:<key>` is invalid. Nothing is spawned or sent. |
| `depth_exceeded` | This peer ask would exceed the maximum peer call-chain depth of `16`. |
| `peer_busy` | The target already has `limits.waiting` peer asks open, or the target actor is the caller itself or an active ancestor on its peer call chain. The host immediately answers a cyclic call with `{"from":"peer","tag":<tag>,"error":"peer_busy"}`. |
| `no_memory` | Spawning a pool instance `<pool>:<key>` failed with `no_memory` in the engine. |
| `too_large` | The engine line carrying `{"from":"peer","peer":"<sender>","msg":<msg>}` (or carrying the `ok` envelope back to the sender) would exceed `--line` or `--json-depth`. |
| `bad_call` | `{"from":"peer","peer":"<sender>","msg":<msg>}` did not fit the target peer's declared message type (`tts` answered `bad_message`), leaving the target peer untouched. |
| `invariant_violated` | Spawning a pool instance `<pool>:<key>` or running a turn of this peer ask on the target process answered `invariant_violated` in the engine, leaving the target peer alive at its pre-turn state. |
| `peer_ended` | The target process has ended or stopped, or ended (`error`, `stack`, `memory`, `unsupported`, `stopped`) or failed (`mailbox_full`, `bad_reply`, `bad_return`, `bad_message` on a host error envelope) while handling this peer ask. |
| `bad_answer` | The `{"from":"peer","tag":<tag>,"ok":<value>}` envelope did not fit the sender's declared message type. |

### 6.7 Inbound HTTP (`listen`)

Each `listen` entry of the manifest binds a non-blocking TCP listener in the host (serving TLS 1.2 and TLS 1.3 over the bound TCP socket alongside HTTP/1.1 `keep-alive` when `listen[].tls` is configured) and either routes HTTP/1.1 requests to its named target process `to` (`"mode": "http"`, the default), serves Streamable HTTP MCP across all static `processes` (`"mode": "mcp"`, section 7.2), or serves the read-only operational endpoints `/healthz`, `/readyz` and `/metrics` (`"mode": "admin"`, section 7.3). Neither `tts` nor any box receives a raw inbound socket.

When an HTTP/1.1 connection or request arrives on an `"http"` listener `<name>`:

- If listener `<name>` already has `limits.waiting` open connections or requests in flight, the host writes `HTTP/1.1 503 Service Unavailable` (`Connection: close`) and closes the socket without calling the engine.
- Persistent HTTP/1.1 connections (`Connection: keep-alive`, the HTTP/1.1 default when `Connection: close` is not sent) are supported up to a maximum of `100` requests per TCP connection, with an idle read timeout of `limits.deadline` between requests (closing cleanly on idle EOF or idle timeout before any bytes of a next request arrive). Once a request arrives, the socket closes after its response when the client sent `Connection: close` (or HTTP/1.0 without `Connection: keep-alive`), when the connection reaches its `100`-request bound, or when the response status is one of the protocol/auth/overload/timeout error statuses `400`, `401`, `403`, `413`, `503` or `504`; otherwise the response carries `Connection: keep-alive` and the connection stays open for the next request.
- Requests may frame a body either by `Content-Length` or by `Transfer-Encoding: chunked` (ASCII case-insensitive). If a request carries both `Content-Length` and `Transfer-Encoding`, carries multiple `Transfer-Encoding` headers or any transfer-coding other than `chunked`, or has malformed chunk sizes, chunk terminators or trailer headers, the host writes `HTTP/1.1 400 Bad Request` (`Connection: close`) and closes the socket.
- If the raw wire bytes read for the request (headers, body, chunk framing and trailers) or the decoded header + body bytes exceed `--line`, or (when `listen[].maxBodyBytes` is configured on `"http"` or `"mcp"`) the decoded body bytes exceed `maxBodyBytes`, or the `listen` envelope line for `tts` would exceed `--line` or `--json-depth`, the host writes `HTTP/1.1 413 Payload Too Large` (`Connection: close`) and closes the socket.
- If the request line or headers are malformed, `method` is not one of `"GET"`, `"HEAD"`, `"POST"`, `"PUT"`, `"PATCH"`, `"DELETE"` and `"OPTIONS"`, `path` does not start with `/`, or the path or headers (or decoded body when the effective `parse` mode is `"text"` or `"json"`) are not valid UTF-8, the host writes `HTTP/1.1 400 Bad Request` (`Connection: close`) and closes the socket.
- **Spoof-proof client IP resolution (`listen[].trustedProxies`) and host-edge CIDR allowlist (`listen[].allowCidrs`, before `cors`, `auth` and `rateLimit`).** Every inbound request resolves an effective client IP address: by default (or whenever `trustedProxies` is omitted or does not match the accepted TCP socket peer IP), the effective client IP is the accepted TCP socket peer IP (normalizing IPv4-mapped IPv6 `::ffff:a.b.c.d` to IPv4, completely ignoring any `X-Forwarded-For` header). When `trustedProxies` is configured and matches the accepted TCP socket peer IP, the host scans comma-separated `X-Forwarded-For` header values from **right to left** and selects the **first valid IP address not matching `trustedProxies`** (falling back to the normalized TCP peer IP if no `X-Forwarded-For` header is present, if any rightmost hop is malformed, or if every hop matches `trustedProxies`). When a listener (`"http"`, `"mcp"` or `"admin"`) configures `allowCidrs`, the host checks the resolved effective client IP at header completion (before body decoding / `maxBodyBytes` `413`, CORS, auth, rate limiting, JSON parsing, or actor dispatch). If the resolved IP matches no CIDR entry, the host increments `tts_box_http_ip_denied_total` by `1`, emits an `"ip_denied"` JSON log event when JSON logging is enabled, and responds `HTTP/1.1 403 Forbidden` (`Content-Type: application/json`, `X-Request-Id: <id>`, `Connection: close`, HSTS when TLS+HSTS is enabled) with body `{"error":"ip_denied"}` without calling `tts`.
- **Host-edge CORS (`listen[].cors`, before `auth` and `rateLimit`).** When an `"http"` listener configures `cors`:
  - **Preflight `OPTIONS`**: when `method === "OPTIONS"` and the request carries an `Access-Control-Request-Method` header (ASCII case-insensitive), the host handles preflight directly at the host edge BEFORE `auth` and `rateLimit` (without calling `tts` or consuming rate-limit tokens). If the request carries a single `Origin` header matching an entry of `allowedOrigins` (exact match) and `Access-Control-Request-Method` matches an entry of `allowedMethods` (default `["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]`), the host answers `HTTP/1.1 204 No Content` with `Content-Length: 0`, `Access-Control-Allow-Origin: <origin>`, `Access-Control-Allow-Methods: <comma-joined allowedMethods>`, `Access-Control-Allow-Headers: <comma-joined allowedHeaders>` (when `allowedHeaders` is non-empty, default `["content-type", "authorization"]`), `Access-Control-Max-Age: <maxAgeSeconds>` (when configured), `Vary: Origin`, and `X-Request-Id: <id>`. Otherwise (missing or disallowed `Origin`, or disallowed `Access-Control-Request-Method`), the host answers `HTTP/1.1 403 Forbidden` (`Content-Length: 0`, `Vary: Origin`, `X-Request-Id: <id>`, `Connection: close`) without calling `tts`.
  - **Response headers**: on any non-preflight response from that listener (including actor replies and host-edge `400`/`401`/`429`/`502` responses) whose request carried a single `Origin` header matching an entry of `allowedOrigins`, the host appends `Access-Control-Allow-Origin: <origin>` and `Vary: Origin` (when not already present). Requests without a matching `Origin` receive no `Access-Control-Allow-Origin` header.
- **Host-edge `auth` (before JSON body parsing or `tts` delivery).** When listener `<name>` configures `auth` (in `"http"`, `"mcp"` or `"admin"` mode), the host verifies the credential on every request before parsing `"parse": "json"` or dispatching (and never exposes the secret `env` or `prevEnv` variables to `tts` or any box):
  - `"type": "bearer"`: looks up the single request header matching `header` (default `"authorization"`, ASCII case-insensitive). Unless exactly one such header is present, begins with `prefix` (default `"Bearer "`), and the remaining bytes match the UTF-8 value of `env` (or optional `prevEnv`, evaluated in constant time without short-circuiting) in constant time, the host answers `HTTP/1.1 401 Unauthorized` (`Connection: close`, adding `WWW-Authenticate: Bearer` when `header` matches `authorization` ignoring ASCII case) without calling `tts`.
  - `"type": "hmac-sha256"`: looks up the single request header matching `header` (ASCII case-insensitive), checks that it begins with `prefix` (default `""`), decodes the digest suffix according to `encoding` (`"hex"` lower/upper hexadecimal of 64 digits, default, or `"base64"` standard RFC 4648 base64 of 32 bytes), computes `HMAC-SHA256(key = env_bytes, msg = raw_decoded_body_bytes)` (and `HMAC-SHA256(key = prev_env_bytes, …)` when `prevEnv` is configured) over the exact decoded request body bytes prior to any JSON parsing or compaction, and compares the 32-byte MAC in constant time. Any missing/duplicate header, wrong prefix, malformed digest, or MAC mismatch answers `HTTP/1.1 401 Unauthorized` (`Connection: close`) without calling `tts`.
  - When `stripHeader` is `true` (the default), every request header matching `auth.header` (ASCII case-insensitive) is stripped before constructing the `listen` envelope's `headers` list; when `stripHeader` is `false`, the header remains in `headers`.
- **Per-listener / per-IP token-bucket `rateLimit` (after framing, `allowCidrs` & `auth`, before JSON body parsing or `tts` delivery).** When an `"http"` or `"mcp"` listener configures `rateLimit: { "requestsPerSecond": r, "burst": b, "key"?: "global" | "ip", "maxKeys"?: k }`, the host maintains monotonic token bucket(s) initialized with `b` tokens refilling at `r` tokens/second (capped at `b`): one shared bucket when `key` is `"global"` or omitted, or independent buckets keyed by the resolved effective client IP address (per section 5 `trustedProxies`) when `key` is `"ip"` (bounded to `maxKeys` entries, default `4096`, evicting the oldest-idle IP entry when full so state memory stays bounded). If fewer than `1` token is available, the host does **not** dispatch to `tts`, increments `tts_box_http_rate_limited_total` by `1`, emits a `"rate_limited"` JSON log event when JSON logging is enabled, and responds `HTTP/1.1 429 Too Many Requests` with `Content-Type: application/json`, `Retry-After: <whole seconds >= 1>`, `X-Request-Id: <id>`, and body `{"error":"rate_limited"}`.
- **End-to-end `X-Request-Id` and W3C `traceparent` correlation.** Every HTTP response from `"http"`, `"mcp"` and `"admin"` listeners carries an `X-Request-Id` header: if the incoming request carried a single `x-request-id` header (ASCII case-insensitive) matching `^[A-Za-z0-9._-]{1,64}$`, that exact value is echoed; otherwise the host generates a monotonic identifier `req-<n>`. That exact ID is also emitted as `"requestId"` in `--log-format=json` stderr logs. In addition, if an inbound `"http"` or `"mcp"` request carries a single `traceparent` header matching W3C Trace Context version `00` (`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$` with non-zero trace-id and non-zero parent-id), that exact value is emitted as `"traceparent"` in `--log-format=json` stderr logs and propagated onto outbound `{ http: … }` calls spawned within that request's workflow (section 6.5).
- **Host-edge HSTS (`listen[].hsts`).** When a TLS-configured listener (`"http"`, `"mcp"` or `"admin"`) enables `hsts` (`true` or `{"maxAgeSeconds":<0..=63072000>,"includeSubDomains"?:<bool>}`), the host appends `Strict-Transport-Security: max-age=<maxAgeSeconds>` (or `Strict-Transport-Security: max-age=<maxAgeSeconds>; includeSubDomains` when `includeSubDomains` is `true`) to every HTTPS response from that listener (including actor replies, CORS responses and host-edge error responses).
- **Path-prefix routing (`listen[].routes`) and per-route `auth` / `rateLimit` overrides.** On an `"http"` listener with `routes`, the host compares the request path (before any `?` query string) against each route's `prefix` using **longest path-segment prefix matching**: `"/"` matches any path starting with `"/"`; any non-root prefix `P` matches `path` iff `path === P` or `path.startsWith(P + "/")` (so `"/api"` matches `"/api"`, `"/api/"`, `"/api/v1"` and `"/api?x=1"` but **not** `"/apiv2"`). When a route matches, its `to` process, `parse` mode (falling back to listener `parse` or `"text"`), effective `auth` (inheriting listener `auth` when omitted, disabled when `null`, or using the route's own `auth` object), and effective `rateLimit` (inheriting listener `rateLimit` when omitted, disabled when `null`, or using the route's dedicated token bucket) govern the request. If no route matches and top-level `to` is configured, top-level `to`, `parse`, `auth` and `rateLimit` apply; otherwise (no matching route and no fallback `to`), the host still enforces listener-level `auth` if configured (`401 Unauthorized`) before answering `HTTP/1.1 404 Not Found` (`Content-Type: application/json`, `X-Request-Id: <id>`, CORS/HSTS when configured) with body `{"error":"not_found"}` without calling `tts`.
- When the selected route or listener sets `"parse": "json"`: if the decoded body is empty (`0` bytes, such as on `"GET"` or `"HEAD"`), `<body_value>` is JSON `null`; otherwise the host parses the UTF-8 body as JSON up to `--json-depth` before calling `tts`, responding `HTTP/1.1 400 Bad Request` (`Connection: close`) if the body is not valid JSON or exceeds `--json-depth`. When the selected route or listener sets `"parse": "base64"`, `<body_value>` is the standard RFC 4648 Base64 encoding (with `=` padding, no whitespace) of the exact decoded request body bytes (allowing arbitrary binary payloads without UTF-8 validation). When `"parse"` is `"text"` or omitted, `<body_value>` is the UTF-8 string `"<utf8>"`.
- If a complete request does not arrive within `limits.deadline`, or the actor call chain does not finish within `limits.deadline`, the host writes `HTTP/1.1 504 Gateway Timeout` (`Connection: close`) and closes the socket (discarding any late reply for that request).
- Otherwise the host sends `{"from":"listen","listener":"<name>","method":"<METHOD>","path":"<path_and_query>","headers":[["<lower-name>","<value>"],…],"body":<body_value>}` to the selected target process.

While handling a `listen` request, `to` may perform box `ask`s, outbound `http` calls, `peer` asks, `kv` calls, `crypto` calls and `timer` waits just as for a caller request. Its terminal `{ reply: <resp> }` (or `{ stop: <resp> }`) must hold an object `{ status, headers?, body?, json?, bodyBase64?, sse?, streamBox? }`, where `status` is an integer from `100` to `599`, optional `headers` is `[string, string][]` with valid HTTP header names/values (none holding `\r`, `\n` or `\0`, and none naming `content-length`, `transfer-encoding` or `connection` ignoring ASCII case; repeated header names such as multiple `Set-Cookie` entries are emitted in order), and optional `body` (a UTF-8 string), `json` (any JSON value, serialized with `content-type: application/json` unless `headers` sets `content-type` ignoring ASCII case), `bodyBase64` (a strict standard RFC 4648 Base64 string decoded to exact raw response bytes), `sse` (declarative Server-Sent Events array), and `streamBox` (live host-relayed box streaming descriptor) are mutually exclusive (at most one may be present; malformed `bodyBase64`, `sse` or `streamBox` answers `502 Bad Gateway`).

- **Declarative actor SSE (`sse: [...]`).** `sse` is an array of `0..=1024` event objects `{ data, event?, id?, retry? }` where `data` is a required string, optional `event` and `id` are strings containing no `\r`, `\n` or `\0`, and optional `retry` is a whole number `0..=86,400,000`. The host responds with HTTP/1.1 `Transfer-Encoding: chunked`, default `Content-Type: text/event-stream; charset=utf-8` (unless `headers` specifies `content-type`), `Cache-Control: no-cache`, `X-Request-Id`, and any configured CORS/HSTS headers, formatting each event per the WHATWG EventSource wire format (`event:`, `id:`, `retry:`, and one `data:` line per `\r\n`/`\n`/`\r`-delimited line followed by a blank `\n`), streaming each event as an HTTP/1.1 chunk, incrementing `tts_box_sse_events_total` per event, and tracking `tts_box_sse_streams_active` while open.
- **Live box SSE relay (`streamBox: { box, fn, args }`).** `streamBox` names a box `<box>` granted in the responding process's manifest `boxes` allowlist (else `502 Bad Gateway`), string function name `<fn>`, and JSON array `<args>`. The host validates the box grant, transitions the HTTP connection into chunked `text/event-stream; charset=utf-8` (`Cache-Control: no-cache`, `Transfer-Encoding: chunked`, `tts_box_sse_streams_active += 1`), sends a framed `Call` to the sandboxed box, and forwards each `StreamChunk` live onto the HTTP/TLS socket without buffering the full stream in actor memory (`tts_box_sse_events_total += 1` per chunk). The relay enforces `limits.deadline` and a bounded write buffer. `StreamDone` ends the stream. `TooLarge` terminates only that stream. A timeout or client disconnect cancels only that stream and triggers the liveness probe in section 6.4.

If listener `<name>` sets `"parse": "json"` and `tts` rejects the `listen` envelope with `bad_message` whose `at` begins with `"body"`, the host writes `HTTP/1.1 400 Bad Request` (`Connection: close`, leaving `to` untouched). For any other `bad_message`, or if `to` rolls back with `invariant_violated` (staying alive at its pre-turn state), ends, fails, or returns any other `<resp>` shape, the host writes `HTTP/1.1 502 Bad Gateway` (`Connection: close`). Every non-streaming HTTP response carries `Content-Length` and either `Connection: keep-alive` or `Connection: close` as specified above (omitting body bytes on `"HEAD"`).

When `TTS_BOX_LOG_HTTP` is set and non-empty in the host's environment (`host`, `serve` or `mcp`) and `--log-format` is `plain`, the host writes one concise access/error line per completed `listen` response (for example `listen <name> <METHOD> <path> -> <status> <ms>ms`) to standard error, and never to standard output. When `--log-format=json` is passed (or `TTS_BOX_LOG_JSON=1` is set when `--log-format` is omitted), the host writes structured single-line JSON log records on standard error as section 7.3 specifies, never logging secret environment variable values, auth header tokens/signatures, private key contents, or raw request bodies.

**`SIGHUP` live TLS certificate and CIDR network-policy reload.** When `tts-box serve`, `tts-box host` or `tts-box mcp` receives `SIGHUP`, the host reloads every `listen[].tls` and `http[].tls` certificate chain, CA bundle and private key from disk **and** re-reads `<manifest>` to reload `listen[].allowCidrs` and `listen[].trustedProxies` for every active listener (matched by `name`) in place without closing listening sockets, dropping live connections or in-flight requests, or restarting actors or boxes:

- If every `listen[].tls` and `http[].tls` entry passes all section 5 checks (existing regular non-symlink PEM files, `mode & 0o004 == 0` on `key` on Unix, valid X.509 certificate chain and matching private key, and valid `clientCa` / `ca` PEM CA bundle when configured) **and** `<manifest>` parses with valid `allowCidrs` and `trustedProxies` lists for every active listener, the host atomically swaps the active inbound/outbound TLS configurations and each listener's `allowCidrs` and `trustedProxies`, flushes any idle pooled outbound HTTP connections (`http[].keepAlive`) so new outbound TLS handshakes pick up rotated certificates immediately, increments `tts_box_reloads_total` by `1`, and logs a `"reload"` event on standard error.
- If any TLS file or manifest CIDR policy fails validation (missing/unreadable file, symlink, world-readable private key `mode & 0o004 != 0`, corrupt PEM, mismatched certificate/key, invalid manifest JSON, missing active listener name, or invalid CIDR string), reload fails closed: every listener and outbound origin retains its previous valid TLS configuration, `allowCidrs` and `trustedProxies`, the host increments `tts_box_reload_failures_total` by `1`, and the host logs a `"reload_error"` error event on standard error without printing key contents.

### 6.8 Deterministic host timers (`timer`) and recurring schedules (`schedule`)

`tts` holds no wall clock or sleep syscall. A strict process granted `"timer": true` pauses an open turn for a bounded monotonic delay by returning `{ timer: { afterMs, tag } }`, where `afterMs` is a whole number from `0` to `86,400,000`.

For every `{ timer: … }` return of section 6.3, the host checks the request in order:

| Envelope | When |
|---|---|
| `{"from":"timer","tag":<tag>,"error":"no_timer"}` | The process's manifest entry (`processes` or `pools`) does not grant `"timer": true`. |
| `{"from":"timer","tag":<tag>,"error":"timer_busy"}` | The process already has `limits.waiting` timers open. |
| `{"from":"timer","tag":<tag>}` | `afterMs` monotonic milliseconds have elapsed since the host scheduled the timer (`afterMs = 0` fires on the next poll turn). |

If the process's message type refuses the `timer` envelope (`tts` answers `bad_message`), the host ends the open request (`bad_message` for a caller; `502` for `listen`; `peer_ended` for a peer). Timers belonging to a process that ends or stops before they fire are cancelled immediately. A suspended `Caps.timer` continuation captured by online compaction keeps its wall-clock `fire_at_ms` deadline in `wal_timers`. Recovery schedules the remaining duration (`max(0, fire_at_ms - now_unix_ms)`), so downtime counts toward the delay. A timer outcome, the end or stop of its process, or a new clean snapshot clears the corresponding persisted timer.

**Recurring host schedules (`schedule[]`).** For each manifest `schedule` entry `{"name","to","everyMs","startImmediately"?}`:
- The host delivers `{"from":"schedule","name":"<name>","tick":<n>}` to static process `to` on each `everyMs` interval (or immediately upon startup when `startImmediately` is `true`, then every `everyMs` thereafter), with `<n>` starting at `1` (or `max_committed_tick + 1` when recovering from `--db=<file>` so ticks continue monotonically across restarts).
- Each schedule entry is **single-flight**: if the previous tick for `<name>` is still in flight (for example awaiting an outbound `http`, `box`, `peer` or `timer` step) when `everyMs` elapses, the overlapping firing is skipped cleanly without queueing duplicate work.
- Each fired tick commits through the exact write-before-effect SQLite WAL pipeline of section 6.9 (replaying identically in `tts-box replay` and `tts-box wal verify`), increments `tts_box_schedule_ticks_total` by `1`, and emits a `"schedule_tick"` JSON log event when JSON logging is enabled.
- During graceful drain (`SIGINT` / `SIGTERM`), no new scheduled ticks are fired while in-flight ticks drain up to `limits.deadline`. If `to` has ended or stopped, its schedule stops firing.

**Host-mediated durable KV (`kv[]`).** Strict actors and pools granted store `<store>` in their manifest `"kv"` list may invoke `{ kv: { store, op, …, tag } }`:
- If `<store>` is not in the caller process/pool's granted `"kv"` list, the host answers `{"from":"kv","tag":<tag>,"error":"denied"}`.
- `op: "get"` requires non-empty `key` (`1..=512` UTF-8 bytes; `> 512` answers `"key_too_long"`, empty/wrong type answers `"bad_request"`) and answers `{"from":"kv","tag":<tag>,"ok":{"value":<string|null>}}`.
- `op: "put"` requires `key` (`1..=512` UTF-8 bytes) and string `value` (`<= maxValueBytes` UTF-8 bytes, else `"value_too_large"`). If inserting a new key would exceed `maxKeys` or the store's total UTF-8 byte sum (`sum(k.len + v.len)`) would exceed `maxTotalBytes`, the host answers `"quota_exceeded"` without mutating the store; otherwise it persists `(store, key, value)` atomically (in SQLite WAL table `wal_kv` when `--db` is set, or in-memory otherwise) and answers `{"from":"kv","tag":<tag>,"ok":{"existed":<bool>}}`.
- `op: "putIfAbsent"` takes the same inputs as `put`. It inserts only when the key is missing or expired and returns `{ inserted: boolean, current: string }` in `ok`. A live entry keeps its value and expiry.
- `op: "cas"` takes the same inputs as `put` plus `expected: string | null`. It compares against the live value, with missing or expired entries equal to `null`, and writes only on a match. It returns `{ swapped: boolean, current: string | null }` in `ok`, carrying the new value on success or the observed value on mismatch.
- `put`, `putIfAbsent` and `cas` accept optional `ttlMs`, a finite integer of at least 1. Invalid TTLs answer `invalid_request`. Expiry is set from the host time at the write with saturating addition. An omitted TTL makes a successful write permanent. Every operation treats entries with expiry at or before the current host time as absent. The writer purges expired entries once per commit batch. Per-store key counts and plaintext UTF-8 byte totals are maintained incrementally in O(1) per mutation, plus the work of removing expired entries. Quota checks and `/metrics` use these counters without full-table `SUM(LENGTH(...))` scans.
- `op: "delete"` requires `key` (`1..=512` UTF-8 bytes), deletes a live key atomically if present, and answers `{"from":"kv","tag":<tag>,"ok":{"existed":<bool>}}`. An expired key yields `existed: false`.
- `op: "list"` accepts optional `prefix` (string `<= 512` UTF-8 bytes, default `""`) and optional `limit` (whole number `1..=1000`, default `100`) and answers `{"from":"kv","tag":<tag>,"ok":{"keys":[…]}}` in deterministic UTF-8 lexicographic order. Optional `includeValues: true` adds `entries: [string, string][]` in the same order as `keys`. The sum of returned UTF-8 value bytes is bounded by the store’s `maxReadBytesPerTurn` (default `maxTotalBytes`), with `quota_exceeded` on overflow.
- A store may set `encrypted: true` with `keyEnv` naming a host environment variable containing a strict base64-encoded 32-byte key. The host keeps that key out of child box environments and encrypts values in `wal_kv` with AES-256-GCM. Actors still send and receive their ordinary plaintext values. The WAL turn history and saved answers contain the envelopes needed for deterministic replay and require the same access controls as actor state.
- Each KV operation increments `tts_box_kv_ops_total` by `1` and updates `tts_box_kv_bytes` to the current total stored UTF-8 bytes across all KV stores. Under `--db=<file>`, `wal_kv` is persisted atomically in SQLite WAL, preserved across `SIGKILL`, online `limits.compactEvery`, offline `wal compact`, online `wal backup` (`VACUUM INTO`), `wal verify --json`, and deterministic `replay`. The host persists the answer as `wal_meta["kv_tail:<workflow_id>"] = "<seq>:<answer_json>"` atomically with the operation. Recovery reuses a matching answer, and the next committed workflow turn removes the saved tail. Offline replay uses the recorded turn envelopes independently of wall-clock time.

**Host-brokered edge-secret cryptography (`crypto[]`).** Strict actors and pools may invoke `{ crypto: { op, …, tag } }`:
- Pure keyless operations require no named key grant: `op: "sha256"` (`data: string`) answers `{"from":"crypto","tag":<tag>,"ok":{"hex":"<64-char lower hex>","base64":"<44-char RFC 4648 base64>"}}`; `op: "ctEqual"` (`a: string`, `b: string`) compares UTF-8 bytes in constant time and answers `{"from":"crypto","tag":<tag>,"ok":{"valid":<bool>}}`.
- Keyed HMAC-SHA256 operations (`op: "hmacSign"` with `key`, `data`; `op: "hmacVerify"` with `key`, `data`, `signature`, optional `encoding`: `"hex"` default or `"base64"`) require `key` to be in the caller process/pool's manifest `"crypto"` list (else `"error":"denied"`). `hmacSign` computes HMAC-SHA256 using the grant's primary `env` secret and returns `{"hex","base64"}`. `hmacVerify` evaluates constant-time equality against both `env` and optional `prevEnv` without short-circuiting and returns `{"valid":<bool>}`.
- `crypto[].env` and `crypto[].prevEnv` are unavailable to the in-process `tts-engine`, scrubbed from child box environments, never logged in `--log-format=json` or `tts-box doctor`, never stored in SQLite WAL, and never sent to any box. Each crypto operation increments `tts_box_crypto_ops_total` by `1`.

### 6.9 SQLite WAL durability (`--db`)

When `tts-box host`, `tts-box serve` or `tts-box mcp` is started with `--db=<file>`, the host persists actor turn history and snapshots in `<file>` using SQLite in write-ahead logging mode (`journal_mode = WAL`, `synchronous = FULL`):

A dedicated background WAL writer thread owns the writable connection. It coalesces queued turns in order into a single SQLite transaction and acknowledges each turn only after the transaction commits under `PRAGMA synchronous = FULL`. An isolated turn requires no batching delay. Normal commits leave the host poll loop free to service I/O. A failed commit closes the host without dispatching effects from that transaction.

1. **Write-before-effect ordering.** Every committed turn of a process (static or pool instance) is assigned a strictly increasing global sequence number `seq = 1, 2, …` and is durably committed to `<file>` **before** the host emits the turn's outbound external action (sending a box or peer `ask`, opening an outbound `http` request, arming a `timer`, delivering a KV answer, or writing a caller, MCP, or `listen` reply). No such effect or reply leaves the host before commit acknowledgment, including immediately before `SIGKILL`. A turn rolled back by the engine with `invariant_violated` is not committed, writes no WAL record or snapshot, and emits no outbound external action. Each WAL record stores `seq`, the process's name and kind (and pool `cap` when applicable), the exact input envelope JSON delivered to `handle`, and whether the turn left a non-terminal outbound effect (`ask`, `http`, `timer`) open or ended the workflow (`reply` or `stop`).
2. **Outcome persistence.** When an outbound `box`, `http` or `timer` step produces its answer envelope, that envelope is delivered to the process and committed as the next WAL turn before any subsequent effect or reply leaves the host.
3. **Periodic state snapshots.** Every `limits.snapshotEvery` committed turns on a process (default `500`), once that process has no open frames (`idle`), the host requests `{"op":"snapshot","name":"<process>"}` from `tts` and stores `(process, seq, state)` in `<file>` (skipping snapshot creation if `snapshot` answers `bad_reply`, such as when `state` holds a `Map`, in which case earlier WAL records for that process remain required for replay).
4. **Crash recovery.** On restart with `--db=<file>`, the host reconstructs each live process from its latest stored snapshot `(snap_seq, state)` (spawning with `"state"` via contract version 5) followed by replaying only its committed WAL envelopes with `seq > snap_seq` directly into the in-process engine. Already-answered outbound `box`, `http` and `timer` turns are **never** re-sent to boxes or remote servers during recovery; their recorded outcome envelopes in the WAL advance the process deterministically. If a workflow's final committed record in `<file>` left an unanswered tail effect (`ask`, `http` or `timer`) because the host crashed before recording its outcome, step 6 of section 6.1 re-drives that single uncommitted tail effect to completion.
5. **Online WAL auto-compaction (`limits.compactEvery`).** When `limits.compactEvery` (`10..=1_000_000`) is set under `--db=<file>`, after every `compactEvery` committed WAL turns in the host session, the host takes fresh snapshots of eligible actors and submits an online compaction pass to the writer. An actor with only suspended `Caps.timer` frames can be checkpointed without quiescing the host. Its `wal_snapshots.state_json` remains unwrapped `State` JSON. The writer stores the full continuation state in optional `cps_state_json` and the active timer deadlines in `wal_timers` in the same transaction. Recovery restores the continuation when the schema matches and re-arms each timer for its remaining duration. A schema upgrade that would invoke `migrate()` while such workflows are suspended refuses at startup with a suspended-workflow diagnostic. The writer applies the retention watermark in section 8.2, increments `tts_box_wal_compactions_total` on completion, and logs `"event":"wal_compact"` when JSON logging is enabled (section 7.3).

### 6.10 Order and ending

- Each actor with an async capability handler serves one workflow at a time. While it is active, incoming caller, listen, MCP, schedule and non-cyclic peer triggers wait in FIFO order. The host counts queued frames against `limits.waiting`. HTTP and MCP requests refused at admission get HTTP `503` or JSON-RPC `-32000`, respectively. Capability answers go straight to the active workflow.
- If a turn rolls back and the host fails a suspended async workflow, it discards that workflow's continuation before starting the next queued trigger on the rolled-back user state. On actor stop or crash, the host fails all queued requests for that actor. With a WAL, the host records the continuation discard as an `abort` effect before releasing the next trigger or reporting the failure. The reverted turn itself still writes no WAL entry.

- Replies may come in any order. A caller matches each reply to its request by `id`.
- A write to the caller may block, so a caller must keep reading.
- In `tts-box host` and `tts-box mcp`, at the end of standard input (`EOF`) — or on `SIGINT` / `SIGTERM` when serving `listen` entries — the host ends the engine and every box and exits with status 0; work in flight is dropped (leaving committed turns in `<file>` intact when `--db=<file>` is set).
- In `tts-box serve`, standard input is never read; on the first `SIGINT` or `SIGTERM`, the host enters graceful drain: it closes all non-`"admin"` `listen` listening sockets so no new `"http"` or `"mcp"` connections are accepted (while any `"admin"` listener remains open during drain and immediately answers `GET /readyz` with `503 Service Unavailable` and `"draining": true`), drains already-accepted `listen` connections and in-flight actor turns up to `limits.deadline`, then closes any `"admin"` listeners, shuts down the in-process engine and every box cleanly, and exits with status 0. A second `SIGINT` or `SIGTERM` shuts down every box immediately without waiting further.
- If the host is killed, the launcher's step 5 ends every box. One second after the host ends, by any cause, no box is left.
- A box's memory group ends with the box. One second after the host ends, by any cause, no memory group of a box is left.

## 7. The MCP server (`tts-box mcp` and Streamable HTTP MCP)

### 7.1 Stdio MCP (`tts-box mcp`)

`tts-box mcp <manifest>` exposes the strict processes of `<manifest>` over standard input and output as Model Context Protocol (MCP) tools using newline-delimited JSON-RPC 2.0 messages.

Start:

1. Performs steps 1 and 2 of section 6.1.
2. Compiles every process's program and extracts the `caller` envelope member(s) (`{ from: "caller"; msg: <T> }`) from `handle`'s message type. If any process's message type has no `{ from: "caller"; msg: <T> }` member, `tts-box mcp` refuses with status 2 and starts nothing.
3. Derives a JSON Schema (`additionalProperties: false` on closed objects and the value schema on open objects such as `Record<string, T>` and `{ [key: string]: T }`; `anyOf` across multiple `caller` members, with `"type": "object"` included at the root alongside `"anyOf"` whenever every non-`undefined` top-level `caller` member is an object type, satisfying strict MCP `2025-03-26` `Tool.inputSchema` rules; `$defs` and `$ref` for recursive types) from `<T>` for each process, resolves each tool's optional `description` (from `processes[].description` when set, or otherwise from a leading `/** … */` JSDoc block comment immediately above `export function handle` or `export async function handle` in `program` when non-empty), then performs steps 3 and 4 of section 6.1 and serves JSON-RPC 2.0 lines on standard input and output.

Requests and notifications:

| Method | Behaviour |
|---|---|
| `initialize` | Replies `{ "jsonrpc": "2.0", "id": <id>, "result": { "protocolVersion": <v>, "capabilities": { "tools": {} }, "serverInfo": { "name": "tts-box", "version": "<40-char commit>" } } }`, where `<v>` echoes `params.protocolVersion` when it is `"2024-11-05"` or `"2025-03-26"` and is `"2024-11-05"` otherwise. |
| `notifications/initialized` (or any notification with no `id`) | Writes no reply. |
| `ping` | Replies `{ "jsonrpc": "2.0", "id": <id>, "result": {} }`. |
| `tools/list` | Replies `{ "jsonrpc": "2.0", "id": <id>, "result": { "tools": [ { "name": "<process.name>", "description"?: "<description>", "inputSchema": <schema> }, … ] } }` in manifest order (`description` is included when resolved via `processes[].description` or leading JSDoc on `export function handle`, and omitted otherwise). |
| `tools/call` | Requires `params.name` naming a process of `<manifest>` (unknown name gets JSON-RPC error `-32602`). Sends `params.arguments` (or `{}` when `arguments` is omitted) through the exact host pipeline of section 6 (`{"from":"caller","msg":<arguments>}`, including box `ask`s and brokered `http` calls). A `{ reply: <value> }` answers `{ "jsonrpc": "2.0", "id": <id>, "result": { "content": [{ "type": "text", "text": "<JSON of value>" }], "isError": false } }`. A request failure (`bad_message`, `invariant_violated`, `ended`, `mailbox_full`, `bad_reply`, `bad_return`, `too_large`) answers `{ "jsonrpc": "2.0", "id": <id>, "result": { "content": [{ "type": "text", "text": "<JSON of error>" }], "isError": true } }`. |

Malformed JSON gets JSON-RPC error `-32700`, an invalid JSON-RPC request object gets `-32600`, and an unknown method with an `id` gets `-32601`. Ending rules match section 6.10.

### 7.2 Streamable HTTP MCP (`2025-03-26`)

Any `listen` entry with `"mode": "mcp"` exposes the exact same MCP tool schemas, descriptions and `tools/call` dispatch of section 7.1 over HTTP/1.1 at `path` (default `"/mcp"`), usable under `tts-box serve`, `tts-box host` or `tts-box mcp` (requiring every static process of `processes` to declare a `{ from: "caller"; msg: <T> }` envelope member at startup, else exiting with status 2):

1. **Framing, persistent connections and `auth`.** Connection limits (`limits.waiting` -> `503`), HTTP/1.1 persistent `keep-alive` (`100` requests per connection, idle timeout `limits.deadline`), `Content-Length` / `Transfer-Encoding: chunked` decoding, `--line` (`413`), `limits.deadline` (`504`), and optional listener `auth` (`401 Unauthorized` before body JSON parsing) apply identically to section 6.7.
2. **Loopback `Origin` DNS-rebinding guard.** Whenever a request carries an `Origin` header, its value must match a loopback origin (`http://localhost`, `http://127.0.0.1`, `http://[::1]`, `https://localhost`, `https://127.0.0.1`, `https://[::1]`, each optionally followed by `:<port>`) or equal an entry of the listener's `allowedOrigins`; otherwise the host responds `HTTP/1.1 403 Forbidden` (`Connection: close`) without dispatching any RPC.
3. **Routing and HTTP methods.**
   - Any request whose path (before any query string, or exact request target) does not equal `listen[].path` gets `HTTP/1.1 404 Not Found`.
   - `GET <path>` gets `HTTP/1.1 405 Method Not Allowed` with header `Allow: POST, DELETE` (standalone SSE streams are not opened). Any method other than `POST`, `DELETE` and `GET` also gets `HTTP/1.1 405 Method Not Allowed` with `Allow: POST, DELETE`.
   - `DELETE <path>` inspects the `Mcp-Session-Id` request header: if it matches an active session on that listener, the session is deleted and the host responds `HTTP/1.1 204 No Content` (empty body); otherwise the host responds `HTTP/1.1 404 Not Found`.
4. **`POST <path>` sessions and JSON-RPC 2.0 dispatch.**
   - Requires a `Content-Type` header whose media type is `application/json` (ASCII case-insensitive, ignoring parameters such as `; charset=utf-8`); otherwise the host responds `HTTP/1.1 415 Unsupported Media Type`.
   - If the body is malformed JSON (or exceeds `--json-depth`), responds `HTTP/1.1 200 OK` (`Content-Type: application/json`) with JSON-RPC error `-32700` (or `400 Bad Request` when framing fails before JSON-RPC).
   - `initialize`: creates a fresh cryptographically random (or unguessable 128-bit hex) session ID, stores the active session (bounded to prevent unbounded growth), and responds `HTTP/1.1 200 OK` with `Content-Type: application/json`, header `Mcp-Session-Id: <session-id>`, and the `initialize` JSON-RPC result of section 7.1 (defaulting `protocolVersion` to `"2025-03-26"` when `params.protocolVersion` is `"2025-03-26"` or `"2024-11-05"` as echoed).
   - Subsequent requests: if an `Mcp-Session-Id` header is supplied and does not match an active session on that listener, the host responds `HTTP/1.1 404 Not Found`.
   - JSON-RPC notifications (objects with `jsonrpc: "2.0"` and `method` and no `id`, such as `notifications/initialized`) return `HTTP/1.1 202 Accepted` with an empty body (`Content-Length: 0`).
   - `ping`, `tools/list`, `tools/call`, invalid JSON-RPC objects (`-32600`), and unknown methods (`-32601`) return `HTTP/1.1 200 OK` with `Content-Type: application/json` and the exact JSON-RPC 2.0 response object of section 7.1.

### 7.3 Observability admin endpoint (`listen[].mode: "admin"`)

Any `listen` entry with `"mode": "admin"` serves read-only operational inspection endpoints over HTTP/1.1 (or HTTPS when `listen[].tls` is configured) under `tts-box serve`, `tts-box host` or `tts-box mcp` without sending requests to `tts` or mutating actor or WAL state:

1. **Framing, persistent connections and `auth`.** Connection limits (`limits.waiting` -> `503`), HTTP/1.1 persistent `keep-alive` (`100` requests per connection, idle timeout `limits.deadline`), `Content-Length` / `Transfer-Encoding: chunked` decoding, `--line` (`413`), `limits.deadline` (`504`), malformed request framing (`400`), and optional listener `auth` (`401 Unauthorized` with `Connection: close` verified before endpoint dispatch) apply identically to section 6.7.
2. **Routing and HTTP methods.**
   - Path matching compares the request target before any `?` query string against `"/healthz"`, `"/readyz"` and `"/metrics"`. Any other path gets `HTTP/1.1 404 Not Found`.
   - Any HTTP method other than `"GET"` on `"/healthz"`, `"/readyz"` or `"/metrics"` gets `HTTP/1.1 405 Method Not Allowed` with header `Allow: GET`.
3. **`GET /healthz`.** Responds `HTTP/1.1 200 OK` with `Content-Type: application/json` and JSON body `{"ok":true,"liveActors":<n>,"endedActors":<n>,"boxes":<n>,"pendingWorkflows":<n>,"walTurns":<n>,"uptimeSeconds":<n>}`, where `liveActors` is the count of currently live processes (static and pool instances), `endedActors` is the count of ended processes not removed by `stop`, `boxes` is the count of currently live box processes, `pendingWorkflows` is the count of open in-flight host workflows awaiting an external outcome, `walTurns` is the current WAL turn count (`0` when `--db` is not configured), and `uptimeSeconds` is the whole number of elapsed monotonic seconds since host start.
4. **`GET /readyz`.** Responds `HTTP/1.1 200 OK` with `Content-Type: application/json` and JSON body `{"ready":true,"draining":false,"liveActors":<n>,"liveBoxes":<b>,"expectedBoxes":<e>}` while accepting connections (`draining === false`) and `liveBoxes === expectedBoxes` (`expectedBoxes` is `manifest.boxes.length`); responds **`HTTP/1.1 503 Service Unavailable`** with `Content-Type: application/json` and `{"ready":false,"draining":<bool>,"liveActors":<n>,"liveBoxes":<b>,"expectedBoxes":<e>}` (`Connection: close`) immediately after entering graceful drain (`SIGINT` / `SIGTERM`) or whenever `liveBoxes < expectedBoxes`.
5. **`GET /metrics`.** Responds `HTTP/1.1 200 OK` with `Content-Type: text/plain; version=0.0.4` and Prometheus text exposition output containing at least these twenty-eight exact metric families, each with a `# TYPE <name> <type>` line:
   - `tts_box_http_requests_total` (`counter`)
   - `tts_box_http_auth_failures_total` (`counter`)
   - `tts_box_http_ip_denied_total` (`counter`)
   - `tts_box_http_rate_limited_total` (`counter`)
   - `tts_box_http_request_duration_seconds` (`histogram`: 11 cumulative `_bucket{le="…"}` lines for `0.005`, `0.01`, `0.025`, `0.05`, `0.1`, `0.25`, `0.5`, `1`, `2.5`, `5` and `+Inf`, plus `_sum` and `_count`, observing every completed inbound request across `"http"`, `"mcp"` and `"admin"` listeners)
   - `tts_box_http_outbound_requests_total` (`counter`)
   - `tts_box_http_outbound_errors_total` (`counter`)
   - `tts_box_http_outbound_pool_reuses_total` (`counter`)
   - `tts_box_http_outbound_retries_total` (`counter`)
   - `tts_box_http_outbound_circuit_open_total` (`counter`)
   - `tts_box_http_outbound_circuits_open` (`gauge`)
   - `tts_box_mcp_calls_total` (`counter`)
   - `tts_box_schedule_ticks_total` (`counter`)
   - `tts_box_kv_ops_total` (`counter`)
   - `tts_box_kv_bytes` (`gauge`)
   - `tts_box_crypto_ops_total` (`counter`)
   - `tts_box_sse_streams_active` (`gauge`)
   - `tts_box_sse_events_total` (`counter`)
   - `tts_box_actors_live` (`gauge`)
   - `tts_box_actors_ended` (`gauge`)
   - `tts_box_box_restarts_total` (`counter`)
   - `tts_box_pending_workflows` (`gauge`)
   - `tts_box_wal_turns` (`gauge`)
   - `tts_box_wal_snapshots` (`gauge`)
   - `tts_box_wal_bytes` (`gauge`)
   - `tts_box_wal_compactions_total` (`counter`)
   - `tts_box_reloads_total` (`counter`)
   - `tts_box_reload_failures_total` (`counter`)
6. **Structured JSON operational logs (`--log-format=json` / `TTS_BOX_LOG_JSON=1`).** When JSON logging is enabled on `tts-box host`, `tts-box serve` or `tts-box mcp`, every operational log line written to standard error is a single JSON object containing at least `"ts"` (ISO-8601 string or epoch milliseconds), `"level"` (`"info"`, `"warn"` or `"error"`), and `"event"` (`"http_request"`, `"ip_denied"`, `"rate_limited"`, `"mcp_call"`, `"schedule_tick"`, `"circuit_open"`, `"circuit_closed"`, `"reload"`, `"reload_error"`, `"box_restart"`, `"wal_compact"`, `"drain"`, or `"shutdown"`), plus request fields (`"listener"`, `"method"`, `"path"`, `"status"`, `"durationMs"`, `"requestId"`) on completed inbound request, IP-denied and rate-limit events — strictly **never logging secret environment variable values, auth header tokens/signatures, private key bytes, or raw request bodies**.

### 7.4 Verified Code Mode (`tts-box codemode`, `listen[].mode: "codemode"`, MCP `execute_code`)

`tts-box codemode [--db=<file>] [--log-format=plain|json] <manifest>`, any `listen` entry with `"mode": "codemode"`, and the `execute_code` MCP tool (exposed automatically on `tts-box mcp` and `listen[].mode: "mcp"` whenever `manifest.codemode` is configured) execute untrusted strict TypeScript `export [async] function main(input[, caps])` scripts inside the unified `Host` loop with host-brokered capabilities:

1. **Synthesized `Caps` preamble and pre-execution `__label` taint gate.**
   - The host synthesizes a typed `Caps` interface preamble (plus optional `codemode.prelude`) exposing the granted `http`, `kv`, `crypto`, `ask` (boxes) and `peer` capabilities.
   - Every incoming script is type-checked in-process, compiled under section 2 of `contract.md`, and checked by pure-Rust heap-aware crossing-taint analysis against each sink's `allowLabels` and `codemode.replyLabels` (default empty: default-deny for all labeled values) **before instruction `0`**. Any taint violation fails immediately with `code: "taint"`, `fuelUsed: 0`, `peakBytes: 0`, `rolledBack: false`, and zero outbound capability calls.
   - Each ephemeral script compiles into an isolated per-execution symbol table dropped on completion so long-lived `Runtime` symbol tables stay bounded across arbitrary numbers of scripts.
2. **Transports and response schema.**
   - **Stdio (`tts-box codemode`)**: Reads NDJSON lines `{"id":<id>,"code":"<ts>","input"?:<json>,"fuel"?:<n>,"cap"?:<bytes>}` and replies with one deterministic JSON line:
     - Success: `{"id":<id>,"ok":true,"result":<json>,"fuelUsed":<n>,"peakBytes":<n>,"rolledBack":false}`.
     - Failure: `{"id":<id>,"ok":false,"error":"<msg>","code":"typecheck"|"refusal"|"taint"|"input"|"fuel"|"memory"|"depth"|"alloc"|"runtime"|"unsupported"|"timeout","fuelUsed":<n>,"peakBytes":<n>,"rolledBack":<bool>}`.
   - **HTTP (`listen[].mode: "codemode"`)**: Serves `POST <path>` (default `"/eval"`, requiring `Content-Type: application/json`, honoring listener `auth`, `tls`, `hsts`, `allowCidrs`, `trustedProxies`, `rateLimit`, `maxBodyBytes` and `limits.deadline`) accepting `{"code":"<ts>","input"?:<json>,"fuel"?:<n>,"cap"?:<bytes>}` and answering `HTTP/1.1 200 OK` (`Content-Type: application/json`) with the same outcome object (without `"id"`).
   - **MCP (`execute_code`)**: When `manifest.codemode` is present, `tools/list` includes tool `"execute_code"` (accepting `{"code": string, "input"?: unknown}` and embedding the synthesized `Caps` TypeScript interface in its description) and `tools/call` executes the same verified Code Mode pipeline.
3. **Host-edge secrets and transactional `Caps.kv` rollback.**
   - `http[].headers` secret environment variables and `crypto[].env` keys are injected strictly at the host edge and never visible to the script or logged to WAL.
   - All `caps.kv` writes (`put`, `putIfAbsent`, `cas`, `delete`) performed during a codemode execution stage in a per-execution read-your-own-writes overlay (honoring each store's `maxKeys`, `maxValueBytes`, `maxTotalBytes` and `ttlMs`). On clean return, the overlay commits atomically with the execution's audit turn (`rolledBack: false`). If the script throws, exceeds fuel/memory/depth/alloc/deadline, or returns an unencodable value, the entire KV overlay is discarded (`rolledBack: true`), leaving committed KV stores untouched. External `caps.http`, `caps.ask` and `caps.peer` calls remain non-transactional side effects.
4. **Hash-chained WAL audit trail and `wal verify`.**
   - Under `--db=<file>`, each completed or failed codemode execution appends a hash-chained `kind = "codemode"` turn to `wal_turns` recording the script's SHA-256 digest, outcome status, `fuelUsed`, `peakBytes` and `rolledBack` (never secret env values).
   - Startup recovery skips crash-redrive for ephemeral `kind = "codemode"` turns, and `tts-box wal verify` validates hash-chain integrity across them (`"chain": "verified"`) without requiring a matching static entry in `manifest.processes`.

## 8. Deterministic replay and WAL lifecycle (`tts-box replay` and `tts-box wal`)

### 8.1 `tts-box replay`

`tts-box replay <manifest> <db> [--process=<name>] [--to-seq=<n>]` reconstructs historical process state from a SQLite WAL database `<db>` created under `--db`.

1. Checks `<manifest>`'s programs and limits and opens `<db>` read-only (refusing with status 2 if `<manifest>` or `<db>` is invalid, if `--to-seq=<n>` is not a whole number, or if `--process=<name>` names a process with no committed state at or before the target sequence).
2. Initializes an in-process `tts-engine` runtime alone — starting **no** npm box and opening **no** outbound or `listen` network socket.
3. Selects target sequence `T` (`n` when `--to-seq=<n>` is given, or the highest committed `seq` in `<db>` otherwise). For each process to reconstruct (`<name>` when `--process=<name>` is given, or all processes with committed records at `seq <= T` in lexicographic name order), loads the latest snapshot of that process with `snap_seq <= T` (if any), spawns the process in the in-process engine, and replays its committed WAL input envelopes with `snap_seq < seq <= T` in `seq` order (applying `stop` when a turn committed `{ stop: … }`).
4. Queries `snapshot` on each selected live process and writes one JSON line per selected process on standard output:
   - Live JSON state: `{"process":"<name>","seq":<last_seq>,"state":<value>}`
   - Ended or stopped by `T`: `{"process":"<name>","seq":<last_seq>,"ended":"<reason>"}`
5. Releases the in-process engine and exits with status 0.

### 8.2 `tts-box wal status`, `tts-box wal compact`, `tts-box wal backup` and `tts-box wal verify`

- **`tts-box wal status <db>`**:
  - Refuses with status 2 if `<db>` does not exist, cannot be opened read-only, or is not a valid `tts-box` SQLite WAL database, or if extra arguments/flags are given.
  - Queries `<db>` without modifying it, prints one JSON line `{"turns":<n>,"snapshots":<m>,"pendingWorkflows":<p>,"latestSeq":<s>,"bytes":<b>}` on standard output (`turns` is the row count of `wal_turns`, `snapshots` is the row count of `wal_snapshots`, `pendingWorkflows` is the number of workflows with an open uncommitted tail step, `latestSeq` is the highest `seq` in `wal_turns` or `0` when empty, and `bytes` is the sum of on-disk byte sizes of `<db>` plus `<db>-wal` and `<db>-shm` when present), and exits with status 0.
- **`tts-box wal compact <manifest> <db> [--keep-snapshots=<n>]`**:
  - `--keep-snapshots=<n>` is optional (default `1`) and must be a whole number `>= 1`; invalid flags, `n < 1`, an invalid `<manifest>`, or a missing/corrupt/locked `<db>` refuse with status 2 without losing committed state.
  - Reconstructs current actor states from `<db>` under `<manifest>` in the in-process engine alone (starting **no** box and opening **no** network socket, just as `replay` does), and for every live idle actor whose state is JSON-snapshottable (`snapshot` succeeds without `bad_reply` and the actor has no open pending workflow step) and whose latest `seq` exceeds its latest stored `snap_seq`, saves a fresh snapshot at its latest `seq`.
  - Computes the safe retention watermark for online and offline compaction. A pending workflow pins only processes with active uncompleted frames on its stack, retaining the history needed to rebuild those frames unless an eligible suspended timer checkpoint represents them. A peer that already replied and left the stack can compact independently. For each process the writer deletes the covered prefix of `wal_turns` and superseded `wal_snapshots` with indexed per-process range deletes. It updates the corresponding `wal_meta['chain_anchor:<process>']` atomically with the deletion. Actors whose state holds a `Map` (so `snapshot` answers `bad_reply`) retain their turns. Online compaction runs `PRAGMA wal_checkpoint(TRUNCATE)`, falling back to `PRAGMA wal_checkpoint(RESTART)` if a reader prevents truncation.
  - Runs `PRAGMA wal_checkpoint(TRUNCATE)` followed by `VACUUM`, prints one JSON line `{"compactedTurns":<n>,"compactedSnapshots":<m>,"retainedTurns":<r>,"retainedSnapshots":<s>}` on standard output, and exits with status 0. Re-running `tts-box replay <manifest> <db>` or restarting `tts-box host/serve/mcp --db=<db> <manifest>` after compaction reconstructs the exact same live actor states and pending workflows as before compaction.
- **`tts-box wal backup <db> <dest>`**:
  - Cross-platform online atomic SQLite WAL backup (`VACUUM INTO`), safe while `tts-box host`, `tts-box serve` or `tts-box mcp` is actively running against `<db>`.
  - Refuses with status `2` (`tts-box: <reason>` on standard error, nothing on standard output) if `<db>` or `<dest>` is missing/empty, extra arguments or flags are given, `<db>` does not exist or is not a valid `tts-box` SQLite WAL database, `<dest>` already exists (as a file, folder or symbolic link, or resolves to `<db>`), or `<dest>`'s parent folder does not exist.
  - Produces a standalone, transactionally consistent SQLite database file at `<dest>` via `VACUUM INTO`, prints one JSON object `{"source":"<db>","dest":"<dest>","bytes":<n>,"turns":<t>,"snapshots":<s>}` on standard output (`bytes` is the byte size of `<dest>`, and `turns` and `snapshots` are the row counts of `wal_turns` and `wal_snapshots` in `<dest>`), and exits with status `0`. Running `tts-box replay <manifest> <dest>` or `tts-box wal status <dest>` against `<dest>` reproduces the exact committed state captured at backup time.
- **`tts-box wal verify <manifest> <db> [--json]`**:
  - Cross-platform (Linux and macOS) read-only WAL integrity, hash-chain, and deterministic replay verifier. Refuses with status `2` on invalid flags, missing `<manifest>` or `<db>`, invalid `<manifest>`, or if `<db>` does not exist or cannot be opened read-only as a SQLite file.
  - Runs SQLite `PRAGMA integrity_check` (must return `"ok"`), verifies required `wal_turns` / `wal_snapshots` schema and strictly increasing `seq` ordering with valid JSON payloads, verifies per-process SHA-256 hash chains (`prev_hash` -> `row_hash`), compaction anchors (`wal_snapshots.turn_hash` and `wal_meta['chain_anchor:<process>']`), and tail tips (`wal_meta['chain_head:<process>']`) — reporting `"chain": "verified"` for hash-chained DBs, `"legacy"` for pre-v26 unchained DBs, or `"broken"` on any tamper/deletion/reordering/truncation — and deterministically replays all recorded turns from start through the in-process engine (starting **no** boxes and opening **no** network sockets), checking zero unexpected replay faults (`error` / `invariant_violated`) and verifying that every stored snapshot in `wal_snapshots` matches the deterministically replayed actor state at that snapshot's `seq`. For a suspended timer checkpoint it reads the unwrapped `State` JSON for state comparison and restores the optional `cps_state_json` for continuations in the retained suffix. Verification does not wait for timers or contact external services.
  - For a process whose snapshot was migrated on recovery (section 8.3), the hash chain still covers every turn, and replay starts from the most recent migrated snapshot. Turns and snapshots of that process before the migrated snapshot are not replayed, since they were recorded under the earlier program. Turns after the migrated snapshot that were recorded before the migration are replayed to rebuild the state, as recovery replays them, and their recorded effects are not compared. Every later turn and snapshot is replayed and compared as above.
  - Under `--json`, writes one deterministic JSON object `{"ok":true|false,"integrity":"<status>","chain":"verified"|"legacy"|"broken","turns":<n>,"snapshots":<s>,"verifiedSnapshots":<v>,"errors":[...]}` on standard output (and human-readable summary without `--json`), exiting `0` when `"ok"` is `true` and `1` when any integrity, hash-chain, sequence, replay, or snapshot drift error is detected.

### 8.3 Hash-chained WAL, atomic snapshot migration, and Time Machine (`shadow`, `bisect`, `repro`, `studio`)

- **Hash-chained WAL and atomic snapshot migration on recovery:**
  - `wal_turns` stores `prev_hash` and `row_hash` (SHA-256 hex over an injective length-prefixed canonical encoding of `(prev_hash, seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json)`), chained per process from 64 `'0'` genesis digits and pinned atomically in `wal_meta['chain_head:<process>']`.
  - `wal_snapshots` stores `turn_hash` (the exact `row_hash` at `snap_seq`) and `schema_hash` (SHA-256 hex of the actor's canonical `State` shape). Online and offline compaction preserve `wal_meta['chain_anchor:<process>'] = "<snap_seq>:<turn_hash>"` when pruning prefix turns.
  - On startup recovery (`tts-box host`/`serve`/`mcp --db=<db>`), when a stored snapshot's `schema_hash` differs from the compiled actor's current `State` schema hash (or a legacy empty `schema_hash` fails current `State` restoration) and the actor exports `migrate(old: PrevState): State` (`contract.md` Engine Contract v23), the host spawns the actor with `"migrate": true`, snapshots the migrated state, and atomically updates `wal_snapshots` (`state_json`, `schema_hash`, `turn_hash`) and writes `wal_meta['migrated:<process>:<snap_seq>'] = "<old schema_hash>-><new schema_hash>@<last recorded seq>"` in SQLite before replaying post-snapshot turns or opening listeners. When schema drift occurs without `migrate` (or `migrate` fails), startup refuses with status `2`.
- **`tts-box shadow [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--fail-on-diff] [--json] <candidate-manifest> <db>`**:
  - Cross-platform (built into `tts-box`). Opens `<db>` strictly read-only, replays recorded WAL turns offline through `<candidate-manifest>` with zero boxes and zero network sockets (applying `migrate` on lagged snapshots and isolating mid-workflow async divergences), and reports behavioral diffs (reply/status/effect changes, new/fixed errors, invariant violations) and fuel/memory stats. Exits `0` cleanly, `1` when `--fail-on-diff` detects any behavioral diff or new error, and `2` on invalid usage or unreadable inputs.
- **`tts-box bisect [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--json] (<predicate>) <manifest> <db>`**:
  - Cross-platform (built into `tts-box`). Accepts one declarative predicate (`--invariant-fail`, `--effect=<kind>`, `--status=<op><code>`, or `--state-path=<dot.path><op><json-literal>`), binary-searches WAL history using snapshots as checkpoints, and reports the earliest culprit sequence, actor, pre/post state, envelope, and `tts-box repro --seq=<n>` command (`0` found, `1` not reproduced, `2` bad usage).
- **`tts-box repro --seq=<n> [--workflow] [--out=<file.test.ts>] <manifest> <db>`**:
  - Cross-platform (built into `tts-box`). Reconstructs the actor's exact pre-state at `seq - 1` offline and emits a deterministic strict-TS `test_repro_seq_<n>()` file runnable under `tts test` and `tts test --compare-node`. For a suspended async workflow, the test starts at the original trigger and supplies recorded capability answers in order. With `--workflow`, the reproducer includes participating actors and peer hops through the selected turn. Healthy turns assert recorded state and replies. Incidents assert healthy behavior so the test fails until the underlying bug is fixed.
- **`tts-box studio [--listen=<addr:port>] [--allow-remote] <manifest> <db>`**:
  - Cross-platform (built into `tts-box`). Opens `<db>` read-only, binds strictly to loopback (`127.0.0.1:4319` by default; refuses non-loopback unless `--allow-remote` is given), and serves an embedded air-gapped Time-Travel Debugger UI (`/`) and read-only/counterfactual JSON API (`/api/meta`, `/api/turns`, `/api/state`, `POST /api/fork`, `/api/repro`, `/api/workflow`). `GET /api/workflow?seq=<n>` or `GET /api/workflow?workflow_id=<id>` returns ordered causal steps across participating actors. The state endpoint exposes suspended async frames with their pending capability, saved state and locals.

## 9. A worked example

`asker.ts` asks the box `plain` to double a number, and answers its caller with the envelope it gets back.

```ts
type In =
  | { from: "caller"; msg: number }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };

type State = { asked: number };

export const start: State = { asked: 0 };

export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    const ask = { box: "plain", fn: "double", args: [msg.msg], tag: state.asked };
    return [{ asked: state.asked + 1 }, { ask }];
  }
  return [state, { reply: msg }];
}
```

With the manifest of section 5, the caller sends `{"id":7,"op":"send","to":"asker","msg":21}`. The lines that follow are:

| From | To | Line |
|---|---|---|
| host | engine (in-process) | `{"id":1,"op":"send","to":"asker","msg":{"from":"caller","msg":21}}` |
| engine (in-process) | host | `{"id":1,"reply":{"ask":{"box":"plain","fn":"double","args":[21],"tag":0}}}` |
| host | box | `{"id":1,"fn":"double","args":[21]}` |
| box | host | `{"id":1,"reply":42}` |
| host | engine (in-process) | `{"id":2,"op":"send","to":"asker","msg":{"from":"box","tag":0,"ok":42}}` |
| engine (in-process) | host | `{"id":2,"reply":{"reply":{"from":"box","tag":0,"ok":42}}}` |
| host | caller | `{"id":7,"reply":{"from":"box","tag":0,"ok":42}}` |

The `id` values between the host, the in-process engine and the box are the host's own.
