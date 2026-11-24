# Empirical Evaluation of `aube` vs Native `tts-box audit` + Locked `npm` (Box Contract v11)

## Context & Tested Environment

Slice 9 (`v0.9.0`, Box Contract v11 §3.6) requires supply-chain advisory auditing (`MAL-*`, `GHSA-*`, `CVE-*`) and lockfile verification without adding external runtime dependencies or weakening the Box Contract §2–§3 sandbox. We empirically evaluated `/home/exedev/.local/share/mise/installs/aube/latest/aube` (`aube 1.37.0 linux-x64 (2026-07-31)`) inside `tts-box run --install` on Linux x86-64 (Landlock ABI v6 + seccomp BPF).

## Empirical Observations

### 1. Landlock & Environment Compatibility (`tts-box run --install`)

Running `aube install --ignore-scripts` under the exact Box Contract §3.2 install lock:

```sh
tts-box run <ppid> <staging>/box --install --write=<staging> \
  --read=/etc/resolv.conf --read=/etc/hosts --read=/etc/nsswitch.conf \
  --env=HOME -- /home/exedev/.local/share/mise/installs/aube/latest/aube install --ignore-scripts
```

fails immediately with exit status `1`:

```text
  × failed to acquire project lock: Permission denied (os error 13)
  │ File: /tmp/fslock
```

- **Cause 1 (`/tmp/fslock`)**: Box Contract §2.4 denies all access to `/tmp` unless explicitly granted, and §3.2 passes only `--env=HOME` (stripping `TMPDIR`). `aube` defaults its global lock directory to `/tmp/fslock`.
- **Cause 2 (System TLS Root Store)**: `strace` shows `aube` opens `/etc/ssl/certs/ca-certificates.crt` (`O_RDONLY|O_CLOEXEC`) for `reqwest`/`rustls` registry TLS verification. Box Contract §2.4 exposes `/etc/ssl/openssl.cnf` (sufficient for official Node 24, which compiles Mozilla roots into the binary), not `/etc/ssl/certs`.

### 2. Seccomp-BPF Syscall Compatibility (`flock`)

Re-running with `TMPDIR=<staging>/tmp`, `--env=TMPDIR`, and `--read=/etc/ssl` advances past Landlock path checks and fails at `flock`:

```text
  × failed to acquire project lock: Function not implemented (os error 38)
  │ flock try_lock
```

- `strace` confirms `aube` acquires an advisory lock via `flock(fd, LOCK_EX | LOCK_NB)`.
- Box Contract §2.5 permits `fcntl` (`F_DUPFD*`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`, `F_GETPIPE_SZ`), not `flock`, returning `ENOSYS` (`os error 38`).

### 3. Lockfile Schema & Store Layout (`aube-lock.yaml` vs `package-lock.json` v3)

Outside the sandbox, `aube install` generates YAML `aube-lock.yaml` (`lockfileVersion: '9.0'`, pnpm v9 format):

```yaml
lockfileVersion: '9.0'
packages:
  is-number@7.0.0:
    resolution: {integrity: sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==}
```

- **Missing pinned tarball URLs**: Default registry entries omit explicit `resolved` URLs, whereas Box Contract §3.1 requires JSON `package-lock.json` (`lockfileVersion: 3`) where every non-root package carries both `sha512-` `integrity` and an explicit `https://registry.npmjs.org/...tgz` or local `file:<name>.tgz` `resolved` URL.
- **Symlinked store vs self-contained box folder**: `aube`'s content-addressed store links packages from `$HOME` into `node_modules`, whereas Box Contract §3.3 moves `<staging>/box` to `<folder>` and deletes `<staging>`, requiring flat self-contained files inside `<folder>` with `--no-bin-links`.

### 4. Advisory Source (`aube audit` vs OSV `querybatch`)

- `aube audit --json` requires `aube-lock.yaml` (`× no lockfile found — run aube install before aube audit`) and queries the npm bulk advisory endpoint (`/-/npm/v1/security/advisories/bulk`), reporting GHSA severity counts.
- `tts-box audit <source>` queries the open OSV batch endpoint (`https://api.osv.dev/v1/querybatch`) directly over `tts-box`'s existing `rustls` HTTP client, covering OSV `MAL-*` malicious-package advisories (such as Shai-Hulud maintainer-compromise tarballs) alongside `GHSA-*` and `CVE-*`, while supporting air-gapped `--offline` structural validation, deterministic `--osv-file=<path>` fixtures, and custom `--osv-url=<url>` mirrors.

## Architectural Decision

1. **Keep native `tts-box audit` + locked `npm` (shipped with Node 24) as the zero-dependency default.** It enforces Box Contract §3.1 (`package-lock.json` v3, `sha512-` integrity, URL-pinned tarballs, 7-day `--before` release-age cooldown in `tts-box add`, `--ignore-scripts --no-bin-links --allow-git=none --allow-remote=none`) under the unchanged §2.4/§2.5 Landlock + seccomp lock with zero extra host binaries or Cargo dependencies.
2. **Preserve clean interoperability.** Operators who author workspaces with `aube` outside `tts-box` can still export or maintain standard `package-lock.json` v3 sources for `tts-box install` and `tts-box audit`, without coupling `tts-box` to `aube`'s `flock`, `/tmp/fslock`, `/etc/ssl/certs`, or `aube-lock.yaml` v9 format.
