# trusted-ts

`trusted-ts` runs untrusted or AI-authored TypeScript as lightweight, preemptible, verifiable processes on one OS thread (`tts`), paired with zero-trust capability boxes and a durable actor host (`tts-box`).

A runaway, buggy, or compromised process or npm dependency cannot starve its neighbours, read ungranted files or secrets, violate declared state invariants, leak tainted data across capability boundaries, or escape its declared bounds.

## Why

Modern TypeScript software increasingly combines machine-generated application logic with deep npm dependency trees exposed to supply-chain attacks. Conventional JS runtimes give every module ambient authority over memory, CPU, filesystem, environment variables, and network sockets.

`trusted-ts` splits execution across a strict capability boundary in a 4-crate Cargo workspace (`tts-kernel` → `tts-engine` → `tts-prove` → `tts`):

1. **`tts` (Strict TypeScript Engine, Parallel Unit Test Runner & Verifier — Engine Contract v20, `v0.24.0`)**: Compiles a deterministic, prototype-free subset of standard TypeScript (`Caps.kv` and `Caps.crypto` typed capability operations with `from: "kv"` / `from: "crypto"` answer envelopes, `encodeURIComponent(s)` / `decodeURIComponent(s)`, `btoa(s)` / `atob(s)`, compile-time-validated linear-time ReDoS-proof `RegExp` literals `/pattern/flags` + folded `const RE = /.../flags` with `i`/`g`/`m`/`s`, up to 9 captures, `.test()`, `.match()`, `.replace()`, `.split()`, `Set<string>` with `new Set(iterable?)`, `add`/`has`/`delete`/`clear`/`size`, and `for … of` / `[...]` spread over `s`/`s.values()`/`s.keys()`/`s.entries()`, labelled `<label>: while | do … while | for | for … of` loops with `break <label>;` and `continue <label>;` across synchronous functions, `switch`, intervening `try`/`finally` blocks, and `await caps.<op>(…)` inside `export async function handle`, `a.splice(start, deleteCount?, item?)` & ES2023 immutable `a.toSpliced(start, deleteCount?, item?)`, `s.isWellFormed()` & `s.toWellFormed()`, `Math.fround(x)`, `Number.MAX_VALUE` & `Number.MIN_VALUE`, `do … while` loops across synchronous functions and `await caps.<op>(…)` inside `export async function handle`, hexadecimal `0x`, binary `0b`, octal `0o`, and `_`-separated numeric literals, compile-time `Math.*` & `Number.*` constants, `Object.is(a, b)`, `s.codePointAt(index)` & `String.fromCodePoint(codePoint)`, `Math.clz32(x)`, `try`/`catch`/`finally` across `await caps.<op>(…)` inside `export async function handle`, `a.fill(value, start?, end?)`, `Object.assign(target, source)`, `Math.pow(a, b)` & `Math.imul(a, b)`, `interface Name extends Parent1, Parent2, …` structural inheritance across local & imported modules, object and array rest destructuring `{ a, ...rest }` / `[head, ...tail]`, `m.clear()` plus `for … of` and `[...]` spread over `m.keys()`/`m.values()`/`m.entries()`, ES2023 immutable `a.with(index, value)`, `Math.sqrt` / `Math.sign`, default parameter & destructuring default values, `**` / `**=` and 32-bit bitwise/shift operators `~`, `&`, `|`, `^`, `<<`, `>>`, `>>>` + compound assignments, stable 0-arg and 1-arg inline-comparator `toSorted(cmp?)` and `sort(cmp?)`, `reverse`/`shift`/`unshift`/`reduceRight`, compile-time-folded top-level & imported primitive `const`s, short-circuiting `??=`/`||=`/`&&=`, zero-cost structured `try`/`catch`/`finally` + `throw` + `unknown`, zero-opcode `export async function handle(state, msg, caps)` CPS workflow lowering, inline array `.map`/`.filter`/`.reduce`/`.find`/`.findIndex`/`.some`/`.every`/`.forEach`/`.flatMap`/`.findLast`/`.findLastIndex` callbacks, local `.ts` module bundling, `interface` and `type` aliases, `Map<string, V>`, C-style `for` and `for … of`, `switch`, optional chaining `?.`, array/object spread `...`, `in`, `typeof`, `Array.isArray`, `Object.hasOwn`, `String.fromCharCode`, `JSON.parse`, `JSON.stringify`, `Object.keys`/`Object.values`/`Object.entries`/`Object.fromEntries`, string/array `.at`, array `.flat`/`.toReversed`, string `.charAt`/`.substring`, destructuring, templates, `??`, `?:`, and pure stdlib built-ins) to a `41`-opcode bytecode VM (within the 45-opcode verification ceiling) with zero runtime I/O or syscalls. Thousands of isolated processes share one OS thread (`8.44 KiB` total `VmRSS` / `4.78 KiB` marginal `VmRSS` per live actor at 1,000 actors), each inside its own buddy-allocated virtual-memory region with instruction-fuel preemption, uncatchable resource/unsupported sandbox faults, runtime message-type validation, transactional `export function invariant(state)` rollback (at `spawn`, every `await` suspension, and terminal return), machine-readable diagnostics (`tts check --json`), parallel isolated-region unit testing with Node 24 differential parity (`tts test --jobs=<n> --compare-node`), first-class adversarial fuzzing (`tts sim`), and push-button Z3 formal verification over persistent incremental `Z3Session` workers (`--jobs=<n>`, `1..=64`) with symbolic exception unwinding, Floyd-Hoare `/** @invariant ... */` inductive loop proofs, CPS frame isolation (proved in Lean 4 `unwindFrames`, `hoare_loop_sound`, and `cps_frame_isolation_sound`), stdlib modeling, interprocedural crossing taint checking (including `encodeURIComponent`/`decodeURIComponent`/`btoa`/`atob`/`s.match(re)`/`s.replace(re, repl)`/`s.split(re)`, `do … while`, labelled loops & `throw`/`catch` across `await`, defaults, rest destructuring, `Map`/`Set` spread/iteration, `a.with`, `a.fill`, `a.splice`/`a.toSpliced`, `Object.assign`, `String.fromCodePoint`, `s.toWellFormed`, bitwise/shift, and comparator sorts), content-addressed `VERIFIED`-only proof caching (`--cache` / `TTS_PROVE_CACHE`, `tts-prove-cache-v10`), deterministic `--json` summaries, **SARIF 2.1.0** output (`--sarif=<file>`), and portable `--cert` proof certificates (`tts prove`).
2. **`tts-box` (Cross-Platform Scaffolder, Doctor, Supply-Chain Auditor, Durable HTTPS/mTLS/HSTS/Routes/Proxies/CIDR/Schedule/KV/Crypto/CORS/MCP/Binary-HTTP Host & Linux Multi-Dep Web-Framework npm Boxes — Box Contract v23, `v0.24.0`)**: Scaffolds verified 4-file strict projects (`tts-box init <dir> [--template=basic|webhook|mcp]` generating `actor.ts`, `actor.test.ts`, `manifest.json`, and `README.md`), runs host/toolchain and manifest preflight diagnostics (`tts-box doctor [--json] [<manifest>]`, including `kv[]` and `crypto[]` secret env validation without printing secret values), audits lockfiles (`tts-box audit` against OSV `MAL-*`/`GHSA-*`/`CVE-*` advisories, `--osv-file`, or `--offline`, including multi-dep `package.json` + `<source>/app/**` source trees), and runs strict-actor-only (`boxes: []`) `tts-box serve` (including headless `listen: []` scheduled workers), `tts-box host`, `tts-box mcp`, `tts-box wal status`/`compact`/`backup`/`verify`, and `tts-box replay` natively on **both Linux and macOS** without requiring `node` on `PATH`. Host-brokered durable KV (`kv[]` manifest stores backed by SQLite `wal_kv` with `maxKeys`/`maxValueBytes`/`maxTotalBytes` quotas and in-memory fallback) and edge-isolated crypto (`crypto[]` manifest HMAC-SHA256 grants with `env`/`prevEnv` constant-time rotation, pure `sha256`/`ctEqual`, and zero secret visibility in `tts run` or boxes) are exposed alongside 26-family Prometheus `/metrics` (`tts_box_kv_ops_total`, `tts_box_kv_bytes`, `tts_box_crypto_ops_total`). On **Linux**, `tts-box` also resolves (`tts-box add <source> <spec1> [<spec2> ...] [--before=...] [--adapter=...]` with a 7-day release-age cooldown, supporting exact-1 dep without `adapter.mjs` or `1..=64` deps + optional `<source>/app/**` `.ts`/`.mts`/`.js`/`.mjs`/`.json` trees with `adapter.mjs` for full web frameworks like **Hono** and **Express**), installs (`tts-box install`, copying verified `app/**` and binding `package-lock.json` + `adapter.mjs` + sorted `app/**` hashes into canonical `.stamp`), and runs (`tts-box run`) unmodified npm packages inside locked sandboxes enforced by Landlock v6+ filesystem/TCP-port/IPC scopes, a 64-bit `x86_64`/`aarch64` seccomp-BPF allow-list, descriptor limits, `OOMScoreAdj=1000`, and per-box `systemd` cgroup v2 groups (`MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `CPUWeight`) — refusing any box command or non-empty `boxes` manifest off Linux with `exit 2` rather than ever running an unsandboxed box. `tts-box serve`, `tts-box host`, and `tts-box mcp` mediate strict actor topologies: on-demand actor `pools` (`<pool>:<key>`), bounded multi-hop `peer` calls, bounded-backoff box supervision, manifest-declared single-flight recurring `schedule[]` interval triggers (`{"from":"schedule","name","tick"}`, `50..=86,400,000` ms, `wal_meta` monotonic tick continuity across restarts/compactions, and `"schedule_tick"` JSON logs), persistent HTTP/1.1 `keep-alive` and native `rustls` TLS 1.2/1.3 + mutual TLS `listen` (`listen[].tls` / `listen[].tls.clientCa` with `O_NOFOLLOW` non-symlink + `mode & 0o004 == 0` key checks, optional TLS-only `listen[].hsts` `Strict-Transport-Security` headers, optional spoof-proof `listen[].trustedProxies` `1..=64` IPv4/IPv6 CIDR reverse-proxy chains resolving effective client IPs right-to-left from `X-Forwarded-For` only when the accepted TCP peer matches `trustedProxies`, optional header-stage `listen[].allowCidrs` `1..=64` IPv4/IPv6 CIDR client-IP allowlists returning `403` `ip_denied` + `tts_box_http_ip_denied_total` immediately upon HTTP header completion before body decoding/`maxBodyBytes`/CORS/auth/rateLimit, and zero-downtime fail-closed `SIGHUP` live reload of inbound/outbound TLS PEMs **and** `listen[].allowCidrs` & `listen[].trustedProxies` + outbound pool flush with dispatch-time `tls_gen` pool guards across `mode: "http"` with `listen[].routes` longest path-segment prefix dispatch + per-route `"auth": null | <AuthObj>` & `"rateLimit": null | <RateLimitObj>` overrides + optional top-level `to` fallback + listener-level `401` before host-edge `404` `not_found`, `Transfer-Encoding: chunked`, `parse: "text" | "json" | "base64"` binary uploads + actor `bodyBase64` binary responses + preserved multi-value headers such as repeated `Set-Cookie`, and host-edge `listen[].cors` preflight `OPTIONS` & `Access-Control-Allow-Origin` headers, `mode: "mcp"` serving **Streamable HTTP MCP `2025-03-26`** with `Mcp-Session-Id` and HTTP/HTTPS loopback `Origin` guards, and read-only `mode: "admin"` serving `/healthz`, `/readyz`, and 23-family Prometheus `/metrics` including `tts_box_schedule_ticks_total` and the 11-bucket `tts_box_http_request_duration_seconds` histogram), per-listener `listen[].maxBodyBytes` (`413 Payload Too Large` before body parsing or actor dispatch), shared and bounded per-IP token-bucket `listen[].rateLimit` (`key: "global" | "ip"`, `maxKeys: 16..=65536` with oldest-idle eviction, `429 Too Many Requests` + `Retry-After` + `tts_box_http_rate_limited_total` before actor dispatch), end-to-end `X-Request-Id` and W3C `traceparent` correlation across responses, outbound `{ http: … }` calls, and `--log-format=plain|json` (`TTS_BOX_LOG_JSON=1`) secret-redacted operational logs, constant-time host-edge `bearer` and `hmac-sha256` request authentication with optional dual-secret `prevEnv` rotation (`stripHeader: true`), host-brokered outbound HTTP/HTTPS with optional `http[].tls` custom-CA and mutual-TLS client certificates, per-origin `http[].keepAlive` HTTP/1.1 connection pooling (`tts_box_http_outbound_pool_reuses_total`), bounded idempotent `http[].retry` exponential-backoff retries (`tts_box_http_outbound_retries_total`), per-origin `http[].circuitBreaker` Closed/Open/Half-Open fast-fail protection (`circuit_open` with zero network I/O, `tts_box_http_outbound_circuit_open_total`, `tts_box_http_outbound_circuits_open`), per-origin `http[].timeoutMs` overrides, edge-injected secret headers, and post-DNS SSRF/IMDS blocking, deterministic host `timer` wakeups, SQLite WAL durability (`--db`, `tts_box_wal_bytes`), online non-blocking WAL auto-compaction (`limits.compactEvery` via `PRAGMA wal_checkpoint(PASSIVE)`, `tts_box_wal_compactions_total`, `"wal_compact"` JSON log event), online atomic WAL backups (`tts-box wal backup <db> <dest>` via `VACUUM INTO`), read-only WAL integrity + deterministic snapshot verification (`tts-box wal verify <manifest> <db> [--json]`), offline WAL inspection & compaction (`tts-box wal status`, `tts-box wal compact`), and deterministic time-travel state reconstruction (`tts-box replay`).

## Guarantees

- **CPU fairness**: Preemptive fuel accounting yields long-running loops and deep state copies without starving neighbouring processes (`0.049 ms` p50 / `0.159 ms` p99 honest-turn latency beside dual infinite-loop and allocation-churn neighbours).
- **Bounded memory & audited `unsafe`**: Each strict process runs inside a buddy-allocated region capped by `--cap` and `--alloc`; each npm box runs alone in its own cgroup v2 memory/pids/cpu group (or `RLIMIT_AS` bound) and open-descriptor cap; `memory`, `stack`, `unsupported`, and fuel preemption bypass all `try`/`catch`/`finally` handlers. Workspace lints enforce `100%` documented `unsafe` blocks (`unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`), backed by Verus (`143` verified), Lean 4 (`0 sorryAx`, including `NanBox` `Tag::Set` isolation, `unwindFrames` stack safety, and Theorem 5 `cps_frame_isolation_sound`), Kani (`18/18` kernel harnesses), and `@tsmodel` (`6/6` protocol specs).
- **Typed crossings**: Incoming caller messages, `listen` requests, `schedule` ticks, `peer` calls, `http` responses, `timer` wakeups, and box envelopes are validated against `handle`'s declared `msg` type (and synthesized `Caps` answer envelopes) before user code executes; misfits return `bad_message` (or `bad_answer`) while leaving process state untouched.
- **Transactional invariants & parallel cached formal proofs**: `export function invariant(state)` rolls back violating turns across synchronous and `async` workflow steps (including `do … while`, labelled `break`/`continue`, and `try`/`catch`/`finally` across `await`) without losing committed state; `tts sim` fuzzes types, fuel slices, `schedule[]` ticks, and capability faults; `tts prove [--jobs=<n>] [--sarif=<file>]` discharges `init_invariant`, Floyd-Hoare `loop_invariant` (`/** @invariant ... */` + automatic bounded counters across `while`, `do … while`, `for`, `for … of`, and labelled loops, proved sound in Lean 4 `hoare_loop_sound`), `handle_no_panic` (with symbolic exception unwinding over static `Function.handlers[]` tables while keeping `End::Unsupported` strictly uncatchable), and `inductive_invariant` over isolated incremental Z3 sessions, checks phantom `__label` crossing taint flows (including `do … while`, labelled loops & `throw`/`catch` across `await`, defaults, rest destructuring, `Map`/`Set` spread/iteration, `a.with`, `a.fill`, `a.splice`/`a.toSpliced`, `Object.assign`, `String.fromCodePoint`, `s.toWellFormed`, bitwise/shift, and comparator sorts), caches **only `VERIFIED`** results by `SHA-256` (`--cache`, `tts-prove-cache-v9`), and emits byte-identical `--json` verdicts, SARIF 2.1.0 logs (`--sarif`), and Markdown Proof & Capability Certificates (`--cert`).
- **Zero ambient authority, inbound/outbound TLS & mTLS key hygiene, `listen[].routes` per-route `auth` & `rateLimit` overrides, fail-closed `SIGHUP` TLS + CIDR reload, single-flight `schedule[]`, spoof-proof `listen[].trustedProxies`, `listen[].allowCidrs`, `listen[].hsts`, `http[].keepAlive`, idempotent `http[].retry`, `http[].circuitBreaker`, edge `cors`, `maxBodyBytes`, shared/per-IP `rateLimit` & dual-secret auth**: Strict code has no `eval`, globals, clocks, prototype mutation, or I/O. Boxed npm packages have install scripts disabled (`--ignore-scripts`), URL-pinned lockfiles (`tts-box audit`), workspace/HOME/`.git`/`listen[].tls`/`http[].tls` write guards, and zero network/file/env access unless explicitly granted. Inbound `listen[].tls` / `clientCa` and outbound `http[].tls` refuse symlinks and world-readable keys (`mode & 0o004 != 0`), verify peer X.509 certificates during the TLS handshake, emit `Strict-Transport-Security` when TLS-only `listen[].hsts` is enabled, stage both TLS PEMs and manifest `listen[].allowCidrs` & `listen[].trustedProxies` policies on `SIGHUP` (flushing idle `http[].keepAlive` pooled sockets on successful reload), and fail closed atomically across all listeners and outbound origins on `SIGHUP` reload errors; `http[].retry` retries strictly idempotent methods (`GET`/`HEAD`/`PUT`/`DELETE`, never `POST`/`PATCH`) within the effective call deadline, and `http[].circuitBreaker` fast-fails unhealthy origins (`circuit_open`) with zero network I/O and bounded half-open recovery probes; optional `listen[].trustedProxies` resolves client IPs right-to-left from `X-Forwarded-For` only when the `::ffff:a.b.c.d`-normalized TCP socket peer IP matches `trustedProxies` (failing closed to socket peer IP on malformed rightmost hops and ignoring `X-Forwarded-For` completely otherwise); header-stage `listen[].allowCidrs` checks the resolved client IP before body decoding/`maxBodyBytes`, `cors`, `auth`, `rateLimit`, and `routes` (`403` `ip_denied`), `listen[].routes` dispatches `"http"` requests via longest path-segment prefix matching with optional per-route `"auth": null | <AuthObj>` and `"rateLimit": null | <RateLimitObj>` overrides (enforcing listener-level `401` before `404` `not_found` on unmatched paths without top-level `to` when listener `auth` is set), and `listen[].cors` handles preflight `OPTIONS` (`204`/`403`) before `auth` and `rateLimit` without touching actors; per-listener `listen[].maxBodyBytes` (`413`) and listener/route shared or bounded per-IP `rateLimit` (`key: "global" | "ip"`, `maxKeys` oldest-idle eviction, `429`) shed oversized or excess requests before actor dispatch; inbound listener and route `bearer`/`hmac-sha256` secrets (`env` and optional `prevEnv` evaluated in constant time without short-circuiting and scrubbed from `tts run`) and outbound `http` secret headers stay at the host edge and never enter `tts`, boxes, `--log-format=json` logs, or the SQLite WAL.
- **Write-before-effect durability, WAL-durable `schedule[]` tick continuity, online auto-compaction, online backup, `wal verify` & offline compaction**: With `--db=<file>`, committed turns and `wal_meta` `schedule:<name>` tick watermarks are written atomically to SQLite WAL (`synchronous = FULL`) before outbound effects leave the host, preventing duplicate already-answered `box`/`http` calls and preserving strictly monotonic `schedule[]` ticks across `SIGKILL` crashes, non-blocking online `limits.compactEvery` WAL auto-compaction (`PRAGMA wal_checkpoint(PASSIVE)`), live online `tts-box wal backup`, read-only `tts-box wal verify` (`PRAGMA integrity_check` + deterministic snapshot replay), `tts-box wal status`, safe offline `tts-box wal compact`, and `tts-box replay`.

## Quickstart

Platform support & requirements:
- **`tts`** (`run`, `check [--json]`, `test [--jobs]`, `sim`, `prove [--sarif]`, `--help`/`-h`, `--version`) builds and runs on **Linux and macOS** (`x86_64` and `aarch64`), with Node `24.20.0`, the pinned Rust toolchain (`rust-toolchain.toml`), and Z3 (`z3` on `PATH` or `TTS_Z3`) for `tts prove`.
- **`tts-box` cross-platform (`init`, `doctor`, `audit`, `replay`, `wal status`/`compact`/`backup`/`verify`, `--help`/`-h`, `--version`, and strict-actor-only `boxes: []` `host`, `serve` [including headless `listen: []` scheduled workers], `mcp` with `--db` + optional `limits.compactEvery`, `schedule[]`, `listen[].routes` with per-route `auth` & `rateLimit` overrides, `listen[].trustedProxies`, `listen[].tls` / `clientCa` mTLS, `listen[].hsts`, `listen[].allowCidrs` + fail-closed `SIGHUP` CIDR reload, `listen[].auth.prevEnv`, `listen[].cors`, shared/per-IP `listen[].rateLimit`, `listen[].maxBodyBytes`, `http[].tls` mTLS/CA, `http[].keepAlive`, `http[].retry`, `http[].circuitBreaker`, `http[].timeoutMs`, `X-Request-Id`, W3C `traceparent`, and `--log-format=json`)**: builds and runs on **Linux and macOS** (`x86_64` and `aarch64`) without requiring `node` on `PATH` for strict-only manifests.
- **`tts-box` sandboxed npm boxes (`run`, `add`, `install`, `status`, and manifests with non-empty `boxes`)**: requires **Linux** (`x86_64` or `aarch64`) with Landlock v6+, 64-bit `seccomp-BPF`, Node `24.20.0`, and user `systemd` with memory cgroup v2 delegation (`systemd-run --user`); refuses cleanly with `exit 2` off Linux.

```sh
npm ci
cargo build --release --locked

# Inspect CLI subcommands, preflight doctor checks, and Linux Landlock ABI status
target/release/tts --help
target/release/tts-box --help
target/release/tts-box doctor
target/release/tts-box status

# Scaffold a new verified 4-file project (`basic`, `webhook`, or `mcp`), test in parallel, fuzz, and prove it with caching + SARIF
target/release/tts-box init /tmp/my-service --template=webhook
target/release/tts check --json /tmp/my-service/actor.ts /tmp/my-service/actor.test.ts
target/release/tts test --jobs=2 --compare-node /tmp/my-service/actor.test.ts
target/release/tts sim --seeds=1..20 /tmp/my-service/manifest.json
target/release/tts prove --jobs=2 --json --sarif=/tmp/my-service.sarif --cache=/tmp/my-prove-cache --cert=/tmp/my-service-cert.md /tmp/my-service/manifest.json

# Type-check and validate the reference corpus
target/release/tts check corpus/*.ts

# Run adversarial simulation and Z3 formal verification + certificate generation
target/release/tts sim --seeds=1..200 corpus/verified_escrow.ts
target/release/tts prove --cert=/tmp/escrow-cert.md corpus/verified_escrow.ts

# Run smoke test and reference differential suite against Node 24
node contract/smoke/run.mjs "target/release/tts run"
node contract/compare.mjs corpus "target/release/tts run"
```

## Measured `v0.24.0` Highlights

Full reproducible methodology and commands are published in [docs/benchmarks-v0.24.0.md](docs/benchmarks-v0.24.0.md) (with Slice 23 architecture slimming & Kani `18/18` in [docs/benchmarks-v0.23.0.md](docs/benchmarks-v0.23.0.md), Slice 22 `RegExp` ReDoS immunity & Hono/Express bridges in [docs/benchmarks-v0.22.0.md](docs/benchmarks-v0.22.0.md), Box Contract v21 `schedule[]` & per-route overrides in [docs/benchmarks-v0.21.0.md](docs/benchmarks-v0.21.0.md), Engine Contract v18 & Box Contract v20 `routes`/`trustedProxies` in [docs/benchmarks-v0.20.0.md](docs/benchmarks-v0.20.0.md), differential VM fuzzing, `SIGKILL` WAL soak & 3 reference services in [docs/benchmarks-v0.19.0.md](docs/benchmarks-v0.19.0.md), `circuitBreaker` & Engine v17 micro-benchmarks in [docs/benchmarks-v0.18.0.md](docs/benchmarks-v0.18.0.md), `http[].retry` & `compactEvery` in [docs/benchmarks-v0.17.0.md](docs/benchmarks-v0.17.0.md), `http[].keepAlive` & `prevEnv` in [docs/benchmarks-v0.16.0.md](docs/benchmarks-v0.16.0.md), edge `cors` & `tts test --jobs` in [docs/benchmarks-v0.15.0.md](docs/benchmarks-v0.15.0.md), inbound mTLS, edge `rateLimit` & `wal verify` in [docs/benchmarks-v0.14.0.md](docs/benchmarks-v0.14.0.md), `try`/`catch` & `prove --jobs` in [docs/benchmarks-v0.13.0.md](docs/benchmarks-v0.13.0.md), TLS/`SIGHUP`/WAL backup in [docs/benchmarks-v0.12.0.md](docs/benchmarks-v0.12.0.md), and 1,000-actor RSS & preemption baselines in [docs/benchmarks-v0.10.0.md](docs/benchmarks-v0.10.0.md)):

| Workload (`--release --locked`, Linux `6.12` `x86_64`) | Measured Result |
| :--- | :--- |
| **Box Contract v23 Host-Brokered `Caps.kv` (In-Memory & Durable SQLite `wal_kv`)** | In-memory (`256 B`): **`0.294 ms` p50 (`2,761.0 req/s`)** `put` · **`0.353 ms` p50** `get` · **`0.304 ms` p50** `list` (20 keys) · Durable `--db` (`synchronous=FULL`, `SIGKILL`-safe): **`8.262 ms` p50** `put` · **`3.131 ms` p50** `get` · **`2.169 ms` p50** `list` |
| **Box Contract v23 Edge-Isolated `Caps.crypto` (`tts_kernel::crypto`, scrubbed secrets)** | **`0.322 ms` p50 (`1,295.7 req/s`)** `sha256` · **`0.299 ms` p50 (`1,315.6 req/s`)** `hmacSign` · **`0.275 ms` p50 (`1,634.6 req/s`)** constant-time dual-secret (`env` + `prevEnv`) `hmacVerify` |
| **Engine Contract v19–v20 ReDoS Immunity (`/^(a+)+$/`)** (`tts run` Thompson NFA / PikeVM vs Node V8) | **`0.098 ms`** (`26` `'a'`s) vs **`2,955.3 ms`** Node V8 (**`30,194×` faster**) · **`0.157 ms`** (`28` `'a'`s) vs **`11,911.4 ms`** Node V8 (**`75,945×` faster**) · **`0.093 ms`** on `100` `'a'`s + `'!'` |
| **Box Contract v22–v23 Sandboxed Web Frameworks (`tts-box serve`, Landlock + seccomp, `0` sockets)** | **Hono Fetch bridge**: **`0.395 ms` p50 (`1,465.0 req/s`)** · **Express Stream bridge**: **`0.302 ms` p50 (`2,429.6 req/s`)** · boxed Node app persists sessions via `caps.kv` gatekeeper with zero box filesystem or secret grants |
| **Workspace Coverage, Structural Lint, Formal Proofs & `cargo atlas` Budget** | **`91.91%` line coverage** (`91.53%` functions, `89.26%` regions; `--fail-under-lines 90` CI gate) · `deslop-please`: **`ok`** · Verus **`143`** · Lean 4 **`0 sorryAx`** · Kani **`18/18`** · `@tsmodel` **`6/6`** · Slice 24 conformance **`45/45`** · **`48,690 / 50,500` core token-lines** (**`1,810` headroom**, all 4 crates under cap) |

### Running the three cross-platform (`boxes: []`) production reference services (`examples/payments-webhook`, `examples/tenant-mcp-hub`, `examples/edge-tls-gateway`)

```sh
# Check (--json), run parallel unit tests with Node 24 parity, simulate, and formally prove all 3 services
target/release/tts check --json \
  examples/payments-webhook/actor.ts examples/payments-webhook/actor.test.ts \
  examples/tenant-mcp-hub/router.ts examples/tenant-mcp-hub/tenant.ts examples/tenant-mcp-hub/hub.test.ts \
  examples/edge-tls-gateway/gateway.ts examples/edge-tls-gateway/gateway.test.ts
target/release/tts test --jobs=4 --compare-node \
  examples/payments-webhook/actor.test.ts \
  examples/tenant-mcp-hub/hub.test.ts \
  examples/edge-tls-gateway/gateway.test.ts
target/release/tts prove --jobs=2 --sarif=/tmp/payments.sarif --cert=/tmp/payments-cert.md examples/payments-webhook/manifest.json
target/release/tts prove --jobs=2 --sarif=/tmp/mcp-hub.sarif  --cert=/tmp/mcp-hub-cert.md  examples/tenant-mcp-hub/manifest.json
target/release/tts prove --jobs=2 --sarif=/tmp/gateway.sarif  --cert=/tmp/gateway-cert.md  examples/edge-tls-gateway/manifest.json
```

### Running the end-to-end durable MCP + HTTP example (`examples/ops-desk`)

```sh
# Check, simulate, and prove the multi-actor ops-desk manifest in parallel
target/release/tts check examples/ops-desk/desk.ts examples/ops-desk/board.ts
target/release/tts sim --seeds=1..100 examples/ops-desk/manifest.json
target/release/tts prove --jobs=2 --cert=/tmp/ops-desk-cert.md examples/ops-desk/manifest.json

# Serve as a standalone durable HTTP/1.1 daemon (`127.0.0.1:8787`, drains cleanly on SIGTERM)
target/release/tts-box serve --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# Or serve as a durable stdio MCP server (for Claude / T3 Code) + HTTP/1.1 listener
target/release/tts-box mcp --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# Or serve the line protocol + HTTP/1.1 listener (`127.0.0.1:8787`)
target/release/tts-box host --db=/tmp/ops-desk.db examples/ops-desk/manifest.json

# Deterministically reconstruct historical actor state offline from the WAL
target/release/tts-box replay examples/ops-desk/manifest.json /tmp/ops-desk.db
```

### Running the end-to-end async workflow + Streamable HTTP MCP webhook relay (`examples/webhook-relay`)

```sh
# Audit and install the self-contained formatter box (zero network)
target/release/tts-box audit --offline examples/webhook-relay/boxes/formatter/box
target/release/tts-box install \
  examples/webhook-relay/boxes/formatter/box \
  examples/webhook-relay/boxes/formatter/installed

# Check, simulate, and prove the async CPS + loop-invariant relay manifest
target/release/tts check examples/webhook-relay/relay.ts
target/release/tts sim --seeds=1..100 examples/webhook-relay/manifest.json
target/release/tts prove --cert=/tmp/relay-cert.md examples/webhook-relay/manifest.json

# Serve HMAC-authenticated HTTP/1.1 webhooks (127.0.0.1:8788) + Bearer Streamable HTTP MCP (127.0.0.1:8789/mcp)
WEBHOOK_SECRET="dev-webhook-secret" MCP_TOKEN="dev-mcp-token" NOTIFY_TOKEN="dev-notify-token" \
  target/release/tts-box serve --db=/tmp/relay.db examples/webhook-relay/manifest.json

# Inspect, back up online, verify integrity + snapshots, compact, and replay the SQLite WAL
target/release/tts-box wal status /tmp/relay.db
target/release/tts-box wal backup /tmp/relay.db /tmp/relay-backup.db
WEBHOOK_SECRET="x" MCP_TOKEN="x" NOTIFY_TOKEN="x" \
  target/release/tts-box wal verify --json examples/webhook-relay/manifest.json /tmp/relay.db
WEBHOOK_SECRET="x" MCP_TOKEN="x" NOTIFY_TOKEN="x" \
  target/release/tts-box wal compact examples/webhook-relay/manifest.json /tmp/relay.db
```

### Adding, auditing, installing, and running a boxed npm package

```sh
# Resolve a package under the install lock (7-day release-age cooldown by default)
target/release/tts-box add boxes/plain-src file:plain-1.0.0.tgz

# Audit a box lockfile against OSV advisories (or --offline for structural/integrity validation)
target/release/tts-box audit --offline examples/boxes/plain/box

# Install a locked npm package (and optional adapter.mjs) into a box folder under Landlock + seccomp
target/release/tts-box install examples/boxes/plain/box examples/boxes/plain/installed

# Run a manifest of strict processes alongside their granted boxes
target/release/tts-box host examples/ask/manifest.json

# Or expose the manifest's strict processes as stdio MCP tools
target/release/tts-box mcp examples/ask/manifest.json
```

## Verification Gates

Every change must pass all runtime, simulator, parser-fuzzing, architectural, protocol-model, and formal symbolic verification gates (`.github/workflows/ci.yml`):

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
cargo test --workspace
cargo test --doc
cargo llvm-cov --workspace --fail-under-lines 90
cargo build --release --locked
target/release/tts --version
target/release/tts-box --version
target/release/tts --help
target/release/tts-box --help
target/release/tts-box status
target/release/tts-box doctor --json
target/release/tts check corpus/*.ts examples/ops-desk/desk.ts examples/ops-desk/board.ts examples/webhook-relay/relay.ts examples/payments-webhook/actor.ts examples/payments-webhook/actor.test.ts examples/tenant-mcp-hub/router.ts examples/tenant-mcp-hub/tenant.ts examples/tenant-mcp-hub/hub.test.ts examples/edge-tls-gateway/gateway.ts examples/edge-tls-gateway/gateway.test.ts
target/release/tts test --jobs=4 --compare-node examples/payments-webhook/actor.test.ts examples/tenant-mcp-hub/hub.test.ts examples/edge-tls-gateway/gateway.test.ts
target/release/tts check --json corpus/verified_escrow.ts
target/release/tts sim --seeds=1..200 corpus/verified_escrow.ts
target/release/tts sim --seeds=1..100 examples/ops-desk/manifest.json
target/release/tts sim --seeds=1..100 examples/webhook-relay/manifest.json
target/release/tts sim --seeds=1..50 examples/payments-webhook/manifest.json
target/release/tts sim --seeds=1..50 examples/tenant-mcp-hub/manifest.json
target/release/tts sim --seeds=1..50 examples/edge-tls-gateway/manifest.json
target/release/tts prove --cert=/tmp/escrow-cert.md corpus/verified_escrow.ts
target/release/tts prove --cert=/tmp/loop-cert.md corpus/loop_invariant.ts
target/release/tts prove --cert=/tmp/ops-desk-cert.md examples/ops-desk/manifest.json
target/release/tts prove --cert=/tmp/relay-cert.md examples/webhook-relay/manifest.json
target/release/tts prove --jobs=2 --sarif=/tmp/payments.sarif --cert=/tmp/payments-cert.md examples/payments-webhook/manifest.json
target/release/tts prove --jobs=2 --sarif=/tmp/mcp-hub.sarif --cert=/tmp/mcp-hub-cert.md examples/tenant-mcp-hub/manifest.json
target/release/tts prove --jobs=2 --sarif=/tmp/edge-gateway.sarif --cert=/tmp/edge-gateway-cert.md examples/edge-tls-gateway/manifest.json
target/release/tts prove --jobs=2 --json --sarif=/tmp/ci-prove.sarif --cache=/tmp/ci-prove-cache examples/ops-desk/manifest.json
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

## Specifications, Governance & Documentation

`trusted-ts` is currently pre-1.0 (`v0.23.0`); Engine Contract and Box Contract specifications evolve cleanly under bumped contract version numbers.

- [contract/contract.md](contract/contract.md) — Engine Contract v19 (`tts` language subset, `encodeURIComponent`/`decodeURIComponent`, `btoa`/`atob`, linear-time ReDoS-proof `RegExp` literals & folded `const` regexes with `i`/`g`/`m`/`s`, `.test`/`.match`/`.replace`/`.split`, `Set<string>`, labelled `break <label>` & `continue <label>` across sync functions and `await` in `export async function handle`, `a.splice` & `a.toSpliced`, `s.isWellFormed` & `s.toWellFormed`, `Math.fround`, `Number.MAX_VALUE`/`MIN_VALUE`, `do … while` across sync functions and `await` in `export async function handle`, hex/bin/oct/`_` numeric literals, `Math.*`/`Number.*` constants, `Object.is(a, b)`, `s.codePointAt(i)` & `String.fromCodePoint(cp)`, `Math.clz32(x)`, `try`/`catch`/`finally` across `await` in `export async function handle`, `a.fill(value, start?, end?)`, `Object.assign(target, source)`, `Math.pow(a, b)` & `Math.imul(a, b)`, `interface extends` structural inheritance, object & array rest destructuring `{ a, ...rest }` / `[h, ...tail]`, `Map`/`Set` `clear()` & `keys()`/`values()`/`entries()` `for … of` & spread, `a.with(i, v)`, `Math.sqrt` / `Math.sign`, default parameter & destructuring default values, `**` / `**=` & 32-bit bitwise/shift operators, stable 0-arg & inline-comparator `toSorted`/`sort`, `reverse`/`shift`/`unshift`/`reduceRight`, top-level & imported primitive `const` folding, `??=`/`||=`/`&&=`, structured `try`/`catch`/`finally` + `throw` + `unknown`, inline `.map`/`.filter`/`.reduce`/`.find`/`.findIndex`/`.some`/`.every`/`.forEach`/`.flatMap`/`.findLast`/`.findLastIndex`, `Array.isArray`, `Object.hasOwn`, `String.fromCharCode`, `Object.values`/`Object.entries`/`Object.fromEntries`, `.at`, `.flat`, `.toReversed`, `.charAt`, `.substring`, `typeof`, `JSON.parse`, `export async function handle` zero-opcode CPS, memory bounds, message checking, `invariant()`, `tts check --json`, `tts test [--jobs=<n>]`, `tts sim`, `tts prove` over persistent incremental Z3 with symbolic exception unwinding, `--jobs=<n>` (`1..=64`), `--cache` / `TTS_PROVE_CACHE` (`tts-prove-cache-v9`), `--json`, `--sarif=<file>`, `/** @invariant ... */` loop induction, `--cert` certificates, `--help`/`-h`, and line protocol)
- [contract/boxes.md](contract/boxes.md) — Box Contract v22 (cross-platform Linux & macOS strict-actor `tts-box`, `tts-box doctor`, 4-file `tts-box init` with `actor.test.ts`, `--help`/`-h`, Linux Landlock/seccomp lock, cgroup v2 bounds, multi-dep `1..=64` + `<source>/app/**` `.ts`/`.mts`/`.js`/`.mjs`/`.json` source trees & canonical `.stamp` in `add`/`audit`/`install`, manifests, `pools`/`peers`, `serve` including headless `listen: []` scheduled workers, HTTP/1.1 `keep-alive` and native TLS 1.2/1.3 + mutual TLS `listen[].tls.clientCa`, `listen[].routes` longest-segment path-prefix routing with `parse: "text" | "json" | "base64"`, actor `bodyBase64` & preserved multi-value headers, per-route `auth` & `rateLimit` overrides and unmatched `401`-before-`404`, spoof-proof right-to-left `listen[].trustedProxies` `X-Forwarded-For` client IP resolution, TLS-only `listen[].hsts`, header-stage `listen[].allowCidrs`, fail-closed `SIGHUP` live reload of inbound/outbound TLS PEMs and `listen[].allowCidrs` & `listen[].trustedProxies`, host-edge `listen[].cors`, symmetric outbound `http[].tls` mTLS/CA, `http[].keepAlive` connection pooling with `SIGHUP` pool flush, bounded idempotent `http[].retry`, per-origin `http[].circuitBreaker`, per-origin `http[].timeoutMs`, per-listener `listen[].maxBodyBytes` & shared/per-IP token-bucket `listen[].rateLimit`, `X-Request-Id` & W3C `traceparent` correlation/forwarding, dual-secret `env`/`prevEnv` `bearer`/`hmac-sha256` edge auth, Streamable HTTP MCP `2025-03-26`, `listen[].mode: "admin"` `/healthz` + `/readyz` + 23-family `/metrics` with `tts_box_schedule_ticks_total` and `tts_box_http_request_duration_seconds` histogram, `--log-format=plain|json`, `http`, `timer`, single-flight WAL-durable `schedule[]` triggers, `--db` SQLite WAL, online `limits.compactEvery` auto-compaction, `wal status`/`compact`/`backup`/`verify`, and `replay`)
- [docs/security-model.md](docs/security-model.md) — Defense-in-depth security model, cross-platform vs Linux sandbox boundary, audited `unsafe` inventory, and Verus/Lean/Kani/Z3/red-team proof map
- [docs/benchmarks-v0.23.0.md](docs/benchmarks-v0.23.0.md) — Reproducible `v0.23.0` hardening & slimming report: `-2,355` core token-lines reclaimed (`47,731 / 50,500`, `2,769` headroom), shared `tts_kernel::crypto`, Kani expanded to `18/18` harnesses, differential `RegExp`/URI/Base64 & binary HTTP/`app/**` red-team fuzzing, and `91%+` line coverage (see [docs/benchmarks-v0.22.0.md](docs/benchmarks-v0.22.0.md) through [docs/benchmarks-v0.10.0.md](docs/benchmarks-v0.10.0.md) for prior slices)
- [docs/hands-on-testing.md](docs/hands-on-testing.md) — 15-minute copy-paste hands-on `v0.23.0` evaluation playbook & verification checklist
- [SECURITY.md](SECURITY.md) — Supported versions, coordinated vulnerability disclosure policy, and threat-model boundaries
- [CHANGELOG.md](CHANGELOG.md) — Chronological release history (`v0.1.0` through `v0.23.0`)
- [slices/1/pass-line.md](slices/1/pass-line.md) — Slice 1 latency, memory, and isolation pass line
- [examples/hono-api/README.md](examples/hono-api/README.md) — Sandboxed WinterCG Fetch-bridge (`Hono` + `zod`) reference service behind a Z3-verified strict `tts` gatekeeper (`policy.ts`), zero sockets, binary HTTP, and Shai-Hulud confinement
- [examples/express-app/README.md](examples/express-app/README.md) — Sandboxed zero-socket Node `node:stream` (`Express` + `marked`) reference service behind a Z3-verified strict `tts` gatekeeper (`policy.ts`), binary HTTP, and Shai-Hulud confinement
- [examples/payments-webhook/README.md](examples/payments-webhook/README.md) — Cross-platform (`boxes: []`) Stripe-style payment webhook service showcasing async `try`/`catch`/`finally` across `await caps.http(...)`, `interface extends`, rest destructuring, `Map` idempotent deduplication, dual-secret HMAC rotation, `keepAlive` + `retry` + `circuitBreaker`, and online `limits.compactEvery` WAL compaction
- [examples/tenant-mcp-hub/README.md](examples/tenant-mcp-hub/README.md) — Cross-platform (`boxes: []`) multi-tenant Streamable HTTP MCP `2025-03-26` hub routing to isolated `tenant:*` pool actors with `do … while`, `Map`, inline HOFs, and proven `__label` taint declassification
- [examples/edge-tls-gateway/README.md](examples/edge-tls-gateway/README.md) — Cross-platform (`boxes: []`) zero-downtime HTTPS/mTLS API gateway showcasing inbound & outbound mTLS + live `SIGHUP` rotation, HSTS, CORS, `allowCidrs`, W3C `traceparent` + `X-Request-Id`, `Object.is` / `codePointAt` / `Math.clz32`, and `/readyz` graceful drain
- [examples/ops-desk/README.md](examples/ops-desk/README.md) — End-to-end dogfood app over `tts-box serve` (JSON/`chunked` HTTP/1.1), durable `--db`/`replay`, and `tts-box mcp` (`2025-03-26`)
- [examples/webhook-relay/README.md](examples/webhook-relay/README.md) — End-to-end dogfood app exercising `export async function handle`, `/** @invariant ... */` loop proofs, `tts-box audit`, boxed `formatter`, HMAC-SHA256 webhooks, edge-secret outbound HTTP, Streamable HTTP MCP `2025-03-26`, and `wal compact`/`replay`
- [docs/solutions/aube-osv-evaluation.md](docs/solutions/aube-osv-evaluation.md) — Empirical sandbox evaluation of `aube` vs native `tts-box audit` + locked `npm`

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `trusted-ts` by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
