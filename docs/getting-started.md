# Getting Started with `trusted-ts`

Go from zero to a verified, durable TypeScript service (or sandboxed Hono/Express app) in **10 minutes**.

---

## 1. Install `tts` and `tts-box`

### Option A — Release Installer (`linux-x86_64`, `linux-aarch64`, `darwin-arm64`)

Downloads the official archive and `SHA256SUMS`, verifies the SHA-256 digest before extracting, and installs `tts` and `tts-box` to `~/.local/bin` (override with `TTS_INSTALL_DIR`). It also installs verified Z3 4.16.0 for `tts prove`. Use `--no-toolchain` to skip Z3.

```sh
curl -fsSL https://raw.githubusercontent.com/robertguss/trusted-ts/main/scripts/install.sh | sh
```

To pin a legacy release such as `v0.26.0`, use the command below. Published tags through `v0.26.0` have no bundled solver; the installer skips Z3 for those tags. Install Z3 separately for `tts prove` and follow the pinned release's TypeScript setup instructions. New releases install `LICENSE-Z3.txt` beside the verified solver.

```sh
curl -fsSL https://raw.githubusercontent.com/robertguss/trusted-ts/main/scripts/install.sh | sh -s -- --version=v0.26.0
```

### Option B — Build from Source

Requires Rust (pinned in `rust-toolchain.toml`). Install Z3 to use `tts prove` and `tts-box attest`. Sandboxed npm boxes on Linux and macOS require Node.js 22.18 or newer; package installation also requires npm 11.10 or newer. Use Node.js 24 for optional `--compare-node` runs.

```sh
git clone https://github.com/robertguss/trusted-ts.git
cd trusted-ts
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
```

### Verify Your Host Environment

```sh
tts --version
tts-box --version
tts-box doctor
```

> **Platform note**. `tts` and `tts-box` run on Linux and macOS. Sandboxed npm boxes need Node.js 22.18 or newer, and `add` and `install` need npm 11.10 or newer. Linux uses Landlock ABI 1+ and seccomp-BPF, with ABI 4+ for npm installation and port-scoped grants. macOS uses the local `macos-seatbelt` sandbox with a host-side memory watchdog. Use `tts-box doctor --json` to check the host.

---

## 2. Scaffold a Project (`tts-box init`)

Pick the template that matches what you are building:

| Template | Command | What You Get |
| :--- | :--- | :--- |
| **`basic`** | `tts-box init my-app --template=basic` | 4-file stateful strict actor (`actor.ts`, `actor.test.ts`, `manifest.json`, `README.md`) |
| **`webhook`** | `tts-box init my-hook --template=webhook` | Async HMAC-SHA256 webhook receiver + admin `/healthz` & `/metrics` |
| **`mcp`** | `tts-box init my-mcp --template=mcp` | Strict actor exposed as a typed MCP (`2025-03-26`) tool server |
| **`hono`** *(Linux & macOS boxes)* | `tts-box init my-api --template=hono` | Zero-glue Z3-verified `policy.ts` gatekeeper + built-in Fetch bridge (`box/bridge.json`, `box/app/routes.ts`) |
| **`express`** *(Linux & macOS boxes)* | `tts-box init my-web --template=express` | Zero-glue Z3-verified `policy.ts` gatekeeper + built-in Node-HTTP bridge (`box/bridge.json`, `box/app/server.ts`) |

Already have an existing Fetch/Hono, Express, Fastify, or built Next.js app? Wrap it with zero glue code and without modifying the source repo:

```sh
tts-box cage ./my-existing-app --out=/tmp/my-caged-app
```

Example with `webhook`:

```sh
tts-box init /tmp/my-hook --template=webhook
cd /tmp/my-hook
```

---

## 3. Check, Unit-Test, Fuzz & Formally Prove

The strict typechecker runs in-process for `tts check`, `tts test`, `tts sim`, and `tts prove`. The single-file benchmark measures under 5 ms of in-process checking time. You can also compare your test results with the Node.js 24 reference using `--compare-node`.

```sh
# 1. Strict TypeScript + allow-list check (human or --json)
tts check --json actor.ts actor.test.ts

# 2. Isolated-region parallel unit tests with Node 24 parity
tts test --jobs=2 --compare-node actor.test.ts

# 3. Adversarial type & fuel-preemption simulation
tts sim --seeds=1..20 manifest.json

# 4. Push-button Z3 formal proof + SARIF 2.1.0 + failing counterexample tests + certificate
tts prove --jobs=2 --sarif=prove.sarif --emit-test=./cex --cert=cert.md manifest.json
```

If you break `invariant(state)` or leak a `__label`-tainted secret across a capability boundary, `tts prove` exits `1` with a concrete VM-confirmed counterexample, `<file>:<line>:<col>` span, and optional failing `tts test` files (`--emit-test`). For live editor diagnostics, hover counterexamples, and `/** @invariant ... */` Quick Fixes, point your LSP client at `tts lsp`.

---

## 4. Iterate Locally with `tts-box dev`, `tts eval`, and Code Mode

`tts-box dev` watches your manifest, actor `.ts` import graph, and box `bridge.json` / `adapter.mjs` / `app/**` files on Linux and macOS. Before every restart it runs `tts check` — if you save a broken edit, your last known-good server stays up while diagnostics print to stderr:

```sh
WEBHOOK_SECRET="dev-secret" tts-box dev --db=./dev.db manifest.json
```

For Linux and macOS web-framework projects (`hono` / `express` / `cage`), install the locked box once (`tts-box add` + `tts-box audit` + `tts-box install`) and then run `tts-box dev`: edits to `box/app/*.ts`, `box/bridge.json`, or `box/adapter.mjs` fast-sync in ~400 ms without re-running `npm ci`, while retaining the platform sandbox and `net: false`.

For single-shot metered execution or AI-authored Code Mode snippets:

```sh
# Single-shot metered evaluation with pre-execution __label taint check
printf 'export function main(input: { x: number }): number { return input.x * 2; }\n' \
  | tts eval --input='{"x":21}' -

# Embed in Node.js via @trusted-ts/vm (evalTs / runCodeMode) or run host-brokered Code Mode:
tts-box codemode --db=./codemode.db manifest.json
```

---

## 5. Run in Production (`tts-box serve --db=...`)

When ready for production, switch from `dev` to `serve` with SQLite WAL durability (`--db`) and structured JSON operational logs (`--log-format=json`):

```sh
WEBHOOK_SECRET="$PROD_WEBHOOK_SECRET" \
  tts-box serve --db=/var/lib/my-hook/state.db --log-format=json manifest.json
```

### Core Capabilities Available in `manifest.json`
- **Durable KV (`kv[]`)**: SQLite `wal_kv` key-value stores with strict `maxKeys`, `maxValueBytes`, and `maxTotalBytes` quotas (`await caps.kv({ store, op: "put" | "get" | "delete" | "list" | "putIfAbsent" | "cas", ... })`).
- **Edge-Isolated Crypto (`crypto[]`)**: SHA-256, `ctEqual`, and HMAC-SHA256 signing/verification with dual-secret `env` / `prevEnv` rotation — raw secrets are scrubbed from `tts` and boxes and never written to WAL or logs.
- **Verified Code Mode (`codemode`, `listen[].mode: "codemode"`, MCP `execute_code`)**: Execute untrusted TypeScript snippets with pre-execution `__label` taint checking, host-edge secret injection, transactional `Caps.kv` rollback on faults, and hash-chained WAL audit logging.
- **Cryptographic Boot Attestations (`tts-box attest`, `--require-attest=<file>`)**: Sign Z3/taint proof + OSV-audited box stamp bundles with Ed25519 in CI (`tts-box attest --keygen` / `tts-box attest manifest.json --out=proof.att.json`) and boot production fail-closed with `--require-attest=proof.att.json` (`TTS_ATTEST_PUBKEY`).
- **HTTP SSE Streaming**: Return `{ status: 200, sse: [{ event, id, data }] }` from a strict actor or `{ status: 200, streamBox: { box, fn, args } }` to relay live `text/event-stream` chunks from a sandboxed box.
- **Recurring Durable Schedules (`schedule[]`)**: Single-flight interval triggers with monotonic `wal_meta` tick persistence across `SIGKILL`.
- **Streamable HTTP & Stdio MCP (`2025-03-26`)**: Expose actors (and `execute_code` when `codemode` is configured) directly to Claude Code, Cursor, or T3 Code via `mode: "mcp"` or `tts-box mcp`.

---

## 6. Production Operations Checklist

1. **Preflight manifest & host check**:
   ```sh
   tts-box doctor --json manifest.json
   ```
2. **TLS / mTLS & HSTS**: Configure `listen[].tls` (`cert`, `key` with mode `0600`, optional `clientCa`) and `listen[].hsts`; reload rotated certs and `allowCidrs` / `trustedProxies` live with zero downtime via `kill -HUP <pid>` (fail-closed on any validation error).
3. **Edge defenses**: Set `listen[].trustedProxies`, `listen[].allowCidrs`, `listen[].maxBodyBytes`, per-listener or per-route `rateLimit` (`key: "ip"`), `http[].retry`, and `http[].circuitBreaker`.
4. **Durability & backups**: Configure `limits.compactEvery` for non-blocking online WAL auto-compaction, take live atomic backups with `tts-box wal backup state.db backup.db`, and verify integrity + deterministic snapshot replay offline with `tts-box wal verify --json manifest.json backup.db`.
5. **Observability**: Expose a loopback/private `mode: "admin"` listener for `/healthz`, `/readyz` (returns `503` during graceful `SIGTERM` drain), and all **28** Prometheus `/metrics` families.

---

## Next Reading

- [docs/stability.md](stability.md) — Frozen `v1.0` contract guarantees, SemVer policy, and WAL/CLI compatibility.
- [docs/security-model.md](security-model.md) — Defense-in-depth architecture, `unsafe` inventory, and Verus/Lean/Kani/Z3 proof map.
- [docs/security-audit-v1.0.md](security-audit-v1.0.md) — Full pre-1.0 security audit across every trust boundary.
- [docs/hands-on-testing.md](hands-on-testing.md) — 15-minute copy-paste evaluation playbook (including intentional bug & taint-leak controls).
- [contract/contract.md](../contract/contract.md) & [contract/boxes.md](../contract/boxes.md) — Normative Engine Contract v25 and Box Contract v32 specifications.
