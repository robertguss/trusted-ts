# 15-Minute Hands-On v0.27.0 Evaluation Playbook

This copy-paste walkthrough lets a human maintainer personally verify every `trusted-ts` `v0.27.0` (Engine Contract v25 / Box Contract v32: 2 core binaries `tts` + `tts-box` plus `@trusted-ts/vm`, `tts eval`, `tts lsp`, `tts prove --emit-test` + candidate `@invariant` hints, `tts-box codemode` with transactional `Caps.kv` rollback & WAL audit, zero-glue `bridge.json` / `tts-box cage`, Ed25519 `tts-box attest` / `--require-attest`, Linux Landlock/seccomp-BPF + macOS Seatbelt box parity, framed box IPC, timer-safe async WAL compaction, `sync`/`shadow`/`bisect`/`repro`/`studio`, `tts-box init --template=hono|express`, `tts-box dev` checked watch-reload supervisor, HTTP SSE streaming, and 28-family `/metrics`) capability in **15 minutes** on Linux or macOS.

## Prerequisites (1 min)

Run from the repository root with Rust (`rust-toolchain.toml`), Node `22.18+` (Node `24` for `--compare-node`), Z3 (`z3` on `PATH` or installed via `scripts/install.sh`), `curl`, `jq`, and a platform sandbox reported as ready by `tts-box doctor --json` (Linux Landlock ABI 4+ with 64-bit seccomp, or macOS `macos-seatbelt`):

```sh
npm ci
cargo build --release --locked
```

---

## Step 1 — Doctor Preflight, Scaffold, `tts check --json`, Unit-Test & Cached/SARIF Prove (Min 0–2)

Verify CLI `--help` (`exit 0`), 40-char SHA `--version`, cross-platform `tts-box doctor` preflight diagnostics, and zero-config 4-file project scaffolding (`tts-box init`) through `tts check --json`, `tts test --compare-node`, `tts sim`, and content-addressed `tts prove --json --sarif=... --cache=...`:

```sh
rm -rf /tmp/tts-demo /tmp/tts-cert.md /tmp/tts-prove.sarif /tmp/tts-broken.sarif /tmp/tts-prove-cache /tmp/tts-lab /tmp/tts-state.db* /tmp/tts-backup.db

target/release/tts --help
target/release/tts --version
target/release/tts-box --help
target/release/tts-box status
target/release/tts-box doctor
target/release/tts-box doctor --json | jq .

# Scaffold an async HMAC-authenticated webhook + admin observability project (actor.ts, actor.test.ts, manifest.json, README.md)
target/release/tts-box init /tmp/tts-demo --template=webhook
WEBHOOK_SECRET="demo-secret" target/release/tts-box doctor /tmp/tts-demo/manifest.json

# Type-check (--json), run isolated-region parallel unit tests with Node 24 parity, fuzz 20 seeds, and discharge Z3 proofs + SARIF + cache + certificate
target/release/tts check --json /tmp/tts-demo/actor.ts /tmp/tts-demo/actor.test.ts | jq .
target/release/tts test --jobs=2 --compare-node /tmp/tts-demo/actor.test.ts
target/release/tts sim --seeds=1..20 /tmp/tts-demo/manifest.json
target/release/tts prove --json --sarif=/tmp/tts-prove.sarif --cache=/tmp/tts-prove-cache --cert=/tmp/tts-cert.md /tmp/tts-demo/manifest.json
target/release/tts prove --json --cache=/tmp/tts-prove-cache /tmp/tts-demo/manifest.json
jq '{version, runs: (.runs | length), results: (.runs[0].results | length)}' /tmp/tts-prove.sarif
head -n 20 /tmp/tts-cert.md
```

**Expected**: `tts-box doctor --json` prints `"ok": true`, `tts check --json` prints `{"ok": true, "diagnostics": []}`, `tts test: 1 passed, 0 failed`, `tts sim: PASS (20 seeds, 500 turns, …)`, the first `tts prove --json --sarif=... --cache=...` prints `"ok":true,…,"cached":0` and writes a SARIF 2.1.0 log with `0` results while the second hits the cache immediately (`"ok":true,…,"cached":1`), and `/tmp/tts-cert.md` records SHA-256 source/manifest digests and obligation verdicts.

---

## Step 2 — Break It on Purpose (Min 2–5)

Plant a real state-invariant bug and a real `__label` secret taint leak, and watch `tts prove` catch both (`exit 1`) with concrete counterexamples and `<file>:<line>:<col>` spans:

```sh
mkdir -p /tmp/tts-lab

# 2a. Broken invariant: withdrawal forgets `msg.amount <= state.balance`
cat > /tmp/tts-lab/broken_invariant.ts <<'EOF'
interface State { balance: number }
interface Msg { op: "withdraw"; amount: number }
export const start: State = { balance: 100 };
export function invariant(state: State): boolean {
  return Number.isInteger(state.balance) && state.balance >= 0 && state.balance <= 1000;
}
export function handle(state: State, msg: Msg): [State, number] {
  if (Number.isInteger(msg.amount) && msg.amount > 0) {
    const next: State = { balance: state.balance - msg.amount };
    return [next, next.balance];
  }
  return [state, state.balance];
}
EOF

target/release/tts prove --emit-test=/tmp/tts-lab/cex /tmp/tts-lab/broken_invariant.ts ; echo "exit=$?"
target/release/tts test /tmp/tts-lab/cex/*.test.ts ; echo "cex_test_exit=$?"
```

**Expected (`exit=1`, `cex_test_exit=1`)**: `FALSIFIED obligation inductive_invariant` at `/tmp/tts-lab/broken_invariant.ts:5:10` with a VM-confirmed counterexample and an emitted failing `.cex.test.ts` file under `/tmp/tts-lab/cex` that passes once the bug is fixed.

```sh
# 2b. Crossing taint leak: unredacted `__label: "secret"` reaches caller reply
cat > /tmp/tts-lab/broken_taint.ts <<'EOF'
type SecretToken = string & { readonly __label?: "secret" };
interface State { calls: number }
interface Msg { token: SecretToken; user: string }
export const start: State = { calls: 0 };
export function handle(state: State, msg: Msg): [State, string] {
  return [{ calls: state.calls + 1 }, `hello ${msg.user}: ${msg.token}`];
}
EOF

target/release/tts prove --sarif=/tmp/tts-broken.sarif /tmp/tts-lab/broken_taint.ts ; echo "exit=$?"
jq '.runs[0].results[0] | {ruleId, level, location: .locations[0].physicalLocation}' /tmp/tts-broken.sarif
```

**Expected (`exit=1`)**: `TAINT VIOLATION on broken_taint at /tmp/tts-lab/broken_taint.ts:6:10: label "secret" reaches unapproved crossing sink reply`, with SARIF rule `"TTS005"` (`"level": "error"`) in `/tmp/tts-broken.sarif`.

---

## Step 3 — Supply-Chain Box Audit & Install (Min 5–8)

Resolve a package under the install lock (`tts-box add`), validate clean offline lockfile auditing, verify that a simulated `MAL-*` OSV advisory blocks deployment (`exit 1`), and build the locked box (`tts-box install`):

```sh
mkdir -p /tmp/tts-lab/fmt-src
cp examples/webhook-relay/boxes/formatter/box/formatter-1.0.0.tgz /tmp/tts-lab/fmt-src/

# Stamp package.json, package-lock.json, and adapter.mjs inside the install lock
STAMP=$(target/release/tts-box add /tmp/tts-lab/fmt-src file:formatter-1.0.0.tgz \
  --adapter=examples/webhook-relay/boxes/formatter/box/adapter.mjs)
echo "Box stamp: $STAMP"

# Structural + SHA-512 integrity audit (clean -> exit 0)
target/release/tts-box audit --offline /tmp/tts-lab/fmt-src

# Simulate an OSV malicious-package advisory (blocked -> exit 1)
printf '%s\n' '{"results":[{"vulns":[{"id":"MAL-2026-9999","summary":"Simulated credential exfiltrator"}]}]}' \
  > /tmp/tts-lab/mal-osv.json
target/release/tts-box audit /tmp/tts-lab/fmt-src --osv-file=/tmp/tts-lab/mal-osv.json ; echo "exit=$?"

# Install into a Landlock/seccomp-ready box folder (--ignore-scripts enforced)
target/release/tts-box install /tmp/tts-lab/fmt-src /tmp/tts-lab/fmt-installed
```

---

## Step 4 — Live Server, Admin Observability & MCP (Min 8–12)

Wire the installed `formatter` box, a local downstream webhook receiver (`127.0.0.1:8791`), and a read-only `"mode": "admin"` listener (`127.0.0.1:8790`) onto `examples/webhook-relay`, then exercise `/healthz`, HMAC webhooks (`401` vs `200`), Streamable HTTP MCP (`2025-03-26`), and `/metrics`:

```sh
cp -r examples/webhook-relay /tmp/tts-lab/relay
jq --arg folder "/tmp/tts-lab/fmt-installed" --arg lock "$STAMP" \
  '.boxes[0].folder = $folder
   | .boxes[0].lockfile = $lock
   | .http[0].origin = "http://127.0.0.1:8791"
   | .http[0].allowPrivate = true
   | .listen += [{"name":"admin","bind":"127.0.0.1:8790","mode":"admin"}]' \
  /tmp/tts-lab/relay/manifest.json > /tmp/tts-lab/relay/manifest.local.json

# Start local mock downstream alert sink + durable tts-box serve
node -e 'require("node:http").createServer((_,res)=>{res.writeHead(200,{"Content-Type":"application/json"});res.end("{\"accepted\":true,\"deliveryId\":\"d-1\"}")}).listen(8791,"127.0.0.1")' &
MOCK_PID=$!

WEBHOOK_SECRET="demo-webhook-secret" MCP_TOKEN="demo-mcp-token" NOTIFY_TOKEN="demo-notify-token" \
  target/release/tts-box serve --db=/tmp/tts-state.db /tmp/tts-lab/relay/manifest.local.json &
SRV_PID=$!
sleep 0.5

# 4a. Admin health probe
curl -fsS http://127.0.0.1:8790/healthz && echo ""

# 4b. Unsigned webhook rejected at host edge (401) vs HMAC-SHA256 webhook accepted (200)
curl -s -o /dev/null -w "unsigned HTTP %{http_code}\n" -X POST http://127.0.0.1:8788/webhook \
  -H "Content-Type: application/json" -d '{"event":"deploy","title":"demo","labels":["p0"]}'

BODY='{"event":"deploy","title":"v0.10.0","labels":["security","p0"],"internalPayload":"tok_live_abc123"}'
SIG=$(node -e 'const c=require("node:crypto");process.stdout.write(c.createHmac("sha256",process.argv[1]).update(process.argv[2]).digest("hex"))' \
  "demo-webhook-secret" "$BODY")
curl -fsS -D - -X POST http://127.0.0.1:8788/webhook \
  -H "Content-Type: application/json" \
  -H "X-Request-Id: demo-req-1" \
  -H "X-Hub-Signature-256: sha256=$SIG" \
  -d "$BODY" && echo ""

# 4c. Streamable HTTP MCP 2025-03-26: initialize -> tools/list -> tools/call
curl -fsS -D /tmp/tts-lab/mcp.hdr -X POST http://127.0.0.1:8789/mcp \
  -H "Authorization: Bearer demo-mcp-token" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"tts-eval","version":"0.10.0"}}}' && echo ""
SID=$(awk 'tolower($1)=="mcp-session-id:" {gsub(/\r/,"",$2); print $2}' /tmp/tts-lab/mcp.hdr)

curl -fsS -X POST http://127.0.0.1:8789/mcp \
  -H "Authorization: Bearer demo-mcp-token" -H "Mcp-Session-Id: $SID" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' && echo ""

curl -fsS -X POST http://127.0.0.1:8789/mcp \
  -H "Authorization: Bearer demo-mcp-token" -H "Mcp-Session-Id: $SID" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"relay","arguments":{"op":"history"}}}' && echo ""

# 4d. Readiness probe + Prometheus telemetry (all 28 tts_box_* metric families incl. schedule ticks & duration histogram)
curl -fsS http://127.0.0.1:8790/readyz && echo ""
curl -fsS http://127.0.0.1:8790/metrics
```

### Ready-to-Paste MCP Client Config (Claude Code / Cursor / T3 Code)

To wire any manifest directly into **Claude Code** (`.mcp.json`), **Cursor** (`.cursor/mcp.json`), or **T3 Code** over durable stdio MCP (`tts-box mcp`):

```json
{
  "mcpServers": {
    "trusted-ts-ops-desk": {
      "command": "/abs/path/to/trusted-ts/target/release/tts-box",
      "args": [
        "mcp",
        "--db=/tmp/ops-desk-mcp.db",
        "/abs/path/to/trusted-ts/examples/ops-desk/manifest.json"
      ]
    }
  }
}
```

---

## Step 5 — Online WAL Backup, Crash Recovery, `wal verify`, Compaction & Replay (Min 12–15)

Capture a live atomic `tts-box wal backup` (`VACUUM INTO`) while `tts-box serve` is running, hard-kill the running daemon (`kill -9`), verify zero-loss SQLite WAL state recovery on restart, then stop cleanly and run offline `wal status`, `wal verify`, `wal compact`, and `replay`:

```sh
# Live online atomic SQLite WAL backup while serving
target/release/tts-box wal backup /tmp/tts-state.db /tmp/tts-backup.db

# Abrupt power-loss simulation (SIGKILL)
kill -9 "$SRV_PID" && wait "$SRV_PID" 2>/dev/null || true

# Restart against the same --db=/tmp/tts-state.db (with structured JSON stderr logs) and verify walTurns=4 recovered
WEBHOOK_SECRET="demo-webhook-secret" MCP_TOKEN="demo-mcp-token" NOTIFY_TOKEN="demo-notify-token" \
  target/release/tts-box serve --db=/tmp/tts-state.db --log-format=json /tmp/tts-lab/relay/manifest.local.json &
SRV_PID=$!
sleep 0.5
curl -fsS http://127.0.0.1:8790/healthz && echo ""
curl -fsS http://127.0.0.1:8790/readyz && echo ""

# Graceful SIGTERM drain + stop mock sink
kill -TERM "$SRV_PID" && wait "$SRV_PID"
kill "$MOCK_PID" 2>/dev/null || true

# Offline WAL inspection, PRAGMA + deterministic snapshot verification, compaction, and zero-box/zero-network state replay
target/release/tts-box wal status /tmp/tts-state.db
WEBHOOK_SECRET="x" MCP_TOKEN="x" NOTIFY_TOKEN="x" \
  target/release/tts-box wal verify --json /tmp/tts-lab/relay/manifest.local.json /tmp/tts-backup.db
WEBHOOK_SECRET="x" MCP_TOKEN="x" NOTIFY_TOKEN="x" \
  target/release/tts-box replay /tmp/tts-lab/relay/manifest.local.json /tmp/tts-backup.db
WEBHOOK_SECRET="x" MCP_TOKEN="x" NOTIFY_TOKEN="x" \
  target/release/tts-box wal compact /tmp/tts-lab/relay/manifest.local.json /tmp/tts-state.db
WEBHOOK_SECRET="x" MCP_TOKEN="x" NOTIFY_TOKEN="x" \
  target/release/tts-box wal verify --json /tmp/tts-lab/relay/manifest.local.json /tmp/tts-state.db
WEBHOOK_SECRET="x" MCP_TOKEN="x" NOTIFY_TOKEN="x" \
  target/release/tts-box replay /tmp/tts-lab/relay/manifest.local.json /tmp/tts-state.db

# Clean scratch files
rm -rf /tmp/tts-demo /tmp/tts-cert.md /tmp/tts-prove.sarif /tmp/tts-broken.sarif /tmp/tts-prove-cache /tmp/tts-lab /tmp/tts-state.db* /tmp/tts-backup.db
```

**Expected**: `wal backup` captures an online snapshot (`"turns":4`) while serving, `wal verify --json` reports `"ok": true, "integrity": "ok"` both before and after `wal compact` (`retainedSnapshots: 1`, `retainedTurns: 0`), and `replay` prints the exact post-crash state (`"totalRelayed":1`, `"priorityTotal":2`, `"redactedPayload":"redacted:15c"`).

---

## Step 6 — Phase 4 Workflows: `tts eval`, Verified Code Mode, `tts-box cage`, `tts lsp` & Boot Attestation

```sh
# 6a. Metered single-shot eval + pre-execution __label taint refusal
printf 'export function main(input: { nums: number[] }): number { return input.nums.reduce((a, b) => a + b, 0); }\n' \
  | target/release/tts eval --input='{"nums":[10,20,12]}' -

# 6b. Zero-glue framework caging (no adapter.mjs, source repo untouched)
mkdir -p /tmp/tts-lab/app
printf '{"name":"demo-fetch","type":"module","main":"server.mjs"}\n' > /tmp/tts-lab/app/package.json
printf 'export default { fetch: () => new Response("caged-ok") };\n' > /tmp/tts-lab/app/server.mjs
target/release/tts-box cage /tmp/tts-lab/app --out=/tmp/tts-lab/caged --no-install
ls -la /tmp/tts-lab/caged/box/

# 6c. Cryptographic Ed25519 boot attestation & fail-closed startup check
KEYS=$(target/release/tts-box attest --keygen)
SK=$(printf '%s' "$KEYS" | jq -r .signingKey)
PK=$(printf '%s' "$KEYS" | jq -r .publicKey)
TTS_ATTEST_SIGNING_KEY="$SK" target/release/tts-box attest --offline \
  /tmp/tts-demo/manifest.json --out=/tmp/tts-lab/proof.att.json
printf '' | WEBHOOK_SECRET="demo-secret" TTS_ATTEST_PUBKEY="$PK" \
  target/release/tts-box host --require-attest=/tmp/tts-lab/proof.att.json /tmp/tts-demo/manifest.json
```

---

## `v0.27.0` Hands-On Verification Checklist

Verify that every item below passes for `v0.27.0` (Engine Contract v25 / Box Contract v32):

- [ ] **CLI, `doctor`, Zero-Glue Scaffolding (`init` & `cage`), `tts-box dev`, Reference Apps, `tts check --json`, `tts test --jobs`, `tts eval`, `tts lsp` & `--cache` / `--sarif` / `--emit-test`**: `tts --help`, `tts-box --help`, 40-char SHA `--version`, `tts-box doctor [--json] [<manifest>]`, `tts-box status` (Linux Landlock + seccomp or macOS `macos-seatbelt`), `tts-box init` (`basic`, `webhook`, `mcp`, `hono`, `express`), `tts-box cage`, `tts-box dev`, `tts eval`, `tts lsp`, and all 5 reference apps pass `tts check --json` + `tts test --jobs=4 --compare-node` + `tts sim` + `tts prove --jobs=2 --json --sarif=... --cache=... --cert=...` (`tts-prove-cache-v13`).
- [ ] **Verifier Negative Controls & Vericoding Loop**: `tts prove` rejects planted `invariant(state)`, uncaught `throw` / uncatchable `unsupported`-in-`try`, and `__label` taint violations (`exit 1`) with accurate `<file>:<line>:<col>` diagnostics, SARIF `TTS001`–`TTS006` findings, and `--emit-test` failing counterexample tests (and never caches non-`VERIFIED` results).
- [ ] **Supply-Chain, Boot Attestation & Platform Sandbox**: `tts-box add`, `tts-box audit` (blocking `MAL-*` with `exit 1`), `tts-box install`, `tts-box cage`, and `tts-box attest` / `--require-attest` succeed under Linux Landlock + seccomp or macOS Seatbelt, and fail closed on 1-byte mutations.
- [ ] **Live Daemon, Verified Code Mode, SSE Streaming, `Caps.kv` / `Caps.crypto`, `SIGHUP` Reload, `schedule[]`, MCP & Admin**: `tts-box serve --db=... --require-attest=... --log-format=json` serves verified Code Mode (`mode: "codemode"` and MCP `execute_code` with pre-execution taint checks and transactional KV rollback), declarative `sse` and bridged `streamBox` Server-Sent Events, durable `wal_kv` stores & edge `crypto[]` HMAC rotation, `listen[].trustedProxies` / `allowCidrs` / `routes`, `schedule[]`, `http[].keepAlive` / `retry` / `circuitBreaker`, fail-closed `SIGHUP` reload, and `/healthz`, `/readyz`, and 28-family `/metrics`.
- [ ] **Online Backup, Timer-Safe Async Compaction, `wal verify`, Crash Durability & Replay**: `tts-box wal backup` snapshots live state online (`VACUUM INTO`), `limits.compactEvery` compacts superseded WAL turns while preserving suspended `Caps.timer` checkpoints (`cps_state_json` + `wal_timers.fire_at_ms`), `tts-box wal verify --json` validates `PRAGMA integrity_check`, hash chain (`"chain":"verified"`), and deterministic replay, and `kill -9` + restart loses zero committed turns or KV keys.
- [ ] **Full Release Gates**: CI (`.github/workflows/ci.yml` on Ubuntu & macOS), `>= 90%` `llvm-cov`, `cargo atlas`, `deslop-please --allow .deslop-please.allow`, `@tsmodel` (`7/7`), Verus (`149` verified), Lean 4 (`0 sorryAx`), Kani (`20/20`), `@trusted-ts/vm` (`packages/vm/test/vm.test.mjs`), and all `contract/*.test.mjs` suites are 100% green.
