# 15-Minute Hands-On v0.24.0 Evaluation Playbook

This copy-paste walkthrough lets a human maintainer personally verify every `trusted-ts` `v0.24.0` (Slice 24 — Engine Contract v20 / Box Contract v23: host-brokered durable `Caps.kv` WAL stores, edge-isolated `Caps.crypto` SHA-256 / `ctEqual` / HMAC-SHA256 with `prevEnv` rotation & secret scrubbing, and 26-family `/metrics`, building on URI/Base64, linear-time ReDoS-proof `RegExp`, multi-dep + `app/*.ts` boxes, `parse: "base64"` & `bodyBase64` binary HTTP, and sandboxed Hono/Express reference services) capability in **15 minutes** on a Linux host (Steps 1–2 and all three `boxes: []` production reference services — `examples/payments-webhook`, `examples/tenant-mcp-hub`, and `examples/edge-tls-gateway` — also run natively on macOS; Steps 3–5 and `examples/hono-api` / `examples/express-app` include Linux Landlock/seccomp npm boxes).

## Prerequisites (1 min)

Run from the repository root with Rust (`rust-toolchain.toml`), Node `24.20.0`, Z3 (`z3` on `PATH`), `curl`, `jq`, and (for Steps 3–5) Linux Landlock v6+ with user `systemd` cgroup v2 delegation:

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

target/release/tts prove /tmp/tts-lab/broken_invariant.ts ; echo "exit=$?"
```

**Expected (`exit=1`)**: `FALSIFIED obligation inductive_invariant` at `/tmp/tts-lab/broken_invariant.ts:5:10` with a VM-confirmed counterexample (e.g., `state: {"balance":1}`, `msg: {"op":"withdraw","amount":2}`, `vm confirm: {"id":2,"error":"invariant_violated"}`).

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

# 4d. Readiness probe + Prometheus telemetry (all 23 tts_box_* metric families incl. schedule ticks & duration histogram)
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

## `v0.23.0` Hands-On Verification Checklist

Verify that every item below passes for `v0.23.0` (Slice 23 hardening over Engine Contract v19 / Box Contract v22):

- [ ] **CLI, `doctor`, 4-File Scaffolding, 3 Cross-Platform Reference Apps, `tts check --json`, `tts test --jobs` & `--cache` / `--sarif`**: `tts --help`, `tts-box --help`, 40-char SHA `--version`, `tts-box doctor [--json] [<manifest>]`, `tts-box status` (`landlock >= 6` on Linux; `exit 2` off Linux), `tts-box init` (`basic`, `webhook`, `mcp`), and the 3 production reference services (`examples/payments-webhook`, `examples/tenant-mcp-hub`, `examples/edge-tls-gateway`) plus the 2 sandboxed web-framework services (`examples/hono-api`, `examples/express-app`) pass `tts check --json` + `tts test --jobs=4 --compare-node` + `tts sim` + `tts prove --jobs=2 --json --sarif=... --cache=... --cert=...` (`tts-prove-cache-v9`).
- [ ] **Verifier Negative Controls**: `tts prove` rejects planted `invariant(state)`, uncaught `throw` / uncatchable `unsupported`-in-`try` (including `do … while`, labelled `break`/`continue`, and `try`/`catch`/`finally` across `await` in `export async function handle`), and `__label` taint violations (`exit 1`) with accurate `<file>:<line>:<col>` diagnostics and SARIF `TTS001`–`TTS005` findings (and never caches non-`VERIFIED` results).
- [ ] **Supply-Chain & Box Sandbox**: `tts-box add`, `tts-box audit` (blocking `MAL-*` with `exit 1`), and `tts-box install` succeed under Landlock + seccomp.
- [ ] **Live Daemon, `listen[].routes` Per-Route `auth` & `rateLimit` Overrides, Fail-Closed `SIGHUP` TLS + CIDR Reload, Durable Single-Flight `schedule[]`, Spoof-Proof `listen[].trustedProxies`, `listen[].allowCidrs` Header-Stage Precedence, `listen[].hsts`, `http[].keepAlive`, `http[].retry`, `http[].circuitBreaker`, `limits.compactEvery`, `prevEnv`, `cors`, `maxBodyBytes`, `timeoutMs`, `X-Request-Id`, `traceparent`, MCP & Admin**: `tts-box serve --db=... --log-format=json` (including headless `listen: []` worker daemons with `schedule[]`) resolves client IPs right-to-left via `listen[].trustedProxies` (ignoring `X-Forwarded-For` from untrusted socket peers), enforces `listen[].allowCidrs` (`403` `ip_denied`, `tts_box_http_ip_denied_total`) immediately on HTTP headers before buffering/decoding request bodies (`maxBodyBytes`), `cors`, `auth`, `rateLimit`, and `routes`, dispatches `"http"` requests via `listen[].routes` longest path-segment prefix matching with per-route `auth` & `rateLimit` overrides (`null` bypass, `Override` dedicated credentials/token buckets, and listener-level `401` before `404` `not_found` on unmatched paths), handles `listen[].cors` preflight `OPTIONS` (`204`/`403`) before `auth` and `rateLimit`, emits `Strict-Transport-Security` on TLS-only `listen[].hsts` HTTPS listeners, enforces `413` on `listen[].maxBodyBytes`, `401` on bad auth vs `200` on dual-secret `env`/`prevEnv` HMAC/Bearer calls, `429` on shared and bounded per-IP `rateLimit` (`key: "global" | "ip"`, `maxKeys`) bursts without touching actors, single-flight WAL-durable `schedule[]` recurring ticks (`{"from":"schedule","name","tick"}`, `"schedule_tick"` JSON logs), per-origin `http[].keepAlive` connection pooling (`tts_box_http_outbound_pool_reuses_total`) with atomic `SIGHUP` pool flush and dispatch-time `tls_gen` pool guard across retries, bounded idempotent `http[].retry` (`tts_box_http_outbound_retries_total`), per-origin `http[].circuitBreaker` (`circuit_open` fast-fail with zero network I/O, `tts_box_http_outbound_circuit_open_total`, `tts_box_http_outbound_circuits_open`), online non-blocking `limits.compactEvery` WAL auto-compaction (`tts_box_wal_compactions_total`, `"wal_compact"` JSON log event), per-origin `http[].timeoutMs`, end-to-end `X-Request-Id` echo/generation and W3C `traceparent` correlation/forwarding, Streamable HTTP MCP `2025-03-26`, fail-closed `SIGHUP` reload of inbound/outbound TLS PEMs and `listen[].allowCidrs` & `listen[].trustedProxies`, and accurate `/healthz`, `/readyz`, and 23-family `/metrics` (`tts_box_schedule_ticks_total`, `tts_box_http_request_duration_seconds` histogram, `tts_box_wal_bytes`).
- [ ] **Online Backup, Auto-Compaction, `wal verify`, Crash Durability, Schedule Tick Continuity & Replay**: `tts-box wal backup` snapshots live state online (`VACUUM INTO`), `limits.compactEvery` prunes superseded WAL turns online via `PRAGMA wal_checkpoint(PASSIVE)` while preserving `wal_meta` `schedule:<name>` monotonic tick counters, `tts-box wal verify --json` validates `PRAGMA integrity_check` + deterministic replay + snapshots, `kill -9` + restart loses zero committed turns and resumes `tick` numbering without gaps or duplicates, and `wal status`, `wal compact`, and `replay` agree byte-for-byte on actor state.
- [ ] **Full Release Gates**: CI (`.github/workflows/ci.yml` on Ubuntu & macOS), `>= 90%` `llvm-cov`, `cargo atlas`, `deslop-please --allow .deslop-please.allow`, `@tsmodel` (`6/6`), Verus (`143` verified), Lean 4 (`0 sorryAx`), Kani (`18/18`), `tests/slice23_v022_fuzz_and_redteam.rs`, and external `trusted-ts-checks` `slices/22/conformance.mjs` (`42/42`) are 100% green.
