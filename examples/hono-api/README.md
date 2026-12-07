# Sandboxed Hono API Example (`trusted-ts` Box Contract v22)

This reference app runs a **Hono-style WinterCG Fetch router** written in TypeScript (`box/app/routes.ts`) inside a zero-privilege `tts-box` sandbox (`grant: { read: [], write: [], env: [], net: false }`), fronted by a formally verified strict TypeScript gatekeeper (`policy.ts`).

## Architecture

```
Client HTTP/1.1 ──▶ tts-box edge listener (parse: "text" | "base64")
                        │
                        ▼
               policy.ts (verified tts actor)
                 • route allowlist & traversal denial
                 • sensitive header stripping (Authorization, X-API-Key, ...)
                 • Z3-proved counter invariants & __label taint isolation
                        │  caps.ask("web", "handleHttp", [req])
                        ▼
               web box (Linux or macOS sandbox, net: false)
                 • box/adapter.mjs  — zero-socket WinterCG Fetch bridge
                 • box/app/routes.ts — native Node 22.18+ TypeScript routes
                 • node_modules/    — pinned npm dependencies (up to 64)
```

## Zero-Socket Fetch Bridge

`box/adapter.mjs` constructs a standard Web `Request` from the JSON-line RPC payload and invokes `await app.fetch(req)` directly in memory — opening **zero sockets** (`net: false`, `listen: false`). Binary routes (`parse: "base64"`) decode `bodyBase64` into raw bytes and return non-text `Response` payloads via `bodyBase64`, while preserving repeated `Set-Cookie` response headers via `res.headers.getSetCookie()`.

## Security Guarantees

- **Zero host filesystem access (`read: []`, `write: []`)**: compromised middleware or transitive dependencies cannot read `/etc/shadow`, `~/.ssh`, or host secrets.
- **Zero host environment leakage (`env: []`)**: host-only environment variables are never exposed inside the box.
- **Network and process isolation (`net: false`)**. The kernel blocks outbound connections and child processes through Landlock and seccomp-BPF on Linux or the local `macos-seatbelt` sandbox on macOS.
- **Canonical `.stamp` pinning**: `tts-box` pins `package-lock.json`, `adapter.mjs`, and every file under `box/app/**` into a single SHA-256 stamp verified at startup.

## Verify Policy & Run with Real npm (`hono` + `zod`)

```bash
# 1. Type-check, unit-test, and formally prove the gatekeeper actor
tts check examples/hono-api/policy.ts
tts test examples/hono-api/policy.test.ts
tts prove examples/hono-api/policy.ts

# 2. Pin real npm packages (hono + zod) together with adapter.mjs & box/app/routes.ts
STAMP=$(tts-box add examples/hono-api/box hono zod --adapter=examples/hono-api/box/adapter.mjs)
tts-box audit examples/hono-api/box --offline
tts-box install examples/hono-api/box examples/hono-api/box/installed

# 3. Update `boxes[0].lockfile` in manifest.json with $STAMP and serve
tts-box serve examples/hono-api/manifest.json
```
