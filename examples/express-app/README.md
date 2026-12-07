# Sandboxed Express App Example (`trusted-ts` Box Contract v22)

This reference app runs an **Express-compatible middleware pipeline** written in TypeScript (`box/app/server.ts`) inside a zero-privilege `tts-box` sandbox (`grant: { read: [], write: [], env: [], net: false }`), fronted by a formally verified strict TypeScript gatekeeper (`policy.ts`).

## Architecture

```
Client HTTP/1.1 ──▶ tts-box edge listener (parse: "text" | "base64")
                        │
                        ▼
               policy.ts (verified tts actor)
                 • route allowlist & traversal denial
                 • sensitive header stripping (Authorization, X-Session-Secret, ...)
                 • Z3-proved counter invariants & __label taint isolation
                        │  caps.ask("web", "handleHttp", [req])
                        ▼
               web box (Linux or macOS sandbox, net: false)
                 • box/adapter.mjs   — zero-socket IncomingMessage / ServerResponse bridge
                 • box/app/server.ts — native Node 22.18+ TypeScript Express middleware
                 • node_modules/     — pinned npm dependencies (up to 64)
```

## Zero-Socket Stream Bridge

`box/adapter.mjs` builds real Node `http.IncomingMessage` and `http.ServerResponse` objects backed by an in-memory `node:stream` `Duplex` virtual socket and calls `app(req, res)` directly — opening **zero OS sockets** (`net: false`, `listen: false`). It preserves multiple `Set-Cookie` headers via `res.getHeader("set-cookie")` and supports raw binary `bodyBase64` payloads on `/binary` routes.

## Security Guarantees

- **Zero host filesystem access (`read: []`, `write: []`)**: compromised Express middleware or npm packages cannot read `/etc/shadow`, `~/.ssh`, or host files.
- **Zero host environment leakage (`env: []`)**: host-only secrets in `process.env` are completely stripped from the box.
- **Network and process isolation (`net: false`)**. The kernel blocks outbound connections and child processes through Landlock and seccomp-BPF on Linux or the local `macos-seatbelt` sandbox on macOS.
- **Canonical `.stamp` pinning**: `tts-box` pins `package-lock.json`, `adapter.mjs`, and every file under `box/app/**` into a single SHA-256 stamp verified at startup.

## Verify Policy & Run with Real npm (`express` + `marked`)

```bash
# 1. Type-check, unit-test, and formally prove the gatekeeper actor
tts check examples/express-app/policy.ts
tts test examples/express-app/policy.test.ts
tts prove examples/express-app/policy.ts

# 2. Pin real npm packages (express + marked) together with adapter.mjs & box/app/server.ts
STAMP=$(tts-box add examples/express-app/box express marked --adapter=examples/express-app/box/adapter.mjs)
tts-box audit examples/express-app/box --offline
tts-box install examples/express-app/box examples/express-app/box/installed

# 3. Update `boxes[0].lockfile` in manifest.json with $STAMP and serve
tts-box serve examples/express-app/manifest.json
```
