# Sandboxed Hono API Example (`trusted-ts` Box Contract v32)

This reference app runs a **Hono-style WinterCG Fetch router** written in TypeScript (`box/app/routes.ts`) inside a zero-privilege `tts-box` sandbox (`grant: { read: [], write: [], env: [], net: false }`) using the built-in zero-glue `bridge.json` bridge (zero `adapter.mjs`), fronted by a formally verified strict TypeScript gatekeeper (`policy.ts`).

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
                 • box/bridge.json   — built-in WinterCG Fetch bridge config
                 • box/app/routes.ts — native Node 24+ TypeScript routes
                 • node_modules/     — pinned npm dependencies (up to 64)
```

## Zero-Glue Fetch Bridge

`box/bridge.json` declares `{"kind":"fetch","entry":"app/routes.ts"}`. During `tts-box install`, `tts-box` stages the built-in `bridge.mjs` alongside `entry.mjs`, which constructs a standard Web `Request` from the framed IPC payload and invokes `await app.fetch(req)` directly in memory — opening **zero sockets** (`net: false`, `listen: false`).

## Security Guarantees

- **Zero host filesystem access (`read: []`, `write: []`)**: compromised middleware or transitive dependencies cannot read `/etc/shadow`, `~/.ssh`, or host secrets.
- **Zero host environment leakage (`env: []`)**: host-only environment variables are never exposed inside the box.
- **Network and process isolation (`net: false`)**: the kernel blocks outbound connections and child processes through Landlock and seccomp-BPF on Linux or `macos-seatbelt` on macOS.
- **Domain-separated `.stamp` pinning**: `tts-box` pins `package-lock.json`, `bridge.json`, and every file under `box/app/**` into a single SHA-256 stamp verified at startup.

## Verify Policy & Run with Real npm (`hono` + `zod`)

```bash
tts check examples/hono-api/policy.ts
tts test examples/hono-api/policy.test.ts
tts prove examples/hono-api/policy.ts

tts-box add examples/hono-api/box hono zod --manifest=examples/hono-api/manifest.json --box=web
tts-box audit examples/hono-api/box --offline
tts-box install examples/hono-api/box examples/hono-api/box/installed
tts-box serve examples/hono-api/manifest.json
```
