# Sandboxed Express App Example (`trusted-ts` Box Contract v32)

This reference app runs an **Express-compatible middleware pipeline** written in TypeScript (`box/app/server.ts`) inside a zero-privilege `tts-box` sandbox (`grant: { read: [], write: [], env: [], net: false }`) using the built-in zero-glue `bridge.json` bridge (zero `adapter.mjs`), fronted by a formally verified strict TypeScript gatekeeper (`policy.ts`).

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
                 • box/bridge.json   — built-in hardened VirtualSocket bridge config
                 • box/app/server.ts — native Node 24+ TypeScript Express middleware
                 • node_modules/     — pinned npm dependencies (up to 64)
```

## Zero-Glue VirtualSocket Bridge

`box/bridge.json` declares `{"kind":"node-http","entry":"app/server.ts"}`. During `tts-box install`, `tts-box` stages the built-in `bridge.mjs` alongside `entry.mjs`, which constructs real Node `http.IncomingMessage` and `http.ServerResponse` objects over an in-memory `VirtualSocket` Duplex stream and invokes `app(req, res)` directly — opening **zero OS sockets** (`net: false`, `listen: false`).

## Security Guarantees

- **Zero host filesystem access (`read: []`, `write: []`)**: compromised Express middleware or npm packages cannot read `/etc/shadow`, `~/.ssh`, or host files.
- **Zero host environment leakage (`env: []`)**: host-only secrets in `process.env` are completely stripped from the box.
- **Network and process isolation (`net: false`)**: the kernel blocks outbound connections and child processes through Landlock and seccomp-BPF on Linux or `macos-seatbelt` on macOS.
- **Domain-separated `.stamp` pinning**: `tts-box` pins `package-lock.json`, `bridge.json`, and every file under `box/app/**` into a single SHA-256 stamp verified at startup.

## Verify Policy & Run with Real npm (`express` + `marked`)

```bash
tts check examples/express-app/policy.ts
tts test examples/express-app/policy.test.ts
tts prove examples/express-app/policy.ts

tts-box add examples/express-app/box express marked --manifest=examples/express-app/manifest.json --box=web
tts-box audit examples/express-app/box --offline
tts-box install examples/express-app/box examples/express-app/box/installed
tts-box serve examples/express-app/manifest.json
```
