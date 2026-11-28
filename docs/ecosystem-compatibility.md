# Ecosystem & Framework Compatibility (`tts-box`)

`trusted-ts` splits your application into two tiers:

1. **Strict Policy / Coordination Actors (`tts`)**: Run on our custom deterministic TypeScript VM (no ambient OS, network, filesystem, or npm dependencies). You verify invariants and information-flow (`__label` taint) with `tts check`, `tts sim`, and `tts prove`.
2. **Sandboxed npm Boxes (`tts-box`)**: Run real Node.js frameworks and npm packages inside Linux **Landlock + seccomp-BPF + cgroup v2** sandboxes with `--ignore-scripts`, SHA-512 lockfile stamps, and zero ambient host access (`grant.net: false` by default).

Every entry below was tested live through `tts-box add` → `tts-box audit --offline` → `tts-box install` → `tts-box serve` with 4-way confinement probes (`/etc/shadow` read, host secret env, `/bin/sh` exec, and TCP egress all blocked).

---

## Verified Web Frameworks & API Stacks

| Framework / Stack | Bridge Pattern | Verified Features | Status |
|---|---|---|---|
| **Hono** (`hono`, `zod`, `@hono/zod-validator`) | Zero-socket WinterCG Fetch (`app.fetch`) — built into `tts-box init --template=hono` | Routing, HTML templates, multiple `Set-Cookie`, Zod validation, binary `bodyBase64`, live `streamSSE` (`streamHttp`), `Caps.kv` + `Caps.crypto` | **Verified** |
| **Express v5** (`express`, `zod`, `cookie-parser`, `marked`) | Zero-socket `VirtualSocket` (`IncomingMessage`/`ServerResponse`) — built into `tts-box init --template=express` | `express.json`, `express.urlencoded`, `express.raw`, `express.text`, `cookie-parser`, 4-arg error middleware, `res.redirect`, `204`, `trust proxy`, binary `Buffer`, chunked & SSE (`streamHttp`) | **Verified** |
| **Fastify** (`fastify`) | Zero-socket `fastify.inject(...)` | Plugins, `onRequest` hooks, AJV schema validation, zero open sockets | **Verified** |
| **Koa** (`koa`, `@koa/router`, `koa-bodyparser`) | Zero-socket `VirtualSocket` (`app.callback()`) | Router params, JSON body parsing, middleware chain | **Verified** |
| **tRPC** (`@trpc/server`, `zod`) | WinterCG `fetchRequestHandler` | Type-safe queries, mutations, Zod input validation | **Verified** |
| **React SSR** (`react`, `react-dom/server`) | Pure ESM / CJS render inside box | `renderToString` and `renderToReadableStream` | **Verified** |
| **Official MCP SDK** (`@modelcontextprotocol/sdk`, `zod`) | `InMemoryTransport` / host Streamable HTTP MCP | `McpServer` + `Client`, `listTools`, `callTool` (95 transitive deps) | **Verified** |

---

## Verified Libraries (Data, Auth, AI, Content, Imaging, WASM)

| Category | Packages Verified Live | Notes |
|---|---|---|
| **SQLite & ORMs** | `drizzle-orm` + `node:sqlite` (`DatabaseSync`), `better-sqlite3` (`:memory:` & file-backed), `kysely`, `sql.js` (WASM) | File-backed SQLite requires a `grant.write` directory; POSIX `fcntl` advisory locks (`F_GETLK`/`F_SETLK`/`F_SETLKW`/`F_OFD_*`) are allowed on Landlock-authorized descriptors |
| **Validation** | `zod`, `valibot`, `ajv` | V8 JIT codegen (`ajv`) works cleanly inside the sandbox |
| **Auth & Crypto** | `jose` (WebCrypto JWT/JWKS), `bcryptjs` | Pair with edge-isolated `Caps.crypto` for HMAC secrets that never enter the sandbox |
| **AI SDKs** | `openai`, `@anthropic-ai/sdk`, `ai` (Vercel AI SDK) | Construct clients & stream SSE via `streamBox`; route outbound API keys through manifest `http[]` edge headers or explicit `connectTcp` |
| **Content & Parsing** | `cheerio`, `markdown-it`, `marked`, `yaml`, `csv-parse`, `date-fns`, `ejs`, `handlebars`, `graphql`, `pino` | Static templates (`.html`, `.css`, `.sql`, `.svg`, `.md`, `.txt`, `.ejs`, `.hbs`, `.cjs`, `.wasm`) are supported directly inside `box/app/` (up to 256 files / 16 MiB) |
| **Binary & Native Addons** | `pdf-lib`, `sharp` (libvips C++), `better-sqlite3` (C++ N-API) | Prebuilt `.node` binaries bundled in read-only `node_modules/` load cleanly under `--ignore-scripts` + Landlock + seccomp |
| **Install / Lockfile / Offline Audit Verified** | `pg`, `ioredis`, `winston`, `axios`, `lodash`, `@prisma/client`, `lucide-react`, `better-auth` | Verified clean `tts-box add` + `audit --offline` + `install` with npm v11 lockfiles |

---

## Payload & App Asset Limits

- **HTTP / NDJSON payload size (`limits.maxLine`)**: Defaults to **`1 MiB` (`1048576` bytes)** in `tts-box` manifests (configurable via `"limits": { "maxLine": <1024..=16777216> }`, or per-listener via `listen[].maxBodyBytes`). Oversized requests return `413 Payload Too Large` with a JSON hint. Standalone `tts run` keeps its `64 KiB` `--line` default.
- **Box `app/` folder**: Supports up to **256 files**, nesting depth **8**, and **16 MiB** total across `.ts`, `.mts`, `.js`, `.mjs`, `.cjs`, `.json`, `.html`, `.css`, `.sql`, `.svg`, `.txt`, `.md`, `.wasm`, `.ejs`, and `.hbs`. Shell scripts, dotfiles, symlinks, and `node_modules` inside `app/` remain refused.
- **Multi-package boxes**: Passing 2+ package specs to `tts-box add` requires `--adapter=<file>` or an existing `adapter.mjs` (because a multi-package box has no single default entry point).

---

## Intentional Security Boundaries (By Design)

These behaviors are **enforced confinement guarantees**, not bugs:

1. **No child processes (`spawn EPERM`)**: Seccomp blocks `fork` / `vfork` / `execve`. Tools that spawn external binaries at runtime — such as `esbuild` (and `esbuild-wasm` on Node), Playwright/Puppeteer, or shell wrappers — cannot run inside a box. Pre-bundle assets during build or use in-process pure-JS / WebAssembly libraries.
2. **Landlock W^X on native caches (`@swc/core`)**: Writable directories granted via `grant.write` never receive `LANDLOCK_ACCESS_FS_EXECUTE`. Addons that copy a `.node` shared library into a writable cache directory and `dlopen()` it (such as `@swc/core`) are blocked by W^X. Prebuilt native addons that `dlopen()` directly from read-only `node_modules/` (such as `sharp` and `better-sqlite3`) work without scripts.
3. **No ambient network (`net: false`)**: Boxes get `ENOSYS` on `socket()` unless explicitly granted `connectTcp` / `net: true` — prefer routing external APIs through the strict policy actor's `Caps.http` so secrets never enter the sandbox.
4. **No JSX transpilation inside `app/`**: Node's native type-stripping runs `.ts` / `.mts` without a bundler, not `.tsx` / `.jsx`. Use `React.createElement` / `hono/html` or pre-compile JSX to `.mjs` before `tts-box install`.

---

## Reproducing the Gauntlet

Run the full 16-target live ecosystem suite against a release build:

```bash
cargo build --release --locked --bin tts --bin tts-box
node scripts/gauntlet/wave1.mjs
```
