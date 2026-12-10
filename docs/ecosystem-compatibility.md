# Ecosystem & Framework Compatibility (`tts-box`)

`trusted-ts` splits your application into two tiers:

1. **Strict Policy / Coordination Actors (`tts`)**: Run on our custom deterministic TypeScript VM (no ambient OS, network, filesystem, or npm dependencies). You verify invariants and information-flow (`__label` taint) with `tts check`, `tts sim`, and `tts prove`.
2. **Sandboxed npm Boxes (`tts-box`)**: Run real Node.js frameworks and npm packages inside Linux **Landlock + seccomp-BPF + cgroup v2 / container bounds** or macOS **`macos-seatbelt`** sandboxes with `--ignore-scripts`, SHA-512 lockfile stamps, built-in zero-glue `bridge.json` / `bridge.mjs` Fetch and Node-HTTP bridges (`tts-box cage`), and zero ambient host access (`grant.net: false` by default).

Every entry below was tested live through `tts-box add` → `tts-box audit --offline` → `tts-box install` → `tts-box serve` with 4-way confinement probes (`/etc/shadow` read, host secret env, `/bin/sh` exec, and TCP egress all blocked).

---

## Verified Full-Stack Meta-Frameworks & SSR

| Meta-Framework / Engine | Bridge & Artifact Pattern | Verified Features | Status |
|---|---|---|---|
| **Next.js** (`next@16`, `react`, `react-dom`) | Pre-build (`next build`) → `grant.read` (read-only app dir, `grant.write: []`) → `next({ dev: false }).getRequestHandler()` over `VirtualSocket` | App Router SSR, dynamic `/items/[id]`, `/api/*` Route Handlers (`GET`/`POST`), gzip compression, multiple `Set-Cookie`, `/_next/static/*` streaming chunks | **Verified** |
| **Astro** (`astro@7`, `@astrojs/node`) | Pre-build (`astro build`, `mode: "middleware"`) → copy `dist/` into `box/app/` (`grant.read: []`, `.stamp`-pinned) → `VirtualSocket` | SSR `.astro` pages, dynamic `[slug]` routes, JSON API endpoints, 331 transitive deps, zero host FS access | **Verified** |
| **SvelteKit** (`@sveltejs/kit@3`, `svelte@5`, `@sveltejs/adapter-node`) | Pre-build (`vite build`) → copy `build/` (excluding build-only `.vite/`) into `box/app/` (`grant.read: []`) → `Server.respond(Request)` Fetch bridge | Svelte 5 `$props()` SSR, `+page.server.js` load functions, `+server.js` JSON API, pre-compressed `.br`/`.gz` client assets | **Verified** |
| **TanStack Start & Ecosystem** (`@tanstack/react-start`, `@tanstack/react-router`, `@tanstack/react-query`, `@tanstack/react-table@9`) | Pre-build (`vite build`) → copy `dist/` into `box/app/` (`grant.read: []`) → `srv.fetch(Request)` Fetch bridge (or direct runtime SSR) | File-based SSR loaders, `QueryClient` prefetch + `dehydrate`/`HydrationBoundary`, memory-history dynamic routes, Table v9, 107 transitive deps | **Verified** |
| **React Router v7/v8 (Remix)** (`react-router@8`, `react`, `react-dom`) | Direct runtime WinterCG Fetch (`createStaticHandler` + `StaticRouterProvider`) | Loaders, `POST` actions, dynamic params, `renderToString` | **Verified** |
| **Vue 3 SSR** (`vue`, `@vue/server-renderer`, `vue-router`) | Direct runtime `createSSRApp` + `createMemoryHistory()` + `renderToString` | Multi-route SSR HTML rendering (71 transitive deps) | **Verified** |
| **Nuxt / Nitro Server Engine** (`h3@2`, `unstorage`, `ufo`, `defu`) | Direct runtime WinterCG Fetch (`app.fetch`) | Typed routing, JSON body parsing, in-memory `unstorage` | **Verified** |
| **Preact & SolidJS** (`preact`, `preact-render-to-string`, `solid-js`) | Direct runtime SSR | `renderToString` & reactive graph primitives | **Verified** |

---

## Verified Web Frameworks & API Stacks

| Framework / Stack | Bridge Pattern | Verified Features | Status |
|---|---|---|---|
| **Hono** (`hono`, `zod`, `@hono/zod-validator`, `hono/compress`) | Zero-glue built-in `bridge.json` (`"kind": "fetch"`) — built into `tts-box init --template=hono` and `tts-box cage` | Routing, HTML templates, multiple `Set-Cookie`, Zod validation, gzip/brotli `content-encoding` binary preservation (`bodyBase64`), live `streamSSE` (`streamBox` / `streamHttp`), `Caps.kv` + `Caps.crypto` | **Verified** |
| **Express v5** (`express`, `helmet`, `cors`, `compression`, `express-rate-limit`, `multer`, `busboy`, `cookie-parser`) | Zero-glue built-in `bridge.json` (`"kind": "node-http"`) — built into `tts-box init --template=express` and `tts-box cage` | `express.json`/`urlencoded`/`raw`/`text`, `helmet`, `cors`, `compression` (gzip `content-encoding` → `bodyBase64`), `express-rate-limit`, `multer`+`busboy` binary multipart uploads (`parse: "base64"`), `cookie-parser`, 4-arg error middleware, `res.redirect`, `204`, `trust proxy`, chunked & SSE (`streamBox` / `streamHttp`) | **Verified** |
| **Fastify** (`fastify`) | Zero-glue built-in `bridge.json` (`"kind": "node-http"`, `tts-box cage`) or `fastify.inject(...)` | Plugins, `onRequest` hooks, AJV schema validation, zero open sockets | **Verified** |
| **Koa** (`koa`, `@koa/router`, `koa-bodyparser`) | Zero-socket `VirtualSocket` (`app.callback()`) | Router params, JSON body parsing, middleware chain | **Verified** |
| **NestJS** (`@nestjs/core`, `@nestjs/common`, `@nestjs/platform-express`, `reflect-metadata`, `rxjs`) | Zero-socket `VirtualSocket` (`nestApp.getHttpAdapter().getInstance()`) | DI container, controllers/providers, RxJS observables, Express adapter (95 transitive deps) | **Verified** |
| **GraphQL Yoga** (`graphql-yoga`, `graphql`) | Zero-socket WinterCG Fetch (`yoga.fetch`) | Queries, mutations, variables, zero open sockets | **Verified** |
| **Apollo Server** (`@apollo/server`, `graphql`) | Zero-socket `executeHTTPGraphQLRequest` | Schema execution, `HeaderMap`, queries & mutations (110 transitive deps) | **Verified** |
| **tRPC** (`@trpc/server`, `zod`) | WinterCG `fetchRequestHandler` | Type-safe queries, mutations, Zod input validation | **Verified** |
| **React SSR** (`react`, `react-dom/server`) | Pure ESM / CJS render inside box | `renderToString` and `renderToReadableStream` | **Verified** |
| **Official MCP SDK** (`@modelcontextprotocol/sdk`, `zod`) | `InMemoryTransport` / host Streamable HTTP MCP | `McpServer` + `Client`, `listTools`, `callTool` (95 transitive deps) | **Verified** |

---

## Verified Libraries (Databases, Caching, Auth, Payments, Workers, WASM)

| Category | Packages Verified Live | Notes |
|---|---|---|
| **Networked DBs, Queues, Streaming & HTTP Clients (`grant.connectTcp`)** | `pg` + `drizzle-orm/node-postgres` (Simple & Extended PG v3), `mongoose` + `mongodb` (`OP_MSG`/BSON), `ioredis` (RESP2 + pipelines), `bullmq` + `ioredis` (Lua `SCRIPT LOAD`/`EVALSHA`), `kafkajs` (binary `ApiVersions`/`Metadata`/`Produce`), `mysql2` (v10 handshake + query), `ws` (RFC 6455) + `socket.io`, `nodemailer` (MIME + SMTP), `@aws-sdk/client-s3` (SigV4), `axios`, `undici`, `got`, `ky`, `superagent`, `node-fetch` | Port-scoped `grant.connectTcp: [port]` allows TCP to only the declared port(s) while blocking AWS IMDS (`169.254.169.254:80` → `EACCES`), decoy TCP (`EACCES`), and all UDP (`EPERM`). Use IP literals (`127.0.0.1`), or add `read: ["/etc/hosts", "/etc/nsswitch.conf"]` for `localhost` (see below). For BullMQ in native ESM, add both `bullmq` and `ioredis` and pass an explicit `new Redis(...)` client |
| **SQLite & ORMs** | `prisma@7` (`engineType = "client"`) + `@prisma/adapter-pg` + `pg`, `typeorm` + `reflect-metadata` + `sql.js`, `drizzle-orm` + `node:sqlite` (`DatabaseSync`), `better-sqlite3@13` (`:memory:` & file-backed), `kysely`, `sql.js` (WASM) | File-backed SQLite requires a `grant.write` directory; POSIX `fcntl` advisory locks (`F_GETLK`/`F_SETLK`/`F_SETLKW`/`F_OFD_*`) are allowed on Landlock-authorized descriptors. Note: `better-sqlite3@13` ships prebuilt `.node` binaries directly (works under `--ignore-scripts`), whereas older `better-sqlite3@12` (still pinned by `@prisma/adapter-better-sqlite3@7` and `typeorm`) requires a `postinstall` script — use `better-sqlite3@13`, `node:sqlite`, `sql.js`, or `@prisma/adapter-pg` + `pg` instead |
| **Auth, OAuth/OIDC, Crypto & Payments** | `better-auth` + `better-sqlite3` (migrations, signup, scrypt, `Set-Cookie`, sessions), `oauth4webapi` (PKCE/OIDC), `otpauth` (TOTP 2FA), `@noble/hashes`, `@noble/ciphers` (AES-GCM), `tweetnacl` (Ed25519), `stripe` (HMAC webhook verification + REST client), `jsonwebtoken`, `jose` (WebCrypto JWT/JWKS), `bcryptjs` | Pair with edge-isolated `Caps.crypto` / `http[]` headers so signing secrets never enter the sandbox |
| **Observability, Worker Threads & Logging** | `@sentry/node` (envelope transport over `connectTcp`), `@opentelemetry/{api,sdk-trace-base,exporter-trace-otlp-http}`, `winston`, `node:worker_threads`, `piscina` (verified up to 8 concurrent workers), `pino` + `pino.transport({ target: "pino/file" })` (`thread-stream` worker) | `/proc/self/stat` is readable by default so `process.memoryUsage()` works for `@sentry/node` and APMs while `/proc/1/stat`, `/proc/self/environ`, and `/proc/self/cgroup` stay blocked (`EACCES`). Worker threads inherit the parent's Landlock + seccomp + cgroup `pids.max` confinement (`limits.tasks`, default 64) |
| **Validation** | `zod`, `valibot`, `ajv` | V8 JIT codegen (`ajv`) works cleanly inside the sandbox |
| **AI SDKs** | `openai`, `@anthropic-ai/sdk`, `ai` (Vercel AI SDK) | Construct clients & stream SSE via `streamBox`; route outbound API keys through manifest `http[]` edge headers or explicit `connectTcp` |
| **Content, Templates & Utilities** | `cheerio`, `markdown-it`, `marked`, `yaml`, `csv-parse`, `date-fns`, `ejs`, `handlebars`, `nunjucks`, `@mdx-js/mdx`, `unified`, `remark-gfm`, `rehype-stringify`, `shiki` (Oniguruma WASM), `tailwindcss@4`, `postcss`, `autoprefixer`, `zustand`, `immer`, `clsx`, `tailwind-merge`, `class-variance-authority`, `lucide-react`, `i18next`, `sanitize-html`, `lodash`, `semver`, `ms`, `chalk`, `debug`, `luxon`, `dayjs` (ICU timezones), `nanoid`, `uuid`, `dotenv`, `superjson` | Static templates, fonts, images, pre-compressed `.br`/`.gz` assets & configs are supported directly inside `box/app/` (up to 256 files / 16 MiB) |
| **Spreadsheets, PDF, Imaging & WASM** | `exceljs` (193 deps, `.xlsx` round-trip), `jszip`, `pdf-lib`, `sharp` (libvips C++), `satori` (Yoga WASM) + `@resvg/resvg-wasm` (SVG → PNG), `better-sqlite3@13` (C++ N-API) | Prebuilt `.node` binaries bundled in read-only `node_modules/` load cleanly under `--ignore-scripts` + Landlock + seccomp |
| **Supply-Chain Defense** | Live malicious `preinstall`/`postinstall` tarballs (backend, SSR UI widget, and cloud/DB SDK) + 11 runtime exfil/tamper vectors (`~/.ssh`, `~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, `~/.pgpass`, `~/.npmrc`, `/etc/shadow`, `.git/config`, host env, AWS IMDS `169.254.169.254:80`, read-only dist tamper, outside-write, `/bin/sh`, decoy TCP, UDP) | Lifecycle scripts never execute (`--ignore-scripts`), and all runtime escape attempts are blocked by Landlock + seccomp while legitimate SSR/S3 requests still succeed |

---

## Payload, Meta-Framework Deployment & App Asset Limits

- **HTTP / NDJSON payload size (`limits.maxLine`)**: Defaults to **`1 MiB` (`1048576` bytes)** in `tts-box` manifests (configurable via `"limits": { "maxLine": <1024..=16777216> }`, or per-listener via `listen[].maxBodyBytes`). Oversized requests return `413 Payload Too Large` with a JSON hint. Unless explicitly overridden in `flags`, `tts-box` automatically scales in-process `tts-engine`'s `--alloc` (`max(1 MiB, 4 * maxLine)`) and `--cap` (`max(4 MiB, 8 * maxLine)`) so large UTF-8 and Base64 uploads/downloads fit in UTF-16 actor memory. Standalone `tts run` keeps its `64 KiB` `--line` default.
- **`localhost` resolution under `grant.connectTcp`**: Per `contract/boxes.md`, network grants never implicitly grant host files. Connecting to `127.0.0.1` works with `read: []`; if your client uses `localhost` (e.g. `postgres://...@localhost:5432/db` or `redis://localhost:6379`), grant `"read": ["/etc/hosts", "/etc/nsswitch.conf"]` (no `net: true` or UDP DNS required). For external hostnames under `net: true`, also grant `"/etc/resolv.conf"`.
- **Meta-framework deployment patterns (`box/app/` vs `grant.read`)**:
  - **Self-contained `.stamp`-pinned bundle (`box/app/`, `grant.read: []`)**: Best for **Astro**, **SvelteKit**, and **TanStack Start**. Copy `dist/` or `build/` directly into `box/app/` (strip build-time `.vite/` metadata directories since hidden dot-entries are refused). Node resolves bare package imports straight from the box's locked `installed/node_modules/` with zero host FS exposure.
  - **Read-only artifact mount (`grant.read`, `grant.write: []`)**: Best for **Next.js** (`.next/` uses dotdirs and often exceeds `16 MiB`). Avoid mounting a nested `dist/` folder via `grant.read` if an ungranted parent folder contains `package.json` or `node_modules/` — Node's ESM resolver walks upward and fails with `ERR_INVALID_PACKAGE_CONFIG` (`EACCES`) on ungranted parent directories.
- **Box `app/` folder**: Supports up to **256 files**, nesting depth **8**, and **16 MiB** total across `.ts`, `.mts`, `.js`, `.mjs`, `.cjs`, `.json`, `.html`, `.css`, `.sql`, `.svg`, `.txt`, `.md`, `.wasm`, `.ejs`, `.hbs`, `.njk`, `.pug`, `.yaml`, `.yml`, `.map`, `.ttf`, `.otf`, `.woff`, `.woff2`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.ico`, `.avif`, `.xml`, `.webmanifest`, `.br`, and `.gz`. Shell scripts, executables, dotfiles, symlinks, and `node_modules` inside `app/` remain refused.
- **Multi-package boxes**: Passing 2+ package specs to `tts-box add` requires `--adapter=<file>`, an existing `adapter.mjs`, or an existing `bridge.json` (because a multi-package box has no single default entry point). To wrap an existing Fetch/Hono, Express, Fastify, or built Next.js app with zero hand-written glue, run `tts-box cage <app-dir> --out=<dir>`.

---

## Intentional Security Boundaries (By Design)

These behaviors are **enforced confinement guarantees**, not bugs:

1. **No child processes (`spawn EPERM`)**: Seccomp blocks `fork` / `vfork` / `execve`. Tools that spawn external binaries at runtime — such as `esbuild` (and `esbuild-wasm` on Node), Playwright/Puppeteer, or shell wrappers — cannot run inside a box. Pre-bundle assets during CI build (`next build`, `astro build`, `vite build`) or use in-process pure-JS / WebAssembly libraries.
2. **Landlock W^X on native caches (`@swc/core`)**: Writable directories granted via `grant.write` never receive `LANDLOCK_ACCESS_FS_EXECUTE`. Addons that copy a `.node` shared library into a writable cache directory and `dlopen()` it (such as `@swc/core`) are blocked by W^X. Prebuilt native addons that `dlopen()` directly from read-only `node_modules/` (such as `sharp` and `better-sqlite3`) work without scripts.
3. **No ambient network (`net: false`)**: Boxes get `ENOSYS` on `socket()` unless explicitly granted `connectTcp` / `net: true` — prefer routing external APIs through the strict policy actor's `Caps.http` so secrets never enter the sandbox.
4. **Strict `--allow-remote=none` during `tts-box add` / `install`**: Per `contract/boxes.md`, `tts-box` passes `--allow-remote=none` to npm. In upstream npm 11, packages whose transitive graph declares `bundleDependencies` (such as `@tailwindcss/postcss` via optional `@tailwindcss/oxide-wasm32-wasi`) can trigger npm Arborist `EALLOWREMOTE` when it passes a registry tarball URL to `pacote.extract`. Pre-compile CSS in CI (standard for Next.js/Astro/SvelteKit) or use `tailwindcss` core directly.
5. **No JSX transpilation inside `app/`**: Node's native type-stripping runs `.ts` / `.mts` without a bundler, not `.tsx` / `.jsx`. Use `React.createElement` / `hono/html` or pre-compile JSX in CI before `tts-box install`.
6. **Zero ambient `HOME` (AWS SDK v3 / `@smithy/core`)**: Because `grant.env` strips `HOME`, `os.homedir()` falls back to `/etc/passwd` (`EACCES`). For AWS SDK v3 clients (`@aws-sdk/client-s3`, etc.) that call `os.homedir()` at client construction even with explicit credentials, set `process.env.HOME ??= "/nonexistent";` at the top of `adapter.mjs` before importing `@aws-sdk/*` so zero host `$HOME` or `~/.aws/credentials` are exposed.
7. **Prisma query-engine binary**: Prisma's legacy Rust binary query engine spawns a child process (blocked by seccomp). Use Prisma 7 with `engineType = "client"` (pre-generated into `box/app/` during CI) paired with a pure-JS driver adapter such as `@prisma/adapter-pg` + `pg` over `grant.connectTcp` (or Prisma 8's `prisma contract emit`).

---

## Verified Multi-Tier Production Architectures (Wave 4)

Every pattern below was verified end to end combining Z3/taint-verified `tts` policy actors with multiple simultaneously isolated `tts-box` stacks:

| Multi-Tier Architecture | Verified Capabilities & Guarantees |
|---|---|
| **Two-Tier SaaS Commerce** | Z3 + `__label<"secret">` taint policy actor + `Caps.kv` idempotency + edge `Caps.crypto` (`hmacSign`) + `--db` SQLite WAL + **`SIGKILL` crash & restart recovery** + `tts-box wal verify --json` (`integrity: "ok"`) coordinating an isolated `better-sqlite3`/`drizzle-orm` DB box (`grant.write`) and an isolated `hono`/`zod` UI box (`grant.write: []`, cross-box isolation verified) |
| **Auth + Postgres Gateway (`Caps.peer`)** | Two strict `tts` actors (`gateway` + `audit`, Z3-proved `allowed + denied === total`) + two isolated boxes (`better-auth` SQLite box + `pg` over `grant.connectTcp`); unauthenticated requests blocked in `tts` (`401`, zero Postgres queries); cross-box `EACCES` isolation verified |
| **Guarded AI Assistant (Edge Secrets + SSE)** | Z3-proved quota invariant (`used <= limit`) + edge `Caps.http` secret header injection (`headers: { "x-api-key": { env: "..." } }`, secret never enters any Node box) + Hono `streamBox` live SSE + `429` enforcement |
| **Astro 7 SSR Production Ops** | Pre-built Astro 7 in `box/app/` (`grant.read: []`) + `tts-box doctor --json` + host-edge CORS preflight (`204`) & `rateLimit` + `/readyz` & `/metrics` (`tts_box_http_requests_total`, `tts_box_box_restarts_total`) + live `process.exit(1)` crash (`502`) → automatic `.stamp`-verified supervision restart → `200` recovery |
| **Scheduled Workers + SMTP** | `manifest.schedule` (`everyMs`, `startImmediately`) driving an isolated `piscina` worker-pool box (`grant.net: false`) + a separate `nodemailer` SMTP box (`grant.connectTcp`) |
| **Developer Workflow** | Multi-module `tts check` / `test --compare-node` / `sim` / `prove` (including loop-free `Number.isInteger` / `Number.isSafeInteger` invariants), `tts-box init --template=hono\|express`, and `tts-box dev` checked reload (keeps last-known-good server alive on broken edits) |

---

## Strict `tts` Policy Authoring Quick Reference

- **Multi-box `Caps.ask`**: `tts` forbids duplicate method names inside `interface Caps`, so actors talking to multiple boxes declare a single union signature:
  ```ts
  interface Caps {
    ask(box: "db" | "web", fn: string, args: Req[]): Promise<BoxAns>;
  }
  ```
- **Canonical `Caps` wire return shapes** (omitting fields like `base64?: string` or `headers: [string, string][]` causes the host's runtime answer check to return `{ error: "bad_answer" }`):
  ```ts
  // Caps.kv
  type KvAns =
    | { readonly ok: { readonly value?: string | null; readonly existed?: boolean; readonly keys?: string[] } }
    | { readonly error: string };

  // Caps.crypto (hmacSign / hmacVerify / sha256 / ctEqual)
  type CryptoAns =
    | { readonly ok: { readonly hex?: string; readonly base64?: string; readonly valid?: boolean } }
    | { readonly error: string };

  // Caps.http (origin matches manifest http[].name; edge headers injected by host)
  type HttpCapAns =
    | { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } }
    | { readonly error: string };
  ```
- **Actor state `start` export**: Test and helper modules may import pure helpers, `handle`, and `invariant` from an actor module, but may not import `start` (construct test states directly instead).

---

## Verified Load, Chaos, Concurrency & Soak Guarantees

| Stress / Chaos Scenario | Verified Capabilities & Guarantees |
|---|---|
| **Sustained HTTP Concurrency & Leak Soak** | 2,000 concurrent requests across `Caps.kv` + sandboxed Hono box (`~10k RPS`, zero host FD leak, bounded RSS) |
| **SSE Backpressure & Mid-Stream Disconnect Storm** | 20 full SSE streams + 30 abrupt TCP `RST` mid-stream disconnects with zero leaked SSE slots or host FDs |
| **Slowloris & Malformed HTTP Fuzzing** | 16 trickling Slowloris sockets + 12 malformed/smuggling/NUL/oversize payloads rejected cleanly (`400`/`413`) with zero honest-traffic latency impact |
| **Live `SIGHUP` Reload Under Traffic** | Zero-downtime TLS cert rotation + fail-closed rejection of invalid PEM/CIDR + live CIDR allowlist enforcement (`403`) |
| **Online WAL Compaction & `SIGKILL` Chaos** | 4× consecutive `SIGKILL` crashes across 8 online WAL compactions, `Caps.kv` + `Caps.http` checkpoints, with `tts-box wal verify --json` (`integrity: "ok"`) after every crash |
| **Box Crash Flap & Circuit-Breaker Storm** | Supervision restarts bounded by `restart.max` then permanently tripped (`/readyz` → `503`, `box_dead`, host alive) |
| **Concurrent Large-Payload Uploads** | 30× 512 KiB concurrent Base64 + gzip + SHA-256 round-trips without `End::Memory` DoS (dead CPS captures pruned statically) + oversize `413` enforcement |
| **Multi-Tenant Pool Churn & Fairness** | 500 concurrent pool actors evicted cleanly (`liveActors: 1`) alongside 4 fuel-burning hogs without starving honest tenants |

---

## Verified Adversarial Security & Prover/VM Soundness Guarantees

| Red-Team / Soundness Scenario | Verified Guarantees |
|---|---|
| **Linux Sandbox Escape Red Team** | 16/16 escape probes blocked (RO write, self-overwrite of `entry.mjs`/`adapter.mjs`, symlinks, hardlinks, `../` traversal, `/proc/1/environ`, `/proc/self/root`, `/etc/shadow`, `0` leaked regular FDs, `/bin/sh` exec, `process.kill(ppid)` `Scope::Signal`, TCP/UDP/`AF_UNIX` fs & abstract sockets, **`worker_threads.Worker` confinement inheritance**, and `connectTcp` port-pinning) |
| **Supply-Chain, `.stamp` & OSV Audit** | Malicious `preinstall`/`postinstall` & `.bin` links neutralized (`--ignore-scripts --no-bin-links`); `app/` symlink & tampered `package-lock.json` rejected; startup & **mid-run `.stamp` tampering** blocks supervision restart (`box_dead`); `tts-box audit` catches advisories via `--osv-file` / loopback `--osv-url` and refuses non-loopback `http://` |
| **Edge Auth, XFF Anti-Spoofing & Smuggling** | Bearer & HMAC-SHA256 `env`/`prevEnv` rotation + `stripHeader: true`, duplicate/tampered header `401`, right-to-left `X-Forwarded-For` anti-spoofing (`403`), IPv4-mapped IPv6 shared rate-limit buckets (`429`), CRLF response-header smuggling (`502`), and raw CL.TE dual-header smuggling (`400`) |
| **Outbound `Caps.http` SSRF & Circuit Breaker** | Post-DNS `blocked_address` on loopback (`allowPrivate: false`) & AWS IMDS (`169.254.169.254`), path traversal & CRLF header injection blocked, edge-injected secret protected, `302` redirects not auto-followed, idempotent-only `GET` retry, circuit-breaker trip (`circuit_open`) + half-open recovery, oversize body rejected (`too_large`) |
| **MCP Security (Streamable HTTP + Stdio)** | `/mcp` Bearer rotation, evil `Origin` CSRF guard (`403`), 128-bit `Mcp-Session-Id` lifecycle + `DELETE` `204`, closed JSON Schema (`additionalProperties: false`) derivation & enforcement, and stdio `tts-box mcp` JSON-RPC 2.0 session |
| **`tts prove` Taint & Invariant Soundness** | 21/21 adversarial `__label` exfiltration vectors caught (including fixed-point multi-hop loops, `switch` fallthrough, `break`/`continue`/`throw` strong-update erasure, `Map`/`Set`, `Object.*`, `Array.map`, `btoa`, `Caps.http`/`Caps.peer`), sanitizer audit in `--cert`, deterministic cold/warm `--cache`, and 4/4 broken invariants falsified |
| **VM NFA ReDoS, `__proto__` & Bomb Isolation** | 3 classic ReDoS regexes on 5,000 chars finish in `4 ms` (linear-time Thompson NFA); closed `parse: "json"` rejects `__proto__`/`__tts_frames` (`400`); VM `JSON.parse` across `await` safe; `--depth` & `--cap` bombs isolated to offending actor (`502`) |
| **WAL Backup, Replay, Templates & Packaging** | Live online `tts-box wal backup` → `wal verify --json` (`integrity: "ok"`), full & point-in-time `--to-seq` `replay`, all 5 `tts-box init` templates (`basic`/`webhook`/`mcp`/`hono`/`express`) pass `check`/`test`/`prove`, and `scripts/package-release.sh --skip-build` passes `sha256sum -c` |

---

## Reproducing the Gauntlet

Run the full Wave 1 (16-target), Wave 2 (18-target), Wave 3 (13-target), Wave 4 (6-scenario multi-tier production), Wave 5 (12-target data/realtime/cloud/observability), Wave 6 (8-scenario load/chaos/fuzz/soak), and Wave 7 (8-scenario red-team security & prover/VM soundness) live suites against a release build:

```bash
cargo build --release --locked --bin tts --bin tts-box
node scripts/gauntlet/wave1.mjs
node scripts/gauntlet/wave2.mjs
node scripts/gauntlet/wave3.mjs
node scripts/gauntlet/wave4.mjs
node scripts/gauntlet/wave5.mjs
node scripts/gauntlet/wave6.mjs
node scripts/gauntlet/wave7.mjs
```
