#!/usr/bin/env node

import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const root = process.cwd();
let ttsBin = path.join(root, "target/release/tts");
let ttsBoxBin = path.join(root, "target/release/tts-box");
let minutes = 5;
let concurrency = 16;
let steadyMinutes = 0;
let seed = 20261201;
let jsonOut = null;

for (const arg of process.argv.slice(2)) {
  if (arg.startsWith("--tts=")) ttsBin = path.resolve(arg.slice(6));
  else if (arg.startsWith("--tts-box=")) ttsBoxBin = path.resolve(arg.slice(10));
  else if (arg.startsWith("--minutes=")) minutes = Number(arg.slice(10));
  else if (arg.startsWith("--concurrency=")) concurrency = Number(arg.slice(14));
  else if (arg.startsWith("--steady-minutes=")) steadyMinutes = Number(arg.slice(17));
  else if (arg.startsWith("--seed=")) seed = Number(arg.slice(7)) >>> 0;
  else if (arg.startsWith("--json=")) jsonOut = path.resolve(arg.slice(7));
  else {
    console.error(`unknown arg: ${arg}`);
    process.exit(2);
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function makeRng(initSeed) {
  let a = initSeed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function runSync(bin, args, opts = {}) {
  const t0 = performance.now();
  const r = spawnSync(bin, args, {
    encoding: "utf8",
    timeout: opts.timeoutMs ?? 300_000,
    env: { ...process.env, ...(opts.env ?? {}) },
    cwd: opts.cwd,
  });
  return {
    code: r.status,
    stdout: (r.stdout ?? "").trim(),
    stderr: (r.stderr ?? "").trim(),
    ms: Math.round(performance.now() - t0),
  };
}

function runAsync(bin, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const p = spawn(bin, args, {
      env: { ...process.env, ...(opts.env ?? {}) },
      cwd: opts.cwd,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const out = [];
    const err = [];
    p.stdout.on("data", (d) => out.push(d));
    p.stderr.on("data", (d) => err.push(d));
    p.on("error", reject);
    p.on("close", (code) => {
      resolve({
        code,
        stdout: Buffer.concat(out).toString("utf8").trim(),
        stderr: Buffer.concat(err).toString("utf8").trim(),
        ms: Math.round(performance.now() - t0),
      });
    });
  });
}

function portOf(v) {
  return typeof v === "number" ? v : Number(String(v).split(":").pop());
}

function pct(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Math.round(sorted[idx] * 100) / 100;
}

function linearSlopePerMin(points) {
  if (points.length < 2) return 0;
  const n = points.length;
  let sumX = 0;
  let sumY = 0;
  let sumXX = 0;
  let sumXY = 0;
  for (const [xSec, y] of points) {
    const xMin = xSec / 60;
    sumX += xMin;
    sumY += y;
    sumXX += xMin * xMin;
    sumXY += xMin * y;
  }
  const denom = n * sumXX - sumX * sumX;
  if (denom <= 1e-9) return 0;
  return Math.round(((n * sumXY - sumX * sumY) / denom) * 100) / 100;
}

function assertWalVerify(res, label) {
  assert(res.code === 0, `${label} wal verify exited ${res.code}: ${res.stdout} ${res.stderr}`);
  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch (e) {
    throw new Error(`${label} wal verify invalid JSON (${e.message}): ${res.stdout}`);
  }
  assert(parsed.ok === true, `${label} wal verify ok !== true: ${res.stdout}`);
  assert(parsed.integrity === "ok", `${label} wal verify integrity !== "ok": ${res.stdout}`);
  assert(parsed.chain === "verified", `${label} wal verify chain !== "verified": ${res.stdout}`);
  assert(
    Array.isArray(parsed.errors) && parsed.errors.length === 0,
    `${label} wal verify reported errors: ${res.stdout}`,
  );
  return parsed;
}

function genSelfSignedCert(dir, prefix, cn) {
  const keyPath = path.join(dir, `${prefix}.key`);
  const crtPath = path.join(dir, `${prefix}.crt`);
  const r = runSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", crtPath,
    "-days", "1", "-subj", `/CN=${cn}`,
    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
  ]);
  assert(r.code === 0, `openssl failed: ${r.stderr}`);
  fs.chmodSync(keyPath, 0o600);
  return { keyPath, crtPath, caPem: fs.readFileSync(crtPath) };
}

function buildBridgedHonoBox(dir, name, appCode) {
  const src = path.join(dir, `${name}-src`);
  const appDir = path.join(src, "app");
  const inst = path.join(dir, `${name}-inst`);
  fs.mkdirSync(appDir, { recursive: true });
  fs.writeFileSync(path.join(src, "bridge.json"), JSON.stringify({ kind: "fetch", entry: "app/index.mjs" }));
  fs.writeFileSync(path.join(appDir, "package.json"), JSON.stringify({ type: "module" }));
  fs.writeFileSync(path.join(appDir, "index.mjs"), appCode);
  const add = runSync(ttsBoxBin, ["add", src, "hono"]);
  assert(add.code === 0, `add ${name} failed: ${(add.stderr || add.stdout).slice(0, 600)}`);
  assert(!fs.existsSync(path.join(src, "adapter.mjs")), `${name} must use bridge.json without adapter.mjs`);
  const ins = runSync(ttsBoxBin, ["install", src, inst]);
  assert(ins.code === 0, `install ${name} failed: ${(ins.stderr || ins.stdout).slice(0, 600)}`);
  assert(fs.existsSync(path.join(inst, "bridge.mjs")), `${name} missing installed bridge.mjs`);
  const stamp = fs.readFileSync(`${inst}.stamp`, "utf8").trim();
  return { src, inst, stamp };
}

function buildLocalWorkerBox(dir, name, adapterCode) {
  const pkgDir = path.join(dir, `${name}-pkg`);
  const src = path.join(dir, `${name}-src`);
  const inst = path.join(dir, `${name}-inst`);
  fs.mkdirSync(pkgDir, { recursive: true });
  fs.mkdirSync(src, { recursive: true });
  fs.writeFileSync(
    path.join(pkgDir, "package.json"),
    JSON.stringify({ name: `soak-${name}`, version: "1.0.0", type: "module", main: "index.mjs" }),
  );
  fs.writeFileSync(path.join(pkgDir, "index.mjs"), `export const ok = true;\n`);
  const pack = runSync("npm", ["pack", pkgDir, "--silent", "--no-audit", "--no-fund"], { cwd: src });
  assert(pack.code === 0, `npm pack failed: ${pack.stderr}`);
  const tgz = fs.readdirSync(src).find((f) => f.endsWith(".tgz"));
  fs.writeFileSync(
    path.join(src, "package.json"),
    JSON.stringify({ name: `${name}-box`, private: true, dependencies: { [`soak-${name}`]: `file:${tgz}` } }),
  );
  const lock = runSync("npm", ["install", "--package-lock-only", "--ignore-scripts", "--silent", "--no-audit", "--no-fund"], {
    cwd: src,
  });
  assert(lock.code === 0, `npm lock failed: ${lock.stderr}`);
  fs.writeFileSync(path.join(src, "adapter.mjs"), adapterCode);
  const ins = runSync(ttsBoxBin, ["install", src, inst]);
  assert(ins.code === 0, `install ${name} failed: ${ins.stderr}`);
  const stamp = fs.readFileSync(`${inst}.stamp`, "utf8").trim();
  return { src, inst, stamp };
}

function sampleProc(pid) {
  try {
    const fds = fs.readdirSync(`/proc/${pid}/fd`).length;
    const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").replace(/\0/g, " ");
    const rssMatch = status.match(/^VmRSS:\s+(\d+)\s+kB/m);
    const rssKb = rssMatch ? Number(rssMatch[1]) : 0;
    const children = [];
    for (const tid of fs.readdirSync(`/proc/${pid}/task`)) {
      const c = fs.readFileSync(`/proc/${pid}/task/${tid}/children`, "utf8").trim();
      if (c) children.push(...c.split(/\s+/).map(Number));
    }
    return { pid, fds, rssKb, cmdline, children };
  } catch {
    return null;
  }
}

function sampleTree(rootPid) {
  const host = sampleProc(rootPid);
  if (!host) return null;
  let boxRssKb = 0;
  let boxCount = 0;
  const walk = (pid) => {
    const p = sampleProc(pid);
    if (!p) return;
    if (p.cmdline.includes("node") || p.cmdline.includes("entry.mjs")) {
      boxRssKb += p.rssKb;
      boxCount++;
    }
    for (const c of p.children) walk(c);
  };
  for (const c of host.children) walk(c);
  return {
    hostRssKb: host.rssKb,
    hostFds: host.fds,
    boxRssKb,
    boxCount,
  };
}

function walTotalBytes(dbPath) {
  let total = 0;
  for (const suffix of ["", "-wal", "-shm"]) {
    try { total += fs.statSync(dbPath + suffix).size; } catch {}
  }
  return total;
}

async function waitListen(file, proc, stderrBuf, timeoutMs = 120_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (proc.exitCode !== null) {
      throw new Error(`tts-box serve exited early (${proc.exitCode}): ${stderrBuf.join("").slice(0, 900)}`);
    }
    if (fs.existsSync(file)) {
      const txt = fs.readFileSync(file, "utf8").trim();
      if (txt) {
        try { return JSON.parse(txt); } catch {}
      }
    }
    await new Promise((r) => setTimeout(r, 30));
  }
  throw new Error(`timeout waiting for listen file (${stderrBuf.join("").slice(0, 500)})`);
}

function httpsReq(port, method, urlPath, { ca, headers = {}, body = null, agent = undefined, timeoutMs = 15_000 } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const hdrs = { ...headers };
    if (body !== null && hdrs["content-length"] === undefined) {
      hdrs["content-length"] = String(Buffer.isBuffer(body) ? body.length : Buffer.byteLength(body));
    }
    const req = https.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path: urlPath,
        headers: hdrs,
        ca,
        servername: "localhost",
        rejectUnauthorized: true,
        timeout: timeoutMs,
        agent,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
            certCn: res.socket?.getPeerCertificate?.()?.subject?.CN ?? null,
            ms: performance.now() - t0,
          });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("https timeout")));
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function httpReq(port, method, urlPath, { headers = {}, body = null, timeoutMs = 10_000 } = {}) {
  return new Promise((resolve, reject) => {
    const hdrs = { ...headers };
    if (body !== null && hdrs["content-length"] === undefined) {
      hdrs["content-length"] = String(Buffer.isBuffer(body) ? body.length : Buffer.byteLength(body));
    }
    const req = http.request(
      { host: "127.0.0.1", port, method, path: urlPath, headers: hdrs, timeout: timeoutMs, agent: false },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
      },
    );
    req.on("timeout", () => req.destroy(new Error("http timeout")));
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function planSigkillSchedule(chaosDurMs, rand) {
  const usableEnd = Math.max(12_000, chaosDurMs - 10_000);
  const count = Math.max(2, Math.min(16, Math.round(chaosDurMs / 480_000) + 2));
  const startFrac = 0.16;
  const endFrac = 0.84;
  const span = Math.max(10_000, Math.round(usableEnd * (endFrac - startFrac)));
  const slot = span / count;
  const points = [];
  for (let i = 0; i < count; i++) {
    const base = Math.round(usableEnd * startFrac + i * slot);
    const jitter = Math.round((0.2 + rand() * 0.6) * slot);
    points.push(Math.min(usableEnd - 1_000, base + jitter));
  }
  points.sort((a, b) => a - b);
  return points;
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-soak-"));
  const rand = makeRng(seed);
  let upstreamSrv = null;
  let serveProc = null;
  const durationMs = Math.max(10_000, Math.round(minutes * 60_000));

  try {
    process.stdout.write(
      `==> Setting up Endurance Chaos Soak (${minutes} min, concurrency=${concurrency}, seed=${seed})...\n`,
    );

    let upstreamHits = 0;
    upstreamSrv = http.createServer((req, res) => {
      upstreamHits++;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, hit: upstreamHits }));
    });
    await new Promise((r) => upstreamSrv.listen(0, "127.0.0.1", r));
    const upstreamPort = upstreamSrv.address().port;

    const dataDir = path.join(dir, "data");
    fs.mkdirSync(dataDir, { recursive: true });

    const apiBox = buildBridgedHonoBox(
      dir,
      "api",
      `import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Hono } from "hono";

const db = new DatabaseSync(path.join(process.env.DATA_DIR, "app.db"));
db.exec("PRAGMA journal_mode = WAL");
db.exec("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT)");
const ins = db.prepare("INSERT INTO items (tag) VALUES (?)");
const cnt = db.prepare("SELECT COUNT(*) AS n FROM items");

const app = new Hono();
app.post("/hit", async (c) => {
  const body = await c.req.json();
  ins.run(String(body.tag || "x"));
  return c.json({ ok: true, rows: cnt.get().n });
});
app.get("/health", (c) => c.json({ ok: true, rss: process.memoryUsage().rss }));
app.get("/crash", () => {
  setTimeout(() => process.exit(1), 5);
  return new Response("crashing", { status: 200 });
});
app.get("/events", () => {
  const enc = new TextEncoder();
  let timer = null;
  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) {
      let i = 0;
      const push = () => {
        if (cancelled) return;
        i++;
        controller.enqueue(enc.encode(\`event: tick\\ndata: \${JSON.stringify({ i })}\\n\\n\`));
        if (i >= 5) {
          controller.close();
          return;
        }
        timer = setTimeout(push, 15);
      };
      push();
    },
    cancel() {
      cancelled = true;
      if (timer !== null) clearTimeout(timer);
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { "content-type": "text/event-stream" },
  });
});

export default app;
`,
    );

    const workerBox = buildLocalWorkerBox(
      dir,
      "worker",
      `import crypto from "node:crypto";
export async function digestB64(b64) {
  const raw = Buffer.from(b64, "base64");
  return { bytes: raw.length, sha256: crypto.createHash("sha256").update(raw).digest("hex") };
}
`,
    );

    fs.writeFileSync(
      path.join(dir, "tenant.ts"),
      `interface State { readonly hits: number; }
interface PeerIn { readonly from: "peer"; readonly peer: string; readonly msg: { readonly bump: number }; }
export const start: State = { hits: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.hits) && s.hits >= 0;
}
export function handle(s: State, m: PeerIn): [State, { readonly reply: { readonly hits: number } }] {
  const bump = Number.isInteger(m.msg.bump) && m.msg.bump > 0 && m.msg.bump <= 10 ? m.msg.bump : 1;
  const next = s.hits + bump;
  return [{ hits: next }, { reply: { hits: next } }];
}
`,
    );

    const longTimerMs = Math.max(3_600_000, durationMs + 600_000);
    fs.writeFileSync(
      path.join(dir, "timer_wf.ts"),
      `interface State { readonly completed: number; }
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
interface Caps { timer(ms: number): Promise<{ readonly ok: true } | { readonly error: string }>; }
export const start: State = { completed: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.completed) && s.completed >= 0;
}
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: { readonly status: number; readonly body: string } }]> {
  if (msg.path === "/arm") {
    await caps.timer(${longTimerMs});
    const next = { completed: s.completed + 1 };
    return [next, { reply: { status: 200, body: JSON.stringify(next) } }];
  }
  return [s, { reply: { status: 200, body: JSON.stringify(s) } }];
}
`,
    );

    fs.writeFileSync(
      path.join(dir, "cm_prelude.ts"),
      `export type Secret = string & { readonly __label?: "secret" };
export type CmSecretInput = { readonly token: Secret; readonly tag: string };
`,
    );

    fs.writeFileSync(
      path.join(dir, "policy.ts"),
      `interface State { readonly turns: number; readonly uploads: number; }
interface BoxReq { readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body?: string; }
interface BoxResp { readonly status?: number; readonly headers?: [string, string][]; readonly body?: string; readonly bytes?: number; readonly sha256?: string; }
type BoxAns = { readonly ok: BoxResp } | { readonly error: string };
type KvAns = { readonly ok: { readonly value?: string | null; readonly existed?: boolean; readonly keys?: string[] } } | { readonly error: string };
type CryptoAns = { readonly ok: { readonly hex?: string; readonly base64?: string; readonly valid?: boolean } } | { readonly error: string };
type HttpAns = { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } } | { readonly error: string };
type PeerAns = { readonly ok: { readonly hits: number } } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
interface Reply { readonly status: number; readonly headers?: [string, string][]; readonly body?: string; readonly streamBox?: { readonly box: "api"; readonly fn: "streamHttp"; readonly args: BoxReq[] }; }
interface Caps {
  ask(box: "api" | "worker", fn: string, args: (BoxReq | string)[]): Promise<BoxAns>;
  kv(req: { readonly store: "cache"; readonly op: "get" | "put"; readonly key: string; readonly value?: string }): Promise<KvAns>;
  crypto(req: { readonly op: "hmacSign"; readonly key: "sig"; readonly data: string }): Promise<CryptoAns>;
  http(req: { readonly origin: "upstream"; readonly method: "GET"; readonly path: string }): Promise<HttpAns>;
  peer(to: string, msg: { readonly bump: number }): Promise<PeerAns>;
}
export const start: State = { turns: 0, uploads: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.turns) && Number.isInteger(s.uploads) && s.turns >= 0 && s.uploads >= 0;
}
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: Reply }]> {
  const nextTurns = s.turns + 1;
  if (msg.path === "/state") {
    return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 200, body: JSON.stringify({ turns: nextTurns, uploads: s.uploads }) } }];
  }
  if (msg.path === "/events") {
    return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 200, streamBox: { box: "api", fn: "streamHttp", args: [{ method: "GET", path: "/events", headers: [] }] } } }];
  }
  if (msg.path === "/upload") {
    const a = await caps.ask("worker", "digestB64", [msg.body]);
    if ("error" in a) return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 502, body: a.error } }];
    return [{ turns: nextTurns, uploads: s.uploads + 1 }, { reply: { status: 200, body: JSON.stringify(a.ok) } }];
  }
  if (msg.path === "/upstream") {
    const u = await caps.http({ origin: "upstream", method: "GET", path: "/ping" });
    if ("error" in u) return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 502, body: u.error } }];
    return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 200, body: u.ok.body } }];
  }
  if (msg.path.startsWith("/tenant/")) {
    const slug = msg.path.slice(8);
    const p = await caps.peer(\`tenant:\${slug}\`, { bump: 1 });
    if ("error" in p) return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 502, body: p.error } }];
    return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 200, body: JSON.stringify(p.ok) } }];
  }
  if (msg.path === "/hit") {
    const sig = await caps.crypto({ op: "hmacSign", key: "sig", data: msg.body });
    if ("error" in sig) return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 500, body: sig.error } }];
    const kv = await caps.kv({ store: "cache", op: "put", key: "last", value: sig.ok.hex ?? "" });
    if ("error" in kv) return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 500, body: kv.error } }];
  }
  const a = await caps.ask("api", "handleHttp", [{ method: msg.method, path: msg.path, headers: msg.headers, body: msg.body }]);
  if ("error" in a) return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: 502, body: a.error } }];
  const resp = a.ok;
  return [{ turns: nextTurns, uploads: s.uploads }, { reply: { status: resp.status ?? 200, headers: resp.headers ?? [], body: resp.body ?? "" } }];
}
`,
    );

    let certVersion = 1;
    let activeCert = genSelfSignedCert(dir, "tls", `soak-cert-v${certVersion}`);
    const dbPath = path.join(dir, "soak.db");
    const manifestPath = path.join(dir, "manifest.json");
    const waitingLimit = Math.max(256, concurrency * 4);
    fs.writeFileSync(
      manifestPath,
      JSON.stringify(
        {
          flags: ["--cap=8388608"],
          processes: [
            { name: "edge", program: "policy.ts", boxes: ["api", "worker"], kv: ["cache"], crypto: ["sig"], http: ["upstream"], peers: ["tenant:*"] },
            { name: "timer_wf", program: "timer_wf.ts", timer: true },
          ],
          pools: [{ name: "tenant", program: "tenant.ts", cap: 524288 }],
          boxes: [
            {
              name: "api",
              folder: apiBox.inst,
              lockfile: apiBox.stamp,
              grant: { read: [], write: [dataDir], env: ["DATA_DIR"], net: false },
              restart: { initialMs: 50, maxMs: 250, maxRestarts: 1000, windowMs: 3600_000 },
            },
            {
              name: "worker",
              folder: workerBox.inst,
              lockfile: workerBox.stamp,
              grant: { read: [], write: [], env: [], net: false },
            },
          ],
          kv: [
            { name: "cache", maxKeys: 128, maxValueBytes: 1024, maxTotalBytes: 65536 },
            { name: "cm_kv", maxKeys: 64, maxValueBytes: 1024, maxTotalBytes: 32768, allowLabels: [] },
          ],
          crypto: [{ name: "sig", alg: "hmac-sha256", env: "SOAK_HMAC_KEY" }],
          http: [{ name: "upstream", origin: `http://127.0.0.1:${upstreamPort}`, allowPrivate: true, timeoutMs: 3000 }],
          codemode: {
            kv: ["cm_kv"],
            prelude: "cm_prelude.ts",
            replyLabels: [],
          },
          listen: [
            {
              name: "https",
              bind: "127.0.0.1:0",
              mode: "http",
              to: "edge",
              maxBodyBytes: 512 * 1024,
              tls: { cert: activeCert.crtPath, key: activeCert.keyPath },
            },
            { name: "codemode", bind: "127.0.0.1:0", mode: "codemode", path: "/codemode" },
            { name: "timer", bind: "127.0.0.1:0", mode: "http", to: "timer_wf" },
            { name: "admin", bind: "127.0.0.1:0", mode: "admin" },
          ],
          limits: { deadline: 15_000, waiting: waitingLimit, maxLine: 1048576, snapshotEvery: 50, compactEvery: 200 },
        },
        null,
        2,
      ),
    );

    const keygenRes = runSync(ttsBoxBin, ["attest", "--keygen"]);
    assert(keygenRes.code === 0, `attest --keygen failed: ${keygenRes.stderr}`);
    const attestKeys = JSON.parse(keygenRes.stdout);
    const osvCleanPath = path.join(dir, "osv-clean.json");
    fs.writeFileSync(osvCleanPath, JSON.stringify({ results: [] }));
    const attPath = path.join(dir, "proof.att.json");
    const attRes = runSync(
      ttsBoxBin,
      ["attest", manifestPath, `--out=${attPath}`, `--osv-file=${osvCleanPath}`],
      { env: { TTS_ATTEST_SIGNING_KEY: attestKeys.signingKey } },
    );
    assert(attRes.code === 0, `tts-box attest failed: ${attRes.stdout} ${attRes.stderr}`);
    const attDoc = JSON.parse(fs.readFileSync(attPath, "utf8"));
    assert(attDoc.format === "tts-proof-attestation-v1" && attDoc.verdict === "VERIFIED", `unexpected attestation: ${attRes.stdout}`);
    process.stdout.write(`  [pre-soak] signed proof.att.json (${attDoc.actors.length} actors, ${attDoc.boxes.length} boxes)\n`);

    let httpsPort = 0;
    let codemodePort = 0;
    let timerPort = 0;
    let adminPort = 0;
    let stderrBuf = [];
    let currentCa = activeCert.caPem;
    let keepAliveAgent = new https.Agent({ keepAlive: true, maxSockets: concurrency, ca: currentCa });

    const soakEnv = {
      DATA_DIR: dataDir,
      SOAK_HMAC_KEY: "soak-secret-hmac-key",
      TTS_ATTEST_PUBKEY: attestKeys.publicKey,
    };

    async function startServe() {
      const listenFile = path.join(dir, `listen-${Date.now()}-${Math.floor(rand() * 1e6)}.json`);
      stderrBuf = [];
      serveProc = spawn(
        ttsBoxBin,
        ["serve", `--db=${dbPath}`, `--require-attest=${attPath}`, manifestPath],
        {
          env: { ...process.env, ...soakEnv, TTS_BOX_LISTEN_FILE: listenFile },
          stdio: ["ignore", "ignore", "pipe"],
        },
      );
      serveProc.stderr.on("data", (d) => stderrBuf.push(d.toString()));
      const ports = await waitListen(listenFile, serveProc, stderrBuf);
      httpsPort = portOf(ports.https);
      codemodePort = portOf(ports.codemode);
      timerPort = portOf(ports.timer);
      adminPort = portOf(ports.admin);
      keepAliveAgent.destroy();
      keepAliveAgent = new https.Agent({ keepAlive: true, maxSockets: concurrency, ca: currentCa });
    }

    await startServe();

    for (let i = 0; i < 32; i++) {
      const w = await httpsReq(httpsPort, "GET", "/health", { ca: currentCa, agent: keepAliveAgent });
      assert(w.status === 200, `warmup failed: ${w.status}`);
    }

    const timerArmStartMs = Date.now();
    const timerReq = http.request({
      host: "127.0.0.1",
      port: timerPort,
      method: "POST",
      path: "/arm",
      agent: false,
    });
    timerReq.on("error", () => {});
    timerReq.on("response", (res) => { res.resume(); });
    timerReq.end();
    await new Promise((r) => setTimeout(r, 250));
    const timerCheckPre = new DatabaseSync(dbPath, { readOnly: true, timeout: 2_000 });
    try {
      const armedRow = timerCheckPre
        .prepare("SELECT COUNT(*) AS n FROM wal_turns WHERE process = 'timer_wf' AND effect_kind = 'timer'")
        .get();
      assert(armedRow.n >= 1, `expected timer_wf 1h timer turn in WAL before soak, got ${armedRow.n}`);
    } finally {
      timerCheckPre.close();
    }

    const uploadBuf = crypto.randomBytes(128 * 1024);
    const uploadB64 = uploadBuf.toString("base64");
    const uploadSha = crypto.createHash("sha256").update(uploadBuf).digest("hex");

    const soakStart = Date.now();
    const soakEnd = soakStart + durationMs;
    let running = true;
    let inChaosWindow = false;
    let chaosEpoch = 0;
    let reqSeq = 0;
    let totalOk = 0;
    let totalChaosDropped = 0;
    let totalUnexpectedErrors = 0;
    let uploadChecks = 0;
    let sseCompleted = 0;
    let sseAborted = 0;
    let fuzzSent = 0;
    let codemodeOk = 0;
    let codemodeTaintBlocked = 0;
    let codemodeRollbacks = 0;
    let windowLatencies = [];
    let windowOk = 0;
    let lastSampleTs = Date.now();
    const samples = [];
    const chaosEvents = [];

    const workerLoops = Array.from({ length: concurrency }, async (_, wid) => {
      while (running && Date.now() < soakEnd) {
        const my = ++reqSeq;
        const startedInEpoch = chaosEpoch;
        const port = httpsPort;
        const ca = currentCa;
        const agent = keepAliveAgent;
        try {
          let r;
          if (my % 40 === 0) {
            r = await httpsReq(port, "POST", "/upload", { ca, agent, body: uploadB64 });
            if (r.status === 200) {
              const j = JSON.parse(r.body);
              assert(j.bytes === uploadBuf.length && j.sha256 === uploadSha, "upload SHA mismatch");
              uploadChecks++;
            }
          } else if (my % 20 === 0) {
            r = await httpsReq(port, "GET", "/upstream", { ca, agent });
          } else if (my % 5 === 0) {
            r = await httpsReq(port, "GET", `/tenant/t${my % 200}`, { ca, agent });
          } else if (my % 2 === 0) {
            r = await httpsReq(port, "POST", "/hit", {
              ca,
              agent,
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ tag: `w${wid}-${my}` }),
            });
          } else {
            r = await httpsReq(port, "GET", "/health", { ca, agent });
          }
          if (r.status === 200) {
            totalOk++;
            windowOk++;
            windowLatencies.push(r.ms);
          } else if (inChaosWindow || startedInEpoch !== chaosEpoch) {
            totalChaosDropped++;
          } else {
            totalUnexpectedErrors++;
            if (totalUnexpectedErrors <= 5) {
              process.stdout.write(`  [err#${totalUnexpectedErrors}] my=${my} status=${r.status} body=${r.body.slice(0, 120)}\n`);
            }
          }
        } catch (err) {
          if (inChaosWindow || startedInEpoch !== chaosEpoch) {
            totalChaosDropped++;
          } else {
            totalUnexpectedErrors++;
            if (totalUnexpectedErrors <= 5) {
              process.stdout.write(`  [exc#${totalUnexpectedErrors}] my=${my} err=${err?.message ?? err}\n`);
            }
          }
          await new Promise((r) => setTimeout(r, 20));
        }
      }
    });

    const codemodeLoop = (async () => {
      let step = 0;
      const benignCode = `export function main(input: { x: number }): { sum: number } { return { sum: input.x * 3 + 1 }; }\n`;
      const exfilCode = `export function main(input: CmSecretInput): { leaked: string } { return { leaked: input.token }; }\n`;
      const rollbackCode = `export async function main(input: { key: string }, caps: Caps): Promise<string> {
  await caps.kv({ store: "cm_kv", op: "put", key: input.key, value: "must-rollback" });
  throw "rollback-tx";
}\n`;
      const readKvCode = `export async function main(input: { key: string }, caps: Caps): Promise<{ val: string | null }> {
  const r = await caps.kv({ store: "cm_kv", op: "get", key: input.key });
  if ("ok" in r && "value" in r.ok) return { val: r.ok.value };
  throw "unexpected kv reply";
}\n`;

      while (running && Date.now() < soakEnd) {
        await new Promise((r) => setTimeout(r, 400));
        if (!running || inChaosWindow) continue;
        const startedInEpoch = chaosEpoch;
        const port = codemodePort;
        const myStep = step++;
        try {
          const kind = myStep % 3;
          if (kind === 0) {
            const x = myStep + 1;
            const r = await httpReq(port, "POST", "/codemode", {
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ code: benignCode, input: { x } }),
            });
            if (r.status === 200) {
              const j = JSON.parse(r.body);
              assert(j.ok === true && j.result?.sum === x * 3 + 1 && j.rolledBack === false, `codemode benign bad: ${r.body}`);
              codemodeOk++;
            } else if (!inChaosWindow && startedInEpoch === chaosEpoch) {
              totalUnexpectedErrors++;
            }
          } else if (kind === 1) {
            const r = await httpReq(port, "POST", "/codemode", {
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ code: exfilCode, input: { token: "sk-soak-secret", tag: "probe" } }),
            });
            if (r.status === 200) {
              const j = JSON.parse(r.body);
              assert(j.ok === false && j.code === "taint" && j.fuelUsed === 0, `codemode taint bad: ${r.body}`);
              codemodeTaintBlocked++;
            } else if (!inChaosWindow && startedInEpoch === chaosEpoch) {
              totalUnexpectedErrors++;
            }
          } else {
            const key = `tx-${myStep}`;
            const r1 = await httpReq(port, "POST", "/codemode", {
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ code: rollbackCode, input: { key } }),
            });
            if (r1.status !== 200) {
              if (!inChaosWindow && startedInEpoch === chaosEpoch) totalUnexpectedErrors++;
              continue;
            }
            const j1 = JSON.parse(r1.body);
            assert(j1.ok === false && j1.rolledBack === true, `codemode rollback bad: ${r1.body}`);
            const r2 = await httpReq(port, "POST", "/codemode", {
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ code: readKvCode, input: { key } }),
            });
            if (r2.status === 200) {
              const j2 = JSON.parse(r2.body);
              assert(j2.ok === true && j2.result?.val === null, `codemode rollback leaked KV write: ${r2.body}`);
              codemodeRollbacks++;
            } else if (!inChaosWindow && startedInEpoch === chaosEpoch) {
              totalUnexpectedErrors++;
            }
          }
        } catch {
          if (inChaosWindow || startedInEpoch !== chaosEpoch) {
            totalChaosDropped++;
          } else {
            totalUnexpectedErrors++;
          }
        }
      }
    })();

    const sseLoop = (async () => {
      while (running && Date.now() < soakEnd) {
        await new Promise((r) => setTimeout(r, 1500));
        if (!running || inChaosWindow) continue;
        const port = httpsPort;
        const ca = currentCa;
        try {
          const r = await httpsReq(port, "GET", "/events", { ca, agent: false });
          if (r.status === 200 && r.body.includes("event: tick")) sseCompleted++;
        } catch {}
        await new Promise((resolve) => {
          let settled = false;
          const done = () => {
            if (!settled) {
              settled = true;
              clearTimeout(t);
              resolve();
            }
          };
          const t = setTimeout(() => { try { req.destroy(); } catch {} done(); }, 3000);
          const req = https.request(
            { host: "127.0.0.1", port, method: "GET", path: "/events", ca, servername: "localhost", agent: false },
            (res) => {
              res.once("data", () => {
                req.destroy();
                sseAborted++;
                done();
              });
              res.on("end", done);
              res.on("error", done);
            },
          );
          req.on("error", done);
          req.end();
        });
      }
    })();

    const fuzzLoop = (async () => {
      while (running && Date.now() < soakEnd) {
        await new Promise((r) => setTimeout(r, 3000));
        if (!running || inChaosWindow) continue;
        const port = httpsPort;
        await new Promise((resolve) => {
          const s = net.createConnection({ host: "127.0.0.1", port });
          const t = setTimeout(() => { s.destroy(); resolve(); }, 250);
          s.on("connect", () => { s.write("GARBAGE\x00HTTP/9.9\r\n\r\n"); fuzzSent++; });
          s.on("close", () => { clearTimeout(t); resolve(); });
          s.on("error", () => { clearTimeout(t); resolve(); });
        });
      }
    })();

    const isAlive = (p) => p && p.exitCode === null && p.signalCode === null;
    const killAndWait = async (p, sig) => {
      if (!isAlive(p)) return;
      const done = new Promise((r) => p.once("exit", r));
      p.kill(sig);
      await done;
    };

    let pendingEventTags = [];
    const chaosLoop = (async () => {
      const steadyMs = Math.min(durationMs - 15_000, Math.max(0, Math.round(steadyMinutes * 60_000)));
      const chaosDurMs = Math.max(15_000, durationMs - steadyMs);
      const chaosStart = soakStart + Math.max(0, steadyMs);
      const sighupEveryMs = Math.min(180_000, Math.max(12_000, Math.round(chaosDurMs / 16)));
      const boxCrashEveryMs = Math.min(240_000, Math.max(16_000, Math.round(chaosDurMs / 12)));
      const backupEveryMs = Math.min(300_000, Math.max(20_000, Math.round(chaosDurMs / 10)));
      const sigkillPoints = planSigkillSchedule(chaosDurMs, rand);
      let nextSighup = chaosStart + sighupEveryMs;
      let nextBoxCrash = chaosStart + boxCrashEveryMs;
      let nextBackup = chaosStart + backupEveryMs;
      let sigkillIdx = 0;
      let lastKnownTurns = 0;

      while (running && Date.now() < soakEnd) {
        await new Promise((r) => setTimeout(r, 500));
        const now = Date.now();
        if (now >= soakEnd - 8_000) break;

        if (now >= nextSighup && isAlive(serveProc)) {
          nextSighup = now + sighupEveryMs;
          certVersion++;
          const nextCert = genSelfSignedCert(dir, `tls-tmp-${certVersion}`, `soak-cert-v${certVersion}`);
          fs.renameSync(nextCert.crtPath, activeCert.crtPath);
          fs.renameSync(nextCert.keyPath, activeCert.keyPath);
          currentCa = nextCert.caPem;
          inChaosWindow = true;
          chaosEpoch++;
          serveProc.kill("SIGHUP");
          await new Promise((r) => setTimeout(r, 250));
          keepAliveAgent.destroy();
          keepAliveAgent = new https.Agent({ keepAlive: true, maxSockets: concurrency, ca: currentCa });
          const probe = await httpsReq(httpsPort, "GET", "/health", { ca: currentCa, agent: false });
          inChaosWindow = false;
          const ok = probe.status === 200 && probe.certCn === `soak-cert-v${certVersion}`;
          chaosEvents.push({ tSec: Math.round((Date.now() - soakStart) / 1000), type: "sighup_tls", version: certVersion, ok, cn: probe.certCn });
          pendingEventTags.push(`SIGHUP->v${certVersion}`);
          assert(ok, `SIGHUP TLS rotation to v${certVersion} failed under --require-attest: status=${probe.status} cn=${probe.certCn}`);
        }

        if (now >= nextBoxCrash && isAlive(serveProc)) {
          nextBoxCrash = now + boxCrashEveryMs;
          inChaosWindow = true;
          chaosEpoch++;
          try { await httpsReq(httpsPort, "GET", "/crash", { ca: currentCa, agent: false }); } catch {}
          await new Promise((r) => setTimeout(r, 400));
          let recovered = false;
          for (let attempt = 0; attempt < 20; attempt++) {
            try {
              const p = await httpsReq(httpsPort, "GET", "/health", { ca: currentCa, agent: false });
              if (p.status === 200) { recovered = true; break; }
            } catch {}
            await new Promise((r) => setTimeout(r, 100));
          }
          inChaosWindow = false;
          chaosEvents.push({ tSec: Math.round((Date.now() - soakStart) / 1000), type: "box_crash_restart", ok: recovered });
          pendingEventTags.push("box_crash");
          assert(recovered, "API box failed to recover after crash");
        }

        if (now >= nextBackup && isAlive(serveProc)) {
          nextBackup = now + backupEveryMs;
          const bkFile = path.join(dir, `backup-${Date.now()}.db`);
          const bk = await runAsync(ttsBoxBin, ["wal", "backup", dbPath, bkFile], { env: soakEnv });
          assert(bk.code === 0, `online wal backup failed: ${bk.stderr}`);
          const ver = await runAsync(ttsBoxBin, ["wal", "verify", "--json", manifestPath, bkFile], { env: soakEnv });
          assertWalVerify(ver, "online-backup");
          fs.rmSync(bkFile, { force: true });
          chaosEvents.push({ tSec: Math.round((Date.now() - soakStart) / 1000), type: "wal_backup_verify", ok: true });
          pendingEventTags.push("wal_backup");
        }

        if (sigkillIdx < sigkillPoints.length && now >= chaosStart + sigkillPoints[sigkillIdx] && isAlive(serveProc)) {
          sigkillIdx++;
          inChaosWindow = true;
          chaosEpoch++;
          try {
            const stBefore = await httpsReq(httpsPort, "GET", "/tenant/ledger", { ca: currentCa, agent: false });
            if (stBefore.status === 200) lastKnownTurns = Math.max(lastKnownTurns, JSON.parse(stBefore.body).hits);
          } catch {}
          await killAndWait(serveProc, "SIGKILL");
          const verCrash = await runAsync(ttsBoxBin, ["wal", "verify", "--json", manifestPath, dbPath], { env: soakEnv });
          assertWalVerify(verCrash, `post-SIGKILL#${sigkillIdx}`);
          await startServe();
          const stAfter = await httpsReq(httpsPort, "GET", "/tenant/ledger", { ca: currentCa, agent: false });
          assert(stAfter.status === 200, `post-SIGKILL /tenant/ledger failed: ${stAfter.status}`);
          const afterHits = JSON.parse(stAfter.body).hits;
          assert(afterHits > lastKnownTurns, `post-SIGKILL atomic state regression: before=${lastKnownTurns} after=${afterHits}`);
          lastKnownTurns = afterHits;
          inChaosWindow = false;
          chaosEvents.push({ tSec: Math.round((Date.now() - soakStart) / 1000), type: "sigkill_wal_recovery", ok: true, ledgerHitsAfter: afterHits });
          pendingEventTags.push(`SIGKILL#${sigkillIdx}`);
        }
      }
    })();

    const samplerLoop = (async () => {
      while (running && Date.now() < soakEnd) {
        await new Promise((r) => setTimeout(r, 5_000));
        const now = Date.now();
        const dtSec = Math.max(0.1, (now - lastSampleTs) / 1000);
        lastSampleTs = now;
        const lats = windowLatencies;
        windowLatencies = [];
        lats.sort((a, b) => a - b);
        const wOk = windowOk;
        windowOk = 0;
        const tree = isAlive(serveProc) ? sampleTree(serveProc.pid) : null;
        const walKb = Math.round(walTotalBytes(dbPath) / 1024);
        const tags = pendingEventTags;
        pendingEventTags = [];
        const sample = {
          tSec: Math.round((now - soakStart) / 1000),
          rps: Math.round(wOk / dtSec),
          p50Ms: pct(lats, 50),
          p95Ms: pct(lats, 95),
          p99Ms: pct(lats, 99),
          hostRssKb: tree?.hostRssKb ?? 0,
          hostFds: tree?.hostFds ?? 0,
          boxRssKb: tree?.boxRssKb ?? 0,
          boxCount: tree?.boxCount ?? 0,
          walKb,
          totalOk,
          unexpectedErrors: totalUnexpectedErrors,
          events: tags,
        };
        samples.push(sample);
        process.stdout.write(
          `[soak t=${sample.tSec}s] rps=${sample.rps} p50=${sample.p50Ms}ms p95=${sample.p95Ms}ms p99=${sample.p99Ms}ms hostRss=${Math.round(sample.hostRssKb / 1024)}MiB boxRss=${Math.round(sample.boxRssKb / 1024)}MiB boxes=${sample.boxCount} hostFds=${sample.hostFds} wal=${sample.walKb}KiB ok=${totalOk} err=${totalUnexpectedErrors}${tags.length ? " [" + tags.join(",") + "]" : ""}\n`,
        );
      }
    })();

    await Promise.all([...workerLoops, codemodeLoop, sseLoop, fuzzLoop, chaosLoop, samplerLoop]);
    running = false;
    keepAliveAgent.destroy();
    timerReq.destroy();

    const finalReady = await httpReq(adminPort, "GET", "/readyz");
    assert(finalReady.status === 200, `final /readyz failed: ${finalReady.status} ${finalReady.body}`);
    const finalMetrics = await httpReq(adminPort, "GET", "/metrics");
    assert(finalMetrics.status === 200, "final /metrics failed");

    await killAndWait(serveProc, "SIGTERM");
    serveProc = null;

    const finalVerify = runSync(ttsBoxBin, ["wal", "verify", "--json", manifestPath, dbPath], { env: soakEnv });
    const finalWalVerify = assertWalVerify(finalVerify, "final");

    const dbInspect = new DatabaseSync(dbPath, { readOnly: true, timeout: 2_000 });
    let timerPreserved = null;
    try {
      const row = dbInspect
        .prepare(
          "SELECT t.fire_at_ms, t.seq, s.state_json, s.cps_state_json FROM wal_timers t JOIN wal_snapshots s ON s.process = t.process AND s.snap_seq = t.seq WHERE t.process = 'timer_wf'",
        )
        .get();
      assert(row, "expected persisted 1h timer_wf entry in wal_timers + wal_snapshots after compactions and SIGKILL restarts");
      assert(row.cps_state_json && typeof JSON.parse(row.cps_state_json) === "object", "missing cps_state_json on timer_wf snapshot");
      assert(JSON.parse(row.state_json).completed === 0, `unexpected timer_wf state_json: ${row.state_json}`);
      assert(
        row.fire_at_ms >= timerArmStartMs + longTimerMs - 10_000 && row.fire_at_ms <= timerArmStartMs + longTimerMs + 20_000,
        `timer_wf fire_at_ms out of expected window: ${row.fire_at_ms}`,
      );
      const timerTurns = dbInspect.prepare("SELECT COUNT(*) AS n FROM wal_turns WHERE process = 'timer_wf'").get().n;
      const edgeSnaps = dbInspect.prepare("SELECT COUNT(*) AS n FROM wal_snapshots WHERE process = 'edge'").get().n;
      assert(edgeSnaps >= 1, "expected edge actor snapshots from compaction");
      timerPreserved = { fireAtMs: row.fire_at_ms, snapSeq: row.seq, timerTurnsRemaining: timerTurns, edgeSnapshots: edgeSnaps };
    } finally {
      dbInspect.close();
    }

    const liveSamples = samples.filter((s) => s.hostRssKb > 0);
    assert(liveSamples.length >= 2, `expected at least 2 live telemetry samples, got ${liveSamples.length}`);
    const warmupIdx = Math.min(2, liveSamples.length - 1);
    const warmupSample = liveSamples[warmupIdx];
    const finalSample = liveSamples[liveSamples.length - 1];
    const postWarmup = liveSamples.slice(warmupIdx);
    const maxHostFds = Math.max(...liveSamples.map((s) => s.hostFds));
    const maxHostRssKb = Math.max(...liveSamples.map((s) => s.hostRssKb));
    const maxBoxRssKb = Math.max(...liveSamples.map((s) => s.boxRssKb));
    const maxWalKb = Math.max(...liveSamples.map((s) => s.walKb));
    const hostRssSlopeKbPerMin = linearSlopePerMin(postWarmup.map((s) => [s.tSec, s.hostRssKb]));
    const walSlopeKbPerMin = linearSlopePerMin(postWarmup.map((s) => [s.tSec, s.walKb]));
    const avgRps = Math.round(totalOk / (durationMs / 1000));
    const sigkillCount = chaosEvents.filter((e) => e.type === "sigkill_wal_recovery").length;

    assert(totalUnexpectedErrors === 0, `expected 0 unexpected errors outside chaos windows, got ${totalUnexpectedErrors}`);
    assert(finalSample.hostFds <= warmupSample.hostFds + 6, `host FD leak detected: warmup=${warmupSample.hostFds} final=${finalSample.hostFds}`);
    assert(
      finalSample.hostRssKb <= warmupSample.hostRssKb * 3 + 65536 && hostRssSlopeKbPerMin <= 65536,
      `unbounded host RSS growth: warmup=${warmupSample.hostRssKb}KiB final=${finalSample.hostRssKb}KiB slope=${hostRssSlopeKbPerMin}KiB/min`,
    );
    assert(
      finalSample.walKb <= 65536 && walSlopeKbPerMin <= 32768,
      `unbounded WAL growth: final=${finalSample.walKb}KiB slope=${walSlopeKbPerMin}KiB/min`,
    );
    assert(sigkillCount >= 2, `expected at least 2 SIGKILL crash recoveries, got ${sigkillCount}`);
    assert(
      codemodeOk >= 1 && codemodeTaintBlocked >= 1 && codemodeRollbacks >= 1,
      `expected mixed codemode coverage, got ok=${codemodeOk} taint=${codemodeTaintBlocked} rollback=${codemodeRollbacks}`,
    );

    const summary = {
      soak: "endurance-chaos",
      seed,
      minutes,
      concurrency,
      totalOk,
      avgRps,
      uploadChecks,
      sseCompleted,
      sseAborted,
      fuzzSent,
      codemode: { ok: codemodeOk, taintBlocked: codemodeTaintBlocked, rollbacks: codemodeRollbacks },
      timerPreserved,
      totalChaosDropped,
      totalUnexpectedErrors,
      chaosEvents,
      resources: {
        warmupHostFds: warmupSample.hostFds,
        finalHostFds: finalSample.hostFds,
        maxHostFds,
        warmupHostRssKb: warmupSample.hostRssKb,
        finalHostRssKb: finalSample.hostRssKb,
        maxHostRssKb,
        hostRssSlopeKbPerMin,
        warmupBoxRssKb: warmupSample.boxRssKb,
        finalBoxRssKb: finalSample.boxRssKb,
        maxBoxRssKb,
        finalBoxCount: finalSample.boxCount,
        finalWalKb: finalSample.walKb,
        maxWalKb,
        walSlopeKbPerMin,
      },
      finalWalVerify,
      samples,
    };

    if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(summary, null, 2));
    process.stdout.write(
      `\nSoak PASS (${minutes} min, seed=${seed}): totalOk=${totalOk} (${avgRps} avg RPS), uploads=${uploadChecks}, sse=${sseCompleted}+${sseAborted}rst, codemode=${codemodeOk}ok/${codemodeTaintBlocked}taint/${codemodeRollbacks}rb, sigkills=${sigkillCount}, chaosEvents=${chaosEvents.length}, hostFds=${warmupSample.hostFds}->${finalSample.hostFds}, hostRss=${Math.round(warmupSample.hostRssKb / 1024)}->${Math.round(finalSample.hostRssKb / 1024)}MiB (${hostRssSlopeKbPerMin}KiB/min), boxRss=${Math.round(finalSample.boxRssKb / 1024)}MiB (${finalSample.boxCount} boxes), wal=${finalSample.walKb}KiB (${walSlopeKbPerMin}KiB/min), chain=${finalWalVerify.chain}, unexpectedErrors=0\n`,
    );
  } finally {
    if (serveProc && serveProc.exitCode === null && serveProc.signalCode === null) {
      const done = new Promise((r) => serveProc.once("exit", r));
      serveProc.kill("SIGKILL");
      await done;
    }
    if (upstreamSrv) await new Promise((r) => upstreamSrv.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error("SOAK FAILED:", e);
  process.exit(1);
});
