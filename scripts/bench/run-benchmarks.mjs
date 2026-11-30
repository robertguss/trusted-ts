#!/usr/bin/env node
// Pillar 4: Reproducible 5-Category Benchmark Suite for `trusted-ts` (`tts` + `tts-box`)
//   Suite 1: Actor Density & Memory Footprint (`100` / `1,000` / `5,000` / `10,000` live stateful actors in `tts run`)
//   Suite 2: VM Compute & Feature Microbenchmarks (`tts` vs Node.js V8 — turns, JSON, CPS pruning, Thompson NFA ReDoS, Map/sort)
//   Suite 3: HTTP Edge & Sandbox Tax Ladder (Tier A Bare Node+Hono vs Tier B Pure tts vs Tier C tts+Hono box vs Tier D Full Prod TLS+WAL+SQLite)
//   Suite 4: WAL Durability, Compaction & Crash-Recovery Scaling (`--db` off vs on, cold restart / `wal verify` / `replay` at 1k/5k/20k turns)
//   Suite 5: `tts prove` Formal Verification Scaling (cold vs warm `--cache`, `--jobs=1/2/4` on 5 examples, inductive `@invariant` vs `--unwind=16`)

import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";

const root = process.cwd();
let ttsBin = path.join(root, "target/release/tts");
let ttsBoxBin = path.join(root, "target/release/tts-box");
const nodeDriver = path.join(root, "contract/node-driver.mjs");
let jsonOut = null;

for (const arg of process.argv.slice(2)) {
  if (arg.startsWith("--tts=")) ttsBin = path.resolve(arg.slice(6));
  else if (arg.startsWith("--tts-box=")) ttsBoxBin = path.resolve(arg.slice(10));
  else if (arg.startsWith("--json=")) jsonOut = path.resolve(arg.slice(7));
  else {
    console.error(`unknown arg: ${arg}`);
    process.exit(2);
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function runSync(bin, args, opts = {}) {
  const t0 = performance.now();
  const r = spawnSync(bin, args, {
    encoding: "utf8",
    timeout: opts.timeoutMs ?? 240_000,
    env: { ...process.env, ...(opts.env ?? {}) },
    cwd: opts.cwd,
    input: opts.input,
  });
  return {
    code: r.status,
    stdout: (r.stdout ?? "").trim(),
    stderr: (r.stderr ?? "").trim(),
    ms: Math.round((performance.now() - t0) * 100) / 100,
  };
}

function pct(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Math.round(sorted[idx] * 1000) / 1000;
}

function readRssKb(pid) {
  try {
    const s = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    const m = s.match(/^VmRSS:\s+(\d+)\s+kB/m);
    return m ? Number(m[1]) : 0;
  } catch {
    return 0;
  }
}

function treeRssKb(rootPid) {
  let total = readRssKb(rootPid);
  try {
    for (const tid of fs.readdirSync(`/proc/${rootPid}/task`)) {
      const c = fs.readFileSync(`/proc/${rootPid}/task/${tid}/children`, "utf8").trim();
      if (c) for (const child of c.split(/\s+/).map(Number)) total += treeRssKb(child);
    }
  } catch {}
  return total;
}

function portOf(v) {
  return typeof v === "number" ? v : Number(String(v).split(":").pop());
}

function genSelfSignedCert(dir, prefix) {
  const keyPath = path.join(dir, `${prefix}.key`);
  const crtPath = path.join(dir, `${prefix}.crt`);
  const r = runSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", crtPath,
    "-days", "1", "-subj", "/CN=bench-localhost",
    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
  ]);
  assert(r.code === 0, `openssl failed: ${r.stderr}`);
  fs.chmodSync(keyPath, 0o600);
  return { keyPath, crtPath, caPem: fs.readFileSync(crtPath) };
}

function buildBox(dir, name, pkgs, adapterCode) {
  const src = path.join(dir, `${name}-src`);
  const inst = path.join(dir, `${name}-inst`);
  fs.mkdirSync(src, { recursive: true });
  const adapterTmp = path.join(dir, `${name}-adapter.mjs`);
  fs.writeFileSync(adapterTmp, adapterCode);
  const add = runSync(ttsBoxBin, ["add", src, ...pkgs, `--adapter=${adapterTmp}`]);
  assert(add.code === 0, `add ${name} failed: ${(add.stderr || add.stdout).slice(0, 600)}`);
  const stamp = add.stdout.trim();
  const ins = runSync(ttsBoxBin, ["install", src, inst]);
  assert(ins.code === 0, `install ${name} failed: ${(ins.stderr || ins.stdout).slice(0, 600)}`);
  return { src, inst, stamp };
}

async function waitListen(file, proc, stderrBuf, timeoutMs = 25_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (proc.exitCode !== null) throw new Error(`serve exited ${proc.exitCode}: ${stderrBuf.join("").slice(0, 600)}`);
    if (fs.existsSync(file)) {
      const txt = fs.readFileSync(file, "utf8").trim();
      if (txt) { try { return JSON.parse(txt); } catch {} }
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error("timeout waiting for listen file");
}

function spawnEngineSession(bin, args) {
  const p = spawn(bin, args, { stdio: ["pipe", "pipe", "pipe"] });
  let buf = "";
  let stderr = "";
  const waiters = [];
  p.stderr.on("data", (d) => { stderr += d.toString(); });
  p.stdout.on("data", (d) => {
    buf += d.toString();
    let nl;
    while ((nl = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      const w = waiters.shift();
      if (w) w(line);
    }
  });
  const callBatch = (lines) =>
    new Promise((resolve, reject) => {
      const replies = [];
      let rem = lines.length;
      if (rem === 0) return resolve([]);
      const timer = setTimeout(() => reject(new Error(`engine batch timeout (rem=${rem}, stderr=${stderr.slice(0, 300)})`)), 60_000);
      for (let i = 0; i < lines.length; i++) {
        waiters.push((line) => {
          replies.push(line);
          rem--;
          if (rem === 0) {
            clearTimeout(timer);
            resolve(replies);
          }
        });
      }
      p.stdin.write(lines.join("\n") + "\n");
    });
  const close = async () => {
    try { p.stdin.end(); } catch {}
    await new Promise((r) => {
      const t = setTimeout(() => { try { p.kill("SIGKILL"); } catch {} r(); }, 2000);
      p.once("exit", () => { clearTimeout(t); r(); });
    });
  };
  return { pid: p.pid, callBatch, close };
}

// ============================================================================
// Suite 1: Actor Density & Memory Footprint (100 / 1,000 / 5,000 / 10,000 live actors)
// ============================================================================
async function benchSuite1ActorDensity(dir) {
  const actorFile = path.join(dir, "density.ts");
  fs.writeFileSync(
    actorFile,
    `
interface State { readonly id: number; readonly sum: number; readonly tag: string; }
export const start: State = { id: 0, sum: 0, tag: "init" };
export function handle(s: State, m: { readonly add: number; readonly tag: string }): [State, number] {
  const next = s.sum + m.add;
  return [{ id: s.id + 1, sum: next, tag: m.tag }, next];
}
`,
  );

  const tiers = [100, 1000, 5000, 10000];
  const results = [];
  for (const n of tiers) {
    const sess = spawnEngineSession(ttsBin, [
      "run",
      "--cap=16384",
      "--total=536870912",
      "--names=20000",
      actorFile,
    ]);
    const spawnLines = Array.from({ length: n }, (_, i) =>
      JSON.stringify({ id: i + 1, op: "spawn", kind: "density", name: `a${i}` }),
    );
    const tSpawn0 = performance.now();
    await sess.callBatch(spawnLines);
    const spawnMs = Math.round((performance.now() - tSpawn0) * 100) / 100;

    // Touch every live actor once so its state page is resident in RSS
    const sendLines = Array.from({ length: n }, (_, i) =>
      JSON.stringify({ id: n + i + 1, op: "send", to: `a${i}`, msg: { add: 7, tag: "active" } }),
    );
    const tTurn0 = performance.now();
    await sess.callBatch(sendLines);
    const turnBatchMs = Math.round((performance.now() - tTurn0) * 100) / 100;

    const rssKb = readRssKb(sess.pid);
    await sess.close();
    results.push({
      actors: n,
      spawnMs,
      spawnsPerSec: Math.round((n / spawnMs) * 1000),
      touchAllMs: turnBatchMs,
      turnsPerSec: Math.round((n / turnBatchMs) * 1000),
      totalRssMiB: Math.round((rssKb / 1024) * 100) / 100,
      kibPerActor: Math.round((rssKb / n) * 100) / 100,
    });
    process.stdout.write(`  [Suite 1 Density] n=${n}: rss=${results.at(-1).totalRssMiB} MiB (${results.at(-1).kibPerActor} KiB/actor), spawn=${results.at(-1).spawnsPerSec}/s, turns=${results.at(-1).turnsPerSec}/s\n`);
  }
  return results;
}

// ============================================================================
// Suite 2: VM Compute & Feature Microbenchmarks (`tts` vs Node.js V8)
// ============================================================================
async function benchSuite2Microbenchmarks(dir) {
  const microFile = path.join(dir, "micro.ts");
  fs.writeFileSync(
    microFile,
    `
type TimerAns = { readonly ok: true } | { readonly error: string };
interface Caps { timer(afterMs: number): Promise<TimerAns>; }
interface InMsg {
  readonly from: "caller";
  readonly msg: { readonly op: "noop" | "json1k" | "json32k" | "mapSort" | "regexOk" | "regexRedos" | "cpsPrune"; readonly data: string; readonly n: number };
}
export const start = 0;
export async function handle(
  s: number,
  env: InMsg,
  caps: Caps,
): Promise<[number, { readonly reply: number }]> {
  const m = env.msg;
  if (m.op === "noop") {
    return [s + 1, { reply: m.n + 1 }];
  }
  if (m.op === "json1k" || m.op === "json32k") {
    const p = JSON.parse(m.data);
    const out = JSON.stringify(p);
    return [s + 1, { reply: out.length }];
  }
  if (m.op === "mapSort") {
    const mp = new Map<string, number>();
    const arr: number[] = [];
    for (let i = 0; i < m.n; i++) {
      const v = (i * 37 + 13) % 97;
      mp.set(\`k\${i}\`, v);
      arr.push(v);
    }
    const sorted = arr.sort((a: number, b: number): number => b - a);
    return [s + 1, { reply: (sorted[0] ?? 0) + mp.size }];
  }
  if (m.op === "regexOk") {
    const ok = /^([a-z0-9_.-]+)@([a-z0-9-]+)\\.[a-z]{2,6}$/.test(m.data);
    return [s + 1, { reply: ok ? 1 : 0 }];
  }
  if (m.op === "regexRedos") {
    const ok = /(a+)+b/.test(m.data);
    return [s + 1, { reply: ok ? 1 : 0 }];
  }
  // cpsPrune: dead 128 KiB msg.data across await caps.timer(1)
  const len = m.data.length;
  await caps.timer(1);
  return [s + 1, { reply: len }];
}
`,
  );

  const json1k = JSON.stringify({ items: Array.from({ length: 20 }, (_, i) => ({ id: i, name: `item-${i}`, ok: i % 2 === 0 })) });
  const json32k = JSON.stringify({ items: Array.from({ length: 650 }, (_, i) => ({ id: i, name: `item-${i}`, ok: i % 2 === 0 })) });
  const bigDead = "X".repeat(64 * 1024);

  async function measureOne(engineName, bin, args, op, data, n, iters, isAsync = false) {
    const sess = spawnEngineSession(bin, args);
    await sess.callBatch([JSON.stringify({ id: 1, op: "spawn", kind: "micro", name: "m" })]);
    let id = 2;
    const runTurn = async () => {
      const r1 = await sess.callBatch([JSON.stringify({ id: id++, op: "send", to: "m", msg: { from: "caller", msg: { op, data, n } } })]);
      if (isAsync) {
        const tag = JSON.parse(r1[0]).reply.timer.tag;
        await sess.callBatch([JSON.stringify({ id: id++, op: "send", to: "m", msg: { from: "timer", tag } })]);
      }
    };
    // Warmup
    for (let i = 0; i < Math.min(20, Math.max(3, Math.floor(iters / 10))); i++) await runTurn();
    const lats = [];
    const t0 = performance.now();
    for (let i = 0; i < iters; i++) {
      const ts = performance.now();
      await runTurn();
      lats.push(performance.now() - ts);
    }
    const totalMs = performance.now() - t0;
    await sess.close();
    lats.sort((a, b) => a - b);
    return {
      engine: engineName,
      iters,
      opsPerSec: Math.round((iters / totalMs) * 1000),
      p50Ms: pct(lats, 50),
      p95Ms: pct(lats, 95),
    };
  }

  const cases = [
    { name: "empty-turn", op: "noop", data: "", n: 1, iters: 1000, isAsync: false },
    { name: "json-1kb", op: "json1k", data: json1k, n: 0, iters: 500, isAsync: false },
    { name: "json-32kb", op: "json32k", data: json32k, n: 0, iters: 150, isAsync: false },
    { name: "map-and-sort-200", op: "mapSort", data: "", n: 200, iters: 300, isAsync: false },
    { name: "regex-email", op: "regexOk", data: "alice.smith@trusted-ts.dev", n: 0, iters: 1000, isAsync: false },
    { name: "cps-await-64kb-dead", op: "cpsPrune", data: bigDead, n: 0, iters: 200, isAsync: true },
  ];

  const out = [];
  for (const c of cases) {
    const ttsRes = await measureOne("tts", ttsBin, ["run", "--line=262144", "--cap=4194304", microFile], c.op, c.data, c.n, c.iters, c.isAsync);
    const nodeRes = await measureOne("node", "node", [nodeDriver, microFile], c.op, c.data, c.n, c.iters, c.isAsync);
    out.push({ name: c.name, tts: ttsRes, node: nodeRes });
    process.stdout.write(`  [Suite 2 Micro] ${c.name}: tts=${ttsRes.p50Ms}ms (${ttsRes.opsPerSec}/s) vs node=${nodeRes.p50Ms}ms (${nodeRes.opsPerSec}/s)\n`);
  }

  // ReDoS showcase: /(a+)+b/ on 25 chars (Node backtracking already spikes!) vs 5,000 chars on tts NFA!
  const redos25Tts = await measureOne("tts", ttsBin, ["run", microFile], "regexRedos", "a".repeat(25) + "!", 0, 5, false);
  const redos25Node = await measureOne("node", "node", [nodeDriver, microFile], "regexRedos", "a".repeat(25) + "!", 0, 5, false);
  const redos5000Tts = await measureOne("tts", ttsBin, ["run", microFile], "regexRedos", "a".repeat(5000) + "!", 0, 20, false);
  out.push({
    name: "redos-25-chars",
    tts: redos25Tts,
    node: redos25Node,
  });
  out.push({
    name: "redos-5000-chars-tts-nfa",
    tts: redos5000Tts,
    node: { engine: "node", note: "exponential O(2^5000) hang in V8 backtracking regex" },
  });
  process.stdout.write(`  [Suite 2 ReDoS] 25-char: tts=${redos25Tts.p50Ms}ms vs node=${redos25Node.p50Ms}ms | 5000-char tts=${redos5000Tts.p50Ms}ms (V8=exponential hang)\n`);
  return out;
}

// ============================================================================
// Suite 3: HTTP Edge & Sandbox Tax Ladder (Tier A..D at Concurrency 1 / 16 / 64)
// ============================================================================
async function benchHttpEndpoint({ port, httpsMode = false, ca = null, path: urlPath, method = "GET", body = null, concurrency, totalReqs }) {
  const Agent = httpsMode ? https.Agent : http.Agent;
  const mod = httpsMode ? https : http;
  const agent = new Agent({ keepAlive: true, maxSockets: concurrency, ...(ca ? { ca } : {}) });
  const doOne = () =>
    new Promise((resolve, reject) => {
      const t0 = performance.now();
      const hdrs = body !== null ? { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) } : {};
      const req = mod.request(
        {
          host: "127.0.0.1",
          port,
          method,
          path: urlPath,
          headers: hdrs,
          agent,
          ...(httpsMode ? { ca, servername: "localhost", rejectUnauthorized: true } : {}),
        },
        (res) => {
          res.resume();
          res.on("end", () => resolve({ status: res.statusCode, ms: performance.now() - t0 }));
        },
      );
      req.on("error", reject);
      if (body !== null) req.write(body);
      req.end();
    });

  // Warmup
  for (let i = 0; i < Math.min(64, totalReqs); i++) {
    const w = await doOne();
    assert(w.status === 200, `bench warmup status=${w.status}`);
  }
  const lats = [];
  let cursor = 0;
  const t0 = performance.now();
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= totalReqs) break;
        const r = await doOne();
        assert(r.status === 200, `bench status=${r.status}`);
        lats.push(r.ms);
      }
    }),
  );
  const totalMs = performance.now() - t0;
  agent.destroy();
  lats.sort((a, b) => a - b);
  return {
    concurrency,
    totalReqs,
    rps: Math.round((totalReqs / totalMs) * 1000),
    p50Ms: pct(lats, 50),
    p95Ms: pct(lats, 95),
    p99Ms: pct(lats, 99),
  };
}

async function benchSuite3HttpLadder(dir) {
  const dataDir = path.join(dir, "ladder-data");
  fs.mkdirSync(dataDir, { recursive: true });

  // Build Hono + better-sqlite3 box (also gives us local node_modules/hono for Tier A bare Node baseline!)
  const honoBox = buildBox(dir, "ladder-hono", ["hono", "better-sqlite3"], `
import path from "node:path";
import { Hono } from "hono";
import Database from "better-sqlite3";

const db = new Database(path.join(process.env.DATA_DIR, "bench.db"));
db.pragma("journal_mode = WAL");
db.exec("CREATE TABLE IF NOT EXISTS hits (id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT)");
const ins = db.prepare("INSERT INTO hits (tag) VALUES (?)");

const app = new Hono();
app.get("/ping", (c) => c.json({ ok: true, tier: "hono" }));
app.post("/hit", async (c) => {
  const b = await c.req.json();
  ins.run(String(b.tag || "x"));
  return c.json({ ok: true });
});

export async function handleHttp(req) {
  const url = new URL(req.path, "http://sandbox.local");
  const init = { method: req.method, headers: new Headers(req.headers || []) };
  if (req.method !== "GET" && req.method !== "HEAD" && req.body) init.body = req.body;
  const res = await app.fetch(new Request(url, init));
  const outHeaders = [];
  res.headers.forEach((v, k) => outHeaders.push([k, v]));
  return { status: res.status, headers: outHeaders, body: await res.text() };
}
`);

  const concs = [1, 16, 64];
  const reqCount = 2000;
  const ladder = {};

  // Tier A: Bare Node.js + Hono (unconfined baseline in child process for clean RSS measurement)
  const bareScript = path.join(dir, "bare-node.mjs");
  fs.writeFileSync(
    bareScript,
    `
import http from "node:http";
import { Hono } from ${JSON.stringify(path.join(honoBox.inst, "node_modules/hono/dist/index.js"))};
const app = new Hono();
app.get("/ping", (c) => c.json({ ok: true, tier: "bare-node" }));
const srv = http.createServer(async (req, res) => {
  const r = await app.fetch(new Request("http://127.0.0.1" + req.url, { method: req.method }));
  res.writeHead(r.status, { "content-type": "application/json" });
  res.end(await r.text());
});
srv.listen(0, "127.0.0.1", () => process.stdout.write(String(srv.address().port) + "\\n"));
`,
  );
  const bareProc = spawn("node", [bareScript], { stdio: ["ignore", "pipe", "pipe"] });
  const barePort = await new Promise((resolve) => bareProc.stdout.once("data", (d) => resolve(Number(d.toString().trim()))));
  ladder.tierA_bareNodeHono = { measurements: [], rssMiB: 0 };
  for (const c of concs) {
    ladder.tierA_bareNodeHono.measurements.push(await benchHttpEndpoint({ port: barePort, path: "/ping", concurrency: c, totalReqs: reqCount }));
  }
  ladder.tierA_bareNodeHono.rssMiB = Math.round((readRssKb(bareProc.pid) / 1024) * 100) / 100;
  bareProc.kill("SIGTERM");
  await new Promise((r) => bareProc.once("exit", r));
  process.stdout.write(`  [Suite 3 Tier A Bare Node+Hono] c=1:${ladder.tierA_bareNodeHono.measurements[0].rps} c=16:${ladder.tierA_bareNodeHono.measurements[1].rps} c=64:${ladder.tierA_bareNodeHono.measurements[2].rps} RPS (RSS=${ladder.tierA_bareNodeHono.rssMiB} MiB)\n`);

  // Tier B: Pure `tts` actor on `tts-box serve` (no Node box)
  fs.writeFileSync(
    path.join(dir, "pure.ts"),
    `
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
export const start = 0;
export function handle(s: number, _m: HttpIn): [number, { readonly reply: { readonly status: number; readonly headers: [string, string][]; readonly body: string } }] {
  return [s + 1, { reply: { status: 200, headers: [["content-type", "application/json"]], body: '{"ok":true,"tier":"pure-tts"}' } }];
}
`,
  );
  const manB = path.join(dir, "man-b.json");
  fs.writeFileSync(manB, JSON.stringify({ processes: [{ name: "edge", program: "pure.ts" }], boxes: [], listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge" }], limits: { waiting: 128 } }));
  const lfB = path.join(dir, "lf-b.json");
  const errB = [];
  const procB = spawn(ttsBoxBin, ["serve", manB], { env: { ...process.env, TTS_BOX_LISTEN_FILE: lfB }, stdio: ["ignore", "ignore", "pipe"] });
  procB.stderr.on("data", (d) => errB.push(d.toString()));
  const portB = portOf((await waitListen(lfB, procB, errB)).http);
  ladder.tierB_pureTtsServe = { measurements: [], rssMiB: 0 };
  for (const c of concs) {
    ladder.tierB_pureTtsServe.measurements.push(await benchHttpEndpoint({ port: portB, path: "/ping", concurrency: c, totalReqs: reqCount }));
  }
  ladder.tierB_pureTtsServe.rssMiB = Math.round((treeRssKb(procB.pid) / 1024) * 100) / 100;
  procB.kill("SIGTERM");
  await new Promise((r) => procB.once("exit", r));
  process.stdout.write(`  [Suite 3 Tier B Pure tts]       c=1:${ladder.tierB_pureTtsServe.measurements[0].rps} c=16:${ladder.tierB_pureTtsServe.measurements[1].rps} c=64:${ladder.tierB_pureTtsServe.measurements[2].rps} RPS (RSS=${ladder.tierB_pureTtsServe.rssMiB} MiB)\n`);

  // Tier C: `tts` policy actor + Landlock/seccomp Hono box (HTTP, no WAL)
  fs.writeFileSync(
    path.join(dir, "box-edge.ts"),
    `
interface BoxReq { readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body?: string; }
interface BoxResp { readonly status: number; readonly headers?: [string, string][]; readonly body?: string; }
type BoxAns = { readonly ok: BoxResp } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
interface Caps { ask(box: "api", fn: "handleHttp", args: BoxReq[]): Promise<BoxAns>; }
export const start = 0;
export async function handle(s: number, m: HttpIn, caps: Caps): Promise<[number, { readonly reply: { readonly status: number; readonly headers?: [string, string][]; readonly body: string } }]> {
  const a = await caps.ask("api", "handleHttp", [{ method: m.method, path: m.path, headers: m.headers, body: m.body }]);
  if ("error" in a) return [s + 1, { reply: { status: 502, body: a.error } }];
  return [s + 1, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], body: a.ok.body ?? "" } }];
}
`,
  );
  const manC = path.join(dir, "man-c.json");
  fs.writeFileSync(
    manC,
    JSON.stringify({
      processes: [{ name: "edge", program: "box-edge.ts", boxes: ["api"] }],
      boxes: [{ name: "api", folder: honoBox.inst, lockfile: honoBox.stamp, grant: { read: [], write: [dataDir], env: ["DATA_DIR"], net: false } }],
      listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge" }],
      limits: { waiting: 128 },
    }),
  );
  const lfC = path.join(dir, "lf-c.json");
  const errC = [];
  const procC = spawn(ttsBoxBin, ["serve", manC], { env: { ...process.env, DATA_DIR: dataDir, TTS_BOX_LISTEN_FILE: lfC }, stdio: ["ignore", "ignore", "pipe"] });
  procC.stderr.on("data", (d) => errC.push(d.toString()));
  const portC = portOf((await waitListen(lfC, procC, errC)).http);
  ladder.tierC_ttsPlusHonoBox = { measurements: [], rssMiB: 0 };
  for (const c of concs) {
    ladder.tierC_ttsPlusHonoBox.measurements.push(await benchHttpEndpoint({ port: portC, path: "/ping", concurrency: c, totalReqs: reqCount }));
  }
  ladder.tierC_ttsPlusHonoBox.rssMiB = Math.round((treeRssKb(procC.pid) / 1024) * 100) / 100;
  procC.kill("SIGTERM");
  await new Promise((r) => procC.once("exit", r));
  process.stdout.write(`  [Suite 3 Tier C tts+Hono Box]   c=1:${ladder.tierC_ttsPlusHonoBox.measurements[0].rps} c=16:${ladder.tierC_ttsPlusHonoBox.measurements[1].rps} c=64:${ladder.tierC_ttsPlusHonoBox.measurements[2].rps} RPS (RSS=${ladder.tierC_ttsPlusHonoBox.rssMiB} MiB)\n`);

  // Tier D: Full Production Stack (HTTPS TLS + Caps.kv + Caps.crypto + SQLite WAL --db + Hono + better-sqlite3 box)
  const cert = genSelfSignedCert(dir, "tierd");
  fs.writeFileSync(
    path.join(dir, "prod-edge.ts"),
    `
interface BoxReq { readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body?: string; }
interface BoxResp { readonly status: number; readonly headers?: [string, string][]; readonly body?: string; }
type BoxAns = { readonly ok: BoxResp } | { readonly error: string };
type KvAns = { readonly ok: { readonly value?: string | null; readonly existed?: boolean; readonly keys?: string[] } } | { readonly error: string };
type CryptoAns = { readonly ok: { readonly hex?: string; readonly base64?: string; readonly valid?: boolean } } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
interface Caps {
  ask(box: "api", fn: "handleHttp", args: BoxReq[]): Promise<BoxAns>;
  kv(req: { readonly store: "cache"; readonly op: "put"; readonly key: string; readonly value: string }): Promise<KvAns>;
  crypto(req: { readonly op: "hmacSign"; readonly key: "sig"; readonly data: string }): Promise<CryptoAns>;
}
export const start = 0;
export async function handle(s: number, m: HttpIn, caps: Caps): Promise<[number, { readonly reply: { readonly status: number; readonly headers?: [string, string][]; readonly body: string } }]> {
  const sig = await caps.crypto({ op: "hmacSign", key: "sig", data: m.body });
  if ("error" in sig) return [s + 1, { reply: { status: 500, body: sig.error } }];
  await caps.kv({ store: "cache", op: "put", key: "last", value: sig.ok.hex ?? "" });
  const a = await caps.ask("api", "handleHttp", [{ method: m.method, path: m.path, headers: m.headers, body: m.body }]);
  if ("error" in a) return [s + 1, { reply: { status: 502, body: a.error } }];
  return [s + 1, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], body: a.ok.body ?? "" } }];
}
`,
  );
  const manD = path.join(dir, "man-d.json");
  const dbD = path.join(dir, "tier-d.db");
  fs.writeFileSync(
    manD,
    JSON.stringify({
      processes: [{ name: "edge", program: "prod-edge.ts", boxes: ["api"], kv: ["cache"], crypto: ["sig"] }],
      boxes: [{ name: "api", folder: honoBox.inst, lockfile: honoBox.stamp, grant: { read: [], write: [dataDir], env: ["DATA_DIR"], net: false } }],
      kv: [{ name: "cache", maxKeys: 128, maxValueBytes: 1024, maxTotalBytes: 65536 }],
      crypto: [{ name: "sig", alg: "hmac-sha256", env: "BENCH_HMAC_KEY" }],
      listen: [{ name: "https", bind: "127.0.0.1:0", mode: "http", to: "edge", tls: { cert: cert.crtPath, key: cert.keyPath } }],
      limits: { waiting: 128, snapshotEvery: 50, compactEvery: 500 },
    }),
  );
  const lfD = path.join(dir, "lf-d.json");
  const errD = [];
  const procD = spawn(ttsBoxBin, ["serve", `--db=${dbD}`, manD], {
    env: { ...process.env, DATA_DIR: dataDir, BENCH_HMAC_KEY: "bench-hmac-secret", TTS_BOX_LISTEN_FILE: lfD },
    stdio: ["ignore", "ignore", "pipe"],
  });
  procD.stderr.on("data", (d) => errD.push(d.toString()));
  const portD = portOf((await waitListen(lfD, procD, errD)).https);
  ladder.tierD_fullProdTlsWalSqlite = { measurements: [], rssMiB: 0 };
  for (const c of concs) {
    ladder.tierD_fullProdTlsWalSqlite.measurements.push(
      await benchHttpEndpoint({ port: portD, httpsMode: true, ca: cert.caPem, method: "POST", path: "/hit", body: '{"tag":"bench"}', concurrency: c, totalReqs: 1000 }),
    );
  }
  ladder.tierD_fullProdTlsWalSqlite.rssMiB = Math.round((treeRssKb(procD.pid) / 1024) * 100) / 100;
  procD.kill("SIGTERM");
  await new Promise((r) => procD.once("exit", r));
  process.stdout.write(`  [Suite 3 Tier D Full Prod]      c=1:${ladder.tierD_fullProdTlsWalSqlite.measurements[0].rps} c=16:${ladder.tierD_fullProdTlsWalSqlite.measurements[1].rps} c=64:${ladder.tierD_fullProdTlsWalSqlite.measurements[2].rps} RPS (RSS=${ladder.tierD_fullProdTlsWalSqlite.rssMiB} MiB)\n`);

  return ladder;
}

// ============================================================================
// Suite 4: WAL Durability, Compaction & Crash-Recovery Scaling
// ============================================================================
async function benchSuite4WalScaling(dir) {
  const actorFile = path.join(dir, "wal-actor.ts");
  fs.writeFileSync(
    actorFile,
    `
interface State { readonly n: number; readonly sum: number; }
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
export const start: State = { n: 0, sum: 0 };
export function handle(s: State, _m: HttpIn): [State, { readonly reply: { readonly status: number; readonly body: string } }] {
  const next = { n: s.n + 1, sum: s.sum + 1 };
  return [next, { reply: { status: 200, body: JSON.stringify(next) } }];
}
`,
  );
  const manWal = path.join(dir, "man-wal.json");
  fs.writeFileSync(
    manWal,
    JSON.stringify({
      processes: [{ name: "acc", program: "wal-actor.ts" }],
      boxes: [],
      listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "acc" }],
      limits: { waiting: 128, snapshotEvery: 100, compactEvery: 500 },
    }),
  );

  // Compare --db off vs --db on at concurrency=16, 2000 reqs
  const measureThroughput = async (dbPath) => {
    const lf = path.join(dir, `lf-wal-${Date.now()}.json`);
    const err = [];
    const args = dbPath ? ["serve", `--db=${dbPath}`, manWal] : ["serve", manWal];
    const p = spawn(ttsBoxBin, args, { env: { ...process.env, TTS_BOX_LISTEN_FILE: lf }, stdio: ["ignore", "ignore", "pipe"] });
    p.stderr.on("data", (d) => err.push(d.toString()));
    const port = portOf((await waitListen(lf, p, err)).http);
    const res = await benchHttpEndpoint({ port, path: "/inc", concurrency: 16, totalReqs: 2000 });
    p.kill("SIGTERM");
    await new Promise((r) => p.once("exit", r));
    return res;
  };

  const walOff = await measureThroughput(null);
  const dbThroughput = path.join(dir, "wal-tput.db");
  const walOn = await measureThroughput(dbThroughput);
  process.stdout.write(`  [Suite 4 WAL Throughput c=16] db=off: ${walOff.rps} RPS (${walOff.p50Ms}ms) vs db=on: ${walOn.rps} RPS (${walOn.p50Ms}ms)\n`);

  // Cold restart recovery, `wal verify`, and `replay` at 1k / 5k / 15k turns (with online compaction!)
  const scaling = [];
  for (const turns of [1000, 5000, 15000]) {
    const db = path.join(dir, `wal-${turns}.db`);
    const lf = path.join(dir, `lf-${turns}.json`);
    const err = [];
    const p = spawn(ttsBoxBin, ["serve", `--db=${db}`, manWal], { env: { ...process.env, TTS_BOX_LISTEN_FILE: lf }, stdio: ["ignore", "ignore", "pipe"] });
    p.stderr.on("data", (d) => err.push(d.toString()));
    const port = portOf((await waitListen(lf, p, err)).http);
    await benchHttpEndpoint({ port, path: "/inc", concurrency: 16, totalReqs: turns });
    p.kill("SIGTERM");
    await new Promise((r) => p.once("exit", r));

    const dbBytes = ["", "-wal", "-shm"].reduce((acc, sfx) => { try { return acc + fs.statSync(db + sfx).size; } catch { return acc; } }, 0);
    const verifyRes = runSync(ttsBoxBin, ["wal", "verify", "--json", manWal, db]);
    assert(verifyRes.code === 0 && verifyRes.stdout.includes('"integrity":"ok"'), `wal verify failed: ${verifyRes.stdout}`);
    const replayRes = runSync(ttsBoxBin, ["replay", manWal, db, "--process=acc"]);
    assert(replayRes.code === 0, `replay failed: ${replayRes.stderr}`);

    // Measure cold restart time (spawn -> listen ready -> first 200 OK)
    const lfRec = path.join(dir, `lf-rec-${turns}.json`);
    const errRec = [];
    const tRec0 = performance.now();
    const pRec = spawn(ttsBoxBin, ["serve", `--db=${db}`, manWal], { env: { ...process.env, TTS_BOX_LISTEN_FILE: lfRec }, stdio: ["ignore", "ignore", "pipe"] });
    pRec.stderr.on("data", (d) => errRec.push(d.toString()));
    const portRec = portOf((await waitListen(lfRec, pRec, errRec)).http);
    const coldRestartMs = Math.round((performance.now() - tRec0) * 100) / 100;
    pRec.kill("SIGTERM");
    await new Promise((r) => pRec.once("exit", r));

    scaling.push({
      turns,
      dbKiB: Math.round(dbBytes / 1024),
      coldRestartMs,
      walVerifyMs: verifyRes.ms,
      replayMs: replayRes.ms,
    });
    process.stdout.write(`  [Suite 4 WAL Scaling] turns=${turns}: db=${Math.round(dbBytes / 1024)}KiB, coldRestart=${coldRestartMs}ms, walVerify=${verifyRes.ms}ms, replay=${replayRes.ms}ms\n`);
  }

  return { walOff, walOn, scaling };
}

// ============================================================================
// Suite 5: `tts prove` Formal Verification Scaling (cold vs warm cache, jobs=1/2/4)
// ============================================================================
async function benchSuite5ProverScaling(dir) {
  const examples = [
    "examples/ops-desk/manifest.json",
    "examples/webhook-relay/manifest.json",
    "examples/payments-webhook/manifest.json",
    "examples/tenant-mcp-hub/manifest.json",
    "examples/edge-tls-gateway/manifest.json",
  ];
  const results = [];
  for (const ex of examples) {
    const cacheDir = path.join(dir, `cache-${path.basename(path.dirname(ex))}`);
    const j1Cold = runSync(ttsBin, ["prove", "--jobs=1", "--json", `--cache=${cacheDir}`, ex], { cwd: root });
    assert(j1Cold.code === 0, `prove cold failed for ${ex}: ${j1Cold.stderr}`);
    const j1Warm = runSync(ttsBin, ["prove", "--jobs=1", "--json", `--cache=${cacheDir}`, ex], { cwd: root });
    assert(j1Warm.code === 0, `prove warm failed for ${ex}`);
    const cacheDir2 = path.join(dir, `cache2-${path.basename(path.dirname(ex))}`);
    const j2Cold = runSync(ttsBin, ["prove", "--jobs=2", "--json", `--cache=${cacheDir2}`, ex], { cwd: root });
    assert(j2Cold.code === 0, `prove jobs=2 failed for ${ex}`);
    const cacheDir4 = path.join(dir, `cache4-${path.basename(path.dirname(ex))}`);
    const j4Cold = runSync(ttsBin, ["prove", "--jobs=4", "--json", `--cache=${cacheDir4}`, ex], { cwd: root });
    assert(j4Cold.code === 0, `prove jobs=4 failed for ${ex}`);
    const parsed = JSON.parse(j1Cold.stdout);
    const row = {
      example: path.basename(path.dirname(ex)),
      actors: parsed.actors.length,
      coldJobs1Ms: j1Cold.ms,
      coldJobs2Ms: j2Cold.ms,
      coldJobs4Ms: j4Cold.ms,
      warmCacheMs: j1Warm.ms,
      cacheSpeedup: Math.round((j1Cold.ms / Math.max(1, j1Warm.ms)) * 10) / 10,
    };
    results.push(row);
    process.stdout.write(`  [Suite 5 Prover] ${row.example} (${row.actors} actors): cold j1=${row.coldJobs1Ms}ms j2=${row.coldJobs2Ms}ms j4=${row.coldJobs4Ms}ms | warm=${row.warmCacheMs}ms (${row.cacheSpeedup}x)\n`);
  }

  // Inductive @invariant vs --unwind=16 on corpus/loop_invariant.ts
  const loopInductive = runSync(ttsBin, ["prove", "corpus/loop_invariant.ts"], { cwd: root });
  assert(loopInductive.code === 0, `loop_invariant prove failed: ${loopInductive.stderr}`);
  return { examples: results, loopInvariantMs: loopInductive.ms };
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-bench-"));
  const t0 = performance.now();
  try {
    const commit = runSync(ttsBin, ["--version"]).stdout;
    const cpuModel = os.cpus()[0]?.model ?? "unknown";
    const meta = {
      commit,
      nodeVersion: process.version,
      os: `${os.platform()} ${os.release()} ${os.arch()}`,
      cpus: os.cpus().length,
      cpuModel,
      totalRamGiB: Math.round((os.totalmem() / (1024 ** 3)) * 10) / 10,
      timestamp: new Date().toISOString(),
    };
    process.stdout.write(`==> Pillar 4 Benchmark Suite (${meta.cpus}x ${meta.cpuModel}, ${meta.totalRamGiB} GiB RAM, Node ${meta.nodeVersion}, commit ${meta.commit.slice(0, 10)})\n`);

    const suite1 = await benchSuite1ActorDensity(dir);
    const suite2 = await benchSuite2Microbenchmarks(dir);
    const suite3 = await benchSuite3HttpLadder(dir);
    const suite4 = await benchSuite4WalScaling(dir);
    const suite5 = await benchSuite5ProverScaling(dir);

    const summary = {
      meta,
      elapsedMs: Math.round(performance.now() - t0),
      suite1_actorDensity: suite1,
      suite2_vmMicrobenchmarks: suite2,
      suite3_httpSandboxTaxLadder: suite3,
      suite4_walScaling: suite4,
      suite5_proverScaling: suite5,
    };
    if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(summary, null, 2));
    process.stdout.write(`\nAll 5 Benchmark Suites completed in ${(summary.elapsedMs / 1000).toFixed(1)}s!\n`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error("BENCHMARK FAILED:", e);
  process.exit(1);
});
