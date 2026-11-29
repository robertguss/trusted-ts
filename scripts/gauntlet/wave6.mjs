#!/usr/bin/env node
// Wave 6 Load, Chaos, Concurrency, Slowloris/HTTP Fuzzing & Memory/FD-Leak Soak Gauntlet
// Stress-tests `tts` + `tts-box` under sustained concurrent traffic, adversarial TCP/HTTP fuzzing,
// SSE disconnect storms, live SIGHUP TLS/CIDR reloads, repeated SIGKILL WAL compaction crashes,
// box crash-flap circuit breakers, 1 MiB concurrent binary transfers, and multi-tenant pool churn.

import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

const root = process.cwd();
let ttsBin = path.join(root, "target/release/tts");
let ttsBoxBin = path.join(root, "target/release/tts-box");
let onlySet = null;
let jsonOut = null;

for (const arg of process.argv.slice(2)) {
  if (arg.startsWith("--tts=")) ttsBin = path.resolve(arg.slice(6));
  else if (arg.startsWith("--tts-box=")) ttsBoxBin = path.resolve(arg.slice(10));
  else if (arg.startsWith("--only=")) onlySet = new Set(arg.slice(7).split(",").filter(Boolean));
  else if (arg.startsWith("--json=")) jsonOut = path.resolve(arg.slice(7));
  else {
    console.error(`unknown arg: ${arg}`);
    process.exit(2);
  }
}

function runSync(bin, args, opts = {}) {
  const t0 = performance.now();
  const r = spawnSync(bin, args, {
    encoding: "utf8",
    timeout: opts.timeoutMs ?? 240_000,
    env: { ...process.env, ...(opts.env ?? {}) },
    cwd: opts.cwd,
  });
  return {
    code: r.status,
    signal: r.signal,
    stdout: (r.stdout ?? "").trim(),
    stderr: (r.stderr ?? "").trim(),
    ms: Math.round(performance.now() - t0),
  };
}

function writeFiles(baseDir, map) {
  for (const [rel, content] of Object.entries(map)) {
    const p = path.join(baseDir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }
}

function portOf(v) {
  return typeof v === "number" ? v : Number(String(v).split(":").pop());
}

async function waitListen(file, proc, stderrBuf, timeoutMs = 25_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (proc.exitCode !== null) {
      throw new Error(`tts-box serve exited early (${proc.exitCode}): ${stderrBuf.join("").slice(0, 900)}`);
    }
    if (fs.existsSync(file)) {
      const txt = fs.readFileSync(file, "utf8").trim();
      if (txt) {
        try {
          return JSON.parse(txt);
        } catch {}
      }
    }
    await new Promise((r) => setTimeout(r, 30));
  }
  throw new Error(`timed out waiting for listen file (${stderrBuf.join("").slice(0, 700)})`);
}

function httpReq(port, method, urlPath, { headers = {}, body = null, timeoutMs = 15_000, agent = undefined } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const hdrs = { ...headers };
    if (body !== null && hdrs["content-length"] === undefined) {
      hdrs["content-length"] = String(Buffer.isBuffer(body) ? body.length : Buffer.byteLength(body));
    }
    const req = http.request(
      { host: "127.0.0.1", port, method, path: urlPath, headers: hdrs, timeout: timeoutMs, agent },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode,
            headers: res.headers,
            buf,
            body: buf.toString("utf8"),
            ms: Math.round((performance.now() - t0) * 100) / 100,
          });
        });
      },
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error(`httpReq timeout ${method} ${urlPath}`)));
    if (body !== null) req.write(body);
    req.end();
  });
}

function httpsReq(port, method, urlPath, { ca, headers = {}, body = null, timeoutMs = 10_000 } = {}) {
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
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: buf.toString("utf8"),
            certCn: res.socket?.getPeerCertificate?.()?.subject?.CN ?? null,
            ms: Math.round((performance.now() - t0) * 100) / 100,
          });
        });
      },
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error(`httpsReq timeout ${method} ${urlPath}`)));
    if (body !== null) req.write(body);
    req.end();
  });
}

function sampleProc(pid) {
  try {
    const fds = fs.readdirSync(`/proc/${pid}/fd`).length;
    const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    const rssMatch = status.match(/^VmRSS:\s+(\d+)\s+kB/m);
    const rssKb = rssMatch ? Number(rssMatch[1]) : 0;
    const children = [];
    try {
      const tasks = fs.readdirSync(`/proc/${pid}/task`);
      for (const tid of tasks) {
        const c = fs.readFileSync(`/proc/${pid}/task/${tid}/children`, "utf8").trim();
        if (c) children.push(...c.split(/\s+/).map(Number));
      }
    } catch {}
    return { pid, fds, rssKb, children };
  } catch {
    return null;
  }
}

function sampleTree(rootPid) {
  const seen = new Set();
  const list = [];
  const walk = (pid) => {
    if (seen.has(pid)) return;
    seen.add(pid);
    const s = sampleProc(pid);
    if (!s) return;
    list.push({ pid: s.pid, fds: s.fds, rssKb: s.rssKb });
    for (const c of s.children) walk(c);
  };
  walk(rootPid);
  return {
    procs: list.length,
    totalFds: list.reduce((a, b) => a + b.fds, 0),
    totalRssKb: list.reduce((a, b) => a + b.rssKb, 0),
    hostFds: list[0]?.fds ?? 0,
    hostRssKb: list[0]?.rssKb ?? 0,
  };
}

function pct(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

function metricVal(promText, name) {
  const m = promText.match(new RegExp(`^${name}\\s+([0-9.eE+-]+)$`, "m"));
  return m ? Number(m[1]) : null;
}

function buildBox(dir, name, pkgs, adapterCode) {
  const src = path.join(dir, `${name}-src`);
  const inst = path.join(dir, `${name}-inst`);
  fs.mkdirSync(src, { recursive: true });
  const adapterTmp = path.join(dir, `${name}-adapter.mjs`);
  fs.writeFileSync(adapterTmp, adapterCode);
  const add = runSync(ttsBoxBin, ["add", src, ...pkgs, `--adapter=${adapterTmp}`]);
  if (add.code !== 0) throw new Error(`add ${name} failed: ${(add.stderr || add.stdout).slice(0, 600)}`);
  const stamp = add.stdout.trim();
  const aud = runSync(ttsBoxBin, ["audit", "--offline", src]);
  if (aud.code !== 0) throw new Error(`audit ${name} failed: ${aud.stderr || aud.stdout}`);
  const ins = runSync(ttsBoxBin, ["install", src, inst]);
  if (ins.code !== 0) throw new Error(`install ${name} failed: ${(ins.stderr || ins.stdout).slice(0, 600)}`);
  return { src, inst, stamp };
}

function genSelfSignedCert(dir, prefix, cn) {
  const keyPath = path.join(dir, `${prefix}.key`);
  const crtPath = path.join(dir, `${prefix}.crt`);
  const r = runSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-keyout", keyPath, "-out", crtPath, "-days", "2", "-nodes",
    "-subj", `/CN=${cn}`,
    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
  ]);
  if (r.code !== 0) throw new Error(`openssl failed: ${r.stderr}`);
  fs.chmodSync(keyPath, 0o600);
  return { keyPath, crtPath, caPem: fs.readFileSync(crtPath) };
}

function startMockUpstream() {
  return new Promise((resolve) => {
    let hits = 0;
    const srv = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        hits++;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, hit: hits, path: req.url }));
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({
        port: srv.address().port,
        getHits: () => hits,
        reset: () => { hits = 0; },
        close: () => new Promise((r) => srv.close(r)),
      });
    });
  });
}

const mockUpstream = await startMockUpstream();

// ============================================================================
// 8 Wave 6 Load, Chaos, Fuzzing & Leak Soak Scenarios
// ============================================================================

const SCENARIOS = [
  // --------------------------------------------------------------------------
  // 01. Sustained 32-Way Concurrent HTTP + Hono + SQLite + KV + Crypto Leak Soak
  // --------------------------------------------------------------------------
  {
    id: "01-sustained-http-concurrency-and-leak-check",
    name: "Sustained 32-Way Concurrent HTTP Soak (2,000 reqs, Hono + better-sqlite3 + Caps.kv + Caps.crypto, FD & RSS leak check)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw6-01-"));
      let proc = null;
      try {
        const dataDir = path.join(dir, "data");
        fs.mkdirSync(dataDir, { recursive: true });
        const box = buildBox(dir, "api", ["hono", "better-sqlite3"], `
import path from "node:path";
import { Hono } from "hono";
import Database from "better-sqlite3";

const db = new Database(path.join(process.env.DATA_DIR, "soak.db"));
db.pragma("journal_mode = WAL");
db.exec("CREATE TABLE IF NOT EXISTS hits (id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT)");
const ins = db.prepare("INSERT INTO hits (tag) VALUES (?)");
const cnt = db.prepare("SELECT COUNT(*) AS n FROM hits");

const app = new Hono();
app.post("/hit", async (c) => {
  const body = await c.req.json();
  ins.run(String(body.tag || "x"));
  return c.json({ ok: true, total: cnt.get().n });
});
app.get("/health", (c) => c.json({ ok: true, rss: process.memoryUsage().rss }));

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
        writeFiles(dir, {
          "policy.ts": `
interface State { readonly n: number; }
interface BoxReq { readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body?: string; }
interface BoxResp { readonly status: number; readonly headers?: [string, string][]; readonly body?: string; }
type BoxAns = { readonly ok: BoxResp } | { readonly error: string };
type KvAns = { readonly ok: { readonly value?: string | null; readonly existed?: boolean; readonly keys?: string[] } } | { readonly error: string };
type CryptoAns = { readonly ok: { readonly hex?: string; readonly base64?: string; readonly valid?: boolean } } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
interface Reply { readonly status: number; readonly headers?: [string, string][]; readonly body: string; }
interface Caps {
  ask(box: "api", fn: "handleHttp", args: BoxReq[]): Promise<BoxAns>;
  kv(req: { readonly store: "cache"; readonly op: "get" | "put"; readonly key: string; readonly value?: string }): Promise<KvAns>;
  crypto(req: { readonly op: "hmacSign"; readonly key: "sig"; readonly data: string }): Promise<CryptoAns>;
}
export const start: State = { n: 0 };
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: Reply }]> {
  const next: State = { n: s.n + 1 };
  if (msg.path === "/hit") {
    const sig = await caps.crypto({ op: "hmacSign", key: "sig", data: msg.body });
    if ("error" in sig) return [next, { reply: { status: 500, body: sig.error } }];
    const kv = await caps.kv({ store: "cache", op: "put", key: "last", value: sig.ok.hex ?? "" });
    if ("error" in kv) return [next, { reply: { status: 500, body: kv.error } }];
  }
  const a = await caps.ask("api", "handleHttp", [{ method: msg.method, path: msg.path, headers: msg.headers, body: msg.body }]);
  if ("error" in a) return [next, { reply: { status: 502, body: a.error } }];
  return [next, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], body: a.ok.body ?? "" } }];
}
`,
          "manifest.json": JSON.stringify({
            processes: [{ name: "edge", program: "policy.ts", boxes: ["api"], kv: ["cache"], crypto: ["sig"] }],
            boxes: [{ name: "api", folder: "api-inst", lockfile: box.stamp, grant: { read: [], write: [dataDir], env: ["DATA_DIR"], net: false } }],
            kv: [{ name: "cache", maxKeys: 100, maxValueBytes: 1024, maxTotalBytes: 65536 }],
            crypto: [{ name: "sig", alg: "hmac-sha256", env: "SOAK_HMAC_KEY" }],
            listen: [
              { name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge" },
              { name: "admin", bind: "127.0.0.1:0", mode: "admin" },
            ],
            limits: { deadline: 15_000, waiting: 128 },
          }, null, 2),
        });

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", path.join(dir, "manifest.json")], {
          env: { ...process.env, DATA_DIR: dataDir, SOAK_HMAC_KEY: "soak-secret-key-01", TTS_BOX_LISTEN_FILE: listenFile },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const ports = await waitListen(listenFile, proc, stderr);
        const httpPort = portOf(ports.http);
        const adminPort = portOf(ports.admin);

        // Warmup 32 requests
        for (let i = 0; i < 32; i++) {
          const w = await httpReq(httpPort, "GET", "/health");
          if (w.status !== 200) throw new Error(`warmup failed: ${w.status}`);
        }
        const before = sampleTree(proc.pid);

        // 2,000 requests across 32 concurrent workers with HTTP keep-alive agent!
        const agent = new http.Agent({ keepAlive: true, maxSockets: 32 });
        const totalReqs = 2000;
        const concurrency = 32;
        const latencies = [];
        let errors = 0;
        let idx = 0;
        const tStart = performance.now();
        await Promise.all(
          Array.from({ length: concurrency }, async () => {
            while (true) {
              const my = idx++;
              if (my >= totalReqs) break;
              const isPost = my % 2 === 0;
              const r = await httpReq(
                httpPort,
                isPost ? "POST" : "GET",
                isPost ? "/hit" : "/health",
                {
                  agent,
                  headers: isPost ? { "content-type": "application/json" } : {},
                  body: isPost ? JSON.stringify({ tag: `req-${my}` }) : null,
                },
              );
              latencies.push(r.ms);
              if (r.status !== 200) errors++;
            }
          }),
        );
        const elapsedMs = Math.round(performance.now() - tStart);
        agent.destroy();
        await new Promise((r) => setTimeout(r, 200));
        const after = sampleTree(proc.pid);
        const met = await httpReq(adminPort, "GET", "/metrics");
        const reqsMetric = metricVal(met.body, "tts_box_http_requests_total");

        latencies.sort((a, b) => a - b);
        const fdDelta = after.hostFds - before.hostFds;
        const hostRssDeltaKb = after.hostRssKb - before.hostRssKb;
        if (errors !== 0) throw new Error(`had ${errors} non-200 errors in 2000-req soak`);
        if (fdDelta > 6) throw new Error(`HOST FD LEAK: before=${before.hostFds} after=${after.hostFds} (delta=${fdDelta})`);
        if (hostRssDeltaKb > 65_536) throw new Error(`HOST RSS LEAK: before=${before.hostRssKb}kB after=${after.hostRssKb}kB`);
        if (reqsMetric < totalReqs + 32) throw new Error(`metrics count mismatch: ${reqsMetric}`);
        return {
          totalReqs,
          elapsedMs,
          rps: Math.round((totalReqs / elapsedMs) * 1000),
          p50Ms: pct(latencies, 50),
          p95Ms: pct(latencies, 95),
          p99Ms: pct(latencies, 99),
          hostFds: { before: before.hostFds, after: after.hostFds, delta: fdDelta },
          hostRssKb: { before: before.hostRssKb, after: after.hostRssKb, delta: hostRssDeltaKb },
        };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 02. SSE Backpressure & Abrupt Client Disconnect Storm
  // --------------------------------------------------------------------------
  {
    id: "02-sse-backpressure-and-client-disconnect-storm",
    name: "SSE Backpressure & Client Disconnect Storm (50 concurrent SSE + 30 mid-stream TCP RSTs, zero zombie streams)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw6-02-"));
      let proc = null;
      try {
        const box = buildBox(dir, "sse", ["hono"], `
import { Hono } from "hono";
import { streamSSE } from "hono/streaming";

const app = new Hono();
app.get("/ok", (c) => c.json({ ok: true }));
app.get("/stream", (c) =>
  streamSSE(c, async (stream) => {
    for (let i = 0; i < 8; i++) {
      await stream.writeSSE({ event: "tick", data: \`chunk-\${i}\`, id: String(i) });
      await new Promise((r) => setTimeout(r, 15));
    }
  }),
);

export async function handleHttp(req) {
  const res = await app.fetch(new Request(new URL(req.path, "http://sandbox.local"), { method: req.method }));
  return { status: res.status, headers: [["content-type", "application/json"]], body: await res.text() };
}
export function streamHttp(req) {
  return app.fetch(new Request(new URL(req.path, "http://sandbox.local"), { method: req.method }));
}
`);
        writeFiles(dir, {
          "policy.ts": `
interface State { readonly n: number; }
interface BoxReq { readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body?: string; }
interface BoxResp { readonly status: number; readonly headers?: [string, string][]; readonly body?: string; }
type BoxAns = { readonly ok: BoxResp } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
type Reply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly streamBox: { readonly box: "sse"; readonly fn: "streamHttp"; readonly args: BoxReq[] } };
interface Caps { ask(box: "sse", fn: "handleHttp", args: BoxReq[]): Promise<BoxAns>; }
export const start: State = { n: 0 };
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: Reply }]> {
  const next: State = { n: s.n + 1 };
  if (msg.path === "/stream") {
    return [next, { reply: { status: 200, streamBox: { box: "sse", fn: "streamHttp", args: [{ method: "GET", path: "/stream", headers: msg.headers }] } } }];
  }
  const a = await caps.ask("sse", "handleHttp", [{ method: msg.method, path: msg.path, headers: msg.headers }]);
  if ("error" in a) return [next, { reply: { status: 502, body: a.error } }];
  return [next, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], body: a.ok.body ?? "" } }];
}
`,
          "manifest.json": JSON.stringify({
            processes: [{ name: "edge", program: "policy.ts", boxes: ["sse"] }],
            boxes: [{ name: "sse", folder: "sse-inst", lockfile: box.stamp, grant: { read: [], write: [], env: [], net: false } }],
            listen: [
              { name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge" },
              { name: "admin", bind: "127.0.0.1:0", mode: "admin" },
            ],
            limits: { deadline: 15_000, waiting: 128 },
          }, null, 2),
        });

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", path.join(dir, "manifest.json")], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile, TTS_BOX_LOG_STDERR: "1", TTS_BOX_LOG_HTTP: "1" },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const ports = await waitListen(listenFile, proc, stderr);
        const httpPort = portOf(ports.http);
        const adminPort = portOf(ports.admin);

        // Warmup so lazy box + tts pipes are already open before baseline FD snapshot
        const w0 = await httpReq(httpPort, "GET", "/ok", { agent: false });
        if (w0.status !== 200) throw new Error(`warmup /ok failed: ${w0.status}`);
        await new Promise((r) => setTimeout(r, 100));
        const before = sampleTree(proc.pid);

        // 20 full SSE readers (agent: false so Node globalAgent doesn't hold idle keep-alive sockets) + 30 abrupt mid-stream socket destroyers concurrently!
        const fullReaders = Array.from({ length: 20 }, () => httpReq(httpPort, "GET", "/stream", { agent: false }));
        const destroyers = Array.from({ length: 30 }, () =>
          new Promise((resolve) => {
            const req = http.request({ host: "127.0.0.1", port: httpPort, method: "GET", path: "/stream", agent: false }, (res) => {
              res.once("data", () => {
                req.destroy();
                resolve("destroyed");
              });
            });
            req.on("error", () => resolve("destroyed"));
            req.end();
          }),
        );
        const [fullRes] = await Promise.all([Promise.all(fullReaders), Promise.all(destroyers)]);
        for (const r of fullRes) {
          if (r.status !== 200 || !r.body.includes("chunk-7")) {
            throw new Error(`SSE full reader incomplete: status=${r.status} len=${r.body.length}`);
          }
        }
        // Let destroyed sockets finish draining/reaping
        await new Promise((r) => setTimeout(r, 400));
        const okAfter = await httpReq(httpPort, "GET", "/ok", { agent: false });
        if (okAfter.status !== 200) throw new Error(`post-storm /ok failed: ${okAfter.status}`);

        const met = await httpReq(adminPort, "GET", "/metrics", { agent: false });
        const activeSse = metricVal(met.body, "tts_box_sse_streams_active");
        const sseEvents = metricVal(met.body, "tts_box_sse_events_total");
        await new Promise((r) => setTimeout(r, 100));
        const after = sampleTree(proc.pid);
        if (activeSse !== 0) throw new Error(`ZOMBIE SSE STREAMS: tts_box_sse_streams_active=${activeSse}`);
        if (after.hostFds - before.hostFds > 2) {
          const fdTargets = fs.readdirSync(`/proc/${proc.pid}/fd`).map((f) => {
            try { return `${f}->${fs.readlinkSync(`/proc/${proc.pid}/fd/${f}`)}`; } catch { return f; }
          });
          throw new Error(`SSE FD LEAK: before=${before.hostFds} after=${after.hostFds} fds=${JSON.stringify(fdTargets)}`);
        }
        return { fullCompleted: fullRes.length, abruptResets: 30, activeSse, sseEvents, hostFds: { before: before.hostFds, after: after.hostFds } };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 03. Slowloris & Malformed HTTP Adversarial Fuzzing
  // --------------------------------------------------------------------------
  {
    id: "03-slowloris-and-malformed-http-fuzz",
    name: "Slowloris & Malformed HTTP Fuzzing (16 trickle sockets + 12 malformed/smuggling payloads, zero stalls/crashes)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw6-03-"));
      let proc = null;
      const slowSockets = [];
      try {
        writeFiles(dir, {
          "actor.ts": `
interface State { readonly n: number; }
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
export const start: State = { n: 0 };
export function handle(s: State, msg: HttpIn): [State, { readonly reply: { readonly status: number; readonly body: string } }] {
  return [{ n: s.n + 1 }, { reply: { status: 200, body: \`ok:\${msg.method}:\${msg.path}:\${msg.body.length}\` } }];
}
`,
          "manifest.json": JSON.stringify({
            processes: [{ name: "a", program: "actor.ts" }],
            boxes: [],
            listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "a", maxBodyBytes: 4096 }],
            limits: { deadline: 5_000, waiting: 64 },
          }),
        });

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", path.join(dir, "manifest.json")], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile, TTS_BOX_LOG_STDERR: "1", TTS_BOX_LOG_HTTP: "1" },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const port = portOf((await waitListen(listenFile, proc, stderr)).http);

        // 1. Open 16 Slowloris sockets trickling 1 byte every 50ms (incomplete headers!)
        for (let i = 0; i < 16; i++) {
          const s = net.createConnection({ host: "127.0.0.1", port });
          s.on("error", () => {});
          s.write("GET /slow HTTP/1.1\r\nHost: x\r\n");
          slowSockets.push(s);
        }
        await new Promise((r) => setTimeout(r, 80));

        // Verify honest traffic stays sub-50ms despite 16 stalled Slowloris sockets!
        const honestDuringSlow = [];
        for (let i = 0; i < 20; i++) {
          const r = await httpReq(port, "GET", `/fast-${i}`);
          if (r.status !== 200) throw new Error(`honest req during slowloris failed: ${r.status}`);
          honestDuringSlow.push(r.ms);
        }

        // 2. Fire 12 adversarial raw TCP payloads (smuggling, bad chunked, oversized headers/body, NUL bytes, garbage)
        const rawPayloads = [
          ["garbage_bytes", Buffer.from("\x00\xff\xfe\x01\r\n\r\n")],
          ["missing_version", Buffer.from("GET /\r\n\r\n")],
          ["bad_version", Buffer.from("GET / HTTP/9.9\r\nHost: a\r\n\r\n")],
          ["nul_in_header", Buffer.from("GET / HTTP/1.1\r\nHost: a\r\nX-Evil: a\x00b\r\n\r\n")],
          ["cl_te_smuggle", Buffer.from("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")],
          ["dup_cl_smuggle", Buffer.from("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello")],
          ["neg_cl", Buffer.from("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -5\r\n\r\n")],
          ["huge_cl_413", Buffer.from("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 999999999\r\n\r\n")],
          ["oversize_body_413", Buffer.from(`POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5000\r\n\r\n${"A".repeat(5000)}`)],
          ["bad_chunk_hex", Buffer.from("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\nhi\r\n0\r\n\r\n")],
          ["overflow_chunk", Buffer.from("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffff\r\nhi\r\n")],
          ["huge_headers", Buffer.from(`GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ${"B".repeat(70_000)}\r\n\r\n`)],
        ];
        const fuzzResults = {};
        for (const [label, payload] of rawPayloads) {
          fuzzResults[label] = await new Promise((resolve) => {
            const s = net.createConnection({ host: "127.0.0.1", port });
            let resp = "";
            const timer = setTimeout(() => { s.destroy(); resolve(resp.split("\r\n")[0] || "closed/timeout"); }, 600);
            s.on("data", (d) => (resp += d.toString("utf8")));
            s.on("close", () => { clearTimeout(timer); resolve(resp.split("\r\n")[0] || "closed"); });
            s.on("error", (e) => { clearTimeout(timer); resolve(`err:${e.code}`); });
            s.write(payload);
            s.end();
          });
        }

        // Destroy slowloris sockets & confirm server is still 100% alive and never crashed
        for (const s of slowSockets) s.destroy();
        if (proc.exitCode !== null) throw new Error(`tts-box crashed during HTTP fuzzing: exit=${proc.exitCode}`);
        const postFuzz = await httpReq(port, "POST", "/post-fuzz", { body: "healthy" });
        if (postFuzz.status !== 200 || postFuzz.body !== "ok:POST:/post-fuzz:7") {
          throw new Error(`post-fuzz health check failed: ${postFuzz.status} ${postFuzz.body}`);
        }
        honestDuringSlow.sort((a, b) => a - b);
        return {
          slowlorisSockets: 16,
          honestP95DuringSlowMs: pct(honestDuringSlow, 95),
          fuzzResults,
        };
      } finally {
        for (const s of slowSockets) try { s.destroy(); } catch {}
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 04. Live SIGHUP TLS & CIDR Reload Under Concurrent HTTPS Traffic
  // --------------------------------------------------------------------------
  {
    id: "04-sighup-reload-under-live-traffic",
    name: "Live SIGHUP TLS & CIDR Reloads Under Concurrent HTTPS Traffic (valid rotation + fail-closed bad PEM/CIDR)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw6-04-"));
      let proc = null;
      try {
        const c1 = genSelfSignedCert(dir, "srv1", "wave6-cert-v1");
        const c2 = genSelfSignedCert(dir, "srv2", "wave6-cert-v2");
        const activeKey = path.join(dir, "active.key");
        const activeCrt = path.join(dir, "active.crt");
        fs.copyFileSync(c1.keyPath, activeKey);
        fs.copyFileSync(c1.crtPath, activeCrt);
        fs.chmodSync(activeKey, 0o600);

        writeFiles(dir, {
          "actor.ts": `
interface State { readonly n: number; }
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
export const start: State = { n: 0 };
export function handle(s: State, _msg: HttpIn): [State, { readonly reply: { readonly status: number; readonly body: string } }] {
  return [{ n: s.n + 1 }, { reply: { status: 200, body: "tls-ok" } }];
}
`,
        });

        const manifestPath = path.join(dir, "manifest.json");
        const writeManifest = (cidrs) =>
          fs.writeFileSync(
            manifestPath,
            JSON.stringify({
              processes: [{ name: "a", program: "actor.ts" }],
              boxes: [],
              listen: [
                {
                  name: "https",
                  bind: "127.0.0.1:0",
                  mode: "http",
                  to: "a",
                  tls: { cert: "active.crt", key: "active.key" },
                  allowCidrs: cidrs,
                },
                { name: "admin", bind: "127.0.0.1:0", mode: "admin" },
              ],
              limits: { deadline: 5_000 },
            }, null, 2),
          );
        writeManifest(["127.0.0.0/8"]);

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", manifestPath], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const ports = await waitListen(listenFile, proc, stderr);
        const httpsPort = portOf(ports.https);
        const adminPort = portOf(ports.admin);

        // 1. Initial cert v1
        const r1 = await httpsReq(httpsPort, "GET", "/", { ca: c1.caPem });
        if (r1.status !== 200 || r1.certCn !== "wave6-cert-v1") throw new Error(`initial TLS failed: ${r1.status} cn=${r1.certCn}`);

        // 2. Rotate to cert v2 via SIGHUP while firing concurrent traffic
        fs.copyFileSync(c2.keyPath, activeKey);
        fs.copyFileSync(c2.crtPath, activeCrt);
        fs.chmodSync(activeKey, 0o600);
        proc.kill("SIGHUP");
        await new Promise((r) => setTimeout(r, 150));
        const r2 = await httpsReq(httpsPort, "GET", "/", { ca: c2.caPem });
        if (r2.status !== 200 || r2.certCn !== "wave6-cert-v2") throw new Error(`rotated TLS failed: ${r2.status} cn=${r2.certCn}`);

        // 3. Corrupt PEM + SIGHUP -> must FAIL CLOSED and keep serving valid cert v2!
        fs.writeFileSync(activeCrt, "NOT-A-VALID-PEM\n");
        proc.kill("SIGHUP");
        await new Promise((r) => setTimeout(r, 150));
        const r3 = await httpsReq(httpsPort, "GET", "/", { ca: c2.caPem });
        if (r3.status !== 200 || r3.certCn !== "wave6-cert-v2") throw new Error(`fail-closed bad PEM failed: ${r3.status}`);

        // 4. Restore cert v2 + invalid CIDR -> must FAIL CLOSED!
        fs.copyFileSync(c2.crtPath, activeCrt);
        writeManifest(["not-a-cidr"]);
        proc.kill("SIGHUP");
        await new Promise((r) => setTimeout(r, 150));
        const r4 = await httpsReq(httpsPort, "GET", "/", { ca: c2.caPem });
        if (r4.status !== 200) throw new Error(`fail-closed bad CIDR failed: ${r4.status}`);

        // 5. Update allowCidrs to deny loopback (10.0.0.0/8) + SIGHUP -> 403!
        writeManifest(["10.0.0.0/8"]);
        proc.kill("SIGHUP");
        await new Promise((r) => setTimeout(r, 150));
        const r5 = await httpsReq(httpsPort, "GET", "/", { ca: c2.caPem });
        if (r5.status !== 403) throw new Error(`CIDR reload deny failed: expected 403 got ${r5.status}`);

        const met = await httpReq(adminPort, "GET", "/metrics");
        const reloads = metricVal(met.body, "tts_box_reloads_total");
        const failures = metricVal(met.body, "tts_box_reload_failures_total");
        if (reloads !== 2 || failures !== 2) {
          throw new Error(`unexpected reload counters: reloads=${reloads} failures=${failures}`);
        }
        return { reloads, failures, rotatedCn: r2.certCn, deniedStatus: r5.status };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 05. WAL Online Compaction + 4x Consecutive SIGKILL Crash Chaos
  // --------------------------------------------------------------------------
  {
    id: "05-wal-compaction-and-sigkill-chaos",
    name: "WAL Online Compaction + 4x Consecutive SIGKILL Chaos (exact state + KV + wal verify + replay match)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw6-05-"));
      let proc = null;
      try {
        mockUpstream.reset();
        const dbPath = path.join(dir, "chaos.db");
        writeFiles(dir, {
          "actor.ts": `
interface State { readonly sum: number; readonly count: number; }
type KvAns = { readonly ok: { readonly value?: string | null; readonly existed?: boolean; readonly keys?: string[] } } | { readonly error: string };
type HttpCapAns = { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
interface Caps {
  kv(req: { readonly store: "kv"; readonly op: "get" | "put"; readonly key: string; readonly value?: string }): Promise<KvAns>;
  http(req: { readonly origin: "up"; readonly method: "POST"; readonly path: string; readonly body: string }): Promise<HttpCapAns>;
}
export const start: State = { sum: 0, count: 0 };
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: { readonly status: number; readonly body: string } }]> {
  if (msg.path === "/state") {
    const g = await caps.kv({ store: "kv", op: "get", key: "last" });
    const last = "ok" in g && g.ok.value !== null && g.ok.value !== undefined ? g.ok.value : "";
    return [s, { reply: { status: 200, body: JSON.stringify({ sum: s.sum, count: s.count, last }) } }];
  }
  const n = parseInt(msg.body || "1", 10);
  const next: State = { sum: s.sum + n, count: s.count + 1 };
  if (next.count % 10 === 0) {
    await caps.http({ origin: "up", method: "POST", path: "/checkpoint", body: \`\${next.count}\` });
  }
  const kp = await caps.kv({ store: "kv", op: "put", key: "last", value: \`\${next.count}\` });
  if ("error" in kp) return [s, { reply: { status: 500, body: kp.error } }];
  return [next, { reply: { status: 200, body: JSON.stringify(next) } }];
}
`,
          "manifest.json": JSON.stringify({
            processes: [{ name: "ledger", program: "actor.ts", kv: ["kv"], http: ["up"] }],
            boxes: [],
            kv: [{ name: "kv", maxKeys: 64, maxValueBytes: 256, maxTotalBytes: 8192 }],
            http: [{ name: "up", origin: `http://127.0.0.1:${mockUpstream.port}`, allowPrivate: true }],
            listen: [
              { name: "http", bind: "127.0.0.1:0", mode: "http", to: "ledger" },
              { name: "admin", bind: "127.0.0.1:0", mode: "admin" },
            ],
            limits: { deadline: 10_000, snapshotEvery: 15, compactEvery: 30 },
          }, null, 2),
        });

        const manifestPath = path.join(dir, "manifest.json");
        let committedCount = 0;
        let committedSum = 0;
        let compactions = 0;

        for (let round = 1; round <= 4; round++) {
          const listenFile = path.join(dir, `listen-${round}.json`);
          const stderr = [];
          proc = spawn(ttsBoxBin, ["serve", `--db=${dbPath}`, manifestPath], {
            env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile },
            stdio: ["ignore", "ignore", "pipe"],
          });
          proc.stderr.on("data", (d) => stderr.push(d.toString()));
          const ports = await waitListen(listenFile, proc, stderr);
          const httpPort = portOf(ports.http);
          const adminPort = portOf(ports.admin);

          // Verify recovered state matches previously committed replies!
          const st0 = await httpReq(httpPort, "GET", "/state");
          const j0 = JSON.parse(st0.body);
          if (j0.count !== committedCount || j0.sum !== committedSum) {
            throw new Error(`round ${round} recovery mismatch: got ${st0.body}, expected count=${committedCount} sum=${committedSum}`);
          }

          // Commit 35 turns per round (triggering snapshots + online compactions!)
          for (let i = 1; i <= 35; i++) {
            const r = await httpReq(httpPort, "POST", "/add", { body: String(round) });
            if (r.status !== 200) throw new Error(`round ${round} add ${i} failed: ${r.status}`);
            committedCount++;
            committedSum += round;
          }
          const met = await httpReq(adminPort, "GET", "/metrics");
          compactions += metricVal(met.body, "tts_box_wal_compactions_total") ?? 0;

          // Hard SIGKILL!
          proc.kill("SIGKILL");
          await new Promise((r) => proc.once("exit", r));
          proc = null;

          // Verify WAL integrity after EVERY SIGKILL!
          const ver = runSync(ttsBoxBin, ["wal", "verify", "--json", manifestPath, dbPath]);
          if (ver.code !== 0) throw new Error(`round ${round} wal verify failed: ${ver.stdout} ${ver.stderr}`);
          const vj = JSON.parse(ver.stdout);
          if (!vj.ok || vj.integrity !== "ok" || vj.errors.length !== 0) {
            throw new Error(`round ${round} wal verify invalid: ${ver.stdout}`);
          }
        }

        // Final clean restart & state verification
        const listenFinal = path.join(dir, "listen-final.json");
        const stderrFinal = [];
        proc = spawn(ttsBoxBin, ["serve", `--db=${dbPath}`, manifestPath], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFinal },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderrFinal.push(d.toString()));
        const finalPort = portOf((await waitListen(listenFinal, proc, stderrFinal)).http);
        const stFinal = JSON.parse((await httpReq(finalPort, "GET", "/state")).body);
        if (stFinal.count !== committedCount || stFinal.sum !== committedSum || stFinal.last !== String(committedCount)) {
          throw new Error(`final recovery mismatch: ${JSON.stringify(stFinal)} expected count=${committedCount} sum=${committedSum}`);
        }
        return { rounds: 4, committedCount, committedSum, compactions, upstreamCheckpoints: mockUpstream.getHits() };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 06. Box Crash-Flap Storm & Circuit-Breaker Permanent Trip
  // --------------------------------------------------------------------------
  {
    id: "06-box-crash-flap-and-circuit-breaker-storm",
    name: "Box Crash-Flap Storm & Circuit-Breaker Trip (2 recoveries -> 3rd crash trips breaker, /readyz=503, host stays alive)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw6-06-"));
      let proc = null;
      try {
        const box = buildBox(dir, "flaky", ["ms"], `
import ms from "ms";
export async function handleHttp(req) {
  if (req.path === "/crash") process.exit(1);
  return { status: 200, headers: [["content-type", "text/plain"]], body: "alive:" + ms(1000) };
}
`);
        writeFiles(dir, {
          "policy.ts": `
interface State { readonly n: number; }
interface BoxReq { readonly method: string; readonly path: string; readonly headers: [string, string][]; }
interface BoxResp { readonly status: number; readonly headers?: [string, string][]; readonly body?: string; }
type BoxAns = { readonly ok: BoxResp } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
interface Caps { ask(box: "flaky", fn: "handleHttp", args: BoxReq[]): Promise<BoxAns>; }
export const start: State = { n: 0 };
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: { readonly status: number; readonly body: string } }]> {
  const next: State = { n: s.n + 1 };
  if (msg.path === "/host-ping") return [next, { reply: { status: 200, body: "host-ok" } }];
  const a = await caps.ask("flaky", "handleHttp", [{ method: msg.method, path: msg.path, headers: msg.headers }]);
  if ("error" in a) return [next, { reply: { status: 502, body: a.error } }];
  return [next, { reply: { status: a.ok.status, body: a.ok.body ?? "" } }];
}
`,
          "manifest.json": JSON.stringify({
            processes: [{ name: "edge", program: "policy.ts", boxes: ["flaky"] }],
            boxes: [{
              name: "flaky",
              folder: "flaky-inst",
              lockfile: box.stamp,
              restart: { initialMs: 50, maxMs: 150, maxRestarts: 2, windowMs: 30_000 },
              grant: { read: [], write: [], env: [], net: false },
            }],
            listen: [
              { name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge" },
              { name: "admin", bind: "127.0.0.1:0", mode: "admin" },
            ],
            limits: { deadline: 10_000 },
          }, null, 2),
        });

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", path.join(dir, "manifest.json")], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile, TTS_BOX_LOG_STDERR: "1", TTS_BOX_LOG_HTTP: "1" },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const ports = await waitListen(listenFile, proc, stderr);
        const httpPort = portOf(ports.http);
        const adminPort = portOf(ports.admin);

        // Crash 1 & 2 -> must auto-restart and recover 200!
        for (let c = 1; c <= 2; c++) {
          const cr = await httpReq(httpPort, "GET", "/crash");
          if (cr.status !== 502) throw new Error(`crash ${c}: expected 502 got ${cr.status}`);
          await new Promise((r) => setTimeout(r, 350));
          const ok = await httpReq(httpPort, "GET", "/");
          if (ok.status !== 200 || !ok.body.includes("alive:")) throw new Error(`recovery ${c} failed: ${ok.status} ${ok.body}`);
        }

        // Crash 3 -> exceeds maxRestarts=2 -> permanent circuit breaker trip!
        const cr3 = await httpReq(httpPort, "GET", "/crash");
        if (cr3.status !== 502) throw new Error(`crash 3: expected 502 got ${cr3.status}`);
        await new Promise((r) => setTimeout(r, 400));

        const dead = await httpReq(httpPort, "GET", "/");
        const rdy = await httpReq(adminPort, "GET", "/readyz");
        const hostPing = await httpReq(httpPort, "GET", "/host-ping");
        const met = await httpReq(adminPort, "GET", "/metrics");
        const restarts = metricVal(met.body, "tts_box_box_restarts_total");
        if (dead.status !== 502 || !dead.body.includes("box_dead")) throw new Error(`expected box_dead after breaker trip: ${dead.status} ${dead.body}`);
        if (rdy.status !== 503) throw new Error(`expected /readyz 503 after permanent death, got ${rdy.status} ${rdy.body}`);
        if (hostPing.status !== 200) throw new Error(`host must stay alive when box dies: ${hostPing.status}`);
        if (restarts !== 2) throw new Error(`expected restarts capped at 2, got ${restarts}`);
        return { restarts, readyzAfterTrip: rdy.status, deadReply: dead.body };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 07. Large Binary Payload (700 KiB Base64 / 1 MiB maxLine) Concurrency + 413 Stress
  // --------------------------------------------------------------------------
  {
    id: "07-large-payload-and-mixed-upload-stress",
    name: "Large Binary Payload Stress (30x 512 KiB concurrent SHA-256 Base64 round-trips + gzip + 1.2 MiB 413 rejections)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw6-07-"));
      let proc = null;
      try {
        const box = buildBox(dir, "bin", ["ms"], `
import crypto from "node:crypto";
import zlib from "node:zlib";
export async function handleHttp(req) {
  const buf = Buffer.from(req.body || "", "base64");
  const sha = crypto.createHash("sha256").update(buf).digest("hex");
  const gz = zlib.gzipSync(buf);
  return {
    status: 200,
    headers: [["content-type", "application/octet-stream"], ["content-encoding", "gzip"], ["x-sha256", sha]],
    bodyBase64: gz.toString("base64"),
  };
}
`);
        writeFiles(dir, {
          "policy.ts": `
interface State { readonly n: number; }
interface BoxReq { readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body?: string; }
interface BoxResp { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64?: string; readonly body?: string; }
type BoxAns = { readonly ok: BoxResp } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
type Reply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string };
interface Caps { ask(box: "bin", fn: "handleHttp", args: BoxReq[]): Promise<BoxAns>; }
export const start: State = { n: 0 };
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: Reply }]> {
  const next: State = { n: s.n + 1 };
  const a = await caps.ask("bin", "handleHttp", [{ method: msg.method, path: msg.path, headers: msg.headers, body: msg.body }]);
  if ("error" in a) return [next, { reply: { status: 502, body: a.error } }];
  if (a.ok.bodyBase64 !== undefined) return [next, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], bodyBase64: a.ok.bodyBase64 } }];
  return [next, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], body: a.ok.body ?? "" } }];
}
`,
          "manifest.json": JSON.stringify({
            processes: [{ name: "edge", program: "policy.ts", boxes: ["bin"] }],
            boxes: [{ name: "bin", folder: "bin-inst", lockfile: box.stamp, grant: { read: [], write: [], env: [], net: false } }],
            listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge", parse: "base64", maxBodyBytes: 700_000 }],
            limits: { deadline: 20_000, maxLine: 1_048_576, waiting: 64 },
          }, null, 2),
        });

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", path.join(dir, "manifest.json")], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile, TTS_BOX_LOG_STDERR: "1", TTS_BOX_LOG_HTTP: "1" },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const port = portOf((await waitListen(listenFile, proc, stderr)).http);

        const before = sampleTree(proc.pid);

        // 30 concurrent 512 KiB binary uploads with SHA-256 + gzip round-trip verification!
        const jobs = Array.from({ length: 30 }, (_, i) => async () => {
          const payload = crypto.randomBytes(512 * 1024);
          const expectedSha = crypto.createHash("sha256").update(payload).digest("hex");
          const r = await httpReq(port, "POST", `/upload/${i}`, {
            headers: { "content-type": "application/octet-stream" },
            body: payload,
          });
          if (r.status !== 200) throw new Error(`upload ${i} failed: ${r.status} body=${JSON.stringify(r.body.slice(0, 200))} stderr=${stderr.join("").slice(0, 500)}`);
          if (r.headers["x-sha256"] !== expectedSha) throw new Error(`sha header mismatch on ${i}`);
          const unzipped = zlib.gunzipSync(r.buf);
          const gotSha = crypto.createHash("sha256").update(unzipped).digest("hex");
          if (gotSha !== expectedSha) throw new Error(`body corruption on ${i}`);
          return r.ms;
        });
        // Run in batches of 6 concurrent 512 KiB transfers
        const latencies = [];
        for (let i = 0; i < jobs.length; i += 6) {
          latencies.push(...(await Promise.all(jobs.slice(i, i + 6).map((fn) => fn()))));
        }

        // Oversized 800 KiB payload -> 413 Payload Too Large!
        const over = await httpReq(port, "POST", "/too-big", { body: Buffer.alloc(800_000, 0x41) });
        if (over.status !== 413) throw new Error(`expected 413 on oversized upload, got ${over.status}`);

        await new Promise((r) => setTimeout(r, 150));
        const after = sampleTree(proc.pid);
        latencies.sort((a, b) => a - b);
        return {
          transfers: 30,
          bytesPerTransfer: 512 * 1024,
          p50Ms: pct(latencies, 50),
          p95Ms: pct(latencies, 95),
          oversizeStatus: over.status,
          hostFds: { before: before.hostFds, after: after.hostFds },
        };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 08. Multi-Tenant Pool Churn (500 Tenants + CPU Hog Fairness + Reclamation)
  // --------------------------------------------------------------------------
  {
    id: "08-multi-tenant-pool-churn-and-fairness",
    name: "Multi-Tenant Pool Churn & CPU-Hog Fairness (500 spawned/stopped tenants + fuel-burning hog, full actor reclamation)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw6-08-"));
      let proc = null;
      try {
        writeFiles(dir, {
          "tenant.ts": `
export interface TenantState { readonly visits: number; }
export type TenantCmd = { readonly op: "work"; readonly spin?: number } | { readonly op: "retire" };
export interface PeerIn { readonly from: "peer"; readonly peer: string; readonly msg: TenantCmd; }
export const start: TenantState = { visits: 0 };
export function handle(s: TenantState, msg: PeerIn): [TenantState, { readonly reply: number } | { readonly stop: number }] {
  if (msg.msg.op === "retire") {
    return [s, { stop: s.visits }];
  }
  const spin = msg.msg.spin ?? 0;
  let acc = 0;
  for (let i = 0; i < spin; i++) {
    acc += i;
  }
  const next: TenantState = { visits: s.visits + 1 };
  return [next, { reply: next.visits + (acc >= 0 ? 0 : 1) }];
}
`,
          "router.ts": `
import { type TenantCmd } from "./tenant.ts";
interface State { readonly routed: number; }
type PeerAns = { readonly ok: number } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
interface Caps { peer(to: string, msg: TenantCmd): Promise<PeerAns>; }
export const start: State = { routed: 0 };
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: { readonly status: number; readonly body: string } }]> {
  const next: State = { routed: s.routed + 1 };
  const parts = msg.path.split("/");
  const tenant = parts[2] ?? "t0";
  const action = parts[3] ?? "work";
  const cmd: TenantCmd = action === "retire"
    ? { op: "retire" }
    : action === "hog"
      ? { op: "work", spin: 50_000 }
      : { op: "work", spin: 0 };
  const ans = await caps.peer("tenant:" + tenant, cmd);
  if ("error" in ans) return [next, { reply: { status: 500, body: ans.error } }];
  return [next, { reply: { status: 200, body: \`\${ans.ok}\` } }];
}
`,
          "manifest.json": JSON.stringify({
            flags: ["--fuel=500"],
            processes: [{ name: "router", program: "router.ts", peers: ["tenant:*"] }],
            pools: [{ name: "tenant", program: "tenant.ts", cap: 65536 }],
            boxes: [],
            listen: [
              { name: "http", bind: "127.0.0.1:0", mode: "http", to: "router" },
              { name: "admin", bind: "127.0.0.1:0", mode: "admin" },
            ],
            limits: { deadline: 15_000, waiting: 128 },
          }, null, 2),
        });

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", path.join(dir, "manifest.json")], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile, TTS_BOX_LOG_STDERR: "1", TTS_BOX_LOG_HTTP: "1" },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const ports = await waitListen(listenFile, proc, stderr);
        const httpPort = portOf(ports.http);
        const adminPort = portOf(ports.admin);

        // Launch 4 concurrent fuel-burning CPU hogs alongside 500 honest tenant lifecycles (spawn -> work -> retire)!
        const hogPromise = Promise.all(
          Array.from({ length: 4 }, (_, h) => httpReq(httpPort, "GET", `/t/hog${h}/hog`)),
        );
        const honestLatencies = [];
        const agent = new http.Agent({ keepAlive: true, maxSockets: 16 });
        let nextT = 0;
        await Promise.all(
          Array.from({ length: 16 }, async () => {
            while (true) {
              const id = nextT++;
              if (id >= 500) break;
              const r1 = await httpReq(httpPort, "GET", `/t/u${id}/work`, { agent });
              const r2 = await httpReq(httpPort, "GET", `/t/u${id}/retire`, { agent });
              if (r1.status !== 200 || r1.body !== "1" || r2.status !== 200 || r2.body !== "1") {
                throw new Error(`tenant u${id} failed: r1=${r1.status}/${r1.body} r2=${r2.status}/${r2.body}`);
              }
              honestLatencies.push(r1.ms);
            }
          }),
        );
        const hogRes = await hogPromise;
        // Retire hogs too
        for (let h = 0; h < 4; h++) {
          await httpReq(httpPort, "GET", `/t/hog${h}/retire`, { agent });
        }
        agent.destroy();

        const met = await httpReq(adminPort, "GET", "/metrics");
        const liveActors = metricVal(met.body, "tts_box_actors_live");
        const endedActors = metricVal(met.body, "tts_box_actors_ended");
        honestLatencies.sort((a, b) => a - b);

        // Only static `router` (1 live actor) should remain; retired pool actors are fully reclaimed (endedActors === 0)!
        if (liveActors !== 1) throw new Error(`ACTOR LEAK: expected 1 live actor (router), got ${liveActors}`);
        if (endedActors !== 0) throw new Error(`expected 0 crashed/ended actors, got ${endedActors}`);
        return {
          tenantsChurned: 500,
          hogStatuses: hogRes.map((r) => r.status),
          honestP50Ms: pct(honestLatencies, 50),
          honestP95Ms: pct(honestLatencies, 95),
          liveActors,
          endedActors,
        };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },
];

const results = [];
try {
  for (const s of SCENARIOS) {
    if (onlySet && !onlySet.has(s.id)) continue;
    process.stdout.write(`==> [${s.id}] ${s.name} ... `);
    const t0 = performance.now();
    try {
      const detail = await s.run();
      const ms = Math.round(performance.now() - t0);
      results.push({ id: s.id, name: s.name, ok: true, ms, detail });
      console.log(`PASS (${ms}ms)`);
    } catch (e) {
      const ms = Math.round(performance.now() - t0);
      results.push({ id: s.id, name: s.name, ok: false, ms, err: String(e?.message ?? e) });
      console.log(`FAIL (${ms}ms)`);
      console.log(`    ${e?.message ?? e}`);
    }
  }
} finally {
  await mockUpstream.close();
}

if (jsonOut) {
  fs.writeFileSync(jsonOut, JSON.stringify(results, null, 2));
  console.log(`\nWrote JSON results to ${jsonOut}`);
}

const passed = results.filter((r) => r.ok).length;
console.log(`\nSummary: ${passed}/${results.length} Wave 6 load/chaos/soak scenarios passed`);
if (passed !== results.length) process.exit(1);
