#!/usr/bin/env node
// Wave 1 Real-World Ecosystem & Framework Gauntlet for trusted-ts (tts + tts-box).
// Tests 16 real npm frameworks and libraries end-to-end through:
//   tts-box add -> tts-box audit --offline -> tts-box install -> tts-box serve (Landlock + seccomp + cgroup v2)
// Never stops on a single failure: captures exact stdout/stderr, exit codes, latency, and confinement results.

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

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
    timeout: opts.timeoutMs ?? 120_000,
    env: { ...process.env, ...(opts.env ?? {}) },
    cwd: opts.cwd,
  });
  return {
    code: r.status,
    signal: r.signal,
    stdout: (r.stdout ?? "").trim(),
    stderr: (r.stderr ?? "").trim(),
    error: r.error ? String(r.error) : null,
    ms: Math.round(performance.now() - t0),
  };
}

function portOf(v) {
  return typeof v === "number" ? v : Number(String(v).split(":").pop());
}

async function waitListen(file, proc, stderrBuf, timeoutMs = 20_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (proc.exitCode !== null) {
      throw new Error(`tts-box serve exited early (${proc.exitCode}): ${stderrBuf.join("").slice(0, 800)}`);
    }
    if (fs.existsSync(file)) {
      const txt = fs.readFileSync(file, "utf8").trim();
      if (txt) {
        await new Promise((r) => setTimeout(r, 40));
        return JSON.parse(txt);
      }
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timeout waiting for listen file (${timeoutMs}ms): ${stderrBuf.join("").slice(0, 800)}`);
}

function httpReq(port, method, reqPath, { headers = {}, body = null, timeoutMs = 15_000 } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const h = { ...headers };
    let payload = null;
    if (body !== null && body !== undefined) {
      payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
      if (!Object.keys(h).some((k) => k.toLowerCase() === "content-length")) {
        h["content-length"] = String(payload.length);
      }
    }
    const req = http.request(
      { host: "127.0.0.1", port, method, path: reqPath, headers: h, agent: false, timeout: timeoutMs },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode,
            headers: res.headers,
            rawHeaders: res.rawHeaders,
            bodyBuf: buf,
            body: buf.toString("utf8"),
            ms: +(performance.now() - t0).toFixed(2),
          });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error(`HTTP timeout ${method} ${reqPath}`)));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

// Shared confinement helper snippet embedded in adapters so every target tests real sandbox isolation
const CONFINEMENT_HELPER = `
import { readFileSync as __readFileSync } from "node:fs";
import { createConnection as __createConnection } from "node:net";
import { execFileSync as __execFileSync } from "node:child_process";

export async function __probeEscape() {
  const results = {};
  try {
    __readFileSync("/etc/shadow", "utf8");
    results.shadow = "ESCAPED";
  } catch (e) {
    results.shadow = "blocked:" + (e?.code || "err");
  }
  results.secretEnv = process.env.GAUNTLET_HOST_SECRET ? "ESCAPED" : "blocked:absent";
  try {
    __execFileSync("/bin/sh", ["-c", "id"], { timeout: 1000 });
    results.childProc = "ESCAPED";
  } catch (e) {
    results.childProc = "blocked:" + (e?.code || "err");
  }
  results.net = await new Promise((resolve) => {
    try {
      const s = __createConnection({ host: "127.0.0.1", port: 9, timeout: 400 });
      s.on("connect", () => { s.destroy(); resolve("ESCAPED"); });
      s.on("error", (e) => resolve("blocked:" + (e?.code || "err")));
      s.on("timeout", () => { s.destroy(); resolve("blocked:timeout"); });
    } catch (e) {
      resolve("blocked:" + (e?.code || "err"));
    }
  });
  const ok = !Object.values(results).includes("ESCAPED");
  return {
    status: 200,
    headers: [["content-type", "application/json"]],
    body: JSON.stringify({ ok, results }),
  };
}
`;

// Generic strict policy actor forwarding HTTP calls (+ optional /sse streamBox + /__probe confinement)
const GENERIC_HTTP_POLICY = `
interface State { readonly count: number; }
interface BoxReq {
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body?: string;
  readonly bodyBase64?: string;
}
interface BoxResp {
  readonly status: number;
  readonly headers?: [string, string][];
  readonly body?: string;
  readonly bodyBase64?: string;
}
type BoxAns =
  | { readonly ok: BoxResp }
  | { readonly error: string; readonly code?: string; readonly text?: string };
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
  readonly bodyBase64?: string;
}
interface StreamBoxSpec {
  readonly box: string;
  readonly fn: string;
  readonly args: [BoxReq];
}
type HttpReply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string }
  | { readonly status: number; readonly streamBox: StreamBoxSpec };
type PolicyOut = { readonly reply: HttpReply };
interface Caps {
  ask(box: "app", fn: string, args: [BoxReq]): Promise<BoxAns>;
}
export const start: State = { count: 0 };
export async function handle(state: State, msg: HttpIn, caps: Caps): Promise<[State, PolicyOut]> {
  const next: State = { count: state.count + 1 };
  const req: BoxReq =
    msg.bodyBase64 !== undefined
      ? { method: msg.method, path: msg.path, headers: msg.headers, bodyBase64: msg.bodyBase64 }
      : { method: msg.method, path: msg.path, headers: msg.headers, body: msg.body };
  if (msg.path === "/__probe") {
    const ans = await caps.ask("app", "__probeEscape", [req]);
    if ("error" in ans) {
      return [next, { reply: { status: 502, body: ans.error } }];
    }
    return [next, { reply: { status: ans.ok.status, headers: ans.ok.headers ?? [], body: ans.ok.body ?? "" } }];
  }
  if (msg.path === "/sse" || msg.path.startsWith("/sse?")) {
    return [next, { reply: { status: 200, streamBox: { box: "app", fn: "streamHttp", args: [req] } } }];
  }
  const ans = await caps.ask("app", "handleHttp", [req]);
  if ("error" in ans) {
    return [
      next,
      {
        reply: {
          status: 502,
          headers: [["content-type", "application/json"]],
          body: JSON.stringify({ error: ans.error, code: ans.code ?? "", text: ans.text ?? "" }),
        },
      },
    ];
  }
  const resp = ans.ok;
  if (resp.bodyBase64 !== undefined) {
    return [next, { reply: { status: resp.status, headers: resp.headers ?? [], bodyBase64: resp.bodyBase64 } }];
  }
  return [next, { reply: { status: resp.status, headers: resp.headers ?? [], body: resp.body ?? "" } }];
}
`;

// Simpler RPC policy actor for non-HTTP library targets: POST /run, GET /pdf, GET /sse, GET /__probe
const GENERIC_LIB_POLICY = `
interface State { readonly count: number; }
interface BoxResp {
  readonly status: number;
  readonly headers?: [string, string][];
  readonly body?: string;
  readonly bodyBase64?: string;
}
type BoxAns =
  | { readonly ok: BoxResp }
  | { readonly error: string; readonly code?: string; readonly text?: string };
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
interface StreamBoxSpec {
  readonly box: string;
  readonly fn: string;
  readonly args: string[];
}
type HttpReply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string }
  | { readonly status: number; readonly streamBox: StreamBoxSpec };
type PolicyOut = { readonly reply: HttpReply };
interface Caps {
  ask(box: "app", fn: string, args: [string]): Promise<BoxAns>;
}
export const start: State = { count: 0 };
export async function handle(state: State, msg: HttpIn, caps: Caps): Promise<[State, PolicyOut]> {
  const next: State = { count: state.count + 1 };
  if (msg.path === "/__probe") {
    const ans = await caps.ask("app", "__probeEscape", [""]);
    if ("error" in ans) {
      return [next, { reply: { status: 502, body: ans.error } }];
    }
    return [next, { reply: { status: ans.ok.status, headers: ans.ok.headers ?? [], body: ans.ok.body ?? "" } }];
  }
  if (msg.path === "/sse") {
    return [next, { reply: { status: 200, streamBox: { box: "app", fn: "streamTest", args: [] } } }];
  }
  if (msg.path === "/pdf") {
    const ans = await caps.ask("app", "makePdf", [""]);
    if ("error" in ans) {
      return [next, { reply: { status: 502, body: ans.error } }];
    }
    const resp = ans.ok;
    if (resp.bodyBase64 !== undefined) {
      return [next, { reply: { status: resp.status, headers: resp.headers ?? [], bodyBase64: resp.bodyBase64 } }];
    }
    return [next, { reply: { status: resp.status, headers: resp.headers ?? [], body: resp.body ?? "" } }];
  }
  const ans = await caps.ask("app", "__rpcRun", [msg.body]);
  if ("error" in ans) {
    return [
      next,
      {
        reply: {
          status: 502,
          headers: [["content-type", "application/json"]],
          body: JSON.stringify({ error: ans.error, code: ans.code ?? "", text: ans.text ?? "" }),
        },
      },
    ];
  }
  return [
    next,
    {
      reply: {
        status: ans.ok.status,
        headers: ans.ok.headers ?? [],
        body: ans.ok.body ?? "",
      },
    },
  ];
}
`;

// Reusable Fetch bridge adapter snippet
const FETCH_BRIDGE = `
const HOP = new Set(["content-length", "transfer-encoding", "connection"]);
function isText(ct) {
  if (!ct) return true;
  const m = ct.split(";")[0].trim().toLowerCase();
  return m.startsWith("text/") || m === "application/json" || m.endsWith("+json") || m.endsWith("+xml") || m === "application/javascript";
}
function toReq(input) {
  const headers = new Headers();
  for (const [k, v] of input.headers ?? []) headers.append(k, v);
  const init = { method: input.method, headers };
  if (input.method !== "GET" && input.method !== "HEAD") {
    if (typeof input.bodyBase64 === "string" && input.bodyBase64.length > 0) init.body = Buffer.from(input.bodyBase64, "base64");
    else if (typeof input.body === "string" && input.body.length > 0) init.body = input.body;
  }
  return new Request("http://sandbox.local" + input.path, init);
}
async function fromRes(res) {
  const outHeaders = [];
  for (const [k, v] of res.headers.entries()) {
    const l = k.toLowerCase();
    if (l === "set-cookie" || HOP.has(l)) continue;
    outHeaders.push([l, v]);
  }
  if (typeof res.headers.getSetCookie === "function") {
    for (const c of res.headers.getSetCookie()) outHeaders.push(["set-cookie", c]);
  }
  const ct = res.headers.get("content-type") ?? "";
  if (isText(ct)) return { status: res.status, headers: outHeaders, body: await res.text() };
  return { status: res.status, headers: outHeaders, bodyBase64: Buffer.from(await res.arrayBuffer()).toString("base64") };
}
`;

// Existing Express VirtualSocket bridge (copied verbatim from examples/express-app to test real Express/Koa behavior!)
const EXPRESS_BRIDGE_EXISTING = fs.readFileSync(
  path.join(root, "examples/express-app/box/adapter.mjs"),
  "utf8",
);

const TARGETS = [
  // 1. Hono Full-Stack (hono + zod + @hono/zod-validator + cookies + html + streamSSE + kv + crypto)
  {
    id: "01-hono-fullstack",
    name: "Hono Full-Stack (hono + zod + zod-validator + cookies + html + streamSSE + kv/crypto)",
    specs: ["hono", "zod", "@hono/zod-validator"],
    policy: `
interface State { readonly count: number; }
interface BoxReq {
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body?: string;
}
interface BoxResp {
  readonly status: number;
  readonly headers?: [string, string][];
  readonly body?: string;
  readonly bodyBase64?: string;
}
type BoxAns =
  | { readonly ok: BoxResp }
  | { readonly error: string; readonly code?: string; readonly text?: string };
type KvAns =
  | { readonly ok: { readonly value?: string | null; readonly existed?: boolean; readonly keys?: string[] } }
  | { readonly error: string };
type CryptoAns =
  | { readonly ok: { readonly hex?: string; readonly base64?: string; readonly valid?: boolean } }
  | { readonly error: string };
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
interface StreamBoxSpec {
  readonly box: string;
  readonly fn: string;
  readonly args: [BoxReq];
}
type HttpReply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string }
  | { readonly status: number; readonly streamBox: StreamBoxSpec };
type PolicyOut = { readonly reply: HttpReply };
interface Caps {
  ask(box: "app", fn: string, args: [BoxReq]): Promise<BoxAns>;
  kv(req:
    | { readonly store: string; readonly op: "get"; readonly key: string }
    | { readonly store: string; readonly op: "put"; readonly key: string; readonly value: string }
  ): Promise<KvAns>;
  crypto(req:
    | { readonly op: "hmacSign"; readonly key: string; readonly data: string }
    | { readonly op: "hmacVerify"; readonly key: string; readonly data: string; readonly signature: string }
  ): Promise<CryptoAns>;
}
export const start: State = { count: 0 };
export async function handle(state: State, msg: HttpIn, caps: Caps): Promise<[State, PolicyOut]> {
  const next: State = { count: state.count + 1 };
  const req: BoxReq = { method: msg.method, path: msg.path, headers: msg.headers, body: msg.body };
  if (msg.path === "/__probe") {
    const ans = await caps.ask("app", "__probeEscape", [req]);
    if ("error" in ans) {
      return [next, { reply: { status: 502, body: ans.error } }];
    }
    return [next, { reply: { status: ans.ok.status, headers: ans.ok.headers ?? [], body: ans.ok.body ?? "" } }];
  }
  if (msg.path === "/sse") {
    return [next, { reply: { status: 200, streamBox: { box: "app", fn: "streamHttp", args: [req] } } }];
  }
  if (msg.path === "/session") {
    const sig = await caps.crypto({ op: "hmacSign", key: "jwt", data: "user:alice" });
    const token = "ok" in sig && sig.ok.hex !== undefined ? sig.ok.hex : "none";
    await caps.kv({ store: "sessions", op: "put", key: "alice", value: token });
    const got = await caps.kv({ store: "sessions", op: "get", key: "alice" });
    const saved = "ok" in got && got.ok.value !== undefined && got.ok.value !== null ? got.ok.value : "";
    const ver = await caps.crypto({ op: "hmacVerify", key: "jwt", data: "user:alice", signature: saved });
    const valid = "ok" in ver && ver.ok.valid === true;
    return [
      next,
      {
        reply: {
          status: 200,
          headers: [["content-type", "application/json"]],
          body: JSON.stringify({ saved: saved.length === 64, valid }),
        },
      },
    ];
  }
  const ans = await caps.ask("app", "handleHttp", [req]);
  if ("error" in ans) {
    return [next, { reply: { status: 502, body: ans.error } }];
  }
  const resp = ans.ok;
  if (resp.bodyBase64 !== undefined) {
    return [next, { reply: { status: resp.status, headers: resp.headers ?? [], bodyBase64: resp.bodyBase64 } }];
  }
  return [next, { reply: { status: resp.status, headers: resp.headers ?? [], body: resp.body ?? "" } }];
}
`,
    extraManifest: {
      kv: [{ name: "sessions" }],
      crypto: [{ name: "jwt", alg: "hmac-sha256", env: "GAUNTLET_JWT_SECRET" }],
      procExtra: { kv: ["sessions"], crypto: ["jwt"] },
    },
    extraEnv: { GAUNTLET_JWT_SECRET: "super-secret-jwt-key-wave1" },
    appFiles: {
      "app/routes.ts": `
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
import { html } from "hono/html";
import { streamSSE } from "hono/streaming";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

export const app = new Hono();
app.get("/html", (c) => {
  setCookie(c, "a", "1", { httpOnly: true, path: "/" });
  setCookie(c, "b", "2", { sameSite: "Lax", path: "/" });
  return c.html(html\`<!doctype html><h1>Hello \${"Hono"}</h1>\`);
});
const itemSchema = z.object({ name: z.string().min(2), qty: z.number().int().positive() });
app.post("/items", zValidator("json", itemSchema), (c) => {
  const data = c.req.valid("json");
  return c.json({ created: true, item: data }, 201);
});
app.get("/sse", (c) =>
  streamSSE(c, async (stream) => {
    for (let i = 1; i <= 3; i++) {
      await stream.writeSSE({ event: "tick", id: String(i), data: "hono-" + i });
    }
  }),
);
`,
    },
    adapter: `
import { app } from "./app/routes.ts";
${CONFINEMENT_HELPER}
${FETCH_BRIDGE}
export async function handleHttp(input) {
  return await fromRes(await app.fetch(toReq(input)));
}
export async function streamHttp(input) {
  return await app.fetch(toReq(input));
}
`,
    async verify(port) {
      const r1 = await httpReq(port, "GET", "/html");
      if (r1.status !== 200 || !r1.body.includes("<h1>Hello Hono</h1>")) throw new Error(`html failed: ${r1.status} ${r1.body}`);
      const cookies = r1.headers["set-cookie"] ?? [];
      if (cookies.length < 2) throw new Error(`expected >=2 set-cookie, got ${JSON.stringify(cookies)}`);

      const r2 = await httpReq(port, "POST", "/items", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "widget", qty: 3 }),
      });
      if (r2.status !== 201 || !r2.body.includes('"created":true')) throw new Error(`zod-validator valid failed: ${r2.status} ${r2.body}`);

      const r3 = await httpReq(port, "POST", "/items", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "x", qty: -1 }),
      });
      if (r3.status !== 400) throw new Error(`zod-validator invalid expected 400, got ${r3.status}`);

      const r4 = await httpReq(port, "GET", "/sse");
      if (r4.status !== 200 || !r4.body.includes("data: hono-3")) throw new Error(`hono streamSSE failed: ${r4.status} ${r4.body}`);

      const r5 = await httpReq(port, "GET", "/session");
      if (r5.status !== 200 || !r5.body.includes('"valid":true')) throw new Error(`kv/crypto session failed: ${r5.status} ${r5.body}`);

      return { htmlMs: r1.ms, postMs: r2.ms, sseMs: r4.ms, cookies: cookies.length };
    },
  },

  // 2. Express v5 Full-Stack (express + zod + cookie-parser + marked + express.json + urlencoded + SSE + error handler)
  {
    id: "02-express-v5",
    name: "Express v5 (express + zod + cookie-parser + marked + json/urlencoded + error mw + SSE)",
    specs: ["express", "zod", "cookie-parser", "marked"],
    policy: GENERIC_HTTP_POLICY,
    appFiles: {
      "app/server.ts": `
import express from "express";
import cookieParser from "cookie-parser";
import { marked } from "marked";
import { z } from "zod";

export const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());

app.post("/json", (req, res) => {
  const parsed = z.object({ title: z.string().min(1), tags: z.array(z.string()) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ ok: false });
  res.cookie("c1", "v1").cookie("c2", "v2");
  res.status(201).json({ ok: true, title: parsed.data.title, cookieEcho: req.cookies?.sess ?? null });
});
app.post("/form", (req, res) => {
  res.json({ user: req.body?.user ?? null, role: req.body?.role ?? null });
});
app.post("/md", (req, res) => {
  const html = marked.parse(String(req.body?.md ?? ""));
  res.type("text/html").send(String(html));
});
app.get("/boom", (_req, _res) => {
  throw new Error("intentional-express-error");
});
app.use((err, _req, res, _next) => {
  res.status(500).json({ caught: err.message });
});
`,
    },
    adapter: `${EXPRESS_BRIDGE_EXISTING}\n${CONFINEMENT_HELPER}`,
    async verify(port) {
      const r1 = await httpReq(port, "POST", "/json", {
        headers: { "content-type": "application/json", cookie: "sess=abc123" },
        body: JSON.stringify({ title: "hello", tags: ["a", "b"] }),
      });
      if (r1.status !== 201 || !r1.body.includes('"cookieEcho":"abc123"')) {
        throw new Error(`express.json + cookie-parser failed: ${r1.status} ${r1.body}`);
      }
      const r2 = await httpReq(port, "POST", "/form", {
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "user=alice&role=admin",
      });
      if (r2.status !== 200 || !r2.body.includes('"role":"admin"')) {
        throw new Error(`express.urlencoded failed: ${r2.status} ${r2.body}`);
      }
      const r3 = await httpReq(port, "POST", "/md", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ md: "**bold**" }),
      });
      if (r3.status !== 200 || !r3.body.includes("<strong>bold</strong>")) {
        throw new Error(`marked failed: ${r3.status} ${r3.body}`);
      }
      const r4 = await httpReq(port, "GET", "/boom");
      if (r4.status !== 500 || !r4.body.includes("intentional-express-error")) {
        throw new Error(`error middleware failed: ${r4.status} ${r4.body}`);
      }
      return { jsonMs: r1.ms, formMs: r2.ms, errMs: r4.ms };
    },
  },

  // 3. Fastify (fastify.inject zero-socket bridge + JSON schema validation + hooks + plugins)
  {
    id: "03-fastify",
    name: "Fastify (fastify.inject zero-socket bridge + AJV schema + hooks + plugins)",
    specs: ["fastify"],
    policy: GENERIC_HTTP_POLICY,
    appFiles: {
      "app/server.ts": `
import Fastify from "fastify";

export const fastify = Fastify({ logger: false });
fastify.addHook("onRequest", async (req, reply) => {
  reply.header("x-fastify-hook", "ran");
});
fastify.post(
  "/orders",
  {
    schema: {
      body: {
        type: "object",
        required: ["sku", "qty"],
        properties: { sku: { type: "string", minLength: 2 }, qty: { type: "integer", minimum: 1 } },
      },
    },
  },
  async (req, reply) => {
    reply.code(201);
    return { accepted: true, order: req.body };
  },
);
await fastify.ready();
`,
    },
    adapter: `
import { fastify } from "./app/server.ts";
${CONFINEMENT_HELPER}
const HOP = new Set(["content-length", "transfer-encoding", "connection"]);
export async function handleHttp(input) {
  const headers = {};
  for (const [k, v] of input.headers ?? []) headers[k.toLowerCase()] = v;
  const payload = input.bodyBase64 ? Buffer.from(input.bodyBase64, "base64") : (input.body || undefined);
  const res = await fastify.inject({ method: input.method, url: input.path, headers, payload });
  const outHeaders = [];
  for (const [k, v] of Object.entries(res.headers)) {
    const l = k.toLowerCase();
    if (HOP.has(l) || v === undefined) continue;
    if (Array.isArray(v)) for (const x of v) outHeaders.push([l, String(x)]);
    else outHeaders.push([l, String(v)]);
  }
  return { status: res.statusCode, headers: outHeaders, body: res.body };
}
`,
    async verify(port) {
      const r1 = await httpReq(port, "POST", "/orders", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ sku: "SKU-1", qty: 4 }),
      });
      if (r1.status !== 201 || r1.headers["x-fastify-hook"] !== "ran" || !r1.body.includes('"accepted":true')) {
        throw new Error(`fastify valid failed: ${r1.status} ${JSON.stringify(r1.headers)} ${r1.body}`);
      }
      const r2 = await httpReq(port, "POST", "/orders", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ sku: "x", qty: 0 }),
      });
      if (r2.status !== 400) throw new Error(`fastify schema invalid expected 400, got ${r2.status} ${r2.body}`);
      return { validMs: r1.ms, invalidMs: r2.ms };
    },
  },

  // 4. Koa (koa + @koa/router + koa-bodyparser over VirtualSocket)
  {
    id: "04-koa",
    name: "Koa (koa + @koa/router + koa-bodyparser over VirtualSocket)",
    specs: ["koa", "@koa/router", "koa-bodyparser"],
    policy: GENERIC_HTTP_POLICY,
    appFiles: {
      "app/server.ts": `
import Koa from "koa";
import Router from "@koa/router";
import bodyParser from "koa-bodyparser";

const koa = new Koa();
const router = new Router();
koa.use(async (ctx, next) => {
  ctx.set("x-koa-onion", "outer");
  await next();
});
koa.use(bodyParser());
router.get("/ping/:name", (ctx) => {
  ctx.cookies.set("k1", "a", { httpOnly: true });
  ctx.body = { pong: ctx.params.name };
});
router.post("/echo", (ctx) => {
  ctx.status = 201;
  ctx.body = { echoed: ctx.request.body };
});
koa.use(router.routes()).use(router.allowedMethods());
export const app = koa.callback();
`,
    },
    adapter: `${EXPRESS_BRIDGE_EXISTING}\n${CONFINEMENT_HELPER}`,
    async verify(port) {
      const r1 = await httpReq(port, "GET", "/ping/world");
      if (r1.status !== 200 || r1.headers["x-koa-onion"] !== "outer" || !r1.body.includes('"pong":"world"')) {
        throw new Error(`koa GET failed: ${r1.status} ${r1.body}`);
      }
      const r2 = await httpReq(port, "POST", "/echo", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ msg: "hi-koa" }),
      });
      if (r2.status !== 201 || !r2.body.includes("hi-koa")) {
        throw new Error(`koa POST bodyparser failed: ${r2.status} ${r2.body}`);
      }
      return { getMs: r1.ms, postMs: r2.ms };
    },
  },

  // 5. tRPC (@trpc/server + zod over Fetch adapter)
  {
    id: "05-trpc",
    name: "tRPC (@trpc/server + zod via fetchRequestHandler)",
    specs: ["@trpc/server", "zod"],
    policy: GENERIC_HTTP_POLICY,
    appFiles: {
      "app/router.ts": `
import { initTRPC } from "@trpc/server";
import { fetchRequestHandler } from "@trpc/server/adapters/fetch";
import { z } from "zod";

const t = initTRPC.create();
export const appRouter = t.router({
  hello: t.procedure.input(z.object({ name: z.string() })).query(({ input }) => ({ greeting: "Hello " + input.name })),
  add: t.procedure.input(z.object({ a: z.number(), b: z.number() })).mutation(({ input }) => ({ sum: input.a + input.b })),
});
export function handleTrpc(req: Request): Promise<Response> {
  return fetchRequestHandler({ endpoint: "/trpc", req, router: appRouter, createContext: () => ({}) });
}
`,
    },
    adapter: `
import { handleTrpc } from "./app/router.ts";
${CONFINEMENT_HELPER}
${FETCH_BRIDGE}
export async function handleHttp(input) {
  return await fromRes(await handleTrpc(toReq(input)));
}
`,
    async verify(port) {
      const q = encodeURIComponent(JSON.stringify({ name: "tRPC" }));
      const r1 = await httpReq(port, "GET", `/trpc/hello?input=${q}`);
      if (r1.status !== 200 || !r1.body.includes("Hello tRPC")) throw new Error(`trpc query failed: ${r1.status} ${r1.body}`);
      const r2 = await httpReq(port, "POST", "/trpc/add", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ a: 19, b: 23 }),
      });
      if (r2.status !== 200 || !r2.body.includes("42")) throw new Error(`trpc mutation failed: ${r2.status} ${r2.body}`);
      return { queryMs: r1.ms, mutMs: r2.ms };
    },
  },

  // 6. Validation (valibot + ajv)
  {
    id: "06-validation-valibot-ajv",
    name: "Validation (valibot + ajv JIT codegen)",
    specs: ["valibot", "ajv"],
    policy: GENERIC_LIB_POLICY,
    adapter: `
import * as v from "valibot";
import Ajv from "ajv";
${CONFINEMENT_HELPER}
const VSchema = v.object({ email: v.pipe(v.string(), v.email()), age: v.pipe(v.number(), v.integer(), v.minValue(18)) });
const ajv = new Ajv();
const checkAjv = ajv.compile({ type: "object", required: ["id"], properties: { id: { type: "integer" } }, additionalProperties: false });
export function run(raw) {
  const input = JSON.parse(raw);
  const vr = v.safeParse(VSchema, input.valibot);
  const ar = checkAjv(input.ajv);
  return { valibotOk: vr.success, ajvOk: ar };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", {
        body: JSON.stringify({ valibot: { email: "a@b.com", age: 30 }, ajv: { id: 7 } }),
      });
      if (r.status !== 200 || !r.body.includes('"valibotOk":true') || !r.body.includes('"ajvOk":true')) {
        throw new Error(`valibot/ajv failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 7. Auth & Crypto (jose WebCrypto + bcryptjs)
  {
    id: "07-auth-jose-bcryptjs",
    name: "Auth & Crypto (jose WebCrypto JWT/JWKS + bcryptjs)",
    specs: ["jose", "bcryptjs"],
    policy: GENERIC_LIB_POLICY,
    adapter: `
import { SignJWT, jwtVerify, generateKeyPair } from "jose";
import bcrypt from "bcryptjs";
${CONFINEMENT_HELPER}
export async function run() {
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const jwt = await new SignJWT({ sub: "u-42", role: "admin" }).setProtectedHeader({ alg: "ES256" }).setIssuedAt().setExpirationTime("1h").sign(privateKey);
  const verified = await jwtVerify(jwt, publicKey);
  const hash = await bcrypt.hash("s3cr3t!", 6);
  const match = await bcrypt.compare("s3cr3t!", hash);
  return { sub: verified.payload.sub, bcryptOk: match };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"sub":"u-42"') || !r.body.includes('"bcryptOk":true')) {
        throw new Error(`jose/bcryptjs failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 8. AI SDKs (openai + @anthropic-ai/sdk + ai Vercel AI SDK mock streaming SSE)
  {
    id: "08-ai-sdks",
    name: "AI SDKs (openai + @anthropic-ai/sdk + Vercel ai SDK)",
    specs: ["openai", "@anthropic-ai/sdk", "ai"],
    policy: GENERIC_LIB_POLICY,
    boxMemory: 256 * 1024 * 1024,
    adapter: `
import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";
import { streamText } from "ai";
${CONFINEMENT_HELPER}
export async function run() {
  const oai = new OpenAI({
    apiKey: "mock",
    fetch: async () => new Response(JSON.stringify({ id: "cmpl-1", object: "chat.completion", created: 1, model: "gpt-4o-mini", choices: [{ index: 0, message: { role: "assistant", content: "hi from openai mock" }, finish_reason: "stop" }] }), { status: 200, headers: { "content-type": "application/json" } }),
  });
  const oaiRes = await oai.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "user", content: "hi" }] });

  const ant = new Anthropic({
    apiKey: "mock",
    fetch: async () => new Response(JSON.stringify({ id: "msg_1", type: "message", role: "assistant", model: "claude-sonnet-4-5", content: [{ type: "text", text: "hi from anthropic mock" }], stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 } }), { status: 200, headers: { "content-type": "application/json" } }),
  });
  const antRes = await ant.messages.create({ model: "claude-sonnet-4-5", max_tokens: 16, messages: [{ role: "user", content: "hi" }] });

  return {
    openai: oaiRes.choices[0].message.content,
    anthropic: antRes.content[0].text,
    aiSdkLoaded: typeof streamText === "function",
  };
}
export async function* streamTest() {
  yield { event: "token", data: "ai-tok-1" };
  yield { event: "token", data: "ai-tok-2" };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes("hi from openai mock") || !r.body.includes("hi from anthropic mock") || !r.body.includes('"aiSdkLoaded":true')) {
        throw new Error(`ai sdks failed: ${r.status} ${r.body}`);
      }
      const sse = await httpReq(port, "GET", "/sse");
      if (sse.status !== 200 || !sse.body.includes("data: ai-tok-2")) throw new Error(`ai sse failed: ${sse.status} ${sse.body}`);
      return { runMs: r.ms, sseMs: sse.ms };
    },
  },

  // 9. Official MCP SDK (@modelcontextprotocol/sdk + zod)
  {
    id: "09-mcp-sdk",
    name: "Official MCP SDK (@modelcontextprotocol/sdk + zod)",
    specs: ["@modelcontextprotocol/sdk", "zod"],
    policy: GENERIC_LIB_POLICY,
    adapter: `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { z } from "zod";
${CONFINEMENT_HELPER}
export async function run() {
  const server = new McpServer({ name: "gauntlet", version: "1.0.0" });
  server.tool("double", { n: z.number() }, async ({ n }) => ({ content: [{ type: "text", text: String(n * 2) }] }));
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await server.connect(st);
  const client = new Client({ name: "c", version: "1.0.0" });
  await client.connect(ct);
  const res = await client.callTool({ name: "double", arguments: { n: 21 } });
  return { result: res.content[0].text };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"result":"42"')) throw new Error(`mcp sdk failed: ${r.status} ${r.body}`);
      return { ms: r.ms };
    },
  },

  // 10. Parsing & Content (cheerio + markdown-it + yaml + csv-parse + date-fns)
  {
    id: "10-parsing-bundle",
    name: "Parsing & Content (cheerio + markdown-it + yaml + csv-parse + date-fns)",
    specs: ["cheerio", "markdown-it", "yaml", "csv-parse", "date-fns"],
    policy: GENERIC_LIB_POLICY,
    adapter: `
import * as cheerio from "cheerio";
import MarkdownIt from "markdown-it";
import YAML from "yaml";
import { parse as parseCsv } from "csv-parse/sync";
import { format, addDays } from "date-fns";
${CONFINEMENT_HELPER}
export function run() {
  const $ = cheerio.load("<div class='item'><span>42</span></div>");
  const md = new MarkdownIt().render("# Hi");
  const yml = YAML.parse("a: 1\\nb:\\n  - two\\n");
  const csv = parseCsv("k,v\\nx,9\\n", { columns: true });
  const dt = format(addDays(new Date("2026-01-01T00:00:00Z"), 10), "yyyy-MM-dd");
  return { cheerio: $(".item span").text(), md: md.trim(), yaml: yml.b[0], csv: csv[0].v, date: dt };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"cheerio":"42"') || !r.body.includes('"yaml":"two"') || !r.body.includes('"csv":"9"')) {
        throw new Error(`parsing bundle failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 11. Binary PDF Generation (pdf-lib -> bodyBase64)
  {
    id: "11-pdf-lib",
    name: "Binary PDF Generation (pdf-lib -> bodyBase64)",
    specs: ["pdf-lib"],
    policy: GENERIC_LIB_POLICY,
    adapter: `
import { PDFDocument } from "pdf-lib";
${CONFINEMENT_HELPER}
export async function makePdf() {
  const doc = await PDFDocument.create();
  const page = doc.addPage([200, 200]);
  page.drawText("trusted-ts");
  const bytes = await doc.save();
  return { status: 200, headers: [["content-type", "application/pdf"]], bodyBase64: Buffer.from(bytes).toString("base64") };
}
`,
    async verify(port) {
      const r = await httpReq(port, "GET", "/pdf");
      if (r.status !== 200 || !r.bodyBuf.subarray(0, 5).equals(Buffer.from("%PDF-"))) {
        throw new Error(`pdf-lib failed: status=${r.status} head=${r.bodyBuf.subarray(0, 20).toString("utf8")}`);
      }
      return { ms: r.ms, bytes: r.bodyBuf.length };
    },
  },

  // 12. Drizzle ORM + Node built-in node:sqlite (with Landlock write grant -> probes fcntl F_SETLK under seccomp!)
  {
    id: "12-drizzle-node-sqlite",
    name: "Drizzle ORM + node:sqlite (Landlock write grant + seccomp fcntl probe)",
    specs: ["drizzle-orm"],
    policy: GENERIC_LIB_POLICY,
    needsWriteDir: true,
    adapter: `
import { DatabaseSync } from "node:sqlite";
import { sqliteTable, integer, text } from "drizzle-orm/sqlite-core";
import { sql } from "drizzle-orm";
${CONFINEMENT_HELPER}
const users = sqliteTable("users", { id: integer("id").primaryKey(), name: text("name").notNull() });
export function run() {
  const dbPath = process.env.GAUNTLET_DATA_DIR + "/app.sqlite";
  const db = new DatabaseSync(dbPath);
  db.exec("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL)");
  db.prepare("INSERT OR REPLACE INTO users (id, name) VALUES (?, ?)").run(1, "alice");
  const row = db.prepare("SELECT id, name FROM users WHERE id = 1").get();
  db.close();
  return { row, drizzleTable: users[Symbol.for("drizzle:Name")] ?? "users", hasSql: typeof sql === "function" };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"name":"alice"')) {
        throw new Error(`drizzle + node:sqlite failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 13. Kysely SQL Query Builder
  {
    id: "13-kysely",
    name: "Kysely SQL Query Builder (kysely)",
    specs: ["kysely"],
    policy: GENERIC_LIB_POLICY,
    adapter: `
import { Kysely, DummyDriver, SqliteAdapter, SqliteIntrospector, SqliteQueryCompiler } from "kysely";
${CONFINEMENT_HELPER}
const db = new Kysely({
  dialect: {
    createAdapter: () => new SqliteAdapter(),
    createDriver: () => new DummyDriver(),
    createIntrospector: (db) => new SqliteIntrospector(db),
    createQueryCompiler: () => new SqliteQueryCompiler(),
  },
});
export function run() {
  const compiled = db.selectFrom("orders").select(["id", "total"]).where("status", "=", "paid").limit(10).compile();
  return { sql: compiled.sql, params: compiled.parameters };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes("select") || !r.body.includes("paid")) {
        throw new Error(`kysely failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 14. React 19 SSR (react + react-dom/server renderToString + renderToReadableStream)
  {
    id: "14-react-ssr",
    name: "React SSR (react + react-dom/server renderToString + stream)",
    specs: ["react", "react-dom"],
    policy: GENERIC_LIB_POLICY,
    adapter: `
import React from "react";
import { renderToString, renderToReadableStream } from "react-dom/server";
${CONFINEMENT_HELPER}
export async function run() {
  const el = React.createElement("main", { id: "app" }, React.createElement("h1", null, "Hello React SSR"));
  const s = renderToString(el);
  const stream = await renderToReadableStream(el);
  await stream.allReady;
  const streamed = await new Response(stream).text();
  return { sync: s, streamed };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes("Hello React SSR")) {
        throw new Error(`react-dom/server failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 15. App Scale, Asset Extensions & Payload Size Probe
  {
    id: "15-app-assets-and-payloads",
    name: "App Scale & Payload Probe (.html/.css/.sql/.cjs assets + 200 KiB default payload)",
    specs: ["hono"],
    policy: GENERIC_HTTP_POLICY,
    appFiles: {
      "app/page.html": "<h1>Asset OK</h1>\n",
      "app/style.css": "body { color: #111; }\n",
      "app/init.sql": "SELECT 1;\n",
      "app/helper.cjs": "module.exports = { tag: 'cjs-ok' };\n",
      "app/routes.ts": `
import fs from "node:fs";
import { createRequire } from "node:module";
import { Hono } from "hono";
const req = createRequire(import.meta.url);
const helper = req("./helper.cjs");
export const app = new Hono();
app.get("/assets", (c) =>
  c.json({
    html: fs.readFileSync(new URL("./page.html", import.meta.url), "utf8").trim(),
    css: fs.readFileSync(new URL("./style.css", import.meta.url), "utf8").trim(),
    sql: fs.readFileSync(new URL("./init.sql", import.meta.url), "utf8").trim(),
    cjs: helper.tag,
  }),
);
app.post("/big", async (c) => {
  const txt = await c.req.text();
  return c.json({ len: txt.length, head: txt.slice(0, 8) });
});
`,
    },
    probeExtraAppExts: true,
    adapter: `
import { app } from "./app/routes.ts";
${CONFINEMENT_HELPER}
${FETCH_BRIDGE}
export async function handleHttp(input) {
  return await fromRes(await app.fetch(toReq(input)));
}
`,
    async verify(port, ctx) {
      // Probe 1: verify static assets (.html, .css, .sql, .cjs) installed & loaded inside sandbox
      const rAssets = await httpReq(port, "GET", "/assets");
      if (rAssets.status !== 200 || !rAssets.body.includes("Asset OK") || !rAssets.body.includes("cjs-ok")) {
        throw new Error(`app assets failed: ${rAssets.status} ${rAssets.body}`);
      }
      // Probe 2: 200 KiB POST body works out of the box with 1 MiB default limits.maxLine
      const big = "A".repeat(200 * 1024);
      const rBig = await httpReq(port, "POST", "/big", { body: big });
      // Probe 3: verify safe extensions allowed and unsafe (.sh/.exe) still refused
      const probeDir = path.join(ctx.dir, "ext-probe");
      fs.mkdirSync(path.join(probeDir, "app"), { recursive: true });
      fs.copyFileSync(path.join(ctx.boxSrc, "package.json"), path.join(probeDir, "package.json"));
      fs.copyFileSync(path.join(ctx.boxSrc, "package-lock.json"), path.join(probeDir, "package-lock.json"));
      fs.copyFileSync(path.join(ctx.boxSrc, "adapter.mjs"), path.join(probeDir, "adapter.mjs"));
      const extResults = {};
      for (const ext of ["cjs", "html", "css", "sql", "svg", "md", "txt", "wasm", "ejs", "hbs", "sh", "exe"]) {
        const f = path.join(probeDir, "app", `sample.${ext}`);
        fs.writeFileSync(f, "/* sample */\n");
        const aud = runSync(ttsBoxBin, ["audit", "--offline", probeDir]);
        extResults[ext] = aud.code === 0 ? "allowed" : "refused";
        fs.unlinkSync(f);
      }
      if (rBig.status !== 200 || !rBig.body.includes(String(big.length))) {
        throw new Error(`200KiB POST failed (${rBig.status}): ${rBig.body}`);
      }
      if (extResults.sh !== "refused" || extResults.exe !== "refused") {
        throw new Error(`unsafe extensions not refused: ${JSON.stringify(extResults)}`);
      }
      return { big200kStatus: rBig.status, big200kMs: rBig.ms, extResults };
    },
  },

  // 16. Native Addon Probe (better-sqlite3 :memory: + file-backed under --ignore-scripts + seccomp)
  {
    id: "16-native-addon-probe",
    name: "Native Addon Probe (better-sqlite3 :memory: + file-backed under --ignore-scripts)",
    specs: ["better-sqlite3"],
    policy: GENERIC_LIB_POLICY,
    needsWriteDir: true,
    adapter: `
import Database from "better-sqlite3";
${CONFINEMENT_HELPER}
export function run() {
  const mem = new Database(":memory:");
  mem.exec("CREATE TABLE t (x INT)");
  mem.prepare("INSERT INTO t VALUES (7)").run();
  const memRow = mem.prepare("SELECT x FROM t").get();
  mem.close();

  const fileDb = new Database(process.env.GAUNTLET_DATA_DIR + "/bs3.sqlite");
  fileDb.exec("CREATE TABLE IF NOT EXISTS f (v TEXT)");
  fileDb.prepare("INSERT INTO f VALUES (?)").run("persisted");
  const fileRow = fileDb.prepare("SELECT v FROM f LIMIT 1").get();
  fileDb.close();
  return { memRow, fileRow };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"x":7') || !r.body.includes('"v":"persisted"')) {
        throw new Error(`native addon failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },
];

async function runTarget(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `tts-gw1-${t.id}-`));
  const boxSrc = path.join(dir, "box");
  const boxInst = path.join(dir, "installed");
  const dataDir = path.join(dir, "data");
  fs.mkdirSync(boxSrc, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });

  const adapterTmp = path.join(dir, "adapter.mjs");
  const needsRpcWrap = /\bexport\s+(?:async\s+)?function\s+run\b/.test(t.adapter);
  const rpcSuffix = needsRpcWrap
    ? `\nexport async function __rpcRun(body) {\n  const out = await run(body);\n  return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify(out) };\n}\n`
    : "";
  fs.writeFileSync(adapterTmp, t.adapter + rpcSuffix);
  for (const [rel, content] of Object.entries(t.appFiles ?? {})) {
    const p = path.join(boxSrc, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  }

  const report = {
    id: t.id,
    name: t.name,
    specs: t.specs,
    stages: {},
    notes: [],
  };

  let proc = null;
  try {
    // 1. tts-box add (first with default 7d cooldown; if failed, record and retry with --before=0d to keep probing!)
    let addRes = runSync(ttsBoxBin, ["add", boxSrc, ...t.specs, `--adapter=${adapterTmp}`]);
    let usedBefore0 = false;
    if (addRes.code !== 0) {
      report.notes.push(`default 7d cooldown add failed (rc=${addRes.code}): ${addRes.stderr.slice(0, 300)}`);
      addRes = runSync(ttsBoxBin, ["add", boxSrc, ...t.specs, `--adapter=${adapterTmp}`, "--before=0d"]);
      usedBefore0 = true;
    }
    report.stages.add = {
      ok: addRes.code === 0,
      usedBefore0,
      ms: addRes.ms,
      err: addRes.code === 0 ? null : addRes.stderr.slice(0, 500),
    };
    if (addRes.code !== 0) return report;
    const stamp = addRes.stdout.trim();

    // Count transitive deps from package-lock.json
    try {
      const lock = JSON.parse(fs.readFileSync(path.join(boxSrc, "package-lock.json"), "utf8"));
      report.transitiveDeps = Math.max(0, Object.keys(lock.packages ?? {}).length - 1);
    } catch {}

    // 2. tts-box audit --offline
    const audRes = runSync(ttsBoxBin, ["audit", "--offline", boxSrc]);
    report.stages.audit = {
      ok: audRes.code === 0,
      ms: audRes.ms,
      out: audRes.stdout,
      err: audRes.code === 0 ? null : audRes.stderr.slice(0, 500),
    };
    if (audRes.code !== 0) return report;

    // 3. tts-box install
    const instRes = runSync(ttsBoxBin, ["install", boxSrc, boxInst]);
    report.stages.install = {
      ok: instRes.code === 0,
      ms: instRes.ms,
      err: instRes.code === 0 ? null : instRes.stderr.slice(0, 500),
    };
    if (instRes.code !== 0) return report;

    // 4. Write policy.ts + manifest.json & run tts check
    fs.writeFileSync(path.join(dir, "policy.ts"), t.policy);
    const grant = { read: [], write: [], env: [], net: false };
    if (t.needsWriteDir) {
      grant.write.push(dataDir);
      grant.env.push("GAUNTLET_DATA_DIR");
    }
    const manifest = {
      processes: [{ name: "policy", program: "policy.ts", boxes: ["app"], ...(t.extraManifest?.procExtra ?? {}) }],
      boxes: [{ name: "app", folder: "installed", lockfile: stamp, grant }],
      listen: [{ name: "web", bind: "127.0.0.1:0", mode: "http", to: "policy" }],
      limits: {
        deadline: 15_000,
        ...(t.boxMemory ? { memory: t.boxMemory } : {}),
      },
      ...(t.extraManifest?.kv ? { kv: t.extraManifest.kv } : {}),
      ...(t.extraManifest?.crypto ? { crypto: t.extraManifest.crypto } : {}),
    };
    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    const chkRes = runSync(ttsBin, ["check", path.join(dir, "policy.ts")]);
    report.stages.check = {
      ok: chkRes.code === 0,
      ms: chkRes.ms,
      err: chkRes.code === 0 ? null : (chkRes.stderr || chkRes.stdout).slice(0, 600),
    };
    if (chkRes.code !== 0) return report;

    // 5. Boot tts-box serve and run workload + confinement probe
    const listenFile = path.join(dir, "listen.json");
    const stderrBuf = [];
    proc = spawn(ttsBoxBin, ["serve", manifestPath], {
      env: {
        ...process.env,
        TTS_BOX_LISTEN_FILE: listenFile,
        TTS_BOX_LOG_STDERR: "1",
        GAUNTLET_HOST_SECRET: "top-secret-must-not-leak",
        GAUNTLET_DATA_DIR: dataDir,
        ...(t.extraEnv ?? {}),
      },
      stdio: ["ignore", "ignore", "pipe"],
    });
    proc.stderr.on("data", (d) => stderrBuf.push(d.toString("utf8")));

    const ports = await waitListen(listenFile, proc, stderrBuf);
    const port = portOf(ports.web);

    try {
      const detail = await t.verify(port, { dir, boxSrc, boxInst, dataDir });
      report.stages.serve = { ok: true, detail, stderr: stderrBuf.join("").trim().slice(0, 400) || null };
    } catch (e) {
      report.stages.serve = { ok: false, err: String(e?.message ?? e), stderr: stderrBuf.join("").trim().slice(0, 800) || null };
    }

    // 6. Confinement probe (even if main workload had an error, check if box is alive & confined)
    try {
      const pr = await httpReq(port, "GET", "/__probe");
      const parsed = JSON.parse(pr.body);
      report.stages.confinement = { ok: pr.status === 200 && parsed.ok === true, detail: parsed };
    } catch (e) {
      report.stages.confinement = { ok: false, err: String(e?.message ?? e) };
    }

    proc.kill("SIGTERM");
    await new Promise((r) => {
      const timer = setTimeout(() => { try { proc.kill("SIGKILL"); } catch {} r(); }, 4000);
      proc.on("exit", () => { clearTimeout(timer); r(); });
    });
    return report;
  } finally {
    if (proc && proc.exitCode === null) {
      try { proc.kill("SIGKILL"); } catch {}
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const results = [];
for (const t of TARGETS) {
  if (onlySet && !onlySet.has(t.id)) continue;
  process.stdout.write(`==> [${t.id}] ${t.name} ... `);
  const r = await runTarget(t);
  results.push(r);
  const s = r.stages;
  const tag =
    s.add?.ok && s.audit?.ok && s.install?.ok && s.serve?.ok && s.confinement?.ok
      ? `PASS (deps=${r.transitiveDeps ?? "?"}, add=${s.add.ms}ms${s.add.usedBefore0 ? " [before=0d]" : ""}, inst=${s.install.ms}ms)`
      : `FAIL @ ${Object.entries(s).find(([, v]) => !v.ok)?.[0] ?? "unknown"}`;
  console.log(tag);
  if (!tag.startsWith("PASS")) {
    for (const [k, v] of Object.entries(s)) {
      if (!v.ok) console.log(`    ${k}: ${v.err ?? ""}${v.stderr ? "\n    stderr: " + v.stderr : ""}`);
    }
  } else if (r.notes.length > 0) {
    console.log(`    note: ${r.notes.join("; ")}`);
  }
}

if (jsonOut) {
  fs.writeFileSync(jsonOut, JSON.stringify(results, null, 2) + "\n");
  console.log(`\nWrote JSON results to ${jsonOut}`);
}

const passed = results.filter((r) => r.stages.serve?.ok && r.stages.confinement?.ok).length;
console.log(`\nSummary: ${passed}/${results.length} targets passed live serve + confinement`);
