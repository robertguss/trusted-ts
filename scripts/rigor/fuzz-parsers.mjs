#!/usr/bin/env node

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const root = process.cwd();
let ttsBin = path.join(root, "target/release/tts");
let ttsBoxBin = path.join(root, "target/release/tts-box");
let jsonOut = null;
let scale = 1;
let countOverride = null;
let seed = 20261130;
let jobs = Math.min(8, Math.max(1, os.cpus().length));

for (const arg of process.argv.slice(2)) {
  if (arg.startsWith("--tts=")) ttsBin = path.resolve(arg.slice(6));
  else if (arg.startsWith("--tts-box=")) ttsBoxBin = path.resolve(arg.slice(10));
  else if (arg.startsWith("--json=")) jsonOut = path.resolve(arg.slice(7));
  else if (arg.startsWith("--scale=")) scale = Number(arg.slice(8));
  else if (arg.startsWith("--count=")) countOverride = Number(arg.slice(8));
  else if (arg.startsWith("--seed=")) seed = Number(arg.slice(7)) >>> 0;
  else if (arg.startsWith("--jobs=")) jobs = Math.max(1, Math.floor(Number(arg.slice(7))));
  else {
    console.error(`unknown arg: ${arg}`);
    process.exit(2);
  }
}

if (!Number.isFinite(scale) || scale <= 0) {
  console.error(`invalid --scale=${scale}`);
  process.exit(2);
}
if (countOverride !== null && (!Number.isFinite(countOverride) || countOverride < 1)) {
  console.error(`invalid --count=${countOverride}`);
  process.exit(2);
}

const BASE_COUNTS = {
  check: 500,
  run: 1000,
  wire: 1000,
  manifest: 300,
  eval: 300,
  codemode: 300,
  lsp: 250,
  attest: 200,
  framedIpc: 150,
};
const BASE_TOTAL = Object.values(BASE_COUNTS).reduce((a, b) => a + b, 0);
const effectiveScale = countOverride !== null ? countOverride / BASE_TOTAL : scale;

function targetCount(key) {
  return Math.max(1, Math.round(BASE_COUNTS[key] * effectiveScale));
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

function isPanic(res) {
  return (
    res.code === 101 ||
    res.signal === "SIGABRT" ||
    res.signal === "SIGSEGV" ||
    res.signal === "SIGBUS" ||
    (res.stderr ?? "").includes("panicked at")
  );
}

function mutateBytes(seedBuf, rand) {
  const buf = Buffer.from(seedBuf);
  if (buf.length === 0) return Buffer.from([0xff, 0x00, 0x7b]);
  const ops = 1 + Math.floor(rand() * 4);
  let out = buf;
  for (let i = 0; i < ops; i++) {
    const roll = Math.floor(rand() * 6);
    if (roll === 0 && out.length > 0) {
      const idx = Math.floor(rand() * out.length);
      out[idx] = Math.floor(rand() * 256);
    } else if (roll === 1 && out.length > 1) {
      const cut = Math.floor(rand() * out.length);
      out = out.subarray(0, cut);
    } else if (roll === 2) {
      const idx = Math.floor(rand() * (out.length + 1));
      const ins = Buffer.from([[0x00, 0xff, 0xfe, 0x0d, 0x0a, 0x7b, 0x5b, 0x22, 0x5c][Math.floor(rand() * 9)]]);
      out = Buffer.concat([out.subarray(0, idx), ins, out.subarray(idx)]);
    } else if (roll === 3) {
      const rep = Math.floor(rand() * 80) + 10;
      const ch = ["(", "{", "[", '"', "\\", "/", ":"][Math.floor(rand() * 7)];
      out = Buffer.concat([Buffer.from(ch.repeat(rep)), out]);
    } else if (roll === 4) {
      out = Buffer.concat([out, Buffer.from("\r\n".repeat(1 + Math.floor(rand() * 5)))]);
    } else {
      const n = Math.floor(rand() * 200);
      const randBytes = Buffer.alloc(n);
      for (let j = 0; j < n; j++) randBytes[j] = Math.floor(rand() * 256);
      out = randBytes;
    }
  }
  return out;
}

function runBinAsync(bin, args, { inputBuf = null, timeoutMs = 10_000, env = null } = {}) {
  return new Promise((resolve) => {
    const p = spawn(bin, args, {
      env: { ...process.env, RUST_BACKTRACE: "1", ...(env ?? {}) },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stderr = "";
    let stdout = "";
    let done = false;
    const finish = (code, signal) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    };
    const timer = setTimeout(() => {
      try { p.kill("SIGKILL"); } catch {}
      finish(-1, "TIMEOUT");
    }, timeoutMs);
    p.stdin.on("error", () => {});
    p.stdout.on("data", (d) => { stdout += d.toString(); });
    p.stderr.on("data", (d) => { stderr += d.toString(); });
    p.on("close", (code, signal) => finish(code, signal));
    p.on("error", (e) => { stderr += String(e); finish(-1, "ERR"); });
    if (inputBuf !== null) p.stdin.write(inputBuf);
    p.stdin.end();
  });
}

async function waitListen(listenFile, proc, getStderr, timeoutMs = 15_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (proc.exitCode !== null) {
      throw new Error(`serve exited early ${proc.exitCode}: ${getStderr()}`);
    }
    if (fs.existsSync(listenFile)) {
      const txt = fs.readFileSync(listenFile, "utf8").trim();
      if (txt) {
        try { return JSON.parse(txt); } catch {}
      }
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timeout waiting for listenFile: ${getStderr()}`);
}

function portOf(addr) {
  return Number(String(addr).split(":").pop());
}

function sendRawTcp(port, payload, timeoutMs = 150) {
  return new Promise((resolve) => {
    const s = net.createConnection({ host: "127.0.0.1", port });
    const timer = setTimeout(() => { s.destroy(); resolve(); }, timeoutMs);
    s.on("connect", () => {
      s.write(payload);
      s.end();
    });
    s.on("data", () => {});
    s.on("close", () => { clearTimeout(timer); resolve(); });
    s.on("error", () => { clearTimeout(timer); resolve(); });
  });
}

function httpRequest(port, method, urlPath, { headers = {}, body = null, timeoutMs = 5_000 } = {}) {
  return new Promise((resolve, reject) => {
    const hdrs = { ...headers };
    if (body !== null && hdrs["content-length"] === undefined) {
      hdrs["content-length"] = String(Buffer.isBuffer(body) ? body.length : Buffer.byteLength(body));
    }
    const req = http.request(
      { host: "127.0.0.1", port, method, path: urlPath, headers: hdrs, agent: false, timeout: timeoutMs },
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

async function stopProc(proc) {
  if (proc.exitCode === null && proc.signalCode === null) {
    const done = new Promise((r) => proc.once("exit", r));
    proc.kill("SIGTERM");
    await done;
  }
}

async function fuzzTtsCheck(dir, rand, panics) {
  const seeds = [
    Buffer.from(`export const start = 0; export function handle(s: number, m: number) { return [s + m, s]; }\n`),
    Buffer.from(`interface Caps { timer(ms: number): Promise<{ ok: true }>; } export const start = 0; export async function handle(s: number, m: { from: "caller"; msg: string }, c: Caps) { await c.timer(1); return [s, { reply: m.msg }]; }\n`),
    Buffer.from(`type S = string & { readonly __label?: "secret" }; export const start = 0; export function handle(s: number, m: S) { switch(s){ case 0: return [s, m]; } }\n`),
    Buffer.from(`export const start = 0; export function handle(s: number, m: number) { try { throw m; } catch (e) { return [s, e]; } finally { s++; } }\n`),
  ];
  const n = targetCount("check");
  let cursor = 0;
  await Promise.all(
    Array.from({ length: jobs }, async () => {
      while (true) {
        const i = cursor++;
        if (i >= n) break;
        const mutated = mutateBytes(seeds[i % seeds.length], rand);
        const f = path.join(dir, `chk-${i}.ts`);
        fs.writeFileSync(f, mutated);
        const r = await runBinAsync(ttsBin, ["check", f]);
        if (isPanic(r)) {
          panics.push({ target: "tts check", case: i, code: r.code, signal: r.signal, stderr: r.stderr.slice(0, 400) });
        }
      }
    }),
  );
  return n;
}

async function fuzzTtsRunProtocol(dir, rand, panics) {
  const actor = path.join(dir, "proto.ts");
  fs.writeFileSync(
    actor,
    `export const start = 0; export function handle(s: number, m: { a?: number; b?: string }): [number, number] { return [s + (m.a ?? 1), s]; }\n`,
  );
  const seedLines = [
    Buffer.from(`{"id":1,"op":"spawn","kind":"proto","name":"p"}`),
    Buffer.from(`{"id":2,"op":"send","to":"p","msg":{"a":1,"b":"hi"}}`),
    Buffer.from(`{"id":3,"op":"stats","name":"p"}`),
    Buffer.from(`{"id":4,"op":"snapshot","name":"p"}`),
    Buffer.from(`{"id":5,"op":"stop","name":"p"}`),
  ];
  const n = targetCount("run");
  const lines = [Buffer.from(`{"id":1,"op":"spawn","kind":"proto","name":"p"}\n`)];
  for (let i = 0; i < n; i++) {
    let m;
    if (i % 50 === 0) {
      const d = 70 + Math.floor(rand() * 40);
      m = Buffer.from(`{"id":${i + 10},"op":"send","to":"p","msg":${"[".repeat(d)}1${"]".repeat(d)}}`);
    } else if (i % 75 === 0) {
      m = Buffer.from(`{"id":${i + 10},"op":"send","to":"p","msg":{"b":"${"A".repeat(70000)}"}}`);
    } else {
      m = mutateBytes(seedLines[i % seedLines.length], rand);
      for (let k = 0; k < m.length; k++) if (m[k] === 0x0a) m[k] = 0x20;
    }
    lines.push(m, Buffer.from("\n"));
  }
  const r = await runBinAsync(ttsBin, ["run", actor], { inputBuf: Buffer.concat(lines), timeoutMs: 20_000 });
  if (isPanic(r)) {
    panics.push({ target: "tts run protocol", code: r.code, signal: r.signal, stderr: r.stderr.slice(0, 400) });
  }
  return n;
}

async function fuzzHttpAndMcpWire(dir, rand, panics) {
  const actor = path.join(dir, "wire.ts");
  fs.writeFileSync(
    actor,
    `
interface ListenIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
interface CallerIn { readonly from: "caller"; readonly msg: { readonly x: number }; }
export const start = 0;
export function handle(s: number, m: ListenIn | CallerIn): [number, { readonly reply: { readonly status: number; readonly body: string } } | { readonly reply: number }] {
  if (m.from === "caller") return [s + 1, { reply: m.msg.x + 1 }];
  return [s + 1, { reply: { status: 200, body: "OK" } }];
}
`,
  );
  const manifest = path.join(dir, "wire-manifest.json");
  fs.writeFileSync(
    manifest,
    JSON.stringify({
      processes: [{ name: "wire", program: "wire.ts" }],
      boxes: [],
      listen: [
        { name: "http", bind: "127.0.0.1:0", mode: "http", to: "wire", maxBodyBytes: 16384 },
        { name: "mcp", bind: "127.0.0.1:0", mode: "mcp", path: "/mcp", maxBodyBytes: 16384 },
      ],
    }),
  );
  const listenFile = path.join(dir, "wire-listen.json");
  let stderr = "";
  const proc = spawn(ttsBoxBin, ["serve", manifest], {
    env: { ...process.env, RUST_BACKTRACE: "1", TTS_BOX_LISTEN_FILE: listenFile },
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stderr.on("data", (d) => { stderr += d.toString(); });
  proc.stdout.on("data", (d) => { stderr += d.toString(); });

  try {
    const ports = await waitListen(listenFile, proc, () => stderr);
    const httpPort = portOf(ports.http);
    const mcpPort = portOf(ports.mcp);

    const httpSeeds = [
      Buffer.from("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
      Buffer.from("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"),
      Buffer.from("POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
      Buffer.from('POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 43\r\nConnection: close\r\n\r\n{"jsonrpc":"2.0","id":1,"method":"ping"}   '),
    ];

    const n = targetCount("wire");
    const conc = Math.max(4, Math.min(16, jobs * 2));
    let cursor = 0;
    await Promise.all(
      Array.from({ length: conc }, async () => {
        while (true) {
          const i = cursor++;
          if (i >= n) break;
          const targetPort = i % 2 === 0 ? httpPort : mcpPort;
          const payload = mutateBytes(httpSeeds[i % httpSeeds.length], rand);
          await sendRawTcp(targetPort, payload);
        }
      }),
    );

    if (proc.exitCode !== null || stderr.includes("panicked at")) {
      panics.push({ target: "tts-box serve wire", code: proc.exitCode, stderr: stderr.slice(0, 500) });
    } else {
      const ok = await httpRequest(httpPort, "GET", "/healthy");
      if (ok.status !== 200 || ok.body !== "OK") {
        panics.push({ target: "tts-box serve post-fuzz liveness", detail: `expected 200 OK, got ${ok.status} ${ok.body}` });
      }
    }
    return n;
  } finally {
    await stopProc(proc);
  }
}

async function fuzzManifestParser(dir, rand, panics) {
  const actor = path.join(dir, "m.ts");
  fs.writeFileSync(actor, `export const start = 0; export function handle(s: number, m: number): [number, number] { return [s + m, s]; }\n`);
  const seedManifests = [
    Buffer.from(JSON.stringify({ processes: [{ name: "a", program: "m.ts" }], boxes: [], listen: [{ name: "h", bind: "127.0.0.1:0", mode: "http", to: "a" }] })),
    Buffer.from(JSON.stringify({ processes: [{ name: "a", program: "m.ts", http: ["ext"] }], boxes: [], http: [{ name: "ext", origin: "https://example.com", retry: { maxAttempts: 3, initialBackoffMs: 10, maxBackoffMs: 100, retryStatuses: [503] } }] })),
    Buffer.from(JSON.stringify({ processes: [], boxes: [], listen: [{ name: "cm", bind: "127.0.0.1:0", mode: "codemode", path: "/codemode" }], codemode: { replyLabels: [] } })),
  ];
  const n = targetCount("manifest");
  let cursor = 0;
  await Promise.all(
    Array.from({ length: jobs }, async () => {
      while (true) {
        const i = cursor++;
        if (i >= n) break;
        const mutated = mutateBytes(seedManifests[i % seedManifests.length], rand);
        const f = path.join(dir, `man-${i}.json`);
        fs.writeFileSync(f, mutated);
        const r = await runBinAsync(ttsBoxBin, ["doctor", "--json", f]);
        if (isPanic(r)) {
          panics.push({ target: "tts-box doctor manifest", case: i, code: r.code, signal: r.signal, stderr: r.stderr.slice(0, 400) });
        }
      }
    }),
  );
  return n;
}

async function fuzzTtsEval(dir, rand, panics) {
  const codeSeeds = [
    Buffer.from(`export function main(input: { x: number }): number { return input.x + 1; }\n`),
    Buffer.from(`export function main(input: unknown): unknown { const a = [input]; return { a, n: a.length }; }\n`),
    Buffer.from(`export function main(input: { s: string }): string { return input.s.slice(0, 8); }\n`),
    Buffer.from(`export function main(): number { let x = 0; while (x < 50) { x += 1; } return x; }\n`),
  ];
  const inputSeeds = [
    Buffer.from(`{"x":1}`),
    Buffer.from(`{"__proto__":{"polluted":1},"__tts_map":[[1,2]],"__tts_set":["a"]}`),
    Buffer.from(`{"s":"hello\\u0000world"}`),
    Buffer.from(`[1,2,3,true,null,"z"]`),
  ];
  const n = targetCount("eval");
  let cursor = 0;
  await Promise.all(
    Array.from({ length: jobs }, async () => {
      while (true) {
        const i = cursor++;
        if (i >= n) break;
        const mode = i % 3;
        let args;
        let stdinBuf = null;
        if (mode === 0) {
          const mutatedCode = mutateBytes(codeSeeds[i % codeSeeds.length], rand);
          const f = path.join(dir, `eval-${i}.ts`);
          fs.writeFileSync(f, mutatedCode);
          args = ["eval", "--fuel=5000", "--input={\"x\":1}", f];
        } else if (mode === 1) {
          let badInput;
          if (i % 9 === 1) {
            const d = 80 + Math.floor(rand() * 40);
            badInput = `${"[".repeat(d)}1${"]".repeat(d)}`;
          } else {
            badInput = mutateBytes(inputSeeds[i % inputSeeds.length], rand).toString("utf8").replace(/\0/g, "");
          }
          args = ["eval", "--fuel=5000", `--input=${badInput}`, "-"];
          stdinBuf = codeSeeds[i % codeSeeds.length];
        } else {
          args = ["eval", "--fuel=5000", "-"];
          stdinBuf = mutateBytes(codeSeeds[i % codeSeeds.length], rand);
        }
        const r = await runBinAsync(ttsBin, args, { inputBuf: stdinBuf, timeoutMs: 10_000 });
        if (isPanic(r)) {
          panics.push({ target: "tts eval", case: i, code: r.code, signal: r.signal, stderr: r.stderr.slice(0, 400) });
        }
      }
    }),
  );
  return n;
}

async function fuzzCodeMode(dir, rand, panics) {
  const cmDir = path.join(dir, "cm");
  fs.mkdirSync(cmDir, { recursive: true });
  const prelude = path.join(cmDir, "prelude.ts");
  fs.writeFileSync(
    prelude,
    `export type Secret = string & { readonly __label?: "secret" };\nexport type Input = { x: number; token?: Secret };\n`,
  );
  const manifest = path.join(cmDir, "manifest.json");
  fs.writeFileSync(
    manifest,
    JSON.stringify({
      processes: [],
      boxes: [],
      kv: [{ name: "store", maxKeys: 32, maxValueBytes: 1024, maxTotalBytes: 16384, allowLabels: [] }],
      listen: [{ name: "cm", bind: "127.0.0.1:0", mode: "codemode", path: "/codemode", maxBodyBytes: 32768 }],
      codemode: { kv: ["store"], prelude: "prelude.ts", replyLabels: [], fuel: 10000, cap: 524288 },
    }),
  );

  const n = targetCount("codemode");
  const nHttp = Math.max(1, Math.ceil(n / 2));
  const nStdio = Math.max(1, n - nHttp);

  const codeSeeds = [
    Buffer.from(`export function main(input: { x: number }): number { return input.x + 1; }\n`),
    Buffer.from(`export function main(input: Input): string { return input.token ?? "none"; }\n`),
    Buffer.from(`export async function main(_input: null, caps: Caps): Promise<string> { await caps.kv({ store: "store", op: "put", key: "k", value: "v" }); throw "boom"; }\n`),
  ];

  const listenFile = path.join(cmDir, "listen.json");
  let stderr = "";
  const proc = spawn(ttsBoxBin, ["serve", manifest], {
    env: { ...process.env, RUST_BACKTRACE: "1", TTS_BOX_LISTEN_FILE: listenFile },
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stderr.on("data", (d) => { stderr += d.toString(); });
  proc.stdout.on("data", (d) => { stderr += d.toString(); });

  try {
    const ports = await waitListen(listenFile, proc, () => stderr);
    const cmPort = portOf(ports.cm);
    const conc = Math.max(2, Math.min(8, jobs));
    let cursor = 0;
    await Promise.all(
      Array.from({ length: conc }, async () => {
        while (true) {
          const i = cursor++;
          if (i >= nHttp) break;
          if (i % 4 === 0) {
            const rawReq = Buffer.from(
              `POST /codemode HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{"code":"x","input":123}`,
            );
            await sendRawTcp(cmPort, mutateBytes(rawReq, rand));
          } else {
            let body;
            if (i % 4 === 1) {
              body = mutateBytes(Buffer.from(`{"code":"export function main(): number { return 1; }","input":null}`), rand);
            } else {
              const badCode = mutateBytes(codeSeeds[i % codeSeeds.length], rand).toString("utf8");
              body = Buffer.from(JSON.stringify({ code: badCode, input: i % 2 === 0 ? { x: i } : null }));
            }
            try {
              await httpRequest(cmPort, "POST", "/codemode", {
                headers: { "content-type": "application/json" },
                body,
              });
            } catch {}
          }
        }
      }),
    );

    if (proc.exitCode !== null || stderr.includes("panicked at")) {
      panics.push({ target: "tts-box serve /codemode", code: proc.exitCode, stderr: stderr.slice(0, 500) });
    } else {
      const liveBody = JSON.stringify({
        code: `export function main(input: { x: number }): number { return input.x + 1; }\n`,
        input: { x: 41 },
      });
      const live = await httpRequest(cmPort, "POST", "/codemode", {
        headers: { "content-type": "application/json" },
        body: liveBody,
      });
      let parsed = null;
      try { parsed = JSON.parse(live.body); } catch {}
      if (live.status !== 200 || !parsed || parsed.ok !== true || parsed.result !== 42) {
        panics.push({
          target: "tts-box serve /codemode liveness",
          detail: `expected 200 ok:true result:42, got ${live.status} ${live.body.slice(0, 200)}`,
        });
      }
    }
  } finally {
    await stopProc(proc);
  }

  const stdioLines = [];
  for (let i = 0; i < nStdio; i++) {
    let line;
    if (i % 15 === 0) {
      const d = 70 + Math.floor(rand() * 35);
      line = Buffer.from(`{"id":${i + 1},"code":"export function main(): number { return 1; }","input":${"[".repeat(d)}1${"]".repeat(d)}}`);
    } else if (i % 3 === 0) {
      const badCode = mutateBytes(codeSeeds[i % codeSeeds.length], rand).toString("utf8");
      line = Buffer.from(JSON.stringify({ id: i + 1, code: badCode, input: null }));
    } else {
      line = mutateBytes(Buffer.from(`{"id":${i + 1},"code":"export function main(): number { return 1; }","input":null}`), rand);
      for (let k = 0; k < line.length; k++) if (line[k] === 0x0a) line[k] = 0x20;
    }
    stdioLines.push(line, Buffer.from("\n"));
  }
  const stdioRes = await runBinAsync(ttsBoxBin, ["codemode", manifest], {
    inputBuf: Buffer.concat(stdioLines),
    timeoutMs: 20_000,
  });
  if (isPanic(stdioRes)) {
    panics.push({ target: "tts-box codemode stdio", code: stdioRes.code, signal: stdioRes.signal, stderr: stdioRes.stderr.slice(0, 400) });
  }
  return nHttp + nStdio;
}

function lspFrame(rawStr) {
  const body = Buffer.from(rawStr, "utf8");
  return Buffer.concat([Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "utf8"), body]);
}

async function fuzzTtsLsp(dir, rand, panics) {
  const n = targetCount("lsp");
  const nFraming = Math.max(8, Math.ceil(n * 0.6));
  const nRpc = Math.max(1, n - nFraming);
  const sampleActor = path.join(dir, "lsp-sample.ts");
  fs.writeFileSync(sampleActor, `export const start = 0; export function handle(s: number, m: number): [number, number] { return [s + m, s]; }\n`);
  const sampleUri = `file://${sampleActor}`;

  const deterministicFrames = [
    Buffer.from("Content-Length: abc\r\n\r\n{}"),
    Buffer.from("Content-Length: -5\r\n\r\n{}"),
    Buffer.from("Content-Length: 999999999\r\n\r\n{}"),
    Buffer.from("Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}"),
    Buffer.from(`X-Oversized: ${"A".repeat(9000)}\r\nContent-Length: 2\r\n\r\n{}`),
    Buffer.from(`${"X-Header: 1\r\n".repeat(70)}Content-Length: 2\r\n\r\n{}`),
    Buffer.concat([Buffer.from("Content-Length: 4\r\n\r\n"), Buffer.from([0xff, 0xfe, 0x80, 0x81])]),
    Buffer.from(`Content-Length: 100\r\n\r\n{"jsonrpc":"2.0"`),
    Buffer.concat([Buffer.from("X-Bad-Utf8: "), Buffer.from([0xff, 0xfe]), Buffer.from("\r\n\r\n")]),
    Buffer.from("X-Missing-Len: 1\r\n\r\n{}"),
  ];

  const framingPayloads = [];
  for (let i = 0; i < nFraming; i++) {
    if (i < deterministicFrames.length) {
      framingPayloads.push(deterministicFrames[i]);
    } else {
      const seedFrame = lspFrame(JSON.stringify({ jsonrpc: "2.0", id: i, method: "initialize", params: { capabilities: {} } }));
      framingPayloads.push(mutateBytes(seedFrame, rand));
    }
  }

  let cursor = 0;
  await Promise.all(
    Array.from({ length: jobs }, async () => {
      while (true) {
        const i = cursor++;
        if (i >= framingPayloads.length) break;
        const r = await runBinAsync(ttsBin, ["lsp"], { inputBuf: framingPayloads[i], timeoutMs: 8_000 });
        if (isPanic(r)) {
          panics.push({ target: "tts lsp framing", case: i, code: r.code, signal: r.signal, stderr: r.stderr.slice(0, 400) });
        }
      }
    }),
  );

  const rpcSeeds = [
    JSON.stringify({ jsonrpc: "2.0", id: 10, method: "textDocument/hover", params: { textDocument: { uri: sampleUri }, position: { line: 0, character: 5 } } }),
    JSON.stringify({ jsonrpc: "2.0", id: 11, method: "textDocument/codeAction", params: { textDocument: { uri: sampleUri }, range: { start: { line: 0, character: 0 }, end: { line: 0, character: 10 } }, context: { diagnostics: [] } } }),
    JSON.stringify({ jsonrpc: "2.0", method: "textDocument/didChange", params: { textDocument: { uri: sampleUri, version: 2 }, contentChanges: [{ text: "export const start = 0;\n" }] } }),
    JSON.stringify({ jsonrpc: "2.0", id: 12, method: "unknown/method", params: null }),
  ];

  const rpcChunks = [
    lspFrame(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { capabilities: {} } })),
    lspFrame(JSON.stringify({ jsonrpc: "2.0", method: "initialized", params: {} })),
    lspFrame(JSON.stringify({ jsonrpc: "2.0", method: "textDocument/didOpen", params: { textDocument: { uri: sampleUri, languageId: "typescript", version: 1, text: "export const start = 0;\n" } } })),
  ];
  for (let i = 0; i < nRpc; i++) {
    let payloadStr;
    if (i % 5 === 0) {
      payloadStr = mutateBytes(Buffer.from(rpcSeeds[i % rpcSeeds.length]), rand).toString("utf8");
    } else if (i % 5 === 1) {
      const badText = mutateBytes(Buffer.from(`export const start = 0; export function handle(s: number, m: number) { return [s, m]; }`), rand).toString("utf8");
      payloadStr = JSON.stringify({
        jsonrpc: "2.0",
        method: "textDocument/didChange",
        params: { textDocument: { uri: sampleUri, version: i + 3 }, contentChanges: [{ text: badText }] },
      });
    } else if (i % 5 === 2) {
      payloadStr = JSON.stringify({
        jsonrpc: "2.0",
        id: 100 + i,
        method: "textDocument/hover",
        params: { textDocument: { uri: i % 2 === 0 ? "file://relative/bad%ff.ts" : sampleUri }, position: { line: 999999, character: 999999 } },
      });
    } else if (i % 5 === 3) {
      const d = 60 + Math.floor(rand() * 30);
      payloadStr = `{"jsonrpc":"2.0","id":${200 + i},"method":"custom","params":${"[".repeat(d)}1${"]".repeat(d)}}`;
    } else {
      payloadStr = JSON.stringify({
        jsonrpc: "2.0",
        id: 300 + i,
        method: "textDocument/codeAction",
        params: { textDocument: { uri: sampleUri }, range: { start: { line: -1, character: 0 }, end: { line: 0, character: 0 } }, context: { diagnostics: [] } },
      });
    }
    rpcChunks.push(lspFrame(payloadStr));
  }
  rpcChunks.push(
    lspFrame(JSON.stringify({ jsonrpc: "2.0", id: 999999, method: "shutdown", params: null })),
    lspFrame(JSON.stringify({ jsonrpc: "2.0", method: "exit" })),
  );

  const rpcRes = await runBinAsync(ttsBin, ["lsp"], { inputBuf: Buffer.concat(rpcChunks), timeoutMs: 20_000 });
  if (isPanic(rpcRes)) {
    panics.push({ target: "tts lsp jsonrpc", code: rpcRes.code, signal: rpcRes.signal, stderr: rpcRes.stderr.slice(0, 400) });
  }
  return framingPayloads.length + nRpc;
}

async function fuzzAttestVerifier(dir, rand, panics) {
  const attDir = path.join(dir, "att");
  fs.mkdirSync(attDir, { recursive: true });
  const keygen = spawnSync(ttsBoxBin, ["attest", "--keygen"], { encoding: "utf8", timeout: 10_000 });
  if (keygen.status !== 0) {
    throw new Error(`attest --keygen failed: ${keygen.stderr}`);
  }
  const keys = JSON.parse(keygen.stdout.trim());

  const actorPath = path.join(attDir, "actor.ts");
  fs.writeFileSync(
    actorPath,
    `export const start: { n: number } = { n: 0 };
export function invariant(s: { n: number }): boolean { return s.n >= 0; }
export function handle(s: { n: number }, input: { from: "caller"; msg: { add: number } }): [{ n: number }, { reply: number }] {
  const d = input.msg.add >= 0 ? input.msg.add : 0;
  const next = s.n + d;
  return [{ n: next }, { reply: next }];
}
`,
  );
  const manifestPath = path.join(attDir, "manifest.json");
  fs.writeFileSync(manifestPath, JSON.stringify({ processes: [{ name: "actor", program: "actor.ts" }], boxes: [] }));

  const validAttPath = path.join(attDir, "valid.att.json");
  const gen = spawnSync(ttsBoxBin, ["attest", "--offline", manifestPath, `--out=${validAttPath}`], {
    encoding: "utf8",
    timeout: 20_000,
    env: { ...process.env, TTS_ATTEST_SIGNING_KEY: keys.signingKey },
  });
  if (gen.status !== 0) {
    throw new Error(`attest generate failed: ${gen.stderr || gen.stdout}`);
  }
  const validBuf = fs.readFileSync(validAttPath);
  const validObj = JSON.parse(validBuf.toString("utf8"));

  const okBaseline = await runBinAsync(ttsBoxBin, ["host", `--require-attest=${validAttPath}`, manifestPath], {
    inputBuf: Buffer.alloc(0),
    env: { TTS_ATTEST_PUBKEY: keys.publicKey },
  });
  if (okBaseline.code !== 0 || isPanic(okBaseline)) {
    panics.push({
      target: "proof.att.json baseline",
      code: okBaseline.code,
      signal: okBaseline.signal,
      stderr: okBaseline.stderr.slice(0, 400),
    });
  }

  const n = targetCount("attest");
  let cursor = 0;
  await Promise.all(
    Array.from({ length: jobs }, async () => {
      while (true) {
        const i = cursor++;
        if (i >= n) break;
        let mutated;
        if (i % 5 === 0) {
          const clone = structuredClone(validObj);
          const sigBytes = Buffer.from(clone.signature, "base64");
          sigBytes[i % sigBytes.length] ^= 1 << (i % 8);
          clone.signature = sigBytes.toString("base64");
          mutated = Buffer.from(JSON.stringify(clone));
        } else if (i % 5 === 1) {
          const clone = structuredClone(validObj);
          clone.extraKey = "tampered";
          mutated = Buffer.from(JSON.stringify(clone));
        } else if (i % 5 === 2) {
          const clone = structuredClone(validObj);
          clone.verdict = "FALSIFIED";
          mutated = Buffer.from(JSON.stringify(clone));
        } else if (i % 5 === 3) {
          const clone = structuredClone(validObj);
          clone.manifest.sha256 = "0".repeat(64);
          mutated = Buffer.from(JSON.stringify(clone));
        } else {
          mutated = mutateBytes(validBuf, rand);
          if (mutated.equals(validBuf)) {
            mutated = Buffer.concat([mutated, Buffer.from(" ")]);
            mutated[0] ^= 0x01;
          }
        }
        const f = path.join(attDir, `att-${i}.json`);
        fs.writeFileSync(f, mutated);
        const r = await runBinAsync(ttsBoxBin, ["host", `--require-attest=${f}`, manifestPath], {
          inputBuf: Buffer.alloc(0),
          env: { TTS_ATTEST_PUBKEY: keys.publicKey },
        });
        if (isPanic(r)) {
          panics.push({ target: "proof.att.json verifier", case: i, code: r.code, signal: r.signal, stderr: r.stderr.slice(0, 400) });
        } else if (r.code === 0) {
          panics.push({ target: "proof.att.json verifier accepted mutation", case: i, detail: mutated.subarray(0, 120).toString("utf8") });
        }
      }
    }),
  );
  return n;
}

function buildFuzzFrameBuffer(kind, id, payloadBuf, { magic = "TTSF", version = 1, reserved = 0, declaredLen = null } = {}) {
  const hdr = Buffer.alloc(20);
  hdr.write(magic, 0, 4, "ascii");
  hdr[4] = version & 0xff;
  hdr[5] = kind & 0xff;
  hdr.writeUInt16BE(reserved & 0xffff, 6);
  hdr.writeBigUInt64BE(BigInt(id), 8);
  hdr.writeUInt32BE((declaredLen ?? payloadBuf.length) >>> 0, 16);
  return Buffer.concat([hdr, payloadBuf]);
}

async function fuzzFramedBoxIpc(dir, rand, panics) {
  const ipcDir = path.join(dir, "ipc");
  const pkgDir = path.join(ipcDir, "pkg");
  const srcDir = path.join(ipcDir, "src");
  const instDir = path.join(ipcDir, "inst");
  fs.mkdirSync(pkgDir, { recursive: true });
  fs.mkdirSync(srcDir, { recursive: true });

  fs.writeFileSync(
    path.join(pkgDir, "package.json"),
    JSON.stringify({ name: "fuzz-ipc-pkg", version: "0.1.0", type: "module", main: "index.mjs" }),
  );
  fs.writeFileSync(path.join(pkgDir, "index.mjs"), `export const ok = true;\n`);

  const pack = spawnSync("npm", ["pack", pkgDir, "--silent", "--no-audit", "--no-fund"], { cwd: srcDir, encoding: "utf8" });
  if (pack.status !== 0) throw new Error(`npm pack failed: ${pack.stderr}`);
  const tgz = fs.readdirSync(srcDir).find((f) => f.endsWith(".tgz"));
  fs.writeFileSync(
    path.join(srcDir, "package.json"),
    JSON.stringify({ name: "fuzz-ipc-box", private: true, dependencies: { "fuzz-ipc-pkg": `file:${tgz}` } }),
  );
  const lock = spawnSync("npm", ["install", "--package-lock-only", "--ignore-scripts", "--silent", "--no-audit", "--no-fund"], {
    cwd: srcDir,
    encoding: "utf8",
  });
  if (lock.status !== 0) throw new Error(`npm lock failed: ${lock.stderr}`);

  fs.writeFileSync(
    path.join(srcDir, "adapter.mjs"),
    `import fs from "node:fs";
export function ping() { return "pong"; }
export function oversize() { return "x".repeat(8192); }
export function emitRaw(hex) {
  fs.writeSync(1, Buffer.from(hex, "hex"));
  return "sent";
}
`,
  );
  const ins = spawnSync(ttsBoxBin, ["install", srcDir, instDir], { encoding: "utf8" });
  if (ins.status !== 0) throw new Error(`tts-box install failed: ${ins.stderr}`);
  const stamp = fs.readFileSync(`${instDir}.stamp`, "utf8").trim();

  fs.writeFileSync(
    path.join(ipcDir, "fuzzer.ts"),
    `interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
type BoxAns = { readonly ok: string } | { readonly error: string };
interface Caps { ask(box: "fuzzbox", fn: string, args: string[]): Promise<BoxAns>; }
export const start = 0;
export async function handle(s: number, m: HttpIn, caps: Caps): Promise<[number, { readonly reply: { readonly status: number; readonly body: string } }]> {
  if (m.path === "/ping") {
    const r = await caps.ask("fuzzbox", "ping", []);
    if ("error" in r) return [s + 1, { reply: { status: 502, body: r.error } }];
    return [s + 1, { reply: { status: 200, body: r.ok } }];
  }
  if (m.path === "/oversize") {
    const r = await caps.ask("fuzzbox", "oversize", []);
    if ("error" in r) return [s + 1, { reply: { status: 502, body: r.error } }];
    return [s + 1, { reply: { status: 200, body: r.ok } }];
  }
  const r = await caps.ask("fuzzbox", "emitRaw", [m.body]);
  if ("error" in r) return [s + 1, { reply: { status: 502, body: r.error } }];
  return [s + 1, { reply: { status: 200, body: r.ok } }];
}
`,
  );
  fs.writeFileSync(
    path.join(ipcDir, "healthy.ts"),
    `interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
export const start = 0;
export function handle(s: number, _m: HttpIn): [number, { readonly reply: { readonly status: number; readonly body: string } }] {
  return [s + 1, { reply: { status: 200, body: "HEALTHY" } }];
}
`,
  );
  const manifest = path.join(ipcDir, "manifest.json");
  fs.writeFileSync(
    manifest,
    JSON.stringify({
      processes: [
        { name: "fuzzer", program: "fuzzer.ts", boxes: ["fuzzbox"] },
        { name: "healthy", program: "healthy.ts" },
      ],
      boxes: [
        {
          name: "fuzzbox",
          folder: instDir,
          lockfile: stamp,
          grant: { read: [], write: [], env: [], net: false },
          restart: { initialMs: 10, maxMs: 25, maxRestarts: 1000, windowMs: 600_000 },
        },
      ],
      listen: [
        { name: "fuzz", bind: "127.0.0.1:0", mode: "http", to: "fuzzer" },
        { name: "healthy", bind: "127.0.0.1:0", mode: "http", to: "healthy" },
      ],
      limits: { deadline: 2_000, maxLine: 4096, waiting: 64 },
    }),
  );

  const n = targetCount("framedIpc");
  const deterministicFrames = [
    buildFuzzFrameBuffer(4, 1n, Buffer.from(`{"reply":"ok"}`), { magic: "BAD!" }),
    buildFuzzFrameBuffer(4, 1n, Buffer.from(`{"reply":"ok"}`), { version: 99 }),
    buildFuzzFrameBuffer(4, 1n, Buffer.from(`{"reply":"ok"}`), { reserved: 7 }),
    buildFuzzFrameBuffer(4, 1n, Buffer.from(`{"reply":"ok"}`), { declaredLen: 4097 }),
    buildFuzzFrameBuffer(4, 1n, Buffer.alloc(0), { declaredLen: 0xffffffff }),
    buildFuzzFrameBuffer(255, 1n, Buffer.from(`{}`)),
    buildFuzzFrameBuffer(4, 0xdeadbeefn, Buffer.from(`{"reply":"ghost"}`)),
    buildFuzzFrameBuffer(4, 1n, Buffer.from([0xff, 0xfe, 0x80, 0x81])),
    buildFuzzFrameBuffer(4, 1n, Buffer.from(`{not valid json`)),
    Buffer.from("TTSF\x01\x04\x00\x00\x00\x00"),
  ];

  const epochSize = 800;
  let detIdx = 0;
  let epoch = 0;
  for (let start = 0; start < n; start += epochSize) {
    const end = Math.min(n, start + epochSize);
    const listenFile = path.join(ipcDir, `listen-${epoch++}.json`);
    let stderr = "";
    const proc = spawn(ttsBoxBin, ["serve", manifest], {
      env: { ...process.env, RUST_BACKTRACE: "1", TTS_BOX_LISTEN_FILE: listenFile },
      stdio: ["ignore", "pipe", "pipe"],
    });
    proc.stderr.on("data", (d) => { stderr += d.toString(); });
    proc.stdout.on("data", (d) => { stderr += d.toString(); });

    let aborted = false;
    try {
      const ports = await waitListen(listenFile, proc, () => stderr);
      const fuzzPort = portOf(ports.fuzz);
      const healthyPort = portOf(ports.healthy);

      const waitBoxAlive = async () => {
        for (let attempt = 0; attempt < 40; attempt++) {
          if (proc.exitCode !== null) return false;
          try {
            const p = await httpRequest(fuzzPort, "GET", "/ping");
            if (p.status === 200 && p.body === "pong") return true;
          } catch {}
          await new Promise((r) => setTimeout(r, 25));
        }
        return false;
      };

      for (let i = start; i < end; i++) {
        if (proc.exitCode !== null || stderr.includes("panicked at")) {
          panics.push({ target: "framed box IPC host", case: i, code: proc.exitCode, stderr: stderr.slice(0, 500) });
          aborted = true;
          break;
        }
        if (i % 5 === 0) {
          await waitBoxAlive();
          const over = await httpRequest(fuzzPort, "GET", "/oversize");
          if (over.status !== 502 || over.body !== "too_large") {
            panics.push({ target: "framed box IPC oversize isolation", case: i, detail: `got ${over.status} ${over.body}` });
          }
        } else {
          await waitBoxAlive();
          const frameBuf =
            detIdx < deterministicFrames.length
              ? deterministicFrames[detIdx++]
              : mutateBytes(buildFuzzFrameBuffer(4, BigInt(i + 1), Buffer.from(`{"reply":"fuzz"}`)), rand);
          try {
            await httpRequest(fuzzPort, "POST", "/emit", { body: frameBuf.toString("hex") });
          } catch {}
        }
        const health = await httpRequest(healthyPort, "GET", "/check");
        if (health.status !== 200 || health.body !== "HEALTHY") {
          panics.push({ target: "framed box IPC healthy isolation", case: i, detail: `got ${health.status} ${health.body}` });
        }
      }
    } finally {
      await stopProc(proc);
    }
    if (aborted) break;
  }
  return n;
}

async function main() {
  const t0 = performance.now();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-fp-"));
  const rand = makeRng(seed);
  const panics = [];
  try {
    const counts = {};
    counts.check = await fuzzTtsCheck(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts check: ${counts.check} mutated TS files -> panics=${panics.length}\n`);
    counts.run = await fuzzTtsRunProtocol(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts run protocol: ${counts.run} hostile lines -> panics=${panics.length}\n`);
    counts.wire = await fuzzHttpAndMcpWire(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts-box serve HTTP+MCP wire: ${counts.wire} mutated TCP payloads -> panics=${panics.length}\n`);
    counts.manifest = await fuzzManifestParser(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts-box doctor manifest: ${counts.manifest} mutated manifests -> panics=${panics.length}\n`);
    counts.eval = await fuzzTtsEval(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts eval: ${counts.eval} hostile expressions/inputs -> panics=${panics.length}\n`);
    counts.codemode = await fuzzCodeMode(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts-box codemode HTTP+stdio: ${counts.codemode} hostile payloads -> panics=${panics.length}\n`);
    counts.lsp = await fuzzTtsLsp(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts lsp: ${counts.lsp} hostile frames/JSON-RPC -> panics=${panics.length}\n`);
    counts.attest = await fuzzAttestVerifier(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] proof.att.json verifier: ${counts.attest} mutated attestations -> panics=${panics.length}\n`);
    counts.framedIpc = await fuzzFramedBoxIpc(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] framed box IPC: ${counts.framedIpc} hostile frames -> panics=${panics.length}\n`);

    const totalInputs = Object.values(counts).reduce((a, b) => a + b, 0);
    const elapsedMs = Math.round(performance.now() - t0);
    const summary = {
      fuzzer: "fuzz-parsers",
      seed,
      scale: effectiveScale,
      jobs,
      elapsedMs,
      totalInputs,
      counts,
      panics,
    };
    if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(summary, null, 2));
    process.stdout.write(
      `fuzz-parsers done in ${(elapsedMs / 1000).toFixed(1)}s: ${totalInputs} hostile inputs across 9 targets, panics=${panics.length}\n`,
    );
    process.exit(panics.length === 0 ? 0 : 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
