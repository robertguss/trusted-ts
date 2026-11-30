#!/usr/bin/env node
// Pillar 1D: Panic-Freedom & Hostile-Input Parser Fuzzer
// Hammers 4 untrusted parser boundaries with 2,800 mutated/hostile inputs:
//   1. `tts check` (500 mutated/truncated/deep/binary TS files)
//   2. `tts run` line protocol (1,000 hostile JSON/UTF-8/deep/oversize lines)
//   3. `tts-box serve` HTTP/1.1 + `/mcp` JSON-RPC wire parser (1,000 mutated raw TCP payloads + liveness verify)
//   4. `tts-box doctor` manifest parser (300 mutated manifest.json files)
// HARD INVARIANT: ZERO Rust panics (`code === 101`, `panicked at`, `SIGSEGV`, `SIGABRT`),
// and live `tts-box serve` continues answering 200 OK after all 1,000 hostile wire payloads.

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

for (const arg of process.argv.slice(2)) {
  if (arg.startsWith("--tts=")) ttsBin = path.resolve(arg.slice(6));
  else if (arg.startsWith("--tts-box=")) ttsBoxBin = path.resolve(arg.slice(10));
  else if (arg.startsWith("--json=")) jsonOut = path.resolve(arg.slice(7));
  else {
    console.error(`unknown arg: ${arg}`);
    process.exit(2);
  }
}

function makeRng(seed) {
  let a = seed >>> 0;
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

function runBinAsync(bin, args, { inputBuf = null, timeoutMs = 10_000 } = {}) {
  return new Promise((resolve) => {
    const p = spawn(bin, args, { env: { ...process.env, RUST_BACKTRACE: "1" }, stdio: ["pipe", "pipe", "pipe"] });
    let stderr = "";
    let stdout = "";
    let done = false;
    const finish = (code, signal) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    };
    const timer = setTimeout(() => { try { p.kill("SIGKILL"); } catch {} finish(-1, "TIMEOUT"); }, timeoutMs);
    p.stdin.on("error", () => {});
    p.stdout.on("data", (d) => { stdout += d.toString(); });
    p.stderr.on("data", (d) => { stderr += d.toString(); });
    p.on("close", (code, signal) => finish(code, signal));
    p.on("error", (e) => { stderr += String(e); finish(-1, "ERR"); });
    if (inputBuf !== null) p.stdin.write(inputBuf);
    p.stdin.end();
  });
}

async function fuzzTtsCheck(dir, rand, panics) {
  const seeds = [
    Buffer.from(`export const start = 0; export function handle(s: number, m: number) { return [s + m, s]; }\n`),
    Buffer.from(`interface Caps { timer(ms: number): Promise<{ ok: true }>; } export const start = 0; export async function handle(s: number, m: { from: "caller"; msg: string }, c: Caps) { await c.timer(1); return [s, { reply: m.msg }]; }\n`),
    Buffer.from(`type S = string & { readonly __label?: "secret" }; export const start = 0; export function handle(s: number, m: S) { switch(s){ case 0: return [s, m]; } }\n`),
    Buffer.from(`export const start = 0; export function handle(s: number, m: number) { try { throw m; } catch (e) { return [s, e]; } finally { s++; } }\n`),
  ];
  const N = 500;
  const jobs = 8;
  let cursor = 0;
  await Promise.all(
    Array.from({ length: jobs }, async () => {
      while (true) {
        const i = cursor++;
        if (i >= N) break;
        const base = seeds[i % seeds.length];
        const mutated = mutateBytes(base, rand);
        const f = path.join(dir, `chk-${i}.ts`);
        fs.writeFileSync(f, mutated);
        const r = await runBinAsync(ttsBin, ["check", f]);
        if (isPanic(r)) {
          panics.push({ target: "tts check", case: i, code: r.code, signal: r.signal, stderr: r.stderr.slice(0, 400) });
        }
      }
    }),
  );
  return N;
}

async function fuzzTtsRunProtocol(dir, rand, panics) {
  const actor = path.join(dir, "proto.ts");
  fs.writeFileSync(actor, `export const start = 0; export function handle(s: number, m: { a?: number; b?: string }): [number, number] { return [s + (m.a ?? 1), s]; }\n`);
  const seedLines = [
    Buffer.from(`{"id":1,"op":"spawn","kind":"proto","name":"p"}`),
    Buffer.from(`{"id":2,"op":"send","to":"p","msg":{"a":1,"b":"hi"}}`),
    Buffer.from(`{"id":3,"op":"stats","name":"p"}`),
    Buffer.from(`{"id":4,"op":"snapshot","name":"p"}`),
    Buffer.from(`{"id":5,"op":"stop","name":"p"}`),
  ];
  const N = 1000;
  const lines = [Buffer.from(`{"id":1,"op":"spawn","kind":"proto","name":"p"}\n`)];
  for (let i = 0; i < N; i++) {
    let m;
    if (i % 50 === 0) {
      // Deeply nested JSON
      const d = 70 + Math.floor(rand() * 40);
      m = Buffer.from(`{"id":${i + 10},"op":"send","to":"p","msg":${"[".repeat(d)}1${"]".repeat(d)}}`);
    } else if (i % 75 === 0) {
      // Oversize line > 65536 bytes
      m = Buffer.from(`{"id":${i + 10},"op":"send","to":"p","msg":{"b":"${"A".repeat(70000)}"}}`);
    } else {
      m = mutateBytes(seedLines[i % seedLines.length], rand);
      // Strip embedded newlines so each counts as 1 wire line
      for (let k = 0; k < m.length; k++) if (m[k] === 0x0a) m[k] = 0x20;
    }
    lines.push(m, Buffer.from("\n"));
  }
  const r = await runBinAsync(ttsBin, ["run", actor], { inputBuf: Buffer.concat(lines), timeoutMs: 20_000 });
  if (isPanic(r)) {
    panics.push({ target: "tts run protocol", code: r.code, signal: r.signal, stderr: r.stderr.slice(0, 400) });
  }
  return N;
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
  const manifest = path.join(dir, "manifest.json");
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
  const listenFile = path.join(dir, "listen.json");
  let stderr = "";
  const proc = spawn(ttsBoxBin, ["serve", manifest], {
    env: { ...process.env, RUST_BACKTRACE: "1", TTS_BOX_LISTEN_FILE: listenFile },
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stderr.on("data", (d) => { stderr += d.toString(); });
  proc.stdout.on("data", (d) => { stderr += d.toString(); });

  const ports = await new Promise((resolve, reject) => {
    const start = Date.now();
    const poll = () => {
      if (proc.exitCode !== null) return reject(new Error(`serve exited early ${proc.exitCode}: ${stderr}`));
      if (fs.existsSync(listenFile)) {
        const txt = fs.readFileSync(listenFile, "utf8").trim();
        if (txt) { try { return resolve(JSON.parse(txt)); } catch {} }
      }
      if (Date.now() - start > 15_000) return reject(new Error("timeout waiting for listenFile"));
      setTimeout(poll, 25);
    };
    poll();
  });
  const httpPort = Number(String(ports.http).split(":").pop());
  const mcpPort = Number(String(ports.mcp).split(":").pop());

  const httpSeeds = [
    Buffer.from("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    Buffer.from("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"),
    Buffer.from("POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
    Buffer.from('POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 43\r\nConnection: close\r\n\r\n{"jsonrpc":"2.0","id":1,"method":"ping"}   '),
  ];

  const sendRaw = (port, payload) =>
    new Promise((resolve) => {
      const s = net.createConnection({ host: "127.0.0.1", port });
      const timer = setTimeout(() => { s.destroy(); resolve(); }, 150);
      s.on("connect", () => {
        s.write(payload);
        s.end();
      });
      s.on("data", () => {});
      s.on("close", () => { clearTimeout(timer); resolve(); });
      s.on("error", () => { clearTimeout(timer); resolve(); });
    });

  const N = 1000;
  const conc = 16;
  let cursor = 0;
  await Promise.all(
    Array.from({ length: conc }, async () => {
      while (true) {
        const i = cursor++;
        if (i >= N) break;
        const targetPort = i % 2 === 0 ? httpPort : mcpPort;
        const payload = mutateBytes(httpSeeds[i % httpSeeds.length], rand);
        await sendRaw(targetPort, payload);
      }
    }),
  );

  // Verify host did NOT crash or panic and still answers honest HTTP 200 OK!
  if (proc.exitCode !== null || stderr.includes("panicked at")) {
    panics.push({ target: "tts-box serve wire", code: proc.exitCode, stderr: stderr.slice(0, 500) });
  } else {
    const ok = await new Promise((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: httpPort, method: "GET", path: "/healthy", agent: false }, (res) => {
        let b = "";
        res.on("data", (c) => (b += c));
        res.on("end", () => resolve({ status: res.statusCode, body: b }));
      });
      req.on("error", reject);
      req.end();
    });
    if (ok.status !== 200 || ok.body !== "OK") {
      panics.push({ target: "tts-box serve post-fuzz liveness", detail: `expected 200 OK, got ${ok.status} ${ok.body}` });
    }
  }

  if (proc.exitCode === null) {
    proc.kill("SIGTERM");
    await new Promise((r) => proc.once("exit", r));
  }
  return N;
}

async function fuzzManifestParser(dir, rand, panics) {
  const actor = path.join(dir, "m.ts");
  fs.writeFileSync(actor, `export const start = 0; export function handle(s: number, m: number): [number, number] { return [s + m, s]; }\n`);
  const seedManifests = [
    Buffer.from(JSON.stringify({ processes: [{ name: "a", program: "m.ts" }], boxes: [], listen: [{ name: "h", bind: "127.0.0.1:0", mode: "http", to: "a" }] })),
    Buffer.from(JSON.stringify({ processes: [{ name: "a", program: "m.ts", http: ["ext"] }], boxes: [], http: [{ name: "ext", origin: "https://example.com", retry: { maxAttempts: 3, initialBackoffMs: 10, maxBackoffMs: 100, retryStatuses: [503] } }] })),
  ];
  const N = 300;
  const jobs = 8;
  let cursor = 0;
  await Promise.all(
    Array.from({ length: jobs }, async () => {
      while (true) {
        const i = cursor++;
        if (i >= N) break;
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
  return N;
}

async function main() {
  const t0 = performance.now();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-fp-"));
  const rand = makeRng(20261130);
  const panics = [];
  try {
    const nCheck = await fuzzTtsCheck(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts check: ${nCheck} mutated TS files -> panics=${panics.length}\n`);
    const nRun = await fuzzTtsRunProtocol(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts run protocol: ${nRun} hostile lines -> panics=${panics.length}\n`);
    const nWire = await fuzzHttpAndMcpWire(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts-box serve HTTP+MCP wire: ${nWire} mutated TCP payloads -> panics=${panics.length}\n`);
    const nMan = await fuzzManifestParser(dir, rand, panics);
    process.stdout.write(`[fuzz-parsers] tts-box doctor manifest: ${nMan} mutated manifests -> panics=${panics.length}\n`);

    const totalInputs = nCheck + nRun + nWire + nMan;
    const elapsedMs = Math.round(performance.now() - t0);
    const summary = { fuzzer: "fuzz-parsers", elapsedMs, totalInputs, nCheck, nRun, nWire, nMan, panics };
    if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(summary, null, 2));
    process.stdout.write(`fuzz-parsers done in ${(elapsedMs / 1000).toFixed(1)}s: ${totalInputs} hostile inputs, panics=${panics.length}\n`);
    process.exit(panics.length === 0 ? 0 : 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
