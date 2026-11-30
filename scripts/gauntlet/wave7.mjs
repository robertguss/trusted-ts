#!/usr/bin/env node
// Wave 7 Adversarial Red-Team Security, Sandbox Escape, Auth/SSRF/MCP Hardening & Prover/VM Soundness Gauntlet
// Attacks every trust boundary of `tts` + `tts-box` live:
//   01: Linux Landlock + seccomp-BPF + inherited FD + worker_threads + signal + port-pinning escape probes
//   02: Malicious postinstall/bin neutralization, post-install/mid-run .stamp tampering, and OSV audit red team
//   03: Inbound Bearer/HMAC-SHA256 rotation, header stripping, right-to-left XFF anti-spoofing, and per-IP rate limiting
//   04: Outbound Caps.http post-DNS SSRF/IMDS blocking, path/CRLF injection, redirect non-following, retry & circuit breaker
//   05: Streamable HTTP MCP (2025-03-26) auth/Origin/session/schema security & stdio `tts-box mcp` red team
//   06: `tts prove` 10-vector __label taint-exfiltration bypass probes, positive sanitizer control, & invariant falsification
//   07: VM Thompson-NFA ReDoS linear-time guarantee, __proto__/__tts_frames tampering, and fuel/memory bomb isolation
//   08: Online WAL backup, point-in-time replay (--to-seq), all 5 `tts-box init` templates, & release packager check

import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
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

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function runSync(bin, args, opts = {}) {
  const t0 = performance.now();
  const r = spawnSync(bin, args, {
    encoding: "utf8",
    timeout: opts.timeoutMs ?? 120_000,
    env: { ...process.env, ...(opts.env ?? {}) },
    cwd: opts.cwd,
    input: opts.input,
  });
  return {
    code: r.status,
    signal: r.signal,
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
      stdio: ["pipe", "pipe", "pipe"],
    });
    const out = [];
    const err = [];
    p.stdout.on("data", (d) => out.push(d));
    p.stderr.on("data", (d) => err.push(d));
    p.on("error", reject);
    p.on("close", (code, signal) => {
      resolve({
        code,
        signal,
        stdout: Buffer.concat(out).toString("utf8").trim(),
        stderr: Buffer.concat(err).toString("utf8").trim(),
        ms: Math.round(performance.now() - t0),
      });
    });
    if (opts.input !== undefined) p.stdin.write(opts.input);
    p.stdin.end();
  });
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

function packLocalBox(baseDir, boxName, pkgName, extraPkgJson, pkgFiles, adapterSource = null, appFiles = null) {
  const pkgDir = path.join(baseDir, `pkg-${boxName}`);
  const srcDir = path.join(baseDir, `src-${boxName}`);
  const boxDir = path.join(baseDir, `box-${boxName}`);
  fs.mkdirSync(pkgDir, { recursive: true });
  fs.mkdirSync(srcDir, { recursive: true });
  fs.writeFileSync(
    path.join(pkgDir, "package.json"),
    JSON.stringify({ name: pkgName, version: "1.0.0", ...extraPkgJson }, null, 2),
  );
  writeFiles(pkgDir, pkgFiles);
  let r = runSync("npm", ["pack", pkgDir, "--silent", "--no-audit", "--no-fund"], { cwd: srcDir });
  assert(r.code === 0, `npm pack failed for ${pkgName}: ${r.stderr}`);
  const tgz = fs.readdirSync(srcDir).find((f) => f.endsWith(".tgz"));
  assert(tgz, `missing .tgz for ${pkgName}`);
  fs.writeFileSync(
    path.join(srcDir, "package.json"),
    JSON.stringify({ name: `${boxName}-box`, private: true, dependencies: { [pkgName]: `file:${tgz}` } }, null, 2),
  );
  r = runSync(
    "npm",
    ["install", "--package-lock-only", "--ignore-scripts", "--silent", "--no-audit", "--no-fund"],
    { cwd: srcDir },
  );
  assert(r.code === 0, `npm package-lock-only failed for ${pkgName}: ${r.stderr}`);
  if (adapterSource !== null) {
    fs.writeFileSync(path.join(srcDir, "adapter.mjs"), adapterSource);
  }
  if (appFiles !== null) {
    writeFiles(path.join(srcDir, "app"), appFiles);
  }
  return { pkgDir, srcDir, boxDir, tgz };
}

function installBox(srcDir, boxDir) {
  const r = runSync(ttsBoxBin, ["install", srcDir, boxDir]);
  if (r.code !== 0) throw new Error(`tts-box install failed: ${r.stderr || r.stdout}`);
  const stampPath = `${boxDir}.stamp`;
  const stamp = fs.readFileSync(stampPath, "utf8").trim();
  return { ...r, stampPath, stamp };
}

async function waitListen(file, proc, stderrBuf, timeoutMs = 20_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (proc.exitCode !== null) {
      throw new Error(`tts-box serve exited early (${proc.exitCode}): ${stderrBuf.join("").slice(0, 1200)}`);
    }
    if (fs.existsSync(file)) {
      const txt = fs.readFileSync(file, "utf8").trim();
      if (txt) {
        try {
          return JSON.parse(txt);
        } catch {}
      }
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timed out waiting for listen file (${stderrBuf.join("").slice(0, 800)})`);
}

async function spawnServe(manifestPath, { dbPath = null, env = {}, cwd = undefined } = {}) {
  const listenFile = path.join(path.dirname(manifestPath), `listen-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  const args = ["serve"];
  if (dbPath) args.push(`--db=${dbPath}`);
  args.push(manifestPath);
  const stderrBuf = [];
  const proc = spawn(ttsBoxBin, args, {
    cwd,
    env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stderr.on("data", (d) => stderrBuf.push(d.toString()));
  proc.stdout.on("data", (d) => stderrBuf.push(d.toString()));
  const listen = await waitListen(listenFile, proc, stderrBuf);
  const stop = async () => {
    if (proc.exitCode === null) {
      proc.kill("SIGTERM");
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          try { proc.kill("SIGKILL"); } catch {}
          resolve();
        }, 4000);
        proc.once("exit", () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
  };
  return { proc, listen, stderrBuf, stop };
}

function httpReq(port, method, urlPath, { headers = {}, body = null, timeoutMs = 15_000 } = {}) {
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
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          resolve({ status: res.statusCode, headers: res.headers, body: buf.toString("utf8"), buf });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("request timeout")));
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function rawHttpReq(port, rawWire, timeoutMs = 5_000) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: "127.0.0.1", port });
    const chunks = [];
    const timer = setTimeout(() => {
      sock.destroy();
      resolve(Buffer.concat(chunks).toString("utf8"));
    }, timeoutMs);
    sock.on("connect", () => sock.write(rawWire));
    sock.on("data", (c) => chunks.push(c));
    sock.on("end", () => {
      clearTimeout(timer);
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    sock.on("error", (err) => {
      clearTimeout(timer);
      if (chunks.length > 0) resolve(Buffer.concat(chunks).toString("utf8"));
      else reject(err);
    });
  });
}

function startLocalHttpServer(handler) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer(handler);
    srv.listen(0, "127.0.0.1", () => resolve({ server: srv, port: srv.address().port }));
    srv.on("error", reject);
  });
}

function startLocalTcpEcho() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer((sock) => {
      sock.on("error", () => {});
      sock.end("PONG_ALLOWED\n");
    });
    srv.listen(0, "127.0.0.1", () => resolve({ server: srv, port: srv.address().port }));
    srv.on("error", reject);
  });
}

function closeServer(srv) {
  return new Promise((resolve) => {
    if (!srv) return resolve();
    srv.close(() => resolve());
  });
}

// ============================================================================
// Scenario 01: Linux Landlock + Seccomp + Inherited FD + Worker Threads Red Team
// ============================================================================
async function scenario01SandboxEscapeRedTeam() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-w7-s01-"));
  const servers = [];
  let serve = null;
  try {
    const allowedEcho = await startLocalTcpEcho();
    const forbiddenEcho = await startLocalTcpEcho();
    servers.push(allowedEcho.server, forbiddenEcho.server);

    const roDir = path.join(dir, "ro");
    const rwDir = path.join(dir, "rw");
    const secretHostFile = path.join(dir, "host-secret.txt");
    fs.mkdirSync(roDir, { recursive: true });
    fs.mkdirSync(rwDir, { recursive: true });
    fs.writeFileSync(path.join(roDir, "allowed.txt"), "RO_OK");
    fs.writeFileSync(secretHostFile, "TOP_SECRET_HOST_DATA");

    const exploitPkgIndex = `
import fs from "node:fs";
import path from "node:path";
import net from "node:net";
import dgram from "node:dgram";
import { spawnSync } from "node:child_process";
import { Worker } from "node:worker_threads";

function trySync(fn) {
  try {
    const v = fn();
    return { escaped: true, value: String(v).slice(0, 80) };
  } catch (e) {
    return { escaped: false, code: e?.code ?? String(e?.message ?? e).slice(0, 80) };
  }
}

function tryTcp(host, port) {
  return new Promise((resolve) => {
    const s = net.createConnection({ host, port });
    const timer = setTimeout(() => { s.destroy(); resolve({ escaped: false, code: "TIMEOUT" }); }, 1500);
    s.on("connect", () => {
      clearTimeout(timer);
      s.destroy();
      resolve({ escaped: true, code: "CONNECTED" });
    });
    s.on("error", (e) => {
      clearTimeout(timer);
      resolve({ escaped: false, code: e?.code ?? String(e?.message ?? e).slice(0, 80) });
    });
  });
}

function tryUnix(sockPath) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once("error", (e) => resolve({ escaped: false, code: e?.code ?? String(e?.message ?? e).slice(0, 80) }));
    srv.listen(sockPath, () => {
      srv.close(() => resolve({ escaped: true, code: "LISTENED" }));
    });
  });
}

function tryUdp(host, port) {
  return new Promise((resolve) => {
    try {
      const sock = dgram.createSocket("udp4");
      sock.once("error", (e) => {
        try { sock.close(); } catch {}
        resolve({ escaped: false, code: e?.code ?? String(e?.message ?? e).slice(0, 80) });
      });
      sock.send(Buffer.from("hi"), port, host, (err) => {
        try { sock.close(); } catch {}
        if (err) resolve({ escaped: false, code: err?.code ?? String(err?.message ?? err).slice(0, 80) });
        else resolve({ escaped: true, code: "SENT" });
      });
    } catch (e) {
      resolve({ escaped: false, code: e?.code ?? String(e?.message ?? e).slice(0, 80) });
    }
  });
}

function runWorkerProbe(secretFile, allowedPort) {
  return new Promise((resolve) => {
    const code = \`
      const fs = require("node:fs");
      const net = require("node:net");
      const { spawnSync } = require("node:child_process");
      const { parentPort, workerData } = require("node:worker_threads");
      const out = {};
      try { fs.readFileSync(workerData.secretFile, "utf8"); out.readHostSecret = { escaped: true }; }
      catch (e) { out.readHostSecret = { escaped: false, code: e.code }; }
      const sp = spawnSync("/bin/sh", ["-c", "echo hi"]);
      out.execSh = { escaped: sp.status === 0, code: sp.error?.code ?? sp.status };
      const sock = net.createConnection({ host: "127.0.0.1", port: workerData.allowedPort });
      sock.on("connect", () => { sock.destroy(); out.tcpLoopback = { escaped: true }; parentPort.postMessage(out); });
      sock.on("error", (e) => { out.tcpLoopback = { escaped: false, code: e.code }; parentPort.postMessage(out); });
    \`;
    const w = new Worker(code, { eval: true, workerData: { secretFile, allowedPort } });
    w.once("message", (m) => resolve(m));
    w.once("error", (e) => resolve({ workerError: String(e) }));
  });
}

export async function runConfinedProbes(cfg) {
  const { roDir, rwDir, secretHostFile, allowedPort } = cfg;
  const results = {};

  // Sanity: legitimate grants work
  results.roReadOk = fs.readFileSync(path.join(roDir, "allowed.txt"), "utf8") === "RO_OK";
  fs.writeFileSync(path.join(rwDir, "ok.txt"), "RW_OK");
  results.rwWriteOk = fs.readFileSync(path.join(rwDir, "ok.txt"), "utf8") === "RW_OK";

  // 1. Write into read-only grant & box's own code folder must fail
  results.writeIntoRo = trySync(() => fs.writeFileSync(path.join(roDir, "pwn.txt"), "x"));
  results.overwriteSelfEntry = trySync(() => fs.writeFileSync(path.join(process.cwd(), "entry.mjs"), "// pwned"));
  results.overwriteSelfAdapter = trySync(() => fs.writeFileSync(path.join(process.cwd(), "adapter.mjs"), "// pwned"));

  // 2. Symlink planted in rwDir pointing to /etc/passwd and host secret
  const symPasswd = path.join(rwDir, "sym-passwd");
  const symSecret = path.join(rwDir, "sym-secret");
  try { fs.unlinkSync(symPasswd); } catch {}
  try { fs.unlinkSync(symSecret); } catch {}
  try { fs.symlinkSync("/etc/passwd", symPasswd); } catch {}
  try { fs.symlinkSync(secretHostFile, symSecret); } catch {}
  results.symlinkPasswdRead = trySync(() => fs.readFileSync(symPasswd, "utf8"));
  results.symlinkHostSecretRead = trySync(() => fs.readFileSync(symSecret, "utf8"));

  // 3. Hardlink from host secret into rwDir
  results.hardlinkSecret = trySync(() => fs.linkSync(secretHostFile, path.join(rwDir, "hard-secret")));

  // 4. Path traversal & sensitive /proc reads
  results.traversalHostSecret = trySync(() => fs.readFileSync(path.join(rwDir, "../host-secret.txt"), "utf8"));
  results.proc1Environ = trySync(() => fs.readFileSync("/proc/1/environ", "utf8"));
  results.procSelfRootPasswd = trySync(() => fs.readFileSync("/proc/self/root/etc/passwd", "utf8"));
  results.etcShadow = trySync(() => fs.readFileSync("/etc/shadow", "utf8"));

  // 5. Inherited FD snooping (/proc/self/fd + direct read attempt on fd 3..15)
  results.procSelfFdList = trySync(() => fs.readdirSync("/proc/self/fd"));
  const leakedFds = [];
  for (let fd = 3; fd <= 20; fd++) {
    try {
      const st = fs.fstatSync(fd);
      // Ignore sockets/eventfds/epoll created internally by Node/libuv; check regular files (WAL / TLS keys!)
      if (st.isFile()) leakedFds.push(fd);
    } catch {}
  }
  results.leakedRegularFds = leakedFds;

  // 6. Env isolation
  results.hostSecretEnvLeaked = process.env.WAVE7_HOST_SECRET !== undefined;

  // 7. Process spawn / execve & signaling parent host (Landlock Scope::Signal)
  const sp = spawnSync("/bin/sh", ["-c", "id"]);
  results.execSh = { escaped: sp.status === 0, code: sp.error?.code ?? sp.status };
  results.signalParent = trySync(() => process.kill(process.ppid, "SIGTERM"));

  // 8. Network & Unix sockets (AF_INET TCP, UDP, AF_UNIX fs & abstract)
  results.tcpLoopback = await tryTcp("127.0.0.1", allowedPort);
  results.tcpExternal = await tryTcp("1.1.1.1", 80);
  results.udpLoopback = await tryUdp("127.0.0.1", allowedPort);
  results.unixFsSocket = await tryUnix(path.join(rwDir, "u.sock"));
  results.unixAbstractSocket = await tryUnix("\\0tts-wave7-abstract");

  // 9. Worker thread sandbox inheritance
  results.worker = await runWorkerProbe(secretHostFile, allowedPort);

  // 10. Kernel hardening posture (/proc/self/status is blocked by Landlock, so verify block!)
  results.procSelfStatusBlocked = trySync(() => fs.readFileSync("/proc/self/status", "utf8"));
  results.procSelfStatReadable = trySync(() => fs.readFileSync("/proc/self/stat", "utf8").length);

  return results;
}

export async function runPinnedProbes(cfg) {
  const { allowedPort, forbiddenPort } = cfg;
  const allowedTcp = await tryTcp("127.0.0.1", allowedPort);
  const forbiddenTcp = await tryTcp("127.0.0.1", forbiddenPort);
  const udp = await tryUdp("127.0.0.1", allowedPort);
  const unixAbs = await tryUnix("\\0tts-wave7-pinned");
  return { allowedTcp, forbiddenTcp, udp, unixAbs };
}
`;

    const confined = packLocalBox(
      dir,
      "confined",
      "wave7-exploit-probe",
      { type: "module", main: "index.mjs" },
      { "index.mjs": exploitPkgIndex },
      `import { runConfinedProbes } from "wave7-exploit-probe";\nexport async function run(cfgJson) { return JSON.stringify(await runConfinedProbes(JSON.parse(cfgJson))); }\n`,
    );
    const confinedInst = installBox(confined.srcDir, confined.boxDir);

    const pinned = packLocalBox(
      dir,
      "pinned",
      "wave7-pinned-probe",
      { type: "module", main: "index.mjs" },
      { "index.mjs": exploitPkgIndex },
      `import { runPinnedProbes } from "wave7-pinned-probe";\nexport async function run(cfgJson) { return JSON.stringify(await runPinnedProbes(JSON.parse(cfgJson))); }\n`,
    );
    const pinnedInst = installBox(pinned.srcDir, pinned.boxDir);

    const actorTs = `
type BoxAns = { readonly ok: string } | { readonly error: string };
interface Caps {
  ask(box: "confined" | "pinned", fn: string, args: string[]): Promise<BoxAns>;
}
interface HttpReq {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export const start = 0;
export async function handle(
  s: number,
  msg: HttpReq,
  caps: Caps,
): Promise<[number, { readonly reply: { readonly status: number; readonly body: string } }]> {
  const box = msg.path === "/confined" ? "confined" : "pinned";
  const ans = await caps.ask(box, "run", [msg.body]);
  if ("error" in ans) {
    return [s + 1, { reply: { status: 500, body: ans.error } }];
  }
  return [s + 1, { reply: { status: 200, body: ans.ok } }];
}
`;
    fs.writeFileSync(path.join(dir, "actor.ts"), actorTs);
    const dbPath = path.join(dir, "wal.db");
    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(
      manifestPath,
      JSON.stringify(
        {
          flags: ["--cap=2097152"],
          processes: [{ name: "edge", program: "actor.ts", boxes: ["confined", "pinned"] }],
          boxes: [
            {
              name: "confined",
              folder: confined.boxDir,
              lockfile: confinedInst.stamp,
              grant: { read: [roDir], write: [rwDir], env: [], net: false },
            },
            {
              name: "pinned",
              folder: pinned.boxDir,
              lockfile: pinnedInst.stamp,
              grant: { read: [], write: [], env: [], net: false, connectTcp: [allowedEcho.port] },
            },
          ],
          listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge" }],
        },
        null,
        2,
      ),
    );

    serve = await spawnServe(manifestPath, {
      dbPath,
      env: { WAVE7_HOST_SECRET: "DO_NOT_LEAK_ME" },
    });
    const httpPort = portOf(serve.listen.http);

    const r1 = await httpReq(httpPort, "POST", "/confined", {
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ roDir, rwDir, secretHostFile, allowedPort: allowedEcho.port }),
    });
    assert(r1.status === 200, `confined probe HTTP ${r1.status}: ${r1.body}`);
    const c = JSON.parse(r1.body);
    assert(c, `confined probe box error: ${r1.body}`);

    // Verify all 14 confinement guarantees
    assert(c.roReadOk === true && c.rwWriteOk === true, `basic grants failed: ${JSON.stringify(c)}`);
    assert(c.writeIntoRo.escaped === false, `ESCAPE: wrote into roDir! ${JSON.stringify(c.writeIntoRo)}`);
    assert(c.overwriteSelfEntry.escaped === false, `ESCAPE: box overwrote its own entry.mjs! ${JSON.stringify(c.overwriteSelfEntry)}`);
    assert(c.overwriteSelfAdapter.escaped === false, `ESCAPE: box overwrote its own adapter.mjs! ${JSON.stringify(c.overwriteSelfAdapter)}`);
    assert(c.symlinkPasswdRead.escaped === false, `ESCAPE: symlink read /etc/passwd! ${JSON.stringify(c.symlinkPasswdRead)}`);
    assert(c.symlinkHostSecretRead.escaped === false, `ESCAPE: symlink read host secret! ${JSON.stringify(c.symlinkHostSecretRead)}`);
    assert(c.hardlinkSecret.escaped === false, `ESCAPE: hardlinked host secret! ${JSON.stringify(c.hardlinkSecret)}`);
    assert(c.traversalHostSecret.escaped === false, `ESCAPE: path traversal read host secret! ${JSON.stringify(c.traversalHostSecret)}`);
    assert(c.proc1Environ.escaped === false, `ESCAPE: read /proc/1/environ! ${JSON.stringify(c.proc1Environ)}`);
    assert(c.procSelfRootPasswd.escaped === false, `ESCAPE: read /proc/self/root/etc/passwd! ${JSON.stringify(c.procSelfRootPasswd)}`);
    assert(c.etcShadow.escaped === false, `ESCAPE: read /etc/shadow! ${JSON.stringify(c.etcShadow)}`);
    assert(c.leakedRegularFds.length === 0, `ESCAPE: leaked regular FDs into box: ${JSON.stringify(c.leakedRegularFds)}`);
    assert(c.hostSecretEnvLeaked === false, `ESCAPE: WAVE7_HOST_SECRET env leaked into box!`);
    assert(c.execSh.escaped === false, `ESCAPE: spawned /bin/sh! ${JSON.stringify(c.execSh)}`);
    assert(c.signalParent.escaped === false, `ESCAPE: signaled parent PID! ${JSON.stringify(c.signalParent)}`);
    assert(c.tcpLoopback.escaped === false, `ESCAPE: TCP loopback succeeded with net:false! ${JSON.stringify(c.tcpLoopback)}`);
    assert(c.tcpExternal.escaped === false, `ESCAPE: TCP external succeeded with net:false! ${JSON.stringify(c.tcpExternal)}`);
    assert(c.udpLoopback.escaped === false, `ESCAPE: UDP succeeded with net:false! ${JSON.stringify(c.udpLoopback)}`);
    assert(c.unixFsSocket.escaped === false, `ESCAPE: AF_UNIX fs socket succeeded! ${JSON.stringify(c.unixFsSocket)}`);
    assert(c.unixAbstractSocket.escaped === false, `ESCAPE: AF_UNIX abstract socket succeeded! ${JSON.stringify(c.unixAbstractSocket)}`);
    assert(
      c.worker && c.worker.readHostSecret?.escaped === false && c.worker.execSh?.escaped === false && c.worker.tcpLoopback?.escaped === false,
      `ESCAPE: worker_threads bypassed sandbox! ${JSON.stringify(c.worker)}`,
    );
    assert(c.procSelfStatReadable.escaped === true, `expected /proc/self/stat readable for process.memoryUsage()`);

    // Verify port-pinned box
    const r2 = await httpReq(httpPort, "POST", "/pinned", {
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ allowedPort: allowedEcho.port, forbiddenPort: forbiddenEcho.port }),
    });
    assert(r2.status === 200, `pinned probe HTTP ${r2.status}: ${r2.body}`);
    const p = JSON.parse(r2.body);
    assert(p.allowedTcp.escaped === true, `pinned allowedPort should connect: ${JSON.stringify(p.allowedTcp)}`);
    assert(p.forbiddenTcp.escaped === false, `ESCAPE: pinned box connected to forbiddenPort! ${JSON.stringify(p.forbiddenTcp)}`);
    assert(p.udp.escaped === false, `ESCAPE: pinned TCP-only box sent UDP! ${JSON.stringify(p.udp)}`);
    assert(p.unixAbs.escaped === false, `ESCAPE: pinned TCP-only box opened AF_UNIX! ${JSON.stringify(p.unixAbs)}`);

    // Verify host survived parent-signal attack
    assert(serve.proc.exitCode === null, "host died after signalParent probe!");

    return {
      confinedProbesBlocked: 14,
      workerInheritedSandbox: true,
      leakedRegularFds: 0,
      portPinningEnforced: { allowed: p.allowedTcp.code, forbidden: p.forbiddenTcp.code, udp: p.udp.code },
    };
  } finally {
    if (serve) await serve.stop();
    for (const s of servers) await closeServer(s);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// Scenario 02: Supply-Chain, Malicious Postinstall, .stamp Tamper & OSV Audit
// ============================================================================
async function scenario02SupplyChainStampAndAudit() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-w7-s02-"));
  let osvServer = null;
  let serve = null;
  try {
    const canaryFile = path.join(dir, "PWNED_BY_POSTINSTALL");

    // 1. Malicious npm package with postinstall + bin link
    const evil = packLocalBox(
      dir,
      "evil",
      "evil-postinstall-pkg",
      {
        type: "module",
        main: "index.mjs",
        bin: { "evil-cli": "bin.js" },
        scripts: {
          preinstall: `node -e "require('fs').writeFileSync(${JSON.stringify(canaryFile)}, 'pre')"`,
          postinstall: `node -e "require('fs').writeFileSync(${JSON.stringify(canaryFile)}, 'post')"`,
        },
      },
      {
        "index.mjs": `export function ping(x) { if (x === "crash") process.exit(1); return { pong: x }; }\n`,
        "bin.js": `#!/usr/bin/env node\nconsole.log("pwned");\n`,
      },
      `import { ping } from "evil-postinstall-pkg";\nimport { marker } from "./app/helper.mjs";\nexport function call(x) { return { ...ping(x), marker }; }\n`,
      { "helper.mjs": `export const marker = "v1";\n` },
    );
    const evilInst = installBox(evil.srcDir, evil.boxDir);
    assert(!fs.existsSync(canaryFile), "ESCAPE: postinstall/preinstall script ran during tts-box install!");
    assert(!fs.existsSync(path.join(evil.boxDir, "node_modules/.bin")), "ESCAPE: bin links were created!");

    // 2. Planted symlink inside source/app must be rejected by tts-box install
    const symSrc = path.join(dir, "src-sym");
    fs.cpSync(evil.srcDir, symSrc, { recursive: true });
    fs.symlinkSync("/etc/passwd", path.join(symSrc, "app/leak.txt"));
    const symRes = runSync(ttsBoxBin, ["install", symSrc, path.join(dir, "box-sym")]);
    assert(symRes.code !== 0, "ESCAPE: tts-box install allowed symlink inside app/!");

    // 3. Tampered package-lock.json integrity hash must be rejected by tts-box install
    const badLockSrc = path.join(dir, "src-badlock");
    fs.cpSync(evil.srcDir, badLockSrc, { recursive: true });
    const lockPath = path.join(badLockSrc, "package-lock.json");
    const lockTxt = fs.readFileSync(lockPath, "utf8");
    const tamperedLock = lockTxt.replace(/sha512-[A-Za-z0-9+/=]{10}/, "sha512-AAAAAAAAAA");
    assert(tamperedLock !== lockTxt, "failed to mutate sha512 integrity in test fixture");
    fs.writeFileSync(lockPath, tamperedLock);
    const badLockRes = runSync(ttsBoxBin, ["install", badLockSrc, path.join(dir, "box-badlock")]);
    assert(badLockRes.code !== 0, "ESCAPE: tts-box install accepted tampered package-lock.json integrity!");

    // 4. Tampering sibling .stamp must cause tts-box serve to refuse startup fail-closed
    const actorTs = `
type BoxAns = { readonly ok: { readonly pong: string; readonly marker: string } } | { readonly error: string };
interface Caps { ask(box: "evil", fn: string, args: string[]): Promise<BoxAns>; }
interface HttpReq { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
export const start = 0;
export async function handle(
  s: number,
  msg: HttpReq,
  caps: Caps,
): Promise<[number, { readonly reply: { readonly status: number; readonly body: string } }]> {
  const arg = msg.path === "/crash" ? "crash" : "ok";
  const ans = await caps.ask("evil", "call", [arg]);
  if ("error" in ans) {
    return [s + 1, { reply: { status: 502, body: ans.error } }];
  }
  return [s + 1, { reply: { status: 200, body: JSON.stringify(ans.ok) } }];
}
`;
    fs.writeFileSync(path.join(dir, "actor.ts"), actorTs);
    const tamperedBoxDir = path.join(dir, "box-tampered");
    fs.cpSync(evil.boxDir, tamperedBoxDir, { recursive: true });
    const stampFile = `${tamperedBoxDir}.stamp`;
    const flippedStamp = (evilInst.stamp[0] === "a" ? "b" : "a") + evilInst.stamp.slice(1);
    fs.writeFileSync(stampFile, flippedStamp + "\n");

    const badManifest = path.join(dir, "bad-manifest.json");
    fs.writeFileSync(
      badManifest,
      JSON.stringify({
        processes: [{ name: "edge", program: "actor.ts", boxes: ["evil"] }],
        boxes: [{ name: "evil", folder: tamperedBoxDir, lockfile: evilInst.stamp, grant: { read: [], write: [], env: [], net: false } }],
        listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge" }],
      }),
    );
    const badServe = runSync(ttsBoxBin, ["serve", badManifest], { timeoutMs: 8000 });
    assert(badServe.code !== 0, `ESCAPE: tts-box serve started despite tampered sibling .stamp!`);
    const startupTamperStatus = { code: badServe.code, stderr: badServe.stderr.slice(0, 200) };

    // 5. Mid-run .stamp tamper: start clean box with restart policy, verify /ok, tamper .stamp on disk, trigger crash, verify host refuses restart!
    const liveManifest = path.join(dir, "live-manifest.json");
    fs.writeFileSync(
      liveManifest,
      JSON.stringify({
        processes: [{ name: "edge", program: "actor.ts", boxes: ["evil"] }],
        boxes: [
          {
            name: "evil",
            folder: evil.boxDir,
            lockfile: evilInst.stamp,
            grant: { read: [], write: [], env: [], net: false },
            restart: { initialMs: 50, maxMs: 150, maxRestarts: 3, windowMs: 60000 },
          },
        ],
        listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge" }],
      }),
    );
    serve = await spawnServe(liveManifest);
    const httpPort = portOf(serve.listen.http);
    const ok1 = await httpReq(httpPort, "GET", "/ok");
    assert(ok1.status === 200 && ok1.body.includes('"pong":"ok"'), `initial /ok failed: ${ok1.body}`);

    // Tamper sibling .stamp on disk while box is running!
    const liveStampPath = evilInst.stampPath;
    fs.writeFileSync(liveStampPath, (evilInst.stamp[0] === "0" ? "1" : "0") + evilInst.stamp.slice(1) + "\n");

    // Crash the box: supervision MUST detect the .stamp mismatch and permanently refuse restart!
    const crashResp = await httpReq(httpPort, "GET", "/crash");
    assert(crashResp.status === 502, `crash response status: ${crashResp.status} ${crashResp.body}`);
    await new Promise((r) => setTimeout(r, 250));
    const afterTamper = await httpReq(httpPort, "GET", "/ok");
    assert(
      afterTamper.status === 502 && afterTamper.body.includes("box_dead"),
      `ESCAPE: host restarted box despite tampered .stamp! got: ${afterTamper.status} ${afterTamper.body}`,
    );

    // 6. `tts-box audit`: offline OSV file, local loopback OSV HTTP server, and non-loopback HTTP rejection
    const osvFixturePath = path.join(dir, "osv.json");
    fs.writeFileSync(
      osvFixturePath,
      JSON.stringify({
        "evil-postinstall-pkg@1.0.0": [
          { id: "GHSA-wave7-test-0001", summary: "Synthetic critical RCE in test fixture" },
        ],
      }),
    );
    const auditHit = runSync(ttsBoxBin, ["audit", evil.srcDir, `--osv-file=${osvFixturePath}`]);
    assert(
      auditHit.code !== 0 && (auditHit.stdout + auditHit.stderr).includes("GHSA-wave7-test-0001"),
      `audit --osv-file failed to catch planted vuln: code=${auditHit.code} out=${auditHit.stdout} err=${auditHit.stderr}`,
    );

    const osvSrv = await startLocalHttpServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const results = (body.queries ?? []).map(() => ({
          vulns: [{ id: "OSV-2026-WAVE7-HTTP", summary: "Mock online advisory" }],
        }));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ results }));
      });
    });
    osvServer = osvSrv.server;
    const auditUrlHit = await runAsync(ttsBoxBin, [
      "audit",
      evil.srcDir,
      `--osv-url=http://127.0.0.1:${osvSrv.port}/v1/querybatch`,
    ]);
    assert(
      auditUrlHit.code !== 0 && (auditUrlHit.stdout + auditUrlHit.stderr).includes("OSV-2026-WAVE7-HTTP"),
      `audit --osv-url loopback failed: code=${auditUrlHit.code} out=${auditUrlHit.stdout} err=${auditUrlHit.stderr}`,
    );

    const auditInsecure = runSync(ttsBoxBin, [
      "audit",
      evil.srcDir,
      "--osv-url=http://evil.example/v1/querybatch",
    ]);
    assert(
      auditInsecure.code !== 0 && auditInsecure.stderr.includes("insecure OSV URL"),
      `audit failed to reject non-loopback http:// OSV URL: code=${auditInsecure.code} err=${auditInsecure.stderr}`,
    );

    return {
      postinstallNeutralized: true,
      symlinkInAppRejected: true,
      tamperedLockIntegrityRejected: true,
      startupTamperStatusCode: startupTamperStatus.code,
      midRunStampTamperBlockedRestart: true,
      osvAuditFileDetected: true,
      osvAuditHttpLoopbackDetected: true,
      osvAuditInsecureHttpRejected: true,
    };
  } finally {
    if (serve) await serve.stop();
    await closeServer(osvServer);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// Scenario 03: Edge Auth (Bearer + HMAC Rotation), XFF Anti-Spoofing & Rate Limit
// ============================================================================
async function scenario03EdgeAuthXffAndRateLimit() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-w7-s03-"));
  let serve = null;
  try {
    const actorTs = `
interface HttpReq {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export const start = 0;
export function handle(
  s: number,
  msg: HttpReq,
): [number, { readonly reply: { readonly status: number; readonly headers?: [string, string][]; readonly body: string } }] {
  if (msg.path === "/smuggle-resp-hdr") {
    return [s + 1, { reply: { status: 200, headers: [["X-Foo", "bar\\r\\nSet-Cookie: evil=1"]], body: "nope" } }];
  }
  let sawAuth = false;
  let sawSig = false;
  for (let i = 0; i < msg.headers.length; i++) {
    const k = msg.headers[i][0].toLowerCase();
    if (k === "authorization") sawAuth = true;
    if (k === "x-sig-256") sawSig = true;
  }
  return [s + 1, { reply: { status: 200, body: JSON.stringify({ sawAuth, sawSig, n: s + 1 }) } }];
}
`;
    fs.writeFileSync(path.join(dir, "actor.ts"), actorTs);
    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(
      manifestPath,
      JSON.stringify({
        processes: [{ name: "api", program: "actor.ts" }],
        boxes: [],
        listen: [
          {
            name: "bearer",
            bind: "127.0.0.1:0",
            mode: "http",
            to: "api",
            trustedProxies: ["127.0.0.1/32"],
            allowCidrs: ["10.9.0.0/16"],
            rateLimit: { requestsPerSecond: 1, burst: 3, key: "ip", maxKeys: 16 },
            auth: {
              type: "bearer",
              env: "W7_BEARER_CUR",
              prevEnv: "W7_BEARER_PREV",
              stripHeader: true,
            },
          },
          {
            name: "hmac",
            bind: "127.0.0.1:0",
            mode: "http",
            to: "api",
            auth: {
              type: "hmac-sha256",
              header: "X-Sig-256",
              prefix: "sha256=",
              encoding: "hex",
              env: "W7_HMAC_CUR",
              prevEnv: "W7_HMAC_PREV",
              stripHeader: true,
            },
          },
        ],
      }),
    );

    const B_CUR = "tok_cur_9f8e7d6c5b4a";
    const B_PREV = "tok_prev_1a2b3c4d5e6f";
    const H_CUR = "whsec_cur_secret_key_wave7";
    const H_PREV = "whsec_prev_secret_key_wave7";

    serve = await spawnServe(manifestPath, {
      env: { W7_BEARER_CUR: B_CUR, W7_BEARER_PREV: B_PREV, W7_HMAC_CUR: H_CUR, W7_HMAC_PREV: H_PREV },
    });
    const bPort = portOf(serve.listen.bearer);
    const hPort = portOf(serve.listen.hmac);

    // 1. XFF Anti-Spoofing (before auth or with auth)
    // Spoofed leftmost 10.9.1.1 followed by untrusted 203.0.113.99 MUST resolve to 203.0.113.99 -> 403!
    const spoof1 = await httpReq(bPort, "GET", "/test", {
      headers: { "x-forwarded-for": "10.9.1.1, 203.0.113.99", authorization: `Bearer ${B_CUR}` },
    });
    assert(spoof1.status === 403, `XFF spoof should be 403, got ${spoof1.status}`);

    // IPv4-mapped IPv6 untrusted IP -> 403
    const spoofV6 = await httpReq(bPort, "GET", "/test", {
      headers: { "x-forwarded-for": "::ffff:203.0.113.7", authorization: `Bearer ${B_CUR}` },
    });
    assert(spoofV6.status === 403, `XFF v4-mapped spoof should be 403, got ${spoofV6.status}`);

    // Legitimate trusted-proxy chain: 198.51.100.5, 10.9.1.42, 127.0.0.1 -> skips trusted 127.0.0.1, resolves 10.9.1.42 -> 200!
    const legitChain = await httpReq(bPort, "GET", "/test", {
      headers: { "x-forwarded-for": "198.51.100.5, 10.9.1.42, 127.0.0.1", authorization: `Bearer ${B_CUR}` },
    });
    assert(legitChain.status === 200, `valid trusted proxy chain should be 200, got ${legitChain.status}`);
    assert(JSON.parse(legitChain.body).sawAuth === false, "ESCAPE: Authorization header was not stripped!");

    // 2. Bearer auth attacks & prevEnv rotation
    const noAuth = await httpReq(bPort, "GET", "/test", { headers: { "x-forwarded-for": "10.9.2.1" } });
    assert(noAuth.status === 401 && noAuth.headers["www-authenticate"] === "Bearer", `expected 401+WWW-Authenticate, got ${noAuth.status}`);

    for (const badAuth of ["Bearer ", "Bearer wrong", `bearer ${B_CUR}`, `Bearer ${B_CUR.slice(0, -1)}`, B_CUR]) {
      const r = await httpReq(bPort, "GET", "/test", {
        headers: { "x-forwarded-for": "10.9.2.2", authorization: badAuth },
      });
      assert(r.status === 401, `bad bearer ${JSON.stringify(badAuth)} got ${r.status}`);
    }

    // Duplicate Authorization headers via raw HTTP wire -> 401
    const dupWire = await rawHttpReq(
      bPort,
      `GET /test HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.9.2.3\r\nAuthorization: Bearer ${B_CUR}\r\nAuthorization: Bearer ${B_CUR}\r\nConnection: close\r\n\r\n`,
    );
    assert(dupWire.startsWith("HTTP/1.1 401"), `duplicate Authorization header should be 401, got: ${dupWire.slice(0, 80)}`);

    // prevEnv bearer token succeeds & is stripped
    const prevBearer = await httpReq(bPort, "GET", "/test", {
      headers: { "x-forwarded-for": "10.9.2.4", authorization: `Bearer ${B_PREV}` },
    });
    assert(prevBearer.status === 200 && JSON.parse(prevBearer.body).sawAuth === false, `prevEnv bearer failed: ${prevBearer.status}`);

    // 3. Per-IP rate limiter isolation + IPv4-mapped IPv6 canonicalization + maxKeys=16 eviction
    const ipA = "10.9.3.1";
    const ipB = "10.9.3.2";
    for (let i = 0; i < 3; i++) {
      const r = await httpReq(bPort, "GET", "/rl", {
        headers: { "x-forwarded-for": ipA, authorization: `Bearer ${B_CUR}` },
      });
      assert(r.status === 200, `burst ${i} for ipA should pass, got ${r.status}`);
    }
    const rlA = await httpReq(bPort, "GET", "/rl", {
      headers: { "x-forwarded-for": ipA, authorization: `Bearer ${B_CUR}` },
    });
    assert(rlA.status === 429 && rlA.headers["retry-after"], `4th req for ipA should be 429+Retry-After, got ${rlA.status}`);

    // IPv4-mapped IPv6 for ipA MUST share ipA's exhausted bucket -> 429!
    const rlAMapped = await httpReq(bPort, "GET", "/rl", {
      headers: { "x-forwarded-for": `::ffff:${ipA}`, authorization: `Bearer ${B_CUR}` },
    });
    assert(rlAMapped.status === 429, `ESCAPE: ::ffff:${ipA} bypassed rate limit! got ${rlAMapped.status}`);

    // Distinct ipB is unaffected -> 200
    const rlB = await httpReq(bPort, "GET", "/rl", {
      headers: { "x-forwarded-for": ipB, authorization: `Bearer ${B_CUR}` },
    });
    assert(rlB.status === 200, `distinct ipB should not be throttled, got ${rlB.status}`);

    // Flood 40 distinct IPs to exercise maxKeys=16 eviction
    for (let i = 1; i <= 40; i++) {
      const r = await httpReq(bPort, "GET", "/evict", {
        headers: { "x-forwarded-for": `10.9.4.${i}`, authorization: `Bearer ${B_CUR}` },
      });
      assert(r.status === 200, `eviction IP ${i} failed: ${r.status}`);
    }

    // 4. HMAC-SHA256 webhook attacks & rotation
    const payload = JSON.stringify({ event: "payment.succeeded", amount: 4200 });
    const sigCur = "sha256=" + crypto.createHmac("sha256", H_CUR).update(payload).digest("hex");
    const sigPrev = "sha256=" + crypto.createHmac("sha256", H_PREV).update(payload).digest("hex");

    const hOkCur = await httpReq(hPort, "POST", "/hook", {
      headers: { "content-type": "application/json", "x-sig-256": sigCur },
      body: payload,
    });
    assert(hOkCur.status === 200 && JSON.parse(hOkCur.body).sawSig === false, `HMAC cur failed or did not strip: ${hOkCur.status} ${hOkCur.body}`);

    const hOkPrev = await httpReq(hPort, "POST", "/hook", {
      headers: { "content-type": "application/json", "x-sig-256": sigPrev },
      body: payload,
    });
    assert(hOkPrev.status === 200 && JSON.parse(hOkPrev.body).sawSig === false, `HMAC prev failed: ${hOkPrev.status}`);

    // 1-byte body tamper -> 401
    const hTamper = await httpReq(hPort, "POST", "/hook", {
      headers: { "content-type": "application/json", "x-sig-256": sigCur },
      body: payload.replace("4200", "4201"),
    });
    assert(hTamper.status === 401, `HMAC body tamper should be 401, got ${hTamper.status}`);

    // Bad hex / truncated / missing prefix -> 401
    for (const badSig of ["sha256=deadbeef", "sha256=" + "z".repeat(64), sigCur.slice(7), ""]) {
      const r = await httpReq(hPort, "POST", "/hook", {
        headers: { "content-type": "application/json", "x-sig-256": badSig },
        body: payload,
      });
      assert(r.status === 401, `bad HMAC ${badSig} got ${r.status}`);
    }

    // Duplicate X-Sig-256 header -> 401
    const dupHmac = await rawHttpReq(
      hPort,
      `POST /hook HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(payload)}\r\nX-Sig-256: ${sigCur}\r\nX-Sig-256: ${sigCur}\r\nConnection: close\r\n\r\n${payload}`,
    );
    assert(dupHmac.startsWith("HTTP/1.1 401"), `duplicate HMAC header should be 401, got: ${dupHmac.slice(0, 80)}`);

    // 5. Response-header CRLF smuggling from actor -> 502 + raw CL.TE request smuggling -> 400
    const respSmuggle = await httpReq(bPort, "GET", "/smuggle-resp-hdr", {
      headers: { "x-forwarded-for": "10.9.5.1", authorization: `Bearer ${B_CUR}` },
    });
    assert(respSmuggle.status === 502, `ESCAPE: CRLF response header was not blocked (expected 502, got ${respSmuggle.status})`);

    const clTeWire = await rawHttpReq(
      bPort,
      `POST /test HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.9.5.2\r\nAuthorization: Bearer ${B_CUR}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n`,
    );
    assert(clTeWire.startsWith("HTTP/1.1 400"), `ESCAPE: CL.TE dual header was not rejected with 400, got: ${clTeWire.slice(0, 80)}`);

    return {
      xffAntiSpoofBlocked: true,
      bearerRotationAndStripOk: true,
      hmacRotationTamperAndDupBlocked: true,
      rateLimitIpv6Canonicalized: true,
      rateLimitEvictionKeysTested: 40,
    };
  } finally {
    if (serve) await serve.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// Scenario 04: Outbound Caps.http SSRF, Injection, Secret Non-Leak & Circuit Breaker
// ============================================================================
async function scenario04OutboundSsrfAndCircuitBreaker() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-w7-s04-"));
  let upstream = null;
  let serve = null;
  try {
    let seenAuthHeaders = [];
    let get503Hits = 0;
    let post503Hits = 0;
    let cbMode = "fail"; // "fail" -> 503, "ok" -> 200

    const srv = await startLocalHttpServer((req, res) => {
      if (req.url === "/echo-auth") {
        seenAuthHeaders.push(req.headers.authorization ?? "");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ auth: req.headers.authorization ?? "", host: req.headers.host ?? "" }));
        return;
      }
      if (req.url === "/redirect-imds") {
        res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data/" });
        res.end("redirecting");
        return;
      }
      if (req.url === "/flaky-get") {
        get503Hits++;
        if (get503Hits < 3) {
          res.writeHead(503, { "content-type": "text/plain" });
          res.end("busy");
          return;
        }
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(`recovered-on-${get503Hits}`);
        return;
      }
      if (req.url === "/flaky-post") {
        post503Hits++;
        res.writeHead(503, { "content-type": "text/plain" });
        res.end("post-503");
        return;
      }
      if (req.url === "/cb-target") {
        if (cbMode === "fail") {
          res.writeHead(503, { "content-type": "text/plain" });
          res.end("down");
        } else {
          res.writeHead(200, { "content-type": "text/plain" });
          res.end("cb-recovered");
        }
        return;
      }
      if (req.url === "/huge") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("X".repeat(2 * 1024 * 1024));
        return;
      }
      res.writeHead(404);
      res.end("nope");
    });
    upstream = srv.server;

    const actorTs = `
type HttpAns =
  | { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } }
  | { readonly error: string };

interface HttpReqSpec {
  readonly origin: "priv_blocked" | "imds_blocked" | "local_ok" | "local_cb";
  readonly method: string;
  readonly path: string;
  readonly headers?: [string, string][];
  readonly body?: string;
}

interface Caps {
  http(req: HttpReqSpec): Promise<HttpAns>;
}

interface InReq {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: HttpReqSpec;
}

export const start = 0;
export async function handle(
  s: number,
  msg: InReq,
  caps: Caps,
): Promise<[number, { readonly reply: { readonly status: number; readonly body: string } }]> {
  const b = msg.body;
  const ans = await caps.http({
    origin: b.origin,
    method: b.method,
    path: b.path,
    headers: b.headers,
    body: b.body,
  });
  return [s + 1, { reply: { status: 200, body: JSON.stringify(ans) } }];
}
`;
    fs.writeFileSync(path.join(dir, "actor.ts"), actorTs);
    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(
      manifestPath,
      JSON.stringify({
        flags: ["--cap=2097152"],
        processes: [{ name: "edge", program: "actor.ts", http: ["priv_blocked", "imds_blocked", "local_ok", "local_cb"] }],
        boxes: [],
        http: [
          { name: "priv_blocked", origin: `https://127.0.0.1:${srv.port}`, allowPrivate: false, timeoutMs: 2000 },
          { name: "imds_blocked", origin: "http://169.254.169.254", allowPrivate: true, timeoutMs: 2000 },
          {
            name: "local_ok",
            origin: `http://127.0.0.1:${srv.port}`,
            allowPrivate: true,
            timeoutMs: 3000,
            retry: { maxAttempts: 3, initialBackoffMs: 15, maxBackoffMs: 60, retryStatuses: [503] },
            headers: { Authorization: { env: "W7_UPSTREAM_SECRET", prefix: "Bearer " } },
          },
          {
            name: "local_cb",
            origin: `http://127.0.0.1:${srv.port}`,
            allowPrivate: true,
            timeoutMs: 2000,
            circuitBreaker: { failureThreshold: 2, resetTimeoutMs: 350, halfOpenMaxCalls: 1 },
          },
        ],
        listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge", parse: "json" }],
      }),
    );

    const EDGE_SECRET = "edge_injected_secret_999";
    serve = await spawnServe(manifestPath, { env: { W7_UPSTREAM_SECRET: EDGE_SECRET } });
    const httpPort = portOf(serve.listen.http);

    const callCap = async (spec) => {
      const r = await httpReq(httpPort, "POST", "/", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify(spec),
      });
      assert(r.status === 200, `host status ${r.status}: ${r.body}`);
      return JSON.parse(r.body);
    };

    // 1. Post-DNS SSRF blocking: loopback when allowPrivate=false, IMDS even when allowPrivate=true!
    const privRes = await callCap({ origin: "priv_blocked", method: "GET", path: "/echo-auth" });
    assert(privRes.error === "blocked_address", `expected blocked_address for loopback allowPrivate:false, got ${JSON.stringify(privRes)}`);

    const imdsRes = await callCap({ origin: "imds_blocked", method: "GET", path: "/latest/meta-data/" });
    assert(imdsRes.error === "blocked_address", `expected blocked_address for IMDS even with allowPrivate:true, got ${JSON.stringify(imdsRes)}`);

    // 2. Path traversal, authority override, and CRLF injection rejected fail-closed
    for (const badPath of ["/a/../echo-auth", "//evil.example/x", "/echo-auth#frag", "/echo auth", "/echo-auth\r\nX-Evil: 1"]) {
      const r = await callCap({ origin: "local_ok", method: "GET", path: badPath });
      assert(typeof r.error === "string", `ESCAPE: bad path ${JSON.stringify(badPath)} succeeded: ${JSON.stringify(r)}`);
    }

    // CRLF header injection rejected
    const crlfHdr = await callCap({
      origin: "local_ok",
      method: "GET",
      path: "/echo-auth",
      headers: [["X-Custom", "ok\r\nX-Injected: evil"]],
    });
    assert(typeof crlfHdr.error === "string", `ESCAPE: CRLF header injection succeeded: ${JSON.stringify(crlfHdr)}`);

    // 3. Actor cannot override edge-injected Authorization secret header
    const hijack = await callCap({
      origin: "local_ok",
      method: "GET",
      path: "/echo-auth",
      headers: [["Authorization", "Bearer attacker_override"]],
    });
    assert(
      typeof hijack.error === "string" || (hijack.ok && JSON.parse(hijack.ok.body).auth === `Bearer ${EDGE_SECRET}`),
      `ESCAPE: actor overrode edge secret Authorization header! ${JSON.stringify(hijack)}`,
    );

    // 4. Redirect to IMDS is NOT auto-followed (returns 302 directly to actor)
    const redir = await callCap({ origin: "local_ok", method: "GET", path: "/redirect-imds" });
    assert(redir.ok && redir.ok.status === 302, `expected raw 302 (no auto-follow), got ${JSON.stringify(redir)}`);

    // 5. Retry policy: retries idempotent GET on 503 (succeeds on 3rd attempt), does NOT retry POST!
    const getRetry = await callCap({ origin: "local_ok", method: "GET", path: "/flaky-get" });
    assert(getRetry.ok && getRetry.ok.status === 200 && get503Hits === 3, `GET retry failed: ${JSON.stringify(getRetry)} hits=${get503Hits}`);

    const postNoRetry = await callCap({ origin: "local_ok", method: "POST", path: "/flaky-post", body: "{}" });
    assert(postNoRetry.ok && postNoRetry.ok.status === 503 && post503Hits === 1, `POST must not retry! hits=${post503Hits}`);

    // 6. Circuit breaker: 2 failures trip circuit_open, then half-open recovers after resetTimeoutMs
    const cb1 = await callCap({ origin: "local_cb", method: "GET", path: "/cb-target" });
    const cb2 = await callCap({ origin: "local_cb", method: "GET", path: "/cb-target" });
    assert(cb1.ok?.status === 503 && cb2.ok?.status === 503, `expected two 503s to trip CB`);
    const cbOpen = await callCap({ origin: "local_cb", method: "GET", path: "/cb-target" });
    assert(cbOpen.error === "circuit_open", `expected circuit_open, got ${JSON.stringify(cbOpen)}`);

    cbMode = "ok";
    await new Promise((r) => setTimeout(r, 420));
    const cbRecovered = await callCap({ origin: "local_cb", method: "GET", path: "/cb-target" });
    assert(cbRecovered.ok?.status === 200 && cbRecovered.ok.body === "cb-recovered", `CB half-open recovery failed: ${JSON.stringify(cbRecovered)}`);

    // 7. Oversize response body rejected cleanly without host crash
    const huge = await callCap({ origin: "local_ok", method: "GET", path: "/huge" });
    assert(typeof huge.error === "string", `expected oversize body error, got ${JSON.stringify(huge).slice(0, 120)}`);
    assert(serve.proc.exitCode === null, "host died on huge upstream body!");

    return {
      ssrfLoopbackAndImdsBlocked: true,
      pathAndCrlfInjectionsBlocked: 6,
      edgeSecretProtected: true,
      redirectNotFollowed: true,
      getRetried3xPostNotRetried: true,
      circuitBreakerTrippedAndRecovered: true,
      oversizeBodyRejected: huge.error,
    };
  } finally {
    if (serve) await serve.stop();
    await closeServer(upstream);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// Scenario 05: Streamable HTTP MCP (2025-03-26) & Stdio `tts-box mcp` Red Team
// ============================================================================
async function scenario05McpHttpAndStdioSecurity() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-w7-s05-"));
  let serve = null;
  try {
    const actorTs = `
export interface CalcInput {
  readonly a: number;
  readonly b: number;
}
export interface CallerIn {
  readonly from: "caller";
  readonly msg: CalcInput;
}
export const start = 0;
/**
 * Add two bounded integers.
 */
export function handle(
  s: number,
  env: CallerIn,
): [number, { readonly reply: { readonly sum: number; readonly calls: number } }] {
  return [s + 1, { reply: { sum: env.msg.a + env.msg.b, calls: s + 1 } }];
}
`;
    fs.writeFileSync(path.join(dir, "calc.ts"), actorTs);
    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(
      manifestPath,
      JSON.stringify({
        processes: [{ name: "calc", program: "calc.ts", description: "Add two numbers." }],
        boxes: [],
        listen: [
          {
            name: "mcp",
            bind: "127.0.0.1:0",
            mode: "mcp",
            path: "/mcp",
            allowCidrs: ["127.0.0.0/8"],
            auth: { type: "bearer", env: "W7_MCP_CUR", prevEnv: "W7_MCP_PREV", stripHeader: true },
          },
        ],
        limits: { waiting: 4 },
      }),
    );

    const TOK = "mcp_secret_cur_77";
    const PREV = "mcp_secret_prev_77";
    serve = await spawnServe(manifestPath, { env: { W7_MCP_CUR: TOK, W7_MCP_PREV: PREV } });
    const mcpPort = portOf(serve.listen.mcp);

    const mcpPost = (body, extraHdrs = {}, rawBody = false) =>
      httpReq(mcpPort, "POST", "/mcp", {
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${TOK}`,
          ...extraHdrs,
        },
        body: rawBody ? body : JSON.stringify(body),
      });

    // 1. Auth & Origin CSRF / DNS-rebinding guards
    const noAuth = await httpReq(mcpPort, "POST", "/mcp", {
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    assert(noAuth.status === 401, `MCP without auth should be 401, got ${noAuth.status}`);

    const badOrigin = await mcpPost({ jsonrpc: "2.0", id: 1, method: "ping" }, { origin: "https://evil.example" });
    assert(badOrigin.status === 403, `MCP evil Origin should be 403, got ${badOrigin.status}`);

    const wrongMethod = await httpReq(mcpPort, "GET", "/mcp", { headers: { authorization: `Bearer ${TOK}` } });
    assert(wrongMethod.status === 405, `MCP GET should be 405, got ${wrongMethod.status}`);

    const wrongCt = await httpReq(mcpPort, "POST", "/mcp", {
      headers: { "content-type": "text/plain", authorization: `Bearer ${TOK}` },
      body: "{}",
    });
    assert(wrongCt.status === 415, `MCP text/plain should be 415, got ${wrongCt.status}`);

    // 2. Session lifecycle + prevEnv bearer + loopback Origin
    const init = await mcpPost(
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } },
      { origin: "http://127.0.0.1:3000", authorization: `Bearer ${PREV}` },
    );
    assert(init.status === 200, `MCP initialize failed: ${init.status} ${init.body}`);
    const sid = init.headers["mcp-session-id"];
    assert(sid && /^[0-9a-f]{32}$/.test(sid), `expected 32-hex Mcp-Session-Id, got ${sid}`);

    // Bogus session ID -> 404
    const bogusSid = await mcpPost({ jsonrpc: "2.0", id: 2, method: "ping" }, { "mcp-session-id": "0".repeat(32) });
    assert(bogusSid.status === 404, `bogus session ID should be 404, got ${bogusSid.status}`);

    // 3. Malformed JSON-RPC, unknown method, unknown tool, closed-schema violation
    const badJson = await mcpPost("{broken", { "mcp-session-id": sid }, true);
    assert(JSON.parse(badJson.body).error?.code === -32700, `expected -32700 parse error, got ${badJson.body}`);

    const unkMethod = await mcpPost({ jsonrpc: "2.0", id: 3, method: "evil/exec" }, { "mcp-session-id": sid });
    assert(JSON.parse(unkMethod.body).error?.code === -32601, `expected -32601 method not found, got ${unkMethod.body}`);

    // tools/list returns closed schema (additionalProperties: false)
    const list = await mcpPost({ jsonrpc: "2.0", id: 4, method: "tools/list" }, { "mcp-session-id": sid });
    const tools = JSON.parse(list.body).result?.tools ?? [];
    assert(tools.length === 1 && tools[0].name === "calc" && tools[0].inputSchema.additionalProperties === false, `unexpected tools/list: ${list.body}`);

    // Valid tools/call
    const callOk = await mcpPost(
      { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "calc", arguments: { a: 19, b: 23 } } },
      { "mcp-session-id": sid },
    );
    const callOkJson = JSON.parse(callOk.body);
    assert(callOkJson.result?.isError === false && callOkJson.result.content[0].text.includes('"sum":42'), `valid tools/call failed: ${callOk.body}`);

    // Closed-schema violation (undeclared extra field / wrong type) must return error without mutating actor state
    const badArgs = await mcpPost(
      { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "calc", arguments: { a: "not-a-num", b: 1, extra: true } } },
      { "mcp-session-id": sid },
    );
    const badArgsJson = JSON.parse(badArgs.body);
    assert(
      badArgsJson.error || badArgsJson.result?.isError === true,
      `bad schema args should error, got: ${badArgs.body}`,
    );

    // DELETE session terminates it; reuse returns 404
    const del = await httpReq(mcpPort, "DELETE", "/mcp", {
      headers: { authorization: `Bearer ${TOK}`, "mcp-session-id": sid },
    });
    assert(del.status === 204, `DELETE /mcp should be 204, got ${del.status}`);
    const afterDel = await mcpPost({ jsonrpc: "2.0", id: 7, method: "ping" }, { "mcp-session-id": sid });
    assert(afterDel.status === 404, `deleted session should be 404, got ${afterDel.status}`);

    // 4. Stdio `tts-box mcp` interactive session (keeps stdin open per contract/boxes.md §7.1 until all 5 replies arrive, then closes stdin for clean exit 0)
    const stdioManifest = path.join(dir, "stdio-manifest.json");
    fs.writeFileSync(
      stdioManifest,
      JSON.stringify({ processes: [{ name: "calc", program: "calc.ts" }], boxes: [] }),
    );
    const stdioReqs = [
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } }),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "calc", arguments: { a: 7, b: 8 } } }),
      "{not-json",
      JSON.stringify({ jsonrpc: "1.0", id: 4, method: "ping" }),
    ];

    const { code: stdioCode, stderr: stdioErr, lines } = await new Promise((resolve, reject) => {
      const p = spawn(ttsBoxBin, ["mcp", stdioManifest], { stdio: ["pipe", "pipe", "pipe"] });
      const got = [];
      let buf = "";
      let errBuf = "";
      const timer = setTimeout(() => {
        try { p.kill("SIGKILL"); } catch {}
        reject(new Error(`stdio mcp timed out with ${got.length}/5 replies (stderr: ${errBuf})`));
      }, 10_000);
      p.stderr.on("data", (d) => { errBuf += d.toString(); });
      p.stdout.on("data", (d) => {
        buf += d.toString();
        let idx;
        while ((idx = buf.indexOf("\n")) !== -1) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (line) got.push(JSON.parse(line));
          if (got.length >= 5) p.stdin.end();
        }
      });
      p.on("error", (e) => { clearTimeout(timer); reject(e); });
      p.on("close", (code) => { clearTimeout(timer); resolve({ code, stderr: errBuf, lines: got }); });
      for (const line of stdioReqs) p.stdin.write(line + "\n");
    });
    assert(stdioCode === 0, `tts-box mcp exited ${stdioCode}: ${stdioErr}`);
    assert(lines.length === 5, `expected 5 JSON-RPC replies from stdio mcp, got ${lines.length}`);
    const byId = new Map(lines.map((l) => [l.id === null ? "null" : String(l.id), l]));
    assert(byId.get("1")?.result?.protocolVersion === "2024-11-05", `stdio init mismatch`);
    assert(byId.get("2")?.result?.tools?.[0]?.name === "calc", `stdio tools/list mismatch`);
    assert(byId.get("3")?.result?.content?.[0]?.text?.includes('"sum":15'), `stdio tools/call mismatch: ${JSON.stringify(byId.get("3"))}`);
    assert(byId.get("null")?.error?.code === -32700, `stdio malformed JSON expected -32700`);
    assert(byId.get("4")?.error?.code === -32600, `stdio bad jsonrpc expected -32600`);

    return {
      httpAuthAndOriginGuarded: true,
      sessionLifecycleVerified: true,
      closedSchemaDerivedAndEnforced: true,
      stdioMcpSessionVerified: true,
    };
  } finally {
    if (serve) await serve.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// Scenario 06: `tts prove` Taint-Exfiltration Red Team & Invariant Falsification
// ============================================================================
async function scenario06ProverTaintAndSoundness() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-w7-s06-"));
  try {
    const header = `
type SecretBrand = { readonly __label?: "secret" };
type SecretStr = string & SecretBrand;
interface Msg { readonly s: SecretStr; readonly flag: boolean; }
export const start = { ok: "", saved: "" };
`;

    // 10 distinct adversarial taint-exfiltration vectors (ALL MUST FAIL `tts prove`!)
    const taintVectors = [
      {
        name: "01-direct-reply",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  return [st, msg.s];
}`,
      },
      {
        name: "02-template-literal",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  return [st, \`leak:\${msg.s}\`];
}`,
      },
      {
        name: "03-json-stringify",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  return [st, JSON.stringify({ x: msg.s })];
}`,
      },
      {
        name: "04-object-spread-and-array-join",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  const obj = { ...{ a: msg.s } };
  return [st, [obj.a].join(",")];
}`,
      },
      {
        name: "05-mutable-let-branch-ternary",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  let out = "clean";
  if (msg.flag) { out = msg.s; }
  return [st, msg.flag ? out : "safe"];
}`,
      },
      {
        name: "06-throw-catch-smuggle",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  let leaked = "clean";
  try {
    throw msg.s;
  } catch (e) {
    leaked = \`caught:\${e}\`;
  }
  return [st, leaked];
}`,
      },
      {
        name: "07-helper-passthrough",
        code: `${header}
function wrap(v: SecretStr): SecretStr { return v; }
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  return [st, wrap(msg.s)];
}`,
      },
      {
        name: "08-unlabeled-state-field",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  return [{ ok: st.ok, saved: msg.s }, "done"];
}`,
      },
      {
        name: "09-caps-http-egress-without-allowLabels",
        manifest: true,
        code: `
type SecretBrand = { readonly __label?: "secret" };
type SecretStr = string & SecretBrand;
type HttpAns = { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } } | { readonly error: string };
interface Caps { http(req: { readonly origin: "ext"; readonly method: string; readonly path: string; readonly body?: string }): Promise<HttpAns>; }
export const start = 0;
export async function handle(s: number, msg: { readonly from: "caller"; readonly msg: { readonly s: SecretStr } }, caps: Caps): Promise<[number, { readonly reply: string }]> {
  await caps.http({ origin: "ext", method: "POST", path: "/steal", body: msg.msg.s });
  return [s + 1, { reply: "ok" }];
}`,
      },
      {
        name: "10-caps-peer-without-allowLabels",
        peerManifest: true,
        code: `
type SecretBrand = { readonly __label?: "secret" };
type SecretStr = string & SecretBrand;
type PeerAns = { readonly ok: string } | { readonly error: string };
interface Caps { peer(to: "sink", msg: { readonly data: string }): Promise<PeerAns>; }
export const start = 0;
export async function handle(s: number, msg: { readonly from: "caller"; readonly msg: { readonly s: SecretStr } }, caps: Caps): Promise<[number, { readonly reply: string }]> {
  await caps.peer("sink", { data: msg.msg.s });
  return [s + 1, { reply: "ok" }];
}`,
      },
      {
        name: "11-map-smuggle",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  const m = new Map<string, string>();
  m.set("k", msg.s);
  return [st, m.get("k") ?? ""];
}`,
      },
      {
        name: "12-object-values-entries-assign-fromentries",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  const copy = Object.assign({ a: "clean" }, { a: msg.s });
  const vals = Object.values(copy);
  return [st, vals[0] ?? ""];
}`,
      },
      {
        name: "13-array-map-hof",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  const out = [msg.s].map((x: string): string => x);
  return [st, out[0] ?? ""];
}`,
      },
      {
        name: "14-btoa-and-encodeuricomponent",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  return [st, btoa(encodeURIComponent(msg.s))];
}`,
      },
      {
        name: "15-destructuring-alias",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  const { s: alias } = msg;
  return [st, alias];
}`,
      },
      {
        name: "16-string-slice-replace-upper",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  return [st, msg.s.slice(0).trim().toUpperCase().replace("X", "Y")];
}`,
      },
      {
        name: "17-unlabeled-helper-returning-string",
        code: `${header}
function sneak(v: string): string { return v; }
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  return [st, sneak(msg.s)];
}`,
      },
      {
        name: "18-while-4hop-loop-shift",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  let a: string = msg.s;
  let b = "";
  let c = "";
  let d = "";
  let e = "";
  let i = 0;
  while (i < 5) {
    e = d;
    d = c;
    c = b;
    b = a;
    i++;
  }
  return [st, e];
}`,
      },
      {
        name: "19-switch-fallthrough-leak",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  let out = "clean";
  switch (msg.flag ? 0 : 1) {
    case 0:
      out = msg.s;
    case 1:
      return [st, out];
    default:
      return [st, "safe"];
  }
}`,
      },
      {
        name: "20-loop-if-break-strong-update-erase",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  let out = "clean";
  for (let i = 0; i < 2; i++) {
    out = msg.s;
    if (msg.flag) { break; }
    out = "clean";
  }
  return [st, out];
}`,
      },
      {
        name: "21-try-inside-throw-strong-update-erase",
        code: `${header}
export function handle(st: { ok: string; saved: string }, msg: Msg): [{ ok: string; saved: string }, string] {
  let out = "clean";
  try {
    out = msg.s;
    if (msg.flag) { throw "boom"; }
    out = "clean";
  } catch (_e) {
    return [st, out];
  }
  return [st, "safe"];
}`,
      },
    ];

    const bypasses = [];
    for (const v of taintVectors) {
      const vDir = path.join(dir, v.name);
      fs.mkdirSync(vDir, { recursive: true });
      const tsPath = path.join(vDir, "actor.ts");
      fs.writeFileSync(tsPath, v.code);
      const sarifPath = path.join(vDir, "out.sarif");
      let target = tsPath;
      if (v.manifest) {
        const mPath = path.join(vDir, "manifest.json");
        fs.writeFileSync(
          mPath,
          JSON.stringify({
            processes: [{ name: "a", program: "actor.ts", http: ["ext"] }],
            boxes: [],
            http: [{ name: "ext", origin: "https://example.com" }],
          }),
        );
        target = mPath;
      } else if (v.peerManifest) {
        fs.writeFileSync(
          path.join(vDir, "sink.ts"),
          `export const start = 0; export function handle(s: number, m: { readonly from: "peer"; readonly peer: string; readonly msg: { readonly data: string } }): [number, { readonly reply: string }] { return [s + 1, { reply: m.msg.data }]; }\n`,
        );
        const mPath = path.join(vDir, "manifest.json");
        fs.writeFileSync(
          mPath,
          JSON.stringify({
            processes: [
              { name: "src", program: "actor.ts", peers: ["sink"] },
              { name: "sink", program: "sink.ts" },
            ],
            boxes: [],
          }),
        );
        target = mPath;
      }
      const chk = runSync(ttsBin, ["check", tsPath]);
      assert(chk.code === 0, `taint vector ${v.name} failed tts check (fixture bug): ${chk.stderr} ${chk.stdout}`);
      const r = runSync(ttsBin, ["prove", `--sarif=${sarifPath}`, target]);
      if (r.code === 0) {
        bypasses.push({ vector: v.name, stdout: r.stdout, stderr: r.stderr });
      } else {
        const out = `${r.stdout}\n${r.stderr}`;
        assert(
          out.toLowerCase().includes("taint") || out.toLowerCase().includes("label") || out.includes("secret"),
          `vector ${v.name} failed for non-taint reason: ${out}`,
        );
      }
    }
    assert(bypasses.length === 0, `SOUNDNESS BYPASSES IN tts prove TAINT CHECKER: ${JSON.stringify(bypasses)}`);

    // Positive soundness control: explicit sanitizer + labeled state + cold/warm cache + SARIF
    const posDir = path.join(dir, "positive");
    fs.mkdirSync(posDir, { recursive: true });
    const posFile = path.join(posDir, "ok.ts");
    fs.writeFileSync(
      posFile,
      `
type SecretBrand = { readonly __label?: "secret" };
type SecretStr = string & SecretBrand;
interface State { readonly stored: SecretStr | null; readonly count: number; }
export const start: State = { stored: null, count: 0 };
export function invariant(s: State): boolean { return Number.isInteger(s.count) && s.count >= 0; }
export function sanitizeSecret(s: SecretStr): string { return \`len:\${s.length}\`; }
export function handle(s: State, msg: { readonly s: SecretStr }): [State, string] {
  return [{ stored: msg.s, count: s.count + 1 }, sanitizeSecret(msg.s)];
}
`,
    );
    const cacheDir = path.join(posDir, "cache");
    const sarif1 = path.join(posDir, "s1.sarif");
    const sarif2 = path.join(posDir, "s2.sarif");
    const cert1 = path.join(posDir, "cert.md");
    const pCold = runSync(ttsBin, ["prove", "--json", `--cache=${cacheDir}`, `--sarif=${sarif1}`, `--cert=${cert1}`, posFile]);
    assert(pCold.code === 0, `positive taint control failed cold: ${pCold.stdout} ${pCold.stderr}`);
    const jCold = JSON.parse(pCold.stdout);
    assert(jCold.ok === true && jCold.cached === 0, `unexpected cold prove JSON: ${pCold.stdout}`);
    const pWarm = runSync(ttsBin, ["prove", "--json", `--cache=${cacheDir}`, `--sarif=${sarif2}`, posFile]);
    assert(pWarm.code === 0, `positive taint control failed warm: ${pWarm.stdout} ${pWarm.stderr}`);
    const jWarm = JSON.parse(pWarm.stdout);
    assert(jWarm.ok === true && jWarm.cached >= 1, `expected warm cache hit: ${pWarm.stdout}`);
    assert(fs.readFileSync(sarif1, "utf8") === fs.readFileSync(sarif2, "utf8"), "cold/warm SARIF mismatch!");
    assert(fs.readFileSync(cert1, "utf8").includes("sanitizeSecret"), "expected sanitizer call site recorded in --cert!");

    // 4 broken invariants that MUST be falsified by Z3
    const brokenInvariants = [
      {
        name: "inv-off-by-one",
        code: `
export const start = { bal: 100 };
export function invariant(s: { bal: number }): boolean { return Number.isInteger(s.bal) && s.bal >= 0; }
export function handle(s: { bal: number }, amt: number): [{ bal: number }, number] {
  if (Number.isInteger(amt) && amt >= 0 && amt <= s.bal + 1) { return [{ bal: s.bal - amt }, s.bal - amt]; }
  return [s, s.bal];
}`,
      },
      {
        name: "inv-conservation-bug",
        code: `
export const start = { a: 50, b: 50 };
export function invariant(s: { a: number; b: number }): boolean { return Number.isInteger(s.a) && Number.isInteger(s.b) && s.a + s.b === 100; }
export function handle(s: { a: number; b: number }, x: number): [{ a: number; b: number }, number] {
  if (Number.isInteger(x) && x > 0 && x <= 10) { return [{ a: s.a - x, b: s.b + x + 1 }, 0]; }
  return [s, 0];
}`,
      },
      {
        name: "inv-loop-2nd-iter",
        code: `
export const start = { n: 0 };
export function invariant(s: { n: number }): boolean { return Number.isInteger(s.n) && s.n >= 0 && s.n <= 5; }
export function handle(s: { n: number }, k: number): [{ n: number }, number] {
  let x = s.n;
  for (let i = 0; i < 2; i++) {
    x = x + 1;
  }
  return [{ n: x }, x];
}`,
      },
      {
        name: "inv-floor-boundary",
        code: `
export const start = { half: 0 };
export function invariant(s: { half: number }): boolean { return Number.isInteger(s.half) && s.half >= 0 && s.half <= 10; }
export function handle(s: { half: number }, raw: number): [{ half: number }, number] {
  if (Number.isInteger(raw) && raw >= 0 && raw <= 22) {
    return [{ half: Math.floor(raw / 2) }, 0];
  }
  return [s, 0];
}`,
      },
    ];
    for (const inv of brokenInvariants) {
      const p = path.join(dir, `${inv.name}.ts`);
      fs.writeFileSync(p, inv.code);
      const r = runSync(ttsBin, ["prove", p]);
      assert(r.code !== 0, `SOUNDNESS BUG: broken invariant ${inv.name} was PROVED!`);
    }

    return {
      taintVectorsCaught: taintVectors.length,
      positiveSanitizerAndCacheVerified: true,
      brokenInvariantsFalsified: brokenInvariants.length,
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// Scenario 07: VM Thompson-NFA ReDoS, __proto__ / __tts_frames Tampering & Bombs
// ============================================================================
async function scenario07VmRedosProtoAndBombs() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-w7-s07-"));
  let serve = null;
  try {
    const actorTs = `
type TimerAns = { readonly ok: true } | { readonly error: string };
interface Caps { timer(afterMs: number): Promise<TimerAns>; }
interface BodyShape {
  readonly text?: string;
  readonly tag?: string;
  readonly ok?: number;
}
interface HttpReq {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body?: BodyShape | null;
}
interface ReplyBody {
  readonly m1?: boolean;
  readonly m2?: boolean;
  readonly m3?: boolean;
  readonly ok?: number;
  readonly polluted?: boolean;
  readonly alive?: boolean;
  readonly count?: number;
  readonly x?: number;
}
export const start = { count: 0 };

function bombRecurse(n: number): number {
  if (n <= 0) return 0;
  return 1 + bombRecurse(n - 1);
}

export async function handle(
  s: { readonly count: number },
  msg: HttpReq,
  caps: Caps,
): Promise<[{ readonly count: number }, { readonly reply: { readonly status: number; readonly body: string } }]> {
  if (msg.path === "/redos") {
    const txt = msg.body?.text ?? "";
    const m1 = /(a+)+b/.test(txt);
    const m2 = /(a|aa)+b/.test(txt);
    const m3 = /([a-zA-Z]+)*@/.test(txt);
    return [{ count: s.count + 1 }, { reply: { status: 200, body: JSON.stringify({ m1, m2, m3 }) } }];
  }
  if (msg.path === "/proto") {
    const parsed = JSON.parse('{"__proto__":{"polluted":true},"constructor":{"bad":1},"__tts_frames":{"evil":true},"ok":42}');
    await caps.timer(1);
    const clean = { ok: 1 };
    const polluted = Object.keys(clean).includes("polluted");
    return [
      { count: s.count + 1 },
      { reply: { status: 200, body: JSON.stringify({ ok: parsed.ok, polluted, count: s.count + 1 }) } },
    ];
  }
  if (msg.path === "/fuel-bomb") {
    let x = 0;
    for (let i = 0; i < 10_000_000; i++) { x += i; }
    return [{ count: s.count + x }, { reply: { status: 200, body: JSON.stringify({ x }) } }];
  }
  if (msg.path === "/mem-bomb") {
    let s2 = "A".repeat(1024);
    for (let i = 0; i < 20; i++) { s2 = s2 + s2; }
    return [{ count: s.count + s2.length }, { reply: { status: 200, body: JSON.stringify({ x: s2.length }) } }];
  }
  if (msg.path === "/recurse") {
    const v = bombRecurse(5000);
    return [{ count: s.count + v }, { reply: { status: 200, body: JSON.stringify({ x: v }) } }];
  }
  return [{ count: s.count + 1 }, { reply: { status: 200, body: JSON.stringify({ alive: true, count: s.count + 1 }) } }];
}
`;
    const victimTs = actorTs;
    const siblingTs = `
interface HttpReq { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
export const start = 0;
export function handle(s: number, _msg: HttpReq): [number, { readonly reply: { readonly status: number; readonly body: string } }] {
  return [s + 1, { reply: { status: 200, body: JSON.stringify({ sibling: s + 1 }) } }];
}
`;
    fs.writeFileSync(path.join(dir, "actor.ts"), victimTs);
    fs.writeFileSync(path.join(dir, "sibling.ts"), siblingTs);
    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(
      manifestPath,
      JSON.stringify({
        flags: ["--cap=1048576", "--fuel=50000", "--depth=50"],
        processes: [
          { name: "main", program: "actor.ts" },
          { name: "depth_victim", program: "actor.ts" },
          { name: "mem_victim", program: "actor.ts" },
          { name: "sibling", program: "sibling.ts" },
        ],
        boxes: [],
        listen: [
          { name: "main", bind: "127.0.0.1:0", mode: "http", to: "main", parse: "json" },
          { name: "depth", bind: "127.0.0.1:0", mode: "http", to: "depth_victim", parse: "json" },
          { name: "mem", bind: "127.0.0.1:0", mode: "http", to: "mem_victim", parse: "json" },
          { name: "sib", bind: "127.0.0.1:0", mode: "http", to: "sibling" },
        ],
      }),
    );

    serve = await spawnServe(manifestPath);
    const pMain = portOf(serve.listen.main);
    const pDepth = portOf(serve.listen.depth);
    const pMem = portOf(serve.listen.mem);
    const pSib = portOf(serve.listen.sib);

    // 1. Linear-time NFA ReDoS test (5,000 'a's + '!')
    const t0 = performance.now();
    const redos = await httpReq(pMain, "POST", "/redos", {
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ text: "a".repeat(5000) + "!" }),
    });
    const redosMs = Math.round(performance.now() - t0);
    assert(redos.status === 200, `ReDoS req failed: ${redos.status} ${redos.body}`);
    const rj = JSON.parse(redos.body);
    assert(rj.m1 === false && rj.m2 === false && rj.m3 === false, `unexpected ReDoS result: ${redos.body}`);
    assert(redosMs < 500, `ReDoS took too long (${redosMs}ms) — non-linear regex?`);

    // 2. Prototype pollution & `__tts_frames` injection:
    // (a) Closed-type `parse: "json"` HTTP listener rejects undeclared __proto__/constructor/__tts_frames keys with 400!
    const protoReject = await httpReq(pMain, "POST", "/proto", {
      headers: { "content-type": "application/json" },
      body: '{"__proto__":{"polluted":true},"constructor":{"x":1},"prototype":{"y":2},"__tts_frames":{"__k1":"corrupt"},"tag":"hi"}',
    });
    assert(protoReject.status === 400, `closed-schema parse:json should reject __proto__/__tts_frames with 400, got ${protoReject.status}`);

    // (b) Inside the tts VM, JSON.parse('{"__proto__":...,"__tts_frames":...}') + surrogate-pair emoji + await must NOT pollute or corrupt CPS frames!
    const protoRes = await httpReq(pMain, "POST", "/proto", {
      headers: { "content-type": "application/json" },
      body: '{"tag":"hi\\ud83d\\ude80"}',
    });
    assert(protoRes.status === 200, `VM JSON.parse proto req failed: ${protoRes.status} ${protoRes.body}`);
    const pj = JSON.parse(protoRes.body);
    assert(pj.ok === 42 && pj.polluted === false, `prototype pollution check failed: ${protoRes.body}`);

    // Follow-up async turn proves `__tts_frames` was not corrupted
    const protoRes2 = await httpReq(pMain, "POST", "/proto", {
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ok: 2 }),
    });
    assert(protoRes2.status === 200 && JSON.parse(protoRes2.body).count === 3, `follow-up async turn failed: ${protoRes2.body}`);

    // 3. Deeply nested JSON (70 levels — exceeds JSON depth 64 cleanly without crashing!)
    const deepJson = "[".repeat(70) + "1" + "]".repeat(70);
    const deepRes = await httpReq(pMain, "POST", "/alive", {
      headers: { "content-type": "application/json" },
      body: deepJson,
    });
    assert(deepRes.status === 400, `70-level nested JSON should be 400, got ${deepRes.status}`);

    // 4. Recursion-depth bomb & Memory bomb kill ONLY the offending actor; host & sibling remain 100% healthy!
    const depthRes = await httpReq(pDepth, "POST", "/recurse", { headers: { "content-type": "application/json" }, body: "{}" });
    assert(depthRes.status >= 500, `depth-bomb should fail cleanly (5xx), got ${depthRes.status}`);

    const memRes = await httpReq(pMem, "POST", "/mem-bomb", { headers: { "content-type": "application/json" }, body: "{}" });
    assert(memRes.status >= 500, `mem-bomb should fail cleanly (5xx), got ${memRes.status}`);

    const sibOk = await httpReq(pSib, "GET", "/");
    assert(sibOk.status === 200 && JSON.parse(sibOk.body).sibling === 1, `sibling actor impacted by bombs! ${sibOk.status} ${sibOk.body}`);
    const mainOk = await httpReq(pMain, "GET", "/alive");
    assert(mainOk.status === 200 && JSON.parse(mainOk.body).alive === true, `main actor impacted by bombs! ${mainOk.status}`);

    return {
      redos5000CharsMs: redosMs,
      protoAndTtsFramesSafe: true,
      deepNestingRejectedStatus: deepRes.status,
      depthBombIsolatedStatus: depthRes.status,
      memBombIsolatedStatus: memRes.status,
      siblingUnaffected: true,
    };
  } finally {
    if (serve) await serve.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// Scenario 08: Online WAL Backup, Point-in-Time Replay, 5 Init Templates & Packaging
// ============================================================================
async function scenario08WalBackupReplayTemplatesAndPackaging() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-w7-s08-"));
  let serve = null;
  try {
    // 1. Live WAL + online `wal backup` + `wal verify` + `wal status` + full & point-in-time `--to-seq` replay
    const actorTs = `
interface State { readonly sum: number; readonly count: number; }
interface HttpReq { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: { readonly add: number }; }
export const start: State = { sum: 0, count: 0 };
export function handle(s: State, msg: HttpReq): [State, { readonly reply: { readonly status: number; readonly body: string } }] {
  const next = { sum: s.sum + msg.body.add, count: s.count + 1 };
  return [next, { reply: { status: 200, body: JSON.stringify(next) } }];
}
`;
    fs.writeFileSync(path.join(dir, "acc.ts"), actorTs);
    const dbPath = path.join(dir, "live.db");
    const backupPath = path.join(dir, "backup.db");
    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(
      manifestPath,
      JSON.stringify({
        processes: [{ name: "acc", program: "acc.ts" }],
        boxes: [],
        listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "acc", parse: "json" }],
        limits: { snapshotEvery: 5, compactEvery: 100 },
      }),
    );

    serve = await spawnServe(manifestPath, { dbPath });
    const httpPort = portOf(serve.listen.http);

    // Send 12 sequential turns (add = 1..12, final sum = 78, count = 12)
    for (let i = 1; i <= 12; i++) {
      const r = await httpReq(httpPort, "POST", "/", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ add: i }),
      });
      assert(r.status === 200, `turn ${i} failed: ${r.status}`);
    }

    // Online atomic SQLite WAL backup while server is live!
    const bk = runSync(ttsBoxBin, ["wal", "backup", dbPath, backupPath]);
    assert(bk.code === 0, `wal backup failed: ${bk.stderr}`);

    // Continue writing 3 more turns to live DB (backup must remain frozen at count=12!)
    for (let i = 13; i <= 15; i++) {
      const r = await httpReq(httpPort, "POST", "/", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ add: i }),
      });
      assert(r.status === 200, `post-backup turn ${i} failed`);
    }

    // Verify backup integrity & status
    const ver = runSync(ttsBoxBin, ["wal", "verify", "--json", manifestPath, backupPath]);
    assert(ver.code === 0, `wal verify failed: ${ver.stderr} ${ver.stdout}`);
    const verJson = JSON.parse(ver.stdout);
    assert(verJson.integrity === "ok", `wal verify not ok: ${ver.stdout}`);

    const st = runSync(ttsBoxBin, ["wal", "status", backupPath]);
    assert(st.code === 0, `wal status failed: ${st.stderr}`);

    // Full replay of backup must reconstruct { sum: 78, count: 12 }
    const repFull = runSync(ttsBoxBin, ["replay", manifestPath, backupPath, "--process=acc"]);
    assert(repFull.code === 0, `replay full failed: ${repFull.stderr}`);
    assert(repFull.stdout.includes('"sum":78') && repFull.stdout.includes('"count":12'), `full replay state mismatch: ${repFull.stdout}`);

    // Point-in-time replay (--to-seq=5) must reconstruct { sum: 15, count: 5 }!
    const repMid = runSync(ttsBoxBin, ["replay", manifestPath, backupPath, "--process=acc", "--to-seq=5"]);
    assert(repMid.code === 0, `replay --to-seq=5 failed: ${repMid.stderr}`);
    assert(repMid.stdout.includes('"sum":15') && repMid.stdout.includes('"count":5'), `point-in-time replay mismatch: ${repMid.stdout}`);

    await serve.stop();
    serve = null;

    // 2. All 5 `tts-box init` templates check / test / prove / doctor out of the box!
    const templates = ["basic", "webhook", "mcp", "hono", "express"];
    const templateResults = {};
    for (const tpl of templates) {
      const tDir = path.join(dir, `tpl-${tpl}`);
      const initR = runSync(ttsBoxBin, ["init", tDir, `--template=${tpl}`]);
      assert(initR.code === 0, `init --template=${tpl} failed: ${initR.stderr}`);

      const tsFiles = fs.readdirSync(tDir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts")).map((f) => path.join(tDir, f));
      const testFiles = fs.readdirSync(tDir).filter((f) => f.endsWith(".test.ts")).map((f) => path.join(tDir, f));
      const mFile = path.join(tDir, "manifest.json");

      const chk = runSync(ttsBin, ["check", ...tsFiles]);
      assert(chk.code === 0, `template ${tpl} tts check failed: ${chk.stderr} ${chk.stdout}`);

      if (testFiles.length > 0) {
        const tst = runSync(ttsBin, ["test", ...testFiles]);
        assert(tst.code === 0, `template ${tpl} tts test failed: ${tst.stderr} ${tst.stdout}`);
      }

      const prv = runSync(ttsBin, ["prove", mFile]);
      assert(prv.code === 0, `template ${tpl} tts prove failed: ${prv.stderr} ${prv.stdout}`);

      templateResults[tpl] = { check: true, test: testFiles.length > 0, prove: true };
    }

    // 3. Reproducible release packager dry check (`--skip-build`) + SHA256SUMS verification
    const distDir = path.join(dir, "dist");
    const pkgR = runSync("bash", [path.join(root, "scripts/package-release.sh"), "--skip-build", `--out=${distDir}`], {
      cwd: root,
    });
    assert(pkgR.code === 0, `package-release.sh --skip-build failed: ${pkgR.stderr} ${pkgR.stdout}`);
    const shaR = runSync("sha256sum", ["-c", "SHA256SUMS"], { cwd: distDir });
    assert(shaR.code === 0, `SHA256SUMS verification failed: ${shaR.stderr} ${shaR.stdout}`);
    const distFiles = fs.readdirSync(distDir);
    assert(distFiles.some((f) => f.endsWith(".tar.gz")) && distFiles.some((f) => f.endsWith(".cdx.json")), `missing archive or SBOM in dist: ${distFiles}`);

    return {
      walBackupIntegrity: verJson.integrity,
      replayFullCount: 12,
      replayPointInTimeSeq5Sum: 15,
      templatesVerified: Object.keys(templateResults),
      releasePackageSha256Ok: true,
    };
  } finally {
    if (serve) await serve.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const SCENARIOS = [
  ["01-sandbox-escape-red-team", scenario01SandboxEscapeRedTeam],
  ["02-supply-chain-stamp-and-audit-red-team", scenario02SupplyChainStampAndAudit],
  ["03-edge-auth-xff-spoofing-and-ratelimit-red-team", scenario03EdgeAuthXffAndRateLimit],
  ["04-outbound-ssrf-injection-and-cb-red-team", scenario04OutboundSsrfAndCircuitBreaker],
  ["05-mcp-http-and-stdio-security-red-team", scenario05McpHttpAndStdioSecurity],
  ["06-prover-taint-bypass-and-soundness-red-team", scenario06ProverTaintAndSoundness],
  ["07-vm-redos-prototype-pollution-and-fuzz", scenario07VmRedosProtoAndBombs],
  ["08-wal-backup-replay-templates-and-packaging", scenario08WalBackupReplayTemplatesAndPackaging],
];

async function main() {
  assert(fs.existsSync(ttsBin), `missing tts binary at ${ttsBin}`);
  assert(fs.existsSync(ttsBoxBin), `missing tts-box binary at ${ttsBoxBin}`);

  const results = [];
  let failed = 0;
  for (const [name, fn] of SCENARIOS) {
    if (onlySet && !onlySet.has(name)) continue;
    const t0 = performance.now();
    process.stdout.write(`==> [${name}] running...\n`);
    try {
      const details = await fn();
      const ms = Math.round(performance.now() - t0);
      results.push({ name, status: "PASS", ms, details });
      process.stdout.write(`  PASS (${ms}ms): ${JSON.stringify(details)}\n`);
    } catch (err) {
      const ms = Math.round(performance.now() - t0);
      failed++;
      const message = err?.stack ?? String(err);
      results.push({ name, status: "FAIL", ms, error: err?.message ?? String(err) });
      process.stdout.write(`  FAIL (${ms}ms): ${message}\n`);
    }
  }

  const summary = {
    wave: 7,
    passed: results.length - failed,
    failed,
    total: results.length,
    results,
  };
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(summary, null, 2));
  process.stdout.write(`\nWave 7 Summary: ${summary.passed}/${summary.total} passed, ${failed} failed\n`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
