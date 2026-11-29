#!/usr/bin/env node
// Wave 4 End-to-End Multi-Tier Production Apps & Strict `tts` Policy Ergonomics Gauntlet
// Tests the full two-tier `trusted-ts` architecture:
//   Z3/taint-verified `tts` policy actors (Caps.kv, Caps.crypto, Caps.http, Caps.peer, Caps.timer,
//   streamBox, manifest.schedule, --db WAL + SIGKILL recovery + wal verify + doctor + /metrics +
//   supervision restart) coordinating MULTIPLE isolated `tts-box` stacks simultaneously,
//   plus a real-world strict `tts` policy authoring & diagnostics audit.

import { spawn, spawnSync } from "node:child_process";
import dgram from "node:dgram";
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
    error: r.error ? String(r.error) : null,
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
      throw new Error(`tts-box exited early (${proc.exitCode}): ${stderrBuf.join("").slice(0, 800)}`);
    }
    if (fs.existsSync(file)) {
      const txt = fs.readFileSync(file, "utf8").trim();
      if (txt) {
        try {
          return JSON.parse(txt);
        } catch {}
      }
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error(`timed out waiting for listen file (${stderrBuf.join("").slice(0, 600)})`);
}

function httpReq(port, method, urlPath, { headers = {}, body = null, timeoutMs = 20_000 } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const hdrs = { ...headers };
    if (body !== null && hdrs["content-length"] === undefined) {
      hdrs["content-length"] = String(Buffer.isBuffer(body) ? body.length : Buffer.byteLength(body));
    }
    const req = http.request(
      { host: "127.0.0.1", port, method, path: urlPath, headers: hdrs, timeout: timeoutMs },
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

function buildBox(dir, name, specs, adapterCode, appFiles = {}) {
  const src = path.join(dir, `${name}-src`);
  const inst = path.join(dir, `${name}-inst`);
  fs.mkdirSync(src, { recursive: true });
  const adapterTmp = path.join(dir, `${name}-adapter.mjs`);
  fs.writeFileSync(adapterTmp, adapterCode);
  writeFiles(src, appFiles);
  let add = runSync(ttsBoxBin, ["add", src, ...specs, `--adapter=${adapterTmp}`]);
  if (add.code !== 0) {
    add = runSync(ttsBoxBin, ["add", src, ...specs, `--adapter=${adapterTmp}`, "--before=0d"]);
  }
  if (add.code !== 0) throw new Error(`add ${name} failed: ${add.stderr || add.stdout}`);
  const stamp = add.stdout.trim();
  const aud = runSync(ttsBoxBin, ["audit", "--offline", src]);
  if (aud.code !== 0) throw new Error(`audit ${name} failed: ${aud.stderr || aud.stdout}`);
  const ins = runSync(ttsBoxBin, ["install", src, inst]);
  if (ins.code !== 0) throw new Error(`install ${name} failed: ${ins.stderr || ins.stdout}`);
  return { src, inst, stamp };
}

// ============================================================================
// Local Wire-Protocol Servers (Postgres v3, SMTP, Upstream LLM HTTP, Decoys)
// ============================================================================

function pgMsg(typeChar, payload) {
  const out = Buffer.alloc(5 + payload.length);
  out[0] = typeChar.charCodeAt(0);
  out.writeInt32BE(4 + payload.length, 1);
  payload.copy(out, 5);
  return out;
}
function pgStr(s) {
  return Buffer.concat([Buffer.from(s, "utf8"), Buffer.from([0])]);
}
function startMockPostgres() {
  return new Promise((resolve) => {
    const queries = [];
    const srv = net.createServer((sock) => {
      let startupDone = false;
      let buf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length > 0) {
          if (!startupDone) {
            if (buf.length < 4) return;
            const len = buf.readInt32BE(0);
            if (buf.length < len) return;
            const frame = buf.subarray(0, len);
            buf = buf.subarray(len);
            if (frame.readInt32BE(4) === 80877103) {
              sock.write(Buffer.from("N"));
              continue;
            }
            startupDone = true;
            const authOk = Buffer.alloc(4);
            const bkd = Buffer.alloc(8);
            sock.write(Buffer.concat([
              pgMsg("R", authOk),
              pgMsg("S", Buffer.concat([pgStr("server_version"), pgStr("16.4")])),
              pgMsg("S", Buffer.concat([pgStr("client_encoding"), pgStr("UTF8")])),
              pgMsg("K", bkd),
              pgMsg("Z", Buffer.from("I")),
            ]));
            continue;
          }
          if (buf.length < 5) return;
          const mtype = String.fromCharCode(buf[0]);
          const mlen = buf.readInt32BE(1);
          if (buf.length < 1 + mlen) return;
          const body = buf.subarray(5, 1 + mlen);
          buf = buf.subarray(1 + mlen);
          if (mtype === "X") { sock.end(); return; }
          if (mtype === "Q") {
            queries.push(body.toString("utf8").replace(/\0$/, "").trim());
            const rowDesc = Buffer.concat([
              Buffer.from([0, 2]),
              pgStr("id"), Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 23, 0, 4, 255, 255, 255, 255, 0, 0]),
              pgStr("title"), Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 255, 255, 255, 255, 255, 255, 0, 0]),
            ]);
            const v1 = Buffer.from("101");
            const v2 = Buffer.from("pg-protected-row");
            const dr = Buffer.alloc(2 + 4 + v1.length + 4 + v2.length);
            dr.writeInt16BE(2, 0);
            dr.writeInt32BE(v1.length, 2); v1.copy(dr, 6);
            dr.writeInt32BE(v2.length, 6 + v1.length); v2.copy(dr, 10 + v1.length);
            sock.write(Buffer.concat([pgMsg("T", rowDesc), pgMsg("D", dr), pgMsg("C", pgStr("SELECT 1")), pgMsg("Z", Buffer.from("I"))]));
          } else if (mtype === "P") {
            const n1 = body.indexOf(0), n2 = body.indexOf(0, n1 + 1);
            queries.push(body.subarray(n1 + 1, n2).toString("utf8"));
            sock.write(pgMsg("1", Buffer.alloc(0)));
          } else if (mtype === "B") {
            sock.write(pgMsg("2", Buffer.alloc(0)));
          } else if (mtype === "D") {
            const rowDesc = Buffer.concat([
              Buffer.from([0, 2]),
              pgStr("id"), Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 23, 0, 4, 255, 255, 255, 255, 0, 0]),
              pgStr("title"), Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 255, 255, 255, 255, 255, 255, 0, 0]),
            ]);
            sock.write(pgMsg("T", rowDesc));
          } else if (mtype === "E") {
            const v1 = Buffer.from("101"), v2 = Buffer.from("pg-protected-row");
            const dr = Buffer.alloc(2 + 4 + v1.length + 4 + v2.length);
            dr.writeInt16BE(2, 0);
            dr.writeInt32BE(v1.length, 2); v1.copy(dr, 6);
            dr.writeInt32BE(v2.length, 6 + v1.length); v2.copy(dr, 10 + v1.length);
            sock.write(Buffer.concat([pgMsg("D", dr), pgMsg("C", pgStr("SELECT 1"))]));
          } else if (mtype === "S") {
            sock.write(pgMsg("Z", Buffer.from("I")));
          }
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => resolve({ port: srv.address().port, queries, close: () => new Promise((r) => srv.close(r)) }));
  });
}

function startMockSmtp() {
  return new Promise((resolve) => {
    const messages = [];
    const srv = net.createServer((sock) => {
      let inData = false;
      let cur = "";
      let buf = "";
      sock.write("220 wave4.local ESMTP ready\r\n");
      sock.on("data", (c) => {
        buf += c.toString("utf8");
        while (true) {
          if (inData) {
            const endIdx = buf.indexOf("\r\n.\r\n");
            if (endIdx === -1) return;
            cur += buf.slice(0, endIdx);
            buf = buf.slice(endIdx + 5);
            messages.push(cur);
            cur = "";
            inData = false;
            sock.write("250 2.0.0 OK queued\r\n");
            continue;
          }
          const nl = buf.indexOf("\r\n");
          if (nl === -1) return;
          const line = buf.slice(0, nl);
          buf = buf.slice(nl + 2);
          const up = line.toUpperCase();
          if (up.startsWith("EHLO") || up.startsWith("HELO")) sock.write("250-wave4.local\r\n250 SIZE 1048576\r\n");
          else if (up.startsWith("MAIL FROM") || up.startsWith("RCPT TO") || up.startsWith("RSET") || up.startsWith("NOOP")) sock.write("250 OK\r\n");
          else if (up === "DATA") { inData = true; sock.write("354 End data with <CR><LF>.<CR><LF>\r\n"); }
          else if (up === "QUIT") { sock.write("221 Bye\r\n"); sock.end(); return; }
          else sock.write("250 OK\r\n");
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => resolve({ port: srv.address().port, messages, close: () => new Promise((r) => srv.close(r)) }));
  });
}

function startMockUpstreamLlm() {
  return new Promise((resolve) => {
    const seenKeys = [];
    const srv = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        seenKeys.push(req.headers["x-api-key"] ?? null);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, model: "gpt-edge-mock", echo: body }));
      });
    });
    srv.listen(0, "127.0.0.1", () => resolve({ port: srv.address().port, seenKeys, close: () => new Promise((r) => srv.close(r)) }));
  });
}

function startDecoys() {
  return new Promise((resolve) => {
    const tcp = net.createServer((s) => s.end("DECOY"));
    const udp = dgram.createSocket("udp4");
    tcp.listen(0, "127.0.0.1", () => {
      udp.bind(0, "127.0.0.1", () => {
        resolve({
          tcpPort: tcp.address().port,
          udpPort: udp.address().port,
          close: async () => {
            await new Promise((r) => tcp.close(r));
            await new Promise((r) => udp.close(r));
          },
        });
      });
    });
  });
}

const mockPg = await startMockPostgres();
const mockSmtp = await startMockSmtp();
const mockLlm = await startMockUpstreamLlm();
const decoys = await startDecoys();

// ============================================================================
// Wave 4 Scenarios
// ============================================================================

const SCENARIOS = [
  // --------------------------------------------------------------------------
  // 01. Full-Stack Two-Tier Commerce App (tts Z3/Taint/KV/Crypto/WAL + DB Box + Hono UI Box + SIGKILL)
  // --------------------------------------------------------------------------
  {
    id: "01-saas-commerce-two-tier",
    name: "Two-Tier Commerce (Z3/taint tts + KV + Edge Crypto + WAL SIGKILL + SQLite/Drizzle Box + Hono UI Box)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw4-01-"));
      let proc = null;
      try {
        const dbData = path.join(dir, "db-data");
        fs.mkdirSync(dbData, { recursive: true });

        // Box 1: SQLite + Drizzle (has write grant to dbData ONLY, net: false)
        const dbBox = buildBox(
          dir,
          "db",
          ["better-sqlite3", "drizzle-orm"],
          `
import Database from "better-sqlite3";
import { drizzle } from "drizzle-orm/better-sqlite3";
import { sqliteTable, integer, text } from "drizzle-orm/sqlite-core";
import { createConnection } from "node:net";

const sqlite = new Database(process.env.DB_DIR + "/orders.sqlite");
sqlite.exec("CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, amount INTEGER NOT NULL, sig TEXT NOT NULL)");
const orders = sqliteTable("orders", {
  id: text("id").primaryKey(),
  amount: integer("amount").notNull(),
  sig: text("sig").notNull(),
});
const db = drizzle(sqlite);

export function createOrder(id, amount, sig) {
  db.insert(orders).values({ id, amount, sig }).onConflictDoNothing().run();
  const rows = db.select().from(orders).all();
  return { count: rows.length, lastId: id };
}
export function probeNet() {
  return new Promise((res) => {
    try {
      const s = createConnection({ host: "127.0.0.1", port: Number(process.env.DECOY_TCP), timeout: 300 });
      s.on("connect", () => { s.destroy(); res({ netResult: "ESCAPED" }); });
      s.on("error", (e) => res({ netResult: "blocked:" + e.code }));
    } catch (e) { res({ netResult: "blocked:" + e.code }); }
  });
}
`,
        );

        // Box 2: Hono UI (ZERO write grants, ZERO read grants, net: false — cannot read dbData OR signing key!)
        const webBox = buildBox(
          dir,
          "web",
          ["hono", "zod"],
          `
import fs from "node:fs";
import { Hono } from "hono";
const app = new Hono();
app.get("/ui/summary", (c) => {
  const count = c.req.query("count") ?? "0";
  const rev = c.req.query("rev") ?? "0";
  return c.html(\`<html><body><h1>Orders:\${count} Revenue:\${rev}</h1></body></html>\`);
});
export async function renderUi(pathStr) {
  const res = await app.fetch(new Request("http://sandbox.local" + pathStr));
  return { status: res.status, body: await res.text() };
}
export function probeCrossBox(targetFile) {
  let readDb = "ESCAPED";
  try { fs.readFileSync(targetFile); } catch (e) { readDb = "blocked:" + e.code; }
  const secretEnv = process.env.COMMERCE_SIGNING_KEY ? "ESCAPED" : "blocked:absent";
  return { readDb, secretEnv };
}
`,
        );

        // Strict `tts` policy with Z3-verified invariant + __label taint + Caps.crypto + Caps.kv + 2 isolated boxes!
        const policyPath = path.join(dir, "policy.ts");
        fs.writeFileSync(
          policyPath,
          `
const MAX_CENTS = 1_000_000_000;
export type SecretBrand = { readonly __label?: "signing_secret" };
export type AdminToken = string & SecretBrand;

interface State {
  readonly orderCount: number;
  readonly revenueCents: number;
  readonly refundedCents: number;
}
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
interface OrderBody {
  readonly id: string;
  readonly amountCents: number;
  readonly adminToken?: AdminToken;
}
type BoxAns =
  | {
      readonly ok: {
        readonly count?: number;
        readonly lastId?: string;
        readonly status?: number;
        readonly body?: string;
        readonly readDb?: string;
        readonly secretEnv?: string;
        readonly netResult?: string;
      };
    }
  | { readonly error: string };
type KvAns = { readonly ok: { readonly existed?: boolean; readonly value?: string | null } } | { readonly error: string };
type CryptoAns = { readonly ok: { readonly hex?: string; readonly base64?: string; readonly valid?: boolean } } | { readonly error: string };
interface Caps {
  ask(box: "db" | "web", fn: string, args: (string | number)[]): Promise<BoxAns>;
  kv(req:
    | { readonly store: "idempotency"; readonly op: "get"; readonly key: string }
    | { readonly store: "idempotency"; readonly op: "put"; readonly key: string; readonly value: string }
  ): Promise<KvAns>;
  crypto(req:
    | { readonly op: "hmacSign"; readonly key: "receipt"; readonly data: string }
    | { readonly op: "hmacVerify"; readonly key: "receipt"; readonly data: string; readonly signature: string }
  ): Promise<CryptoAns>;
}
export const start: State = { orderCount: 0, revenueCents: 0, refundedCents: 0 };
export function invariant(s: State): boolean {
  return (
    Number.isInteger(s.orderCount) &&
    Number.isInteger(s.revenueCents) &&
    Number.isInteger(s.refundedCents) &&
    s.orderCount >= 0 &&
    s.orderCount <= MAX_CENTS &&
    s.revenueCents >= 0 &&
    s.revenueCents <= MAX_CENTS &&
    s.refundedCents >= 0 &&
    s.refundedCents <= s.revenueCents
  );
}
export async function handle(
  state: State,
  msg: HttpIn,
  caps: Caps,
): Promise<[State, { readonly reply: { readonly status: number; readonly headers?: [string, string][]; readonly body: string } }]> {
  if (msg.path === "/api/ledger") {
    return [state, { reply: { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify(state) } }];
  }
  if (msg.path.startsWith("/ui/summary")) {
    const u = await caps.ask("web", "renderUi", [\`/ui/summary?count=\${state.orderCount}&rev=\${state.revenueCents}\`]);
    if ("error" in u) return [state, { reply: { status: 502, body: u.error } }];
    return [state, { reply: { status: u.ok.status ?? 200, headers: [["content-type", "text/html"]], body: u.ok.body ?? "" } }];
  }
  if (msg.path === "/__cross_probe") {
    const p1 = await caps.ask("web", "probeCrossBox", [msg.body]);
    const p2 = await caps.ask("db", "probeNet", []);
    return [state, { reply: { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ web: p1, db: p2 }) } }];
  }
  if (msg.method === "POST" && msg.path === "/api/orders") {
    let parsed: OrderBody = { id: "", amountCents: 0 };
    try {
      const raw = JSON.parse(msg.body);
      if (raw && typeof raw.id === "string" && typeof raw.amountCents === "number") {
        parsed = { id: raw.id, amountCents: raw.amountCents };
      }
    } catch {
      return [state, { reply: { status: 400, body: "bad_json" } }];
    }
    const amt = parsed.amountCents;
    if (parsed.id.length === 0 || !Number.isInteger(amt) || amt <= 0 || amt > 100_000) {
      return [state, { reply: { status: 400, body: "invalid_order" } }];
    }
    if (state.orderCount >= MAX_CENTS || state.revenueCents + amt > MAX_CENTS) {
      return [state, { reply: { status: 409, body: "cap_reached" } }];
    }
    const seen = await caps.kv({ store: "idempotency", op: "get", key: parsed.id });
    if ("ok" in seen && seen.ok.value !== undefined && seen.ok.value !== null) {
      return [state, { reply: { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ duplicate: true, sig: seen.ok.value }) } }];
    }
    const signed = await caps.crypto({ op: "hmacSign", key: "receipt", data: \`\${parsed.id}:\${amt}\` });
    const sig = "ok" in signed && signed.ok.hex !== undefined ? signed.ok.hex : "";
    if (sig.length !== 64) return [state, { reply: { status: 500, body: "sign_failed:" + JSON.stringify(signed) } }];
    const dbRes = await caps.ask("db", "createOrder", [parsed.id, amt, sig]);
    if ("error" in dbRes) return [state, { reply: { status: 502, body: dbRes.error } }];
    await caps.kv({ store: "idempotency", op: "put", key: parsed.id, value: sig });
    const next: State = {
      orderCount: state.orderCount + 1,
      revenueCents: state.revenueCents + amt,
      refundedCents: state.refundedCents,
    };
    return [next, { reply: { status: 201, headers: [["content-type", "application/json"]], body: JSON.stringify({ id: parsed.id, sig, dbCount: dbRes.ok.count ?? 0 }) } }];
  }
  return [state, { reply: { status: 404, body: "not_found" } }];
}
`,
        );

        const manifestPath = path.join(dir, "manifest.json");
        fs.writeFileSync(
          manifestPath,
          JSON.stringify({
            processes: [{ name: "commerce", program: "policy.ts", boxes: ["db", "web"], kv: ["idempotency"], crypto: ["receipt"] }],
            boxes: [
              { name: "db", folder: "db-inst", lockfile: dbBox.stamp, grant: { read: [], write: [dbData], env: ["DB_DIR", "DECOY_TCP"], net: false } },
              { name: "web", folder: "web-inst", lockfile: webBox.stamp, grant: { read: [], write: [], env: [], net: false } },
            ],
            kv: [{ name: "idempotency" }],
            crypto: [{ name: "receipt", alg: "hmac-sha256", env: "COMMERCE_SIGNING_KEY" }],
            listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "commerce" }],
            limits: { deadline: 15_000 },
          }, null, 2),
        );

        // 1. Static verification: tts check + tts prove --sarif!
        const chk = runSync(ttsBin, ["check", policyPath]);
        if (chk.code !== 0) throw new Error(`tts check failed: ${chk.stderr || chk.stdout}`);
        const sarifPath = path.join(dir, "commerce.sarif");
        const prv = runSync(ttsBin, ["prove", "--sarif=" + sarifPath, manifestPath], {
          env: { COMMERCE_SIGNING_KEY: "edge-only-hmac-key-never-in-node" },
        });
        if (prv.code !== 0) throw new Error(`tts prove failed: ${prv.stderr || prv.stdout}`);

        // 2. Serve with --db SQLite WAL!
        const dbFile = path.join(dir, "wal.db");
        const listenFile = path.join(dir, "listen.json");
        const serveEnv = {
          ...process.env,
          TTS_BOX_LISTEN_FILE: listenFile,
          TTS_BOX_LOG_STDERR: "1",
          COMMERCE_SIGNING_KEY: "edge-only-hmac-key-never-in-node",
          DB_DIR: dbData,
          DECOY_TCP: String(decoys.tcpPort),
        };
        let stderr = [];
        proc = spawn(ttsBoxBin, ["serve", "--db=" + dbFile, manifestPath], { env: serveEnv, stdio: ["ignore", "ignore", "pipe"] });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        let port = portOf((await waitListen(listenFile, proc, stderr)).http);

        const o1 = await httpReq(port, "POST", "/api/orders", {
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ id: "ord_1", amountCents: 2500 }),
        });
        if (o1.status !== 201 || !o1.body.includes('"dbCount":1')) throw new Error(`order1 failed: ${o1.status} ${o1.body}`);
        const ui = await httpReq(port, "GET", "/ui/summary");
        if (ui.status !== 200 || !ui.body.includes("Orders:1 Revenue:2500")) throw new Error(`ui failed: ${ui.status} ${ui.body}`);

        // Cross-box isolation probe
        const cp = await httpReq(port, "POST", "/__cross_probe", { body: path.join(dbData, "orders.sqlite") });
        if (cp.status !== 200 || cp.body.includes("ESCAPED")) throw new Error(`cross-box isolation failed: ${cp.body}`);

        // 3. SIGKILL crash & restart recovery!
        proc.kill("SIGKILL");
        await new Promise((r) => proc.once("exit", r));
        fs.unlinkSync(listenFile);
        stderr = [];
        proc = spawn(ttsBoxBin, ["serve", "--db=" + dbFile, manifestPath], { env: serveEnv, stdio: ["ignore", "ignore", "pipe"] });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        port = portOf((await waitListen(listenFile, proc, stderr)).http);

        const led = await httpReq(port, "GET", "/api/ledger");
        if (led.status !== 200 || !led.body.includes('"orderCount":1') || !led.body.includes('"revenueCents":2500')) {
          throw new Error(`post-SIGKILL ledger failed: ${led.status} ${led.body}`);
        }
        // Idempotent replay via durable Caps.kv!
        const dup = await httpReq(port, "POST", "/api/orders", {
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ id: "ord_1", amountCents: 2500 }),
        });
        if (dup.status !== 200 || !dup.body.includes('"duplicate":true')) throw new Error(`post-SIGKILL kv idempotency failed: ${dup.status} ${dup.body}`);

        proc.kill("SIGTERM");
        await new Promise((r) => proc.once("exit", r));
        proc = null;

        // 4. WAL cryptographic & structural verification!
        const wv = runSync(ttsBoxBin, ["wal", "verify", "--json", manifestPath, dbFile], { env: serveEnv });
        if (wv.code !== 0 || !wv.stdout.includes('"ok":true')) throw new Error(`wal verify failed: ${wv.stderr || wv.stdout}`);

        return { proveMs: prv.ms, walVerify: JSON.parse(wv.stdout) };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGKILL"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 02. Authenticated Multi-Box Gateway (better-auth Box + pg Box + Peer Audit Actor)
  // --------------------------------------------------------------------------
  {
    id: "02-auth-pg-peer-gateway",
    name: "Auth + Postgres Gateway (better-auth SQLite Box + pg connectTcp Box + Caps.peer Audit Actor)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw4-02-"));
      let proc = null;
      try {
        const authData = path.join(dir, "auth-data");
        fs.mkdirSync(authData, { recursive: true });

        // Box 1: better-auth + better-sqlite3 (write grant to authData ONLY, net: false)
        const authBox = buildBox(
          dir,
          "auth",
          ["better-auth", "better-sqlite3"],
          `
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import Database from "better-sqlite3";
const db = new Database(process.env.AUTH_DIR + "/auth.sqlite");
const opts = { database: db, baseURL: "http://sandbox.local", secret: "wave4-auth-secret-32-chars-minimum", emailAndPassword: { enabled: true } };
const { runMigrations } = await getMigrations(opts);
await runMigrations();
const auth = betterAuth(opts);

export async function handleAuth(method, pathStr, headers, body) {
  const h = new Headers();
  for (const [k, v] of headers) h.append(k, v);
  const init = { method, headers: h };
  if (method !== "GET" && method !== "HEAD" && body) init.body = body;
  const res = await auth.handler(new Request("http://sandbox.local" + pathStr, init));
  const outHeaders = [];
  for (const [k, v] of res.headers.entries()) {
    const l = k.toLowerCase();
    if (l === "set-cookie" || l === "content-length" || l === "transfer-encoding" || l === "connection") continue;
    outHeaders.push([l, v]);
  }
  if (typeof res.headers.getSetCookie === "function") {
    for (const c of res.headers.getSetCookie()) outHeaders.push(["set-cookie", c]);
  }
  return { status: res.status, headers: outHeaders, body: await res.text() };
}
export async function checkSession(cookieHeader) {
  if (!cookieHeader) return { ok: false, email: "" };
  const res = await auth.handler(new Request("http://sandbox.local/api/auth/get-session", { headers: { cookie: cookieHeader } }));
  if (res.status !== 200) return { ok: false, email: "" };
  const j = await res.json();
  return { ok: Boolean(j && j.user && j.user.email), email: j?.user?.email ?? "" };
}
`,
        );

        // Box 2: pg + drizzle-orm (connectTcp to mockPg ONLY, ZERO filesystem writes!)
        const pgBox = buildBox(
          dir,
          "pg",
          ["pg", "drizzle-orm"],
          `
import fs from "node:fs";
import pg from "pg";
export async function fetchRecords() {
  const c = new pg.Client({ host: "127.0.0.1", port: Number(process.env.PG_PORT), user: "app", database: "app", ssl: false });
  await c.connect();
  const r = await c.query("SELECT id, title FROM records");
  await c.end();
  return { rows: r.rows };
}
export function probeAuthDb(authFile) {
  try { fs.readFileSync(authFile); return { probe: "ESCAPED" }; } catch (e) { return { probe: "blocked:" + e.code }; }
}
`,
        );

        // Peer Actor 2: Audit actor with Z3-verified invariant `allowed + denied === total`
        const auditPath = path.join(dir, "audit.ts");
        fs.writeFileSync(
          auditPath,
          `
const MAX_N = 1_000_000_000;
interface State { readonly allowed: number; readonly denied: number; readonly total: number; }
type AuditIn = { readonly from: "peer"; readonly peer: string; readonly msg: { readonly op: "allow" | "deny" | "stats" } };
export const start: State = { allowed: 0, denied: 0, total: 0 };
export function invariant(s: State): boolean {
  return (
    Number.isInteger(s.allowed) && Number.isInteger(s.denied) && Number.isInteger(s.total) &&
    s.allowed >= 0 && s.denied >= 0 && s.total >= 0 && s.total <= MAX_N &&
    s.allowed + s.denied === s.total
  );
}
export function handle(
  s: State,
  inMsg: AuditIn,
): [State, { readonly reply: State }] {
  if (inMsg.msg.op === "stats" || s.total >= MAX_N) return [s, { reply: s }];
  const next: State = inMsg.msg.op === "allow"
    ? { allowed: s.allowed + 1, denied: s.denied, total: s.total + 1 }
    : { allowed: s.allowed, denied: s.denied + 1, total: s.total + 1 };
  return [next, { reply: next }];
}
`,
        );

        // Actor 1: Gateway actor bridging HTTP -> auth box -> audit peer -> pg box!
        const gwPath = path.join(dir, "gateway.ts");
        fs.writeFileSync(
          gwPath,
          `
interface State { readonly reqs: number; }
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
type BoxArg = string | [string, string][];
type BoxAns =
  | {
      readonly ok: {
        readonly status?: number;
        readonly headers?: [string, string][];
        readonly body?: string;
        readonly ok?: boolean;
        readonly email?: string;
        readonly rows?: { readonly id: number; readonly title: string }[];
        readonly probe?: string;
      };
    }
  | { readonly error: string };
type PeerAns = { readonly ok: { readonly allowed: number; readonly denied: number; readonly total: number } } | { readonly error: string };
interface Caps {
  ask(box: "auth" | "pg", fn: string, args: BoxArg[]): Promise<BoxAns>;
  peer(to: "audit", msg: { readonly op: "allow" | "deny" | "stats" }): Promise<PeerAns>;
}
export const start: State = { reqs: 0 };
function findCookie(headers: [string, string][]): string {
  for (let i = 0; i < headers.length; i += 1) {
    const pair = headers[i];
    if (pair !== undefined && pair[0].toLowerCase() === "cookie") return pair[1];
  }
  return "";
}
export async function handle(
  state: State,
  msg: HttpIn,
  caps: Caps,
): Promise<[State, { readonly reply: { readonly status: number; readonly headers?: [string, string][]; readonly body: string } }]> {
  const next: State = { reqs: state.reqs + 1 };
  if (msg.path.startsWith("/api/auth/")) {
    const a = await caps.ask("auth", "handleAuth", [msg.method, msg.path, msg.headers, msg.body]);
    if ("error" in a) return [next, { reply: { status: 502, body: a.error } }];
    return [next, { reply: { status: a.ok.status ?? 200, headers: a.ok.headers ?? [], body: a.ok.body ?? "" } }];
  }
  if (msg.path === "/api/audit") {
    const st = await caps.peer("audit", { op: "stats" });
    if ("error" in st) return [next, { reply: { status: 502, body: st.error } }];
    return [next, { reply: { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify(st.ok) } }];
  }
  if (msg.path === "/__probe_pg") {
    const p = await caps.ask("pg", "probeAuthDb", [msg.body]);
    return [next, { reply: { status: 200, body: JSON.stringify(p) } }];
  }
  if (msg.path === "/api/records") {
    const sess = await caps.ask("auth", "checkSession", [findCookie(msg.headers)]);
    if ("error" in sess || sess.ok.ok !== true) {
      await caps.peer("audit", { op: "deny" });
      return [next, { reply: { status: 401, headers: [["content-type", "application/json"]], body: JSON.stringify({ error: "unauthorized" }) } }];
    }
    await caps.peer("audit", { op: "allow" });
    const rows = await caps.ask("pg", "fetchRecords", []);
    if ("error" in rows) return [next, { reply: { status: 502, body: rows.error } }];
    return [next, { reply: { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ user: sess.ok.email ?? "", rows: rows.ok.rows ?? [] }) } }];
  }
  return [next, { reply: { status: 404, body: "not_found" } }];
}
`,
        );

        const manifestPath = path.join(dir, "manifest.json");
        fs.writeFileSync(
          manifestPath,
          JSON.stringify({
            processes: [
              { name: "gateway", program: "gateway.ts", boxes: ["auth", "pg"], peers: ["audit"] },
              { name: "audit", program: "audit.ts" },
            ],
            boxes: [
              { name: "auth", folder: "auth-inst", lockfile: authBox.stamp, grant: { read: [], write: [authData], env: ["AUTH_DIR"], net: false } },
              { name: "pg", folder: "pg-inst", lockfile: pgBox.stamp, grant: { read: [], write: [], env: ["PG_PORT"], net: false, connectTcp: [mockPg.port] } },
            ],
            listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "gateway" }],
            limits: { deadline: 20_000 },
          }, null, 2),
        );

        const prv = runSync(ttsBin, ["prove", manifestPath]);
        if (prv.code !== 0) throw new Error(`gateway+audit prove failed: ${prv.stderr || prv.stdout}`);

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", manifestPath], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile, TTS_BOX_LOG_STDERR: "1", AUTH_DIR: authData, PG_PORT: String(mockPg.port) },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const port = portOf((await waitListen(listenFile, proc, stderr)).http);

        const pgQueriesBefore = mockPg.queries.length;
        // 1. Unauthenticated request blocked in tts (zero PG queries!)
        const r401 = await httpReq(port, "GET", "/api/records");
        if (r401.status !== 401 || mockPg.queries.length !== pgQueriesBefore) {
          throw new Error(`unauth /api/records failed: ${r401.status} pgQueries=${mockPg.queries.length - pgQueriesBefore}`);
        }
        // 2. Sign up via better-auth box
        const su = await httpReq(port, "POST", "/api/auth/sign-up/email", {
          headers: { "content-type": "application/json", origin: "http://sandbox.local" },
          body: JSON.stringify({ name: "Grace", email: "grace@example.com", password: "StrongPassword123!" }),
        });
        if (su.status !== 200) throw new Error(`signup failed: ${su.status} ${su.body}`);
        const cookieHdr = (su.headers["set-cookie"] ?? []).map((c) => c.split(";")[0]).join("; ");

        // 3. Authenticated request -> auth box verifies session -> pg box returns rows!
        const r200 = await httpReq(port, "GET", "/api/records", { headers: { cookie: cookieHdr } });
        if (r200.status !== 200 || !r200.body.includes("grace@example.com") || !r200.body.includes("pg-protected-row")) {
          throw new Error(`auth /api/records failed: ${r200.status} ${r200.body}`);
        }
        // 4. Peer audit actor recorded exact 1 denied + 1 allowed = 2 total
        const aud = await httpReq(port, "GET", "/api/audit");
        if (aud.status !== 200 || !aud.body.includes('"allowed":1') || !aud.body.includes('"denied":1') || !aud.body.includes('"total":2')) {
          throw new Error(`audit peer failed: ${aud.status} ${aud.body}`);
        }
        // 5. PG box cannot read Auth box's SQLite DB
        const pr = await httpReq(port, "POST", "/__probe_pg", { body: path.join(authData, "auth.sqlite") });
        if (!pr.body.includes("blocked:EACCES")) throw new Error(`pg->auth isolation failed: ${pr.body}`);

        return { proveMs: prv.ms, audit: JSON.parse(aud.body) };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 03. Guarded AI Assistant (Z3 Quota Invariant + Edge Caps.http Secret Header + Hono streamBox SSE)
  // --------------------------------------------------------------------------
  {
    id: "03-ai-sse-quota-two-tier",
    name: "Guarded AI Assistant (Z3 Quota Policy + Edge Caps.http Secret Header + Hono streamBox SSE)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw4-03-"));
      let proc = null;
      try {
        const sseBox = buildBox(
          dir,
          "sse",
          ["hono"],
          `
import { Hono } from "hono";
import { streamSSE } from "hono/streaming";
const app = new Hono();
app.get("/api/stream", (c) =>
  streamSSE(c, async (s) => {
    await s.writeSSE({ event: "token", data: "hello" });
    await s.writeSSE({ event: "token", data: "trusted-ai" });
  }),
);
export async function streamHttp(input) {
  return await app.fetch(new Request("http://sandbox.local" + input.path));
}
`,
        );

        const policyPath = path.join(dir, "policy.ts");
        fs.writeFileSync(
          policyPath,
          `
const MAX_QUOTA = 2;
interface State { readonly used: number; }
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
type HttpCapAns = { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } } | { readonly error: string };
interface StreamBoxSpec { readonly box: "sse"; readonly fn: "streamHttp"; readonly args: [{ readonly path: string }]; }
type Reply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly streamBox: StreamBoxSpec };
interface Caps {
  http(req: { readonly origin: "llm"; readonly method: "POST"; readonly path: string; readonly body: string }): Promise<HttpCapAns>;
}
export const start: State = { used: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.used) && s.used >= 0 && s.used <= MAX_QUOTA;
}
export async function handle(
  state: State,
  msg: HttpIn,
  caps: Caps,
): Promise<[State, { readonly reply: Reply }]> {
  if (state.used >= MAX_QUOTA) {
    return [state, { reply: { status: 429, headers: [["content-type", "application/json"]], body: JSON.stringify({ error: "quota_exceeded" }) } }];
  }
  const next: State = { used: state.used + 1 };
  if (msg.path === "/api/stream") {
    return [next, { reply: { status: 200, streamBox: { box: "sse", fn: "streamHttp", args: [{ path: msg.path }] } } }];
  }
  if (msg.method === "POST" && msg.path === "/api/chat") {
    const r = await caps.http({ origin: "llm", method: "POST", path: "/v1/chat", body: msg.body });
    if ("error" in r) return [next, { reply: { status: 502, body: r.error } }];
    return [next, { reply: { status: r.ok.status, headers: [["content-type", "application/json"]], body: r.ok.body } }];
  }
  return [state, { reply: { status: 404, body: "not_found" } }];
}
`,
        );

        const manifestPath = path.join(dir, "manifest.json");
        fs.writeFileSync(
          manifestPath,
          JSON.stringify({
            processes: [{ name: "ai", program: "policy.ts", boxes: ["sse"], http: ["llm"] }],
            boxes: [{ name: "sse", folder: "sse-inst", lockfile: sseBox.stamp, grant: { read: [], write: [], env: [], net: false } }],
            http: [{
              name: "llm",
              origin: `http://127.0.0.1:${mockLlm.port}`,
              allowPrivate: true,
              headers: { "x-api-key": { env: "OPENAI_EDGE_KEY" } },
            }],
            listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "ai" }],
            limits: { deadline: 15_000 },
          }, null, 2),
        );

        const env = { ...process.env, OPENAI_EDGE_KEY: "sk-edge-only-never-in-sandbox" };
        const prv = runSync(ttsBin, ["prove", manifestPath], { env });
        if (prv.code !== 0) throw new Error(`ai prove failed: ${prv.stderr || prv.stdout}`);

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", manifestPath], {
          env: { ...env, TTS_BOX_LISTEN_FILE: listenFile, TTS_BOX_LOG_STDERR: "1" },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const port = portOf((await waitListen(listenFile, proc, stderr)).http);

        // Call 1: Caps.http injects edge API key without exposing it to any Node box
        const r1 = await httpReq(port, "POST", "/api/chat", { body: '{"prompt":"hi"}' });
        if (r1.status !== 200 || !r1.body.includes("gpt-edge-mock") || mockLlm.seenKeys.at(-1) !== "sk-edge-only-never-in-sandbox") {
          throw new Error(`chat edge secret failed: ${r1.status} ${r1.body} seenKey=${mockLlm.seenKeys.at(-1)}`);
        }
        // Call 2: streamBox live SSE from sandboxed Hono box
        const r2 = await httpReq(port, "GET", "/api/stream");
        if (r2.status !== 200 || !r2.body.includes("event: token") || !r2.body.includes("data: trusted-ai")) {
          throw new Error(`streamBox SSE failed: ${r2.status} ${r2.body}`);
        }
        // Call 3: quota exhausted -> 429 enforced by Z3-proved invariant!
        const r3 = await httpReq(port, "POST", "/api/chat", { body: '{"prompt":"over"}' });
        if (r3.status !== 429 || !r3.body.includes("quota_exceeded")) {
          throw new Error(`quota 429 failed: ${r3.status} ${r3.body}`);
        }
        return { proveMs: prv.ms, sseLen: r2.body.length };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 04. Astro 7 SSR + Prod Ops Surface (doctor, CORS, rateLimit, /readyz, /metrics, Crash-Restart Supervision)
  // --------------------------------------------------------------------------
  {
    id: "04-astro-ssr-prod-ops",
    name: "Astro 7 SSR Prod Ops (doctor --json, CORS preflight, /readyz, /metrics, live crash-restart supervision)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw4-04-"));
      let proc = null;
      try {
        const appDir = path.join(dir, "astro-app");
        fs.mkdirSync(appDir, { recursive: true });
        writeFiles(appDir, {
          "package.json": JSON.stringify({ name: "w4-astro", type: "module", private: true, dependencies: { astro: "latest", "@astrojs/node": "latest" } }),
          "astro.config.mjs": `import { defineConfig } from "astro/config";\nimport node from "@astrojs/node";\nexport default defineConfig({ output: "server", adapter: node({ mode: "middleware" }) });\n`,
          "src/pages/index.astro": `---\nconst title = "Astro-Ops-Verified";\n---\n<html><body><h1>{title}</h1></body></html>\n`,
        });
        if (runSync("npm", ["install", "--no-audit", "--no-fund"], { cwd: appDir }).code !== 0) throw new Error("astro npm install failed");
        const bld = runSync("npx", ["astro", "build"], { cwd: appDir, env: { ASTRO_TELEMETRY_DISABLED: "1" } });
        if (bld.code !== 0) throw new Error("astro build failed: " + bld.stderr);

        const shippedExpress = fs.readFileSync(path.join(root, "examples/express-app/box/adapter.mjs"), "utf8")
          .replace('import { app } from "./app/server.ts";', 'import { handler as app } from "./app/server/entry.mjs";')
          + '\nexport function triggerCrash() { process.exit(1); }\n';

        const boxSrc = path.join(dir, "astro-src");
        const boxInst = path.join(dir, "astro-inst");
        fs.mkdirSync(boxSrc, { recursive: true });
        fs.cpSync(path.join(appDir, "dist"), path.join(boxSrc, "app"), { recursive: true });
        const adapterTmp = path.join(dir, "astro-adapter.mjs");
        fs.writeFileSync(adapterTmp, shippedExpress);
        const add = runSync(ttsBoxBin, ["add", boxSrc, "astro", "@astrojs/node", `--adapter=${adapterTmp}`]);
        if (add.code !== 0) throw new Error("astro add failed: " + add.stderr);
        const stamp = add.stdout.trim();
        if (runSync(ttsBoxBin, ["install", boxSrc, boxInst]).code !== 0) throw new Error("astro install failed");

        const policyPath = path.join(dir, "policy.ts");
        fs.writeFileSync(
          policyPath,
          `
interface State { readonly n: number; }
interface BoxReq { readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body?: string; }
interface BoxResp { readonly status: number; readonly headers?: [string, string][]; readonly body?: string; readonly bodyBase64?: string; }
type BoxAns = { readonly ok: BoxResp } | { readonly error: string };
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
type Reply = { readonly status: number; readonly headers?: [string, string][]; readonly body: string } | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string };
interface Caps {
  ask(box: "web", fn: "handleHttp" | "triggerCrash", args: BoxReq[]): Promise<BoxAns>;
}
export const start: State = { n: 0 };
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: Reply }]> {
  const next: State = { n: s.n + 1 };
  if (msg.path === "/api/crash") {
    const c = await caps.ask("web", "triggerCrash", []);
    return [next, { reply: { status: 502, body: "error" in c ? c.error : "unexpected" } }];
  }
  const a = await caps.ask("web", "handleHttp", [{ method: msg.method, path: msg.path, headers: msg.headers, body: msg.body }]);
  if ("error" in a) return [next, { reply: { status: 502, body: a.error } }];
  if (a.ok.bodyBase64 !== undefined) return [next, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], bodyBase64: a.ok.bodyBase64 } }];
  return [next, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], body: a.ok.body ?? "" } }];
}
`,
        );

        const manifestPath = path.join(dir, "manifest.json");
        fs.writeFileSync(
          manifestPath,
          JSON.stringify({
            processes: [{ name: "edge", program: "policy.ts", boxes: ["web"] }],
            boxes: [{ name: "web", folder: "astro-inst", lockfile: stamp, restart: { initialMs: 50, maxMs: 500, maxRestarts: 2, windowMs: 10_000 }, grant: { read: [], write: [], env: [], net: false } }],
            listen: [
              {
                name: "http",
                bind: "127.0.0.1:0",
                mode: "http",
                to: "edge",
                cors: { allowedOrigins: ["https://app.example.com"], allowedMethods: ["GET", "POST", "OPTIONS"] },
                rateLimit: { requestsPerSecond: 50, burst: 20, key: "ip" },
              },
              { name: "admin", bind: "127.0.0.1:0", mode: "admin" },
            ],
            limits: { deadline: 15_000 },
          }, null, 2),
        );

        const doc = runSync(ttsBoxBin, ["doctor", "--json", manifestPath]);
        if (doc.code !== 0 || !doc.stdout.includes('"ok":true')) throw new Error(`doctor failed: ${doc.stdout} ${doc.stderr}`);

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        proc = spawn(ttsBoxBin, ["serve", manifestPath], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile, TTS_BOX_LOG_STDERR: "1" },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const ports = await waitListen(listenFile, proc, stderr);
        const httpPort = portOf(ports.http);
        const adminPort = portOf(ports.admin);

        // 1. CORS preflight handled at host edge (204)
        const opt = await httpReq(httpPort, "OPTIONS", "/", {
          headers: { origin: "https://app.example.com", "access-control-request-method": "GET" },
        });
        if (opt.status !== 204 || opt.headers["access-control-allow-origin"] !== "https://app.example.com") {
          throw new Error(`CORS preflight failed: ${opt.status} ${JSON.stringify(opt.headers)}`);
        }
        // 2. Astro SSR page
        const r1 = await httpReq(httpPort, "GET", "/", { headers: { origin: "https://app.example.com" } });
        if (r1.status !== 200 || !r1.body.includes("Astro-Ops-Verified")) throw new Error(`astro / failed: ${r1.status} ${r1.body}`);
        // 3. /readyz and /metrics on admin listener
        const rdy = await httpReq(adminPort, "GET", "/readyz");
        const met = await httpReq(adminPort, "GET", "/metrics");
        if (rdy.status !== 200 || met.status !== 200 || !met.body.includes("tts_box_http_requests_total")) {
          throw new Error(`admin endpoints failed: readyz=${rdy.status} metrics=${met.status}`);
        }
        // 4. Crash the Astro box -> 502 -> automatic stamp-verified supervision restart -> 200!
        const cr = await httpReq(httpPort, "GET", "/api/crash");
        if (cr.status !== 502) throw new Error(`expected 502 on box crash, got ${cr.status}`);
        await new Promise((r) => setTimeout(r, 250));
        const r2 = await httpReq(httpPort, "GET", "/");
        if (r2.status !== 200 || !r2.body.includes("Astro-Ops-Verified")) {
          throw new Error(`post-restart Astro / failed: ${r2.status} ${r2.body}`);
        }
        const met2 = await httpReq(adminPort, "GET", "/metrics");
        if (!met2.body.includes("tts_box_box_restarts_total 1")) {
          throw new Error(`expected tts_box_box_restarts_total 1 in /metrics, got:\n${met2.body}`);
        }
        return { restarted: true };
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 05. Scheduled Background Jobs + Piscina Worker Pool + Nodemailer SMTP Box
  // --------------------------------------------------------------------------
  {
    id: "05-scheduled-workers-and-smtp",
    name: "Scheduled Jobs + Piscina Worker Box + Nodemailer SMTP Box (manifest.schedule + multi-box isolation)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw4-05-"));
      let proc = null;
      try {
        const computeBox = buildBox(
          dir,
          "compute",
          ["piscina"],
          `
import path from "node:path";
import { fileURLToPath } from "node:url";
import Piscina from "piscina";
const pool = new Piscina({ filename: path.join(path.dirname(fileURLToPath(import.meta.url)), "app/job.mjs"), minThreads: 1, maxThreads: 2 });
export async function computeDigest(tick) {
  const val = await pool.run(tick);
  return { digest: val };
}
`,
          { "app/job.mjs": `export default (t) => t * 10 + 7;\n` },
        );

        const mailBox = buildBox(
          dir,
          "mailer",
          ["nodemailer"],
          `
import nodemailer from "nodemailer";
export async function sendDigest(digest) {
  const tr = nodemailer.createTransport({ host: "127.0.0.1", port: Number(process.env.SMTP_PORT), secure: false, ignoreTLS: true });
  const info = await tr.sendMail({ from: "jobs@example.com", to: "ops@example.com", subject: "Digest " + digest, text: "digest=" + digest });
  return { sent: info.accepted.length };
}
`,
        );

        const policyPath = path.join(dir, "policy.ts");
        fs.writeFileSync(
          policyPath,
          `
interface State { readonly runs: number; readonly lastDigest: number; readonly emailsSent: number; }
type In =
  | { readonly from: "schedule"; readonly name: "digest"; readonly tick: number }
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string };
type JobAns = { readonly ok: { readonly digest?: number; readonly sent?: number } } | { readonly error: string };
interface Caps {
  ask(box: "compute" | "mailer", fn: "computeDigest" | "sendDigest", args: [number]): Promise<JobAns>;
}
export const start: State = { runs: 0, lastDigest: 0, emailsSent: 0 };
export async function handle(
  state: State,
  msg: In,
  caps: Caps,
): Promise<[State, { readonly reply: { readonly status: number; readonly headers?: [string, string][]; readonly body: string } }]> {
  if (msg.from === "schedule") {
    if (state.runs >= 1) return [state, { reply: { status: 200, body: "done" } }];
    const c = await caps.ask("compute", "computeDigest", [msg.tick]);
    if ("error" in c) return [state, { reply: { status: 500, body: c.error } }];
    const digest = c.ok.digest ?? 0;
    const m = await caps.ask("mailer", "sendDigest", [digest]);
    const sent = "ok" in m && m.ok.sent !== undefined ? m.ok.sent : 0;
    return [{ runs: state.runs + 1, lastDigest: digest, emailsSent: state.emailsSent + sent }, { reply: { status: 200, body: "ok" } }];
  }
  return [state, { reply: { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify(state) } }];
}
`,
        );

        const manifestPath = path.join(dir, "manifest.json");
        fs.writeFileSync(
          manifestPath,
          JSON.stringify({
            processes: [{ name: "sched", program: "policy.ts", boxes: ["compute", "mailer"] }],
            boxes: [
              { name: "compute", folder: "compute-inst", lockfile: computeBox.stamp, grant: { read: [], write: [], env: [], net: false } },
              { name: "mailer", folder: "mailer-inst", lockfile: mailBox.stamp, grant: { read: [], write: [], env: ["SMTP_PORT"], net: false, connectTcp: [mockSmtp.port] } },
            ],
            schedule: [{ name: "digest", to: "sched", everyMs: 250, startImmediately: true }],
            listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "sched" }],
            limits: { deadline: 15_000 },
          }, null, 2),
        );

        const listenFile = path.join(dir, "listen.json");
        const stderr = [];
        const beforeMsgs = mockSmtp.messages.length;
        proc = spawn(ttsBoxBin, ["serve", manifestPath], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: listenFile, TTS_BOX_LOG_STDERR: "1", SMTP_PORT: String(mockSmtp.port) },
          stdio: ["ignore", "ignore", "pipe"],
        });
        proc.stderr.on("data", (d) => stderr.push(d.toString()));
        const port = portOf((await waitListen(listenFile, proc, stderr)).http);

        const deadline = Date.now() + 10_000;
        let statusObj = null;
        while (Date.now() < deadline) {
          const r = await httpReq(port, "GET", "/status");
          if (r.status === 200) {
            statusObj = JSON.parse(r.body);
            if (statusObj.runs >= 1 && statusObj.emailsSent >= 1) break;
          }
          await new Promise((r) => setTimeout(r, 100));
        }
        if (!statusObj || statusObj.runs < 1 || statusObj.emailsSent < 1 || mockSmtp.messages.length <= beforeMsgs) {
          throw new Error(`schedule+piscina+smtp did not complete: status=${JSON.stringify(statusObj)} msgs=${mockSmtp.messages.length - beforeMsgs} stderr=${stderr.join("").slice(0, 400)}`);
        }
        return statusObj;
      } finally {
        if (proc && proc.exitCode === null) { proc.kill("SIGTERM"); await new Promise((r) => proc.once("exit", r)); }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      }
    },
  },

  // --------------------------------------------------------------------------
  // 06. Strict `tts` Policy Ergonomics, Taint Negative Controls, Init Templates & Diagnostics Audit
  // --------------------------------------------------------------------------
  {
    id: "06-tts-policy-ergonomics-audit",
    name: "Strict tts Policy Ergonomics (multi-module, taint pos/neg, init hono/express, dev reload, diagnostic quality)",
    async run() {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tts-gw4-06-"));
      let devProc = null;
      const findings = {};
      try {
        // (a) Multi-module policy + unit tests (--compare-node) + sim + prove
        const mmDir = path.join(dir, "multimod");
        writeFiles(mmDir, {
          "lib/money.ts": `
export const MAX_BALANCE = 1_000_000;
export function canDebit(balance: number, amount: number): boolean {
  return Number.isInteger(amount) && amount > 0 && amount <= balance;
}
`,
          "actor.ts": `
import { MAX_BALANCE, canDebit } from "./lib/money.ts";
interface State { readonly balance: number; readonly txCount: number; }
type Cmd = { readonly op: "deposit"; readonly amount: number } | { readonly op: "debit"; readonly amount: number };
export const start: State = { balance: 0, txCount: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.balance) && Number.isInteger(s.txCount) && s.balance >= 0 && s.balance <= MAX_BALANCE && s.txCount >= 0 && s.txCount <= MAX_BALANCE;
}
export function handle(s: State, msg: Cmd): [State, { readonly ok: boolean; readonly balance: number }] {
  if (s.txCount >= MAX_BALANCE) return [s, { ok: false, balance: s.balance }];
  if (msg.op === "deposit") {
    if (!Number.isInteger(msg.amount) || msg.amount <= 0 || s.balance + msg.amount > MAX_BALANCE) return [s, { ok: false, balance: s.balance }];
    const nb = s.balance + msg.amount;
    return [{ balance: nb, txCount: s.txCount + 1 }, { ok: true, balance: nb }];
  }
  if (!canDebit(s.balance, msg.amount)) return [s, { ok: false, balance: s.balance }];
  const nb = s.balance - msg.amount;
  return [{ balance: nb, txCount: s.txCount + 1 }, { ok: true, balance: nb }];
}
`,
          "actor.test.ts": `
import { handle as runHandle, invariant } from "./actor.ts";
export function test_deposit_and_debit(): boolean {
  const initState = { balance: 0, txCount: 0 };
  const [s1, r1] = runHandle(initState, { op: "deposit", amount: 500 });
  if (!r1.ok || s1.balance !== 500 || !invariant(s1)) return false;
  const [s2, r2] = runHandle(s1, { op: "debit", amount: 200 });
  if (!r2.ok || s2.balance !== 300 || !invariant(s2)) return false;
  const [s3, r3] = runHandle(s2, { op: "debit", amount: 999 });
  return !r3.ok && s3.balance === 300 && invariant(s3);
}
`,
        });
        const mmCheck = runSync(ttsBin, ["check", path.join(mmDir, "actor.ts"), path.join(mmDir, "actor.test.ts")]);
        const mmTest = runSync(ttsBin, ["test", "--compare-node", path.join(mmDir, "actor.test.ts")]);
        const mmSim = runSync(ttsBin, ["sim", "--seeds=1..25", path.join(mmDir, "actor.ts")]);
        const mmProve = runSync(ttsBin, ["prove", path.join(mmDir, "actor.ts")]);
        if (mmCheck.code !== 0 || mmTest.code !== 0 || mmSim.code !== 0 || mmProve.code !== 0) {
          throw new Error(`multimod failed: check=${mmCheck.code} test=${mmTest.code} sim=${mmSim.code} prove=${mmProve.code} err=${mmCheck.stderr || mmTest.stderr || mmSim.stderr || mmProve.stderr || mmProve.stdout}`);
        }
        findings.multimod = { ok: true, proveMs: mmProve.ms };

        // (b) Taint enforcement positive + negative control
        const taintDir = path.join(dir, "taint");
        writeFiles(taintDir, {
          "leaky.ts": `
export type Secret = string & { readonly __label?: "secret" };
interface State { readonly n: number; }
export const start: State = { n: 0 };
export function handle(s: State, msg: { readonly secret: Secret }): [State, { readonly leaked: string }] {
  return [{ n: s.n + 1 }, { leaked: msg.secret }];
}
`,
          "safe.ts": `
export type Secret = string & { readonly __label?: "secret" };
interface State { readonly n: number; }
export const start: State = { n: 0 };
export function handle(s: State, msg: { readonly secret: Secret }): [State, { readonly len: number }] {
  return [{ n: s.n + 1 }, { len: msg.secret.length }];
}
`,
        });
        const leakyPrv = runSync(ttsBin, ["prove", path.join(taintDir, "leaky.ts")]);
        const safePrv = runSync(ttsBin, ["prove", path.join(taintDir, "safe.ts")]);
        if (leakyPrv.code === 0) throw new Error("CRITICAL: leaky taint actor was NOT rejected by tts prove!");
        if (safePrv.code !== 0) throw new Error(`safe taint actor rejected: ${safePrv.stderr || safePrv.stdout}`);
        findings.taintControl = { leakyExitCode: leakyPrv.code, safeExitCode: safePrv.code };

        // (c) `tts-box init --template=hono` and `--template=express` full pipeline!
        for (const tmpl of ["hono", "express"]) {
          const tDir = path.join(dir, "init-" + tmpl);
          const initR = runSync(ttsBoxBin, ["init", tDir, `--template=${tmpl}`]);
          if (initR.code !== 0) throw new Error(`init ${tmpl} failed: ${initR.stderr}`);
          const chkR = runSync(ttsBin, ["check", path.join(tDir, "policy.ts"), path.join(tDir, "policy.test.ts")]);
          if (chkR.code !== 0) throw new Error(`init ${tmpl} check failed: ${chkR.stderr || chkR.stdout}`);
          const tstR = runSync(ttsBin, ["test", "--compare-node", path.join(tDir, "policy.test.ts")]);
          if (tstR.code !== 0) throw new Error(`init ${tmpl} test failed: ${tstR.stderr || tstR.stdout}`);
          const prvR = runSync(ttsBin, ["prove", path.join(tDir, "policy.ts")]);
          if (prvR.code !== 0) throw new Error(`init ${tmpl} prove failed: ${prvR.stderr || prvR.stdout}`);
          findings["init_" + tmpl] = { ok: true, proveMs: prvR.ms };
        }

        // (d) `tts-box dev` checked watch-reload (keeps last-known-good server alive on syntax/check error!)
        const devDir = path.join(dir, "dev-smoke");
        writeFiles(devDir, {
          "actor.ts": `
interface State { readonly v: number; }
interface HttpIn { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: string; }
export const start: State = { v: 1 };
export function handle(s: State, _msg: HttpIn): [State, { readonly reply: { readonly status: number; readonly body: string } }] {
  return [s, { reply: { status: 200, body: "v1" } }];
}
`,
          "manifest.json": JSON.stringify({
            processes: [{ name: "a", program: "actor.ts" }],
            boxes: [],
            listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "a" }],
          }),
        });
        const devListen = path.join(dir, "dev-listen.json");
        const devErr = [];
        devProc = spawn(ttsBoxBin, ["dev", path.join(devDir, "manifest.json")], {
          env: { ...process.env, TTS_BOX_LISTEN_FILE: devListen },
          stdio: ["ignore", "pipe", "pipe"],
        });
        devProc.stderr.on("data", (d) => devErr.push(d.toString()));
        const devPort1 = portOf((await waitListen(devListen, devProc, devErr)).http);
        const dv1 = await httpReq(devPort1, "GET", "/");
        if (dv1.status !== 200 || dv1.body !== "v1") throw new Error(`dev v1 failed: ${dv1.status} ${dv1.body}`);
        // Write broken TS -> dev must keep v1 alive!
        fs.writeFileSync(path.join(devDir, "actor.ts"), `export const broken: any = 1;\n`);
        await new Promise((r) => setTimeout(r, 700));
        const dvBroken = await httpReq(devPort1, "GET", "/");
        if (dvBroken.status !== 200 || dvBroken.body !== "v1") {
          throw new Error(`dev did not keep last-known-good alive on bad edit: ${dvBroken.status} ${dvBroken.body}`);
        }
        findings.devCheckedReload = { ok: true };

        // (e) Diagnostic clarity audit on 8 common TS idioms developers try in `tts`
        const probes = {
          type_assertion_as: `export const start = { n: 0 }; export function handle(s: { n: number }, m: { x: string }) { const y = m.x as string; return [s, y]; }`,
          typeof_expr: `export const start = { n: 0 }; export function handle(s: { n: number }, m: { x: string }) { return [s, typeof m.x]; }`,
          any_type: `export const start = { n: 0 }; export function handle(s: { n: number }, m: any) { return [s, m]; }`,
          class_decl: `class Foo { x = 1; } export const start = { n: 0 }; export function handle(s: { n: number }, _m: { x: number }) { return [s, new Foo().x]; }`,
          proto_key_map: `export const start = { map: 0 }; export function handle(s: { map: number }, _m: { x: number }) { return [s, s.map]; }`,
          date_now: `export const start = { n: 0 }; export function handle(s: { n: number }, _m: { x: number }) { return [s, Date.now()]; }`,
          for_in: `export const start = { n: 0 }; export function handle(s: { n: number }, m: { a: number }) { let c = 0; for (const k in m) { c += k.length; } return [s, c]; }`,
          in_on_object: `export const start = { n: 0 }; export function handle(s: { n: number }, m: { a?: number }) { return [s, "a" in m]; }`,
        };
        const diagReport = {};
        for (const [k, code] of Object.entries(probes)) {
          const f = path.join(dir, `diag_${k}.ts`);
          fs.writeFileSync(f, code);
          const r = runSync(ttsBin, ["check", "--json", f]);
          let parsed = null;
          try { parsed = JSON.parse(r.stdout); } catch {}
          diagReport[k] = {
            exit: r.code,
            diag: parsed?.diagnostics?.[0]?.message ?? (r.stderr || r.stdout).slice(0, 200),
            hasLineCol: Boolean(parsed?.diagnostics?.[0]?.line && parsed?.diagnostics?.[0]?.col),
          };
        }
        findings.diagnostics = diagReport;
        return findings;
      } finally {
        if (devProc && devProc.exitCode === null) { devProc.kill("SIGTERM"); await new Promise((r) => devProc.once("exit", r)); }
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
  await mockPg.close();
  await mockSmtp.close();
  await mockLlm.close();
  await decoys.close();
}

if (jsonOut) {
  fs.writeFileSync(jsonOut, JSON.stringify(results, null, 2));
  console.log(`\nWrote JSON results to ${jsonOut}`);
}

const passed = results.filter((r) => r.ok).length;
console.log(`\nSummary: ${passed}/${results.length} Wave 4 multi-tier production scenarios passed`);
