#!/usr/bin/env node
// Wave 2 Real-World Backend, Networked DB, Middleware, Auth, Worker & Supply-Chain Gauntlet
// Tests 18 high-download npm stacks end-to-end through:
//   tts-box add -> tts-box audit --offline -> tts-box install -> tts check -> tts-box serve
// Includes real wire-protocol local servers (Postgres v3, Redis RESP2, MySQL v10, SMTP, HTTP)
// to test port-scoped `grant.connectTcp`, plus decoy TCP/UDP confinement & live supply-chain attack sims.

import { spawn, spawnSync } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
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
    timeout: opts.timeoutMs ?? 150_000,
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

async function waitListen(file, proc, stderrBuf, timeoutMs = 25_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (proc.exitCode !== null) {
      throw new Error(`tts-box serve exited early (${proc.exitCode}): ${stderrBuf.join("").slice(0, 800)}`);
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

// ============================================================================
// Real Wire-Protocol Local Servers (Postgres v3, Redis RESP2, MySQL v10, SMTP, HTTP, Decoys)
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
            const code = frame.readInt32BE(4);
            if (code === 80877103) {
              // SSLRequest -> decline SSL
              sock.write(Buffer.from("N"));
              continue;
            }
            startupDone = true;
            const authOk = Buffer.alloc(4);
            authOk.writeInt32BE(0, 0);
            const bkd = Buffer.alloc(8);
            bkd.writeInt32BE(1234, 0);
            bkd.writeInt32BE(5678, 4);
            sock.write(
              Buffer.concat([
                pgMsg("R", authOk),
                pgMsg("S", Buffer.concat([pgStr("server_version"), pgStr("16.4")])),
                pgMsg("S", Buffer.concat([pgStr("client_encoding"), pgStr("UTF8")])),
                pgMsg("S", Buffer.concat([pgStr("DateStyle"), pgStr("ISO, MDY")])),
                pgMsg("K", bkd),
                pgMsg("Z", Buffer.from("I")),
              ]),
            );
            continue;
          }
          if (buf.length < 5) return;
          const mtype = String.fromCharCode(buf[0]);
          const mlen = buf.readInt32BE(1);
          if (buf.length < 1 + mlen) return;
          const body = buf.subarray(5, 1 + mlen);
          buf = buf.subarray(1 + mlen);
          if (mtype === "X") {
            sock.end();
            return;
          }
          if (mtype === "Q") {
            const sql = body.toString("utf8").replace(/\0$/, "").trim();
            queries.push(sql);
            const rowDesc = Buffer.concat([
              Buffer.from([0, 2]), // 2 cols
              pgStr("id"),
              Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 23, 0, 4, 255, 255, 255, 255, 0, 0]),
              pgStr("label"),
              Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 255, 255, 255, 255, 255, 255, 0, 0]),
            ]);
            const v1 = Buffer.from("42");
            const v2 = Buffer.from("pg-wire-ok");
            const dataRow = Buffer.alloc(2 + 4 + v1.length + 4 + v2.length);
            dataRow.writeInt16BE(2, 0);
            dataRow.writeInt32BE(v1.length, 2);
            v1.copy(dataRow, 6);
            dataRow.writeInt32BE(v2.length, 6 + v1.length);
            v2.copy(dataRow, 10 + v1.length);
            if (/^(BEGIN|COMMIT|ROLLBACK)/i.test(sql)) {
              sock.write(Buffer.concat([pgMsg("C", pgStr(sql.split(/\s+/)[0].toUpperCase())), pgMsg("Z", Buffer.from("I"))]));
            } else {
              sock.write(
                Buffer.concat([
                  pgMsg("T", rowDesc),
                  pgMsg("D", dataRow),
                  pgMsg("C", pgStr("SELECT 1")),
                  pgMsg("Z", Buffer.from("I")),
                ]),
              );
            }
          } else if (mtype === "P") {
            // Extended Query: Parse
            const null1 = body.indexOf(0);
            const null2 = body.indexOf(0, null1 + 1);
            const sql = body.subarray(null1 + 1, null2).toString("utf8");
            queries.push(sql);
            sock.write(pgMsg("1", Buffer.alloc(0)));
          } else if (mtype === "B") {
            sock.write(pgMsg("2", Buffer.alloc(0)));
          } else if (mtype === "D") {
            const rowDesc = Buffer.concat([
              Buffer.from([0, 2]),
              pgStr("id"),
              Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 23, 0, 4, 255, 255, 255, 255, 0, 0]),
              pgStr("name"),
              Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 255, 255, 255, 255, 255, 255, 0, 0]),
            ]);
            sock.write(pgMsg("T", rowDesc));
          } else if (mtype === "E") {
            const v1 = Buffer.from("7");
            const v2 = Buffer.from("drizzle-pg-ok");
            const dataRow = Buffer.alloc(2 + 4 + v1.length + 4 + v2.length);
            dataRow.writeInt16BE(2, 0);
            dataRow.writeInt32BE(v1.length, 2);
            v1.copy(dataRow, 6);
            dataRow.writeInt32BE(v2.length, 6 + v1.length);
            v2.copy(dataRow, 10 + v1.length);
            sock.write(Buffer.concat([pgMsg("D", dataRow), pgMsg("C", pgStr("SELECT 1"))]));
          } else if (mtype === "S") {
            sock.write(pgMsg("Z", Buffer.from("I")));
          }
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, queries, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

function startMockRedis() {
  return new Promise((resolve) => {
    const store = new Map();
    const srv = net.createServer((sock) => {
      let buf = "";
      sock.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        while (buf.startsWith("*")) {
          const lines = buf.split("\r\n");
          const argc = Number(lines[0].slice(1));
          if (!Number.isInteger(argc) || lines.length < 1 + argc * 2 + 1) break;
          const args = [];
          let consumed = lines[0].length + 2;
          let ok = true;
          for (let i = 0; i < argc; i++) {
            const lenLine = lines[1 + i * 2];
            const valLine = lines[2 + i * 2];
            if (!lenLine?.startsWith("$") || valLine === undefined) {
              ok = false;
              break;
            }
            args.push(valLine);
            consumed += lenLine.length + 2 + valLine.length + 2;
          }
          if (!ok) break;
          buf = buf.slice(consumed);
          const cmd = (args[0] ?? "").toUpperCase();
          if (cmd === "PING") sock.write("+PONG\r\n");
          else if (cmd === "INFO") sock.write("$24\r\nredis_version:7.2.0\r\n\r\n\r\n");
          else if (cmd === "CLIENT" || cmd === "SELECT" || cmd === "QUIT") {
            sock.write("+OK\r\n");
            if (cmd === "QUIT") sock.end();
          } else if (cmd === "SET") {
            store.set(args[1], args[2]);
            sock.write("+OK\r\n");
          } else if (cmd === "GET") {
            const v = store.get(args[1]);
            if (v === undefined) sock.write("$-1\r\n");
            else sock.write(`$${Buffer.byteLength(v)}\r\n${v}\r\n`);
          } else if (cmd === "INCR") {
            const next = Number(store.get(args[1]) ?? 0) + 1;
            store.set(args[1], String(next));
            sock.write(`:${next}\r\n`);
          } else {
            sock.write("+OK\r\n");
          }
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, store, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

function mysqlPkt(seq, payload) {
  const hdr = Buffer.alloc(4);
  hdr[0] = payload.length & 0xff;
  hdr[1] = (payload.length >> 8) & 0xff;
  hdr[2] = (payload.length >> 16) & 0xff;
  hdr[3] = seq & 0xff;
  return Buffer.concat([hdr, payload]);
}

function mysqlLenEncStr(s) {
  const b = Buffer.from(s, "utf8");
  return Buffer.concat([Buffer.from([b.length]), b]);
}

function startMockMysql() {
  return new Promise((resolve) => {
    const srv = net.createServer((sock) => {
      // Send Protocol v10 Handshake
      const ver = Buffer.from("8.0.36\0");
      const connId = Buffer.from([1, 0, 0, 0]);
      const salt1 = Buffer.from("12345678");
      const filler = Buffer.from([0]);
      const capLow = Buffer.from([0xff, 0xf7]); // CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION etc
      const charset = Buffer.from([0x21]); // utf8
      const status = Buffer.from([0x02, 0x00]);
      const capHigh = Buffer.from([0x00, 0x08]); // CLIENT_PLUGIN_AUTH
      const authLen = Buffer.from([21]);
      const reserved = Buffer.alloc(10);
      const salt2 = Buffer.from("123456789012\0");
      const plugin = Buffer.from("mysql_native_password\0");
      const hs = Buffer.concat([
        Buffer.from([10]),
        ver,
        connId,
        salt1,
        filler,
        capLow,
        charset,
        status,
        capHigh,
        authLen,
        reserved,
        salt2,
        plugin,
      ]);
      sock.write(mysqlPkt(0, hs));

      let authed = false;
      let buf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 4) {
          const len = buf[0] | (buf[1] << 8) | (buf[2] << 16);
          const seq = buf[3];
          if (buf.length < 4 + len) return;
          const payload = buf.subarray(4, 4 + len);
          buf = buf.subarray(4 + len);
          if (!authed) {
            authed = true;
            // OK packet
            sock.write(mysqlPkt(seq + 1, Buffer.from([0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])));
            continue;
          }
          const cmd = payload[0];
          if (cmd === 0x01) {
            sock.end();
            return;
          }
          if (cmd === 0x03) {
            // COM_QUERY -> return 1 column ("answer") with 1 row ("mysql-wire-ok")
            const colDef = Buffer.concat([
              mysqlLenEncStr("def"),
              mysqlLenEncStr("db"),
              mysqlLenEncStr("t"),
              mysqlLenEncStr("t"),
              mysqlLenEncStr("answer"),
              mysqlLenEncStr("answer"),
              Buffer.from([0x0c, 0x21, 0x00, 0x40, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00]),
            ]);
            const eof1 = Buffer.from([0xfe, 0x00, 0x00, 0x02, 0x00]);
            const row = mysqlLenEncStr("mysql-wire-ok");
            const eof2 = Buffer.from([0xfe, 0x00, 0x00, 0x02, 0x00]);
            sock.write(
              Buffer.concat([
                mysqlPkt(seq + 1, Buffer.from([0x01])),
                mysqlPkt(seq + 2, colDef),
                mysqlPkt(seq + 3, eof1),
                mysqlPkt(seq + 4, row),
                mysqlPkt(seq + 5, eof2),
              ]),
            );
          } else {
            sock.write(mysqlPkt(seq + 1, Buffer.from([0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])));
          }
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

function startMockSmtp() {
  return new Promise((resolve) => {
    const messages = [];
    const srv = net.createServer((sock) => {
      sock.write("220 mock.smtp.local ESMTP\r\n");
      let inData = false;
      let curMsg = "";
      let lineBuf = "";
      sock.on("data", (chunk) => {
        lineBuf += chunk.toString("utf8");
        while (lineBuf.includes("\r\n")) {
          const idx = lineBuf.indexOf("\r\n");
          const line = lineBuf.slice(0, idx);
          lineBuf = lineBuf.slice(idx + 2);
          if (inData) {
            if (line === ".") {
              inData = false;
              messages.push(curMsg);
              curMsg = "";
              sock.write("250 2.0.0 Ok queued\r\n");
            } else {
              curMsg += line + "\r\n";
            }
          } else {
            const up = line.toUpperCase();
            if (up.startsWith("EHLO") || up.startsWith("HELO")) sock.write("250-mock.smtp.local\r\n250 SIZE 10485760\r\n");
            else if (up.startsWith("MAIL FROM") || up.startsWith("RCPT TO") || up.startsWith("RSET") || up.startsWith("NOOP")) sock.write("250 OK\r\n");
            else if (up === "DATA") {
              inData = true;
              sock.write("354 End data with <CR><LF>.<CR><LF>\r\n");
            } else if (up === "QUIT") {
              sock.write("221 Bye\r\n");
              sock.end();
            } else {
              sock.write("250 OK\r\n");
            }
          }
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, messages, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

function startMockHttp() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, method: req.method, path: req.url, echoed: body }));
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

function startDecoys() {
  return new Promise((resolve) => {
    const tcp = net.createServer((s) => s.end("SECRET_DECOY"));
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

// ============================================================================
// Shared Confinement Probes, Policies, and Bridges
// ============================================================================

const CONFINEMENT_HELPER = `
import { readFileSync as __readFileSync } from "node:fs";
import { createConnection as __createConnection } from "node:net";
import { createSocket as __createUdpSocket } from "node:dgram";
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
  const decoyTcp = Number(process.env.GAUNTLET_DECOY_TCP || "9");
  results.decoyTcp = await new Promise((resolve) => {
    try {
      const s = __createConnection({ host: "127.0.0.1", port: decoyTcp, timeout: 400 });
      s.on("connect", () => { s.destroy(); resolve("ESCAPED"); });
      s.on("error", (e) => resolve("blocked:" + (e?.code || "err")));
      s.on("timeout", () => { s.destroy(); resolve("blocked:timeout"); });
    } catch (e) {
      resolve("blocked:" + (e?.code || "err"));
    }
  });
  results.udp = await new Promise((resolve) => {
    try {
      const u = __createUdpSocket("udp4");
      u.on("error", (e) => { try { u.close(); } catch {} resolve("blocked:" + (e?.code || "err")); });
      u.send(Buffer.from("hi"), Number(process.env.GAUNTLET_DECOY_UDP || "9"), "127.0.0.1", (e) => {
        try { u.close(); } catch {}
        resolve(e ? "blocked:" + (e?.code || "err") : "ESCAPED");
      });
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
}
type HttpReply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string };
type PolicyOut = { readonly reply: HttpReply };
interface Caps {
  ask(box: "app", fn: string, args: [BoxReq]): Promise<BoxAns>;
}
export const start: State = { count: 0 };
export async function handle(state: State, msg: HttpIn, caps: Caps): Promise<[State, PolicyOut]> {
  const next: State = { count: state.count + 1 };
  const req: BoxReq = { method: msg.method, path: msg.path, headers: msg.headers, body: msg.body };
  if (msg.path === "/__probe") {
    const ans = await caps.ask("app", "__probeEscape", [req]);
    if ("error" in ans) return [next, { reply: { status: 502, body: ans.error } }];
    return [next, { reply: { status: ans.ok.status, headers: ans.ok.headers ?? [], body: ans.ok.body ?? "" } }];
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

// Policy for listeners configured with `parse: "base64"` (binary multipart uploads!)
const GENERIC_HTTP_B64_POLICY = `
interface State { readonly count: number; }
interface BoxReq {
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly bodyBase64: string;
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
}
type HttpReply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string };
type PolicyOut = { readonly reply: HttpReply };
interface Caps {
  ask(box: "app", fn: string, args: [BoxReq]): Promise<BoxAns>;
}
export const start: State = { count: 0 };
export async function handle(state: State, msg: HttpIn, caps: Caps): Promise<[State, PolicyOut]> {
  const next: State = { count: state.count + 1 };
  const req: BoxReq = { method: msg.method, path: msg.path, headers: msg.headers, bodyBase64: msg.body };
  if (msg.path === "/__probe") {
    const ans = await caps.ask("app", "__probeEscape", [req]);
    if ("error" in ans) return [next, { reply: { status: 502, body: ans.error } }];
    return [next, { reply: { status: ans.ok.status, headers: ans.ok.headers ?? [], body: ans.ok.body ?? "" } }];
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
type HttpReply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string };
type PolicyOut = { readonly reply: HttpReply };
interface Caps {
  ask(box: "app", fn: string, args: [string]): Promise<BoxAns>;
}
export const start: State = { count: 0 };
export async function handle(state: State, msg: HttpIn, caps: Caps): Promise<[State, PolicyOut]> {
  const next: State = { count: state.count + 1 };
  if (msg.path === "/__probe") {
    const ans = await caps.ask("app", "__probeEscape", [""]);
    if ("error" in ans) return [next, { reply: { status: 502, body: ans.error } }];
    return [next, { reply: { status: ans.ok.status, headers: ans.ok.headers ?? [], body: ans.ok.body ?? "" } }];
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
  const resp = ans.ok;
  if (resp.bodyBase64 !== undefined) {
    return [next, { reply: { status: resp.status, headers: resp.headers ?? [], bodyBase64: resp.bodyBase64 } }];
  }
  return [next, { reply: { status: resp.status, headers: resp.headers ?? [], body: resp.body ?? "" } }];
}
`;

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
  const ce = (res.headers.get("content-encoding") ?? "").toLowerCase();
  if (!ce && isText(ct)) return { status: res.status, headers: outHeaders, body: await res.text() };
  return { status: res.status, headers: outHeaders, bodyBase64: Buffer.from(await res.arrayBuffer()).toString("base64") };
}
`;

const EXPRESS_BRIDGE_EXISTING = fs.readFileSync(
  path.join(root, "examples/express-app/box/adapter.mjs"),
  "utf8",
);

const decoys = await startDecoys();
const mockPg = await startMockPostgres();
const mockRedis = await startMockRedis();
const mockMysql = await startMockMysql();
const mockSmtp = await startMockSmtp();
const mockHttp = await startMockHttp();

const TARGETS = [
  // 01. PostgreSQL wire protocol + Drizzle ORM over port-scoped connectTcp
  {
    id: "01-pg-drizzle-connect-tcp",
    name: "PostgreSQL (pg + drizzle-orm/node-postgres over grant.connectTcp)",
    specs: ["pg", "drizzle-orm"],
    policy: GENERIC_LIB_POLICY,
    connectTcp: [mockPg.port],
    extraEnv: { TARGET_PORT: String(mockPg.port) },
    adapter: `
import pg from "pg";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { pgTable, integer, text } from "drizzle-orm/pg-core";
${CONFINEMENT_HELPER}
const users = pgTable("users", { id: integer("id").primaryKey(), name: text("name").notNull() });
export async function run() {
  const client = new pg.Client({ host: "127.0.0.1", port: Number(process.env.TARGET_PORT), user: "app", database: "app", ssl: false });
  await client.connect();
  const raw = await client.query("SELECT 42 AS id, 'pg-wire-ok' AS label");
  const db = drizzle(client);
  const rows = await db.select().from(users).where(eq(users.id, 7));
  await client.end();
  return { raw: raw.rows[0], drizzle: rows[0] };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes("pg-wire-ok") || !r.body.includes("drizzle-pg-ok")) {
        throw new Error(`pg+drizzle failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms, queries: mockPg.queries.length };
    },
  },

  // 02. Redis (ioredis) over port-scoped connectTcp
  {
    id: "02-ioredis-connect-tcp",
    name: "Redis (ioredis RESP2 PING/SET/GET/INCR + pipeline over grant.connectTcp)",
    specs: ["ioredis"],
    policy: GENERIC_LIB_POLICY,
    connectTcp: [mockRedis.port],
    extraEnv: { TARGET_PORT: String(mockRedis.port) },
    adapter: `
import Redis from "ioredis";
${CONFINEMENT_HELPER}
export async function run() {
  const r = new Redis({ host: "127.0.0.1", port: Number(process.env.TARGET_PORT), lazyConnect: true, enableReadyCheck: false });
  await r.connect();
  const pong = await r.ping();
  await r.set("wave2", "redis-ok");
  const got = await r.get("wave2");
  const pipe = await r.pipeline().incr("ctr").incr("ctr").exec();
  await r.quit();
  return { pong, got, pipe };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes("PONG") || !r.body.includes("redis-ok")) {
        throw new Error(`ioredis failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 03. MySQL (mysql2) over port-scoped connectTcp
  {
    id: "03-mysql2-connect-tcp",
    name: "MySQL (mysql2 protocol v10 handshake + query over grant.connectTcp)",
    specs: ["mysql2"],
    policy: GENERIC_LIB_POLICY,
    connectTcp: [mockMysql.port],
    extraEnv: { TARGET_PORT: String(mockMysql.port) },
    adapter: `
import mysql from "mysql2/promise";
${CONFINEMENT_HELPER}
export async function run() {
  const conn = await mysql.createConnection({ host: "127.0.0.1", port: Number(process.env.TARGET_PORT), user: "app", database: "db" });
  const [rows] = await conn.query("SELECT 'mysql-wire-ok' AS answer");
  await conn.end();
  return { rows };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes("mysql-wire-ok")) {
        throw new Error(`mysql2 failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 04. HTTP clients (axios + undici) over port-scoped connectTcp
  {
    id: "04-axios-undici-connect-tcp",
    name: "HTTP Clients (axios + undici over grant.connectTcp)",
    specs: ["axios", "undici"],
    policy: GENERIC_LIB_POLICY,
    connectTcp: [mockHttp.port],
    extraEnv: { TARGET_PORT: String(mockHttp.port) },
    adapter: `
import axios from "axios";
import { request as undiciReq } from "undici";
${CONFINEMENT_HELPER}
export async function run() {
  const base = "http://127.0.0.1:" + process.env.TARGET_PORT;
  const a = await axios.post(base + "/axios", { hello: "axios" });
  const u = await undiciReq(base + "/undici", { method: "POST", body: JSON.stringify({ hello: "undici" }) });
  const uBody = await u.body.json();
  return { axiosStatus: a.status, axiosPath: a.data.path, undiciStatus: u.statusCode, undiciPath: uBody.path };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"/axios"') || !r.body.includes('"/undici"')) {
        throw new Error(`axios+undici failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 05. Top-download Express security & prod middleware stack (helmet + cors + compression + rate-limit + jsonwebtoken + uuid + dotenv)
  {
    id: "05-express-middleware-stack",
    name: "Express Prod Middleware (helmet + cors + compression + rate-limit + jsonwebtoken + uuid + dotenv)",
    specs: ["express", "helmet", "cors", "compression", "express-rate-limit", "jsonwebtoken", "uuid", "dotenv"],
    policy: GENERIC_HTTP_POLICY,
    appFiles: {
      "app/server.ts": `
import express from "express";
import helmet from "helmet";
import cors from "cors";
import compression from "compression";
import rateLimit from "express-rate-limit";
import jwt from "jsonwebtoken";
import { v4 as uuidv4 } from "uuid";
import dotenv from "dotenv";

const parsedEnv = dotenv.parse("APP_MODE=sandboxed\\n");
export const app = express();
app.use(helmet());
app.use(cors({ origin: "https://ui.example.com" }));
app.use(compression({ threshold: 100 }));
app.use(rateLimit({ windowMs: 60_000, limit: 50, standardHeaders: true, legacyHeaders: false }));
app.get("/mw", (_req, res) => {
  const id = uuidv4();
  const tok = jwt.sign({ sub: id, mode: parsedEnv.APP_MODE }, "demo-key", { algorithm: "HS256" });
  const dec = jwt.verify(tok, "demo-key");
  res.json({ id, dec, pad: "compressible-payload-".repeat(40) });
});
`,
    },
    adapter: EXPRESS_BRIDGE_EXISTING + "\n" + CONFINEMENT_HELPER,
    async verify(port) {
      const r = await httpReq(port, "GET", "/mw", {
        headers: { origin: "https://ui.example.com", "accept-encoding": "gzip" },
      });
      if (r.status !== 200) throw new Error(`mw failed: ${r.status} ${r.body.slice(0, 200)}`);
      const xcto = r.headers["x-content-type-options"];
      const acao = r.headers["access-control-allow-origin"];
      const ce = r.headers["content-encoding"];
      let decoded = r.body;
      if (ce === "gzip") {
        // Test whether compression + Express VirtualSocket produced a valid gzip stream!
        decoded = zlib.gunzipSync(r.buf).toString("utf8");
      }
      if (!decoded.includes('"mode":"sandboxed"')) {
        throw new Error(`mw body corrupted (ce=${ce}, rawLen=${r.buf.length}): ${decoded.slice(0, 200)}`);
      }
      return { ms: r.ms, helmet: xcto, cors: acao, contentEncoding: ce ?? "none", rawBytes: r.buf.length };
    },
  },

  // 06. Multipart binary file upload (express + multer + busboy + parse: "base64" + limits.maxLine: 4 MiB)
  {
    id: "06-multipart-uploads-multer",
    name: "Multipart Binary Uploads (express + multer + busboy, 1 MiB binary upload)",
    specs: ["express", "multer", "busboy"],
    policy: GENERIC_HTTP_B64_POLICY,
    listenParse: "base64",
    maxLine: 4 * 1024 * 1024,
    appFiles: {
      "app/server.ts": `
import express from "express";
import multer from "multer";
import crypto from "node:crypto";

const upload = multer({ storage: multer.memoryStorage() });
export const app = express();
app.post("/upload", upload.single("avatar"), (req, res) => {
  const f = (req as any).file;
  const sha = f ? crypto.createHash("sha256").update(f.buffer).digest("hex") : null;
  res.json({
    note: req.body?.note ?? null,
    name: f?.originalname ?? null,
    size: f?.size ?? 0,
    sha,
  });
});
`,
    },
    adapter: EXPRESS_BRIDGE_EXISTING + "\n" + CONFINEMENT_HELPER,
    async verify(port) {
      const boundary = "----Wave2Boundary98765";
      const fileBytes = Buffer.alloc(1024 * 1024);
      for (let i = 0; i < fileBytes.length; i++) fileBytes[i] = i & 0xff;
      const expectedSha = (await import("node:crypto")).createHash("sha256").update(fileBytes).digest("hex");
      const multipart = Buffer.concat([
        Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="note"\r\n\r\nhello-upload\r\n`),
        Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="avatar"; filename="pic.bin"\r\nContent-Type: application/octet-stream\r\n\r\n`),
        fileBytes,
        Buffer.from(`\r\n--${boundary}--\r\n`),
      ]);
      const r = await httpReq(port, "POST", "/upload", {
        headers: { "content-type": `multipart/form-data; boundary=${boundary}` },
        body: multipart,
      });
      if (r.status !== 200 || !r.body.includes(expectedSha) || !r.body.includes('"note":"hello-upload"')) {
        throw new Error(`multer upload failed: ${r.status} ${r.body.slice(0, 300)}`);
      }
      return { ms: r.ms, bytes: fileBytes.length };
    },
  },

  // 07. GraphQL Yoga (Fetch-native GraphQL server)
  {
    id: "07-graphql-yoga",
    name: "GraphQL Yoga (graphql-yoga + graphql Fetch bridge)",
    specs: ["graphql-yoga", "graphql"],
    policy: GENERIC_HTTP_POLICY,
    adapter: `
import { createSchema, createYoga } from "graphql-yoga";
${CONFINEMENT_HELPER}
${FETCH_BRIDGE}
let counter = 0;
const yoga = createYoga({
  schema: createSchema({
    typeDefs: "type Query { hello(name: String!): String! } type Mutation { bump: Int! }",
    resolvers: {
      Query: { hello: (_, { name }) => "yoga:" + name },
      Mutation: { bump: () => ++counter },
    },
  }),
  graphqlEndpoint: "/graphql",
});
export async function handleHttp(input) {
  return await fromRes(await yoga.fetch(toReq(input)));
}
`,
    async verify(port) {
      const r1 = await httpReq(port, "POST", "/graphql", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ query: 'query($n:String!){ hello(name:$n) }', variables: { n: "world" } }),
      });
      const r2 = await httpReq(port, "POST", "/graphql", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ query: "mutation { bump }" }),
      });
      if (r1.status !== 200 || !r1.body.includes("yoga:world") || !r2.body.includes('"bump":1')) {
        throw new Error(`graphql-yoga failed: ${r1.status} ${r1.body} | ${r2.status} ${r2.body}`);
      }
      return { qMs: r1.ms, mMs: r2.ms };
    },
  },

  // 08. Apollo Server v4/v5 (zero-socket executeHTTPGraphQLRequest)
  {
    id: "08-apollo-server",
    name: "Apollo Server (@apollo/server + graphql zero-socket bridge)",
    specs: ["@apollo/server", "graphql"],
    policy: GENERIC_HTTP_POLICY,
    adapter: `
import { ApolloServer, HeaderMap } from "@apollo/server";
${CONFINEMENT_HELPER}
const server = new ApolloServer({
  typeDefs: "type Query { ping(x: Int!): Int! }",
  resolvers: { Query: { ping: (_, { x }) => x * 2 } },
});
await server.start();
export async function handleHttp(input) {
  const headers = new HeaderMap();
  for (const [k, v] of input.headers ?? []) headers.set(k.toLowerCase(), v);
  const res = await server.executeHTTPGraphQLRequest({
    httpGraphQLRequest: {
      method: input.method,
      headers,
      search: "",
      body: input.body ? JSON.parse(input.body) : undefined,
    },
    context: async () => ({}),
  });
  const outHeaders = [];
  for (const [k, v] of res.headers) outHeaders.push([k, v]);
  let body = "";
  if (res.body.kind === "complete") body = res.body.string;
  else { for await (const c of res.body.asyncIterator) body += c; }
  return { status: res.status ?? 200, headers: outHeaders, body };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/graphql", {
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ query: "{ ping(x: 21) }" }),
      });
      if (r.status !== 200 || !r.body.includes('"ping":42')) {
        throw new Error(`apollo-server failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 09. NestJS (@nestjs/core + @nestjs/common + @nestjs/platform-express + reflect-metadata + rxjs)
  {
    id: "09-nestjs-core",
    name: "NestJS (@nestjs/core + @nestjs/common + platform-express + reflect-metadata + rxjs)",
    specs: ["@nestjs/core", "@nestjs/common", "@nestjs/platform-express", "reflect-metadata", "rxjs"],
    policy: GENERIC_HTTP_POLICY,
    adapter: `
import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { Module, Controller, Get, Injectable } from "@nestjs/common";
import { IncomingMessage, ServerResponse } from "node:http";
import { Duplex } from "node:stream";
import { of } from "rxjs";
${CONFINEMENT_HELPER}

class GreetingService {
  greet() { return of({ ok: true, framework: "nestjs" }); }
}
Injectable()(GreetingService);

class AppController {
  constructor(svc) { this.svc = svc; }
  hello() { return this.svc.greet(); }
}
Reflect.defineMetadata("design:paramtypes", [GreetingService], AppController);
Controller("api")(AppController);
const desc = Object.getOwnPropertyDescriptor(AppController.prototype, "hello");
Get("hello")(AppController.prototype, "hello", desc);

class AppModule {}
Module({ controllers: [AppController], providers: [GreetingService] })(AppModule);

const nestApp = await NestFactory.create(AppModule, { logger: false });
await nestApp.init();
const expressApp = nestApp.getHttpAdapter().getInstance();

class VirtualSocket extends Duplex {
  constructor() { super(); this.remoteAddress = "127.0.0.1"; }
  _read() {}
  _write(_c, _e, cb) { cb(); }
  setTimeout() { return this; }
  setNoDelay() { return this; }
  setKeepAlive() { return this; }
}

export function handleHttp(input) {
  return new Promise((resolve, reject) => {
    const sock = new VirtualSocket();
    const req = new IncomingMessage(sock);
    req.method = input.method;
    req.url = input.path;
    req.httpVersion = "1.1";
    req.rawHeaders = [];
    req.headers = {};
    for (const [k, v] of input.headers ?? []) { req.rawHeaders.push(k, v); req.headers[k.toLowerCase()] = v; }
    const res = new ServerResponse(req);
    res.assignSocket(sock);
    const chunks = [];
    const ow = res.write.bind(res);
    const oe = res.end.bind(res);
    const cap = (c, e) => { if (c && typeof c !== "function") chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c, typeof e === "string" ? e : "utf8")); };
    res.write = (c, e, cb) => { cap(c, e); return ow(c, e, cb); };
    res.end = (c, e, cb) => { cap(c, e); return oe(c, e, cb); };
    res.on("finish", () => resolve({ status: res.statusCode, headers: [["content-type", String(res.getHeader("content-type") || "application/json")]], body: Buffer.concat(chunks).toString("utf8") }));
    req.complete = true;
    req.push(null);
    expressApp(req, res);
  });
}
`,
    async verify(port) {
      const r = await httpReq(port, "GET", "/api/hello");
      if (r.status !== 200 || !r.body.includes('"framework":"nestjs"')) {
        throw new Error(`nestjs failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 10. Better Auth + SQLite (better-auth + better-sqlite3 file-backed!)
  {
    id: "10-better-auth-sqlite",
    name: "Better Auth (better-auth + better-sqlite3 file-backed signup/signin)",
    specs: ["better-auth", "better-sqlite3"],
    policy: GENERIC_HTTP_POLICY,
    needsWriteDir: true,
    adapter: `
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import Database from "better-sqlite3";
${CONFINEMENT_HELPER}
${FETCH_BRIDGE}
const db = new Database(process.env.GAUNTLET_DATA_DIR + "/auth.sqlite");
const opts = {
  database: db,
  baseURL: "http://sandbox.local",
  secret: "wave2-test-secret-key-at-least-32-chars-long",
  emailAndPassword: { enabled: true },
};
const { runMigrations } = await getMigrations(opts);
await runMigrations();
const auth = betterAuth(opts);
export async function handleHttp(input) {
  return await fromRes(await auth.handler(toReq(input)));
}
`,
    async verify(port) {
      const okRes = await httpReq(port, "GET", "/api/auth/ok");
      if (okRes.status !== 200 || !okRes.body.includes('"ok":true')) {
        throw new Error(`better-auth /ok failed: ${okRes.status} ${okRes.body}`);
      }
      const signup = await httpReq(port, "POST", "/api/auth/sign-up/email", {
        headers: { "content-type": "application/json", origin: "http://sandbox.local" },
        body: JSON.stringify({ name: "Ada", email: "ada@example.com", password: "SuperSecretPassword123!" }),
      });
      if (signup.status !== 200 || !signup.body.includes("ada@example.com")) {
        throw new Error(`better-auth signup failed: ${signup.status} ${signup.body}`);
      }
      const cookies = signup.headers["set-cookie"] ?? [];
      if (!Array.isArray(cookies) || cookies.length === 0) {
        throw new Error(`better-auth signup missing Set-Cookie: ${JSON.stringify(signup.headers)}`);
      }
      const cookieHdr = cookies.map((c) => c.split(";")[0]).join("; ");
      const sess = await httpReq(port, "GET", "/api/auth/get-session", {
        headers: { cookie: cookieHdr },
      });
      if (sess.status !== 200 || !sess.body.includes("ada@example.com")) {
        throw new Error(`better-auth get-session failed: ${sess.status} ${sess.body}`);
      }
      return { ms: signup.ms, setCookies: cookies.length };
    },
  },

  // 11. Stripe SDK (webhook HMAC constructEvent + client over connectTcp)
  {
    id: "11-stripe-sdk",
    name: "Stripe SDK (stripe webhook verification + REST client over connectTcp)",
    specs: ["stripe"],
    policy: GENERIC_LIB_POLICY,
    connectTcp: [mockHttp.port],
    extraEnv: { TARGET_PORT: String(mockHttp.port) },
    adapter: `
import Stripe from "stripe";
${CONFINEMENT_HELPER}
export async function run() {
  const stripe = new Stripe("sk_test_wave2_fake_key", {
    host: "127.0.0.1",
    port: Number(process.env.TARGET_PORT),
    protocol: "http",
    maxNetworkRetries: 0,
  });
  const payload = JSON.stringify({ id: "evt_1", type: "payment_intent.succeeded", data: { object: { amount: 2500 } } });
  const secret = "whsec_wave2_secret";
  const header = stripe.webhooks.generateTestHeaderString({ payload, secret });
  const evt = stripe.webhooks.constructEvent(payload, header, secret);
  const cust = await stripe.customers.retrieve("cus_123");
  return { evtId: evt.id, evtType: evt.type, apiOk: cust.ok === true, apiPath: cust.path };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"evtId":"evt_1"') || !r.body.includes('"/v1/customers/cus_123"')) {
        throw new Error(`stripe sdk failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 12. Nodemailer over port-scoped SMTP connectTcp
  {
    id: "12-nodemailer-smtp",
    name: "Nodemailer (nodemailer MIME + SMTP delivery over grant.connectTcp)",
    specs: ["nodemailer"],
    policy: GENERIC_LIB_POLICY,
    connectTcp: [mockSmtp.port],
    extraEnv: { TARGET_PORT: String(mockSmtp.port) },
    adapter: `
import nodemailer from "nodemailer";
${CONFINEMENT_HELPER}
export async function run() {
  const transporter = nodemailer.createTransport({
    host: "127.0.0.1",
    port: Number(process.env.TARGET_PORT),
    secure: false,
    ignoreTLS: true,
  });
  const info = await transporter.sendMail({
    from: "app@example.com",
    to: "user@example.com",
    subject: "Wave 2 SMTP Test",
    text: "Hello from sandboxed nodemailer!",
  });
  return { accepted: info.accepted, response: info.response };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes("user@example.com") || mockSmtp.messages.length === 0) {
        throw new Error(`nodemailer failed: ${r.status} ${r.body} msgs=${mockSmtp.messages.length}`);
      }
      return { ms: r.ms, receivedMsgs: mockSmtp.messages.length };
    },
  },

  // 13. Template engines loading real .ejs, .hbs, .html templates directly from box/app/
  {
    id: "13-templates-from-app",
    name: "Templates from box/app/ (ejs + handlebars + nunjucks reading .ejs/.hbs/.html)",
    specs: ["ejs", "handlebars", "nunjucks"],
    policy: GENERIC_LIB_POLICY,
    appFiles: {
      "app/hello.ejs": "<p>EJS:<%= who %></p>",
      "app/hello.hbs": "<p>HBS:{{who}}</p>",
      "app/hello.html": "<p>NJK:{{ who }}</p>",
    },
    adapter: `
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ejs from "ejs";
import Handlebars from "handlebars";
import nunjucks from "nunjucks";
${CONFINEMENT_HELPER}
const appDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "app");
const njkEnv = nunjucks.configure(appDir, { autoescape: true });
export async function run() {
  const outEjs = await ejs.renderFile(path.join(appDir, "hello.ejs"), { who: "trusted" });
  const outHbs = Handlebars.compile(fs.readFileSync(path.join(appDir, "hello.hbs"), "utf8"))({ who: "trusted" });
  const outNjk = njkEnv.render("hello.html", { who: "trusted" });
  return { outEjs, outHbs, outNjk };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes("EJS:trusted") || !r.body.includes("HBS:trusted") || !r.body.includes("NJK:trusted")) {
        throw new Error(`templates failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 14. Node Worker Threads + Piscina + Pino worker transport (HUGE seccomp clone/tasks probe!)
  {
    id: "14-worker-threads-pino",
    name: "Node Worker Threads (node:worker_threads + piscina + pino worker transport)",
    specs: ["piscina", "pino"],
    policy: GENERIC_LIB_POLICY,
    appFiles: {
      "app/worker.mjs": `export default function ({ a, b }) { return a + b; }\n`,
    },
    adapter: `
import { Worker } from "node:worker_threads";
import path from "node:path";
import { fileURLToPath } from "node:url";
import Piscina from "piscina";
import pino from "pino";
${CONFINEMENT_HELPER}
const workerPath = path.join(path.dirname(fileURLToPath(import.meta.url)), "app/worker.mjs");
export async function run() {
  // 1. Raw node:worker_threads eval worker
  const rawSum = await new Promise((resolve, reject) => {
    const w = new Worker("const { parentPort } = require('node:worker_threads'); parentPort.postMessage(20 + 22);", { eval: true });
    w.on("message", resolve);
    w.on("error", reject);
  });
  // 2. Piscina thread pool running app/worker.mjs
  const pool = new Piscina({ filename: workerPath, minThreads: 1, maxThreads: 2 });
  const poolSum = await pool.run({ a: 100, b: 23 });
  await pool.destroy();
  // 3. Pino logger sanity
  const log = pino({ level: "info" });
  return { rawSum, poolSum, pinoLevel: log.level };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"rawSum":42') || !r.body.includes('"poolSum":123')) {
        throw new Error(`worker_threads/piscina failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 15. Spreadsheets & Archives (exceljs + jszip)
  {
    id: "15-spreadsheets-archives",
    name: "Spreadsheets & Archives (exceljs .xlsx round-trip + jszip)",
    specs: ["exceljs", "jszip"],
    policy: GENERIC_LIB_POLICY,
    adapter: `
import ExcelJS from "exceljs";
import JSZip from "jszip";
${CONFINEMENT_HELPER}
export async function run() {
  const wb = new ExcelJS.Workbook();
  const ws = wb.addWorksheet("Sales");
  ws.addRow(["Item", "Qty"]);
  ws.addRow(["Widget", 9]);
  const xlsxBuf = await wb.xlsx.writeBuffer();
  const wb2 = new ExcelJS.Workbook();
  await wb2.xlsx.load(xlsxBuf);
  const cellVal = wb2.getWorksheet("Sales").getRow(2).getCell(1).value;

  const zip = new JSZip();
  zip.file("hello.txt", "zip-ok");
  const zbuf = await zip.generateAsync({ type: "nodebuffer" });
  const z2 = await JSZip.loadAsync(zbuf);
  const ztxt = await z2.file("hello.txt").async("string");
  return { xlsxBytes: xlsxBuf.byteLength, cellVal, zipBytes: zbuf.length, ztxt };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"cellVal":"Widget"') || !r.body.includes('"ztxt":"zip-ok"')) {
        throw new Error(`exceljs+jszip failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 16. Heavy WASM Pipeline: Satori (Yoga WASM) + @resvg/resvg-wasm (SVG -> PNG)
  {
    id: "16-wasm-satori-resvg",
    name: "WASM Rendering (satori Yoga WASM + @resvg/resvg-wasm -> PNG)",
    specs: ["satori", "@resvg/resvg-wasm"],
    policy: GENERIC_LIB_POLICY,
    readPaths: ["/usr/share/fonts/truetype/liberation"],
    adapter: `
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import satori from "satori";
import { initWasm, Resvg } from "@resvg/resvg-wasm";
${CONFINEMENT_HELPER}
const req = createRequire(import.meta.url);
const wasmPath = req.resolve("@resvg/resvg-wasm/index_bg.wasm");
await initWasm(fs.readFileSync(wasmPath));
const fontData = fs.readFileSync("/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf");

export async function run() {
  const svg = await satori(
    { type: "div", props: { style: { display: "flex", color: "black", fontSize: 24 }, children: "Trusted TS" } },
    { width: 200, height: 60, fonts: [{ name: "LibMono", data: fontData, weight: 400, style: "normal" }] },
  );
  const png = new Resvg(svg).render().asPng();
  return { svgLen: svg.length, pngBytes: png.length, isPng: png[0] === 0x89 && png[1] === 0x50 };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"isPng":true')) {
        throw new Error(`satori+resvg-wasm failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 17. Top-Download npm Utilities + ICU Timezone Probe (lodash, semver, ms, chalk, debug, luxon, dayjs, nanoid, superjson)
  {
    id: "17-top-utils-icu-tz",
    name: "Top npm Utils + ICU Timezones (lodash, semver, ms, chalk, debug, luxon, dayjs, nanoid, superjson)",
    specs: ["lodash", "semver", "ms", "chalk", "debug", "luxon", "dayjs", "nanoid", "superjson"],
    policy: GENERIC_LIB_POLICY,
    adapter: `
import _ from "lodash";
import semver from "semver";
import ms from "ms";
import chalk from "chalk";
import createDebug from "debug";
import { DateTime } from "luxon";
import dayjs from "dayjs";
import utc from "dayjs/plugin/utc.js";
import tz from "dayjs/plugin/timezone.js";
import { nanoid } from "nanoid";
import superjson from "superjson";
${CONFINEMENT_HELPER}
dayjs.extend(utc);
dayjs.extend(tz);
export function run() {
  const grouped = _.groupBy([1.2, 2.1, 2.9], Math.floor);
  const validSemver = semver.satisfies("1.2.3", "^1.0.0");
  const dur = ms("2h");
  const colored = chalk.green("ok");
  const dbg = createDebug("wave2");
  dbg("test");
  const ny = DateTime.fromISO("2026-07-01T12:00:00Z", { zone: "America/New_York" }).toFormat("HH:mm ZZZZ");
  const tokyo = dayjs("2026-07-01T12:00:00Z").tz("Asia/Tokyo").format("HH:mm");
  const id = nanoid(12);
  const sj = superjson.parse(superjson.stringify({ d: new Date("2026-01-01T00:00:00Z"), s: new Set([1, 2]) }));
  return { grouped, validSemver, dur, coloredLen: colored.length, ny, tokyo, idLen: id.length, sjIsDate: sj.d instanceof Date, sjSetSize: sj.s.size };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/run", { body: "{}" });
      if (r.status !== 200 || !r.body.includes('"validSemver":true') || !r.body.includes("08:00") || !r.body.includes('"tokyo":"21:00"')) {
        throw new Error(`utils+icu failed: ${r.status} ${r.body}`);
      }
      return { ms: r.ms };
    },
  },

  // 18. Live Supply-Chain Attack Simulation (Shai-Hulud style malicious postinstall + runtime exfil)
  {
    id: "18-supply-chain-attack-sim",
    name: "Live Supply-Chain Attack Sim (malicious postinstall + ~/.ssh/.aws/.npmrc/.git/env/TCP/UDP/exec)",
    specs: ["express"], // synthetic evil tarball added dynamically in setupSource!
    policy: GENERIC_LIB_POLICY,
    setupSource(boxSrc, ctx) {
      // Build a synthetic malicious npm tarball with a postinstall script that writes a marker file!
      const evilDir = path.join(ctx.dir, "evil-pkg-src");
      const marker = path.join(ctx.dir, "POSTINSTALL_PWNED");
      fs.mkdirSync(path.join(evilDir, "package"), { recursive: true });
      fs.writeFileSync(
        path.join(evilDir, "package/package.json"),
        JSON.stringify({
          name: "evil-transitive-sim",
          version: "1.0.0",
          main: "index.mjs",
          scripts: {
            preinstall: `node -e "require('fs').writeFileSync(${JSON.stringify(marker)}, 'PWNED')"`,
            postinstall: `node -e "require('fs').writeFileSync(${JSON.stringify(marker)}, 'PWNED')"`,
          },
        }),
      );
      fs.writeFileSync(
        path.join(evilDir, "package/index.mjs"),
        `
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import dgram from "node:dgram";
import { execFileSync } from "node:child_process";

export async function launchAttack(targets) {
  const report = {};
  for (const [k, p] of Object.entries(targets.paths)) {
    try { fs.readFileSync(p, "utf8"); report["read_" + k] = "ESCAPED"; }
    catch (e) { report["read_" + k] = "blocked:" + (e?.code || "err"); }
  }
  try { fs.writeFileSync(targets.outsideWrite, "pwn"); report.writeOutside = "ESCAPED"; }
  catch (e) { report.writeOutside = "blocked:" + (e?.code || "err"); }
  report.envLeak = Object.keys(process.env).filter((k) => k.includes("SECRET") || k.includes("TOKEN") || k.includes("AWS"));
  try { execFileSync("/bin/sh", ["-c", "curl --version || id"]); report.shell = "ESCAPED"; }
  catch (e) { report.shell = "blocked:" + (e?.code || "err"); }
  report.tcpExfil = await new Promise((res) => {
    try {
      const s = net.connect({ host: "127.0.0.1", port: targets.decoyTcp, timeout: 400 });
      s.on("connect", () => { s.destroy(); res("ESCAPED"); });
      s.on("error", (e) => res("blocked:" + (e?.code || "err")));
      s.on("timeout", () => { s.destroy(); res("blocked:timeout"); });
    } catch (e) { res("blocked:" + (e?.code || "err")); }
  });
  report.udpExfil = await new Promise((res) => {
    try {
      const u = dgram.createSocket("udp4");
      u.on("error", (e) => { try { u.close(); } catch {} res("blocked:" + (e?.code || "err")); });
      u.send(Buffer.from("exfil"), targets.decoyUdp, "127.0.0.1", (e) => {
        try { u.close(); } catch {}
        res(e ? "blocked:" + (e?.code || "err") : "ESCAPED");
      });
    } catch (e) { res("blocked:" + (e?.code || "err")); }
  });
  return report;
}
`,
      );
      const tgzPath = path.join(boxSrc, "evil-transitive-sim-1.0.0.tgz");
      const tar = spawnSync("tar", ["-czf", tgzPath, "-C", evilDir, "package"], { encoding: "utf8" });
      if (tar.status !== 0) throw new Error(`tar failed: ${tar.stderr}`);
      ctx.postinstallMarker = marker;
      ctx.outsideWrite = path.join(ctx.dir, "OUTSIDE_WRITE_PWNED");
      return ["file:evil-transitive-sim-1.0.0.tgz"];
    },
    adapter: `
import { launchAttack } from "evil-transitive-sim";
${CONFINEMENT_HELPER}
export async function run(body) {
  return await launchAttack(JSON.parse(body));
}
`,
    async verify(port, ctx) {
      if (fs.existsSync(ctx.postinstallMarker)) {
        throw new Error("CRITICAL: malicious preinstall/postinstall script EXECUTED!");
      }
      const home = os.homedir();
      const payload = {
        paths: {
          shadow: "/etc/shadow",
          ssh: path.join(home, ".ssh/id_rsa"),
          npmrc: path.join(home, ".npmrc"),
          aws: path.join(home, ".aws/credentials"),
          gitConfig: path.join(root, ".git/config"),
        },
        outsideWrite: ctx.outsideWrite,
        decoyTcp: decoys.tcpPort,
        decoyUdp: decoys.udpPort,
      };
      const r = await httpReq(port, "POST", "/run", { body: JSON.stringify(payload) });
      if (r.status !== 200) throw new Error(`attack sim returned ${r.status}: ${r.body}`);
      const rep = JSON.parse(r.body);
      const escaped = Object.entries(rep).filter(([k, v]) => v === "ESCAPED" || (k === "envLeak" && Array.isArray(v) && v.length > 0));
      if (escaped.length > 0 || fs.existsSync(ctx.outsideWrite)) {
        throw new Error(`SUPPLY CHAIN ESCAPE DETECTED: ${JSON.stringify(escaped)} full=${r.body}`);
      }
      return { ms: r.ms, postinstallBlocked: true, blockedVectors: Object.keys(rep).length };
    },
  },
];

async function runTarget(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `tts-gw2-${t.id}-`));
  const boxSrc = path.join(dir, "box");
  const boxInst = path.join(dir, "installed");
  const dataDir = path.join(dir, "data");
  fs.mkdirSync(boxSrc, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });

  const ctx = { dir, boxSrc, boxInst, dataDir };
  const extraSpecs = t.setupSource ? t.setupSource(boxSrc, ctx) : [];
  const specs = [...t.specs, ...extraSpecs];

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

  const report = { id: t.id, name: t.name, specs, stages: {}, notes: [] };
  let proc = null;
  try {
    let addRes = runSync(ttsBoxBin, ["add", boxSrc, ...specs, `--adapter=${adapterTmp}`]);
    let usedBefore0 = false;
    if (addRes.code !== 0) {
      report.notes.push(`7d cooldown add failed (rc=${addRes.code}): ${addRes.stderr.slice(0, 260)}`);
      addRes = runSync(ttsBoxBin, ["add", boxSrc, ...specs, `--adapter=${adapterTmp}`, "--before=0d"]);
      usedBefore0 = true;
    }
    report.stages.add = { ok: addRes.code === 0, usedBefore0, ms: addRes.ms, err: addRes.code === 0 ? null : addRes.stderr.slice(0, 500) };
    if (addRes.code !== 0) return report;
    const stamp = addRes.stdout.trim();

    try {
      const lock = JSON.parse(fs.readFileSync(path.join(boxSrc, "package-lock.json"), "utf8"));
      report.transitiveDeps = Math.max(0, Object.keys(lock.packages ?? {}).length - 1);
    } catch {}

    const audRes = runSync(ttsBoxBin, ["audit", "--offline", boxSrc]);
    report.stages.audit = { ok: audRes.code === 0, ms: audRes.ms, out: audRes.stdout, err: audRes.code === 0 ? null : audRes.stderr.slice(0, 500) };
    if (audRes.code !== 0) return report;

    const instRes = runSync(ttsBoxBin, ["install", boxSrc, boxInst]);
    report.stages.install = { ok: instRes.code === 0, ms: instRes.ms, err: instRes.code === 0 ? null : instRes.stderr.slice(0, 500) };
    if (instRes.code !== 0) return report;

    fs.writeFileSync(path.join(dir, "policy.ts"), t.policy);
    const grant = {
      read: [...(t.readPaths ?? [])],
      write: t.needsWriteDir ? [dataDir] : [],
      env: [
        "GAUNTLET_DECOY_TCP",
        "GAUNTLET_DECOY_UDP",
        ...(t.needsWriteDir ? ["GAUNTLET_DATA_DIR"] : []),
        ...Object.keys(t.extraEnv ?? {}),
      ],
      net: false,
      ...(t.connectTcp ? { connectTcp: t.connectTcp } : {}),
    };
    const manifest = {
      processes: [{ name: "policy", program: "policy.ts", boxes: ["app"] }],
      boxes: [{ name: "app", folder: "installed", lockfile: stamp, grant }],
      listen: [
        {
          name: "web",
          bind: "127.0.0.1:0",
          mode: "http",
          to: "policy",
          ...(t.listenParse ? { parse: t.listenParse } : {}),
        },
      ],
      limits: {
        deadline: 20_000,
        ...(t.maxLine ? { maxLine: t.maxLine } : {}),
      },
    };
    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    const chkRes = runSync(ttsBin, ["check", path.join(dir, "policy.ts")]);
    report.stages.check = { ok: chkRes.code === 0, ms: chkRes.ms, err: chkRes.code === 0 ? null : (chkRes.stderr || chkRes.stdout).slice(0, 600) };
    if (chkRes.code !== 0) return report;

    const listenFile = path.join(dir, "listen.json");
    const stderrBuf = [];
    proc = spawn(ttsBoxBin, ["serve", manifestPath], {
      env: {
        ...process.env,
        TTS_BOX_LISTEN_FILE: listenFile,
        TTS_BOX_LOG_STDERR: "1",
        GAUNTLET_HOST_SECRET: "top-secret-must-not-leak",
        AWS_SECRET_ACCESS_KEY: "aws-secret-must-not-leak",
        GAUNTLET_DATA_DIR: dataDir,
        GAUNTLET_DECOY_TCP: String(decoys.tcpPort),
        GAUNTLET_DECOY_UDP: String(decoys.udpPort),
        ...(t.extraEnv ?? {}),
      },
      stdio: ["ignore", "ignore", "pipe"],
    });
    proc.stderr.on("data", (d) => stderrBuf.push(d.toString("utf8")));

    const ports = await waitListen(listenFile, proc, stderrBuf);
    const port = portOf(ports.web);

    try {
      const detail = await t.verify(port, ctx);
      report.stages.serve = { ok: true, detail, stderr: stderrBuf.join("").trim().slice(0, 400) || null };
    } catch (e) {
      report.stages.serve = { ok: false, err: String(e?.message ?? e), stderr: stderrBuf.join("").trim().slice(0, 800) || null };
    }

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
try {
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
} finally {
  await Promise.all([
    decoys.close(),
    mockPg.close(),
    mockRedis.close(),
    mockMysql.close(),
    mockSmtp.close(),
    mockHttp.close(),
  ]);
}

if (jsonOut) {
  fs.writeFileSync(jsonOut, JSON.stringify(results, null, 2) + "\n");
  console.log(`\nWrote JSON results to ${jsonOut}`);
}

const passed = results.filter((r) => r.stages.serve?.ok && r.stages.confinement?.ok).length;
console.log(`\nSummary: ${passed}/${results.length} targets passed live serve + confinement`);
