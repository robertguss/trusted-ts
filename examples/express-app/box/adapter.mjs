// Zero-socket Node IncomingMessage / ServerResponse bridge for Express inside a tts-box sandbox.
// Uses an in-memory `node:stream` Duplex instead of opening any OS socket (`grant.net: false`).
import { IncomingMessage, ServerResponse } from "node:http";
import { Duplex } from "node:stream";
import { app } from "./app/server.ts";

const HOP_BY_HOP = new Set(["content-length", "transfer-encoding", "connection"]);

class VirtualSocket extends Duplex {
  constructor() {
    super();
    this.remoteAddress = "127.0.0.1";
    this.remoteFamily = "IPv4";
    this.remotePort = 0;
    this.localAddress = "127.0.0.1";
    this.localPort = 0;
    this.encrypted = false;
  }
  _read() {}
  _write(_chunk, _encoding, callback) {
    callback();
  }
  setTimeout() {
    return this;
  }
  setNoDelay() {
    return this;
  }
  setKeepAlive() {
    return this;
  }
  ref() {
    return this;
  }
  unref() {
    return this;
  }
}

function isTextContentType(ct) {
  if (!ct) return true;
  const mime = String(ct).split(";")[0].trim().toLowerCase();
  return (
    mime.startsWith("text/") ||
    mime === "application/json" ||
    mime.endsWith("+json") ||
    mime === "application/xml" ||
    mime.endsWith("+xml") ||
    mime === "application/javascript" ||
    mime === "application/x-www-form-urlencoded"
  );
}

export function handleHttp(input) {
  return new Promise((resolve, reject) => {
    const sock = new VirtualSocket();
    const req = new IncomingMessage(sock);
    req.method = input.method;
    req.url = input.path;
    req.httpVersion = "1.1";
    req.httpVersionMajor = 1;
    req.httpVersionMinor = 1;
    req.rawHeaders = [];
    req.headers = {};
    for (const [k, v] of input.headers ?? []) {
      const lower = k.toLowerCase();
      req.rawHeaders.push(k, v);
      if (lower === "set-cookie") {
        req.headers[lower] = Array.isArray(req.headers[lower])
          ? [...req.headers[lower], v]
          : [v];
      } else if (req.headers[lower] !== undefined) {
        req.headers[lower] = `${req.headers[lower]}, ${v}`;
      } else {
        req.headers[lower] = v;
      }
    }
    if (req.headers.host === undefined) {
      req.headers.host = "sandbox.local";
    }

    const res = new ServerResponse(req);
    res.assignSocket(sock);
    sock.on("drain", () => res.emit("drain"));

    const bodyChunks = [];
    const origWrite = res.write.bind(res);
    const origEnd = res.end.bind(res);

    function capture(chunk, encoding) {
      if (chunk === undefined || chunk === null || typeof chunk === "function") return;
      if (Buffer.isBuffer(chunk)) {
        bodyChunks.push(chunk);
      } else if (chunk instanceof Uint8Array) {
        bodyChunks.push(Buffer.from(chunk));
      } else if (typeof chunk === "string") {
        const enc = typeof encoding === "string" ? encoding : "utf8";
        bodyChunks.push(Buffer.from(chunk, enc));
      }
    }

    res.write = (chunk, encoding, cb) => {
      capture(chunk, encoding);
      return origWrite(chunk, encoding, cb);
    };
    res.end = (chunk, encoding, cb) => {
      capture(chunk, encoding);
      return origEnd(chunk, encoding, cb);
    };

    res.on("finish", () => {
      const rawHeaders = res.getHeaders();
      const outHeaders = [];
      for (const [k, v] of Object.entries(rawHeaders)) {
        const lower = k.toLowerCase();
        if (lower === "set-cookie" || HOP_BY_HOP.has(lower) || v === undefined) continue;
        if (Array.isArray(v)) {
          for (const item of v) outHeaders.push([lower, String(item)]);
        } else {
          outHeaders.push([lower, String(v)]);
        }
      }
      const setCookies = res.getHeader("set-cookie");
      if (Array.isArray(setCookies)) {
        for (const c of setCookies) outHeaders.push(["set-cookie", String(c)]);
      } else if (typeof setCookies === "string") {
        outHeaders.push(["set-cookie", setCookies]);
      }

      const rawBody = Buffer.concat(bodyChunks);
      const ct = res.getHeader("content-type");
      const ceRaw = res.getHeader("content-encoding");
      const ce = (Array.isArray(ceRaw) ? ceRaw.join(",") : String(ceRaw ?? "")).trim().toLowerCase();
      const encoded = ce !== "" && ce !== "identity";
      if (!encoded && isTextContentType(ct)) {
        resolve({
          status: res.statusCode,
          headers: outHeaders,
          body: rawBody.toString("utf8"),
        });
      } else {
        resolve({
          status: res.statusCode,
          headers: outHeaders,
          bodyBase64: rawBody.toString("base64"),
        });
      }
    });

    res.on("error", reject);

    const bodyBuf =
      typeof input.bodyBase64 === "string" && input.bodyBase64.length > 0
        ? Buffer.from(input.bodyBase64, "base64")
        : typeof input.body === "string" && input.body.length > 0
          ? Buffer.from(input.body, "utf8")
          : null;
    if (bodyBuf) {
      req.push(bodyBuf);
    }
    req.complete = true;
    req.push(null);

    try {
      app(req, res);
    } catch (err) {
      reject(err);
    }
  });
}

// Live SSE streaming bridge for Express routes calling `res.write(...)` / `res.end()` via policy `streamBox`.
export function streamHttp(input) {
  const sock = new VirtualSocket();
  const req = new IncomingMessage(sock);
  req.method = input.method;
  req.url = input.path;
  req.httpVersion = "1.1";
  req.httpVersionMajor = 1;
  req.httpVersionMinor = 1;
  req.rawHeaders = [];
  req.headers = {};
  for (const [k, v] of input.headers ?? []) {
    const lower = k.toLowerCase();
    req.rawHeaders.push(k, v);
    req.headers[lower] = req.headers[lower] !== undefined ? `${req.headers[lower]}, ${v}` : v;
  }
  if (req.headers.host === undefined) {
    req.headers.host = "sandbox.local";
  }

  const res = new ServerResponse(req);
  res.assignSocket(sock);
  sock.on("drain", () => res.emit("drain"));
  const origWrite = res.write.bind(res);
  const origEnd = res.end.bind(res);

  const body = new ReadableStream({
    start(controller) {
      const enqueue = (chunk, encoding) => {
        if (chunk === undefined || chunk === null || typeof chunk === "function") return;
        if (Buffer.isBuffer(chunk)) controller.enqueue(new Uint8Array(chunk));
        else if (chunk instanceof Uint8Array) controller.enqueue(chunk);
        else if (typeof chunk === "string") {
          controller.enqueue(new Uint8Array(Buffer.from(chunk, typeof encoding === "string" ? encoding : "utf8")));
        }
      };
      res.write = (chunk, encoding, cb) => {
        enqueue(chunk, encoding);
        return origWrite(chunk, encoding, cb);
      };
      res.end = (chunk, encoding, cb) => {
        enqueue(chunk, encoding);
        return origEnd(chunk, encoding, cb);
      };
      res.on("finish", () => {
        try {
          controller.close();
        } catch {}
      });
      res.on("error", (err) => controller.error(err));

      const bodyBuf =
        typeof input.bodyBase64 === "string" && input.bodyBase64.length > 0
          ? Buffer.from(input.bodyBase64, "base64")
          : typeof input.body === "string" && input.body.length > 0
            ? Buffer.from(input.body, "utf8")
            : null;
      if (bodyBuf) req.push(bodyBuf);
      req.complete = true;
      req.push(null);

      try {
        app(req, res);
      } catch (err) {
        controller.error(err);
      }
    },
  });

  return new Response(body, {
    status: 200,
    headers: { "content-type": "text/event-stream; charset=utf-8" },
  });
}
