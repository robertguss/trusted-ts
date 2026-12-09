import { readFileSync } from 'node:fs';
import { IncomingMessage, ServerResponse } from 'node:http';
import { resolve, sep } from 'node:path';
import { Duplex } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
]);

class VirtualSocket extends Duplex {
  constructor() {
    super();
    this.remoteAddress = '127.0.0.1';
    this.remoteFamily = 'IPv4';
    this.remotePort = 0;
    this.localAddress = '127.0.0.1';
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
  const mime = String(ct).split(';')[0].trim().toLowerCase();
  return (
    mime.startsWith('text/') ||
    mime === 'application/json' ||
    mime.endsWith('+json') ||
    mime === 'application/xml' ||
    mime.endsWith('+xml') ||
    mime === 'application/javascript' ||
    mime === 'application/x-www-form-urlencoded'
  );
}

function isEncodedContentEncoding(ceRaw) {
  const ce = (Array.isArray(ceRaw) ? ceRaw.join(',') : String(ceRaw ?? '')).trim().toLowerCase();
  return ce !== '' && ce !== 'identity';
}

function isEventStreamType(ctRaw) {
  const ct = (Array.isArray(ctRaw) ? ctRaw[0] : String(ctRaw ?? '')).trim();
  return /^text\/event-stream\b/i.test(ct);
}

function toRequest(input) {
  const headers = new Headers();
  const cookies = [];
  for (const [k, v] of input.headers ?? []) {
    if (String(k).toLowerCase() === 'cookie') {
      cookies.push(String(v));
    } else {
      headers.append(k, v);
    }
  }
  if (cookies.length > 0) {
    headers.set('cookie', cookies.join('; '));
  }
  const method = input.method ?? 'GET';
  const init = { method, headers };
  if (method !== 'GET' && method !== 'HEAD') {
    if (typeof input.bodyBase64 === 'string' && input.bodyBase64.length > 0) {
      init.body = Buffer.from(input.bodyBase64, 'base64');
    } else if (typeof input.body === 'string' && input.body.length > 0) {
      init.body = input.body;
    }
  }
  const rawPath = typeof input.path === 'string' ? input.path : '/';
  const path = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
  return new Request(`http://sandbox.local${path}`, init);
}

function extractFetchHeaders(resHeaders) {
  const outHeaders = [];
  for (const [k, v] of resHeaders.entries()) {
    const lower = k.toLowerCase();
    if (lower === 'set-cookie' || HOP_BY_HOP.has(lower)) continue;
    outHeaders.push([lower, v]);
  }
  if (typeof resHeaders.getSetCookie === 'function') {
    for (const cookie of resHeaders.getSetCookie()) {
      outHeaders.push(['set-cookie', cookie]);
    }
  }
  return outHeaders;
}

function createFetchBridge(fetchHandler) {
  async function handleHttp(input) {
    const res = await Promise.resolve().then(() => fetchHandler(toRequest(input)));
    const outHeaders = extractFetchHeaders(res.headers);
    const encoded = isEncodedContentEncoding(res.headers.get('content-encoding'));
    const ct = res.headers.get('content-type') ?? '';
    if (!encoded && isTextContentType(ct)) {
      return {
        status: res.status,
        headers: outHeaders,
        body: await res.text(),
      };
    }
    const raw = Buffer.from(await res.arrayBuffer());
    return {
      status: res.status,
      headers: outHeaders,
      bodyBase64: raw.toString('base64'),
    };
  }

  async function streamHttp(input) {
    const res = await Promise.resolve().then(() => fetchHandler(toRequest(input)));
    const ct = res?.headers?.get?.('content-type') ?? '';
    if (!res || !isEventStreamType(ct)) {
      try {
        await res?.body?.cancel?.();
      } catch {}
      throw new Error(`streamHttp expected text/event-stream, got status ${res?.status ?? 'unknown'}`);
    }
    return res;
  }

  return { handleHttp, streamHttp };
}

function createIncomingRequest(sock, input) {
  const req = new IncomingMessage(sock);
  req.method = input.method ?? 'GET';
  req.url = input.path ?? '/';
  req.httpVersion = '1.1';
  req.httpVersionMajor = 1;
  req.httpVersionMinor = 1;
  req.rawHeaders = [];
  req.headers = {};
  for (const [k, v] of input.headers ?? []) {
    const lower = String(k).toLowerCase();
    const val = String(v);
    req.rawHeaders.push(String(k), val);
    if (lower === 'set-cookie') {
      req.headers[lower] = Array.isArray(req.headers[lower]) ? [...req.headers[lower], val] : [val];
    } else if (lower === 'cookie') {
      req.headers[lower] = req.headers[lower] !== undefined ? `${req.headers[lower]}; ${val}` : val;
    } else if (req.headers[lower] !== undefined) {
      req.headers[lower] = `${req.headers[lower]}, ${val}`;
    } else {
      req.headers[lower] = val;
    }
  }
  if (req.headers.host === undefined) {
    req.headers.host = 'sandbox.local';
  }
  return req;
}

function pushIncomingBody(req, input) {
  const bodyBuf =
    typeof input.bodyBase64 === 'string' && input.bodyBase64.length > 0
      ? Buffer.from(input.bodyBase64, 'base64')
      : typeof input.body === 'string' && input.body.length > 0
        ? Buffer.from(input.body, 'utf8')
        : null;
  if (bodyBuf) {
    req.push(bodyBuf);
  }
  req.complete = true;
  req.push(null);
}

function applyWriteHeadHeaders(res, headers) {
  if (!headers) return;
  if (Array.isArray(headers)) {
    const grouped = new Map();
    for (let i = 0; i + 1 < headers.length; i += 2) {
      const k = String(headers[i]).toLowerCase();
      const v = String(headers[i + 1]);
      if (k === 'set-cookie') {
        const prev = grouped.get(k) ?? [];
        prev.push(v);
        grouped.set(k, prev);
      } else {
        grouped.set(k, v);
      }
    }
    for (const [k, v] of grouped) {
      res.setHeader(k, v);
    }
  } else if (typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (v !== undefined) {
        res.setHeader(k, v);
      }
    }
  }
}

function wrapWriteHead(res, onCommit) {
  const origWriteHead = res.writeHead.bind(res);
  res.writeHead = (statusCode, reason, headers) => {
    if (typeof reason === 'string') {
      applyWriteHeadHeaders(res, headers);
      const ret = origWriteHead(statusCode, reason);
      onCommit?.();
      return ret;
    }
    applyWriteHeadHeaders(res, reason);
    const ret = origWriteHead(statusCode);
    onCommit?.();
    return ret;
  };
}

function extractNodeHeaders(res) {
  const rawHeaders = res.getHeaders();
  const outHeaders = [];
  for (const [k, v] of Object.entries(rawHeaders)) {
    const lower = k.toLowerCase();
    if (lower === 'set-cookie' || HOP_BY_HOP.has(lower) || v === undefined) continue;
    if (Array.isArray(v)) {
      for (const item of v) outHeaders.push([lower, String(item)]);
    } else {
      outHeaders.push([lower, String(v)]);
    }
  }
  const setCookies = res.getHeader('set-cookie');
  if (Array.isArray(setCookies)) {
    for (const c of setCookies) outHeaders.push(['set-cookie', String(c)]);
  } else if (typeof setCookies === 'string') {
    outHeaders.push(['set-cookie', setCookies]);
  }
  return outHeaders;
}

function chunkToBuffer(chunk, encoding) {
  if (chunk === undefined || chunk === null || typeof chunk === 'function') return null;
  if (Buffer.isBuffer(chunk)) return chunk;
  if (chunk instanceof Uint8Array) return Buffer.from(chunk);
  if (typeof chunk === 'string') {
    return Buffer.from(chunk, typeof encoding === 'string' ? encoding : 'utf8');
  }
  return null;
}

function createNodeHttpBridge(handler) {
  function handleHttp(input) {
    return new Promise((resolve, reject) => {
      const sock = new VirtualSocket();
      const req = createIncomingRequest(sock, input);
      const res = new ServerResponse(req);
      res.assignSocket(sock);
      sock.on('drain', () => res.emit('drain'));
      wrapWriteHead(res);

      let settled = false;
      const succeed = (val) => {
        if (settled) return;
        settled = true;
        resolve(val);
      };
      const fail = (err) => {
        if (settled) return;
        settled = true;
        if (!sock.destroyed) sock.destroy();
        if (!res.destroyed) res.destroy();
        reject(err);
      };

      const bodyChunks = [];
      const origWrite = res.write.bind(res);
      const origEnd = res.end.bind(res);

      res.write = (chunk, encoding, cb) => {
        const buf = chunkToBuffer(chunk, encoding);
        if (buf) bodyChunks.push(buf);
        return origWrite(chunk, encoding, cb);
      };
      res.end = (chunk, encoding, cb) => {
        const buf = chunkToBuffer(chunk, encoding);
        if (buf) bodyChunks.push(buf);
        return origEnd(chunk, encoding, cb);
      };

      res.on('finish', () => {
        const outHeaders = extractNodeHeaders(res);
        const rawBody = Buffer.concat(bodyChunks);
        const encoded = isEncodedContentEncoding(res.getHeader('content-encoding'));
        const ct = res.getHeader('content-type');
        if (!encoded && isTextContentType(ct)) {
          succeed({
            status: res.statusCode,
            headers: outHeaders,
            body: rawBody.toString('utf8'),
          });
        } else {
          succeed({
            status: res.statusCode,
            headers: outHeaders,
            bodyBase64: rawBody.toString('base64'),
          });
        }
      });
      res.on('error', fail);
      sock.on('error', fail);

      pushIncomingBody(req, input);
      Promise.resolve()
        .then(() => handler(req, res))
        .catch(fail);
    });
  }

  function streamHttp(input) {
    return new Promise((resolve, reject) => {
      const sock = new VirtualSocket();
      const req = createIncomingRequest(sock, input);
      const res = new ServerResponse(req);
      res.assignSocket(sock);
      sock.on('drain', () => res.emit('drain'));

      let settled = false;
      let closed = false;
      let cancelled = false;
      let controller;

      const teardown = () => {
        cancelled = true;
        if (!sock.destroyed) sock.destroy();
        if (!res.destroyed) res.destroy();
        if (!req.destroyed) req.destroy();
      };

      const body = new ReadableStream({
        start(c) {
          controller = c;
        },
        cancel() {
          teardown();
        },
      });

      const commitHeaders = () => {
        if (settled) return !cancelled;
        const ct = res.getHeader('content-type');
        if (!isEventStreamType(ct)) {
          settled = true;
          teardown();
          reject(new Error(`streamHttp expected text/event-stream, got status ${res.statusCode}`));
          return false;
        }
        const headers = new Headers();
        for (const [k, v] of extractNodeHeaders(res)) {
          headers.append(k, v);
        }
        settled = true;
        resolve(new Response(body, { status: res.statusCode, headers }));
        return true;
      };

      const fail = (err) => {
        teardown();
        if (!settled) {
          settled = true;
          reject(err);
        } else if (!closed) {
          closed = true;
          try {
            controller.error(err);
          } catch {}
        }
      };

      const enqueue = (chunk, encoding) => {
        if (cancelled || closed) return;
        if (!commitHeaders()) return;
        const buf = chunkToBuffer(chunk, encoding);
        if (buf) {
          try {
            controller.enqueue(new Uint8Array(buf));
          } catch {}
        }
      };

      wrapWriteHead(res, () => {
        commitHeaders();
      });
      const origFlushHeaders = res.flushHeaders.bind(res);
      res.flushHeaders = () => {
        origFlushHeaders();
        commitHeaders();
      };

      const origWrite = res.write.bind(res);
      const origEnd = res.end.bind(res);
      res.write = (chunk, encoding, cb) => {
        if (cancelled) return false;
        enqueue(chunk, encoding);
        if (cancelled) return false;
        return origWrite(chunk, encoding, cb);
      };
      res.end = (chunk, encoding, cb) => {
        if (cancelled) return res;
        if (chunk !== undefined && typeof chunk !== 'function') {
          enqueue(chunk, encoding);
        } else {
          commitHeaders();
        }
        if (cancelled) return res;
        return origEnd(chunk, encoding, cb);
      };

      res.on('finish', () => {
        if (!settled && !commitHeaders()) return;
        if (!closed && !cancelled) {
          closed = true;
          try {
            controller.close();
          } catch {}
        }
      });
      res.on('error', fail);
      sock.on('error', fail);

      pushIncomingBody(req, input);
      Promise.resolve()
        .then(() => handler(req, res))
        .catch(fail);
    });
  }

  return { handleHttp, streamHttp };
}

function asFetchHandler(cand) {
  if (cand === null || cand === undefined) return undefined;
  if ((typeof cand === 'object' || typeof cand === 'function') && typeof cand.fetch === 'function') {
    return (req) => cand.fetch(req);
  }
  if (typeof cand === 'function') {
    return cand;
  }
  return undefined;
}

async function asNodeHttpHandler(cand) {
  if (cand === null || cand === undefined) return undefined;
  if (typeof cand === 'function') {
    return cand;
  }
  if (typeof cand === 'object') {
    if (typeof cand.ready === 'function' && typeof cand.routing === 'function') {
      await cand.ready();
      return (req, res) => cand.routing(req, res);
    }
    if (typeof cand.prepare === 'function' && typeof cand.getRequestHandler === 'function') {
      await cand.prepare();
      return cand.getRequestHandler();
    }
    if (typeof cand.ready === 'function' && typeof cand.server?.emit === 'function') {
      await cand.ready();
      return (req, res) => cand.server.emit('request', req, res);
    }
    if (typeof cand.emit === 'function' && typeof cand.listen === 'function') {
      return (req, res) => cand.emit('request', req, res);
    }
    if (typeof cand.handler === 'function') {
      return (req, res) => cand.handler(req, res);
    }
  }
  return undefined;
}

function lookupNamedExport(mod, name) {
  if (name === 'default') return mod.default;
  if (Object.hasOwn(mod, name)) return mod[name];
  if (mod.default && (typeof mod.default === 'object' || typeof mod.default === 'function') && Object.hasOwn(mod.default, name)) {
    return mod.default[name];
  }
  return undefined;
}

function validateConfig(raw) {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('bridge.json must be a JSON object');
  }
  for (const key of Object.keys(raw)) {
    if (key !== 'kind' && key !== 'entry' && key !== 'export') {
      throw new Error(`bridge.json has unknown key ${key}`);
    }
  }
  if (raw.kind !== 'fetch' && raw.kind !== 'node-http') {
    throw new Error('bridge.json kind must be "fetch" or "node-http"');
  }
  if (
    typeof raw.entry !== 'string' ||
    raw.entry.length === 0 ||
    raw.entry.startsWith('/') ||
    raw.entry.includes('\\') ||
    raw.entry.includes('\0') ||
    raw.entry.split('/').some((seg) => seg === '' || seg === '.' || seg === '..')
  ) {
    throw new Error('bridge.json entry must be a safe relative path');
  }
  if (raw.export !== undefined && (typeof raw.export !== 'string' || raw.export.length === 0 || raw.export.includes('\0'))) {
    throw new Error('bridge.json export must be a non-empty string');
  }
  return raw;
}

export async function createBridge(configUrl) {
  const cfg = validateConfig(JSON.parse(readFileSync(configUrl, 'utf8')));
  const boxDir = fileURLToPath(new URL('./', configUrl));
  const prefix = boxDir.endsWith(sep) ? boxDir : `${boxDir}${sep}`;
  const entryPath = resolve(boxDir, cfg.entry);
  if (!entryPath.startsWith(prefix)) {
    throw new Error('bridge.json entry escapes box directory');
  }
  const mod = await import(pathToFileURL(entryPath).href);
  if (cfg.kind === 'fetch') {
    let fn;
    if (cfg.export !== undefined) {
      fn = asFetchHandler(lookupNamedExport(mod, cfg.export));
    } else {
      for (const cand of [mod.default, mod.app, mod.fetch, mod.handler, mod.default?.app, mod.default?.fetch, mod.default?.handler]) {
        fn = asFetchHandler(cand);
        if (fn !== undefined) break;
      }
    }
    if (fn === undefined) {
      throw new Error(`bridge.json: no Fetch handler export found in ${cfg.entry}`);
    }
    return createFetchBridge(fn);
  }
  let fn;
  if (cfg.export !== undefined) {
    fn = await asNodeHttpHandler(lookupNamedExport(mod, cfg.export));
  } else {
    for (const cand of [mod.default, mod.app, mod.handler, mod.server, mod.default?.app, mod.default?.handler, mod.default?.server]) {
      fn = await asNodeHttpHandler(cand);
      if (fn !== undefined) break;
    }
  }
  if (fn === undefined) {
    throw new Error(`bridge.json: no Node HTTP handler export found in ${cfg.entry}`);
  }
  return createNodeHttpBridge(fn);
}
