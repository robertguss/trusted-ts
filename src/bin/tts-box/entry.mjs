import { existsSync, readFileSync, writeSync } from 'node:fs';
import { createInterface } from 'node:readline';

Object.defineProperty(process, 'stdout', { get: () => process.stderr });

const HOP_HEADERS = new Set([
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

function send(line) {
  let rest = Buffer.from(line + '\n');
  while (rest.length > 0) {
    rest = rest.subarray(writeSync(1, rest));
  }
}

const adapter = new URL('./adapter.mjs', import.meta.url);
let exported;
if (existsSync(adapter)) {
  exported = await import(adapter.href);
} else {
  const manifest = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
  exported = await import(Object.keys(manifest.dependencies)[0]);
}

function holder(name) {
  if (Object.hasOwn(exported, name)) {
    return exported;
  }
  const fallback = exported.default;
  const holds = (typeof fallback === 'object' && fallback !== null) || typeof fallback === 'function';
  return holds && Object.hasOwn(fallback, name) ? fallback : undefined;
}

function isAsyncIterable(value) {
  return (
    value !== null &&
    (typeof value === 'object' || typeof value === 'function') &&
    typeof value[Symbol.asyncIterator] === 'function'
  );
}

function isSseResponse(value) {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  const isResp =
    (typeof Response === 'function' && value instanceof Response) ||
    (typeof value.status === 'number' && value.headers && typeof value.headers.get === 'function');
  if (!isResp) {
    return false;
  }
  const ct = value.headers.get('content-type');
  if (typeof ct !== 'string' || !/^text\/event-stream\b/i.test(ct.trim())) {
    return false;
  }
  return value.body === null || isAsyncIterable(value.body);
}

function emitSseBlock(id, block) {
  if (!block) {
    return;
  }
  const ev = {};
  const dataLines = [];
  let sawField = false;
  let sawComment = false;
  for (const line of block.split('\n')) {
    if (line === '') {
      continue;
    }
    if (line.startsWith(':')) {
      sawComment = true;
      continue;
    }
    const colon = line.indexOf(':');
    const field = colon === -1 ? line : line.slice(0, colon);
    let val = colon === -1 ? '' : line.slice(colon + 1);
    if (val.startsWith(' ')) {
      val = val.slice(1);
    }
    if (field === 'data') {
      sawField = true;
      dataLines.push(val);
    } else if (field === 'event') {
      sawField = true;
      ev.event = val;
    } else if (field === 'id') {
      sawField = true;
      if (!val.includes('\0')) {
        ev.id = val;
      }
    } else if (field === 'retry') {
      sawField = true;
      if (/^\d+$/.test(val)) {
        const ms = Number(val);
        if (ms <= 86400000) {
          ev.retry = ms;
        }
      }
    }
  }
  if (dataLines.length > 0) {
    ev.data = dataLines.join('\n');
    send(JSON.stringify({ id, chunk: ev }));
  } else if (!sawField && !sawComment) {
    send(JSON.stringify({ id, chunk: { data: block } }));
  }
}

async function streamIterable(id, iterable) {
  for await (const item of iterable) {
    const chunk =
      typeof item === 'string'
        ? { data: item }
        : item !== null && typeof item === 'object' && typeof item.data === 'string'
          ? item
          : null;
    if (chunk === null) {
      return send(JSON.stringify({ id, error: 'bad_value' }));
    }
    let line;
    try {
      line = JSON.stringify({ id, chunk });
    } catch {
      return send(JSON.stringify({ id, error: 'bad_value' }));
    }
    send(line);
  }
  send(JSON.stringify({ id, done: true }));
}

async function streamResponse(id, resp) {
  const headers = [];
  for (const [k, v] of resp.headers) {
    if (!HOP_HEADERS.has(k.toLowerCase())) {
      headers.push([k, v]);
    }
  }
  send(JSON.stringify({ id, streamStart: { status: resp.status, headers } }));
  if (resp.body !== null) {
    const decoder = new TextDecoder();
    let buf = '';
    let pendingCr = false;
    const drainBlocks = () => {
      let sep;
      while ((sep = buf.indexOf('\n\n')) !== -1) {
        emitSseBlock(id, buf.slice(0, sep));
        buf = buf.slice(sep + 2);
      }
    };
    const pushText = (piece) => {
      if (!piece) {
        return;
      }
      let text = pendingCr ? '\r' + piece : piece;
      pendingCr = text.endsWith('\r');
      if (pendingCr) {
        text = text.slice(0, -1);
      }
      buf += text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      drainBlocks();
    };
    for await (const raw of resp.body) {
      pushText(typeof raw === 'string' ? raw : decoder.decode(raw, { stream: true }));
    }
    pushText(decoder.decode());
    if (pendingCr) {
      buf += '\n';
      drainBlocks();
    }
    if (buf.length > 0) {
      emitSseBlock(id, buf.endsWith('\n') ? buf.slice(0, -1) : buf);
    }
  }
  send(JSON.stringify({ id, done: true }));
}

async function answer({ id, fn, args }) {
  const held = holder(fn);
  if (held === undefined || typeof held[fn] !== 'function') {
    return send(JSON.stringify({ id, error: 'no_function' }));
  }
  let text;
  try {
    const value = await held[fn](...args);
    if (isSseResponse(value)) {
      return await streamResponse(id, value);
    }
    if (isAsyncIterable(value)) {
      return await streamIterable(id, value);
    }
    try {
      text = JSON.stringify(value);
    } catch {}
  } catch (thrown) {
    const message = thrown === null || thrown === undefined ? undefined : thrown.message;
    return send(JSON.stringify({ id, error: 'threw', text: typeof message === 'string' ? message : undefined }));
  }
  send(text === undefined ? JSON.stringify({ id, error: 'bad_value' }) : `{"id":${id},"reply":${text}}`);
}

const lines = createInterface({ input: process.stdin });
lines.on('line', (line) => {
  let call;
  try {
    call = JSON.parse(line);
  } catch {}
  const valid =
    typeof call === 'object' && call !== null && Number.isSafeInteger(call.id) && call.id >= 0 &&
    typeof call.fn === 'string' && Array.isArray(call.args);
  if (!valid) {
    process.exit(1);
  }
  answer(call);
});
lines.on('close', () => process.exit(0));
