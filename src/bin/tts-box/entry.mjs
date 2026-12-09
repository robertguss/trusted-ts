import { createWriteStream, existsSync, readFileSync } from 'node:fs';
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

const [CALL, CANCEL, PING, REPLY, ERROR, TOO_LARGE, STREAM_START, STREAM_CHUNK, STREAM_DONE, PONG] =
  [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
const MAGIC = Buffer.from('TTSF');
const HEADER_SIZE = 20;
const framed = process.argv.includes('--framed', 2);
const maxLine = Number(process.argv.slice(2).find((arg) => arg.startsWith('--max-line='))?.slice(11));
if (framed && (!Number.isInteger(maxLine) || maxLine < 1 || maxLine > 0xffffffff)) {
  process.exit(1);
}

const input = process.stdin;
const output = createWriteStream(null, { fd: 1, autoClose: false });
const queue = [];
const active = new Map();
let writing = false;
let queuedBytes = 0;
let paused = false;
let reading = true;
let ending = false;
let running = 0;

output.on('error', (error) => {
  process.exit(error.code === 'EPIPE' || error.code === 'ERR_STREAM_DESTROYED' ? 0 : 1);
});

function drain() {
  if (writing) {
    return;
  }
  while (queue.length > 0) {
    const { call, wire, terminal, abortable, resolve } = queue.shift();
    if (abortable && call?.controller.signal.aborted) {
      queuedBytes -= wire.length;
      resolve(false);
      continue;
    }
    writing = true;
    if (terminal) {
      call.terminalSent = true;
    }
    output.write(wire, (error) => {
      if (error) {
        return;
      }
      queuedBytes -= wire.length;
      writing = false;
      resolve(true);
      drain();
    });
    break;
  }
  if (paused && queuedBytes < 65536 && reading) {
    paused = false;
    input.resume();
  }
  if (!reading && running === 0 && !writing && queue.length === 0 && !ending) {
    ending = true;
    output.end(() => process.exit(0));
  }
}

function enqueue(wire, call, terminal = false, abortable = true) {
  return new Promise((resolve) => {
    const pending = { call, wire, terminal, abortable, resolve };
    if (call === undefined) {
      queue.unshift(pending);
    } else {
      queue.push(pending);
    }
    queuedBytes += wire.length;
    if (queuedBytes >= 65536 && !paused && reading) {
      input.pause();
      paused = true;
    }
    drain();
  });
}

function frame(kind, id, payload) {
  const wire = Buffer.alloc(HEADER_SIZE + (payload?.length ?? 0));
  MAGIC.copy(wire);
  wire[4] = 1;
  wire[5] = kind;
  wire.writeBigUInt64BE(id, 8);
  if (payload !== undefined) {
    wire.writeUInt32BE(payload.length, 16);
    payload.copy(wire, HEADER_SIZE);
  }
  return wire;
}

const isTerminal = (kind) => kind === REPLY || kind === ERROR || kind === TOO_LARGE || kind === STREAM_DONE;

async function send(kind, call, json) {
  if (call.controller.signal.aborted || call.terminalSent) {
    return false;
  }
  if (!framed) {
    return enqueue(Buffer.from(`{"id":${call.id},${(json ?? '{"done":true}').slice(1)}\n`), call, isTerminal(kind));
  }
  if (json !== undefined && Buffer.byteLength(json) > maxLine) {
    await enqueue(frame(TOO_LARGE, call.id), call, true);
    return false;
  }
  const payload = json === undefined ? undefined : Buffer.from(json);
  return enqueue(frame(kind, call.id, payload), call, isTerminal(kind));
}

function sendError(call, error, text) {
  return send(ERROR, call, JSON.stringify({ error, text }));
}

function closeIterator(call, iterable) {
  const iterator = call.iterator ?? iterable?.[Symbol.asyncIterator]();
  if (iterator !== undefined) {
    call.iterator = undefined;
    call.cleanup = (async () => {
      try {
        await iterator.return?.();
      } catch {}
    })();
  }
  return call.cleanup;
}

function cancel(id) {
  const call = active.get(id);
  if (call !== undefined) {
    call.controller.abort();
    void closeIterator(call);
  }
}

const adapter = new URL('./adapter.mjs', import.meta.url);
const bridge = new URL('./bridge.json', import.meta.url);
const hasAdapter = existsSync(adapter);
const hasBridge = existsSync(bridge);
let exported;
if (hasAdapter && hasBridge) {
  process.stderr.write('tts-box: adapter.mjs and bridge.json are mutually exclusive\n');
  process.exit(1);
} else if (hasAdapter) {
  exported = await import(adapter.href);
} else if (hasBridge) {
  const { createBridge } = await import(new URL('./bridge.mjs', import.meta.url).href);
  exported = await createBridge(bridge);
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

function emitSseBlock(call, block) {
  if (!block) {
    return true;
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
      if (!val.includes('\0')) {
        ev.event = val;
      }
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
    return send(STREAM_CHUNK, call, JSON.stringify({ chunk: ev }));
  }
  if (!sawField && !sawComment) {
    return send(STREAM_CHUNK, call, JSON.stringify({ chunk: { data: block } }));
  }
  return true;
}

const MAX_SSE_BUFFER_BYTES = 1048576;
const MAX_SSE_RETRY_MS = 86400000;

function validateStreamChunk(item) {
  if (typeof item === 'string') {
    return { data: item };
  }
  if (item === null || typeof item !== 'object' || Array.isArray(item)) {
    return null;
  }
  for (const key of Object.keys(item)) {
    if (key !== 'data' && key !== 'event' && key !== 'id' && key !== 'retry') {
      return null;
    }
  }
  if (typeof item.data !== 'string') {
    return null;
  }
  const chunk = { data: item.data };
  if (item.event !== undefined) {
    if (typeof item.event !== 'string' || /[\r\n\0]/.test(item.event)) {
      return null;
    }
    chunk.event = item.event;
  }
  if (item.id !== undefined) {
    if (typeof item.id !== 'string' || /[\r\n\0]/.test(item.id)) {
      return null;
    }
    chunk.id = item.id;
  }
  if (item.retry !== undefined) {
    if (
      typeof item.retry !== 'number' ||
      !Number.isInteger(item.retry) ||
      item.retry < 0 ||
      item.retry > MAX_SSE_RETRY_MS
    ) {
      return null;
    }
    chunk.retry = item.retry;
  }
  return chunk;
}

async function relay(call, iterable, emit) {
  const iterator = iterable[Symbol.asyncIterator]();
  call.iterator = iterator;
  try {
    while (!call.controller.signal.aborted) {
      const { done, value } = await iterator.next();
      if (call.controller.signal.aborted) {
        return false;
      }
      if (done) {
        call.iterator = undefined;
        return true;
      }
      if (!await emit(value)) {
        return false;
      }
    }
    return false;
  } finally {
    await closeIterator(call);
  }
}

async function streamIterable(call, iterable) {
  const done = await relay(call, iterable, async (item) => {
    const chunk = validateStreamChunk(item);
    if (chunk === null) {
      await sendError(call, 'bad_value');
      return false;
    }
    return send(STREAM_CHUNK, call, JSON.stringify({ chunk }));
  });
  if (done) {
    await send(STREAM_DONE, call);
  }
}

async function streamResponse(call, resp) {
  const headers = [];
  for (const [k, v] of resp.headers) {
    if (!HOP_HEADERS.has(k.toLowerCase())) {
      headers.push([k, v]);
    }
  }
  if (!await send(STREAM_START, call, JSON.stringify({ streamStart: { status: resp.status, headers } }))) {
    if (resp.body !== null) {
      await closeIterator(call, resp.body);
    }
    return;
  }
  if (resp.body !== null) {
    const decoder = new TextDecoder();
    let buf = '';
    let bufBytes = 0;
    let pendingCr = false;
    const pushText = async (piece) => {
      if (!piece) {
        return true;
      }
      let text = pendingCr ? '\r' + piece : piece;
      pendingCr = text.endsWith('\r');
      if (pendingCr) {
        text = text.slice(0, -1);
      }
      const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      buf += normalized;
      bufBytes += Buffer.byteLength(normalized);
      let sep;
      while ((sep = buf.indexOf('\n\n')) !== -1) {
        const block = buf.slice(0, sep);
        if (!await emitSseBlock(call, block)) {
          return false;
        }
        buf = buf.slice(sep + 2);
        bufBytes -= Buffer.byteLength(block) + 2;
      }
      if (bufBytes > Math.max(MAX_SSE_BUFFER_BYTES, framed ? maxLine : 0)) {
        if (framed) {
          await send(TOO_LARGE, call);
        } else {
          await sendError(call, 'bad_value');
        }
        return false;
      }
      return true;
    };
    if (!await relay(call, resp.body, (raw) => pushText(
      typeof raw === 'string' ? raw : decoder.decode(raw, { stream: true }),
    )) || !await pushText(decoder.decode()) || (pendingCr && !await pushText('\n'))) {
      return;
    }
    if (buf.length > 0 && !await emitSseBlock(call, buf.endsWith('\n') ? buf.slice(0, -1) : buf)) {
      return;
    }
  }
  await send(STREAM_DONE, call);
}

async function answer(call, fn, args) {
  const held = holder(fn);
  if (held === undefined || typeof held[fn] !== 'function') {
    return sendError(call, 'no_function');
  }
  const value = await held[fn](...args);
  const sse = isSseResponse(value);
  if (call.controller.signal.aborted) {
    const iterable = sse ? value.body : value;
    if (isAsyncIterable(iterable)) {
      await closeIterator(call, iterable);
    }
    return;
  }
  if (sse) {
    return streamResponse(call, value);
  }
  if (isAsyncIterable(value)) {
    return streamIterable(call, value);
  }
  let text;
  try {
    text = JSON.stringify(value);
  } catch {}
  return text === undefined ? sendError(call, 'bad_value') : send(REPLY, call, `{"reply":${text}}`);
}

function dispatch(id, data) {
  if (typeof data !== 'object' || data === null ||
      typeof data.fn !== 'string' || !Array.isArray(data.args) || (framed && active.has(id))) {
    process.exit(1);
  }
  const call = {
    id, controller: new AbortController(), iterator: undefined, cleanup: undefined, terminalSent: false,
  };
  if (framed) {
    active.set(id, call);
  }
  running++;
  answer(call, data.fn, data.args).catch((thrown) => {
    const message = thrown?.message;
    return sendError(call, 'threw', typeof message === 'string' ? message : undefined);
  }).finally(async () => {
    if (framed && call.controller.signal.aborted) {
      await call.cleanup;
      if (!call.terminalSent) {
        void enqueue(frame(STREAM_DONE, id), call, true, false);
      }
    }
    running--;
    if (active.get(id) === call) {
      active.delete(id);
    }
    drain();
  });
}

function inputEnded() {
  reading = false;
  drain();
}

if (framed) {
  const header = Buffer.alloc(HEADER_SIZE);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let used = 0;
  let payload;
  let kind;
  let id;
  input.on('data', (chunk) => {
    let offset = 0;
    while (offset < chunk.length) {
      const target = payload ?? header;
      const size = chunk.copy(target, used, offset);
      used += size;
      offset += size;
      if (used < target.length) {
        continue;
      }
      used = 0;
      if (payload !== undefined) {
        const bytes = payload;
        payload = undefined;
        try {
          dispatch(id, JSON.parse(decoder.decode(bytes)));
        } catch {
          process.exit(1);
        }
        continue;
      }
      kind = header[5];
      id = header.readBigUInt64BE(8);
      const length = header.readUInt32BE(16);
      if (!header.subarray(0, 4).equals(MAGIC) || header[4] !== 1 || header.readUInt16BE(6) !== 0 ||
          length > maxLine || (kind === CALL ? length === 0 : length !== 0)) {
        process.exit(1);
      }
      if (kind === CALL) {
        payload = Buffer.alloc(length);
      } else if (kind === CANCEL) {
        cancel(id);
      } else if (kind === PING) {
        void enqueue(frame(PONG, id));
      } else {
        process.exit(1);
      }
    }
  });
  input.on('end', () => {
    if (used !== 0 || payload !== undefined) {
      process.exit(1);
    }
    inputEnded();
  });
} else {
  const lines = createInterface({ input });
  lines.on('line', (line) => {
    let call;
    try {
      call = JSON.parse(line);
    } catch {}
    if (!Number.isSafeInteger(call?.id) || call.id < 0) {
      process.exit(1);
    }
    dispatch(call.id, call);
  });
  lines.on('close', inputEnded);
}
