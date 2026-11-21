import { existsSync, readFileSync, writeSync } from 'node:fs';
import { createInterface } from 'node:readline';

Object.defineProperty(process, 'stdout', { get: () => process.stderr });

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

async function answer({ id, fn, args }) {
  const held = holder(fn);
  if (held === undefined || typeof held[fn] !== 'function') {
    return send(JSON.stringify({ id, error: 'no_function' }));
  }
  let text;
  try {
    const value = await held[fn](...args);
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
