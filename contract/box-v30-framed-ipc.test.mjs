import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';

const box = process.env.TTS_BOX_V30 ? resolve(process.env.TTS_BOX_V30) : null;
const live = { skip: box === null || !['linux', 'darwin'].includes(process.platform), timeout: 20_000 };
const maxLine = 4096;

function run(program, args, cwd) {
  const result = spawnSync(program, args, { cwd, encoding: 'utf8', timeout: 10_000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
}

function install(t) {
  const dir = mkdtempSync(join(tmpdir(), 'box-framed-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const src = join(dir, 'source');
  const pkg = join(dir, 'package');
  const folder = join(dir, 'installed');
  mkdirSync(src);
  mkdirSync(pkg);
  writeFileSync(join(pkg, 'package.json'), JSON.stringify({
    name: 'ipc-fixture', version: '0.1.0', type: 'module', main: 'index.js',
  }));
  writeFileSync(join(pkg, 'index.js'), `import { writeSync } from 'node:fs';
export const pid = () => process.pid;
export const slow = (ms) => new Promise((resolve) => setTimeout(() => resolve('late'), ms));
export const large = () => 'é'.repeat(4096);
export const garbage = () => { writeSync(1, 'corrupt'); };
let closed = 0;
export const cleanupCount = () => closed;
export async function lateResponse() {
  await new Promise((resolve) => setTimeout(resolve, 30));
  return new Response(new ReadableStream({ cancel: () => { closed++; } }), {
    headers: { 'content-type': 'text/event-stream' },
  });
}
export async function* stream() {
  try {
    yield 'ready';
    await new Promise((resolve) => setTimeout(resolve, 30));
    yield 'after-cancel';
  } finally {
    await new Promise((resolve) => setTimeout(resolve, 30));
    closed++;
  }
}
`);
  run('npm', ['pack', '--silent', '../package'], src);
  writeFileSync(join(src, 'package.json'), JSON.stringify({
    private: true, dependencies: { 'ipc-fixture': 'file:ipc-fixture-0.1.0.tgz' },
  }));
  run('npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], src);
  run(box, ['install', src, folder], dir);
  return { dir, folder, lockfile: readFileSync(folder + '.stamp', 'utf8').trim() };
}

function start(t, program, args) {
  const child = spawn(program, args, { stdio: ['pipe', 'pipe', 'inherit'], timeout: 10_000 });
  child.stdin.on('error', () => {});
  t.after(() => child.kill());
  return child;
}

function frame(kind, id, data) {
  const payload = data === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(data));
  const header = Buffer.alloc(20);
  header.write('TTSF');
  header[4] = 1;
  header[5] = kind;
  header.writeBigUInt64BE(id, 8);
  header.writeUInt32BE(payload.length, 16);
  return Buffer.concat([header, payload]);
}

async function* frames(stream) {
  let rest = Buffer.alloc(0);
  for await (const chunk of stream) {
    rest = Buffer.concat([rest, chunk]);
    while (rest.length >= 20) {
      assert.equal(rest.toString('ascii', 0, 4), 'TTSF');
      assert.equal(rest[4], 1);
      assert.equal(rest.readUInt16BE(6), 0);
      const size = rest.readUInt32BE(16);
      assert.ok(size <= maxLine);
      if (rest.length < 20 + size) break;
      yield [rest[5], rest.readBigUInt64BE(8), size === 0 ? undefined : JSON.parse(rest.subarray(20, 20 + size))];
      rest = rest.subarray(20 + size);
    }
  }
  assert.equal(rest.length, 0);
}

test('Box Contract v31 specifies framed IPC and request isolation', () => {
  const text = readFileSync(new URL('boxes.md', import.meta.url), 'utf8');
  assert.ok(Number(/^Box contract version: (\d+)$/m.exec(text)?.[1]) >= 31);
  for (const term of [
    'NDJSON', 'asynchronously to fd 1', '--framed --max-line=<N>', '20-byte big-endian', 'TTSF',
    'payload_len', 'UTF-8 JSON payload', 'Cancel(id)', 'Ping(seq)', 'Pong(seq)',
    'Three consecutive requests time out', 'min(deadline / 2, 400 ms)', 'MAX_ORPHANS',
    'unknown non-cancelled ID', 'malformed JSON', 'EOF or EPIPE', 'TooLarge',
  ]) assert.ok(text.includes(term), term);
});

test('installed entry handles fragmented frames, u64 IDs, cancellation and priority Pong', live, async (t) => {
  const { folder } = install(t);
  const child = start(t, process.execPath, [join(folder, 'entry.mjs'), '--framed', '--max-line=' + maxLine]);
  const replies = frames(child.stdout);
  const next = async () => (await replies.next()).value;
  const id = 0xffffffffffffffffn;
  const call = frame(1, id, { fn: 'stream', args: [] });
  child.stdin.write(call.subarray(0, 9));
  child.stdin.write(call.subarray(9, 25));
  child.stdin.write(call.subarray(25));
  assert.deepEqual(await next(), [8, id, { chunk: { data: 'ready' } }]);
  child.stdin.write(Buffer.concat([frame(2, id), frame(3, id - 1n), frame(1, 1n, { fn: 'large', args: [] })]));
  assert.deepEqual(await next(), [10, id - 1n, undefined]);
  assert.deepEqual(await next(), [6, 1n, undefined]);
  assert.deepEqual(await next(), [9, id, undefined]);
  child.stdin.write(frame(1, 2n, { fn: 'slow', args: [80] }));
  assert.deepEqual(await next(), [4, 2n, { reply: 'late' }]);
  child.stdin.write(Buffer.concat([
    frame(1, 3n, { fn: 'lateResponse', args: [] }), frame(2, 3n), frame(3, 4n),
  ]));
  assert.deepEqual(await next(), [10, 4n, undefined]);
  assert.deepEqual(await next(), [9, 3n, undefined]);
  child.stdin.end(frame(1, 5n, { fn: 'cleanupCount', args: [] }));
  assert.deepEqual(await next(), [4, 5n, { reply: 2 }]);
  assert.equal((await replies.next()).done, true);
});

test('host isolates timeouts and oversized results but kills a box that corrupts stdout', live, async (t) => {
  const { dir, folder, lockfile } = install(t);
  writeFileSync(join(dir, 'actor.ts'), `export const start = 0;
type Message =
  | { from: "caller"; msg: { fn: string; args: number[] } }
  | { from: "box"; tag: number; ok: number | string }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };
export function handle(state: number, msg: Message) {
  if (msg.from === "caller") {
    return [state, { ask: { box: "ipc", fn: msg.msg.fn, args: msg.msg.args, tag: 0 } }];
  }
  return [state, { reply: msg }];
}
`);
  const manifest = join(dir, 'manifest.json');
  writeFileSync(manifest, JSON.stringify({
    processes: [{ name: 'actor', program: 'actor.ts', boxes: ['ipc'] }],
    boxes: [{ name: 'ipc', folder, lockfile, grant: { read: [], write: [], env: [], net: false } }],
    limits: { maxLine, deadline: 350, ...(process.platform === 'linux' ? { addressSpace: 2147483648 } : {}) },
  }));
  const child = start(t, box, ['host', manifest]);
  const replies = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const seen = new Map();
  const send = (id, to, fn, args = []) => child.stdin.write(JSON.stringify({ id, op: 'send', to, msg: { fn, args } }) + '\n');
  const receive = async (id) => {
    while (!seen.has(id)) {
      const { value, done } = await replies.next();
      assert.equal(done, false, 'host stopped before answering ' + id);
      const response = JSON.parse(value);
      assert.ok(!seen.has(response.id));
      seen.set(response.id, response);
    }
    const response = seen.get(id);
    seen.delete(id);
    return response.reply ?? response;
  };
  send(1, 'actor', 'pid');
  const pid = (await receive(1)).ok;
  assert.ok(Number.isInteger(pid));
  send(2, 'actor', 'slow', [650]);
  send(3, 'actor', 'pid');
  assert.equal((await receive(3)).ok, pid);
  assert.equal((await receive(2)).error, 'timeout');
  send(4, 'actor', 'large');
  send(5, 'actor', 'pid');
  assert.equal((await receive(4)).error, 'too_large');
  assert.equal((await receive(5)).ok, pid);
  send(6, 'actor', 'garbage');
  assert.equal((await receive(6)).error, 'box_dead');
  send(7, 'actor', 'pid');
  assert.equal((await receive(7)).error, 'box_dead');
  child.stdin.end();
});
