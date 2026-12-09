import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';

const box = process.env.TTS_BOX_V30 ? resolve(process.env.TTS_BOX_V30) : null;
const live = { skip: box === null || !['linux', 'darwin'].includes(process.platform), timeout: 20_000 };

function project(t, config, programs) {
  const dir = mkdtempSync(join(tmpdir(), 'box-wal-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const manifest = join(dir, 'manifest.json');
  const db = join(dir, 'wal.db');
  writeFileSync(manifest, JSON.stringify(config));
  for (const [name, source] of Object.entries(programs)) {
    writeFileSync(join(dir, name + '.ts'), source);
  }
  return { manifest, db };
}

function host(t, { manifest, db }) {
  const child = spawn(box, ['host', '--db=' + db, manifest], {
    stdio: ['pipe', 'pipe', 'inherit'], timeout: 15_000,
  });
  const exit = once(child, 'exit');
  t.after(async () => {
    child.kill('SIGKILL');
    await exit;
  });
  child.stdin.on('error', () => {});
  const replies = new Map();
  const lines = createInterface({ input: child.stdout });
  lines.on('line', (line) => {
    const answer = JSON.parse(line);
    if (replies.has(answer.id)) {
      replies.get(answer.id)(answer);
      replies.delete(answer.id);
    }
  });
  let id = 0;
  const send = (to, msg) => {
    const answer = new Promise((resolve, reject) => {
      const key = ++id;
      replies.set(key, resolve);
      child.stdin.write(JSON.stringify({ id: key, op: 'send', to, msg }) + '\n', (error) => {
        if (error) reject(error);
      });
    });
    return Promise.race([answer, exit.then(() => assert.fail('host exited before replying'))]);
  };
  return {
    send,
    exit,
    kill: () => child.kill('SIGKILL'),
  };
}

async function until(read) {
  const end = Date.now() + 5_000;
  for (;;) {
    const result = read();
    if (result) return result;
    assert.ok(Date.now() < end, 'durable state did not become visible');
    await delay(10);
  }
}

function verify({ manifest, db }) {
  const report = spawnSync(box, ['wal', 'verify', manifest, db, '--json'], {
    encoding: 'utf8', timeout: 10_000,
  });
  assert.ifError(report.error);
  assert.equal(report.status, 0, report.stderr + report.stdout);
  const result = JSON.parse(report.stdout);
  assert.equal(result.ok, true);
  assert.equal(result.chain, 'verified');
}

test('Box Contract v31 specifies async WAL, incremental counters, and timer checkpoints', () => {
  const text = readFileSync(new URL('boxes.md', import.meta.url), 'utf8');
  assert.ok(Number(/^Box contract version: (\d+)$/m.exec(text)?.[1]) >= 31);
  for (const term of [
    'dedicated background WAL writer thread', 'commit acknowledgment', 'SIGKILL',
    'once per commit batch', 'incrementally in O(1)', 'SUM(LENGTH(...))',
    'cps_state_json', 'state_json', 'wal_timers', 'fire_at_ms', 'remaining duration',
    'suspended-workflow diagnostic', 'active uncompleted frames', 'indexed per-process range deletes',
    'PRAGMA wal_checkpoint(TRUNCATE)', 'PRAGMA wal_checkpoint(RESTART)',
  ]) assert.ok(text.includes(term), term);
});

test('live compaction checkpoints a one-hour Caps.timer and resumes its persisted deadline', live, async (t) => {
  const { DatabaseSync } = await import('node:sqlite');
  const p = project(t, {
    processes: [
      { name: 'timer', program: 'timer.ts', timer: true },
      { name: 'other', program: 'other.ts' },
    ],
    limits: { compactEvery: 10 },
  }, {
    timer: 'type In = {from: "caller"; msg: boolean};\n' +
      'interface Caps { timer(ms: number): Promise<{ok: true} | {error: string}> }\n' +
      'export const start = 0;\n' +
      'export async function handle(state: number, input: In, caps: Caps) {\n' +
      '  if (input.msg) { await caps.timer(3600000); return [state + 1, {reply: state + 1}]; }\n' +
      '  return [state, {reply: state}];\n' +
      '}\n',
    other: 'export const start = 0;\n' +
      'export function handle(state: number, input: {from: "caller"; msg: number}) {\n' +
      '  return [state + input.msg, {reply: state + input.msg}];\n' +
      '}\n',
  });
  const first = host(t, p);
  assert.equal((await first.send('timer', false)).reply, 0);
  const start = Date.now();
  const pending = first.send('timer', true);
  pending.catch(() => {});
  for (let n = 1; n <= 40; n++) {
    assert.equal((await first.send('other', 1)).reply, n);
  }
  const db = new DatabaseSync(p.db, { timeout: 2_000 });
  try {
    assert.ok(db.prepare("SELECT 1 FROM sqlite_schema WHERE name = 'wal_timers'").get(),
      'timer-safe compaction must create a persisted timer table');
    const timer = await until(() => db.prepare(
      "SELECT t.fire_at_ms, s.state_json, s.cps_state_json FROM wal_timers t JOIN wal_snapshots s " +
      "ON s.process = t.process AND s.snap_seq = t.seq WHERE t.process = 'timer'",
    ).get());
    assert.equal(JSON.parse(timer.state_json), 0);
    assert.equal(typeof JSON.parse(timer.cps_state_json), 'object');
    assert.ok(timer.fire_at_ms >= start + 3_599_000);
    assert.ok(timer.fire_at_ms <= Date.now() + 3_600_000);
    assert.equal(db.prepare("SELECT count(*) AS n FROM wal_turns WHERE process = 'timer'").get().n, 0);
    first.kill();
    assert.deepEqual(await first.exit, [null, 'SIGKILL']);
    verify(p);
    db.prepare("UPDATE wal_timers SET fire_at_ms = ? WHERE process = 'timer'").run(Date.now() - 1);
  } finally {
    db.close();
  }
  const restarted = host(t, p);
  const recovered = new DatabaseSync(p.db, { timeout: 2_000, readOnly: true });
  try {
    await until(() => !recovered.prepare("SELECT 1 FROM wal_timers WHERE process = 'timer'").get());
  } finally {
    recovered.close();
  }
  assert.equal((await restarted.send('timer', false)).reply, 1);
  verify(p);
});

test('live KV counters reclaim TTL quota and caller replies survive SIGKILL after commit', live, async (t) => {
  const { DatabaseSync } = await import('node:sqlite');
  const p = project(t, {
    processes: [{ name: 'kv', program: 'kv.ts', kv: ['items'] }],
    kv: [{ name: 'items', maxKeys: 2, maxTotalBytes: 6 }],
  }, {
    kv: 'type Req = {store: "items"; op: "get"; key: string} | ' +
      '{store: "items"; op: "putIfAbsent"; key: string; value: string; ttlMs?: number} | ' +
      '{store: "items"; op: "cas"; key: string; value: string; expected: string | null};\n' +
      'type Ok = {value: string | null} | {inserted: boolean; current: string} | ' +
      '{swapped: boolean; current: string | null};\n' +
      'interface Caps { kv(req: Req): Promise<{ok: Ok} | {error: string}> }\n' +
      'export const start = 0;\n' +
      'export async function handle(state: number, input: {from: "caller"; msg: Req}, caps: Caps) {\n' +
      '  const answer = await caps.kv(input.msg);\n' +
      '  return [state, {reply: answer}];\n' +
      '}\n',
  });
  const first = host(t, p);
  const send = async (client, req) => (await client.send('kv', { store: 'items', ...req })).reply;
  assert.deepEqual((await send(first, { op: 'putIfAbsent', key: 'a', value: '1', ttlMs: 500 })).ok,
    { inserted: true, current: '1' });
  assert.equal((await send(first, { op: 'putIfAbsent', key: 'é', value: '22' })).ok.inserted, true);
  assert.equal((await send(first, { op: 'putIfAbsent', key: 'b', value: '3' })).error, 'quota_exceeded');
  await delay(520);
  assert.equal((await send(first, { op: 'cas', key: 'b', expected: null, value: '333' })).error, 'quota_exceeded');

  const lock = new DatabaseSync(p.db, { timeout: 2_000 });
  let acknowledged = false;
  let result;
  try {
    lock.exec('BEGIN IMMEDIATE');
    result = send(first, { op: 'cas', key: 'b', expected: null, value: '3' }).then((answer) => {
      acknowledged = true;
      return answer;
    });
    result.catch(() => {});
    await delay(100);
    assert.equal(acknowledged, false, 'caller replied while the WAL write transaction was blocked');
    lock.exec('COMMIT');
  } finally {
    lock.close();
  }
  assert.equal((await result).ok.swapped, true);
  first.kill();
  assert.deepEqual(await first.exit, [null, 'SIGKILL']);
  verify(p);
  const restarted = host(t, p);
  assert.equal((await send(restarted, { op: 'get', key: 'b' })).ok.value, '3');
  assert.equal((await send(restarted, { op: 'putIfAbsent', key: 'b', value: 'different' })).ok.inserted, false);
});
