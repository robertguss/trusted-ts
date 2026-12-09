import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { once } from "node:events";

const box = process.env.TTS_BOX_V29 ? resolve(process.env.TTS_BOX_V29) : null;
const config = { skip: box === null, timeout: 10_000 };

test("Box Contract v29 documents KV, binary HTTP, and open MCP schemas", () => {
  const text = readFileSync(new URL("boxes.md", import.meta.url), "utf8");
  assert.ok(Number(/^Box contract version: (\d+)$/m.exec(text)?.[1]) >= 29);
  assert.ok(Number(/at contract version (\d+)\./.exec(text)?.[1]) >= 24);
  for (const term of ["putIfAbsent", "ttlMs", "includeValues", "kv_tail", "bodyBase64", "additionalProperties"]) {
    assert.ok(text.includes(term), term);
  }
});

function project(t, actor, manifest) {
  const dir = mkdtempSync(join(tmpdir(), "box-v29-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "actor.ts"), actor);
  const path = join(dir, "manifest.json");
  writeFileSync(path, JSON.stringify({
    processes: [{ name: "actor", program: "actor.ts", ...manifest.grants }],
    ...manifest.config,
  }));
  return { path, db: join(dir, "wal.db") };
}

function run(t, args, p) {
  const child = spawn(box, [...args, p.path], { stdio: ["pipe", "pipe", "inherit"] });
  child.stdin.on("error", () => {});
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  t.after(() => child.kill());
  let id = 0;
  return {
    async ask(req) {
      child.stdin.write(JSON.stringify({ id: ++id, ...req }) + "\n");
      const line = (await lines.next()).value;
      assert.ok(line, "host exited before answering");
      return JSON.parse(line);
    },
    async kill() {
      const exited = once(child, "exit");
      child.kill("SIGKILL");
      await exited;
    },
  };
}

test("TTL, atomic writes, value listings, and a crash between the KV and consumer commits", config, async (t) => {
  const p = project(t, `
type Req =
  | {store: "kv"; op: "putIfAbsent"; key: string; value: string; ttlMs?: number}
  | {store: "kv"; op: "cas"; key: string; expected: string | null; value: string}
  | {store: "kv"; op: "list"; includeValues: boolean};
type Ans =
  | {ok: {inserted: boolean; current: string} | {swapped: boolean; current: string | null} | {keys: string[]; entries: [string,string][]}}
  | {error: string};
interface Caps { kv(req: Req): Promise<Ans>; }
type In = {from: "caller"; msg: Req};
export const start = 0;
export async function handle(state: number, input: In, caps: Caps) {
  const answer = await caps.kv(input.msg);
  return [state, {reply: answer}];
}
`, { grants: { kv: ["kv"] }, config: { kv: [{ name: "kv" }] } });
  const start = () => run(t, ["host", "--db=" + p.db], p);
  let host = start();
  const send = (msg) => host.ask({ op: "send", to: "actor", msg: { store: "kv", ...msg } }).then((r) => r.reply);
  assert.deepEqual(await send({ op: "putIfAbsent", key: "x", value: "old", ttlMs: 1 }), { ok: { inserted: true, current: "old" } });
  await new Promise((done) => setTimeout(done, 20));
  assert.deepEqual(await send({ op: "cas", key: "x", expected: null, value: "new" }), { ok: { swapped: true, current: "new" } });
  assert.deepEqual(await send({ op: "list", includeValues: true }), { ok: { keys: ["x"], entries: [["x", "new"]] } });
  assert.deepEqual(await send({ op: "putIfAbsent", key: "y", value: "first" }), { ok: { inserted: true, current: "first" } });
  await host.kill();

  const db = new DatabaseSync(p.db);
  const consumed = db.prepare("SELECT * FROM wal_turns ORDER BY seq DESC LIMIT 1").get();
  const emitted = db.prepare("SELECT * FROM wal_turns WHERE seq = ?").get(consumed.seq - 1);
  db.exec("BEGIN");
  db.prepare("DELETE FROM wal_turns WHERE seq = ?").run(consumed.seq);
  db.prepare("UPDATE wal_meta SET v = ? WHERE k = 'last_seq'").run(String(emitted.seq));
  db.prepare("UPDATE wal_meta SET v = ? WHERE k = 'chain_head:actor'").run(emitted.row_hash);
  db.prepare("INSERT INTO wal_meta(k,v) VALUES (?,?)").run(
    "kv_tail:" + emitted.workflow_id, emitted.seq + ":" + consumed.envelope_json,
  );
  db.exec("COMMIT");
  db.close();

  host = start();
  assert.deepEqual(await send({ op: "list", includeValues: true }), { ok: { keys: ["x", "y"], entries: [["x", "new"], ["y", "first"]] } });
  await host.kill();
  const recovered = new DatabaseSync(p.db, { readOnly: true });
  try {
    const answer = recovered.prepare("SELECT envelope_json FROM wal_turns WHERE workflow_id = ? ORDER BY seq DESC LIMIT 1").get(emitted.workflow_id);
    assert.deepEqual(JSON.parse(answer.envelope_json), JSON.parse(consumed.envelope_json));
    assert.equal(recovered.prepare("SELECT v FROM wal_meta WHERE k = ?").get("kv_tail:" + emitted.workflow_id), undefined);
  } finally {
    recovered.close();
  }
});

test("binary HTTP bytes and MCP additionalProperties on the tool schema", config, async (t) => {
  const data = Buffer.from([0, 128, 255]);
  const actual = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    actual.push(Buffer.concat(chunks));
    res.end(data);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const p = project(t, `
type In = {from: "caller"; msg: {body: string; options: Record<string, number>}};
interface Caps {
  http(req: {origin: "echo"; method: "POST"; path: string; bodyBase64: string; parse: "base64"}):
    Promise<{ok: {status: number; headers: [string,string][]; body: string}} | {error: string}>;
}
export const start = 0;
export async function handle(state: number, input: In, caps: Caps) {
  const answer = await caps.http({origin: "echo", method: "POST", path: "/", bodyBase64: input.msg.body, parse: "base64"});
  return [state, {reply: answer}];
}
`, { grants: { http: ["echo"] }, config: {
    http: [{ name: "echo", origin: "http://127.0.0.1:" + server.address().port, allowPrivate: true, maxResponseBytes: 3 }],
  } });
  const host = run(t, ["mcp"], p);
  const listed = await host.ask({ jsonrpc: "2.0", method: "tools/list" });
  const schema = listed.result.tools[0].inputSchema;
  assert.equal(schema.additionalProperties, false);
  assert.deepEqual(schema.properties.options.additionalProperties, { type: "number" });
  const call = (body) => host.ask({ jsonrpc: "2.0", method: "tools/call", params: {
    name: "actor", arguments: { body, options: { custom: 1 } },
  } }).then((r) => JSON.parse(r.result.content[0].text));
  const encoded = data.toString("base64");
  assert.equal((await call(encoded)).ok.body, encoded);
  assert.deepEqual(actual, [data]);
  assert.deepEqual(await call("?!"), { error: "invalid_request" });
  assert.deepEqual(actual, [data]);
});
