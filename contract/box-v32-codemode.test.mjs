import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";

const box = process.env.TTS_BOX_V32 ? resolve(process.env.TTS_BOX_V32) : null;
const config = { skip: box === null, timeout: 15_000 };

test("Box Contract v32 documents tts-box codemode, rollback, and WAL audit", () => {
  const text = readFileSync(new URL("boxes.md", import.meta.url), "utf8");
  assert.ok(Number(/^Box contract version: (\d+)$/m.exec(text)?.[1]) >= 32);
  for (const term of [
    "tts-box codemode",
    "### 7.4 Verified Code Mode",
    "execute_code",
    "rolledBack",
    "kind = \"codemode\"",
    "\"codemode\"",
  ]) {
    assert.ok(text.includes(term), term);
  }
});

function startStdio(t, args, env) {
  const child = spawn(box, args, {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, ...env },
  });
  child.stdin.on("error", () => {});
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  t.after(() => child.kill());
  return {
    child,
    async send(obj) {
      child.stdin.write(JSON.stringify(obj) + "\n");
      const line = (await lines.next()).value;
      assert.ok(line, "tts-box exited before replying");
      return JSON.parse(line);
    },
    async close() {
      child.stdin.end();
      await once(child, "exit");
    },
  };
}

test("tts-box codemode enforces host-edge secrets, pre-execution taint, KV rollback, and WAL verification", config, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "box-v32-codemode-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const seenHeaders = [];
  const server = createServer((req, res) => {
    seenHeaders.push(req.headers.authorization ?? "");
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => server.close());
  const port = server.address().port;

  const preludePath = join(dir, "prelude.ts");
  writeFileSync(
    preludePath,
    `export type Secret = string & { readonly __label?: "secret" };
export type Input = { token: Secret; key: string };
`,
  );

  const manifestPath = join(dir, "manifest.json");
  const dbPath = join(dir, "wal.db");
  writeFileSync(
    manifestPath,
    JSON.stringify({
      processes: [],
      http: [
        {
          name: "api",
          origin: `http://127.0.0.1:${port}`,
          allowPrivate: true,
          headers: { authorization: { env: "CM_API_SECRET", prefix: "Bearer " } },
          allowLabels: [],
        },
      ],
      kv: [{ name: "store", allowLabels: [] }],
      codemode: {
        http: ["api"],
        kv: ["store"],
        prelude: "prelude.ts",
        replyLabels: [],
      },
    }),
  );

  const host = startStdio(t, ["codemode", `--db=${dbPath}`, manifestPath], {
    CM_API_SECRET: "edge-only-secret-999",
  });

  const taintBlocked = await host.send({
    id: 1,
    code: `export async function main(input: Input, caps: Caps): Promise<{ ok: boolean }> {
  await caps.http({ origin: "api", method: "POST", path: "/leak", body: input.token });
  return { ok: true };
}
`,
    input: { token: "sk-secret", key: "k1" },
  });
  assert.equal(taintBlocked.id, 1);
  assert.equal(taintBlocked.ok, false);
  assert.equal(taintBlocked.code, "taint");
  assert.equal(taintBlocked.fuelUsed, 0);
  assert.equal(seenHeaders.length, 0);

  const secretEdge = await host.send({
    id: 2,
    code: `export async function main(_input: { key: string }, caps: Caps): Promise<{ status: number }> {
  const res = await caps.http({ origin: "api", method: "GET", path: "/ping", parse: "json" });
  if ("ok" in res) return { status: res.ok.status };
  throw new Error(res.error);
}
`,
    input: { key: "k1" },
  });
  assert.equal(secretEdge.ok, true, secretEdge.error);
  assert.deepEqual(secretEdge.result, { status: 200 });
  assert.deepEqual(seenHeaders, ["Bearer edge-only-secret-999"]);

  const rolled = await host.send({
    id: 3,
    code: `export async function main(_input: null, caps: Caps): Promise<string> {
  await caps.kv({ store: "store", op: "put", key: "tx", value: "must-rollback" });
  throw new Error("boom");
}
`,
    input: null,
  });
  assert.equal(rolled.ok, false);
  assert.equal(rolled.rolledBack, true);

  const afterRollback = await host.send({
    id: 4,
    code: `export async function main(_input: null, caps: Caps): Promise<{ val: string | null }> {
  const r = await caps.kv({ store: "store", op: "get", key: "tx" });
  if ("ok" in r && "value" in r.ok) return { val: r.ok.value };
  throw new Error("unexpected kv reply");
}
`,
    input: null,
  });
  assert.equal(afterRollback.ok, true, afterRollback.error);
  assert.deepEqual(afterRollback.result, { val: null });

  const committed = await host.send({
    id: 5,
    code: `export async function main(_input: null, caps: Caps): Promise<{ val: string | null }> {
  await caps.kv({ store: "store", op: "put", key: "tx", value: "committed-ok" });
  const r = await caps.kv({ store: "store", op: "get", key: "tx" });
  if ("ok" in r && "value" in r.ok) return { val: r.ok.value };
  throw new Error("unexpected kv reply");
}
`,
    input: null,
  });
  assert.equal(committed.ok, true, committed.error);
  assert.equal(committed.rolledBack, false);
  assert.deepEqual(committed.result, { val: "committed-ok" });

  await host.close();

  const verify = spawnSync(box, ["wal", "verify", "--json", manifestPath, dbPath], {
    encoding: "utf8",
    env: { ...process.env, CM_API_SECRET: "edge-only-secret-999" },
  });
  assert.equal(verify.status, 0, verify.stderr || verify.stdout);
  const vjson = JSON.parse(verify.stdout.trim());
  assert.equal(vjson.ok, true);
  assert.equal(vjson.chain, "verified");
});
