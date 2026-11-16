import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, copyFileSync, readFileSync, rmSync } from "node:fs";
import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { compare } from "./compare.mjs";
import { runPart } from "./smoke/run.mjs";
import { runScript } from "./session.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const driver = "node " + join(here, "node-driver.mjs");
let work;
let corpus;

const wrapper = `
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
const [mode, driver, ...files] = process.argv.slice(2);
const child = spawn("node", [driver, ...files], { stdio: ["pipe", "pipe", "inherit"] });
process.stdin.pipe(child.stdin);
let count = 0;
createInterface({ input: child.stdout }).on("line", (line) => {
  count += 1;
  if (mode === "silent") return;
  if (mode === "alter" && count === 3) line = line.replace('"reply":5', '"reply":6');
  if (mode === "delay") setTimeout(() => process.stdout.write(line + "\\n"), 40);
  else process.stdout.write(line + "\\n");
});
`;

const replay = `
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
const lines = readFileSync(process.argv[2], "utf8").split("\\n");
let count = 0;
createInterface({ input: process.stdin }).on("line", () => {
  process.stdout.write(lines[count] + "\\n");
  count += 1;
});
`;

function run(args) {
  return new Promise((done) => {
    execFile("node", args, (error, stdout, stderr) => done({ status: error === null ? 0 : error.code, stdout, stderr }));
  });
}

function standIn(mode) {
  return `node ${join(work, "wrapper.mjs")} ${mode} ${join(here, "node-driver.mjs")}`;
}

before(() => {
  work = mkdtempSync(join(tmpdir(), "compare-test-"));
  corpus = join(work, "corpus");
  mkdirSync(corpus);
  writeFileSync(join(work, "package.json"), '{"type":"module"}');
  writeFileSync(join(work, "wrapper.mjs"), wrapper);
  writeFileSync(join(work, "replay.mjs"), replay);
  writeFileSync(join(work, "stubborn.mjs"), 'process.on("SIGTERM", () => {});\nsetInterval(() => {}, 1000);\n');
  copyFileSync(join(here, "smoke", "counter.ts"), join(corpus, "counter.ts"));
  writeFileSync(
    join(corpus, "counter.jsonl"),
    [
      '{"id":1,"op":"spawn","kind":"counter","name":"c"}',
      '{"id":2,"op":"send","to":"c","msg":{"kind":"add","n":2}}',
      '{"id":3,"op":"send","to":"c","msg":{"kind":"add","n":3}}',
    ].join("\n") + "\n",
  );
});

after(() => rmSync(work, { recursive: true }));

test("the reference matches itself and every program is run", async () => {
  const result = await compare(corpus, driver);
  assert.deepEqual(
    { ok: result.ok, planned: result.planned, run: result.run, matched: result.matched },
    { ok: true, planned: 1, run: 1, matched: 1 },
  );
});

test("a runtime that answers correctly after a delay matches", async () => {
  const result = await compare(corpus, standIn("delay"));
  assert.equal(result.ok, true);
});

test("one altered reply is reported against its request", async () => {
  const result = await compare(corpus, standIn("alter"));
  assert.equal(result.ok, false);
  assert.equal(result.differences.length, 1);
  assert.match(result.differences[0].request, /"id":3/);
  assert.equal(result.differences[0].expected, '{"id":3,"reply":5}');
  assert.equal(result.differences[0].actual, '{"id":3,"reply":6}');
});

test("a runtime that never replies, or does not exist, is a difference and not a hang", async () => {
  const result = await compare(corpus, standIn("silent"), { timeoutMs: 300 });
  assert.equal(result.ok, false);
  assert.equal(result.differences[0].actual, null);
  const absent = await compare(corpus, "no-such-runtime-command");
  assert.equal(absent.ok, false);
  assert.equal(absent.differences.length, 3);
});

test("a runtime that ignores the end of input and the stop signal is still stopped", { timeout: 10000 }, async () => {
  const replies = await runScript(`node ${join(work, "stubborn.mjs")}`, [], ['{"id":1,"op":"stats"}'], { timeoutMs: 300 });
  assert.deepEqual(replies, [null]);
});

test("a program the reference cannot answer is a difference even when the runtime is silent too", async () => {
  const broken = join(work, "broken");
  mkdirSync(broken);
  writeFileSync(join(broken, "bare.ts"), "export const start = 0;\n");
  writeFileSync(join(broken, "bare.jsonl"), '{"id":1,"op":"stats"}\n');
  const result = await compare(broken, "no-such-runtime-command");
  assert.equal(result.ok, false);
  assert.equal(result.differences.length, 1);
});

test("a folder with no programs fails", async () => {
  const empty = join(work, "empty");
  mkdirSync(empty);
  const result = await compare(empty, driver);
  assert.equal(result.ok, false);
  assert.equal(result.planned, 0);
});

test("a program without a script counts as planned and not run", async () => {
  const partial = join(work, "partial");
  mkdirSync(partial);
  copyFileSync(join(here, "smoke", "counter.ts"), join(partial, "counter.ts"));
  const result = await compare(partial, driver);
  assert.deepEqual({ ok: result.ok, planned: result.planned, run: result.run }, { ok: false, planned: 1, run: 0 });
});

test("the compare command exits 0 on a match and 1 with the difference shown", async () => {
  const good = await run([join(here, "compare.mjs"), corpus, driver]);
  assert.equal(good.status, 0);
  assert.equal(good.stdout, "planned 1, run 1, matched 1\n");
  const bad = await run([join(here, "compare.mjs"), "--verbose", "--timeout=5000", corpus, standIn("alter")]);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /this: \{"id":3,"reply":6\}/);
  assert.match(bad.stdout, /planned 1, run 1, matched 0/);
});

test("the smoke command passes the reference driver on the common part and fails it on the limits part", async () => {
  const common = await run([join(here, "smoke", "run.mjs"), "--common", driver]);
  assert.equal(common.status, 0);
  assert.equal(common.stdout, "smoke test passed\n");
  const commonOnly = `node ${join(work, "replay.mjs")} ${join(here, "smoke", "common.expected.jsonl")}`;
  const failed = await run([join(here, "smoke", "run.mjs"), commonOnly]);
  assert.equal(failed.status, 1);
  assert.match(failed.stdout, /^limits: /m);
  assert.doesNotMatch(failed.stdout, /^common: /m);
  assert.match(failed.stdout, /smoke test failed/);
});

test("the reference driver refuses a repeated kind and a file without handle", async () => {
  const counter = join(corpus, "counter.ts");
  const twice = await run([join(here, "node-driver.mjs"), counter, counter]);
  assert.equal(twice.status, 2);
  assert.match(twice.stderr, /defined twice/);
  const bare = join(work, "bare.ts");
  writeFileSync(bare, "export const start = 0;\n");
  const missing = await run([join(here, "node-driver.mjs"), bare]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /missing export: handle/);
  assert.equal(missing.stdout, "");
});

test("the reference driver reports counters and no memory figures", async () => {
  const replies = await runScript(driver, [join(corpus, "counter.ts")], [
    '{"id":1,"op":"spawn","kind":"counter","name":"c","cap":0}',
    '{"id":2,"op":"spawn","kind":"counter","name":"c","cap":4096}',
    '{"id":3,"op":"send","to":"c","msg":{"kind":"get"}}',
    '{"id":4,"op":"stats","name":"c"}',
    '{"id":5,"op":"send","to":"c","msg":null}',
    '{"id":6,"op":"stats","name":"c"}',
    '{"id":7,"op":"stats"}',
    '{"id":8,"op":"stats","name":"nobody"}',
    '{"id":9,"op":"stats","name":7}',
    '﻿{"id":10,"op":"stats"}',
  ]);
  assert.deepEqual(replies, [
    '{"id":1,"error":"bad_request"}',
    '{"id":2,"ok":true}',
    '{"id":3,"reply":0}',
    '{"id":4,"stats":{"state":"idle","cap":null,"used":null,"queued":0,"handled":1}}',
    '{"id":5,"error":"ended","reason":"error"}',
    '{"id":6,"stats":{"state":"ended","cap":null,"used":null,"queued":0,"handled":1,"reason":"error"}}',
    '{"id":7,"stats":{"live":0,"ended":1,"reserved":null}}',
    '{"id":8,"error":"unknown_name"}',
    '{"id":9,"error":"bad_request"}',
    '{"id":null,"error":"bad_request"}',
  ]);
});

test("the limits part accepts memory use at the bound and refuses a byte more, another wrong field or a null line", async () => {
  const expected = readFileSync(join(here, "smoke", "limits.expected.jsonl"), "utf8");
  const atBound = expected.replace('{"max":33216}', "33216");
  const refused = {
    "over-bound": expected.replace('{"max":33216}', "33217"),
    "wrong-count": atBound.replace('"queued":0,"handled":1}}', '"queued":0,"handled":2}}'),
    "null-line": expected.replace(/^.*\{"max":33216\}.*$/m, "null"),
  };
  const replayer = `node ${join(work, "replay.mjs")}`;
  writeFileSync(join(work, "at-bound.jsonl"), atBound);
  assert.deepEqual(await runPart("limits", `${replayer} ${join(work, "at-bound.jsonl")}`, []), []);
  for (const [name, text] of Object.entries(refused)) {
    assert.notEqual(text, name === "wrong-count" ? atBound : expected, name);
    writeFileSync(join(work, `${name}.jsonl`), text);
    const differences = await runPart("limits", `${replayer} ${join(work, `${name}.jsonl`)}`, []);
    assert.equal(differences.length, 1, name);
    assert.match(differences[0].request, /"op":"stats","name":"f"/, name);
  }
});

test("a reply that holds a line separator or a carriage return stays one reply", async () => {
  const lines = ['{"id":1,"reply":"a b c"}', '{"id":2,"reply":"d"}\r', '{"id":3,"reply":"e"}'];
  writeFileSync(join(work, "separators.jsonl"), lines.join("\n") + "\n");
  const replies = await runScript(`node ${join(work, "replay.mjs")} ${join(work, "separators.jsonl")}`, [], ["1", "2", "3"]);
  assert.deepEqual(replies, lines);
});
