import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { messageType, misfit as checkMisfit } from "../contract/fits.mjs";
import { generate, random } from "./generate.mjs";
import { generate as generateHost } from "./host.mjs";
import { KINDS, misfit } from "./misfit.mjs";
import { measureUnsupported } from "./measure.mjs";
import { simulate } from "./run.mjs";

const engine = join(dirname(fileURLToPath(import.meta.url)), "../target/debug/tts");

const alter = `
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
const child = spawn(process.argv[2], process.argv.slice(3), { stdio: ["pipe", "pipe", "inherit"] });
process.stdin.pipe(child.stdin);
let altered = false;
createInterface({ input: child.stdout }).on("line", (line) => {
  if (!altered && line.includes('"reply":[[')) {
    altered = true;
    line = line.replace('"reply":[[', '"reply":[[0,');
  }
  process.stdout.write(line + "\\n");
});
`;

test("a seed always makes the same programs and requests", () => {
  assert.deepEqual(generate(7), generate(7));
  assert.notDeepEqual(generate(7).requests, generate(8).requests);
  assert.deepEqual(generateHost(7), generateHost(7));
  assert.notDeepEqual(generateHost(7).requests, generateHost(8).requests);
});

test("generated programs pass tts check", () => {
  const folder = mkdtempSync(join(tmpdir(), "tts-sim-check-"));
  const files = [];
  const add = (name, text) => {
    files.push(join(folder, name));
    writeFileSync(files[files.length - 1], text);
  };
  for (let seed = 1; seed <= 25; seed += 1) {
    for (const file of generate(seed).files) add(`s${seed}-${file.name}`, file.text);
  }
  for (const file of generateHost(1).files) add(file.name, file.text);
  execFileSync(engine, ["check", ...files], { stdio: "pipe" });
  rmSync(folder, { recursive: true });
});

test("the engine passes a seed, and one altered reply fails it", async () => {
  const passed = await simulate(3, `${engine} run`);
  assert.deepEqual(passed.failures, []);
  const folder = mkdtempSync(join(tmpdir(), "tts-sim-alter-"));
  const wrapper = join(folder, "alter.mjs");
  writeFileSync(wrapper, alter);
  const failed = await simulate(3, `node ${wrapper} ${engine} run`);
  assert.ok(failed.failures.some((failure) => failure.includes("\n  node: ")), failed.failures.join("\n"));
  rmSync(folder, { recursive: true });
  rmSync(failed.folder, { recursive: true });
});

test("misfit refuses every kind of change against the generated message type", () => {
  const plan = generate(7);
  const program = plan.files.find((file) => file.name === "h0.ts");
  const type = messageType(program.text);
  const validWork = JSON.stringify({
    kind: "work",
    k: 0,
    t: "hi",
    f: true,
    ns: [1, 2],
    pair: [3, "x"],
    note: "n",
    chain: { v: 1, next: null },
    extra: { w: 5 },
  });
  const validPeek = JSON.stringify({
    kind: "peek",
    tag: ["a", false],
    chain: { v: 2, next: null },
  });
  assert.equal(checkMisfit(type, JSON.parse(validWork)), undefined);
  assert.equal(checkMisfit(type, JSON.parse(validPeek)), undefined);
  const rand = random(42);
  for (const kind of KINDS) {
    const mutatedWork = misfit(validWork, rand, kind);
    assert.notEqual(checkMisfit(type, JSON.parse(mutatedWork)), undefined, `work/${kind}: ${mutatedWork}`);
    const mutatedPeek = misfit(validPeek, rand, kind);
    assert.notEqual(checkMisfit(type, JSON.parse(mutatedPeek)), undefined, `peek/${kind}: ${mutatedPeek}`);
  }
});

test("measureUnsupported records each unsupported end with its situation and function, and writes nothing to stderr when unset", async () => {
  const folder = mkdtempSync(join(tmpdir(), "tts-sim-holes-"));
  const spoil = join(folder, "spoil.ts");
  const widen = join(folder, "widen.ts");
  writeFileSync(
    spoil,
    `type State = { n: number };\ntype Cell = { v: number | string };\nexport const start: State = { n: 0 };\nfunction spoil(c: Cell) { c.v = "x"; return 0; }\nexport function handle(state: State, msg: number) { const c: Cell = { v: msg }; if (c.v === 1) { spoil(c); return [state, c.v - 1]; } return [state, 0]; }\n`,
  );
  writeFileSync(
    widen,
    `type State = { n: number };\nexport const start: State = { n: 0 };\nfunction widen(a: (number | string)[]) { a.push("x"); return 0; }\nexport function handle(state: State, msg: number) { const xs: number[] = [msg]; widen(xs); const v = xs[1]; if (v === undefined) { return [state, 0]; } return [state, v - 1]; }\n`,
  );
  execFileSync(engine, ["check", spoil, widen], { stdio: "pipe" });
  const cases = [
    { name: "spoil", file: spoil, lines: ['{"id":1,"op":"spawn","kind":"spoil","name":"p"}', '{"id":2,"op":"send","to":"p","msg":1}'] },
    { name: "widen", file: widen, lines: ['{"id":1,"op":"spawn","kind":"widen","name":"p"}', '{"id":2,"op":"send","to":"p","msg":1}'] },
  ];
  const logged = await measureUnsupported(engine, cases, { log: true });
  for (const res of logged) {
    assert.equal(res.counts.ended.unsupported, 1, res.name);
    assert.deepEqual(res.causes, [{ situation: 2, fn: "handle" }], res.name);
  }
  const silent = await measureUnsupported(engine, cases, { log: false });
  for (const res of silent) {
    assert.equal(res.counts.ended.unsupported, 1, res.name);
    assert.equal(res.stderr, "", res.name);
  }
  rmSync(folder, { recursive: true });
});
