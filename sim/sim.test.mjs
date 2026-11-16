import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { generate } from "./generate.mjs";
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
});

test("generated programs pass tts check", () => {
  const folder = mkdtempSync(join(tmpdir(), "tts-sim-check-"));
  const files = [];
  for (let seed = 1; seed <= 25; seed += 1) {
    for (const file of generate(seed).files) {
      files.push(join(folder, `s${seed}-${file.name}`));
      writeFileSync(files[files.length - 1], file.text);
    }
  }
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
