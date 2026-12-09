import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const engine = process.env.TTS_V25_ENGINE ? resolve(process.env.TTS_V25_ENGINE) : null;
const config = { skip: engine === null, timeout: 10_000 };

test("Engine Contract v25 documents tts eval and snapshot collection-key refusal", () => {
  const text = readFileSync(new URL("contract.md", import.meta.url), "utf8");
  assert.ok(Number(/^Contract version: (\d+)$/m.exec(text)?.[1]) >= 25);
  for (const term of [
    "tts eval",
    "### 10.4 `tts eval`",
    "--allow-reply-labels",
    "--prelude",
    "fuelUsed",
    "peakBytes",
    "__tts_map",
    "__tts_set",
  ]) {
    assert.ok(text.includes(term), term);
  }
});

function runEval(args, stdin) {
  const res = spawnSync(engine, ["eval", ...args], {
    input: stdin,
    encoding: "utf8",
    timeout: 10_000,
  });
  return res;
}

test("tts eval runs strict TS with input JSON, stdin, and exact metering", config, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "tts-v25-eval-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "sum.ts");
  writeFileSync(
    file,
    `export function main(input: { nums: number[] }): { total: number; count: number } {
  let total = 0;
  for (const n of input.nums) {
    total += n;
  }
  return { total, count: input.nums.length };
}
`,
  );

  const ok = runEval(["--input={\"nums\":[10,20,12]}", file]);
  assert.equal(ok.status, 0, ok.stderr);
  const parsed = JSON.parse(ok.stdout.trim());
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.result, { total: 42, count: 3 });
  assert.equal(typeof parsed.fuelUsed, "number");
  assert.ok(parsed.fuelUsed > 0);
  assert.equal(typeof parsed.peakBytes, "number");
  assert.ok(parsed.peakBytes > 0);

  const stdinRes = runEval(
    ["--input={\"x\":7}", "-"],
    `export function main(input: { x: number }): number { return input.x * 6; }\n`,
  );
  assert.equal(stdinRes.status, 0, stdinRes.stderr);
  assert.equal(JSON.parse(stdinRes.stdout.trim()).result, 42);
});

test("tts eval blocks __label exfiltration before instruction 0 and allows explicit labels or sanitizers", config, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "tts-v25-taint-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const prelude = join(dir, "prelude.ts");
  writeFileSync(
    prelude,
    `export type Secret = string & { readonly __label?: "secret" };
export type Req = { token: Secret; publicName: string };
/** @sanitizer */
export function redact(s: Secret): string {
  return "redacted:" + s.length;
}
`,
  );
  const leak = join(dir, "leak.ts");
  writeFileSync(
    leak,
    `export function main(input: Req): { leaked: string[] } {
  const arr: string[] = [];
  arr.push(input.token);
  return { leaked: arr };
}
`,
  );
  const clean = join(dir, "clean.ts");
  writeFileSync(
    clean,
    `export function main(input: Req): { safe: string; user: string } {
  return { safe: redact(input.token), user: input.publicName };
}
`,
  );

  const blocked = runEval([`--prelude=${prelude}`, `--input={"token":"sk-live-1","publicName":"ada"}`, leak]);
  assert.equal(blocked.status, 1);
  const blockedJson = JSON.parse(blocked.stdout.trim());
  assert.equal(blockedJson.ok, false);
  assert.equal(blockedJson.code, "taint");
  assert.equal(blockedJson.fuelUsed, 0);
  assert.equal(blockedJson.peakBytes, 0);

  const allowed = runEval([
    `--prelude=${prelude}`,
    "--allow-reply-labels=secret",
    `--input={"token":"sk-live-1","publicName":"ada"}`,
    leak,
  ]);
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.deepEqual(JSON.parse(allowed.stdout.trim()).result, { leaked: ["sk-live-1"] });

  const sanitized = runEval([`--prelude=${prelude}`, `--input={"token":"sk-live-1","publicName":"ada"}`, clean]);
  assert.equal(sanitized.status, 0, sanitized.stderr);
  assert.deepEqual(JSON.parse(sanitized.stdout.trim()).result, { safe: "redacted:9", user: "ada" });
});

test("tts eval enforces fuel, memory, typecheck, input validation, and usage refusals", config, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "tts-v25-limits-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const loop = join(dir, "loop.ts");
  writeFileSync(loop, `export function main(): number { let i = 0; while (true) { i += 1; } }\n`);
  const fuelOut = runEval(["--fuel=500", loop]);
  assert.equal(fuelOut.status, 1);
  const fuelJson = JSON.parse(fuelOut.stdout.trim());
  assert.equal(fuelJson.ok, false);
  assert.equal(fuelJson.code, "fuel");
  assert.ok(fuelJson.fuelUsed >= 500);

  const typed = join(dir, "typed.ts");
  writeFileSync(typed, `export function main(input: { n: number }): number { return input.n + 1; }\n`);
  const badInput = runEval([`--input={"n":"not-a-number"}`, typed]);
  assert.equal(badInput.status, 1);
  const badInputJson = JSON.parse(badInput.stdout.trim());
  assert.equal(badInputJson.ok, false);
  assert.equal(badInputJson.code, "input");
  assert.equal(badInputJson.fuelUsed, 0);

  const badType = join(dir, "badtype.ts");
  writeFileSync(badType, `export function main(): number { return "wrong"; }\n`);
  const tcOut = runEval([badType]);
  assert.equal(tcOut.status, 1);
  assert.equal(JSON.parse(tcOut.stdout.trim()).code, "typecheck");

  const badUsage = runEval(["--unknown-flag", typed]);
  assert.equal(badUsage.status, 2);
  assert.equal(badUsage.stdout, "");
});
