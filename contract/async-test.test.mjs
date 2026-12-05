import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const engine = process.env.TTS_ASYNC_TEST_ENGINE;

test("async unit tests await deterministic helpers and refuse parameters", () => {
  const dir = mkdtempSync(join(tmpdir(), "tts-async-test-"));
  try {
    const file = join(dir, "unit.test.ts");
    writeFileSync(join(dir, "actor.ts"), `
interface Caps { timer(afterMs: number): Promise<{ ok: true } | { error: string }>; }
export const start = 0;
export async function handle(state: number, msg: number, caps: Caps): Promise<[number, { reply: number }]> {
  const tick = await caps.timer(1);
  return [state, { reply: "ok" in tick ? msg : -1 }];
}
`);
    writeFileSync(file, `
import { handle } from "./actor.ts";
async function answer(): Promise<number> { return 42; }
export async function test_answer(): Promise<boolean> { return (await answer()) === 42; }
export async function test_handler(): Promise<boolean> {
  const mockCaps = { timer(): Promise<{ ok: true }> { return Promise.resolve({ ok: true }); } };
  const [state, out] = await handle(7, 42, mockCaps);
  return state === 7 && out.reply === 42;
}
`);
    const node = spawnSync(process.execPath, ["--input-type=module", "-e",
      "const { test_answer, test_handler } = await import(process.argv[1]); if (!(await test_answer()) || !(await test_handler())) process.exit(1)", file],
    { encoding: "utf8" });
    assert.equal(node.status, 0, node.stderr);
    if (engine) {
      const result = spawnSync(engine, ["test", "--compare-node", file], { encoding: "utf8" });
      assert.equal(result.status, 0, result.stderr);
      writeFileSync(file, "export async function test_param(x: number): Promise<boolean> { return x === 42; }\n");
      const refused = spawnSync(engine, ["test", "--no-typecheck", file], { encoding: "utf8" });
      assert.equal(refused.status, 2, refused.stderr);
      assert.match(refused.stderr, /test functions must take zero parameters/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
