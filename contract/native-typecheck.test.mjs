import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const tsc = fileURLToPath(new URL("../node_modules/.bin/tsc", import.meta.url));
const engine = process.env.TTS_NATIVE_CHECK_ENGINE;
const { compilerOptions } = JSON.parse(readFileSync(new URL("./tsconfig.strict.json", import.meta.url)));
const flags = Object.entries(compilerOptions).flatMap(([key, value]) =>
  value === true ? [`--${key}`] : [`--${key}`, Array.isArray(value) ? value.join(",") : String(value)],
);

const cases = [
  ["checked indexes", "const n = m.values[0]; return n === undefined ? s : n;", 0],
  ["unchecked indexes", "return m.values[0];", 1],
  ["optional property with explicit undefined", "const b: { value?: number | undefined } = { value: undefined }; return b.value ?? s;", 0],
  ["exact optional property", "const b: { value?: number } = { value: undefined }; return b.value ?? s;", 1],
  ["strict nulls", "const n: number = null; return n;", 1],
  ["excess properties", "const b: { value: number } = { value: s, extra: 1 }; return b.value;", 1],
  ["readonly index", "const xs: readonly number[] = [s]; xs[0] = 1; return s;", 1],
  ["discriminated union", 'const b = m.item; return b.kind === "count" ? b.value : b.value.length;', 0],
];

test("native check agrees with TypeScript 7.0.2 under the strict contract", async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "tts-native-contract-"));
  try {
    const version = spawnSync(tsc, ["--version"], { encoding: "utf8" });
    assert.equal(version.status, 0, version.stderr);
    assert.equal(version.stdout.trim(), "Version 7.0.2");
    for (const [name, body, expected] of cases) {
      await t.test(name, () => {
        const file = "actor.ts";
        writeFileSync(join(cwd, file), `export const start: number = 0;
type Item = { kind: "count"; value: number } | { kind: "text"; value: string };
type Msg = { values: number[]; item: Item };
export function handle(s: number, m: Msg): number { ${body} }
`);
        const reference = spawnSync(tsc, [...flags, file], { cwd, encoding: "utf8" });
        assert.equal(reference.status, expected, reference.stderr + reference.stdout);
        if (!engine) return;
        const options = { cwd, encoding: "utf8", env: { HOME: cwd, PATH: "", TTS_TOOLCHAIN_DIR: "" } };
        const plain = spawnSync(resolve(engine), ["check", file], options);
        assert.equal(plain.status, expected, plain.error?.message ?? plain.stderr);
        const machine = spawnSync(resolve(engine), ["check", "--json", file], options);
        assert.equal(machine.status, expected, machine.error?.message ?? machine.stderr);
        assert.equal(machine.stderr, "");
        const result = JSON.parse(machine.stdout);
        assert.equal(result.ok, expected === 0);
        assert.equal(result.diagnostics.length === 0, expected === 0);
        if (expected) assert.ok(result.diagnostics.some(({ source, code }) => source === "tsc" && /^TS\d+$/.test(code)));
      });
    }
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});
