import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";

const box = process.env.TTS_BOX_V30 ? resolve(process.env.TTS_BOX_V30) : null;
const linux = { skip: box === null || process.platform !== "linux" };
const exec = promisify(execFile);

test("Box Contract v30 documents Linux resource modes and confinement requirements", () => {
  const text = readFileSync(new URL("boxes.md", import.meta.url), "utf8");
  assert.ok(Number(/^Box contract version: (\d+)$/m.exec(text)?.[1]) >= 31);
  assert.ok(text.includes("`/etc/pki/tls/certs/ca-bundle.crt`"));
  assert.ok(!text.includes("`/etc/pki`"));
  assert.ok(text.includes("does not retry under a weaker bound"));
  for (const term of [
    "limits.resourceMode", "limits.minLandlockAbi", "bare-metal", "RLIMIT_AS", "RLIMIT_NOFILE",
    "--v8-pool-size", "UV_THREADPOOL_SIZE", "memory.swap.max", "BestEffort", "NotEnforced",
    "ABI 4", "capset", "22.18", "11.10", "/etc/ssl/certs", "/usr/share/nodejs/npm", "seccomp=ok",
  ]) assert.ok(text.includes(term), term);
});

test("doctor preserves JSON shape and reports ABI, seccomp and container bounds", linux, () => {
  const out = spawnSync(box, ["doctor", "--json"], { encoding: "utf8", timeout: 10_000 });
  assert.ifError(out.error);
  const result = JSON.parse(out.stdout);
  assert.deepEqual(Object.keys(result).sort(), ["checks", "ok", "platform"]);
  for (const check of result.checks) assert.deepEqual(Object.keys(check).sort(), ["detail", "name", "ok"]);
  const sandbox = result.checks.find(({ name }) => name === "sandbox");
  assert.match(sandbox.detail, /\babi=[0-6]\b/);
  assert.match(sandbox.detail, /\bmode=(direct-cgroup|systemd-user|container|unavailable)\b/);
  if (process.env.TTS_EXPECT_CONTAINER === "1") {
    assert.equal(sandbox.ok, true, sandbox.detail);
    assert.match(sandbox.detail, /\bmode=container\b/);
    assert.match(sandbox.detail, /\bseccomp=ok\b/);
  }
});

test("host and simulator validate both Linux limits", linux, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "box-v30-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "manifest.json");
  writeFileSync(join(dir, "actor.ts"), `export const start = 0;
export function handle(state: number, msg: { from: "caller"; msg: number }) {
  return [state, { reply: msg.msg }];
}
`);
  for (const limits of [
    { resourceMode: "container", minLandlockAbi: 1 },
    { resourceMode: "auto", minLandlockAbi: 6 },
    { resourceMode: "bad" },
    { minLandlockAbi: 0 },
    { minLandlockAbi: 7 },
    { resourceMode: "cgroup", addressSpace: 2147483648 },
    { resourceMode: "systemd", addressSpace: 2147483648 },
    { resourceMode: "container", addressSpace: 2147483648, memory: 1073741824 },
  ]) {
    writeFileSync(file, JSON.stringify({ processes: [{ name: "actor", program: "actor.ts" }], limits }));
    const valid = "minLandlockAbi" in limits && [1, 6].includes(limits.minLandlockAbi);
    for (const [program, args] of [
      [box, ["host", file]],
      [join(dirname(box), "tts"), ["sim", "--seeds=1..1", file]],
    ]) {
      const out = spawnSync(program, args, { encoding: "utf8", input: "", timeout: 10_000 });
      assert.ifError(out.error);
      assert.equal(out.status, valid ? 0 : 2, JSON.stringify(limits) + "\n" + out.stderr);
    }
  }
});

test("launcher enforces its ABI option and executes without capability sets", linux, async (t) => {
  if (process.getuid() === 0) return t.skip("launcher requires a non-root user");
  const dir = mkdtempSync(join(tmpdir(), "box-v30-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const status = spawnSync(box, ["status"], { encoding: "utf8", timeout: 10_000 });
  assert.ifError(status.error);
  const abi = Number(/^landlock (-?\d+)$/m.exec(status.stdout)?.[1]);
  assert.ok(Number.isInteger(abi), status.stderr);
  const script = join(dir, "probe.mjs");
  writeFileSync(script, `import { readFileSync } from "node:fs";
for (const kind of ["Inh", "Prm", "Eff", "Amb"]) {
  const match = new RegExp("Cap" + kind + ":\\\\s+([a-f0-9]+)").exec(readFileSync("/proc/self/status", "utf8"));
  if (!match || BigInt("0x" + match[1]) !== 0n) process.exit(1);
}
console.log("confined");
`);
  const run = (...flags) => exec(box, [
    "run", String(process.pid), dir, ...flags, "--read=/proc/self/status", "--", process.execPath, script,
  ], { timeout: 10_000 });
  await assert.rejects(run("--min-landlock-abi=7"), { code: 2 });
  if (abi < 1) {
    await assert.rejects(run("--min-landlock-abi=1"), { code: 2 });
    return;
  }
  if (abi < 6) await assert.rejects(run("--min-landlock-abi=6"), { code: 2 });
  if (abi < 4) await assert.rejects(run("--connect-tcp=443"), { code: 2 });
  assert.equal((await run("--min-landlock-abi=1")).stdout.trim(), "confined");
});
