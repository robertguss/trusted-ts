import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const box = process.env.TTS_BOX_V32 ? resolve(process.env.TTS_BOX_V32) : null;
const config = { skip: box === null, timeout: 20_000 };

test("Box Contract v32 documents tts-box attest and --require-attest", () => {
  const text = readFileSync(new URL("boxes.md", import.meta.url), "utf8");
  assert.ok(Number(/^Box contract version: (\d+)$/m.exec(text)?.[1]) >= 32);
  for (const term of [
    "tts-box attest",
    "--keygen",
    "--require-attest",
    "tts-proof-attestation-v1",
    "TTS_ATTEST_SIGNING_KEY",
    "TTS_ATTEST_PUBKEY",
    "### 3.12 Cryptographic proof attestations",
  ]) {
    assert.ok(text.includes(term), term);
  }
});

test("tts-box attest signs proof.att.json and --require-attest rejects 1-byte mutations fail-closed", config, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "box-v32-attest-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const keygen = spawnSync(box, ["attest", "--keygen"], { encoding: "utf8", timeout: 10_000 });
  assert.equal(keygen.status, 0, keygen.stderr ?? keygen.error?.message);
  const keys = JSON.parse(keygen.stdout.trim());
  assert.equal(Buffer.from(keys.signingKey, "base64").length, 32);
  assert.equal(Buffer.from(keys.publicKey, "base64").length, 32);

  const actorPath = join(dir, "actor.ts");
  writeFileSync(
    actorPath,
    `export const start: { count: number } = { count: 0 };
export function invariant(s: { count: number }): boolean {
  return s.count >= 0;
}
export function handle(
  s: { count: number },
  input: { from: "caller"; msg: { add: number } },
): [{ count: number }, { reply: number }] {
  const delta = input.msg.add >= 0 ? input.msg.add : 0;
  const next = s.count + delta;
  return [{ count: next }, { reply: next }];
}
`,
  );

  const manifestPath = join(dir, "manifest.json");
  writeFileSync(
    manifestPath,
    JSON.stringify({
      processes: [{ name: "actor", program: "actor.ts" }],
    }),
  );

  const attPath = join(dir, "proof.att.json");
  const attest = spawnSync(box, ["attest", manifestPath, `--out=${attPath}`], {
    encoding: "utf8",
    timeout: 20_000,
    env: { ...process.env, TTS_ATTEST_SIGNING_KEY: keys.signingKey },
  });
  assert.equal(attest.status, 0, attest.stderr || attest.stdout);
  const att = JSON.parse(readFileSync(attPath, "utf8"));
  assert.equal(att.format, "tts-proof-attestation-v1");
  assert.equal(att.verdict, "VERIFIED");

  const dbOk = join(dir, "ok.db");
  const okRun = spawnSync(box, ["host", `--db=${dbOk}`, `--require-attest=${attPath}`, manifestPath], {
    input: JSON.stringify({ id: 1, op: "send", to: "actor", msg: { add: 5 } }) + "\n",
    encoding: "utf8",
    timeout: 10_000,
    env: { ...process.env, TTS_ATTEST_PUBKEY: keys.publicKey },
  });
  assert.equal(okRun.status, 0, okRun.stderr ?? okRun.error?.message);
  assert.equal(JSON.parse(okRun.stdout.trim()).reply, 5);

  const dbTamper = join(dir, "tamper.db");
  writeFileSync(actorPath, readFileSync(actorPath, "utf8") + "\n");
  const tamperedRun = spawnSync(
    box,
    ["host", `--db=${dbTamper}`, `--require-attest=${attPath}`, manifestPath],
    {
      input: "",
      encoding: "utf8",
      timeout: 10_000,
      env: { ...process.env, TTS_ATTEST_PUBKEY: keys.publicKey },
    },
  );
  assert.equal(tamperedRun.status, 2);
  assert.equal(existsSync(dbTamper), false, "fail-closed startup must not create WAL DB");
});
