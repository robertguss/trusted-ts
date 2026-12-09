import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const box = process.env.TTS_BOX_V30 ? resolve(process.env.TTS_BOX_V30) : null;
const macos = { skip: box === null || process.platform !== "darwin" };
const detail = "macos-seatbelt (local sandbox: FS/net/no-fork enforced; no Linux cgroup v2 or seccomp-BPF)";

test("the box contract specifies macOS confinement and resource semantics", () => {
  const text = readFileSync(new URL("boxes.md", import.meta.url), "utf8");
  assert.ok(Number(/^Box contract version: (\d+)$/m.exec(text)?.[1]) >= 31);
  for (const term of [
    "sandbox macos-seatbelt", detail, "sandbox_init_with_parameters", "process-fork",
    "process-exec", "RLIMIT_CORE=0", "RLIMIT_NOFILE", "PR_SET_PDEATHSIG",
    "proc_pid_rusage", "RUSAGE_INFO_V2", "mDNSResponder", "--max-old-space-size",
    "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH",
    "KERN_PROCARGS2", "/System/Library/OpenSSL", "executable mappings",
  ]) assert.ok(text.includes(term), term);
  assert.match(text, /Raw `tts-box run` refuses [^\n]*`--min-landlock-abi` with status 2/);
  assert.match(text, /\*\*Box fast-sync\.\*\* On Linux and macOS/);
});

function invoke(args) {
  const out = spawnSync(box, args, { encoding: "utf8", timeout: 10_000 });
  assert.ifError(out.error);
  return out;
}

function diagnostic({ status, signal, stdout, stderr }) {
  return JSON.stringify({ status, signal, stdout, stderr });
}

test("macOS reports the Seatbelt sandbox without warnings", macos, () => {
  const status = invoke(["status"]);
  assert.equal(status.status, 0, status.stderr);
  assert.equal(status.stderr, "");
  assert.match(status.stdout, /^sandbox macos-seatbelt\n(read \/[^\n]+\n)+$/);

  const doctor = invoke(["doctor", "--json"]);
  assert.equal(doctor.status, 0, doctor.stdout + doctor.stderr);
  assert.equal(doctor.stderr, "");
  const report = JSON.parse(doctor.stdout);
  assert.deepEqual(Object.keys(report).sort(), ["checks", "ok", "platform"]);
  assert.equal(report.ok, true);
  assert.match(report.platform, /^macos\//);
  assert.deepEqual(report.checks.find(({ name }) => name === "sandbox"), {
    name: "sandbox", ok: true, detail,
  });
});

test("macOS confines filesystem access, environment, processes and sockets", macos, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "box-v30-macos-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const folder = join(dir, 'box-"quoted"');
  mkdirSync(folder);
  const secret = join(dir, "secret");
  writeFileSync(secret, "outside");
  const script = join(folder, "probe.cjs");
  writeFileSync(script, `
const assert = require("node:assert/strict");
const fs = require("node:fs");
const child = require("node:child_process");
const net = require("node:net");
const denied = { code: /^(EPERM|EACCES)$/ };
assert.equal(process.env.HOME, undefined);
assert.throws(() => fs.readFileSync(process.argv[2]), denied);
assert.throws(() => fs.writeFileSync(process.argv[2], "changed"), denied);
assert.throws(() => fs.writeFileSync("workspace", "changed"), denied);
assert.throws(() => child.execFileSync(process.execPath, ["--version"]), denied);
const server = net.createServer();
server.once("error", (err) => {
  assert.match(err.code, denied.code);
  console.log("confined");
});
server.listen(0, "127.0.0.1", () => {
  server.close();
  assert.fail("unexpected bind");
});
`);
  const run = (...flags) => invoke([
    "run", String(process.pid), folder, ...flags, "--", process.execPath, script, secret,
  ]);
  const result = run();
  assert.equal(result.status, 0, diagnostic(result));
  assert.equal(result.stderr, "");
  assert.equal(result.stdout, "confined\n");
  for (const flag of [
    "--memory=1073741824", "--tasks=16", "--cpu-weight=100",
    "--address-space=1073741824", "--min-landlock-abi=4",
  ]) {
    const refusal = run(flag);
    assert.equal(refusal.status, 2, diagnostic(refusal));
    assert.equal(refusal.stdout, "");
    assert.ok(refusal.stderr.includes(`${flag.split("=")[0]} is unavailable in macos-seatbelt`), diagnostic(refusal));
  }
  assert.equal(readFileSync(secret, "utf8"), "outside");
});
