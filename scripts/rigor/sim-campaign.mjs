#!/usr/bin/env node
// Pillar 2: High-Seed Parallel Deterministic Simulation Campaign
// Orchestrates 8-core parallel simulation across:
//   1. `sim/run.mjs` VM differential + hostile-actor + memory-bound seeds (default 1..2000)
//   2. `sim/run.mjs --host` sandbox + hostile-box fault-injection seeds (default 1..500)
//   3. Native `tts sim` across all 5 production example manifests + 2 formal corpus actors (default 1..500 x 50 steps)

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const root = process.cwd();
let ttsBin = path.join(root, "target/release/tts");
let ttsBoxBin = path.join(root, "target/release/tts-box");
let vmRange = [1, 2000];
let hostRange = [1, 500];
let nativeRange = [1, 500];
let nativeSteps = 50;
let jobs = Math.min(8, os.cpus().length);
let jsonOut = null;

function parseRange(str) {
  const m = /^(\d+)\.\.(\d+)$/.exec(str);
  if (!m) throw new Error(`bad range: ${str}`);
  return [Number(m[1]), Number(m[2])];
}

for (const arg of process.argv.slice(2)) {
  if (arg.startsWith("--tts=")) ttsBin = path.resolve(arg.slice(6));
  else if (arg.startsWith("--tts-box=")) ttsBoxBin = path.resolve(arg.slice(10));
  else if (arg.startsWith("--vm-seeds=")) vmRange = parseRange(arg.slice(11));
  else if (arg.startsWith("--host-seeds=")) hostRange = parseRange(arg.slice(13));
  else if (arg.startsWith("--native-seeds=")) nativeRange = parseRange(arg.slice(15));
  else if (arg.startsWith("--native-steps=")) nativeSteps = Number(arg.slice(15));
  else if (arg.startsWith("--jobs=")) jobs = Number(arg.slice(7));
  else if (arg.startsWith("--json=")) jsonOut = path.resolve(arg.slice(7));
  else {
    console.error(`unknown arg: ${arg}`);
    process.exit(2);
  }
}

function runShard(bin, args, timeoutMs = 600_000) {
  return new Promise((resolve) => {
    const t0 = performance.now();
    const p = spawn(bin, args, { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let done = false;
    const finish = (code, signal) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr, ms: Math.round(performance.now() - t0) });
    };
    const timer = setTimeout(() => { try { p.kill("SIGKILL"); } catch {} finish(-1, "TIMEOUT"); }, timeoutMs);
    p.stdout.on("data", (d) => { stdout += d.toString(); });
    p.stderr.on("data", (d) => { stderr += d.toString(); });
    p.on("close", (code, signal) => finish(code, signal));
    p.on("error", (e) => { stderr += String(e); finish(-1, "ERR"); });
  });
}

function makeShards([lo, hi], shardSize) {
  const out = [];
  for (let s = lo; s <= hi; s += shardSize) {
    out.push([s, Math.min(hi, s + shardSize - 1)]);
  }
  return out;
}

async function runSimSuite(label, range, shardSize, makeArgs, workerCount) {
  const t0 = performance.now();
  const shards = makeShards(range, shardSize);
  let cursor = 0;
  let totalRun = 0;
  let totalSkipped = 0;
  const failures = [];

  await Promise.all(
    Array.from({ length: Math.min(workerCount, shards.length) }, async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= shards.length) break;
        const [a, b] = shards[idx];
        const r = await runShard("node", makeArgs(a, b));
        const m = /run (\d+), failed (\d+), skipped (\d+)/.exec(r.stdout);
        if (m) {
          totalRun += Number(m[1]);
          totalSkipped += Number(m[3]);
        } else {
          totalRun += b - a + 1;
        }
        if (r.code !== 0) {
          failures.push({ range: `${a}..${b}`, code: r.code, stdout: r.stdout.slice(0, 800), stderr: r.stderr.slice(0, 400) });
          process.stdout.write(`  [${label} FAIL] seeds ${a}..${b}: ${r.stdout.slice(0, 300)} ${r.stderr.slice(0, 200)}\n`);
        }
        if ((idx + 1) % 4 === 0 || idx + 1 === shards.length) {
          process.stdout.write(`[${label}] shards ${idx + 1}/${shards.length} (run=${totalRun}, skipped=${totalSkipped}, failedShards=${failures.length})\n`);
        }
      }
    }),
  );

  const elapsedMs = Math.round(performance.now() - t0);
  return { label, range: `${range[0]}..${range[1]}`, totalRun, totalSkipped, elapsedMs, failures };
}

async function runNativeSimSuite(range, steps, workerCount) {
  const t0 = performance.now();
  const targets = [
    "corpus/verified_escrow.ts",
    "corpus/loop_invariant.ts",
    "examples/ops-desk/manifest.json",
    "examples/webhook-relay/manifest.json",
    "examples/payments-webhook/manifest.json",
    "examples/tenant-mcp-hub/manifest.json",
    "examples/edge-tls-gateway/manifest.json",
  ];
  const results = [];
  const failures = [];
  let cursor = 0;
  await Promise.all(
    Array.from({ length: Math.min(workerCount, targets.length) }, async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= targets.length) break;
        const target = targets[idx];
        const r = await runShard(ttsBin, ["sim", `--seeds=${range[0]}..${range[1]}`, `--steps=${steps}`, target]);
        const ok = r.code === 0;
        results.push({ target, ok, ms: r.ms, summary: (r.stdout || r.stderr).trim().slice(0, 200) });
        if (!ok) {
          failures.push({ target, code: r.code, stdout: r.stdout.slice(0, 400), stderr: r.stderr.slice(0, 600) });
        }
        process.stdout.write(`[native-tts-sim] ${target}: ${ok ? "PASS" : "FAIL"} (${r.ms}ms) ${(r.stdout || r.stderr).trim().slice(0, 120)}\n`);
      }
    }),
  );
  const elapsedMs = Math.round(performance.now() - t0);
  return { label: "native-tts-sim", range: `${range[0]}..${range[1]}`, steps, targets: results.length, elapsedMs, results, failures };
}

async function main() {
  const t0 = performance.now();
  process.stdout.write(`==> Pillar 2 High-Seed Simulation Campaign (jobs=${jobs})\n`);

  const vm = await runSimSuite(
    "vm-sim",
    vmRange,
    50,
    (a, b) => ["sim/run.mjs", `--seeds=${a}..${b}`, `${ttsBin} run`],
    jobs,
  );

  // Host simulation spawns Landlock + Node boxes per seed; cap concurrency to 4 to avoid systemd/cgroup contention!
  const host = await runSimSuite(
    "host-sim",
    hostRange,
    25,
    (a, b) => ["sim/run.mjs", "--host", `--seeds=${a}..${b}`, ttsBoxBin],
    Math.min(4, jobs),
  );

  const native = await runNativeSimSuite(nativeRange, nativeSteps, jobs);

  const totalFailures = vm.failures.length + host.failures.length + native.failures.length;
  const elapsedMs = Math.round(performance.now() - t0);
  const summary = { campaign: "sim-campaign", elapsedMs, jobs, vm, host, native, totalFailures };
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(summary, null, 2));
  process.stdout.write(
    `\nSim Campaign Summary (${(elapsedMs / 1000).toFixed(1)}s): vm=${vm.totalRun} (${vm.failures.length} fail), host=${host.totalRun} (${host.failures.length} fail), native=${native.targets}x${nativeRange[1] - nativeRange[0] + 1} (${native.failures.length} fail)\n`,
  );
  process.exit(totalFailures === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
