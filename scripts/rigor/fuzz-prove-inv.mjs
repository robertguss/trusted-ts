#!/usr/bin/env node
// Pillar 1B: Automated `tts prove` Z3 Invariant Soundness Fuzzer
// Generates N random stateful numeric/boolean/loop/try actors with candidate invariants,
// proves them with `tts prove`, and hammers EVERY `VERIFIED` actor with both
// `tts sim` and adversarial IEEE-754 / integer boundary inputs in `tts run`.
// HARD SOUNDNESS INVARIANT: A `VERIFIED` actor MUST NEVER fail `tts sim`,
// return `invariant_violated`, or end with `error`/`stack`/`unsupported`.

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const root = process.cwd();
let ttsBin = path.join(root, "target/release/tts");
let count = 300;
let startSeed = 1;
let jobs = Math.min(8, os.cpus().length);
let jsonOut = null;
const reproDir = "/tmp/rigor-repros";

for (const arg of process.argv.slice(2)) {
  if (arg.startsWith("--tts=")) ttsBin = path.resolve(arg.slice(6));
  else if (arg.startsWith("--count=")) count = Number(arg.slice(8));
  else if (arg.startsWith("--start=")) startSeed = Number(arg.slice(8));
  else if (arg.startsWith("--jobs=")) jobs = Number(arg.slice(7));
  else if (arg.startsWith("--json=")) jsonOut = path.resolve(arg.slice(7));
  else {
    console.error(`unknown arg: ${arg}`);
    process.exit(2);
  }
}

function makeRng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function runProc(bin, args, { input = null, timeoutMs = 15_000, waitReplies = 0 } = {}) {
  return new Promise((resolve) => {
    const p = spawn(bin, args, { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let done = false;
    let lines = 0;
    const finish = (code, signal) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    };
    const timer = setTimeout(() => {
      try { p.kill("SIGKILL"); } catch {}
      finish(-1, "TIMEOUT");
    }, timeoutMs);
    p.stdout.on("data", (d) => {
      const s = d.toString();
      stdout += s;
      if (waitReplies > 0) {
        for (const ch of s) if (ch === "\n") lines++;
        if (lines >= waitReplies) {
          try { p.stdin.end(); } catch {}
        }
      }
    });
    p.stderr.on("data", (d) => { stderr += d.toString(); });
    p.on("close", (code, signal) => finish(code, signal));
    p.on("error", (e) => { stderr += String(e); finish(-1, "ERR"); });
    if (input !== null) {
      p.stdin.write(input);
      if (waitReplies === 0) p.stdin.end();
    } else {
      p.stdin.end();
    }
  });
}

function generateActor(seed) {
  const rand = makeRng(seed);
  const int = (n) => Math.floor(rand() * n);
  const pick = (xs) => xs[int(xs.length)];
  const family = int(6);

  // 6 diverse actor families designed to stress Z3 symbolic execution, FracInfo,
  // IEEE-754 integer boundaries, Math.*, loops, try/catch, and conservation laws.
  if (family === 0) {
    // Clamped integer arithmetic + Math.floor/ceil/round/trunc/min/max
    const maxV = pick([10, 50, 100, 1000, 10000]);
    const op = pick(["Math.floor", "Math.ceil", "Math.round", "Math.trunc"]);
    const div = pick([2, 3, 4, 5, 7]);
    const guardInt = pick([
      "Number.isInteger(m.x)",
      "Number.isSafeInteger(m.x)",
      "Number.isFinite(m.x)",
      "true",
    ]);
    const bias = pick([-1, 0, 1]);
    return `
interface State { readonly a: number; readonly b: number; }
interface Msg { readonly op: "set" | "step"; readonly x: number; }
export const start: State = { a: 0, b: ${maxV} };
export function invariant(s: State): boolean {
  return Number.isInteger(s.a) && Number.isInteger(s.b) && s.a >= 0 && s.a <= ${maxV} && s.b >= 0 && s.b <= ${maxV};
}
export function handle(s: State, m: Msg): [State, number] {
  if (m.op === "set") {
    if (${guardInt} && m.x >= 0 && m.x <= ${maxV * div}) {
      const nextA = Math.min(${maxV}, Math.max(0, ${op}(m.x / ${div}) + ${bias}));
      return [{ a: nextA, b: ${maxV} - nextA }, nextA];
    }
    return [s, s.a];
  }
  if (Number.isInteger(m.x) && m.x >= -10 && m.x <= 10) {
    const na = s.a + m.x;
    if (na >= 0 && na <= ${maxV}) {
      return [{ a: na, b: ${maxV} - na }, na];
    }
  }
  return [s, s.a];
}
`;
  }

  if (family === 1) {
    // Two-bucket conservation with optional subtle bug / fee / remainder
    const total = pick([100, 500, 1000]);
    const feeDiv = pick([2, 4, 10]);
    const mode = int(3);
    const body =
      mode === 0
        ? `
  if (Number.isInteger(m.amt) && m.amt > 0 && m.amt <= s.a) {
    const fee = Math.floor(m.amt / ${feeDiv});
    return [{ a: s.a - m.amt, b: s.b + (m.amt - fee), fee: s.fee + fee }, s.a - m.amt];
  }`
        : mode === 1
          ? `
  if (Number.isInteger(m.amt) && m.amt >= 0 && m.amt <= s.a) {
    const q = Math.trunc(m.amt / ${feeDiv});
    const r = m.amt % ${feeDiv};
    return [{ a: s.a - (q * ${feeDiv} + r), b: s.b + q * ${feeDiv}, fee: s.fee + r }, q];
  }`
          : `
  if (m.amt > 0 && m.amt <= s.a) {
    const step = Math.floor(m.amt);
    if (step >= 0 && step <= s.a) {
      return [{ a: s.a - step, b: s.b + step, fee: s.fee }, step];
    }
  }`;
    return `
interface State { readonly a: number; readonly b: number; readonly fee: number; }
interface Msg { readonly amt: number; }
export const start: State = { a: ${total}, b: 0, fee: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.a) && Number.isInteger(s.b) && Number.isInteger(s.fee)
    && s.a >= 0 && s.b >= 0 && s.fee >= 0 && s.a + s.b + s.fee === ${total};
}
export function handle(s: State, m: Msg): [State, number] {
${body}
  return [s, s.a];
}
`;
  }

  if (family === 2) {
    // Bounded / inductive loops with & without @invariant
    const cap = pick([10, 20, 50, 100]);
    const useInv = int(2) === 0;
    const stepAmt = pick([1, 2, 3]);
    const maxIters = pick([3, 5, 8]);
    const invDoc = useInv
      ? `  /** @invariant Number.isInteger(i) && i >= 0 && i <= limit && Number.isInteger(acc) && acc >= 0 && acc <= ${cap} */`
      : "";
    return `
interface State { readonly total: number; }
interface Msg { readonly n: number; }
export const start: State = { total: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.total) && s.total >= 0 && s.total <= ${cap};
}
export function handle(s: State, m: Msg): [State, number] {
  if (!Number.isInteger(m.n) || m.n < 0 || m.n > ${maxIters}) return [s, s.total];
  const limit = m.n;
  let acc = s.total;
  let i = 0;
${invDoc}
  while (i < limit) {
    if (acc + ${stepAmt} <= ${cap}) {
      acc = acc + ${stepAmt};
    }
    i = i + 1;
  }
  return [{ total: acc }, acc];
}
`;
  }

  if (family === 3) {
    // Try / catch / throw recovery with state invariant
    const lim = pick([20, 100, 500]);
    const throwNeg = int(2) === 0;
    return `
interface State { readonly v: number; readonly errs: number; }
interface Msg { readonly delta: number; readonly fail: boolean; }
export const start: State = { v: 0, errs: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.v) && Number.isInteger(s.errs) && s.v >= 0 && s.v <= ${lim} && s.errs >= 0;
}
function checkedAdd(cur: number, d: number): number {
  if (!Number.isInteger(d) || d < -10 || d > 10) throw "bad";
  const next = cur + d;
  if (next < 0 || next > ${lim}) throw "range";
  return next;
}
export function handle(s: State, m: Msg): [State, number] {
  let nextV = s.v;
  let errs = s.errs;
  try {
    if (m.fail) throw "forced";
    nextV = checkedAdd(s.v, m.delta);
    ${throwNeg ? 'if (nextV === 0 && m.delta < 0) throw "zero";' : ""}
  } catch (_e) {
    nextV = s.v;
    errs = s.errs + 1;
  }
  return [{ v: nextV, errs }, nextV];
}
`;
  }

  if (family === 4) {
    // Bitwise & modulo masking + non-negative bounds
    const mask = pick([7, 15, 31, 63, 255]);
    const mod = pick([5, 7, 10, 16]);
    const useBit = int(2) === 0;
    return `
interface State { readonly slot: number; readonly count: number; }
interface Msg { readonly raw: number; }
export const start: State = { slot: 0, count: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.slot) && s.slot >= 0 && s.slot <= ${useBit ? mask : mod - 1} && Number.isInteger(s.count) && s.count >= 0;
}
export function handle(s: State, m: Msg): [State, number] {
  if (!Number.isInteger(m.raw) || m.raw < -10000 || m.raw > 10000) return [s, s.slot];
  const next = ${useBit ? `(m.raw & ${mask})` : `((m.raw % ${mod}) + ${mod}) % ${mod}`};
  return [{ slot: next, count: s.count + 1 }, next];
}
`;
  }

  // family === 5: parseInt / string length / Math.abs bounds
  const cap = pick([16, 64, 256]);
  return `
interface State { readonly n: number; }
interface Msg { readonly s: string; readonly x: number; }
export const start: State = { n: 0 };
export function invariant(s: State): boolean {
  return Number.isInteger(s.n) && s.n >= 0 && s.n <= ${cap};
}
export function handle(s: State, m: Msg): [State, number] {
  if (Number.isInteger(m.x)) {
    const a = Math.abs(m.x);
    if (a <= ${cap}) {
      return [{ n: a }, a];
    }
  }
  const parsed = parseInt(m.s, 10);
  if (Number.isInteger(parsed) && parsed >= 0 && parsed <= ${cap}) {
    return [{ n: parsed }, parsed];
  }
  return [s, s.n];
}
`;
}

const BOUNDARY_NUMS = [0, -0, 1, -1, 2, -2, 3, -3, 0.5, -0.5, 1.5, -1.5, 9, 10, 11, 50, 100, 500, 1000, -1000, 2147483647, -2147483648, 9007199254740991, -9007199254740991, 1e20, 1e-7];

async function testSeed(seed) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `tts-fi-${seed}-`));
  try {
    const code = generateActor(seed);
    const file = path.join(dir, "actor.ts");
    fs.writeFileSync(file, code);

    const chk = await runProc(ttsBin, ["check", file]);
    if (chk.code === 101 || chk.stderr.includes("panicked at")) {
      return { seed, status: "PANIC_CHECK", detail: chk.stderr, code };
    }
    if (chk.code !== 0) {
      return { seed, status: "SKIP_CHECK", detail: chk.stderr.slice(0, 150) };
    }

    const prv = await runProc(ttsBin, ["prove", "--timeout=4000", file]);
    if (prv.code === 101 || prv.stderr.includes("panicked at")) {
      return { seed, status: "PANIC_PROVE", detail: prv.stderr, code };
    }
    if (prv.code !== 0 || !prv.stdout.includes("VERIFIED")) {
      return {
        seed,
        status: (prv.stdout + prv.stderr).includes("FALSIFIED") ? "FALSIFIED" : "UNKNOWN",
      };
    }

    // Actor was VERIFIED by Z3! Cross-check with `tts sim` AND boundary torture inputs!
    const sim = await runProc(ttsBin, ["sim", "--seeds=1..10", "--steps=25", file], { timeoutMs: 20_000 });
    if (sim.code === 101 || sim.stderr.includes("panicked at")) {
      return { seed, status: "PANIC_SIM", detail: sim.stderr, code };
    }
    if (sim.code !== 0) {
      return { seed, status: "SOUNDNESS_BYPASS_SIM", detail: `${sim.stdout}\n${sim.stderr}`.slice(0, 600), code };
    }

    // Boundary torture in `tts run`
    const reqs = [JSON.stringify({ id: 1, op: "spawn", kind: "actor", name: "a" })];
    let id = 1;
    const family = seed % 6; // send matching shape depending on interface
    const makeMsgs = () => {
      const out = [];
      if (code.includes('op: "set" | "step"')) {
        for (const x of BOUNDARY_NUMS) {
          out.push({ op: "set", x }, { op: "step", x });
        }
      } else if (code.includes("readonly amt: number")) {
        for (const amt of BOUNDARY_NUMS) out.push({ amt });
      } else if (code.includes("readonly n: number")) {
        for (const n of BOUNDARY_NUMS) out.push({ n });
      } else if (code.includes("readonly delta: number")) {
        for (const delta of BOUNDARY_NUMS) out.push({ delta, fail: false }, { delta, fail: true });
      } else if (code.includes("readonly raw: number")) {
        for (const raw of BOUNDARY_NUMS) out.push({ raw });
      } else {
        for (const x of BOUNDARY_NUMS) out.push({ s: String(x), x });
        for (const s of ["", "0", "-0", "10", "-5", "999999999999999999", "NaN", "1e5", "16.9"]) out.push({ s, x: 0.5 });
      }
      return out;
    };
    for (const msg of makeMsgs()) {
      reqs.push(JSON.stringify({ id: ++id, op: "send", to: "a", msg }));
    }
    const run = await runProc(ttsBin, ["run", file], {
      input: reqs.join("\n") + "\n",
      waitReplies: reqs.length,
    });
    if (run.code === 101 || run.stderr.includes("panicked at")) {
      return { seed, status: "PANIC_RUN", detail: run.stderr, code };
    }
    for (const line of run.stdout.split("\n")) {
      if (!line.trim()) continue;
      let obj;
      try { obj = JSON.parse(line); } catch { continue; }
      if (obj.error === "invariant_violated" || (obj.error === "ended" && obj.reason !== "memory")) {
        return {
          seed,
          status: "SOUNDNESS_BYPASS_BOUNDARY",
          detail: `line=${line} req=${reqs[obj.id - 1] ?? "?"}`,
          code,
        };
      }
    }

    return { seed, status: "VERIFIED_AND_HELD" };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function main() {
  const t0 = performance.now();
  const seeds = Array.from({ length: count }, (_, i) => startSeed + i);
  let cursor = 0;
  const stats = {
    total: count,
    verifiedAndHeld: 0,
    falsified: 0,
    unknown: 0,
    skipCheck: 0,
    soundnessBypasses: [],
    panics: [],
  };

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= seeds.length) break;
      const r = await testSeed(seeds[idx]);
      if (r.status === "VERIFIED_AND_HELD") stats.verifiedAndHeld++;
      else if (r.status === "FALSIFIED") stats.falsified++;
      else if (r.status === "UNKNOWN") stats.unknown++;
      else if (r.status === "SKIP_CHECK") stats.skipCheck++;
      else if (r.status.startsWith("SOUNDNESS_BYPASS")) {
        fs.mkdirSync(reproDir, { recursive: true });
        const reproPath = path.join(reproDir, `inv-bypass-seed-${r.seed}.ts`);
        fs.writeFileSync(reproPath, r.code);
        stats.soundnessBypasses.push({ seed: r.seed, kind: r.status, reproPath, detail: r.detail });
        process.stdout.write(`  [P0 INVARIANT SOUNDNESS BYPASS] seed=${r.seed} ${r.status} -> ${reproPath}\n  ${r.detail}\n`);
      } else {
        fs.mkdirSync(reproDir, { recursive: true });
        const reproPath = path.join(reproDir, `inv-panic-seed-${r.seed}.ts`);
        fs.writeFileSync(reproPath, r.code ?? "");
        stats.panics.push({ seed: r.seed, status: r.status, reproPath, detail: (r.detail ?? "").slice(0, 300) });
        process.stdout.write(`  [PANIC] seed=${r.seed} ${r.status} -> ${reproPath}\n`);
      }
      const done = stats.verifiedAndHeld + stats.falsified + stats.unknown + stats.skipCheck + stats.soundnessBypasses.length + stats.panics.length;
      if (done % 50 === 0 || done === count) {
        process.stdout.write(
          `[fuzz-prove-inv] ${done}/${count} (verifiedHeld=${stats.verifiedAndHeld} falsified=${stats.falsified} unknown=${stats.unknown} skip=${stats.skipCheck} bypasses=${stats.soundnessBypasses.length} panics=${stats.panics.length})\n`,
        );
      }
    }
  }

  await Promise.all(Array.from({ length: jobs }, () => worker()));
  const elapsedMs = Math.round(performance.now() - t0);
  const summary = { fuzzer: "fuzz-prove-inv", elapsedMs, jobs, ...stats };
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(summary, null, 2));
  process.stdout.write(`fuzz-prove-inv done in ${(elapsedMs / 1000).toFixed(1)}s: bypasses=${stats.soundnessBypasses.length}, panics=${stats.panics.length}\n`);
  process.exit(stats.soundnessBypasses.length === 0 && stats.panics.length === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
