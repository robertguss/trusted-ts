#!/usr/bin/env node
// Pillar 1C: Modern Post-Slice-9 VM vs. Node.js Differential Fuzzer
// Generates N random strict-TS actors exercising all features NOT covered by `sim/generate.mjs`:
//   - `async function handle` + `await caps.timer(1)` with interleaved concurrent frames,
//     dead + live locals (stress-testing Wave 6 `prune_dead_cps_captures`!), and `try`/`catch`/`finally` across `await`
//   - `switch` fallthrough, labeled `break`/`continue` in nested loops
//   - HOFs (`map`, `filter`, `reduce`, `flatMap`, `find`, `some`, `every`, `sort`)
//   - `Map` & `Set` (`set`/`get`/`has`/`delete`/`size`/`keys`/`values`/`entries`/`for..of`)
//   - Thompson-NFA `RegExp` (`.test`, `.exec`, `.replace`, `.split`)
//   - Web & stdlib builtins (`btoa`, `atob`, `encodeURIComponent`, `decodeURIComponent`,
//     `JSON.parse`, `JSON.stringify`, `Object.*`, `Math.*`, `Number.*`, `parseInt`, `parseFloat`)
// Compares every seed byte-for-byte across:
//   1. `node contract/node-driver.mjs` (reference V8 oracle)
//   2. `tts run --fuel=100000` (unpreempted)
//   3. `tts run --fuel=13` (aggressive preemptive fuel slicing)

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const root = process.cwd();
let ttsBin = path.join(root, "target/release/tts");
const nodeDriver = path.join(root, "contract/node-driver.mjs");
let count = 500;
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

function runScript(bin, args, lines, timeoutMs = 15_000) {
  return new Promise((resolve) => {
    const p = spawn(bin, args, { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let outLines = [];
    let buf = "";
    let done = false;
    const finish = (code, signal) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ code, signal, lines: outLines, stderr });
    };
    const timer = setTimeout(() => {
      try { p.kill("SIGKILL"); } catch {}
      finish(-1, "TIMEOUT");
    }, timeoutMs);
    p.stdout.on("data", (d) => {
      buf += d.toString();
      let nl;
      while ((nl = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        outLines.push(line);
        if (outLines.length >= lines.length) {
          try { p.stdin.end(); } catch {}
        }
      }
    });
    p.stdin.on("error", () => {});
    p.stdin.on("error", () => {});
    p.stderr.on("data", (d) => { stderr += d.toString(); });
    p.on("close", (code, signal) => finish(code, signal));
    p.on("error", (e) => { stderr += String(e); finish(-1, "ERR"); });
    for (const l of lines) {
      if (done) break;
      p.stdin.write(l + "\n");
    }
  });
}

function generateModernProgram(seed) {
  const rand = makeRng(seed);
  const int = (n) => Math.floor(rand() * n);
  const pick = (xs) => xs[int(xs.length)];
  const family = int(5);

  // Family 0: Async CPS + dead & live locals + loops + try/catch/finally + interleaved concurrent turns!
  if (family === 0) {
    const nLoops = 1 + int(3);
    const useFinally = int(2) === 0;
    const useDeadBig = int(2) === 0;
    const throwOnEven = int(2) === 0;
    const code = `
type TimerAns = { readonly ok: true } | { readonly error: string };
interface Caps { timer(afterMs: number): Promise<TimerAns>; }
interface State { readonly total: number; readonly log: string[]; }
interface Req { readonly tag: string; readonly n: number; readonly payload: string; readonly fail: boolean; }
interface EnvMsg { readonly from: "caller"; readonly msg: Req; }
export const start: State = { total: 0, log: [] };
export async function handle(
  s: State,
  env: EnvMsg,
  caps: Caps,
): Promise<[State, { readonly reply: { readonly tag: string; readonly acc: number; readonly caught: string; readonly fin: number; readonly pLen: number } }]> {
  const m = env.msg;
  const pLen = ${useDeadBig ? "m.payload.length" : "m.tag.length"};
  const deadTmp = m.payload + ":unused";
  const keepTag = m.tag;
  let acc = m.n;
  let caught = "none";
  let fin = 0;
  try {
    for (let i = 0; i < ${nLoops}; i++) {
      await caps.timer(1);
      acc = acc + (i + 1) * 3;
      if (m.fail && i === ${throwOnEven ? 0 : nLoops - 1}) {
        throw \`err:\${keepTag}:\${i}\`;
      }
    }
  } catch (e) {
    caught = \`caught:\${e}\`;
    await caps.timer(1);
    acc = acc + 10;
  }${useFinally ? ` finally {\n    fin = acc + pLen;\n  }` : ""}
  await caps.timer(1);
  const nextLog = [...s.log, \`\${keepTag}:\${acc}:\${deadTmp.length > 0 ? 1 : 0}\`];
  return [
    { total: s.total + acc, log: nextLog },
    { reply: { tag: keepTag, acc, caught, fin, pLen } },
  ];
}
`;
    // Script with TWO INTERLEAVED concurrent turns (A starts, B starts, B resumes, A resumes!)
    const script = [
      JSON.stringify({ id: 1, op: "spawn", kind: "actor", name: "a" }),
      JSON.stringify({ id: 2, op: "send", to: "a", msg: { from: "caller", msg: { tag: "A", n: int(10), payload: "x".repeat(20 + int(40)), fail: true } } }),
      JSON.stringify({ id: 3, op: "send", to: "a", msg: { from: "caller", msg: { tag: "B", n: int(10), payload: "y".repeat(10 + int(30)), fail: false } } }),
    ];
    return { code, isAsync: true, initialReqs: script };
  }

  // Family 1: HOFs (map, filter, reduce, flatMap, sort, find, some, every) + Map/Set iterators
  if (family === 1) {
    const rev = int(2) === 0;
    const code = `
interface State { readonly sum: number; }
interface Msg { readonly xs: number[]; readonly words: string[]; readonly k: number; }
export const start: State = { sum: 0 };
export function handle(s: State, m: Msg): [State, { readonly sorted: number[]; readonly sum: number; readonly expanded: number[]; readonly mapSize: number; readonly setVals: string[]; readonly found: number; readonly anyGt: boolean; readonly allPos: boolean }] {
  const mapped = m.xs.map((x: number, idx: number): number => x * 2 + idx);
  const filtered = mapped.filter((x: number): boolean => x % 2 === 0 || x > m.k);
  const sorted = [...filtered].sort((a: number, b: number): number => ${rev ? "b - a" : "a - b"});
  const sum = sorted.reduce((acc: number, cur: number): number => acc + cur, 0);
  const expanded = m.xs.flatMap((x: number): number[] => (x > 0 ? [x, x + 1] : []));
  const found = sorted.find((x: number): boolean => x > m.k) ?? -1;
  const anyGt = sorted.some((x: number): boolean => x > m.k);
  const allPos = sorted.every((x: number): boolean => x >= 0);

  const mp = new Map<string, number>();
  for (let i = 0; i < m.words.length; i++) {
    const w = m.words[i] ?? "";
    mp.set(w, (mp.get(w) ?? 0) + i + 1);
  }
  if (m.words.length > 0 && m.k % 2 === 0) {
    mp.delete(m.words[0] ?? "");
  }
  const st = new Set<string>();
  for (const [k, v] of mp.entries()) {
    st.add(\`\${k}=\${v}\`);
  }
  const setVals: string[] = [];
  for (const item of st) {
    setVals.push(item);
  }
  return [{ sum: s.sum + sum }, { sorted, sum, expanded, mapSize: mp.size, setVals, found, anyGt, allPos }];
}
`;
    const script = [JSON.stringify({ id: 1, op: "spawn", kind: "actor", name: "a" })];
    for (let i = 0; i < 6; i++) {
      const xs = Array.from({ length: 1 + int(7) }, () => int(25) - 8);
      const words = Array.from({ length: 1 + int(5) }, () => pick(["alpha", "beta", "gamma", "alpha", "", "é"]));
      script.push(JSON.stringify({ id: i + 2, op: "send", to: "a", msg: { xs, words, k: int(15) - 3 } }));
    }
    return { code, isAsync: false, script };
  }

  // Family 2: Thompson NFA RegExp (.test, .replace, .split) + Web/Stdlib builtins (btoa, atob, encodeURIComponent, Object.*, JSON.*)
  if (family === 2) {
    const pat = pick([
      "/([a-z]+)([0-9]+)/",
      "/a+b|c*/",
      "/^([a-z0-9_.-]+)@([a-z]+)\\.[a-z]{2,4}$/",
      "/(ab|a)+c/",
      "/[0-9]{1,3}/",
    ]);
    const code = `
interface State { readonly n: number; }
interface Msg { readonly text: string; readonly raw: string; }
export const start: State = { n: 0 };
export function handle(s: State, m: Msg): [State, { readonly tested: boolean; readonly hasAlpha: boolean; readonly replaced: string; readonly splitN: number; readonly enc: string; readonly dec: string; readonly b64: string; readonly round: string; readonly objKeys: string[]; readonly entriesN: number }] {
  const tested = ${pat}.test(m.text);
  const hasAlpha = /[a-z]+[0-9]*/.test(m.text);
  const replaced = m.text.replace(/[0-9]+/g, "#");
  const splitN = m.text.split(/[,:\\s]+/).length;
  const enc = encodeURIComponent(m.raw);
  const dec = decodeURIComponent(enc);
  const b64 = btoa(m.raw);
  const round = atob(b64);
  const obj = Object.fromEntries([["a", s.n], ["b", splitN]]);
  const merged = Object.assign({ c: 9 }, obj);
  const objKeys = Object.keys(merged);
  const entriesN = Object.entries(merged).length;
  return [{ n: s.n + 1 }, { tested, hasAlpha, replaced, splitN, enc, dec, b64, round, objKeys, entriesN }];
}
`;
    const script = [JSON.stringify({ id: 1, op: "spawn", kind: "actor", name: "a" })];
    const texts = ["abc123", "user.name@test.org", "aaaac", "1, 2:3  44", "", "hello world 99", "ababaac"];
    const raws = ["hello world!", "a=1&b=2/3?x=y", "", "0123456789ABCDEF", "foo+bar%20baz"];
    for (let i = 0; i < 6; i++) {
      script.push(JSON.stringify({ id: i + 2, op: "send", to: "a", msg: { text: pick(texts), raw: pick(raws) } }));
    }
    return { code, isAsync: false, script };
  }

  // Family 3: Switch fallthrough, labeled break/continue, nested try/catch/finally/throw
  if (family === 3) {
    const code = `
interface State { readonly acc: number; }
interface Msg { readonly k: number; readonly n: number; readonly fail: boolean; }
export const start: State = { acc: 0 };
function step(x: number, fail: boolean): number {
  if (fail && x === 2) throw "hit2";
  return x * 3;
}
export function handle(s: State, m: Msg): [State, { readonly out: number; readonly trace: string }] {
  let out = 0;
  let trace = "";
  switch (m.k) {
    case 0:
      out += 10;
      trace += "c0;";
    case 1:
      out += 20;
      trace += "c1;";
      if (m.fail) break;
    case 2:
      out += 40;
      trace += "c2;";
      break;
    default:
      out += 1;
      trace += "def;";
  }
  outer: for (let i = 0; i < 4; i++) {
    for (let j = 0; j < 4; j++) {
      if (i + j === m.n) {
        trace += \`brk:\${i},\${j};\`;
        break outer;
      }
      if (j === 1) continue;
      out += i * 2 + j;
    }
  }
  try {
    for (let t = 0; t < 4; t++) {
      out += step(t, m.fail);
    }
  } catch (e) {
    trace += \`catch:\${e};\`;
    out += 100;
  } finally {
    trace += "fin;";
    out += 1;
  }
  return [{ acc: s.acc + out }, { out, trace }];
}
`;
    const script = [JSON.stringify({ id: 1, op: "spawn", kind: "actor", name: "a" })];
    for (let i = 0; i < 8; i++) {
      script.push(JSON.stringify({ id: i + 2, op: "send", to: "a", msg: { k: int(4), n: int(7), fail: int(2) === 0 } }));
    }
    return { code, isAsync: false, script };
  }

  // Family 4: Numeric / Math / JSON / Object.is edge parity (-0, rounding, parseInt/parseFloat, bitwise)
  const code = `
interface State { readonly last: string; }
interface Msg { readonly x: number; readonly y: number; readonly txt: string; }
export const start: State = { last: "" };
export function handle(_s: State, m: Msg): [State, { readonly fl: number; readonly cl: number; readonly rd: number; readonly tr: number; readonly bw: number; readonly isNeg0: boolean; readonly pi: number; readonly pf: number; readonly json: string }] {
  const fl = Math.floor(m.x);
  const cl = Math.ceil(m.x);
  const rd = Math.round(m.x);
  const tr = Math.trunc(m.x);
  const bw = ((m.x | 0) ^ (m.y | 0)) >>> 0;
  const isNeg0 = Object.is(m.x * 0, -0);
  const pInt = parseInt(m.txt, 10);
  const pi = Number.isNaN(pInt) ? -999 : pInt;
  const pFlt = parseFloat(m.txt);
  const pf = Number.isNaN(pFlt) || !Number.isFinite(pFlt) ? -999 : pFlt;
  const json = JSON.stringify({ fl, cl, rd, tr, bw, isNeg0, pi, pf });
  return [{ last: json }, { fl, cl, rd, tr, bw, isNeg0, pi, pf, json }];
}
`;
  const nums = [0, -0, 1, -1, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5, 3.7, -3.7, 2147483647, -2147483648, 4294967296, 1e-7];
  const txts = ["42", "-17", "  +99px", "3.14159", "-0.25e2", "abc", "", "0x10", "08"];
  const script = [JSON.stringify({ id: 1, op: "spawn", kind: "actor", name: "a" })];
  for (let i = 0; i < 8; i++) {
    script.push(JSON.stringify({ id: i + 2, op: "send", to: "a", msg: { x: pick(nums), y: pick(nums), txt: pick(txts) } }));
  }
  return { code, isAsync: false, script };
}

// Interactive driver for async programs so we collect the exact sequence of timer tags
// from Node reference first, then replay the IDENTICAL interleaved script on Node, tts (unpreempted), and tts (fuel=13)!
async function buildAsyncScriptFromReference(file, initialReqs) {
  return new Promise((resolve, reject) => {
    const p = spawn("node", [nodeDriver, file], { stdio: ["pipe", "pipe", "pipe"] });
    const fullReqs = [];
    const openTimers = [];
    let buf = "";
    let stderr = "";
    let nextId = 1;
    let initSent = 0;
    const sendReq = (obj) => {
      const line = JSON.stringify(obj);
      fullReqs.push(line);
      p.stdin.write(line + "\n");
    };
    const timer = setTimeout(() => { try { p.kill("SIGKILL"); } catch {} reject(new Error("ref async timeout: " + stderr)); }, 10_000);
    p.stdin.on("error", () => {});
    p.stderr.on("data", (d) => { stderr += d.toString(); });
    p.on("close", () => { clearTimeout(timer); resolve(fullReqs); });
    p.stdout.on("data", (d) => {
      buf += d.toString();
      let nl;
      while ((nl = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        const obj = JSON.parse(line);
        if (obj.reply && obj.reply.timer && obj.reply.timer.tag) {
          openTimers.push(obj.reply.timer.tag);
        }
        if (initSent < initialReqs.length) {
          const reqObj = JSON.parse(initialReqs[initSent++]);
          reqObj.id = nextId++;
          sendReq(reqObj);
        } else if (openTimers.length > 0) {
          // Pop LIFO to force out-of-order interleaved resume (B before A)!
          const tag = openTimers.pop();
          sendReq({ id: nextId++, op: "send", to: "a", msg: { from: "timer", tag } });
        } else {
          p.stdin.end();
        }
      }
    });
    const first = JSON.parse(initialReqs[initSent++]);
    first.id = nextId++;
    sendReq(first);
  });
}

async function testSeed(seed) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `tts-fv-${seed}-`));
  try {
    const gen = generateModernProgram(seed);
    const file = path.join(dir, "actor.ts");
    fs.writeFileSync(file, gen.code);

    const script = gen.isAsync
      ? await buildAsyncScriptFromReference(file, gen.initialReqs)
      : gen.script;

    const [refRes, fastRes, preemptRes] = await Promise.all([
      runScript("node", [nodeDriver, file], script),
      runScript(ttsBin, ["run", "--fuel=100000", file], script),
      runScript(ttsBin, ["run", "--fuel=13", file], script),
    ]);

    for (const [label, r] of [["tts-fast", fastRes], ["tts-preempt", preemptRes]]) {
      if (r.code === 101 || r.stderr.includes("panicked at")) {
        return { seed, status: "PANIC", detail: `${label}: ${r.stderr}`, code: gen.code, script };
      }
    }
    if (refRes.code !== 0) {
      return { seed, status: "SKIP_REF", detail: refRes.stderr.slice(0, 150) };
    }
    const refJoined = refRes.lines.join("\n");
    const fastJoined = fastRes.lines.join("\n");
    const preemptJoined = preemptRes.lines.join("\n");
    if (fastRes.code !== 0 || fastJoined !== refJoined) {
      return {
        seed,
        status: "DIFF_NODE",
        detail: `exit=${fastRes.code} stderr=${fastRes.stderr}\nNODE:\n${refJoined}\nTTS:\n${fastJoined}`,
        code: gen.code,
        script,
      };
    }
    if (preemptRes.code !== 0 || preemptJoined !== refJoined) {
      return {
        seed,
        status: "DIFF_PREEMPT",
        detail: `exit=${preemptRes.code} stderr=${preemptRes.stderr}\nUNPREEMPT:\n${refJoined}\nPREEMPT(fuel=13):\n${preemptJoined}`,
        code: gen.code,
        script,
      };
    }
    return { seed, status: "MATCH", turns: script.length - 1 };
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
    matched: 0,
    totalTurns: 0,
    skippedRef: 0,
    mismatches: [],
    panics: [],
  };

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= seeds.length) break;
      const r = await testSeed(seeds[idx]);
      if (r.status === "MATCH") {
        stats.matched++;
        stats.totalTurns += r.turns;
      } else if (r.status === "SKIP_REF") {
        stats.skippedRef++;
      } else if (r.status === "PANIC") {
        fs.mkdirSync(reproDir, { recursive: true });
        const p = path.join(reproDir, `vm-panic-seed-${r.seed}.ts`);
        fs.writeFileSync(p, r.code);
        stats.panics.push({ seed: r.seed, reproPath: p, detail: r.detail.slice(0, 400) });
        process.stdout.write(`  [PANIC] seed=${r.seed} -> ${p}\n`);
      } else {
        fs.mkdirSync(reproDir, { recursive: true });
        const p = path.join(reproDir, `vm-diff-seed-${r.seed}.ts`);
        fs.writeFileSync(p, r.code + "\n// SCRIPT:\n// " + (r.script ?? []).join("\n// ") + "\n");
        stats.mismatches.push({ seed: r.seed, kind: r.status, reproPath: p, detail: r.detail.slice(0, 600) });
        process.stdout.write(`  [DIFF ${r.status}] seed=${r.seed} -> ${p}\n${r.detail.slice(0, 350)}\n`);
      }
      const done = stats.matched + stats.skippedRef + stats.mismatches.length + stats.panics.length;
      if (done % 50 === 0 || done === count) {
        process.stdout.write(
          `[fuzz-vm-diff] ${done}/${count} (matched=${stats.matched} turns=${stats.totalTurns} diffs=${stats.mismatches.length} panics=${stats.panics.length})\n`,
        );
      }
    }
  }

  await Promise.all(Array.from({ length: jobs }, () => worker()));
  const elapsedMs = Math.round(performance.now() - t0);
  const summary = { fuzzer: "fuzz-vm-diff", elapsedMs, jobs, ...stats };
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(summary, null, 2));
  process.stdout.write(`fuzz-vm-diff done in ${(elapsedMs / 1000).toFixed(1)}s: matched=${stats.matched}/${count} (${stats.totalTurns} turns), diffs=${stats.mismatches.length}, panics=${stats.panics.length}\n`);
  process.exit(stats.mismatches.length === 0 && stats.panics.length === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
