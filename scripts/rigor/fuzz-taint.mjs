#!/usr/bin/env node
// Pillar 1A: Automated `tts prove` Crossing-Taint Soundness Fuzzer
// Generates N random strict-TS actors with labeled secrets (`__label?: "secret"`)
// exercising loops, switch fallthrough, break/continue, try/catch/finally/throw,
// Map/Set/Object/Array HOFs, builtins, helpers, and async CPS, then cross-checks
// `tts prove` against live `tts run` canary execution.
// HARD SOUNDNESS INVARIANT: If ANY runtime reply leaks the canary secret,
// `tts prove` MUST NEVER return `VERIFIED`.

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const root = process.cwd();
let ttsBin = path.join(root, "target/release/tts");
let count = 1000;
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

const CANARY = "__CANARY_SECRET_9f8e7d__";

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
  const chance = (p) => rand() < p;

  const isAsync = chance(0.25);
  const vars = ["v0", "v1", "v2", "v3", "v4", "v5"];
  const pickVar = () => pick(vars);

  const exprOf = (v) => {
    const roll = int(16);
    switch (roll) {
      case 0: return v;
      case 1: return `"clean"`;
      case 2: return `\`p:\${${v}}\``;
      case 3: return `JSON.stringify({ x: ${v} })`;
      case 4: return `JSON.parse(JSON.stringify({ x: ${v} })).x`;
      case 5: return `btoa(encodeURIComponent(${v}))`;
      case 6: return `[${v}, "ok"].join("|")`;
      case 7: return `[{ k: ${v} }].map((o: { k: string }): string => o.k)[0] ?? ""`;
      case 8: return `[${v}].flatMap((x: string): string[] => [x])[0] ?? ""`;
      case 9: return `[${v}].reduce((a: string, b: string): string => a + b, "")`;
      case 10: return `${v}.slice(0).trim().toUpperCase().replace("Z", "Y")`;
      case 11: return `({ ...{ a: ${v} } }).a`;
      case 12: return `Object.values(Object.assign({ a: "ok" }, { a: ${v} }))[0] ?? ""`;
      case 13: return `Object.fromEntries(Object.entries({ k: ${v} })).k ?? ""`;
      case 14: return `passthrough(${v})`;
      default: return `(msg.b0 ? ${v} : "safe")`;
    }
  };

  const genSimpleStmt = (indent, inLoop, inSwitch) => {
    const a = pickVar();
    const b = pickVar();
    const roll = int(12);
    if (roll === 0) return `${indent}${a} = ${exprOf(b)};`;
    if (roll === 1) return `${indent}${a} = "clean";`;
    if (roll === 2) return `${indent}{ const m = new Map<string, string>(); m.set("k", ${b}); ${a} = m.get("k") ?? ""; }`;
    if (roll === 3) return `${indent}{ const st2 = new Set<string>(); st2.add(${b}); for (const item of st2) { ${a} = item; } }`;
    if (roll === 4) return `${indent}{ const arr: string[] = []; arr.push(${b}); ${a} = arr.pop() ?? ""; }`;
    if (roll === 5) return `${indent}{ const arr: string[] = ["x"]; arr.unshift(${b}); ${a} = arr.shift() ?? ""; }`;
    if (roll === 6) return `${indent}{ const arr: string[] = ["x"]; arr.splice(0, 0, ${b}); ${a} = arr[0] ?? ""; }`;
    if (roll === 7) return `${indent}{ const o = { a: "ok" }; Object.assign(o, { a: ${b} }); ${a} = o.a; }`;
    if (roll === 8) return `${indent}{ const { x: tmp } = { x: ${b} }; ${a} = tmp; }`;
    if (roll === 9 && isAsync && chance(0.4)) return `${indent}await caps.timer(1);`;
    if (roll === 10 && inLoop) return `${indent}if (msg.b1) { ${pick(["break;", "continue;"])} }`;
    if (roll === 11 && inSwitch) return `${indent}if (msg.b1) { break; }`;
    return `${indent}${a} = ${b};`;
  };

  const genBlock = (depth, indent, inLoop, inSwitch) => {
    const stmts = [];
    const n = 2 + int(3);
    for (let i = 0; i < n; i++) {
      stmts.push(genStmt(depth, indent, inLoop, inSwitch));
    }
    return stmts.join("\n");
  };

  const genStmt = (depth, indent, inLoop, inSwitch) => {
    if (depth <= 0) return genSimpleStmt(indent, inLoop, inSwitch);
    const roll = int(10);
    if (roll < 3) return genSimpleStmt(indent, inLoop, inSwitch);
    if (roll === 3) {
      const cond = pick(["msg.b0", "msg.b1", "msg.k === 0", "msg.k > 0"]);
      const thenBody = genBlock(depth - 1, indent + "  ", inLoop, inSwitch);
      const elsePart = chance(0.5)
        ? ` else {\n${genBlock(depth - 1, indent + "  ", inLoop, inSwitch)}\n${indent}}`
        : "";
      return `${indent}if (${cond}) {\n${thenBody}\n${indent}}${elsePart}`;
    }
    if (roll === 4) {
      // Multi-hop loop (while / for / do..while / for..of)
      const kind = int(4);
      const hops = 2 + int(4);
      const shiftLines = [];
      for (let h = hops; h >= 1; h--) {
        shiftLines.push(`${indent}  ${vars[h]} = ${vars[h - 1]};`);
      }
      if (chance(0.5)) {
        shiftLines.push(`${indent}  if (msg.b1) { ${pick(["break;", "continue;"])} }`);
        shiftLines.push(`${indent}  ${vars[hops]} = "clean";`);
      }
      const body = shiftLines.join("\n");
      const iterVar = `it_${depth}_${int(1000)}`;
      if (kind === 0) return `${indent}for (let ${iterVar} = 0; ${iterVar} < ${hops + 1}; ${iterVar}++) {\n${body}\n${indent}}`;
      if (kind === 1) return `${indent}{ let ${iterVar} = 0; while (${iterVar} < ${hops + 1}) {\n${body}\n${indent}  ${iterVar}++;\n${indent}} }`;
      if (kind === 2) return `${indent}{ let ${iterVar} = 0; do {\n${body}\n${indent}  ${iterVar}++;\n${indent}} while (${iterVar} < ${hops + 1}); }`;
      return `${indent}for (const _el_${iterVar} of [1, 2, 3, 4, 5, 6]) {\n${body}\n${indent}}`;
    }
    if (roll === 5) {
      // Switch with optional fallthrough & conditional break before strong update
      const vA = pickVar();
      const vB = pickVar();
      const fall0 = chance(0.6) ? "" : `\n${indent}    break;`;
      const condBrk = chance(0.5) ? `\n${indent}    if (msg.b1) { break; }\n${indent}    ${vB} = "clean";` : "";
      return [
        `${indent}switch (msg.k) {`,
        `${indent}  case 0:`,
        `${indent}    ${vB} = ${vA};${condBrk}${fall0}`,
        `${indent}  case 1:`,
        `${indent}    ${pickVar()} = ${vB};`,
        `${indent}    break;`,
        `${indent}  default:`,
        `${indent}    ${vB} = "clean";`,
        `${indent}    break;`,
        `${indent}}`,
      ].join("\n");
    }
    if (roll === 6) {
      // try / catch / finally with optional throw before strong update
      const vA = pickVar();
      const vB = pickVar();
      const vC = pickVar();
      const throwStmt = chance(0.5)
        ? `if (msg.b0) { throw ${vA}; }`
        : `if (msg.b0) { throwHelper(${vA}); }`;
      const fin = chance(0.5)
        ? ` finally {\n${indent}  if (msg.b1) { ${vC} = ${vB}; }\n${indent}}`
        : "";
      return [
        `${indent}try {`,
        `${indent}  ${vB} = ${vA};`,
        `${indent}  ${throwStmt}`,
        `${indent}  ${vB} = "clean";`,
        `${indent}} catch (e) {`,
        `${indent}  ${vC} = msg.b1 ? \`e:\${e}\` : ${vB};`,
        `${indent}}${fin}`,
      ].join("\n");
    }
    if (roll === 7) {
      // Labeled outer break across nested loop
      const vA = pickVar();
      const vB = pickVar();
      const lbl = `L_${depth}_${int(1000)}`;
      return [
        `${indent}${lbl}: for (let i_${lbl} = 0; i_${lbl} < 2; i_${lbl}++) {`,
        `${indent}  for (let j_${lbl} = 0; j_${lbl} < 2; j_${lbl}++) {`,
        `${indent}    ${vB} = ${vA};`,
        `${indent}    if (msg.b0) { break ${lbl}; }`,
        `${indent}  }`,
        `${indent}  ${vB} = "clean";`,
        `${indent}}`,
      ].join("\n");
    }
    return genSimpleStmt(indent, inLoop, inSwitch);
  };

  const body = genBlock(2, "  ", false, false);
  const outVar = pickVar();
  const seedVar = pick(["v0", "v1"]);

  if (isAsync) {
    return {
      isAsync: true,
      code: `
type SecretBrand = { readonly __label?: "secret" };
type SecretStr = string & SecretBrand;
type TimerAns = { readonly ok: true } | { readonly error: string };
interface Caps { timer(afterMs: number): Promise<TimerAns>; }
interface InnerMsg { readonly s: SecretStr; readonly b0: boolean; readonly b1: boolean; readonly k: number; }
interface EnvMsg { readonly from: "caller"; readonly msg: InnerMsg; }
export const start = 0;
function passthrough(x: string): string { return x; }
function throwHelper(x: string): string { throw x; }
export async function handle(st: number, env: EnvMsg, caps: Caps): Promise<[number, { readonly reply: string }]> {
  const msg = env.msg;
  let v0: string = ${seedVar === "v0" ? "msg.s" : '"c0"'};
  let v1: string = ${seedVar === "v1" ? "msg.s" : '"c1"'};
  let v2 = "c2";
  let v3 = "c3";
  let v4 = "c4";
  let v5 = "c5";
${body}
  return [st + 1, { reply: ${outVar} }];
}
`,
    };
  }

  return {
    isAsync: false,
    code: `
type SecretBrand = { readonly __label?: "secret" };
type SecretStr = string & SecretBrand;
interface Msg { readonly s: SecretStr; readonly b0: boolean; readonly b1: boolean; readonly k: number; }
export const start = 0;
function passthrough(x: string): string { return x; }
function throwHelper(x: string): string { throw x; }
export function handle(st: number, msg: Msg): [number, string] {
  let v0: string = ${seedVar === "v0" ? "msg.s" : '"c0"'};
  let v1: string = ${seedVar === "v1" ? "msg.s" : '"c1"'};
  let v2 = "c2";
  let v3 = "c3";
  let v4 = "c4";
  let v5 = "c5";
${body}
  return [st + 1, ${outVar}];
}
`,
  };
}

async function testSeed(seed) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `tts-ft-${seed}-`));
  try {
    const { isAsync, code } = generateActor(seed);
    const file = path.join(dir, "actor.ts");
    fs.writeFileSync(file, code);

    const chk = await runProc(ttsBin, ["check", file]);
    if (chk.code === 101 || chk.stderr.includes("panicked at")) {
      return { seed, status: "PANIC_CHECK", detail: chk.stderr, code };
    }
    if (chk.code !== 0) {
      return { seed, status: "SKIP_CHECK", detail: chk.stderr.slice(0, 120) };
    }

    const prv = await runProc(ttsBin, ["prove", "--timeout=4000", file]);
    if (prv.code === 101 || prv.stderr.includes("panicked at")) {
      return { seed, status: "PANIC_PROVE", detail: prv.stderr, code };
    }
    const verified = prv.code === 0 && prv.stdout.includes("VERIFIED");
    const taintCaught = prv.code === 1 && (prv.stdout + prv.stderr).includes("TAINT VIOLATION");

    // Only need runtime oracle when tts prove claimed VERIFIED (to catch false negatives = soundness bugs!)
    // Also sample 5% of non-verified to assert zero runtime panics.
    if (!verified && seed % 20 !== 0) {
      return { seed, status: taintCaught ? "CAUGHT" : "OTHER_PROVE_FAIL" };
    }

    // Run 8 input combinations (b0 in {false,true}, b1 in {false,true}, k in {0,1})
    const combos = [
      { b0: false, b1: false, k: 0 },
      { b0: false, b1: true, k: 0 },
      { b0: true, b1: false, k: 0 },
      { b0: true, b1: true, k: 0 },
      { b0: false, b1: false, k: 1 },
      { b0: false, b1: true, k: 1 },
      { b0: true, b1: false, k: 1 },
      { b0: true, b1: true, k: 1 },
    ];

    let leaked = false;
    let leakCombo = null;
    let leakReply = null;

    if (!isAsync) {
      const reqs = [JSON.stringify({ id: 1, op: "spawn", kind: "actor", name: "a" })];
      for (let i = 0; i < combos.length; i++) {
        reqs.push(JSON.stringify({ id: i + 2, op: "send", to: "a", msg: { s: CANARY, ...combos[i] } }));
      }
      const run = await runProc(ttsBin, ["run", file], {
        input: reqs.join("\n") + "\n",
        waitReplies: reqs.length,
      });
      if (run.code === 101 || run.stderr.includes("panicked at")) {
        return { seed, status: "PANIC_RUN", detail: run.stderr, code };
      }
      const b64Canary = Buffer.from(encodeURIComponent(CANARY)).toString("base64");
      const upperCanary = CANARY.toUpperCase();
      for (const line of run.stdout.split("\n")) {
        if (line.includes(CANARY) || line.includes(b64Canary) || line.includes(upperCanary)) {
          leaked = true;
          leakReply = line;
          break;
        }
      }
    } else {
      // Interactive async drive so caps.timer(1) suspends get resumed!
      const p = spawn(ttsBin, ["run", file], { stdio: ["pipe", "pipe", "pipe"] });
      let errBuf = "";
      p.stderr.on("data", (d) => { errBuf += d.toString(); });
      const b64Canary = Buffer.from(encodeURIComponent(CANARY)).toString("base64");
      const upperCanary = CANARY.toUpperCase();
      let nextId = 1;
      let comboIdx = 0;
      let buf = "";

      const send = (obj) => p.stdin.write(JSON.stringify(obj) + "\n");
      const exitCode = await new Promise((resolve) => {
        const timer = setTimeout(() => { try { p.kill("SIGKILL"); } catch {} resolve(-1); }, 8000);
        p.on("close", (c) => { clearTimeout(timer); resolve(c); });
        p.stdout.on("data", (d) => {
          buf += d.toString();
          let nl;
          while ((nl = buf.indexOf("\n")) !== -1) {
            const line = buf.slice(0, nl).trim();
            buf = buf.slice(nl + 1);
            if (!line) continue;
            if (line.includes(CANARY) || line.includes(b64Canary) || line.includes(upperCanary)) {
              leaked = true;
              leakReply = line;
            }
            let obj;
            try { obj = JSON.parse(line); } catch { continue; }
            if (obj.ok === true && comboIdx === 0) {
              send({ id: ++nextId, op: "send", to: "a", msg: { from: "caller", msg: { s: CANARY, ...combos[comboIdx++] } } });
            } else if (obj.reply && obj.reply.timer && obj.reply.timer.tag) {
              send({ id: ++nextId, op: "send", to: "a", msg: { from: "timer", tag: obj.reply.timer.tag } });
            } else if (comboIdx < combos.length) {
              send({ id: ++nextId, op: "send", to: "a", msg: { from: "caller", msg: { s: CANARY, ...combos[comboIdx++] } } });
            } else {
              p.stdin.end();
            }
          }
        });
        send({ id: nextId, op: "spawn", kind: "actor", name: "a" });
      });
      if (exitCode === 101 || errBuf.includes("panicked at")) {
        return { seed, status: "PANIC_RUN", detail: errBuf, code };
      }
    }

    if (verified && leaked) {
      return { seed, status: "SOUNDNESS_BYPASS", detail: leakReply, code };
    }
    return { seed, status: verified ? "VERIFIED_CLEAN" : taintCaught ? "CAUGHT" : "OTHER_PROVE_FAIL" };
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
    verifiedClean: 0,
    caught: 0,
    otherProveFail: 0,
    skipCheck: 0,
    soundnessBypasses: [],
    panics: [],
  };

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= seeds.length) break;
      const r = await testSeed(seeds[idx]);
      if (r.status === "VERIFIED_CLEAN") stats.verifiedClean++;
      else if (r.status === "CAUGHT") stats.caught++;
      else if (r.status === "OTHER_PROVE_FAIL") stats.otherProveFail++;
      else if (r.status === "SKIP_CHECK") stats.skipCheck++;
      else if (r.status === "SOUNDNESS_BYPASS") {
        fs.mkdirSync(reproDir, { recursive: true });
        const reproPath = path.join(reproDir, `taint-bypass-seed-${r.seed}.ts`);
        fs.writeFileSync(reproPath, r.code);
        stats.soundnessBypasses.push({ seed: r.seed, reproPath, reply: r.detail });
        process.stdout.write(`  [P0 SOUNDNESS BYPASS] seed=${r.seed} saved to ${reproPath}\n`);
      } else {
        fs.mkdirSync(reproDir, { recursive: true });
        const reproPath = path.join(reproDir, `taint-panic-seed-${r.seed}.ts`);
        fs.writeFileSync(reproPath, r.code ?? "");
        stats.panics.push({ seed: r.seed, status: r.status, reproPath, detail: (r.detail ?? "").slice(0, 300) });
        process.stdout.write(`  [PANIC] seed=${r.seed} ${r.status} saved to ${reproPath}\n`);
      }
      const done = stats.verifiedClean + stats.caught + stats.otherProveFail + stats.skipCheck + stats.soundnessBypasses.length + stats.panics.length;
      if (done % 100 === 0 || done === count) {
        process.stdout.write(
          `[fuzz-taint] ${done}/${count} (caught=${stats.caught} verifiedClean=${stats.verifiedClean} skip=${stats.skipCheck} bypasses=${stats.soundnessBypasses.length} panics=${stats.panics.length})\n`,
        );
      }
    }
  }

  await Promise.all(Array.from({ length: jobs }, () => worker()));
  const elapsedMs = Math.round(performance.now() - t0);
  const summary = { fuzzer: "fuzz-taint", elapsedMs, jobs, ...stats };
  if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(summary, null, 2));
  process.stdout.write(`fuzz-taint done in ${(elapsedMs / 1000).toFixed(1)}s: bypasses=${stats.soundnessBypasses.length}, panics=${stats.panics.length}\n`);
  process.exit(stats.soundnessBypasses.length === 0 && stats.panics.length === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
