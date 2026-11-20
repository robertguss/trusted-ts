import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { performance } from "node:perf_hooks";
import { createInterface } from "node:readline";
import { generate, random } from "./generate.mjs";
import { KINDS, misfit } from "./misfit.mjs";

function parseRange(flag, fallback) {
  const match = /^--seeds=(\d+)\.\.(\d+)$/.exec(flag ?? fallback);
  if (match === null) throw new Error(`bad range: ${flag}`);
  return [Number(match[1]), Number(match[2])];
}

function runLines(engine, files, lines, { env = {}, timeoutMs = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(engine, ["run", ...files], {
      env: { ...process.env, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (chunk) => (stderr += chunk));
    const replies = [];
    const rl = createInterface({ input: child.stdout });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`timed out after ${timeoutMs} ms`));
    }, timeoutMs);
    const finish = () => {
      clearTimeout(timer);
      child.stdin.end();
    };
    rl.on("line", (line) => {
      replies.push(line);
      if (replies.length >= lines.length) finish();
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, replies, stderr });
    });
    for (const line of lines) child.stdin.write(line + "\n");
    if (lines.length === 0) finish();
  });
}

function parseCauses(stderr) {
  const causes = [];
  for (const line of stderr.split("\n")) {
    const match = /^unsupported situation=(\d+) fn=(\S+)$/.exec(line.trim());
    if (match !== null) causes.push({ situation: Number(match[1]), fn: match[2] });
  }
  return causes;
}

function tallyReplies(replies) {
  const counts = {
    total: 0,
    reply: 0,
    bad_message: 0,
    ended: { unsupported: 0, error: 0, stack: 0, memory: 0 },
    other_error: 0,
  };
  for (const line of replies) {
    const obj = JSON.parse(line);
    if ("ok" in obj) continue;
    counts.total += 1;
    if ("reply" in obj || !("error" in obj)) {
      counts.reply += 1;
    } else if (obj.error === "bad_message") {
      counts.bad_message += 1;
    } else if (obj.error === "ended" && obj.reason in counts.ended) {
      counts.ended[obj.reason] += 1;
    } else {
      counts.other_error += 1;
    }
  }
  return counts;
}

export async function measureUnsupported(engine, cases, { log = true } = {}) {
  const results = [];
  for (const entry of cases) {
    const env = log ? { TTS_LOG_UNSUPPORTED: "1" } : { TTS_LOG_UNSUPPORTED: "" };
    const { code, replies, stderr } = await runLines(engine, [entry.file], entry.lines, { env });
    const counts = tallyReplies(replies);
    const causes = parseCauses(stderr);
    results.push({ name: entry.name, code, counts, causes, stderr });
  }
  return results;
}

async function runR12(before, after, [first, last]) {
  const work = mkdtempSync(join(tmpdir(), "tts-r12-"));
  try {
    const byEngine = {
      before: { total: 0, reply: 0, bad_message: 0, ended: { unsupported: 0, error: 0, stack: 0, memory: 0 }, other_error: 0, byKind: {} },
      after: { total: 0, reply: 0, bad_message: 0, ended: { unsupported: 0, error: 0, stack: 0, memory: 0 }, other_error: 0, byKind: {} },
    };
    for (const key of ["before", "after"]) {
      for (const kind of KINDS) {
        byEngine[key].byKind[kind] = { total: 0, reply: 0, bad_message: 0, ended: { unsupported: 0, error: 0, stack: 0, memory: 0 }, other_error: 0 };
      }
    }
    const addCounts = (dst, src) => {
      dst.total += src.total;
      dst.reply += src.reply;
      dst.bad_message += src.bad_message;
      dst.other_error += src.other_error;
      for (const r of Object.keys(dst.ended)) dst.ended[r] += src.ended[r];
    };
    const rand = random(20261120);
    for (let seed = first; seed <= last; seed += 1) {
      const plan = generate(seed, { misfits: false });
      const prog = plan.files.find((f) => f.name === "h0.ts");
      const file = join(work, `s${seed}.ts`);
      writeFileSync(file, prog.text);
      const validSends = plan.requests
        .filter((r) => r.role === "honest" && r.op === "send" && r.to === "h01")
        .map((r) => JSON.parse(r.line).msg);
      const base = validSends.find((m) => m.kind === "work") ?? validSends[0];
      const baseJson = JSON.stringify(base);
      const lines = [];
      const kindsUsed = [];
      let id = 1;
      for (const kind of KINDS) {
        const hostile = misfit(baseJson, rand, kind);
        const proc = `p_${kind}`;
        lines.push(JSON.stringify({ id: id++, op: "spawn", kind: `s${seed}`, name: proc }));
        lines.push(JSON.stringify({ id: id++, op: "send", to: proc, msg: JSON.parse(hostile) }));
        kindsUsed.push(kind);
      }
      for (const [label, bin] of [["before", before], ["after", after]]) {
        const { replies } = await runLines(bin, [file], lines);
        let sendIdx = 0;
        for (const replyLine of replies) {
          const obj = JSON.parse(replyLine);
          if ("ok" in obj) continue;
          const one = tallyReplies([replyLine]);
          addCounts(byEngine[label], one);
          addCounts(byEngine[label].byKind[kindsUsed[sendIdx]], one);
          sendIdx += 1;
        }
      }
    }
    return { seeds: `${first}..${last}`, before: byEngine.before, after: byEngine.after };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

async function runR13(engine, writtenDir, [first, last]) {
  const work = mkdtempSync(join(tmpdir(), "tts-r13-"));
  try {
    const generated = { programs: 0, messages: 0, unsupported: 0, bad_message: 0, causes: [] };
    for (let seed = first; seed <= last; seed += 1) {
      const plan = generate(seed, { misfits: false });
      const honestFiles = plan.files.filter((f) => f.name.startsWith("h") && f.name !== "hog.ts");
      const paths = honestFiles.map((f) => {
        const p = join(work, `s${seed}_${f.name}`);
        writeFileSync(p, f.text);
        return p;
      });
      const lines = plan.requests
        .filter((r) => r.role === "honest")
        .map((r) => r.line.replace(/"kind":"(h\d+)"/, `"kind":"s${seed}_$1"`));
      const { replies, stderr } = await runLines(engine, paths, lines, { env: { TTS_LOG_UNSUPPORTED: "1" } });
      const counts = tallyReplies(replies);
      const causes = parseCauses(stderr);
      generated.programs += honestFiles.length;
      generated.messages += counts.total;
      generated.unsupported += counts.ended.unsupported;
      generated.bad_message += counts.bad_message;
      for (const c of causes) generated.causes.push({ seed, ...c });
    }

    const written = { programs: 0, messages: 0, unsupported: 0, bad_message: 0, error: 0, causes: [], perProgram: [] };
    const files = readdirSync(writtenDir).filter((f) => f.endsWith(".ts")).sort();
    for (const file of files) {
      const name = basename(file, ".ts");
      const tsPath = join(writtenDir, file);
      const jsonlPath = join(writtenDir, `${name}.jsonl`);
      const lines = readFileSync(jsonlPath, "utf8").split("\n").map((l) => l.trim()).filter(Boolean);
      const [res] = await measureUnsupported(engine, [{ name, file: tsPath, lines }], { log: true });
      written.programs += 1;
      written.messages += res.counts.total;
      written.unsupported += res.counts.ended.unsupported;
      written.bad_message += res.counts.bad_message;
      written.error += res.counts.ended.error;
      for (const c of res.causes) written.causes.push({ program: name, ...c });
      written.perProgram.push({
        name,
        messages: res.counts.total,
        reply: res.counts.reply,
        bad_message: res.counts.bad_message,
        ended: res.counts.ended,
        causes: res.causes,
      });
    }
    return { seeds: `${first}..${last}`, generated, written };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

async function runR14(engine) {
  const work = mkdtempSync(join(tmpdir(), "tts-r14-"));
  try {
    const makeType = (members, extraFields) => {
      const extras = Array.from({ length: extraFields }, (_, i) => `f${i}?: number`).join("; ");
      const sep = extras ? `; ${extras}` : "";
      const list = Array.from({ length: members }, (_, m) => `{ tag: "m${m}"; items: number[]${sep} }`);
      return list.join(" | ");
    };
    const configs = [
      { label: "small", members: 1, extraFields: 1 },
      { label: "medium", members: 10, extraFields: 5 },
      { label: "large", members: 50, extraFields: 10 },
    ];
    const sizes = [1024, 4096, 16384, 32768, 61440];
    const rows = [];

    for (const cfg of configs) {
      const src = `type Msg = ${makeType(cfg.members, cfg.extraFields)};\nexport const start = 0;\nexport function handle(state: number, msg: Msg) { return [state + 1, state]; }\n`;
      const file = join(work, `${cfg.label}.ts`);
      writeFileSync(file, src);
      const child = spawn(engine, ["run", file], { stdio: ["pipe", "pipe", "pipe"] });
      const rl = createInterface({ input: child.stdout });
      const nextLine = () => new Promise((resolve) => rl.once("line", resolve));
      const ask = async (line) => {
        const start = performance.now();
        child.stdin.write(line + "\n");
        const reply = await nextLine();
        return { ms: performance.now() - start, reply };
      };
      await ask(JSON.stringify({ id: 1, op: "spawn", kind: cfg.label, name: "p" }));
      let id = 2;
      for (const targetBytes of sizes) {
        const lastTag = `m${cfg.members - 1}`;
        const prefix = `{"id":99999,"op":"send","to":"p","msg":{"tag":"${lastTag}","items":[`;
        const suffix = `,"bad"]}}`;
        const count = Math.max(1, Math.floor((targetBytes - prefix.length - suffix.length) / 2));
        const msg = { tag: lastTag, items: [...Array(count).fill(1), "bad"] };
        const payload = JSON.stringify(msg);
        for (let w = 0; w < 5; w += 1) {
          const { reply } = await ask(`{"id":${id++},"op":"send","to":"p","msg":${payload}}`);
          if (!reply.includes('"bad_message"')) throw new Error(`expected bad_message, got ${reply}`);
        }
        const samples = [];
        for (let iter = 0; iter < 50; iter += 1) {
          const { ms, reply } = await ask(`{"id":${id++},"op":"send","to":"p","msg":${payload}}`);
          if (!reply.includes('"bad_message"')) throw new Error(`expected bad_message, got ${reply}`);
          samples.push(ms);
        }
        samples.sort((a, b) => a - b);
        const at = (q) => Number(samples[Math.min(samples.length - 1, Math.floor(samples.length * q))].toFixed(4));
        rows.push({
          typeSize: cfg.label,
          members: cfg.members,
          extraFields: cfg.extraFields,
          targetBytes,
          actualBytes: Buffer.byteLength(payload),
          samples: samples.length,
          minMs: at(0),
          medianMs: at(0.5),
          p95Ms: at(0.95),
          maxMs: at(1),
        });
      }
      child.stdin.end();
      await new Promise((done) => child.once("close", done));
    }
    return { rows };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  const [cmd, ...rest] = process.argv.slice(2);
  const flag = (name) => rest.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
  let output;
  if (cmd === "r12") {
    const before = flag("before");
    const after = flag("after");
    if (!before || !after) throw new Error("r12 requires --before=<tts> --after=<tts>");
    output = await runR12(before, after, parseRange(rest.find((a) => a.startsWith("--seeds=")), "--seeds=1..30"));
  } else if (cmd === "r13") {
    const engine = flag("engine");
    if (!engine) throw new Error("r13 requires --engine=<tts>");
    const writtenDir = flag("written") ?? "sim/written";
    output = await runR13(engine, writtenDir, parseRange(rest.find((a) => a.startsWith("--seeds=")), "--seeds=1..100"));
  } else if (cmd === "r14") {
    const engine = flag("engine");
    if (!engine) throw new Error("r14 requires --engine=<tts>");
    output = await runR14(engine);
  } else {
    process.stderr.write("usage: node sim/measure.mjs <r12|r13|r14> [flags]\n");
    process.exit(2);
  }
  const text = JSON.stringify(output, null, 2) + "\n";
  const out = flag("out");
  if (out) writeFileSync(out, text);
  else process.stdout.write(text);
}
