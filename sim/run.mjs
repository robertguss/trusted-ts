import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScript } from "../contract/session.mjs";
import { generate } from "./generate.mjs";

const reference = "node " + join(dirname(fileURLToPath(import.meta.url)), "../contract/node-driver.mjs");
const LINE = 65536;
const DEPTH = 64;
const BASE = 16 << 20;

function depthOf(value) {
  if (value === null || typeof value !== "object") return 0;
  return 1 + Math.max(0, ...Object.values(value).map(depthOf));
}

function expected(request, line) {
  const long = Buffer.byteLength(line) > LINE;
  const deep = line.includes('"reply"') && depthOf(JSON.parse(line)) > DEPTH;
  if (long && deep) return null;
  if (long) return `{"id":${request.id},"error":"too_large"}`;
  if (deep) return `{"id":${request.id},"error":"bad_reply"}`;
  return line;
}

function judge(request, reply, fate) {
  const ended = /"error":"ended","reason":"(\w+)"\}$/.exec(reply ?? "")?.[1];
  const said = (body) => reply === `{"id":${request.id},${body}}`;
  if (request.op === "spawn") return said('"ok":true');
  if (request.role === "spin") return reply === undefined || said('"error":"mailbox_full"');
  if (reply === undefined) return false;
  if (said('"error":"mailbox_full"')) return true;
  const before = fate.get(request.to) ?? { total: 0 };
  if (ended !== undefined) {
    fate.set(request.to, { ...before, reason: before.reason ?? ended });
    const allowed = { deep: ["stack", "memory"], churn: [] }[request.role] ?? ["memory"];
    return allowed.includes(ended) && (before.reason ?? ended) === ended;
  }
  if (before.reason !== undefined || request.role === "hog") return false;
  if (request.role === "deep" || request.role === "churn") return said(`"reply":${request.arg}`);
  fate.set(request.to, { total: before.total + request.arg });
  return said(`"reply":${before.total + request.arg}`);
}

export async function simulate(seed, command, { timeoutMs = 60000 } = {}) {
  const plan = generate(seed);
  const folder = mkdtempSync(join(tmpdir(), `tts-sim-${seed}-`));
  const path = (file) => join(folder, file.name);
  for (const file of plan.files) writeFileSync(path(file), file.text);
  const honest = plan.requests.filter((request) => request.role === "honest");
  const kinds = plan.files.filter((file) => file.name.startsWith("h") && file.name !== "hog.ts").map(path);
  const wanted = await runScript(reference, kinds, honest.map((request) => request.line), { timeoutMs });
  if (wanted.includes(null)) {
    rmSync(folder, { recursive: true });
    return { seed, skipped: "the reference gave no reply" };
  }

  const [program, ...prefix] = command.trim().split(/\s+/);
  const child = spawn(program, [...prefix, ...plan.flags, ...plan.files.map(path)]);
  const exit = new Promise((done) => child.once("close", (code, signal) => done(code ?? signal)));
  let said = "";
  child.stderr.on("data", (chunk) => (said += chunk));
  child.stdin.on("error", () => {});
  const replies = new Map();
  const waiting = new Map();
  const failures = [];
  let wake = () => {};
  let rest = "";
  let over = false;
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    const lines = (rest + chunk).split("\n");
    rest = lines.pop();
    for (const line of lines) {
      const id = Number(/^\{"id":(\d+)[,}]/.exec(line)?.[1]);
      const request = plan.requests[id - 1];
      if (request === undefined || replies.has(id)) failures.push(`unexpected line ${line.slice(0, 200)}`);
      else waiting.set(request.to, waiting.get(request.to) - 1);
      replies.set(id, line);
    }
    wake();
  });
  child.stdout.on("end", () => {
    over = true;
    wake();
  });
  const deadline = Date.now() + timeoutMs;
  const until = async (ready) => {
    while (!ready() && !over && Date.now() < deadline) {
      await new Promise((done) => {
        wake = done;
        setTimeout(done, 200);
      });
    }
  };
  for (const request of plan.requests) {
    if (request.after !== undefined) await until(() => replies.has(request.after.id));
    if (request.role !== "spin") {
      const window = request.role === "honest" ? plan.window : 32;
      await until(() => (waiting.get(request.to) ?? 0) < window);
      waiting.set(request.to, (waiting.get(request.to) ?? 0) + 1);
    }
    if (Date.now() >= deadline) break;
    child.stdin.write(request.line + "\n");
  }
  const owed = plan.requests.filter((request) => request.role !== "spin");
  await until(() => owed.every((request) => replies.has(request.id)));
  const late = owed.find((request) => !replies.has(request.id));
  if (late !== undefined && !over) {
    child.kill("SIGKILL");
    return { seed, folder, flags: plan.flags, failures: [`no reply within ${timeoutMs} ms to ${late.line.slice(0, 200)}`] };
  }

  let peak = 0;
  try {
    peak = Number(/VmHWM:\s+(\d+) kB/.exec(readFileSync(`/proc/${child.pid}/status`, "utf8"))[1]) * 1024;
  } catch {
    failures.push("the engine was gone before its memory could be read");
  }
  child.stdin.end();
  const grace = setTimeout(() => child.kill("SIGKILL"), 2000);
  const code = await exit;
  clearTimeout(grace);

  const want = new Map(honest.map((request, at) => [request.id, expected(request, wanted[at])]));
  const fate = new Map();
  for (const request of plan.requests) {
    const reply = replies.get(request.id);
    if (request.role !== "honest") {
      if (!judge(request, reply, fate)) failures.push(`${request.line}\n  hostile reply: ${reply}`);
    } else if (want.get(request.id) !== null && want.get(request.id) !== reply) {
      failures.push(`${request.line.slice(0, 300)}\n  node: ${want.get(request.id)?.slice(0, 300)}\n  this: ${reply?.slice(0, 300)}`);
    }
  }
  if (code !== 0) failures.push(`the engine exited with ${code}`);
  if (said !== "") failures.push(`the engine wrote to standard error: ${said.slice(0, 600)}`);
  const bound = BASE + 3 * plan.total;
  if (peak > bound) failures.push(`peak resident memory ${peak} is over ${bound}, with --total=${plan.total}`);
  if (failures.length === 0) rmSync(folder, { recursive: true });
  return { seed, folder, flags: plan.flags, failures, peak, bound };
}

if (import.meta.main) {
  const flags = process.argv.slice(2).filter((arg) => arg.startsWith("--"));
  const [command] = process.argv.slice(2).filter((arg) => !arg.startsWith("--"));
  const range = /^--seeds=(\d+)\.\.(\d+)$/.exec(flags.find((flag) => flag.startsWith("--seeds=")) ?? "--seeds=1..100");
  if (command === undefined || range === null) {
    process.stderr.write('usage: node sim/run.mjs [--seeds=<first>..<last>] "<command>"\n');
    process.exit(2);
  }
  const count = { run: 0, failed: 0, skipped: 0 };
  for (let seed = Number(range[1]); seed <= Number(range[2]); seed += 1) {
    const result = await simulate(seed, command);
    count.run += 1;
    if (result.skipped !== undefined) {
      count.skipped += 1;
      process.stdout.write(`seed ${seed}: skipped, ${result.skipped}\n`);
    } else if (result.failures.length > 0) {
      count.failed += 1;
      const shown = result.failures.slice(0, 5).join("\n");
      process.stdout.write(`seed ${seed}: FAILED with ${result.flags.join(" ")}, files in ${result.folder}\n${shown}\n`);
    }
  }
  process.stdout.write(`seeds ${range[1]}..${range[2]}: run ${count.run}, failed ${count.failed}, skipped ${count.skipped}\n`);
  process.exit(count.failed === 0 && count.skipped < count.run ? 0 : 1);
}
