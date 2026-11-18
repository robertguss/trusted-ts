import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as honest from "./boxes/honest/index.js";
import { drive } from "./drive.mjs";
import { random } from "./generate.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const BOUND = 32 << 20;
const DEADLINE = 2000;
const MEMORY = 64 << 20;
const ERRORS = ["box_dead", "timeout", "box_busy"];

const ASKER = `type Step = { box: string; fn: string; args: (number | string)[] };
type Open = { tag: number; steps: Step[]; seen: (number | string | (number | string)[])[] };
type State = { next: number; open: Open[] };
type In = { from: string; msg: Step[]; tag: number; ok: number | string; error?: string; code?: string };

function ask(open: Open) {
  const step = open.steps[open.seen.length];
  if (step === undefined) {
    return { reply: open.seen };
  }
  return { ask: { box: step.box, fn: step.fn, args: step.args, tag: open.tag } };
}

export const start: State = { next: 0, open: [] };

export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    const open: Open = { tag: state.next, steps: msg.msg, seen: [] };
    state.next = state.next + 1;
    state.open.push(open);
    return [state, ask(open)];
  }
  const rest: Open[] = [];
  let found: Open | null = null;
  let at = 0;
  while (at < state.open.length) {
    const open = state.open[at];
    if (open !== undefined && open.tag === msg.tag) {
      found = open;
    } else if (open !== undefined) {
      rest.push(open);
    }
    at = at + 1;
  }
  if (found === null) {
    return [state, { reply: "no ask was open under this tag" }];
  }
  if (msg.code !== undefined) {
    found.seen.push(msg.code);
  } else if (msg.error !== undefined) {
    found.seen.push(msg.error);
  } else {
    found.seen.push([msg.ok]);
  }
  if (found.seen.length === found.steps.length) {
    state.open = rest;
  }
  return [state, ask(found)];
}
`;

export function generate(seed) {
  const rand = random(seed);
  const int = (n) => Math.floor(rand() * n);
  const pick = (list) => list[int(list.length)];
  const value = () => pick([0, 1, 7, -3, 0.5, 1e21, "", "a", "é", "日本", 'q"q']);
  const waiting = pick([1, 4, 64]);
  const processes = [];
  const boxes = [];
  const actors = [];
  const pair = (role, kind, count, steps, net = false) => {
    const at = processes.length + 1;
    processes.push({ name: `p${at}`, program: "asker.ts", boxes: [`b${at}`] });
    boxes.push({ name: `b${at}`, kind, net });
    const send = () => ({ role, to: `p${at}`, steps: Array.from({ length: 1 + int(3) }, () => steps(`b${at}`)) });
    actors.push(Array.from({ length: count }, send));
  };
  for (let n = 0; n < 1 + int(2); n += 1) {
    pair("honest", "honest", 10 + int(25), (own) => {
      const roll = int(10);
      const other = `b${1 + int(5)}`;
      if (roll === 0) return { box: other === own ? "b0" : other, fn: "add", args: [1, 2] };
      if (roll === 1) return { box: own, fn: pick(["missing", "constructor", "toString"]), args: [] };
      if (roll < 6) return { box: own, fn: "later", args: [int(20), value()] };
      if (roll < 8) return { box: own, fn: "add", args: [value(), value()] };
      if (roll === 8) return { box: own, fn: "join", args: Array.from({ length: int(4) }, value) };
      return { box: own, fn: "size", args: [value()] };
    });
  }
  for (let n = 0; n < int(3); n += 1) {
    const fault = pick(["hang", "leave", "stall", "garbage", "flood", "hog", "fill"]);
    pair("hostile", "hostile", 3 + int(20), (own) => ({ box: own, fn: fault, args: [] }), fault === "fill");
  }
  const requests = [];
  while (actors.some((actor) => actor.length > 0)) {
    const request = pick(actors.filter((actor) => actor.length > 0)).shift();
    request.id = requests.length + 1;
    request.line = `{"id":${request.id},"op":"send","to":"${request.to}","msg":${JSON.stringify(request.steps)}}`;
    requests.push(request);
  }
  const flags = [`--fuel=${pick([17, 100, 1000, 10000])}`, `--poll-lines=${pick([1, 4, 64])}`];
  const limits = { deadline: DEADLINE, waiting, memory: MEMORY };
  return { files: [{ name: "asker.ts", text: ASKER }], flags, limits, processes, boxes, requests, window: 1 + int(Math.min(waiting, 16)) };
}

let installed;

function install(tool) {
  if (installed !== undefined) return installed;
  const root = mkdtempSync(join(tmpdir(), "tts-sim-boxes-"));
  process.once("exit", () => rmSync(root, { recursive: true, force: true }));
  installed = {};
  for (const name of ["honest", "hostile"]) {
    const source = join(root, name, "source");
    mkdirSync(source, { recursive: true });
    const npm = (...args) => execFileSync("npm", [...args, "--silent", "--no-audit", "--no-fund"], { cwd: source });
    npm("pack", join(here, "boxes", name));
    const dependencies = { [name]: `file:${name}-1.0.0.tgz` };
    writeFileSync(join(source, "package.json"), JSON.stringify({ name: "box", private: true, dependencies }));
    npm("install", "--package-lock-only", "--ignore-scripts");
    const folder = join(root, name, "box");
    execFileSync(tool, ["install", source, folder]);
    installed[name] = { folder, lockfile: readFileSync(`${folder}.stamp`, "utf8").trim() };
  }
  return installed;
}

async function expected(request) {
  const own = `b${request.to.slice(1)}`;
  const seen = [];
  for (const step of request.steps) {
    if (step.box !== own) seen.push("no_box");
    else if (!Object.hasOwn(honest, step.fn)) seen.push("no_function");
    else seen.push([await honest[step.fn](...step.args)]);
  }
  return `{"id":${request.id},"reply":${JSON.stringify(seen)}}`;
}

function loose(pid) {
  const read = (file) => {
    try {
      return readFileSync(file, "utf8").trim();
    } catch {
      return "";
    }
  };
  const living = () => read(`/proc/${pid}/cmdline`).includes("entry.mjs");
  if (!living()) return false;
  const group = join("/sys/fs/cgroup", read(`/proc/${pid}/cgroup`).slice(3));
  const held = ["cgroup.procs", "memory.max", "memory.swap.max"].map((file) => read(join(group, file)));
  return held.join(" ") !== `${pid} ${MEMORY} 0` && living();
}

function judge(request, reply) {
  const body = /^\{"id":(\d+),"reply":(\[.*\])\}$/.exec(reply ?? "");
  if (body === null || Number(body[1]) !== request.id) return false;
  const seen = JSON.parse(body[2]);
  return seen.length === request.steps.length && seen.every((entry) => ERRORS.includes(entry));
}

export async function simulate(seed, tool, { timeoutMs = 60000 } = {}) {
  const plan = generate(seed);
  const held = install(tool);
  const folder = mkdtempSync(join(tmpdir(), `tts-sim-host-${seed}-`));
  for (const file of plan.files) writeFileSync(join(folder, file.name), file.text);
  const grant = (net) => ({ read: [], write: [], env: [], net });
  const boxes = plan.boxes.map((box) => ({ name: box.name, ...held[box.kind], grant: grant(box.net) }));
  const manifest = { processes: plan.processes, boxes, flags: plan.flags, limits: plan.limits };
  writeFileSync(join(folder, "manifest.json"), JSON.stringify(manifest));

  const env = { XDG_RUNTIME_DIR: `/run/user/${process.getuid()}`, ...process.env };
  const child = spawn(tool, ["host", join(folder, "manifest.json")], { env });
  const exit = new Promise((done) => child.once("close", (code, signal) => done(code ?? signal)));
  let said = "";
  child.stderr.on("data", (chunk) => (said += chunk));
  const { replies, failures, late } = await drive(child, plan, timeoutMs);
  const shown = { seed, folder, flags: [...plan.flags, `waiting=${plan.limits.waiting}`] };
  if (late !== undefined) {
    child.kill("SIGKILL");
    return { ...shown, failures: [`no reply within ${timeoutMs} ms to ${late.line.slice(0, 200)}`] };
  }

  let peak = 0;
  let children = [];
  try {
    peak = Number(/VmHWM:\s+(\d+) kB/.exec(readFileSync(`/proc/${child.pid}/status`, "utf8"))[1]) * 1024;
    children = readFileSync(`/proc/${child.pid}/task/${child.pid}/children`, "utf8").trim().split(/\s+/);
    const free = children.filter(loose);
    if (free.length > 0) failures.push(`boxes ${free.join(" ")} are not alone in a memory group of ${MEMORY}`);
  } catch {
    failures.push("the host was gone before its memory could be read");
  }
  child.stdin.end();
  const grace = setTimeout(() => child.kill("SIGKILL"), 2000);
  const code = await exit;
  clearTimeout(grace);
  const alive = () => children.filter((pid) => existsSync(`/proc/${pid}`));
  const ended = Date.now();
  while (alive().length > 0 && Date.now() - ended < 1000) await new Promise((done) => setTimeout(done, 10));
  const left = alive();
  if (left.length > 0) failures.push(`processes ${left.join(" ")} outlived the host`);

  for (const request of plan.requests) {
    const reply = replies.get(request.id);
    if (request.role === "hostile") {
      if (!judge(request, reply)) failures.push(`${request.line}\n  hostile reply: ${reply}`);
      continue;
    }
    const want = await expected(request);
    if (want !== reply) failures.push(`${request.line.slice(0, 300)}\n  node: ${want.slice(0, 300)}\n  this: ${reply?.slice(0, 300)}`);
  }
  if (code !== 0) failures.push(`the host exited with ${code}`);
  if (said !== "") failures.push(`the host wrote to standard error: ${said.slice(0, 600)}`);
  if (peak > BOUND) failures.push(`peak resident memory ${peak} is over ${BOUND}`);
  if (failures.length === 0) rmSync(folder, { recursive: true });
  return { ...shown, failures, peak, bound: BOUND };
}
