import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { messageType, misfit } from "./fits.mjs";

const files = process.argv.slice(2).filter((arg) => !arg.startsWith("--"));
const kinds = new Map();
const processes = new Map();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const maxId = 2 ** 53;

function refuse(message) {
  process.stderr.write(message + "\n");
  process.exit(2);
}

for (const file of files) {
  const kind = basename(file, ".ts");
  if (kinds.has(kind)) refuse(`${file}: the kind ${kind} is defined twice`);
  let module;
  try {
    module = await import(pathToFileURL(resolve(file)).href);
  } catch (error) {
    refuse(`${file}: ${error.message}`);
  }
  if (!("start" in module)) refuse(`${file}: missing export: start`);
  if (typeof module.handle !== "function") refuse(`${file}: missing export: handle`);
  if ("invariant" in module && typeof module.invariant !== "function") {
    refuse(`${file}: invariant must be a function`);
  }
  try {
    kinds.set(kind, { module, type: messageType(readFileSync(file, "utf8"), file) });
  } catch (error) {
    refuse(`${file}: ${error.message}`);
  }
}

function hasMap(value, seen = new Set()) {
  if (value instanceof Map) return true;
  if (value === null || typeof value !== "object") return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) return value.some((item) => hasMap(item, seen));
  return Object.values(value).some((item) => hasMap(item, seen));
}

function fail(id, error) {
  return JSON.stringify({ id, error });
}

function ended(id, reason) {
  return JSON.stringify({ id, error: "ended", reason });
}

function spawn(request) {
  const { id, kind, name, cap } = request;
  if (typeof kind !== "string" || typeof name !== "string") return fail(id, "bad_request");
  if (cap !== undefined && !(Number.isInteger(cap) && cap >= 1)) return fail(id, "bad_request");
  if (!kinds.has(kind)) return fail(id, "unknown_kind");
  if (processes.has(name)) return fail(id, "name_taken");
  const { module, type } = kinds.get(kind);
  const initial = "state" in request ? structuredClone(request.state) : structuredClone(module.start);
  if (module.invariant !== undefined) {
    let ok = false;
    try {
      ok = module.invariant(structuredClone(initial)) === true;
    } catch {
      ok = false;
    }
    if (!ok) return fail(id, "invariant_violated");
  }
  processes.set(name, {
    handle: module.handle,
    invariant: module.invariant,
    type,
    state: initial,
    reason: null,
    handled: 0,
  });
  return JSON.stringify({ id, ok: true });
}

function send(request) {
  const { id, to } = request;
  if (typeof to !== "string" || !("msg" in request)) return fail(id, "bad_request");
  const target = processes.get(to);
  if (target === undefined) return fail(id, "unknown_name");
  if (target.reason !== null) return ended(id, target.reason);
  const at = misfit(target.type, request.msg);
  if (at !== undefined) return JSON.stringify({ id, error: "bad_message", at });
  const working = target.invariant !== undefined ? structuredClone(target.state) : target.state;
  let result;
  try {
    result = target.handle(working, request.msg);
  } catch (error) {
    target.reason = error instanceof RangeError ? "stack" : "error";
    return ended(id, target.reason);
  }
  if (!Array.isArray(result)) {
    target.reason = "error";
    return ended(id, target.reason);
  }
  if (target.invariant !== undefined) {
    let ok;
    try {
      ok = target.invariant(structuredClone(result[0]));
    } catch (error) {
      target.reason = error instanceof RangeError ? "stack" : "error";
      return ended(id, target.reason);
    }
    if (ok !== true) return fail(id, "invariant_violated");
  }
  target.state = result[0];
  if (hasMap(result[1])) return fail(id, "bad_reply");
  let line;
  try {
    line = JSON.stringify({ id, reply: result[1] });
  } catch {
    return fail(id, "bad_reply");
  }
  target.handled += 1;
  return line;
}

function stop(request) {
  const { id, name } = request;
  if (typeof name !== "string") return fail(id, "bad_request");
  if (!processes.has(name)) return fail(id, "unknown_name");
  processes.delete(name);
  return JSON.stringify({ id, ok: true });
}

function stats(request) {
  const { id, name } = request;
  if (name === undefined) {
    const all = [...processes.values()];
    const over = all.filter((entry) => entry.reason !== null).length;
    return JSON.stringify({ id, stats: { live: all.length - over, ended: over, reserved: null } });
  }
  if (typeof name !== "string") return fail(id, "bad_request");
  const target = processes.get(name);
  if (target === undefined) return fail(id, "unknown_name");
  const report = {
    state: target.reason === null ? "idle" : "ended",
    cap: null,
    used: null,
    queued: 0,
    handled: target.handled,
  };
  if (target.reason !== null) report.reason = target.reason;
  return JSON.stringify({ id, stats: report });
}

function snapshot(request) {
  const { id, name } = request;
  if (typeof name !== "string") return fail(id, "bad_request");
  const target = processes.get(name);
  if (target === undefined) return fail(id, "unknown_name");
  if (target.reason !== null) return ended(id, target.reason);
  if (hasMap(target.state)) return fail(id, "bad_reply");
  try {
    return JSON.stringify({ id, state: target.state });
  } catch {
    return fail(id, "bad_reply");
  }
}

function answer(bytes) {
  let request;
  try {
    request = JSON.parse(decoder.decode(bytes));
  } catch {
    return fail(null, "bad_request");
  }
  if (request === null || typeof request !== "object" || Array.isArray(request)) {
    return fail(null, "bad_request");
  }
  const { id, op } = request;
  if (!(Number.isInteger(id) && id >= 0 && id <= maxId)) return fail(null, "bad_request");
  if (typeof op !== "string") return fail(id, "bad_request");
  if (op === "spawn") return spawn(request);
  if (op === "send") return send(request);
  if (op === "stop") return stop(request);
  if (op === "stats") return stats(request);
  if (op === "snapshot") return snapshot(request);
  return fail(id, "unknown_op");
}

let pending = Buffer.alloc(0);
process.stdin.on("data", (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  let end = pending.indexOf(10);
  while (end !== -1) {
    process.stdout.write(answer(pending.subarray(0, end)) + "\n");
    pending = pending.subarray(end + 1);
    end = pending.indexOf(10);
  }
});
