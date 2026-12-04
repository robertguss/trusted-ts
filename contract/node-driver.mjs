import { AsyncLocalStorage } from "node:async_hooks";
import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { misfit, programSignature } from "./fits.mjs";

const files = process.argv.slice(2).filter((arg) => !arg.startsWith("--"));
const kinds = new Map();
const processes = new Map();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const maxId = 2 ** 53;
const jsonDepth = Number(process.argv.slice(2).find((arg) => arg.startsWith("--json-depth="))?.slice("--json-depth=".length) ?? 64);
const mailboxLimit = Number(process.argv.slice(2).find((arg) => arg.startsWith("--mailbox="))?.slice("--mailbox=".length) ?? Infinity);

const actorCall = new AsyncLocalStorage();

for (const proto of [Array.prototype, Map.prototype, Set.prototype]) {
  for (const name of ["keys", "values", "entries"]) {
    const original = proto[name];
    proto[name] = function () {
      const iterator = original.call(this);
      return actorCall.getStore() ? Array.from(iterator) : iterator;
    };
  }
}

function invoke(fn, ...args) {
  return actorCall.run(true, fn, ...args);
}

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
  if ("invariant" in module) {
    if (typeof module.invariant !== "function") refuse(`${file}: invariant must be a function`);
    if (module.invariant.constructor.name === "AsyncFunction") refuse(`${file}: invariant may not be async`);
  }
  if ("migrate" in module) {
    if (typeof module.migrate !== "function") refuse(`${file}: migrate must be a function`);
    if (module.migrate.constructor.name === "AsyncFunction") refuse(`${file}: migrate may not be async`);
  }
  if ("prevInvariant" in module) {
    if (!("migrate" in module)) refuse(`${file}: prevInvariant requires export function migrate`);
    if (typeof module.prevInvariant !== "function") refuse(`${file}: prevInvariant must be a function`);
    if (module.prevInvariant.constructor.name === "AsyncFunction") refuse(`${file}: prevInvariant may not be async`);
  }
  try {
    const sig = programSignature(readFileSync(file, "utf8"), file);
    kinds.set(kind, {
      module,
      type: sig.type,
      prevStateType: sig.prevStateType,
      isAsync: module.handle.constructor.name === "AsyncFunction",
      capsOps: sig.capsOps,
      answerFroms: new Set([...sig.capsOps].map((op) => (op === "ask" ? "box" : op))),
    });
  } catch (error) {
    refuse(`${file}: ${error.message}`);
  }
}

// The Node TS loader uses Object.prototype. Only change the comparison realm
// after all actor modules have loaded, so `in` sees no inherited data keys.
for (const key of ["toString", "valueOf", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString"]) {
  delete Object.prototype[key];
}

function define(out, key, value) {
  Object.defineProperty(out, key, { value, enumerable: true, writable: true, configurable: true });
}

function copy(value, depth = 2) {
  if (value === null || typeof value !== "object") return value;
  if (depth > jsonDepth) throw new Error("state exceeds JSON depth");
  if (Array.isArray(value)) return value.map((item) => copy(item, depth + 1));
  const keys = Object.keys(value);
  if (Object.hasOwn(value, "__tts_map") || Object.hasOwn(value, "__tts_set")) {
    const [key] = keys;
    if (keys.length !== 1 || !Array.isArray(value[key])) throw new Error("malformed snapshot collection");
    if (key === "__tts_set") {
      if (value[key].some((item) => typeof item !== "string")) throw new Error("malformed snapshot Set");
      if (depth + 1 > jsonDepth) throw new Error("state exceeds JSON depth");
      return new Set(value[key]);
    }
    const map = new Map();
    if (depth + 1 > jsonDepth) throw new Error("state exceeds JSON depth");
    for (const entry of value[key]) {
      if (!Array.isArray(entry) || entry.length < 1 || entry.length > 2 || typeof entry[0] !== "string") {
        throw new Error("malformed snapshot Map");
      }
      if (depth + 2 > jsonDepth) throw new Error("state exceeds JSON depth");
      map.set(entry[0], copy(entry[1], depth + 3));
    }
    return map;
  }
  const out = {};
  for (const key of keys) define(out, key, copy(value[key], depth + 1));
  return out;
}

function jsonValue(value, collections, ancestors = new Set(), depth = 2) {
  if (value === null || typeof value !== "object") return value;
  if (depth > jsonDepth || ancestors.has(value)) throw new Error("invalid reply value");
  ancestors.add(value);
  let out;
  if (value instanceof Map) {
    if (!collections || depth + 1 > jsonDepth || (value.size > 0 && depth + 2 > jsonDepth)) throw new Error("invalid reply Map");
    out = { __tts_map: [...value].map(([key, item]) => {
      if (typeof key !== "string") throw new Error("invalid snapshot Map key");
      return item === undefined ? [key] : [key, jsonValue(item, collections, ancestors, depth + 3)];
    }) };
  } else if (value instanceof Set) {
    if (!collections || depth + 1 > jsonDepth) throw new Error("invalid reply Set");
    const items = [...value];
    if (items.some((item) => typeof item !== "string")) throw new Error("invalid snapshot Set element");
    out = { __tts_set: items };
  } else if (Array.isArray(value)) {
    out = Array.from(value, (item) => jsonValue(item, collections, ancestors, depth + 1));
  } else {
    out = Object.create(null);
    for (const key of Object.keys(value)) {
      if (collections && (key === "__tts_map" || key === "__tts_set") && value[key] !== undefined) {
        throw new Error("ambiguous snapshot collection key");
      }
      define(out, key, jsonValue(value[key], collections, ancestors, depth + 1));
    }
  }
  ancestors.delete(value);
  return out;
}

function fail(id, error) {
  return JSON.stringify({ id, error });
}

function ended(id, reason) {
  return JSON.stringify({ id, error: "ended", reason });
}

function spawn(request) {
  const { id, kind, name, cap, migrate } = request;
  if (typeof kind !== "string" || typeof name !== "string") return fail(id, "bad_request");
  if (cap !== undefined && !(Number.isInteger(cap) && cap >= 1)) return fail(id, "bad_request");
  if (migrate !== undefined && typeof migrate !== "boolean") return fail(id, "bad_request");
  if (migrate === true && !("state" in request)) return fail(id, "bad_request");
  let provided;
  try {
    if (Object.hasOwn(request, "state")) provided = copy(request.state);
  } catch {
    return fail(id, "bad_request");
  }
  if (!kinds.has(kind)) return fail(id, "unknown_kind");
  if (processes.has(name)) return fail(id, "name_taken");
  const { module, type, prevStateType, isAsync, capsOps, answerFroms } = kinds.get(kind);
  let initial;
  if (migrate === true) {
    if (module.migrate === undefined || prevStateType === undefined) return fail(id, "no_migrate");
    if (misfit(prevStateType, provided) !== undefined) return fail(id, "bad_state");
    try {
      initial = structuredClone(invoke(module.migrate, provided));
    } catch {
      return fail(id, "migrate_failed");
    }
  } else {
    initial = Object.hasOwn(request, "state") ? provided : structuredClone(module.start);
  }
  if (module.invariant !== undefined) {
    let ok = false;
    try {
      ok = invoke(module.invariant, structuredClone(initial)) === true;
    } catch {
      ok = false;
    }
    if (!ok) return fail(id, "invariant_violated");
  }
  processes.set(name, {
    handle: module.handle,
    invariant: module.invariant,
    type,
    isAsync,
    capsOps,
    answerFroms,
    state: initial,
    reason: null,
    handled: 0,
    nextTag: 0,
    frames: new Map(),
    pendingTriggers: [],
  });
  return JSON.stringify({ id, ok: true });
}

function isCapabilityAnswer(target, msg) {
  return (
    target.isAsync &&
    msg !== null &&
    typeof msg === "object" &&
    !Array.isArray(msg) &&
    target.answerFroms.has(msg.from) &&
    typeof msg.tag === "string" &&
    !Object.hasOwn(msg, "peer")
  );
}

function stripAnswer(msg) {
  if (msg.from === "timer") {
    return "error" in msg ? { error: msg.error } : { ok: true };
  }
  const out = {};
  for (const [k, v] of Object.entries(msg)) {
    if (k !== "from" && k !== "tag") define(out, k, structuredClone(v));
  }
  return out;
}

async function stepFrame(target, workingState, entryMsg, existingFrame, resumePayload) {
  if (existingFrame === null) {
    let notifySuspend;
    const suspendPromise = new Promise((res) => {
      notifySuspend = res;
    });
    const frame = {
      initialState: structuredClone(workingState),
      entryMsg: structuredClone(entryMsg),
      workingState,
      history: [],
      notifySuspend,
      resumeFn: null,
      donePromise: null,
    };
    const suspendOp = (buildEffect) => {
      let resumeFn;
      const waitPromise = new Promise((resolveResume) => {
        resumeFn = resolveResume;
      });
      frame.notifySuspend({ kind: "suspended", buildEffect, resumeFn });
      return waitPromise;
    };
    const caps = {};
    if (target.capsOps.has("ask")) {
      caps.ask = (box, fn, args) =>
        suspendOp((tag) => ({ ask: { box, fn, args: structuredClone(args), tag } }));
    }
    if (target.capsOps.has("peer")) {
      caps.peer = (to, msg) =>
        suspendOp((tag) => ({ peer: { to, msg: structuredClone(msg), tag } }));
    }
    if (target.capsOps.has("http")) {
      caps.http = (req) =>
        suspendOp((tag) => ({ http: { ...structuredClone(req), tag } }));
    }
    if (target.capsOps.has("timer")) {
      caps.timer = (afterMs) =>
        suspendOp((tag) => ({ timer: { afterMs, tag } }));
    }
    if (target.capsOps.has("kv")) {
      caps.kv = (req) =>
        suspendOp((tag) => ({ kv: { ...structuredClone(req), tag } }));
    }
    if (target.capsOps.has("crypto")) {
      caps.crypto = (req) =>
        suspendOp((tag) => ({ crypto: { ...structuredClone(req), tag } }));
    }
    Object.freeze(caps);
    try {
      frame.donePromise = Promise.resolve(invoke(target.handle, workingState, entryMsg, caps)).then(
        (result) => ({ kind: "returned", result }),
        (error) => ({ kind: "threw", error }),
      );
    } catch (error) {
      frame.donePromise = Promise.resolve({ kind: "threw", error });
    }
    const outcome = await Promise.race([frame.donePromise, suspendPromise]);
    return { frame, outcome };
  }
  const suspendPromise = new Promise((res) => {
    existingFrame.notifySuspend = res;
  });
  existingFrame.resumeFn(resumePayload);
  const outcome = await Promise.race([existingFrame.donePromise, suspendPromise]);
  return { frame: existingFrame, outcome };
}

async function rebuildPausedFrame(target, saved) {
  let { frame, outcome } = await stepFrame(
    target,
    structuredClone(saved.initialState),
    structuredClone(saved.entryMsg),
    null,
    undefined,
  );
  frame.resumeFn = outcome.resumeFn;
  for (const past of saved.history) {
    ({ frame, outcome } = await stepFrame(target, frame.workingState, null, frame, structuredClone(past)));
    frame.resumeFn = outcome.resumeFn;
    frame.history.push(structuredClone(past));
  }
  return frame;
}

function checkInvariant(target, candidate) {
  if (target.invariant === undefined) return { endedReason: null, ok: true };
  try {
    return { endedReason: null, ok: invoke(target.invariant, structuredClone(candidate)) === true };
  } catch (error) {
    return { endedReason: error instanceof RangeError ? "stack" : "error", ok: false };
  }
}

async function sendAsync(id, target, msg) {
  const preState = target.invariant !== undefined ? structuredClone(target.state) : null;
  const preNextTag = target.nextTag;
  let resumedTag = null;
  let savedSnapshot = null;
  let frame;
  let outcome;

  if (isCapabilityAnswer(target, msg)) {
    resumedTag = msg.tag;
    const existing = target.frames.get(resumedTag);
    if (existing === undefined) {
      target.reason = "error";
      target.frames.clear();
      return ended(id, "error");
    }
    target.frames.delete(resumedTag);
    savedSnapshot = {
      initialState: structuredClone(existing.initialState),
      entryMsg: structuredClone(existing.entryMsg),
      history: structuredClone(existing.history),
    };
    const payload = stripAnswer(msg);
    ({ frame, outcome } = await stepFrame(target, existing.workingState, null, existing, payload));
    frame.history.push(payload);
  } else {
    const working = structuredClone(target.state);
    ({ frame, outcome } = await stepFrame(target, working, structuredClone(msg), null, undefined));
  }

  const rollback = async () => {
    target.state = preState;
    target.nextTag = preNextTag;
    if (resumedTag !== null && savedSnapshot !== null) {
      const restored = await rebuildPausedFrame(target, savedSnapshot);
      target.frames.set(resumedTag, restored);
    }
  };

  if (outcome.kind === "threw") {
    target.reason = outcome.error instanceof RangeError ? "stack" : "error";
    target.frames.clear();
    return ended(id, target.reason);
  }

  if (outcome.kind === "suspended") {
    const inv = checkInvariant(target, frame.workingState);
    if (inv.endedReason !== null) {
      target.reason = inv.endedReason;
      target.frames.clear();
      return ended(id, target.reason);
    }
    if (!inv.ok) {
      await rollback();
      return fail(id, "invariant_violated");
    }
    const nextTagNum = target.nextTag + 1;
    const tag = `__k${nextTagNum}`;
    const effect = outcome.buildEffect(tag);
    target.state = structuredClone(frame.workingState);
    target.nextTag = nextTagNum;
    frame.resumeFn = outcome.resumeFn;
    target.frames.set(tag, frame);
    let line;
    try {
      line = JSON.stringify({ id, reply: jsonValue(effect, false) });
    } catch {
      return fail(id, "bad_reply");
    }
    target.handled += 1;
    return line;
  }

  const { result } = outcome;
  if (!Array.isArray(result)) {
    target.reason = "error";
    target.frames.clear();
    return ended(id, "error");
  }
  const inv = checkInvariant(target, result[0]);
  if (inv.endedReason !== null) {
    target.reason = inv.endedReason;
    target.frames.clear();
    return ended(id, target.reason);
  }
  if (!inv.ok) {
    await rollback();
    return fail(id, "invariant_violated");
  }
  target.state = result[0];
  if (target.frames.size === 0) target.nextTag = 0;
  let line;
  try {
    line = JSON.stringify({ id, reply: jsonValue(result[1], false) });
  } catch {
    return fail(id, "bad_reply");
  }
  target.handled += 1;
  return line;
}

async function send(request) {
  const { id, to } = request;
  if (typeof to !== "string" || !("msg" in request)) return fail(id, "bad_request");
  const target = processes.get(to);
  if (target === undefined) return fail(id, "unknown_name");
  if (target.reason !== null) return ended(id, target.reason);
  const { msg } = request;
  if (target.frames.size > 0 && !isCapabilityAnswer(target, msg)) {
    if (target.pendingTriggers.length >= mailboxLimit) return fail(id, "mailbox_full");
    target.pendingTriggers.push({ id, msg });
    return;
  }
  writeReply(await runTurn(id, target, msg));
  while (target.reason === null && target.frames.size === 0 && target.pendingTriggers.length > 0) {
    const next = target.pendingTriggers.shift();
    writeReply(await runTurn(next.id, target, next.msg));
  }
  if (target.reason !== null) endQueued(target, target.reason);
}

function writeReply(line) {
  if (line !== undefined) process.stdout.write(line + "\n");
}

function endQueued(target, reason) {
  for (const { id } of target.pendingTriggers) writeReply(ended(id, reason));
  target.pendingTriggers.length = 0;
}

async function runTurn(id, target, msg) {
  const at = misfit(target.type, msg);
  if (at !== undefined) return JSON.stringify({ id, error: "bad_message", at });
  if (target.isAsync) return sendAsync(id, target, msg);
  const working = target.invariant !== undefined ? structuredClone(target.state) : target.state;
  let result;
  try {
    result = invoke(target.handle, working, msg);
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
      ok = invoke(target.invariant, structuredClone(result[0]));
    } catch (error) {
      target.reason = error instanceof RangeError ? "stack" : "error";
      return ended(id, target.reason);
    }
    if (ok !== true) return fail(id, "invariant_violated");
  }
  target.state = result[0];
  let line;
  try {
    line = JSON.stringify({ id, reply: jsonValue(result[1], false) });
  } catch {
    return fail(id, "bad_reply");
  }
  target.handled += 1;
  return line;
}

function stop(request) {
  const { id, name } = request;
  if (typeof name !== "string") return fail(id, "bad_request");
  const target = processes.get(name);
  if (target === undefined) return fail(id, "unknown_name");
  endQueued(target, "stopped");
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
    state: target.reason !== null ? "ended" : target.pendingTriggers.length > 0 ? "ready" : "idle",
    cap: null,
    used: null,
    queued: target.pendingTriggers.length,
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
  if (target.pendingTriggers.length > 0) return fail(id, "busy");
  try {
    return JSON.stringify({ id, state: jsonValue(target.state, true) });
  } catch {
    return fail(id, "bad_reply");
  }
}

async function answer(bytes) {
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
const inbox = [];
let draining = false;

async function drain() {
  if (draining) return;
  draining = true;
  while (inbox.length > 0) {
    writeReply(await answer(inbox.shift()));
  }
  draining = false;
}

process.stdin.on("data", (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  let end = pending.indexOf(10);
  while (end !== -1) {
    inbox.push(pending.subarray(0, end));
    pending = pending.subarray(end + 1);
    end = pending.indexOf(10);
  }
  drain();
});
