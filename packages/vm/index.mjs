import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));

const PLATFORM_PKGS = {
  "darwin-arm64": "@trusted-ts/vm-darwin-arm64",
  "linux-x64": "@trusted-ts/vm-linux-x64-gnu",
  "linux-arm64": "@trusted-ts/vm-linux-arm64-gnu",
};

let cachedNative = null;

function loadNative() {
  if (cachedNative !== null) {
    return cachedNative;
  }
  const override = process.env.TTS_VM_NATIVE_PATH;
  if (override) {
    const mod = { exports: {} };
    process.dlopen(mod, resolve(override));
    cachedNative = mod.exports;
    return cachedNative;
  }
  const key = `${process.platform}-${process.arch}`;
  const pkg = PLATFORM_PKGS[key];
  if (pkg) {
    try {
      cachedNative = require(pkg);
      return cachedNative;
    } catch {
    }
  }
  const packaged = join(here, "native", "index.node");
  if (existsSync(packaged)) {
    const mod = { exports: {} };
    process.dlopen(mod, packaged);
    cachedNative = mod.exports;
    return cachedNative;
  }
  const ext = process.platform === "darwin" ? "dylib" : "so";
  for (const profile of ["release-napi", "release", "debug"]) {
    const candidate = join(here, "native", "target", profile, `libtts_napi.${ext}`);
    if (existsSync(candidate)) {
      const mod = { exports: {} };
      process.dlopen(mod, candidate);
      cachedNative = mod.exports;
      return cachedNative;
    }
  }
  throw new Error(
    `Unable to load @trusted-ts/vm native addon for ${key}; set TTS_VM_NATIVE_PATH or build packages/vm/native`,
  );
}

function combineSource(prelude, code) {
  if (!prelude) {
    return code;
  }
  return prelude.endsWith("\n") ? `${prelude}${code}` : `${prelude}\n${code}`;
}

function buildNativeOptions(options = {}) {
  const limits = options.limits ?? {};
  const out = {};
  const capBytes = options.capBytes ?? limits.capBytes;
  const allocLimit = options.allocLimit ?? limits.allocLimit;
  const depthLimit = options.depthLimit ?? limits.depthLimit;
  const fuelLimit = options.fuelLimit ?? limits.fuelLimit;
  const jsonDepth = options.jsonDepth ?? limits.jsonDepth;
  const maxResultBytes = options.maxResultBytes ?? limits.maxResultBytes;
  if (capBytes !== undefined) out.capBytes = capBytes;
  if (allocLimit !== undefined) out.allocLimit = allocLimit;
  if (depthLimit !== undefined) out.depthLimit = depthLimit;
  if (fuelLimit !== undefined) out.fuelLimit = fuelLimit;
  if (jsonDepth !== undefined) out.jsonDepth = jsonDepth;
  if (maxResultBytes !== undefined) out.maxResultBytes = maxResultBytes;
  if (options.typecheck !== undefined) out.typecheck = options.typecheck;
  if (options.allowReplyLabels !== undefined) out.allowReplyLabels = options.allowReplyLabels;
  if (options.taintPolicy !== undefined) out.taintPolicy = options.taintPolicy;
  return JSON.stringify(out);
}

function encodeJson(value) {
  const encoded = JSON.stringify(value === undefined ? null : value);
  return encoded === undefined ? "null" : encoded;
}

export function evalTs(code, options = {}) {
  const native = loadNative();
  const source = combineSource(options.prelude, code);
  const raw = native.evalSync(source, encodeJson(options.input), buildNativeOptions(options));
  return JSON.parse(raw);
}

export async function runCodeMode(options) {
  const native = loadNative();
  const { code, input, prelude, tools = {} } = options;
  const source = combineSource(prelude, code);
  const compiled = native.compile(source, buildNativeOptions(options));
  if (typeof compiled === "string") {
    return JSON.parse(compiled);
  }
  const started = native.sessionStart(compiled, encodeJson(input));
  const handle = started.handle;
  try {
    let step = JSON.parse(started.step);
    while (step.kind === "call") {
      const fn = Object.hasOwn(tools, step.cap) ? tools[step.cap] : undefined;
      if (typeof fn !== "function") {
        step = JSON.parse(native.sessionResume(handle, `unknown tool: ${step.cap}`, "error"));
        continue;
      }
      try {
        const answer = await fn(...step.args);
        step = JSON.parse(native.sessionResume(handle, encodeJson(answer), "ok"));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        step = JSON.parse(native.sessionResume(handle, msg, "error"));
      }
    }
    if (step.kind === "returned") {
      return {
        ok: true,
        result: step.result,
        fuelUsed: step.fuelUsed,
        peakBytes: step.peakBytes,
      };
    }
    return {
      ok: false,
      error: step.error,
      code: step.code,
      fuelUsed: step.fuelUsed,
      peakBytes: step.peakBytes,
    };
  } finally {
    if (handle !== undefined) {
      native.sessionClose(handle);
    }
  }
}
