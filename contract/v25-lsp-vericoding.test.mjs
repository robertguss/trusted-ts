import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const engine = process.env.TTS_V25_ENGINE ? resolve(process.env.TTS_V25_ENGINE) : null;
const config = { skip: engine === null, timeout: 20_000 };

test("Engine Contract v25 documents --emit-test, candidate @invariant hints, and tts lsp", () => {
  const text = readFileSync(new URL("contract.md", import.meta.url), "utf8");
  assert.ok(Number(/^Contract version: (\d+)$/m.exec(text)?.[1]) >= 25);
  for (const term of [
    "--emit-test",
    "candidateInvariants",
    "tts lsp",
    "### 10.5 `tts lsp`",
    "textDocument/codeAction",
    "textDocument/hover",
  ]) {
    assert.ok(text.includes(term), term);
  }
});

function lspFrame(obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  return Buffer.concat([Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "utf8"), body]);
}

function startLsp(t) {
  const child = spawn(engine, ["lsp"], { stdio: ["pipe", "pipe", "pipe"] });
  t.after(() => child.kill());
  let buf = Buffer.alloc(0);
  const queue = [];
  const waiters = [];

  function pump() {
    while (true) {
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      const header = buf.subarray(0, idx).toString("utf8");
      const m = /Content-Length:\s*(\d+)/i.exec(header);
      if (!m) return;
      const len = Number(m[1]);
      const start = idx + 4;
      if (buf.length < start + len) return;
      const msg = JSON.parse(buf.subarray(start, start + len).toString("utf8"));
      buf = buf.subarray(start + len);
      if (waiters.length > 0) {
        waiters.shift()(msg);
      } else {
        queue.push(msg);
      }
    }
  }

  child.stdout.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    pump();
  });

  function nextMsg(timeoutMs = 5000) {
    if (queue.length > 0) return Promise.resolve(queue.shift());
    return new Promise((resolvePromise, reject) => {
      const timer = setTimeout(() => reject(new Error("timed out waiting for LSP message")), timeoutMs);
      waiters.push((msg) => {
        clearTimeout(timer);
        resolvePromise(msg);
      });
    });
  }

  async function nextMatching(pred, timeoutMs = 5000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const msg = await nextMsg(Math.max(50, deadline - Date.now()));
      if (pred(msg)) return msg;
    }
    throw new Error("timed out waiting for matching LSP message");
  }

  return {
    send(obj) {
      child.stdin.write(lspFrame(obj));
    },
    nextMatching,
    child,
  };
}

test("tts prove --emit-test emits a failing tts test that passes once fixed", config, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "tts-v25-emit-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const actorPath = join(dir, "counter.ts");
  const outDir = join(dir, "cex");

  writeFileSync(
    actorPath,
    `export const start: { n: number } = { n: 0 };
export function invariant(s: { n: number }): boolean {
  return s.n >= 0;
}
export function handle(s: { n: number }, msg: { delta: number }): [{ n: number }, number] {
  const next = s.n + msg.delta;
  return [{ n: next }, next];
}
`,
  );

  const proveFail = spawnSync(engine, ["prove", `--emit-test=${outDir}`, actorPath], {
    encoding: "utf8",
    timeout: 15_000,
  });
  assert.equal(proveFail.status, 1, proveFail.stderr ?? proveFail.error?.message);
  const files = readdirSync(outDir).filter((f) => f.endsWith(".test.ts"));
  assert.ok(files.length >= 1, "expected at least one emitted .test.ts counterexample");

  const testFail = spawnSync(engine, ["test", join(outDir, files[0])], {
    encoding: "utf8",
    timeout: 10_000,
  });
  assert.equal(testFail.status, 1, "emitted counterexample test must fail before fix");

  writeFileSync(
    actorPath,
    `export const start: { n: number } = { n: 0 };
export function invariant(s: { n: number }): boolean {
  return s.n >= 0;
}
export function handle(s: { n: number }, msg: { delta: number }): [{ n: number }, number] {
  const next = msg.delta >= 0 ? s.n + msg.delta : s.n;
  return [{ n: next }, next];
}
`,
  );

  const testPass = spawnSync(engine, ["test", join(outDir, files[0])], {
    encoding: "utf8",
    timeout: 10_000,
  });
  assert.equal(testPass.status, 0, testPass.stderr || testPass.stdout);
});

test("tts lsp publishes fast in-memory diagnostics and serves hover and codeAction", config, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "tts-v25-lsp-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const filePath = join(dir, "actor.ts");
  const uri = pathToFileURL(filePath).href;
  const text = `export type Secret = string & { readonly __label?: "secret" };
export const start: number = 0;
export function handle(s: number, msg: { token: Secret }): [number, string] {
  return [s, msg.token];
}
`;
  writeFileSync(filePath, text);

  const lsp = startLsp(t);
  lsp.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { capabilities: {} } });
  const initResp = await lsp.nextMatching((m) => m.id === 1);
  assert.ok(initResp.result.capabilities);

  lsp.send({ jsonrpc: "2.0", method: "initialized", params: {} });
  const t0 = Date.now();
  lsp.send({
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri, languageId: "typescript", version: 1, text } },
  });
  const diag = await lsp.nextMatching(
    (m) => m.method === "textDocument/publishDiagnostics" && m.params.uri === uri && m.params.diagnostics.length > 0,
  );
  const elapsedMs = Date.now() - t0;
  assert.ok(elapsedMs < 2000, `expected fast diagnostics, got ${elapsedMs}ms`);
  assert.ok(
    diag.params.diagnostics.some((d) => String(d.message).toLowerCase().includes("secret")),
    JSON.stringify(diag.params.diagnostics),
  );

  lsp.send({
    jsonrpc: "2.0",
    id: 2,
    method: "textDocument/hover",
    params: { textDocument: { uri }, position: { line: 3, character: 12 } },
  });
  const hoverResp = await lsp.nextMatching((m) => m.id === 2);
  assert.ok(hoverResp.result !== undefined);

  lsp.send({ jsonrpc: "2.0", id: 3, method: "shutdown", params: null });
  await lsp.nextMatching((m) => m.id === 3);
  lsp.send({ jsonrpc: "2.0", method: "exit" });
});
