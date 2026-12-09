import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

const box = process.env.TTS_BOX_V32 ? resolve(process.env.TTS_BOX_V32) : null;
const config = { skip: box === null, timeout: 20_000 };

test("Box Contract v32 documents bridge.json built-in bridges and tts-box cage", () => {
  const text = readFileSync(new URL("boxes.md", import.meta.url), "utf8");
  assert.ok(Number(/^Box contract version: (\d+)$/m.exec(text)?.[1]) >= 32);
  for (const term of [
    "tts-box cage",
    "### 3.11 Zero-glue framework sandboxing",
    "bridge.json",
    "bridge.mjs",
    "\"node-http\"",
    "bridge\\n<lock>\\n<bridge>\\n",
  ]) {
    assert.ok(text.includes(term), term);
  }
});

test("tts-box cage wraps zero-dep Fetch and Node-HTTP apps with zero adapter.mjs and without mutating source", config, (t) => {
  const root = mkdtempSync(join(tmpdir(), "box-v32-cage-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const fetchSrc = join(root, "fetch-app");
  mkdirSync(fetchSrc, { recursive: true });
  writeFileSync(
    join(fetchSrc, "package.json"),
    JSON.stringify({ name: "demo-fetch", type: "module", main: "server.mjs" }),
  );
  writeFileSync(
    join(fetchSrc, "server.mjs"),
    `export default {
  async fetch(req) {
    const url = new URL(req.url);
    return new Response(JSON.stringify({ path: url.pathname, ok: true }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  },
};
`,
  );

  const fetchOut = join(root, "fetch-caged");
  const fetchRes = spawnSync(box, ["cage", fetchSrc, `--out=${fetchOut}`, "--no-install"], {
    encoding: "utf8",
    timeout: 15_000,
  });
  assert.equal(fetchRes.status, 0, fetchRes.stderr || fetchRes.stdout);
  assert.equal(existsSync(join(fetchOut, "box", "adapter.mjs")), false);
  assert.equal(existsSync(join(fetchOut, "box", "bridge.json")), true);
  assert.equal(existsSync(join(fetchSrc, ".tts-cage")), false);
  const fetchBridge = JSON.parse(readFileSync(join(fetchOut, "box", "bridge.json"), "utf8"));
  assert.equal(fetchBridge.kind, "fetch");

  const nodeSrc = join(root, "node-app");
  mkdirSync(nodeSrc, { recursive: true });
  writeFileSync(
    join(nodeSrc, "package.json"),
    JSON.stringify({ name: "demo-node", type: "module", main: "index.mjs" }),
  );
  writeFileSync(
    join(nodeSrc, "index.mjs"),
    `export default function app(req, res) {
  res.setHeader("set-cookie", ["a=1", "b=2"]);
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify({ method: req.method, url: req.url }));
}
`,
  );

  const nodeOut = join(root, "node-caged");
  const nodeRes = spawnSync(box, ["cage", nodeSrc, `--out=${nodeOut}`, "--no-install"], {
    encoding: "utf8",
    timeout: 15_000,
  });
  assert.equal(nodeRes.status, 0, nodeRes.stderr || nodeRes.stdout);
  assert.equal(existsSync(join(nodeOut, "box", "adapter.mjs")), false);
  const nodeBridge = JSON.parse(readFileSync(join(nodeOut, "box", "bridge.json"), "utf8"));
  assert.equal(nodeBridge.kind, "node-http");

  const honoInit = join(root, "init-hono");
  const initRes = spawnSync(box, ["init", honoInit, "--template=hono"], {
    encoding: "utf8",
    timeout: 10_000,
  });
  assert.equal(initRes.status, 0, initRes.stderr || initRes.stdout);
  assert.equal(existsSync(join(honoInit, "box", "adapter.mjs")), false);
  assert.equal(existsSync(join(honoInit, "box", "bridge.json")), true);
});
