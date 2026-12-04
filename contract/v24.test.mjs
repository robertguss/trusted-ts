import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { messageType, misfit } from "./fits.mjs";
import { runScript } from "./session.mjs";

const driver = fileURLToPath(new URL("./node-driver.mjs", import.meta.url));
const actor = (type, decls = "") => `${decls}
export const start = 0;
export function handle(state: number, msg: ${type}) { return [state, msg]; }
`;

test("generic wire schemas specialize independently and expand interface parents", () => {
  const type = messageType(actor("{ text: Box<string>; number: Box<number> }", `
interface Base<T> { "content-type": T }
interface Box<T> extends Base<T> { item: T }
`));
  assert.equal(misfit(type, { text: { "content-type": "json", item: "one" }, number: { "content-type": 1, item: 2 } }), undefined);
  assert.deepEqual(misfit(type, { text: { "content-type": "json", item: "one" }, number: { "content-type": 1, item: "two" } }), ["number", "item"]);
  assert.throws(() => messageType(actor("Loop<string>", "type Loop<T> = Loop<T[]>;")), /depth 16/);
  const identity = (n) => actor(`${"Id<".repeat(n)}number${">".repeat(n)}`, "type Id<T> = T;");
  assert.equal(misfit(messageType(identity(16)), 7), undefined);
  assert.throws(() => messageType(identity(17)), /depth 16/);
});

test("open wire objects validate extras at the object and reject overlapping branches", () => {
  const type = messageType(actor("{ data: Record<string, { value: number }> }"));
  assert.equal(misfit(type, { data: {} }), undefined);
  assert.equal(misfit(type, { data: { a: { value: 1 } } }), undefined);
  assert.deepEqual(misfit(type, { data: { sender: { value: false } } }), ["data"]);
  assert.deepEqual(misfit(type, JSON.parse('{"data":{"__proto__":{"value":1}}}')), ["data"]);
  assert.deepEqual(misfit(type, JSON.parse('{"data":{"__tts_map":[]}}')), ["data"]);
  assert.throws(() => messageType(actor("Record<string, number> | Record<string, string>")), /not apart/);
});

test("snapshot collections round-trip in order and stay out of replies", async () => {
  const dir = mkdtempSync(join(tmpdir(), "tts-v24-"));
  try {
    const file = join(dir, "collections.ts");
    writeFileSync(file, `
type State = { map: Map<string, number | null | undefined>; set: Set<string> };
export const start: State = { map: new Map(), set: new Set() };
export function handle(state: State, msg: "keys" | "collection") {
  if (msg === "collection") return [state, state.map];
  return [state, Array.from(state.map.keys())];
}
`);
    const requests = [
      { id: 1, op: "spawn", kind: "collections", name: "c", state: { map: { __tts_map: [["b", 2], ["a", null], ["b"]] }, set: { __tts_set: ["z", "y", "z"] } } },
      { id: 2, op: "snapshot", name: "c" },
      { id: 3, op: "send", to: "c", msg: "keys" },
      { id: 4, op: "send", to: "c", msg: "collection" },
      { id: 5, op: "spawn", kind: "collections", name: "d", state: { __tts_map: [["bad", 1, 2]] } },
    ];
    const expected = [
      { id: 1, ok: true },
      { id: 2, state: { map: { __tts_map: [["b"], ["a", null]] }, set: { __tts_set: ["z", "y"] } } },
      { id: 3, reply: ["b", "a"] },
      { id: 4, error: "bad_reply" },
      { id: 5, error: "bad_request" },
    ];
    for (const command of [`node ${driver}`, process.env.TTS_V24_ENGINE].filter(Boolean)) {
      const actual = await runScript(command, [file], requests.map((request) => JSON.stringify(request)));
      assert.deepEqual(actual, expected.map((reply) => JSON.stringify(reply)), command);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("comparison reads preserve own prototype-named fields", async () => {
  const dir = mkdtempSync(join(tmpdir(), "tts-v24-own-"));
  try {
    const file = join(dir, "own.ts");
    writeFileSync(file, `
type Msg = { entry: { toString?: number } };
export const start = 0;
export function handle(state: number, msg: Msg) {
  const keys = [10, 20].keys();
  return [state, ["toString" in msg.entry, msg.entry.toString, keys, keys]];
}
`);
    const requests = [
      '{"id":1,"op":"spawn","kind":"own","name":"p"}',
      '{"id":2,"op":"send","to":"p","msg":{"entry":{}}}',
      '{"id":3,"op":"send","to":"p","msg":{"entry":{"toString":7}}}',
    ];
    const actual = await runScript(`node ${driver}`, [file], requests);
    assert.deepEqual(actual, ['{"id":1,"ok":true}', '{"id":2,"reply":[false,null,[0,1],[0,1]]}', '{"id":3,"reply":[true,7,[0,1],[0,1]]}']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("snapshot refuses raw envelope keys without changing send replies", async () => {
  const dir = mkdtempSync(join(tmpdir(), "tts-v24-raw-"));
  try {
    const file = join(dir, "raw.ts");
    writeFileSync(file, `export const start = null;
export function handle(s: unknown, msg: {__tts_set: string[]}) { return [[msg], msg]; }
`);
    const requests = [
      '{"id":1,"op":"spawn","kind":"raw","name":"p"}',
      '{"id":2,"op":"send","to":"p","msg":{"__tts_set":["a"]}}',
      '{"id":3,"op":"snapshot","name":"p"}',
    ];
    for (const command of [`node ${driver}`, process.env.TTS_V24_ENGINE].filter(Boolean)) {
      assert.deepEqual(await runScript(command, [file], requests), [
        '{"id":1,"ok":true}', '{"id":2,"reply":{"__tts_set":["a"]}}', '{"id":3,"error":"bad_reply"}',
      ]);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
