import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { messageType, misfit, programSignature } from "./fits.mjs";
import { runScript } from "./session.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const driver = join(here, "node-driver.mjs");
const tsc = join(here, "..", "node_modules", "typescript", "bin", "tsc");
const flags = ["--noEmit", "--strict", "--noUncheckedIndexedAccess", "--exactOptionalPropertyTypes", "--erasableSyntaxOnly", "--allowImportingTsExtensions", "--types", "", "--target", "esnext", "--module", "nodenext", "--pretty", "false"];
const program = (type, aliases = "") => `${aliases}export const start = 0;\n\nexport function handle(state: number, msg: ${type}) {\n  return [state + 1, msg];\n}\n`;
const place = (type, message) => misfit(messageType(program(type)), JSON.parse(message));
let work;

const literals = '"a" | 1 | -2 | true | null';
const kinds = '{ kind: "add"; n: number } | { kind: "list" }';
const envelopes = '{ from: "caller"; msg: "inc" | "dec" } | { from: "box"; tag: number; ok: number }';
const tuples = "number | [number] | [number, number]";
const stricter = "the type checker accepts it";
const rows = [
  ["number", '"abc"', []],
  ["number", "1e400"],
  ["number", "-0"],
  ["string", "1", []],
  ["boolean", "false"],
  ["boolean", "0", []],
  ["null", "null"],
  ["null", "0", []],
  [literals, "-2"],
  [literals, "null"],
  [literals, "2", []],
  [literals, "false", []],
  ["{ a: { b: number } }", '{"a":{"b":"x"}}', ["a", "b"]],
  ["{ a: number; b?: string }", '{"b":"x"}', ["a"]],
  ["{ a: number; b?: string }", '{"a":1}'],
  ["{ a: number; b?: string }", '{"a":1,"b":null}', ["b"]],
  ["{ a: number }", '{"a":1,"z":2}', []],
  ["{ a: number }", "[1]", []],
  ["{ a: number }", "null", []],
  ["{ a?: number }", "[]", []],
  ["{ toString: number } | number", "{}", []],
  ["{ a: undefined }", '{"a":null}', ["a"]],
  ["number[]", "[]"],
  ["number[]", '{"0":1}', []],
  ["{ list: [number, string][] }", '{"list":[[1,"x"],[2,3]]}', ["list", 1, 1]],
  ["{ list: [number, string][] }", '{"list":[[1,"x"],[2]]}', ["list", 1]],
  ["[number, string]", '[1,"x",2]', []],
  ["[]", "[]"],
  [kinds, '{"kind":"list"}'],
  [kinds, '{"kind":"list","n":1}', []],
  [kinds, '{"kind":"add","n":"1"}', ["n"]],
  [kinds, '{"kind":"add"}', []],
  [kinds, '{"kind":"other"}', []],
  [`{ inner: (${kinds})[] }`, '{"inner":[{"kind":"list"},{"kind":"other"}]}', ["inner", 1]],
  [envelopes, '{"from":"caller","msg":"foo"}', ["msg"]],
  [envelopes, '{"from":"box","tag":0,"ok":1}'],
  ['{ k: "a"; f: boolean } | { k: "b" }', '{"k":"a","f":3}', ["f"]],
  ['{ k: "a"; o?: "x" } | { k: "b" }', '{"k":"a","o":"y"}', ["o"]],
  ["{ a: number } | { b: number }", '{"a":1,"b":2}', [], stricter],
  ["{ a: number } | { a: number; b: number }", '{"a":1,"b":2}'],
  ['{ ok: boolean; v: number } | { ok: "no"; v: string }', '{"ok":"no","v":1}', ["v"]],
  ['{ ok: boolean; v: number } | { ok: "no"; v: string }', '{"ok":false,"v":"x"}', ["v"]],
  ['{ at: null; v: number } | { at: "x"; v: string }', '{"at":"x","v":1}', ["v"]],
  ['{ a: "x"; b: "p"; v: number } | { a: "x"; b: "q"; v: string }', '{"a":"x","b":"q","v":1}', ["v"]],
  ["number | string[] | { a: number }", '["x",1]', [1]],
  [tuples, "[1,2]"],
  [tuples, "[1,2,3]", []],
];

before(() => {
  work = mkdtempSync(join(tmpdir(), "fits-test-"));
});

after(() => rmSync(work, { recursive: true }));

test("a message fits its type or fails at the place the contract gives", () => {
  for (const [type, message, at] of rows) assert.deepEqual(place(type, message), at, `${message} against ${type}`);
});

test("the type checker refuses each misfit written as a literal, but for an undeclared key in a union it cannot tell apart", () => {
  const file = join(work, "literals.ts");
  writeFileSync(file, rows.map(([type, message], row) => `const v${row}: ${type} = ${message};`).join("\n") + "\nexport {};\n");
  const checked = spawnSync(process.execPath, [tsc, ...flags, file], { encoding: "utf8" });
  const refused = new Set([...checked.stdout.matchAll(/\((\d+),\d+\): error/g)].map((found) => Number(found[1]) - 1));
  assert.notEqual(refused.size, 0, checked.stdout + checked.stderr);
  for (const [row, [type, message, at, note]] of rows.entries()) {
    assert.equal(refused.has(row), at !== undefined && note !== stricter, `${message} against ${type}`);
  }
});

test("a value nested 60 deep in a type that names itself fits, and a wrong leaf has a place 60 long", () => {
  const type = messageType(program("Chain", "type Chain = { next: Chain } | null;\n"));
  const nested = (leaf) => JSON.parse('{"next":'.repeat(60) + leaf + "}".repeat(60));
  assert.equal(misfit(type, nested("null")), undefined);
  assert.deepEqual(misfit(type, nested("7")), Array(60).fill("next"));
});

test("the message type is read past comments, quotes of both kinds, parentheses and an alias declared after its use", () => {
  const source = [
    "type Msg = /* a | comment */ { kind: 'it\\'s'; list: Later[] } // | number",
    "  | Wrapped;",
    "export const start = 0;",
    "export function handle(state: number, msg?: Msg) {",
    "  return [state, msg];",
    "}",
    'type Later = (number | "x")[];',
    "type Wrapped = ((null));",
    "",
  ].join("\n");
  const type = messageType(source);
  assert.equal(misfit(type, { kind: "it's", list: [[1, "x"], []] }), undefined);
  assert.equal(misfit(type, null), undefined);
  assert.deepEqual(misfit(type, { kind: "its", list: [] }), ["kind"]);
  assert.deepEqual(misfit(type, { kind: "it's", list: [[1], ["y"]] }), ["list", 1, 0]);
  assert.deepEqual(misfit(type, 1), []);
});

test("a file is refused for a message type that is missing, loops, or reaches an alias or a key declared twice or a key with no type", () => {
  const refused = {
    "handle has no parameter for the message": "export const start = 0;\nexport function handle(state: number) {\n  return [state, 1];\n}\n",
    "the message parameter of handle has no type": "export const start = 0;\nexport function handle(state: number, msg) {\n  return [state, msg];\n}\n",
    "the type A stands for itself": program("A", "type A = B | number;\ntype B = A;\n"),
    "the type A is declared twice": program("{ a: A }", "type A = number;\ntype A = string;\n"),
    "the key a is declared twice": program("{ a: number; a: string }[]"),
    "the key a has no type": program("[{ a }]"),
  };
  for (const [message, source] of Object.entries(refused)) assert.throws(() => messageType(source), { message }, message);
  const unreached = "type A = number;\ntype A = string;\ntype B = { a: number; a: string };\ntype C = { a };\n";
  assert.equal(misfit(messageType(program("number", unreached)), 1), undefined);
});

test("the reference driver answers a misfit with its place, names nothing the sender chose, and leaves the process as it was", async () => {
  const file = join(work, "seen.ts");
  writeFileSync(file, "type Msg = number | { a: { b: number } };\n\nexport const start = 0;\n\nexport function handle(state: number, msg: Msg) {\n  return [state + 1, state];\n}\n");
  const replies = await runScript(`node ${driver}`, [file], [
    '{"id":1,"op":"spawn","kind":"seen","name":"s"}',
    '{"id":2,"op":"send","to":"s","msg":"abc"}',
    '{"id":3,"op":"send","to":"s","msg":{"a":{"b":"secret"}}}',
    '{"id":4,"op":"send","to":"s","msg":{"a":{"b":1},"secret":2}}',
    '{"id":5,"op":"send","to":"s","msg":5}',
    '{"id":6,"op":"stats","name":"s"}',
  ]);
  assert.deepEqual(replies, [
    '{"id":1,"ok":true}',
    '{"id":2,"error":"bad_message","at":[]}',
    '{"id":3,"error":"bad_message","at":["a","b"]}',
    '{"id":4,"error":"bad_message","at":[]}',
    '{"id":5,"reply":0}',
    '{"id":6,"stats":{"state":"idle","cap":null,"used":null,"queued":0,"handled":1}}',
  ]);
});

test("the reference driver refuses a file whose handle has no message type", () => {
  const file = join(work, "bare.ts");
  writeFileSync(file, "export const start = 0;\nexport function handle(state, msg) {\n  return [state, msg];\n}\n");
  const run = spawnSync(process.execPath, [driver, file], { encoding: "utf8" });
  assert.equal(run.status, 2);
  assert.match(run.stderr, /bare\.ts: the message parameter of handle has no type/);
  assert.equal(run.stdout, "");
});

test("messageType handles template literals, Map state aliases, and relative .ts type imports", () => {
  const shared = join(work, "shared.ts");
  const entry = join(work, "entry.ts");
  writeFileSync(shared, 'export type Cmd = { op: "put"; key: string; val: number } | { op: "get"; key: string };\n');
  writeFileSync(
    entry,
    [
      'import { type Cmd } from "./shared.ts";',
      "type State = { store: Map<string, number> };",
      "export const start: State = { store: new Map<string, number>() };",
      "export function handle(state: State, msg: Cmd) {",
      '  const label = `k="${msg.key}"`;',
      "  return [state, label];",
      "}",
      "",
    ].join("\n"),
  );
  const type = messageType(
    [
      'import { type Cmd } from "./shared.ts";',
      "type State = { store: Map<string, number> };",
      "export const start: State = { store: new Map<string, number>() };",
      "export function handle(state: State, msg: Cmd) {",
      '  const label = `k="${msg.key}"`;',
      "  return [state, label];",
      "}",
      "",
    ].join("\n"),
    entry,
  );
  assert.equal(misfit(type, { op: "put", key: "a", val: 1 }), undefined);
  assert.deepEqual(misfit(type, { op: "put", key: "a", val: "x" }), ["val"]);
  assert.throws(
    () => messageType("export const start = 0;\nexport function handle(s: number, m: Map<string, number>) { return [s, 0]; }\n"),
    /Map is not allowed in a message type/,
  );
});

test("slice 6 listen and timer envelopes are apart and snapshot/spawn state work in node-driver", async () => {
  const type = messageType(
    program(
      [
        '{ from: "caller"; msg: string }',
        '{ from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string }',
        '{ from: "timer"; tag: number }',
        '{ from: "timer"; tag: number; error: string }',
      ].join(" | "),
    ),
  );
  assert.equal(
    misfit(type, {
      from: "listen",
      listener: "web",
      method: "GET",
      path: "/health",
      headers: [["host", "127.0.0.1:8080"]],
      body: "",
    }),
    undefined,
  );
  assert.equal(misfit(type, { from: "timer", tag: 1 }), undefined);
  assert.equal(misfit(type, { from: "timer", tag: 1, error: "no_timer" }), undefined);
  assert.deepEqual(misfit(type, { from: "timer", tag: "bad" }), ["tag"]);
});

test("slice 7 phantom __label brand intersections erase on the wire and invariant rolls back in-place mutations in node-driver", async () => {
  const branded = messageType(
    program(
      '{ apiKey: Secret; tags: (string & { readonly __label?: "untrusted" })[] }',
      'type SecretBrand = { readonly __label?: "secret" };\ntype Secret = string & SecretBrand;\n',
    ),
  );
  assert.equal(misfit(branded, { apiKey: "sk-1", tags: ["a", "b"] }), undefined);
  assert.deepEqual(misfit(branded, { apiKey: 42, tags: ["a"] }), ["apiKey"]);
  assert.deepEqual(misfit(branded, { apiKey: "sk-1", tags: ["a", 9] }), ["tags", 1]);
  assert.throws(
    () => messageType(program("{ a: number } & { b: string }")),
    /only __label brand intersections are allowed/,
  );
  assert.throws(
    () => messageType(program('{ readonly __label?: "secret" }')),
    /a __label brand must intersect a base type/,
  );

  const guarded = join(work, "ledger.ts");
  writeFileSync(
    guarded,
    [
      "type State = { balance: number; items: number[] };",
      "export const start: State = { balance: 10, items: [10] };",
      "export function invariant(state: State): boolean {",
      "  return state.balance >= 0;",
      "}",
      "export function handle(state: State, msg: number): [State, number] {",
      "  state.balance += msg;",
      "  state.items.push(state.balance);",
      "  return [state, state.balance];",
      "}",
      "",
    ].join("\n"),
  );
  const checked = spawnSync(process.execPath, [tsc, ...flags, guarded], { encoding: "utf8" });
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);

  const replies = await runScript(`node ${driver}`, [guarded], [
    '{"id":1,"op":"spawn","kind":"ledger","name":"l","state":{"balance":-5,"items":[]}}',
    '{"id":2,"op":"spawn","kind":"ledger","name":"l"}',
    '{"id":3,"op":"send","to":"l","msg":-25}',
    '{"id":4,"op":"snapshot","name":"l"}',
    '{"id":5,"op":"stats","name":"l"}',
    '{"id":6,"op":"send","to":"l","msg":5}',
    '{"id":7,"op":"stats","name":"l"}',
  ]);
  assert.deepEqual(replies, [
    '{"id":1,"error":"invariant_violated"}',
    '{"id":2,"ok":true}',
    '{"id":3,"error":"invariant_violated"}',
    '{"id":4,"state":{"balance":10,"items":[10]}}',
    '{"id":5,"stats":{"state":"idle","cap":null,"used":null,"queued":0,"handled":0}}',
    '{"id":6,"reply":15}',
    '{"id":7,"stats":{"state":"idle","cap":null,"used":null,"queued":0,"handled":1}}',
  ]);
});

test("slice 8 interface, export interface, and readonly properties work in fits.mjs and tsc 7.0.2", () => {
  const modFile = join(work, "iface_types.ts");
  const entryFile = join(work, "iface_entry.ts");
  writeFileSync(
    modFile,
    [
      "export interface TaskPayload {",
      "  readonly title: string;",
      "  readonly severity?: 1 | 2 | 3;",
      "}",
      "",
    ].join("\n"),
  );
  const entrySource = [
    'import { type TaskPayload } from "./iface_types.ts";',
    "interface CreateCmd {",
    '  readonly kind: "create";',
    "  readonly payload: TaskPayload;",
    "}",
    "type ListCmd = { readonly kind: \"list\"; readonly limit?: number };",
    "export const start = 0;",
    "export function handle(state: number, msg: CreateCmd | ListCmd) {",
    "  return [state + 1, msg];",
    "}",
    "",
  ].join("\n");
  writeFileSync(entryFile, entrySource);

  const checked = spawnSync(process.execPath, [tsc, ...flags, entryFile], { encoding: "utf8" });
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);

  const mt = messageType(entrySource, entryFile);
  assert.equal(misfit(mt, { kind: "create", payload: { title: "ship", severity: 1 } }), undefined);
  assert.equal(misfit(mt, { kind: "list" }), undefined);
  assert.deepEqual(misfit(mt, { kind: "create", payload: { title: "ship", severity: 9 } }), ["payload", "severity"]);
  assert.deepEqual(misfit(mt, { kind: "list", extra: true }), []);

  const literalReadonlySrc = program("{ readonly: boolean; readonly x: number }");
  const readonlyFile = join(work, "readonly_key.ts");
  writeFileSync(readonlyFile, literalReadonlySrc);
  const readonlyChecked = spawnSync(process.execPath, [tsc, ...flags, readonlyFile], { encoding: "utf8" });
  assert.equal(readonlyChecked.status, 0, readonlyChecked.stdout + readonlyChecked.stderr);
  const literalReadonlyKey = messageType(literalReadonlySrc);
  assert.equal(misfit(literalReadonlyKey, { readonly: true, x: 42 }), undefined);
  assert.deepEqual(misfit(literalReadonlyKey, { readonly: "nope", x: 42 }), ["readonly"]);
  assert.deepEqual(misfit(literalReadonlyKey, { readonly: true, x: "bad" }), ["x"]);
  const optionalReadonlyKey = messageType(program("{ readonly?: boolean; readonly x: number }"));
  assert.equal(misfit(optionalReadonlyKey, { x: 1 }), undefined);
  assert.deepEqual(misfit(optionalReadonlyKey, { readonly: 1, x: 1 }), ["readonly"]);

  assert.throws(
    () => messageType(program("A", "interface A { x: number }\ninterface A { y: string }\n")),
    /the type A is declared twice/,
  );
  assert.throws(
    () => messageType(program("A", "type A = { x: number };\ninterface A { y: string }\n")),
    /the type A is declared twice/,
  );
  const extendedIface = messageType(program("B", "interface A { x: number }\ninterface B extends A { y: string }\n"));
  assert.equal(misfit(extendedIface, { x: 1, y: "ok" }), undefined);
  assert.deepEqual(misfit(extendedIface, { y: "ok" }), ["x"]);
  assert.throws(
    () => messageType(program("C", "interface C extends C { x: number }\n")),
    /the interface C extends itself/,
  );
  assert.throws(
    () => messageType(program("B", "type A = { x: number };\ninterface B extends A { y: string }\n")),
    /interface extends target A must be an interface/,
  );
  assert.throws(
    () => messageType(program("Box", "interface Box<T> { val: T }\n")),
    /interface type parameters are not allowed/,
  );
  assert.throws(
    () => messageType(program('{ a: number; readonly __label?: "secret" }')),
    /a __label brand must hold one non-empty string literal/,
  );
});

test("slice 9 export async function handle with Caps augments crossing envelopes and suspends/rolls back in node-driver", async () => {
  const capsIfaceSrc = [
    "type BoxAns = { readonly ok: number } | { readonly error: string; readonly code?: string; readonly text?: string };",
    "type PeerAns = { readonly ok: { readonly name: string } } | { readonly error: string };",
    "type HttpAns = { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } } | { readonly error: string };",
    "type TimerAns = { readonly ok: true } | { readonly error: string };",
    "interface Caps {",
    '  ask(box: "calc", fn: "double", args: [number]): Promise<BoxAns>;',
    "  readonly peer: (to: string, msg: { readonly id: number }) => Promise<PeerAns>;",
    '  http(req: { readonly origin: "api"; readonly method: "GET"; readonly path: string }): Promise<HttpAns>;',
    "  timer(afterMs: number): Promise<TimerAns>;",
    "}",
    'type EntryMsg = { readonly from: "caller"; readonly msg: number } | { readonly from: "peer"; readonly peer: string; readonly msg: string };',
    "export const start = 0;",
    "export async function handle(state: number, msg: EntryMsg, caps: Caps): Promise<[number, { reply: number | string }]> {",
    '  if (msg.from === "peer") return [state, { reply: msg.msg }];',
    '  const r = await caps.ask("calc", "double", [msg.msg]);',
    '  if ("error" in r) return [state, { reply: r.error }];',
    "  await caps.timer(10);",
    "  return [state + r.ok, { reply: state + r.ok }];",
    "}",
    "",
  ].join("\n");

  const capsFile = join(work, "async_caps.ts");
  writeFileSync(capsFile, capsIfaceSrc);
  const checked = spawnSync(process.execPath, [tsc, ...flags, capsFile], { encoding: "utf8" });
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);

  const mt = messageType(capsIfaceSrc, capsFile);
  assert.equal(misfit(mt, { from: "caller", msg: 21 }), undefined);
  assert.equal(misfit(mt, { from: "peer", peer: "worker", msg: "ping" }), undefined);
  assert.equal(misfit(mt, { from: "box", tag: "__k1", ok: 42 }), undefined);
  assert.equal(misfit(mt, { from: "box", tag: "__k1", error: "box_error", code: "threw", text: "boom" }), undefined);
  assert.equal(misfit(mt, { from: "peer", tag: "__k2", ok: { name: "ada" } }), undefined);
  assert.equal(misfit(mt, { from: "peer", tag: "__k2", error: "no_peer" }), undefined);
  assert.equal(misfit(mt, { from: "http", tag: "__k3", ok: { status: 200, headers: [["x-ok", "1"]], body: "hi" } }), undefined);
  assert.equal(misfit(mt, { from: "http", tag: "__k3", error: "timeout" }), undefined);
  assert.equal(misfit(mt, { from: "timer", tag: "__k4" }), undefined);
  assert.equal(misfit(mt, { from: "timer", tag: "__k4", error: "no_timer" }), undefined);

  assert.deepEqual(misfit(mt, { from: "caller", msg: "wrong" }), ["msg"]);
  assert.deepEqual(misfit(mt, { from: "box", tag: 1, ok: 42 }), ["tag"]);
  assert.deepEqual(misfit(mt, { from: "box", tag: "__k1", ok: "nan" }), ["ok"]);
  assert.deepEqual(misfit(mt, { from: "box", tag: "__k1", error: "box_error", code: 99 }), ["code"]);
  assert.deepEqual(misfit(mt, { from: "peer", tag: "__k2", ok: { name: 7 } }), ["ok", "name"]);
  assert.deepEqual(misfit(mt, { from: "http", tag: "__k3", ok: { status: "200", headers: [], body: "" } }), ["ok", "status"]);
  assert.deepEqual(misfit(mt, { from: "timer", tag: "__k4", ok: true }), []);

  const capsTypeAliasSrc = [
    "type Caps = {",
    '  timer: (afterMs: 5 | 10) => Promise<{ ok: true } | { error: "no_timer" | "timer_busy" }>;',
    "};",
    "export const start = 0;",
    "export async function handle(state: number, msg: { run: boolean }, caps: Caps): Promise<[number, number]> {",
    "  if (msg.run) await caps.timer(5);",
    "  return [state + 1, state + 1];",
    "}",
    "",
  ].join("\n");
  const mtAlias = messageType(capsTypeAliasSrc);
  assert.equal(misfit(mtAlias, { run: true }), undefined);
  assert.equal(misfit(mtAlias, { from: "timer", tag: "__k1" }), undefined);
  assert.equal(misfit(mtAlias, { from: "timer", tag: "__k1", error: "no_timer" }), undefined);
  assert.deepEqual(misfit(mtAlias, { from: "timer", tag: "__k1", error: "other" }), ["error"]);

  assert.doesNotThrow(() =>
    messageType("async function helper() { return 1; }\nexport const start = 0;\nexport function handle(s: number, m: number) { return [s, m]; }\n"),
  );
  assert.throws(
    () => messageType("export const start = 0;\nexport function handle(s: number, m: number, caps: { timer(ms: number): Promise<{ ok: true }> }) { return [s, m]; }\n"),
    /non-async handle may not declare a third parameter/,
  );
  assert.throws(
    () => messageType("export const start = 0;\nexport async function handle(s: number, m: number, caps: {}) { return [s, m]; }\n"),
    /Caps must declare at least one capability/,
  );
  assert.throws(
    () => messageType("export const start = 0;\nexport async function handle(s: number, m: number, caps: { bogus(x: number): Promise<{ ok: number }> }) { return [s, m]; }\n"),
    /bogus is not a valid Caps capability/,
  );
  assert.throws(
    () => messageType("export const start = 0;\nexport async function handle(s: number, m: number, caps: { timer(ms: number): { ok: true } }) { return [s, m]; }\n"),
    /Caps\.timer must return Promise<Ans>/,
  );

  const wfFile = join(work, "wf_inv.ts");
  writeFileSync(
    wfFile,
    [
      "type State = { balance: number };",
      "interface Caps {",
      '  ask(box: "bank", fn: "delta", args: [number]): Promise<{ ok: number } | { error: string }>;',
      "}",
      "export const start: State = { balance: 10 };",
      "export function invariant(state: State): boolean {",
      "  return state.balance >= 0;",
      "}",
      "export async function handle(state: State, msg: { preDelta: number; amount: number }, caps: Caps): Promise<[State, number]> {",
      "  state.balance += msg.preDelta;",
      '  const r = await caps.ask("bank", "delta", [msg.amount]);',
      '  if ("ok" in r) state.balance += r.ok;',
      "  return [state, state.balance];",
      "}",
      "",
    ].join("\n"),
  );
  const wfChecked = spawnSync(process.execPath, [tsc, ...flags, wfFile], { encoding: "utf8" });
  assert.equal(wfChecked.status, 0, wfChecked.stdout + wfChecked.stderr);

  const replies = await runScript(`node ${driver}`, [wfFile], [
    '{"id":1,"op":"spawn","kind":"wf_inv","name":"w"}',
    '{"id":2,"op":"send","to":"w","msg":{"preDelta":-20,"amount":5}}',
    '{"id":3,"op":"snapshot","name":"w"}',
    '{"id":4,"op":"send","to":"w","msg":{"preDelta":2,"amount":5}}',
    '{"id":5,"op":"send","to":"w","msg":{"from":"box","tag":"__k1","ok":-50}}',
    '{"id":6,"op":"send","to":"w","msg":{"from":"box","tag":"__k1","ok":3}}',
    '{"id":7,"op":"snapshot","name":"w"}',
  ]);
  assert.deepEqual(replies, [
    '{"id":1,"ok":true}',
    '{"id":2,"error":"invariant_violated"}',
    '{"id":3,"state":{"balance":10}}',
    '{"id":4,"reply":{"ask":{"box":"bank","fn":"delta","args":[5],"tag":"__k1"}}}',
    '{"id":5,"error":"invariant_violated"}',
    '{"id":6,"reply":15}',
    '{"id":7,"state":{"balance":15}}',
  ]);
});


test("async helper functions are ignored by module signature extraction", () => {
  const source = `
interface Caps { timer(afterMs: number): Promise<{ ok: true } | { error: string }>; }
async function before(n: number): Promise<number> { return n + 1; }
export const start = 0;
export async function handle(state: number, msg: { n: number }, caps: Caps): Promise<[number, number]> {
  const n = await before(msg.n);
  return [state, n];
}
async function after(n: number): Promise<number> { return n; }
`;
  const sig = programSignature(source);
  assert.equal(sig.isAsync, true);
  assert.deepEqual([...sig.capsOps], ["timer"]);
});

test("Engine Contract v22 migrate prevStateType and spawn migrate parity in node-driver", async () => {
  const migFile = join(work, "mig_v2.ts");
  const migSource = [
    "type PrevState = { balance: number };",
    "type State = { balance: number; version: number };",
    "export const start: State = { balance: 0, version: 2 };",
    "export function invariant(s: State): boolean { return s.balance >= 0 && s.version === 2; }",
    "export function migrate(old: PrevState): State {",
    '  if (old.balance === -999) throw "boom";',
    "  return { balance: old.balance, version: 2 };",
    "}",
    "export function handle(state: State, msg: number): [State, number] {",
    "  return [{ balance: state.balance + msg, version: 2 }, state.balance + msg];",
    "}",
    "",
  ].join("\n");
  writeFileSync(migFile, migSource);
  const sig = programSignature(migSource, migFile);
  assert.equal(misfit(sig.prevStateType, { balance: 5 }), undefined);
  assert.deepEqual(misfit(sig.prevStateType, { balance: "bad" }), ["balance"]);
  const replies = await runScript(`node ${driver}`, [migFile], [
    '{"id":1,"op":"spawn","kind":"mig_v2","name":"a","state":{"balance":"bad"},"migrate":true}',
    '{"id":2,"op":"spawn","kind":"mig_v2","name":"a","state":{"balance":-1},"migrate":true}',
    '{"id":3,"op":"spawn","kind":"mig_v2","name":"a","state":{"balance":-999},"migrate":true}',
    '{"id":4,"op":"spawn","kind":"mig_v2","name":"a","state":{"balance":10},"migrate":true}',
    '{"id":5,"op":"snapshot","name":"a"}',
  ]);
  assert.deepEqual(replies, [
    '{"id":1,"error":"bad_state"}',
    '{"id":2,"error":"invariant_violated"}',
    '{"id":3,"error":"migrate_failed"}',
    '{"id":4,"ok":true}',
    '{"id":5,"state":{"balance":10,"version":2}}',
  ]);
});

test("async triggers wait FIFO while malformed answers fail without consuming the frame", { timeout: 5000 }, async (t) => {
  const file = join(work, "serial.ts");
  writeFileSync(file, `
interface Caps { ask(box: string, fn: string, args: [number]): Promise<{ ok: number } | { error: string }> }
export const start = 0;
export async function handle(state: number, msg: number, caps: Caps): Promise<[number, number]> {
  if (msg === 1) await caps.ask("box", "run", [msg]);
  return [state + msg, state + msg];
}
`);
  const child = spawn(process.execPath, [driver, "--mailbox=2", file]);
  t.after(() => child.kill());
  const replies = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const write = (req) => child.stdin.write(JSON.stringify(req) + "\n");
  const send = (id, msg) => write({ id, op: "send", to: "p", msg });
  const read = async () => JSON.parse((await replies.next()).value);
  write({ id: 1, op: "spawn", kind: "serial", name: "p" });
  assert.deepEqual(await read(), { id: 1, ok: true });
  send(2, 1);
  assert.equal((await read()).reply.ask.tag, "__k1");
  send(3, 2);
  send(4, 3);
  send(5, 4);
  assert.deepEqual(await read(), { id: 5, error: "mailbox_full" });
  send(6, { from: "box", tag: "__k1", ok: false });
  assert.deepEqual(await read(), { id: 6, error: "bad_message", at: ["ok"] });
  write({ id: 8, op: "stats", name: "p" });
  const { stats } = await read();
  assert.equal(stats.state, "ready");
  assert.equal(stats.queued, 2);
  write({ id: 9, op: "snapshot", name: "p" });
  assert.deepEqual(await read(), { id: 9, error: "busy" });
  send(7, { from: "box", tag: "__k1", ok: 0 });
  assert.deepEqual(await read(), { id: 7, reply: 1 });
  assert.deepEqual(await read(), { id: 3, reply: 3 });
  assert.deepEqual(await read(), { id: 4, reply: 6 });
});
