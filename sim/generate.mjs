import { misfit } from "./misfit.mjs";

const PRELUDE = `type Box = { a: number; b: string; xs: number[]; c?: number; d?: string; next?: Box };
type Extra = { w: number };
type Chain = { v: number; next: Chain | null };
type Msg =
  | { kind: "work"; k: number; t: string; f: boolean; ns: number[]; pair: [number, string]; note?: string; chain: Chain | null; extra: Extra }
  | { kind: "peek"; tag: [string, boolean]; chain?: Chain };
type State = { n: number; s: string; f: boolean; xs: number[]; p: Box; q: Box; boxes: Box[]; last: Extra | null; kv: Map<string, number> };
function index(n: number): number {
  if (n !== n) { return 0; }
  if (n < 0) { return 0; }
  if (n > 300) { return 300; }
  return n - n % 1;
}
function item(xs: number[], n: number): number {
  const v = xs[index(n)];
  if (v === undefined) { return 0; }
  return v;
}
function put(xs: number[], n: number, v: number): number {
  const i = index(n);
  if (i <= xs.length) { xs[i] = v; return i; }
  return 0 - 1;
}
function orZero(v: number | undefined): number {
  if (v === undefined) { return 0; }
  return v;
}
function orEmpty(v: string | undefined): string {
  if (v === undefined) { return ""; }
  return v;
}
function yes(v: Box | number[] | null): boolean {
  if (v) { return true; }
  return false;
}
function sum(xs: number[], n: number): number {
  const i = index(n);
  if (i >= xs.length || i >= 200) { return 0; }
  return item(xs, i) + sum(xs, i + 1);
}
`;

const NUMBERS = ["0", "1", "2", "3", "7", "10", "64", "255", "1000", "0.5", "1.5", "0.1", "0.2", "3.14159", "1e21", "1e-7", "2.5e-3", "123456789", "4294967295", "4294967296", "9007199254740993", "1e300", "5e-324", "1.7976931348623157e308"];
const STRINGS = ['""', '"a"', '"ab"', '"hello world"', '"0"', '"10"', '"é"', '"日本"', '"😀"', '"a\\nb"', '"q\\"q"', '"back\\\\slash"', "'single'", '" "', '"Z"'];
const TOKENS = ["0", "-0", "1", "-1", "2", "3", "10", "0.5", "-1.5", "1e3", "1E3", "1e+2", "0.1", "100000000000000000000", "1e21", "1e-7", "123456789012345678901234567890", "1e400", "-1e400", "5e-324", "2.2250738585072014e-308", "0.000001", "4294967296", "9007199254740993", "1.0", "10.50", "0.30000000000000004"];
const KEYS = ["a", "b", "w", "0", "1", "10", "2", "-1", "1.5", "01", "4294967294", "4294967295", "__proto__", "constructor", "length", "push", "toString", "", " ", "é"];
const UNITS = ["a", "b", "z", "0", " ", '\\"', "\\\\", "\\n", "\\u0001", "é", "日", "😀", "\\ud800", "\\udc00", "/"];
const WIDE = Array.from({ length: 200 }, (_, n) => `let w${n} = 0;`).join(" ");

export const HOSTILE = {
  spin: "export const start = 0;\nexport function handle(state: number, msg: number) {\n  while (true) {}\n}\n",
  hog: "export const start = 0;\nexport function handle(state: number, msg: number) {\n  const held: number[][] = [];\n  while (true) { held.push([state, msg]); }\n}\n",
  deep: `export const start = 0;\nfunction wide(n: number): number {\n  if (n < 0) { ${WIDE} }\n  if (n === 0) { return 0; }\n  return wide(n - 1) + 1;\n}\nexport function handle(state: number, msg: number) {\n  return [state + 1, wide(msg)];\n}\n`,
  grow: "export const start: number[] = [];\nexport function handle(state: number[], msg: number) {\n  let i = 0;\n  while (i < msg) { state.push(i); i = i + 1; }\n  return [state, state.length];\n}\n",
};

export function random(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function program(rand) {
  const int = (n) => Math.floor(rand() * n);
  const pick = (list) => list[int(list.length)];
  const chance = (p) => rand() < p;
  const functions = [];
  const lines = [];
  let names = 0;
  let scope = [];
  let mult = 1;
  let cost = { steps: 0, bytes: 0, pushes: 0 };
  let budget = { steps: 0, bytes: 0, pushes: 0 };
  let returns = null;

  const spend = (steps, bytes = 0, pushes = 0) => {
    const next = { steps: cost.steps + mult * steps, bytes: cost.bytes + mult * bytes, pushes: cost.pushes + mult * pushes };
    if (next.steps > budget.steps || next.bytes > budget.bytes || next.pushes > budget.pushes) return false;
    cost = next;
    return true;
  };
  const visible = (type) => scope.flat().filter((entry) => entry.type === type);
  const boxPlace = () => pick(visible("box")).code;
  const leaves = (type) => {
    const found = visible(type).map((entry) => ({ code: entry.code, len: entry.len ?? 0 }));
    for (const box of visible("box")) {
      if (type === "num") {
        found.push(
          { code: `${box.code}.a`, len: 0 },
          { code: `orZero(${box.code}.c)`, len: 0 },
          { code: `(${box.code}.c ?? 0)`, len: 0 },
        );
      }
      if (type === "str") {
        found.push(
          { code: `${box.code}.b`, len: 40 },
          { code: `orEmpty(${box.code}.d)`, len: 40 },
          { code: `(${box.code}.d ?? "")`, len: 40 },
        );
      }
      if (type === "nums") found.push({ code: `${box.code}.xs`, len: 0 });
    }
    return found;
  };
  const literal = (type, max = 300) => {
    if (type === "num") return { code: chance(0.25) ? `(-${pick(NUMBERS)})` : pick(NUMBERS), len: 0 };
    if (type === "bool") return { code: pick(["true", "false"]), len: 0 };
    if (type === "str") {
      const code = pick(STRINGS);
      return code.length - 2 <= max ? { code, len: code.length - 2 } : { code: '""', len: 0 };
    }
    if (type === "nums") {
      const items = Array.from({ length: 1 + int(3) }, () => pick(NUMBERS));
      return { code: `[${items.join(", ")}]`, len: 0 };
    }
    const parts = [`a: ${pick(NUMBERS)}`, `b: ${literal("str", 40).code}`, "xs: []"];
    if (chance(0.3)) parts.push(`c: ${pick(NUMBERS)}`);
    if (chance(0.3)) parts.push(`d: ${literal("str", 40).code}`);
    parts.sort(() => rand() - 0.5);
    return { code: `{ ${parts.join(", ")} }`, len: 0 };
  };
  const leaf = (type, max = 300) => {
    const found = leaves(type).filter((entry) => entry.len <= max);
    return found.length > 0 && chance(0.8) ? pick(found) : literal(type, max);
  };
  const call = (type, max) => {
    const fit = functions.filter((fn) => fn.ret === type && fn.len <= max);
    if (fit.length === 0) return null;
    const fn = pick(fit);
    if (!spend(fn.cost.steps + 2, fn.cost.bytes, fn.cost.pushes)) return null;
    const args = fn.params.map((param) => expr(param, 1, 100).code);
    return { code: `${fn.name}(${args.join(", ")})`, len: fn.len };
  };
  const test = (depth, type = pick(["num", "str", "bool"]), max = 300) => {
    const e = expr(type, depth, max);
    if (!/^(\d|"|'|`|true$|false$)/.test(e.code)) return e;
    const found = leaves(type);
    const fit = found.filter((entry) => entry.len <= max);
    if (fit.length > 0) return pick(fit);
    return { code: { num: `(${e.code} + 0)`, str: `("" + ${e.code})`, bool: `(${e.code === "true" ? "0 < 1" : "1 < 0"})` }[type], len: e.len };
  };
  const whole = (e) => (/^[\w.]+$/.test(e.code) && !/^\d/.test(e.code) ? e : { code: `(${e.code})`, len: e.len });

  function expr(type, depth, max = 300) {
    max = Math.max(max, 0);
    if (depth <= 0 || !spend(1, type === "str" ? 32 + 2 * max : 0)) return leaf(type, max);
    const d = depth - 1;
    const roll = int(10);
    if (roll < 2) return leaf(type, max);
    if (roll === 2) return literal(type, max);
    if (roll === 3) return call(type, max) ?? leaf(type, max);
    if (type === "num") {
      if (roll === 4) return { code: `(-${whole(expr("num", d)).code})`, len: 0 };
      if (roll === 5) return { code: `${whole(expr(pick(["nums", "str"]), d)).code}.length`, len: 0 };
      if (roll === 6) return { code: `(${expr("str", d, 40).code}.indexOf(${literal("str", 4).code}))`, len: 0 };
      if (roll === 7 && spend(4000)) return { code: `sum(${expr("nums", d).code}, ${expr("num", d).code})`, len: 0 };
      if (roll === 8 && spend(1, 128, 1)) return { code: `${whole(expr("nums", d)).code}.push(${expr("num", d).code})`, len: 0 };
      if (chance(0.25)) return { code: `(${test(d, "bool").code} ? (${expr("num", d).code} + 0) : ${expr("num", d).code})`, len: 0 };
      const op = pick(["+", "-", "*", "/", "%", "||", "&&"]);
      const left = op.length === 2 ? test(d, "num") : expr("num", d);
      return { code: `(${whole(left).code} ${op} ${expr("num", d).code})`, len: 0 };
    }
    if (type === "str") {
      if (roll === 4 && max >= 20) {
        const s = expr("str", d, max);
        return { code: `${whole(s).code}.slice(0, 8)`, len: Math.min(s.len, 8) };
      }
      if (roll === 5 && max >= 30) {
        const sub = expr("str", d, max - 28);
        return { code: `\`\${${sub.code}}:\${${expr("num", d).code}}\``, len: sub.len + 28 };
      }
      if (roll < 7) {
        const op = pick(["+", "+", "||"]);
        const left = op === "||" ? test(d, "str", max - 1) : expr("str", d, max - 1);
        const right = expr("str", d, max - left.len);
        return { code: `(${whole(left).code} ${op} ${right.code})`, len: left.len + right.len };
      }
      if (max < 30) return leaf(type, max);
      const text = expr("str", d, max - 26);
      const sides = chance(0.5) ? [text.code, expr("num", d).code] : [expr("num", d).code, text.code];
      return { code: `(${sides.join(" + ")})`, len: text.len + 26 };
    }
    if (type === "bool") {
      if (roll === 4 && chance(0.5)) return { code: `(!${whole(test(d)).code})`, len: 0 };
      if (roll === 4) return { code: `yes(${leaf(pick(["nums", "box"])).code})`, len: 0 };
      if (roll < 7) {
        const kind = pick(["num", "num", "str"]);
        return { code: `(${expr(kind, d).code} ${pick(["<", "<=", ">", ">="])} ${expr(kind, d).code})`, len: 0 };
      }
      if (roll < 9) {
        const kind = pick(["num", "str", "nums", "box"]);
        const found = leaves(kind);
        if (found.length === 0) return literal("bool");
        const plain = kind === "num" || kind === "str";
        const right = plain ? `(${expr(kind, d).code} + ${kind === "num" ? "0" : '""'})` : pick(found).code;
        return { code: `(${pick(found).code} ${pick(["===", "!=="])} ${right})`, len: 0 };
      }
      return { code: `(${whole(test(d, "bool")).code} ${pick(["&&", "||"])} ${expr("bool", d).code})`, len: 0 };
    }
    return leaf(type, max);
  }

  const annotation = { num: "number", str: "string", bool: "boolean", nums: "number[]", box: "Box" };
  const anyType = () => pick(["num", "num", "str", "bool", "nums", "box"]);
  const result = () => {
    if (returns !== "handle") {
      const e = expr(returns, 2, 100);
      return `return ${e.code};`;
    }
    const roll = int(8);
    if (roll === 0) return "return [state, [seen, state]];";
    if (roll === 1) return `return [state, [seen, ${pick(["state.last", "state.boxes", "msg.extra", "msg", "state.p"])}]];`;
    if (roll === 2) return `return [state, { x: ${expr(anyType(), 2).code}, y: ${expr(anyType(), 2).code}, seen }];`;
    return `return [state, [seen, ${Array.from({ length: 1 + int(4) }, () => expr(anyType(), 3).code).join(", ")}]];`;
  };

  function block(depth, indent) {
    scope.push([]);
    const out = [];
    const frame = scope[scope.length - 1];
    const add = (line) => out.push(indent + line);
    const count = 1 + int(4);
    for (let n = 0; n < count; n += 1) {
      const roll = int(18);
      const boxes = visible("box");
      if (roll > 13 && returns === "handle" && spend(1, 128)) {
        add(`seen.push(${expr(pick(["num", "num", "str", "bool"]), 4).code});`);
      } else if (roll < 3) {
        const type = anyType();
        const e = expr(type, 3);
        const name = `v${(names += 1)}`;
        const fixed = chance(0.5);
        add(`${fixed ? "const" : "let"} ${name}: ${annotation[type]} = ${e.code};`);
        frame.push({ code: name, type, len: e.len, set: !fixed });
      } else if (roll < 5) {
        const targets = scope.flat().filter((entry) => entry.set);
        if (targets.length === 0) continue;
        const target = pick(targets);
        if (target.type === "num" && chance(0.4)) {
          add(`${target.code} ${pick(["+=", "-="])} ${expr("num", 2).code};`);
        } else {
          add(`${target.code} = ${expr(target.type, 3, target.len ?? 300).code};`);
        }
      } else if (roll === 5 && boxes.length > 0) {
        const box = boxPlace();
        const field = pick(["a", "b", "xs", "c", "d", "next"]);
        const type = { a: "num", b: "str", xs: "nums", c: "num", d: "str", next: "box" }[field];
        add(`${box}.${field} = ${expr(type, 2, 40).code};`);
      } else if (roll === 6 && depth > 0) {
        add(`if (${test(2).code}) {`);
        const first = block(depth - 1, indent + "  ");
        out.push(...first);
        const second = chance(0.4) ? block(depth - 1, indent + "  ") : null;
        if (second !== null) out.push(indent + "} else {", ...second);
        add("}");
        if (first.returned && second?.returned) {
          out.returned = true;
          break;
        }
      } else if (roll === 7 && depth > 0) {
        const name = `i${(names += 1)}`;
        const times = int(6);
        add(`let ${name}: number = 0;`);
        add(`while (${name} < ${times}) {`);
        const before = mult;
        mult *= Math.max(times, 1);
        scope.push([{ code: name, type: "num" }]);
        out.push(...block(depth - 1, indent + "  "));
        scope.pop();
        mult = before;
        add(`  ${name} = ${name} + 1;`);
        add("}");
      } else if (roll === 8 && spend(14, 128, 1)) {
        add(`put(${expr("nums", 1).code}, ${expr("num", 2).code}, ${expr("num", 2).code});`);
      } else if (roll === 9 && boxes.length > 0 && depth > 0) {
        const name = `v${(names += 1)}`;
        const source = returns === "handle" && chance(0.5) ? `state.boxes[index(${expr("num", 2).code})]` : `${boxPlace()}.next`;
        add(`const ${name} = ${source};`);
        add(`if (${name} !== undefined) {`);
        scope.push([{ code: name, type: "box" }]);
        out.push(...block(depth - 1, indent + "  "));
        scope.pop();
        add("}");
      } else if (roll === 10 && returns === "handle") {
        if (chance(0.4) && spend(2, 200, 1)) {
          add(`state.kv.set(${literal("str", 12).code}, ${expr("num", 2).code});`);
          add("seen.push(state.kv.size);");
        } else if (chance(0.5) && spend(1, 400, 1)) {
          add(`state.boxes.push(${expr("box", 1).code});`);
        } else {
          add("state.last = msg.extra;");
        }
      } else if (roll === 11) {
        const e = expr(anyType(), 3);
        add(e.code.startsWith("{") ? `(${e.code});` : `${e.code};`);
      } else if (roll === 12 && depth > 0 && chance(0.3)) {
        add(result());
        out.returned = true;
        break;
      } else if (roll === 13 && depth > 0 && spend(10, 64)) {
        const itemVar = `el${(names += 1)}`;
        add(`for (const ${itemVar} of ${leaf("nums").code}) {`);
        add(`  if (${itemVar} < 0) { continue; }`);
        add(`  if (${itemVar} > 999999) { break; }`);
        if (returns === "handle" && spend(1, 64)) add(`  seen.push(${itemVar});`);
        add("}");
      }
    }
    scope.pop();
    return out;
  }

  for (let n = 0; n < 1 + int(4); n += 1) {
    const params = Array.from({ length: int(4) }, anyType);
    const ret = anyType();
    cost = { steps: 0, bytes: 0, pushes: 0 };
    budget = { steps: 300, bytes: 20000, pushes: 3 };
    returns = ret;
    scope = [params.map((type, at) => ({ code: `p${at}`, type, len: type === "str" ? 100 : 0, set: true }))];
    const body = block(2, "  ");
    const header = params.map((type, at) => `p${at}: ${annotation[type]}`).join(", ");
    lines.push(`function f${n}(${header}): ${annotation[ret]} {`, ...body, `  ${result()}`, "}");
    functions.push({ name: `f${n}`, params, ret, len: ret === "str" ? 100 : 0, cost });
  }

  const branches = 2 + int(5);
  lines.push("export function handle(state: State, msg: Msg) {");
  lines.push('  if (msg.kind === "peek") {');
  lines.push("    let total: number = 0;");
  lines.push("    let cur: Chain | null | undefined = msg.chain;");
  lines.push("    while (cur !== undefined && cur !== null) {");
  lines.push("      total = total + cur.v;");
  lines.push("      cur = cur.next;");
  lines.push("    }");
  lines.push("    return [state, [msg.tag, total, state.n]];");
  lines.push("  }");
  for (let k = 0; k < branches; k += 1) {
    cost = { steps: 0, bytes: 0, pushes: 0 };
    budget = { steps: 20000, bytes: 300000, pushes: 20 };
    returns = "handle";
    scope = [[
      { code: "state.n", type: "num", set: true },
      { code: "state.s", type: "str", len: 40, set: true },
      { code: "state.f", type: "bool", set: true },
      { code: "state.xs", type: "nums", set: true },
      { code: "state.p", type: "box", set: true },
      { code: "state.q", type: "box", set: true },
      { code: "msg.k", type: "num" },
      { code: "msg.t", type: "str", len: 20 },
      { code: "msg.f", type: "bool" },
      { code: "msg.ns", type: "nums" },
      { code: "msg.pair[0]", type: "num" },
      { code: "msg.pair[1]", type: "str", len: 20 },
      { code: "msg.extra.w", type: "num" },
    ]];
    const body = block(3, "    ");
    lines.push(`  if (msg.k === ${k}) {`, "    const seen: (number | string | boolean)[] = [];", ...body);
    if (!body.returned) lines.push(`    ${result()}`);
    lines.push("  }");
  }
  lines.push("  return [state, [msg.pair, orEmpty(msg.note), msg.extra.w, state.n]];", "}");

  scope = [];
  const start = `{ n: ${pick(NUMBERS)}, s: ${literal("str", 40).code}, f: ${pick(["true", "false"])}, xs: ${literal("nums").code}, p: ${literal("box").code}, q: ${literal("box").code}, boxes: [], last: null, kv: new Map<string, number>([["init", 1]]) }`;
  return { text: `${PRELUDE}export const start: State = ${start};\n${lines.join("\n")}\n`, branches };
}

function messages(rand) {
  const int = (n) => Math.floor(rand() * n);
  const pick = (list) => list[int(list.length)];
  const number = () => {
    const roll = int(4);
    if (roll === 0) return String(int(1000) - 500);
    if (roll === 1) {
      const bits = new DataView(new ArrayBuffer(8));
      bits.setUint32(0, int(4294967296));
      bits.setUint32(4, int(4294967296));
      const value = bits.getFloat64(0);
      return Number.isFinite(value) ? JSON.stringify(value) : "0";
    }
    return pick(TOKENS);
  };
  const text = (most) => `"${Array.from({ length: int(most + 1) }, () => pick(UNITS)).join("")}"`;
  const chain = (depth) => {
    if (depth <= 0) return "null";
    return `{"v":${number()},"next":${chain(depth - 1)}}`;
  };
  return (branches, { allowMisfit = true } = {}) => {
    let raw;
    if (rand() < 0.2) {
      const opt = rand() < 0.5 ? `,"chain":${chain(1 + int(3))}` : "";
      raw = `{"kind":"peek","tag":[${text(8)},${pick(["true", "false"])}]${opt}}`;
    } else {
      const roll = rand();
      const k = roll < 0.15 ? branches : int(branches);
      const ns = Array.from({ length: int(6) }, number);
      const note = rand() < 0.4 ? `,"note":${text(8)}` : "";
      const ch = rand() < 0.4 ? "null" : chain(1 + int(3));
      raw = `{"kind":"work","k":${k},"t":${text(10)},"f":${pick(["true", "false"])},"ns":[${ns.join(",")}],"pair":[${number()},${text(8)}]${note},"chain":${ch},"extra":{"w":${number()}}}`;
    }
    return allowMisfit && rand() < 0.25 ? misfit(raw, rand) : raw;
  };
}

export function generate(seed, { misfits = true } = {}) {
  const rand = random(seed);
  const int = (n) => Math.floor(rand() * n);
  const pick = (list) => list[int(list.length)];
  const message = messages(rand);
  const files = Object.entries(HOSTILE).map(([name, text]) => ({ name: `${name}.ts`, text }));
  const actors = [];
  let total = 0;
  let names = 0;
  const spawn = (kind, role, cap, counted = true) => {
    const name = `${kind}${(names += 1)}`;
    if (counted) total += cap ?? 4194304;
    const extra = cap === undefined ? "" : `,"cap":${cap}`;
    return { name, request: { role, op: "spawn", to: name, body: `"op":"spawn","kind":"${kind}","name":"${name}"${extra}` } };
  };
  const send = (to, role, msg, arg) => ({ role, op: "send", to, arg, body: `"op":"send","to":"${to}","msg":${msg}` });
  const smallCap = () => pick([65536, 262144, 1048576, 2097152]);
  const fuel = pick([3, 17, 100, 1000, 10000]);
  const heavy = fuel < 100 ? 0.1 : 1;

  for (let kind = 0; kind < 1 + int(2); kind += 1) {
    const made = program(rand);
    files.push({ name: `h${kind}.ts`, text: made.text });
    for (let copy = 0; copy < 1 + int(2); copy += 1) {
      const process = spawn(`h${kind}`, "honest");
      const sends = Array.from({ length: 10 + int(25) }, () => send(process.name, "honest", message(made.branches, { allowMisfit: misfits })));
      actors.push([process.request, ...sends]);
    }
  }
  for (let n = 0; n < int(5); n += 1) {
    const role = pick(["spin", "hog", "deep", "grow", "churn"]);
    if (role === "hog") {
      const loop = [];
      const cap = fuel < 100 ? 65536 : pick([1048576, 2097152, 4194304]);
      for (let round = 0; round < 3 + int(120 * heavy); round += 1) {
        const process = spawn("hog", "hog", cap, round === 0);
        process.request.after = loop[loop.length - 1];
        loop.push(process.request, ...Array.from({ length: 1 + int(3) }, () => send(process.name, "hog", "1")));
      }
      actors.push(loop);
      continue;
    }
    if (role === "churn") {
      const process = spawn("deep", "churn");
      actors.push([process.request, ...Array.from({ length: (100 + int(150)) * heavy }, () => send(process.name, "churn", "1000", 1000))]);
      continue;
    }
    const process = spawn(role, role, smallCap());
    const sends = Array.from({ length: 5 + int(70) }, () => {
      const arg = role === "deep" ? pick([1, 10, 100, 1000, 9000, 20000]) : int(2000);
      return send(process.name, role, String(arg), arg);
    });
    actors.push([process.request, ...sends]);
  }

  const requests = [];
  while (actors.some((actor) => actor.length > 0)) {
    const live = actors.filter((actor) => actor.length > 0);
    const request = pick(live).shift();
    request.id = requests.length + 1;
    request.line = `{"id":${request.id},${request.body}}`;
    requests.push(request);
  }
  const flags = [`--total=${total}`, `--fuel=${fuel}`, `--poll-lines=${pick([1, 4, 64])}`];
  return { files, flags, requests, total, window: 1 + int(32) };
}
