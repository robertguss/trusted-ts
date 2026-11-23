import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

const WORD = /[\p{ID_Start}$_][\p{ID_Continue}$\u200c\u200d]*/uy;
const NUMBER = /(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?/y;
const SPACE = /(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)+/y;
const SIMPLE = new Set(["number", "string", "boolean", "null", "undefined"]);

function scanTemplate(source, start) {
  let i = start + 1;
  while (i < source.length) {
    if (source[i] === "\\") {
      i += 2;
      continue;
    }
    if (source[i] === "`") return i + 1;
    if (source[i] === "$" && source[i + 1] === "{") {
      i += 2;
      let braces = 1;
      while (i < source.length && braces > 0) {
        const ch = source[i];
        if (ch === "'" || ch === '"') {
          let end = i + 1;
          while (end < source.length && source[end] !== ch && source[end] !== "\n") {
            end += source[end] === "\\" ? 2 : 1;
          }
          i = end + 1;
        } else if (ch === "`") {
          i = scanTemplate(source, i);
        } else if (ch === "/" && source[i + 1] === "/") {
          while (i < source.length && source[i] !== "\n") i += 1;
        } else if (ch === "/" && source[i + 1] === "*") {
          i += 2;
          while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
          i += 2;
        } else {
          if (ch === "{") braces += 1;
          else if (ch === "}") braces -= 1;
          i += 1;
        }
      }
      continue;
    }
    i += 1;
  }
  throw new Error("a template literal does not end");
}

function tokens(source) {
  const list = [];
  let at = 0;
  const take = (pattern) => {
    pattern.lastIndex = at;
    const found = pattern.exec(source);
    if (found !== null) at = pattern.lastIndex;
    return found?.[0];
  };
  while (true) {
    take(SPACE);
    if (at >= source.length) return list;
    const char = source[at];
    const word = take(WORD);
    if (word !== undefined) {
      list.push({ kind: "word", text: word });
    } else if (char === '"' || char === "'") {
      let end = at + 1;
      while (end < source.length && source[end] !== char && source[end] !== "\n") end += source[end] === "\\" ? 2 : 1;
      if (source[end] !== char) throw new Error("a string literal does not end");
      list.push({ kind: "string", text: source.slice(at, end + 1) });
      at = end + 1;
    } else if (char === "`") {
      const end = scanTemplate(source, at);
      list.push({ kind: "template", text: source.slice(at, end) });
      at = end;
    } else {
      const number = take(NUMBER);
      if (number === undefined) {
        list.push({ kind: "mark", text: char });
        at += 1;
      } else {
        list.push({ kind: "number", text: number });
      }
    }
  }
}

function parseModule(list, requireHandle) {
  let at = 0;
  const peek = () => list[at]?.text;
  const eat = (text) => peek() === text && (at += 1, true);
  const need = (text) => {
    if (!eat(text)) throw new Error(`expected ${text} in a type`);
  };
  const word = () => {
    const token = list[at];
    if (token?.kind !== "word") throw new Error("expected a name in a type");
    at += 1;
    return token.text;
  };

  function objectFields() {
    const keys = [];
    let fault;
    while (!eat("}")) {
      const isReadonly = peek() === "readonly" && list[at + 1]?.kind === "word" && (at += 1, true);
      const name = word();
      if (isReadonly && name === "__label") {
        throw new Error("a __label brand must hold one non-empty string literal");
      }
      if (keys.some((key) => key.name === name)) fault ??= `the key ${name} is declared twice`;
      const optional = eat("?");
      if (eat(":")) keys.push({ name, optional, type: type() });
      else fault ??= `the key ${name} has no type`;
      if (!eat(";")) eat(",");
    }
    return { kind: "object", keys, fault };
  }

  function primary() {
    const token = list[at];
    if (token === undefined) throw new Error("a type does not end");
    at += 1;
    if (token.kind === "string") return { kind: "literal", value: new Function(`"use strict"; return ${token.text};`)() };
    if (token.kind === "number") return { kind: "literal", value: Number(token.text) };
    if (token.text === "-" && list[at]?.kind === "number") return { kind: "literal", value: -Number(list[at++].text) };
    if (token.text === "true" || token.text === "false") return { kind: "literal", value: token.text === "true" };
    if (SIMPLE.has(token.text)) return { kind: token.text };
    if (token.text === "Map" && peek() === "<") {
      need("<");
      const keyType = type();
      need(",");
      const valueType = type();
      need(">");
      return { kind: "map", keyType, valueType };
    }
    if (token.kind === "word") return { kind: "alias", name: token.text };
    if (token.text === "(") {
      const inner = type();
      need(")");
      return inner;
    }
    if (token.text === "[") {
      const elements = [];
      while (!eat("]")) {
        elements.push(type());
        if (!eat(",") && peek() !== "]") throw new Error("expected , or ] in a tuple type");
      }
      return { kind: "tuple", elements };
    }
    if (token.text === "{") {
      if (peek() === "readonly" && list[at + 1]?.text === "__label") {
        at += 2;
        if (!eat("?") || !eat(":")) throw new Error('a __label brand must write readonly __label?: "<tag>"');
        const tagType = type();
        if (!eat(";")) eat(",");
        if (!eat("}") || tagType.kind !== "literal" || typeof tagType.value !== "string" || tagType.value.length === 0) {
          throw new Error("a __label brand must hold one non-empty string literal");
        }
        return { kind: "brand", label: tagType.value };
      }
      return objectFields();
    }
    throw new Error(`${token.text} is not allowed in a type`);
  }

  function postfix() {
    let member = primary();
    while (peek() === "[" && list[at + 1]?.text === "]") {
      at += 2;
      member = { kind: "array", element: member };
    }
    return member;
  }

  function intersection() {
    let left = postfix();
    while (eat("&")) {
      left = { kind: "intersection", left, right: postfix() };
    }
    return left;
  }

  function type() {
    eat("|");
    const members = [];
    do {
      members.push(intersection());
    } while (eat("|"));
    return members.length === 1 ? members[0] : { kind: "union", members };
  }

  const aliases = new Map();
  const exportedAliases = new Set();
  const imports = [];
  const twice = new Set();
  let message;
  let depth = 0;
  while (at < list.length) {
    const token = list[at];
    at += 1;
    if ("({[".includes(token.text)) depth += 1;
    if (")}]".includes(token.text)) depth -= 1;
    if (depth !== 0) continue;
    if (token.text === "import") {
      eat("type");
      if (eat("{")) {
        const bindings = [];
        while (!eat("}")) {
          eat("type");
          const imported = word();
          const local = eat("as") ? word() : imported;
          bindings.push({ imported, local });
          eat(",");
        }
        if (eat("from") && list[at]?.kind === "string") {
          const spec = new Function(`"use strict"; return ${list[at++].text};`)();
          imports.push({ spec, bindings });
        }
      }
    } else if (token.text === "type" && list[at]?.kind === "word" && list[at + 1]?.text === "=") {
      const isExported = list[at - 2]?.text === "export";
      const name = word();
      need("=");
      if (aliases.has(name)) twice.add(name);
      aliases.set(name, type());
      if (isExported) exportedAliases.add(name);
    } else if (token.text === "interface" && list[at]?.kind === "word") {
      const isExported = list[at - 2]?.text === "export";
      const name = word();
      if (peek() !== "{") throw new Error("interface type parameters and extends are not allowed");
      at += 1;
      if (aliases.has(name)) twice.add(name);
      aliases.set(name, objectFields());
      if (isExported) exportedAliases.add(name);
    } else if (token.text === "function" && peek() === "handle" && list[at - 2]?.text === "export") {
      const parameter = () => (word(), eat("?"), eat(":") ? type() : undefined);
      at += 1;
      need("(");
      depth += 1;
      if (peek() !== ")") parameter();
      if (!eat(",") || peek() === ")") throw new Error("handle has no parameter for the message");
      message = parameter();
      if (message === undefined) throw new Error("the message parameter of handle has no type");
    }
  }
  if (requireHandle && message === undefined) throw new Error("no exported function handle was found");
  return { aliases, exportedAliases, imports, twice, message };
}

function loadModuleGraph(source, filePath, stack = []) {
  const parsed = parseModule(tokens(source), stack.length === 0);
  if (!filePath) return parsed;
  const abs = resolve(filePath);
  if (stack.includes(abs)) throw new Error(`cyclic import involving ${filePath}`);
  const dir = dirname(abs);
  for (const imp of parsed.imports) {
    const target = resolve(dir, imp.spec);
    const child = loadModuleGraph(readFileSync(target, "utf8"), target, [...stack, abs]);
    for (const { imported, local } of imp.bindings) {
      if (child.exportedAliases.has(imported) && child.aliases.has(imported)) {
        if (parsed.aliases.has(local)) parsed.twice.add(local);
        parsed.aliases.set(local, renameAliases(child.aliases.get(imported), child.aliases, parsed.aliases, target));
      }
    }
  }
  return parsed;
}

function renameAliases(node, fromAliases, intoAliases, prefix) {
  const copy = (n) => {
    if (n.kind === "alias") {
      if (!fromAliases.has(n.name)) return n;
      const mangled = `${prefix}::${n.name}`;
      if (!intoAliases.has(mangled)) {
        intoAliases.set(mangled, { kind: "null" });
        intoAliases.set(mangled, copy(fromAliases.get(n.name)));
      }
      return { kind: "alias", name: mangled };
    }
    if (n.kind === "array") return { kind: "array", element: copy(n.element) };
    if (n.kind === "tuple") return { kind: "tuple", elements: n.elements.map(copy) };
    if (n.kind === "union") return { kind: "union", members: n.members.map(copy) };
    if (n.kind === "intersection") return { kind: "intersection", left: copy(n.left), right: copy(n.right) };
    if (n.kind === "object") {
      return {
        kind: "object",
        fault: n.fault,
        keys: n.keys.map((k) => ({ name: k.name, optional: k.optional, type: copy(k.type) })),
      };
    }
    return n;
  };
  return copy(node);
}

export function messageType(source, filePath) {
  const { aliases, twice, message } = loadModuleGraph(source, filePath);
  const ready = new Map();

  function checkBrand(node, path) {
    if (node.kind === "brand") return;
    if (node.kind === "alias") {
      if (path.includes(node.name)) throw new Error(`the type ${node.name} stands for itself`);
      if (twice.has(node.name)) throw new Error(`the type ${node.name} is declared twice`);
      if (!aliases.has(node.name)) throw new Error(`the type ${node.name} is not a declared alias`);
      checkBrand(aliases.get(node.name), [...path, node.name]);
      return;
    }
    throw new Error("only __label brand intersections are allowed");
  }

  function members(node, seen, path) {
    if (node.kind === "union") return node.members.flatMap((member) => members(member, seen, path));
    if (node.kind === "intersection") {
      checkBrand(node.right, path);
      return members(node.left, seen, path);
    }
    if (node.kind !== "alias") return [node];
    if (path.includes(node.name)) throw new Error(`the type ${node.name} stands for itself`);
    if (seen.has(node.name)) return [];
    if (twice.has(node.name)) throw new Error(`the type ${node.name} is declared twice`);
    if (!aliases.has(node.name)) throw new Error(`the type ${node.name} is not a declared alias`);
    seen.add(node.name);
    return members(aliases.get(node.name), seen, [...path, node.name]);
  }

  function literals(node) {
    const values = [];
    for (const member of members(node, new Set(), [])) {
      if (member.kind === "literal") values.push(member.value);
      else if (member.kind === "null") values.push(null);
      else if (member.kind === "boolean") values.push(true, false);
      else return undefined;
    }
    return values;
  }

  function tags(member, others) {
    if (member.kind !== "object") return [];
    const required = (object, name) => object.keys.find((key) => key.name === name && !key.optional && literals(key.type) !== undefined);
    return member.keys
      .filter((key) => required(member, key.name) && others.some((other) => other.kind === "object" && required(other, key.name)))
      .map((key) => ({ name: key.name, values: literals(key.type) }));
  }

  function prepare(node) {
    if (ready.has(node)) return ready.get(node);
    const list = members(node, new Set(), []);
    if (list.length !== 1) {
      const union = { kind: "union", members: [], tags: list.map((member) => tags(member, list.filter((other) => other !== member))) };
      ready.set(node, union);
      union.members = list.map(prepare);
      return union;
    }
    const [only] = list;
    if (only.kind === "map") throw new Error("Map is not allowed in a message type");
    if (only.kind === "brand") throw new Error("a __label brand must intersect a base type");
    if (only.fault !== undefined) throw new Error(only.fault);
    if (ready.has(only)) return ready.get(only);
    ready.set(node, only);
    ready.set(only, only);
    if (only.kind === "array") only.element = prepare(only.element);
    if (only.kind === "tuple") only.elements = only.elements.map(prepare);
    if (only.kind === "object") for (const key of only.keys) key.type = prepare(key.type);
    return only;
  }

  return prepare(message);
}

const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const undeclared = (type, value) => Object.keys(value).some((name) => !type.keys.some((key) => key.name === name));

function look(type, value, tags) {
  if (type.kind === "literal") return value === type.value;
  if (type.kind === "null") return value === null;
  if (type.kind === "undefined") return false;
  if (type.kind === "array") return Array.isArray(value);
  if (type.kind === "tuple") return Array.isArray(value) && value.length === type.elements.length;
  if (type.kind !== "object") return typeof value === type.kind;
  return (
    object(value) &&
    type.keys.every((key) => key.optional || Object.hasOwn(value, key.name)) &&
    !undeclared(type, value) &&
    tags.every((tag) => tag.values.includes(value[tag.name]))
  );
}

export function misfit(type, value) {
  if (type.kind === "union") {
    const picked = type.members.findIndex((member, index) => look(member, value, type.tags[index]));
    return picked === -1 ? [] : misfit(type.members[picked], value);
  }
  if (type.kind === "object") {
    if (!object(value) || undeclared(type, value)) return [];
    for (const key of type.keys) {
      if (!Object.hasOwn(value, key.name)) {
        if (!key.optional) return [key.name];
        continue;
      }
      const place = misfit(key.type, value[key.name]);
      if (place !== undefined) return [key.name, ...place];
    }
    return undefined;
  }
  if (!look(type, value, [])) return [];
  if (type.kind !== "array" && type.kind !== "tuple") return undefined;
  for (const index of value.keys()) {
    const place = misfit(type.kind === "array" ? type.element : type.elements[index], value[index]);
    if (place !== undefined) return [index, ...place];
  }
  return undefined;
}
