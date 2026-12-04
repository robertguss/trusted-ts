import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

const WORD = /[\p{ID_Start}$_][\p{ID_Continue}$\u200c\u200d]*/uy;
const NUMBER = /(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?/y;
const SPACE = /(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)+/y;
const SIMPLE = new Set(["number", "string", "boolean", "null", "undefined"]);
export const REFUSED_PROPERTIES = new Set([
  "__proto__", "constructor", "prototype", "__defineGetter__", "__defineSetter__",
  "__lookupGetter__", "__lookupSetter__", "__tts_map", "__tts_set", "__tts_state",
  "__tts_seq", "__tts_frames",
]);
const BUILTIN_TYPES = new Set(["Array", "ReadonlyArray", "Map", "Set", "Record", "Promise", "RegExp"]);
const stringValue = (token) => new Function(`"use strict"; return ${token.text};`)();
const CAPS_OPS = new Set(["ask", "peer", "http", "timer", "kv", "crypto"]);
const HTTP_REQ_KEYS = new Set(["origin", "method", "path", "headers", "body", "json", "parse"]);
const KV_REQ_KEYS = new Set(["store", "op", "key", "value", "prefix", "limit"]);
const CRYPTO_REQ_KEYS = new Set(["op", "data", "a", "b", "key", "signature", "encoding"]);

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
  const eatArrow = () => peek() === "=" && list[at + 1]?.text === ">" && (at += 2, true);
  const need = (text) => {
    if (!eat(text)) throw new Error(`expected ${text} in a type`);
  };
  const word = () => {
    const token = list[at];
    if (token?.kind !== "word") throw new Error("expected a name in a type");
    at += 1;
    return token.text;
  };

  function paramList() {
    const params = [];
    while (!eat(")")) {
      const name = word();
      const optional = eat("?");
      const paramType = eat(":") ? type() : undefined;
      params.push({ name, optional, type: paramType });
      if (!eat(",") && peek() !== ")") throw new Error("expected , or ) in parameter list");
    }
    return params;
  }

  function typeParameters(name) {
    if (BUILTIN_TYPES.has(name)) throw new Error(`the built-in type ${name} may not be shadowed`);
    const params = [];
    if (eat("<")) {
      do {
        const param = word();
        if (BUILTIN_TYPES.has(param)) throw new Error(`the built-in type ${param} may not be shadowed`);
        params.push(param);
      } while (eat(",") && peek() !== ">");
      need(">");
    }
    return params;
  }

  function reference(name) {
    const args = [];
    if (eat("<")) {
      do {
        args.push(type());
      } while (eat(",") && peek() !== ">");
      need(">");
    }
    return { kind: "alias", name, args };
  }

  function objectFields() {
    const keys = [];
    let rest;
    let fault;
    while (!eat("}")) {
      const next = list[at + 1];
      const isReadonly = peek() === "readonly" && (next?.kind === "word" || next?.kind === "string" || next?.text === "[") && (at += 1, true);
      if (eat("[")) {
        word();
        need(":");
        need("string");
        need("]");
        need(":");
        if (rest !== undefined) fault ??= "an object may have only one string index signature";
        rest = type();
        if (!eat(";")) eat(",");
        continue;
      }
      const quoted = list[at]?.kind === "string";
      const name = quoted ? stringValue(list[at++]) : word();
      if (quoted && REFUSED_PROPERTIES.has(name)) fault ??= `refused property ${name}`;
      if (isReadonly && name === "__label") {
        throw new Error("a __label brand must hold one non-empty string literal");
      }
      if (keys.some((key) => key.name === name)) fault ??= `the key ${name} is declared twice`;
      const optional = eat("?");
      if (!isReadonly && eat("(")) {
        const params = paramList();
        if (eat(":")) keys.push({ name, optional, type: { kind: "fn", params, returnType: type() } });
        else fault ??= `the key ${name} has no type`;
      } else if (eat(":")) {
        keys.push({ name, optional, type: type() });
      } else {
        fault ??= `the key ${name} has no type`;
      }
      if (!eat(";")) eat(",");
    }
    return { kind: "object", keys, rest, fault };
  }

  function primary() {
    const token = list[at];
    if (token === undefined) throw new Error("a type does not end");
    at += 1;
    if (token.kind === "string") return { kind: "literal", value: stringValue(token) };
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
    if (token.text === "Set" && peek() === "<") {
      need("<");
      const elemType = type();
      need(">");
      return { kind: "set", elemType };
    }
    if (token.text === "Promise" && peek() === "<") {
      need("<");
      const inner = type();
      need(">");
      return { kind: "promise", inner };
    }
    if (["Array", "ReadonlyArray"].includes(token.text) && peek() === "<") {
      const { args } = reference(token.text);
      if (args.length !== 1) throw new Error(`${token.text} requires one type argument`);
      return { kind: "array", element: args[0] };
    }
    if (token.text === "Record" && peek() === "<") {
      const { args } = reference(token.text);
      if (args.length !== 2) throw new Error("Record requires two type arguments");
      return { kind: "object", keys: [], indexKey: args[0], rest: args[1] };
    }
    if (token.kind === "word") return reference(token.text);
    if (token.text === "(") {
      if (peek() === ")" && list[at + 1]?.text === "=" && list[at + 2]?.text === ">") {
        at += 3;
        return { kind: "fn", params: [], returnType: type() };
      }
      if (
        list[at]?.kind === "word" &&
        (list[at + 1]?.text === ":" ||
          list[at + 1]?.text === "?" ||
          list[at + 1]?.text === "," ||
          (list[at + 1]?.text === ")" && list[at + 2]?.text === "=" && list[at + 3]?.text === ">"))
      ) {
        const params = paramList();
        if (!eatArrow()) throw new Error("expected => in function type");
        return { kind: "fn", params, returnType: type() };
      }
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
  let caps;
  let prevState;
  let isAsync = false;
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
    } else if (token.text === "type" && list[at]?.kind === "word" && ["=", "<"].includes(list[at + 1]?.text)) {
      const isExported = list[at - 2]?.text === "export";
      const name = word();
      const params = typeParameters(name);
      need("=");
      if (aliases.has(name)) twice.add(name);
      aliases.set(name, { ...type(), typeParams: params });
      if (isExported) exportedAliases.add(name);
    } else if (token.text === "interface" && list[at]?.kind === "word") {
      const isExported = list[at - 2]?.text === "export";
      const name = word();
      const params = typeParameters(name);
      const parents = [];
      if (eat("extends")) {
        do {
          parents.push(reference(word()));
        } while (eat(","));
      }
      need("{");
      if (aliases.has(name)) twice.add(name);
      const obj = objectFields();
      obj.isInterface = true;
      obj.typeParams = params;
      if (parents.length > 0) obj.extends = parents;
      aliases.set(name, obj);
      if (isExported) exportedAliases.add(name);
    } else if (token.text === "function") {
      const fnAsync = list[at - 2]?.text === "async";
      const fnExported = fnAsync ? list[at - 3]?.text === "export" : list[at - 2]?.text === "export";
      if (requireHandle && fnExported && peek() === "handle") {
        const parameter = () => (word(), eat("?"), eat(":") ? type() : undefined);
        isAsync = fnAsync;
        at += 1;
        need("(");
        depth += 1;
        if (peek() !== ")") parameter();
        if (!eat(",") || peek() === ")") throw new Error("handle has no parameter for the message");
        message = parameter();
        if (message === undefined) throw new Error("the message parameter of handle has no type");
        if (eat(",") && peek() !== ")") {
          if (!fnAsync) throw new Error("non-async handle may not declare a third parameter");
          caps = parameter();
          if (caps === undefined) throw new Error("the caps parameter of async handle has no type");
        }
      } else if (requireHandle && fnExported && !fnAsync && peek() === "migrate") {
        const parameter = () => (word(), eat("?"), eat(":") ? type() : undefined);
        at += 1;
        need("(");
        depth += 1;
        if (peek() === ")") throw new Error("migrate must take exactly one parameter");
        prevState = parameter();
        if (prevState === undefined) throw new Error("the parameter of migrate has no type");
        if (eat(",")) throw new Error("migrate must take exactly one parameter");
      }
    }
  }
  if (requireHandle && message === undefined) throw new Error("no exported function handle was found");
  return { aliases, exportedAliases, imports, twice, message, caps, prevState, isAsync };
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

function mapNode(node, visitReference, visitArgs = true) {
  const visit = (n) => mapNode(n, visitReference, visitArgs);
  if (node.kind === "alias") return visitReference(visitArgs ? { ...node, args: node.args.map(visit) } : node);
  if (node.kind === "array") return { ...node, element: visit(node.element) };
  if (node.kind === "tuple") return { ...node, elements: node.elements.map(visit) };
  if (node.kind === "union") return { ...node, members: node.members.map(visit) };
  if (node.kind === "intersection") return { ...node, left: visit(node.left), right: visit(node.right) };
  if (node.kind === "promise") return { ...node, inner: visit(node.inner) };
  if (node.kind === "map") return { ...node, keyType: visit(node.keyType), valueType: visit(node.valueType) };
  if (node.kind === "set") return { ...node, elemType: visit(node.elemType) };
  if (node.kind === "fn") {
    return {
      ...node,
      params: node.params.map((p) => ({ ...p, type: p.type && visit(p.type) })),
      returnType: visit(node.returnType),
    };
  }
  if (node.kind === "object") {
    return {
      ...node,
      extends: node.extends?.map(visit),
      rest: node.rest && visit(node.rest),
      indexKey: node.indexKey && visit(node.indexKey),
      keys: node.keys.map((k) => ({ ...k, type: visit(k.type) })),
    };
  }
  return { ...node };
}

function cloneNode(node) {
  return mapNode(node, (reference) => reference);
}

function renameAliases(node, fromAliases, intoAliases, prefix) {
  const copy = (decl) => mapNode(decl, (reference) => {
    const { name } = reference;
    if (decl.typeParams?.includes(name) || !fromAliases.has(name)) return reference;
    const mangled = `${prefix}::${name}`;
    if (!intoAliases.has(mangled)) {
      intoAliases.set(mangled, { kind: "null" });
      intoAliases.set(mangled, copy(fromAliases.get(name)));
    }
    return { ...reference, name: mangled };
  });
  return copy(node);
}

export function programSignature(source, filePath) {
  const { aliases, twice, message, caps, prevState, isAsync } = loadModuleGraph(source, filePath);
  const ready = new Map();
  const prevReady = new Map();

  function declaration(reference) {
    const { name, args } = reference;
    if (twice.has(name)) throw new Error(`the type ${name} is declared twice`);
    const decl = aliases.get(name);
    if (!decl) throw new Error(`the type ${name} is not a declared alias`);
    if (decl.typeParams.length !== args.length) throw new Error(`wrong number of type arguments for ${name}`);
    return decl;
  }

  function expand(node, bindings, depth) {
    return mapNode(node, (ref) => {
      if (bindings.has(ref.name)) return cloneNode(bindings.get(ref.name));
      return ref.args.length > 0 ? instantiate(ref, depth, bindings) : ref;
    }, false);
  }

  function instantiate(reference, depth, outer = new Map()) {
    const decl = declaration(reference);
    if (reference.args.length === 0) return decl;
    if (depth >= 16) throw new Error("generic type instantiation exceeds depth 16");
    const bindings = new Map(decl.typeParams.map((name, index) => [name, expand(reference.args[index], outer, depth + 1)]));
    const expanded = expand(decl, bindings, depth + 1);
    return { ...expanded, declName: reference.name };
  }

  function checkBrand(node, path) {
    if (node.kind === "brand") return;
    if (node.kind === "alias") {
      if (path.includes(node.name)) throw new Error(`the type ${node.name} stands for itself`);
      if (twice.has(node.name)) throw new Error(`the type ${node.name} is declared twice`);
      if (!aliases.has(node.name)) throw new Error(`the type ${node.name} is not a declared alias`);
      checkBrand(instantiate(node, 0), [...path, node.name]);
      return;
    }
    throw new Error("only __label brand intersections are allowed");
  }

  function flattenInterface(obj, path) {
    if (obj.kind !== "object" || !obj.extends || obj.extends.length === 0) return obj;
    const mergedKeys = [];
    const seenKeys = new Set();
    let fault = obj.fault;
    let rest = obj.rest;
    for (const parent of obj.extends) {
      const parentName = parent.name ?? parent.declName;
      if (path.includes(parentName)) throw new Error(`the interface ${parentName} extends itself`);
      const rawParent = parent.kind === "alias" ? instantiate(parent, 0) : parent;
      if (rawParent.kind !== "object" || !rawParent.isInterface) {
        throw new Error(`interface extends target ${parentName} must be an interface`);
      }
      const flatParent = flattenInterface(rawParent, [...path, parentName]);
      if (flatParent.fault !== undefined) fault ??= flatParent.fault;
      if (rest !== undefined && flatParent.rest !== undefined) fault ??= "an object may have only one string index signature";
      rest ??= flatParent.rest;
      for (const key of flatParent.keys) {
        if (seenKeys.has(key.name)) fault ??= `the key ${key.name} is declared twice`;
        seenKeys.add(key.name);
        mergedKeys.push({ name: key.name, optional: key.optional, type: key.type });
      }
    }
    for (const key of obj.keys) {
      if (seenKeys.has(key.name)) fault ??= `the key ${key.name} is declared twice`;
      seenKeys.add(key.name);
      mergedKeys.push(key);
    }
    return { ...obj, keys: mergedKeys, rest, fault, extends: undefined };
  }

  function members(node, seen, path) {
    if (node.kind === "union") return node.members.flatMap((member) => members(member, seen, path));
    if (node.kind === "intersection") {
      checkBrand(node.right, path);
      return members(node.left, seen, path);
    }
    if (node.kind === "object" && node.extends?.length) return [flattenInterface(node, path)];
    if (node.kind !== "alias") return [node];
    if (path.includes(node.name)) throw new Error(`the type ${node.name} stands for itself`);
    if (node.args.length === 0) {
      if (seen.has(node.name)) return [];
      seen.add(node.name);
    }
    return members(instantiate(node, 0), seen, [...path, node.name]);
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

  function apart(left, right) {
    const requiresMissing = (a, b) => a.keys.some((key) => !key.optional && b.rest === undefined && !b.keys.some((other) => other.name === key.name));
    if (requiresMissing(left, right) || requiresMissing(right, left)) return true;
    return tags(left, [right]).some((tag) => {
      const other = right.keys.find((key) => key.name === tag.name);
      return literals(other.type).every((value) => !tag.values.includes(value));
    });
  }

  function prepare(node, allowCollections = false) {
    const memo = allowCollections ? prevReady : ready;
    if (memo.has(node)) return memo.get(node);
    const list = members(node, new Set(), []);
    if (list.length !== 1) {
      for (const [index, member] of list.entries()) {
        if (member.kind !== "object") continue;
        for (const other of list.slice(index + 1)) {
          if (other.kind === "object" && (member.rest !== undefined || other.rest !== undefined) && !apart(member, other)) {
            throw new Error("open object union members are not apart");
          }
        }
      }
      const union = { kind: "union", members: [], tags: list.map((member) => tags(member, list.filter((other) => other !== member))) };
      memo.set(node, union);
      union.members = list.map((member) => prepare(member, allowCollections));
      return union;
    }
    const [only] = list;
    if ((only.kind === "map" || only.kind === "set") && !allowCollections) {
      throw new Error(`${only.kind === "map" ? "Map" : "Set"} is not allowed in a message type`);
    }
    if (only.kind === "promise") throw new Error("Promise is not allowed in a message type");
    if (only.kind === "fn") throw new Error("function types are not allowed in a message type");
    if (only.kind === "brand") throw new Error("a __label brand must intersect a base type");
    if (only.fault !== undefined) throw new Error(only.fault);
    if (only.indexKey !== undefined && only.indexKey.kind !== "string") throw new Error("Record requires string keys");
    if (memo.has(only)) return memo.get(only);
    const result = { ...only };
    memo.set(node, result);
    memo.set(only, result);
    const next = (child) => prepare(child, allowCollections);
    if (only.kind === "array") result.element = next(only.element);
    if (only.kind === "tuple") result.elements = only.elements.map(next);
    if (only.kind === "object") {
      result.keys = only.keys.map((key) => ({ ...key, type: next(key.type) }));
      if (only.rest !== undefined) result.rest = next(only.rest);
    }
    if (only.kind === "map") {
      if (next(only.keyType).kind !== "string") throw new Error("snapshot Map keys must be strings");
      result.valueType = next(only.valueType);
    }
    if (only.kind === "set" && next(only.elemType).kind !== "string") throw new Error("snapshot Set elements must be strings");
    return result;
  }

  const isStringOrLit = (node) => {
    const list = members(node, new Set(), []);
    return list.length > 0 && list.every((m) => m.kind === "string" || (m.kind === "literal" && typeof m.value === "string"));
  };
  const isNumberOrLit = (node) => {
    const list = members(node, new Set(), []);
    return list.length > 0 && list.every((m) => m.kind === "number" || (m.kind === "literal" && typeof m.value === "number"));
  };

  function validateCrossingArg(node, label) {
    prepare(cloneNode(node));
  }

  const capsOps = new Set();
  const envelopes = [];

  if (caps !== undefined) {
    const capsList = members(caps, new Set(), []);
    if (capsList.length !== 1 || capsList[0].kind !== "object") {
      throw new Error("Caps must be an interface or object type");
    }
    const capsObj = capsList[0];
    if (capsObj.fault !== undefined) throw new Error(capsObj.fault);
    if (capsObj.rest !== undefined) throw new Error("Caps cannot have an index signature");
    if (capsObj.keys.length === 0) throw new Error("Caps must declare at least one capability");

    for (const entry of capsObj.keys) {
      if (!CAPS_OPS.has(entry.name)) throw new Error(`${entry.name} is not a valid Caps capability`);
      if (entry.optional) throw new Error(`Caps capability ${entry.name} may not be optional`);
      const fnList = members(entry.type, new Set(), []);
      if (fnList.length !== 1 || fnList[0].kind !== "fn") {
        throw new Error(`Caps capability ${entry.name} must be a method or function signature`);
      }
      const sig = fnList[0];
      for (const p of sig.params) {
        if (p.optional || p.type === undefined) {
          throw new Error(`parameter ${p.name} of Caps.${entry.name} must be required and typed`);
        }
      }
      if (entry.name === "ask") {
        if (sig.params.length !== 3) throw new Error("Caps.ask must take (box, fn, args)");
        if (!isStringOrLit(sig.params[0].type) || !isStringOrLit(sig.params[1].type)) {
          throw new Error("Caps.ask box and fn parameters must be string or string literals");
        }
        const argsList = members(sig.params[2].type, new Set(), []);
        if (argsList.length === 0 || !argsList.every((m) => m.kind === "array" || m.kind === "tuple")) {
          throw new Error("Caps.ask args parameter must be a tuple or array type");
        }
        validateCrossingArg(sig.params[2].type, "ask");
      } else if (entry.name === "peer") {
        if (sig.params.length !== 2) throw new Error("Caps.peer must take (to, msg)");
        if (!isStringOrLit(sig.params[0].type)) {
          throw new Error("Caps.peer to parameter must be string or string literals");
        }
        validateCrossingArg(sig.params[1].type, "peer");
      } else if (entry.name === "http") {
        if (sig.params.length !== 1) throw new Error("Caps.http must take (req)");
        const reqList = members(sig.params[0].type, new Set(), []);
        if (reqList.length === 0 || !reqList.every((m) => m.kind === "object")) {
          throw new Error("Caps.http req parameter must be an object type");
        }
        for (const reqObj of reqList) {
          if (reqObj.fault !== undefined) throw new Error(reqObj.fault);
          if (reqObj.rest !== undefined) throw new Error("a Caps request envelope cannot have an index signature");
          for (const reqName of ["origin", "method", "path"]) {
            const k = reqObj.keys.find((x) => x.name === reqName && !x.optional);
            if (!k || !isStringOrLit(k.type)) {
              throw new Error(`Caps.http req requires string field ${reqName}`);
            }
          }
          for (const k of reqObj.keys) {
            if (!HTTP_REQ_KEYS.has(k.name)) {
              throw new Error(`Caps.http req field ${k.name} is not allowed`);
            }
          }
        }
        validateCrossingArg(sig.params[0].type, "http");
      } else if (entry.name === "timer") {
        if (sig.params.length !== 1 || !isNumberOrLit(sig.params[0].type)) {
          throw new Error("Caps.timer must take (afterMs: number)");
        }
      } else if (entry.name === "kv") {
        if (sig.params.length !== 1) throw new Error("Caps.kv must take (req)");
        const reqList = members(sig.params[0].type, new Set(), []);
        if (reqList.length === 0 || !reqList.every((m) => m.kind === "object")) {
          throw new Error("Caps.kv req parameter must be an object type");
        }
        for (const reqObj of reqList) {
          if (reqObj.fault !== undefined) throw new Error(reqObj.fault);
          if (reqObj.rest !== undefined) throw new Error("a Caps request envelope cannot have an index signature");
          for (const reqName of ["store", "op"]) {
            const k = reqObj.keys.find((x) => x.name === reqName && !x.optional);
            if (!k || !isStringOrLit(k.type)) {
              throw new Error(`Caps.kv req requires string field ${reqName}`);
            }
          }
          for (const k of reqObj.keys) {
            if (!KV_REQ_KEYS.has(k.name)) {
              throw new Error(`Caps.kv req field ${k.name} is not allowed`);
            }
          }
        }
        validateCrossingArg(sig.params[0].type, "kv");
      } else if (entry.name === "crypto") {
        if (sig.params.length !== 1) throw new Error("Caps.crypto must take (req)");
        const reqList = members(sig.params[0].type, new Set(), []);
        if (reqList.length === 0 || !reqList.every((m) => m.kind === "object")) {
          throw new Error("Caps.crypto req parameter must be an object type");
        }
        for (const reqObj of reqList) {
          if (reqObj.fault !== undefined) throw new Error(reqObj.fault);
          if (reqObj.rest !== undefined) throw new Error("a Caps request envelope cannot have an index signature");
          const opKey = reqObj.keys.find((x) => x.name === "op" && !x.optional);
          if (!opKey || !isStringOrLit(opKey.type)) {
            throw new Error("Caps.crypto req requires string field op");
          }
          for (const k of reqObj.keys) {
            if (!CRYPTO_REQ_KEYS.has(k.name)) {
              throw new Error(`Caps.crypto req field ${k.name} is not allowed`);
            }
          }
        }
        validateCrossingArg(sig.params[0].type, "crypto");
      }

      const retList = members(sig.returnType, new Set(), []);
      if (retList.length !== 1 || retList[0].kind !== "promise") {
        throw new Error(`Caps.${entry.name} must return Promise<Ans>`);
      }
      const ansMembers = members(retList[0].inner, new Set(), []);
      if (ansMembers.length === 0) throw new Error(`Caps.${entry.name} answer type is empty`);
      const fromName = entry.name === "ask" ? "box" : entry.name;
      capsOps.add(entry.name);

      for (const ans of ansMembers) {
        if (ans.kind !== "object") throw new Error(`Caps.${entry.name} answer member must be an object type`);
        if (ans.fault !== undefined) throw new Error(ans.fault);
        if (ans.rest !== undefined) throw new Error("a Caps answer envelope cannot have an index signature");
        const fromField = { name: "from", optional: false, type: { kind: "literal", value: fromName } };
        const tagField = { name: "tag", optional: false, type: { kind: "string" } };
        if (ans.keys.length === 1 && ans.keys[0].name === "ok" && !ans.keys[0].optional) {
          if (entry.name === "timer") {
            const okList = members(ans.keys[0].type, new Set(), []);
            if (okList.length !== 1 || okList[0].kind !== "literal" || okList[0].value !== true) {
              throw new Error("Caps.timer ok member must be { ok: true }");
            }
            envelopes.push({ kind: "object", keys: [fromField, tagField] });
          } else {
            envelopes.push({
              kind: "object",
              keys: [fromField, tagField, { name: "ok", optional: false, type: cloneNode(ans.keys[0].type) }],
            });
          }
        } else if (ans.keys.some((k) => k.name === "error" && !k.optional)) {
          const allowedErrKeys = entry.name === "ask" ? new Set(["error", "code", "text"]) : new Set(["error"]);
          for (const k of ans.keys) {
            if (!allowedErrKeys.has(k.name) || !isStringOrLit(k.type)) {
              throw new Error(`Caps.${entry.name} error member has invalid key ${k.name}`);
            }
          }
          envelopes.push({
            kind: "object",
            keys: [
              fromField,
              tagField,
              ...ans.keys.map((k) => ({ name: k.name, optional: k.optional, type: cloneNode(k.type) })),
            ],
          });
        } else {
          throw new Error(`Caps.${entry.name} answer member must be an ok or error object`);
        }
      }
    }
  }

  const combined = envelopes.length > 0 ? { kind: "union", members: [message, ...envelopes] } : message;
  const prevStateType = prevState !== undefined ? prepare(prevState, true) : undefined;
  return { type: prepare(combined), prevStateType, isAsync, capsOps };
}

export function messageType(source, filePath) {
  return programSignature(source, filePath).type;
}

const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Map || value instanceof Set);
const extraKeys = (type, value) => Object.keys(value).filter((name) => !type.keys.some((key) => key.name === name));
const undeclared = (type, value) => type.rest === undefined
  ? extraKeys(type, value).length > 0
  : Object.keys(value).some((name) => REFUSED_PROPERTIES.has(name));

function look(type, value, tags) {
  if (type.kind === "literal") return value === type.value;
  if (type.kind === "null") return value === null;
  if (type.kind === "undefined") return value === undefined;
  if (type.kind === "map") return value instanceof Map;
  if (type.kind === "set") return value instanceof Set;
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
    if (type.rest !== undefined && extraKeys(type, value).some((name) => misfit(type.rest, value[name]) !== undefined)) return [];
    return undefined;
  }
  if (!look(type, value, [])) return [];
  if (type.kind === "map") {
    return [...value.values()].some((item) => misfit(type.valueType, item) !== undefined) ? [] : undefined;
  }
  if (type.kind !== "array" && type.kind !== "tuple") return undefined;
  for (const index of value.keys()) {
    const place = misfit(type.kind === "array" ? type.element : type.elements[index], value[index]);
    if (place !== undefined) return [index, ...place];
  }
  return undefined;
}
