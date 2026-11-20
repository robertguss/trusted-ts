export const KINDS = [
  "root_kind",
  "unknown_tag",
  "undeclared_key",
  "missing_key",
  "wrong_field",
  "optional_wrong",
  "tuple_length",
  "tuple_element",
  "array_element",
  "recursive_leaf",
];

function clone(value) {
  return structuredClone(value);
}

export function misfit(json, rand, forced) {
  const int = (n) => Math.floor(rand() * n);
  const pick = (list) => list[int(list.length)];
  const value = JSON.parse(json);
  const work = value.kind === "work";
  let kind = forced ?? pick(KINDS);
  if (!work && kind === "array_element") {
    kind = forced ?? "tuple_element";
  }

  if (kind === "root_kind") {
    return pick(['"not_an_object"', "42", "[1,2]", "null", "true"]);
  }
  if (kind === "unknown_tag") {
    const out = clone(value);
    out.kind = pick(["other", "", 1, null]);
    return JSON.stringify(out);
  }
  if (kind === "undeclared_key") {
    const out = clone(value);
    if (work && rand() < 0.5) {
      out.extra.intruder = 1;
    } else {
      out.intruder = pick([1, "x", null]);
    }
    return JSON.stringify(out);
  }
  if (kind === "missing_key") {
    const out = clone(value);
    if (work) {
      if (rand() < 0.5) delete out.extra.w;
      else delete out[pick(["k", "t", "f", "ns", "pair", "chain", "extra"])];
    } else {
      delete out.tag;
    }
    return JSON.stringify(out);
  }
  if (kind === "wrong_field") {
    const out = clone(value);
    if (work) {
      const target = pick(["k", "t", "f", "ns", "extra_w", "extra"]);
      if (target === "k") out.k = "not_a_number";
      else if (target === "t") out.t = 99;
      else if (target === "f") out.f = 0;
      else if (target === "ns") out.ns = { a: 1 };
      else if (target === "extra_w") out.extra.w = "bad";
      else out.extra = null;
    } else {
      out.tag = "not_a_tuple";
    }
    return JSON.stringify(out);
  }
  if (kind === "optional_wrong") {
    const out = clone(value);
    if (work) out.note = pick([123, null, false]);
    else out.chain = pick(["bad", 7, null]);
    return JSON.stringify(out);
  }
  if (kind === "tuple_length") {
    const out = clone(value);
    if (work) out.pair = pick([[1], [1, "a", 2], []]);
    else out.tag = pick([["a"], ["a", true, 1], []]);
    return JSON.stringify(out);
  }
  if (kind === "tuple_element") {
    const out = clone(value);
    if (work) {
      if (rand() < 0.5) out.pair[0] = "wrong";
      else out.pair[1] = 7;
    } else {
      if (rand() < 0.5) out.tag[0] = 7;
      else out.tag[1] = "wrong";
    }
    return JSON.stringify(out);
  }
  if (kind === "array_element") {
    const out = clone(value);
    if (!work) {
      return JSON.stringify({
        kind: "work",
        k: 0,
        t: "a",
        f: true,
        ns: [1, "bad"],
        pair: [1, "a"],
        chain: null,
        extra: { w: 1 },
      });
    }
    const at = int(out.ns.length + 1);
    out.ns.splice(at, 0, pick(['"bad"', null, true]));
    return JSON.stringify(out);
  }
  // recursive_leaf
  const out = clone(value);
  const depth = 1 + int(5);
  let node = rand() < 0.5 ? { v: "bad", next: null } : { v: 1, next: "bad" };
  for (let d = 0; d < depth; d += 1) {
    node = { v: d, next: node };
  }
  out.chain = node;
  return JSON.stringify(out);
}
