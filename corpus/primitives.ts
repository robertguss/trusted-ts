type State = {
  counts: Map<string, number>;
  alias: Map<string, number>;
  log: string[];
  plain: { size: number; get: string; has: boolean };
};

export const start: State = {
  counts: new Map<string, number>([
    ["__proto__", 1],
    ["constructor", 2],
    ["toString", 3],
    ["__proto__", 10],
  ]),
  alias: new Map<string, number>(),
  log: ["init"],
  plain: { size: 42, get: "ok", has: true },
};

type Msg =
  | { op: "map_ops"; key: string; val: number }
  | { op: "map_del"; key: string }
  | { op: "map_batch"; prefix: string; n: number }
  | { op: "share_check" }
  | { op: "str_ops"; text: string; needle: string; a?: number; b?: number }
  | { op: "arr_ops"; nums: number[]; want: number; from?: number }
  | { op: "plain_check" };

export function handle(state: State, msg: Msg) {
  if (msg.op === "map_ops") {
    const before = state.counts.has(msg.key);
    const prev = state.counts.get(msg.key);
    const ret = state.counts.set(msg.key, msg.val);
    const sameRef = ret === state.counts;
    return [
      state,
      {
        before,
        prev,
        now: state.counts.get(msg.key),
        size: state.counts.size,
        sameRef,
      },
    ];
  }
  if (msg.op === "map_del") {
    const existed = state.counts.delete(msg.key);
    const again = state.counts.delete(msg.key);
    return [
      state,
      { existed, again, has: state.counts.has(msg.key), size: state.counts.size },
    ];
  }
  if (msg.op === "map_batch") {
    const temp = new Map<string, string>([
      ["first", "1"],
      ["second", "2"],
    ]);
    let i = 0;
    while (i < msg.n) {
      const k = msg.prefix + i;
      state.counts.set(k, i);
      if (i % 2 === 0) {
        state.counts.delete(k);
      }
      i = i + 1;
    }
    return [
      state,
      {
        countsSize: state.counts.size,
        tempFirst: temp.get("first"),
        tempSize: temp.size,
        proto: state.counts.get("__proto__"),
      },
    ];
  }
  if (msg.op === "share_check") {
    const shared = new Map<string, number>();
    state.alias = shared;
    shared.set("k", 77);
    const visible = state.alias.get("k");
    const eq = state.alias === shared;
    return [state, { visible, eq, aliasSize: state.alias.size }];
  }
  if (msg.op === "str_ops") {
    const s = msg.text;
    const nan = 0 / 0;
    const inf = 1 / 0;
    const ninf = -1 / 0;
    return [
      state,
      {
        len: s.length,
        sliceAll: s.slice(),
        sliceAB: s.slice(msg.a, msg.b),
        sliceNeg: s.slice(-3, -1),
        sliceNanInf: s.slice(nan, inf),
        sliceNinf: s.slice(ninf, 2.9),
        sw0: s.startsWith(msg.needle),
        swA: s.startsWith(msg.needle, msg.a),
        swNeg: s.startsWith(msg.needle, -5),
        ew0: s.endsWith(msg.needle),
        ewB: s.endsWith(msg.needle, msg.b),
        ewNeg: s.endsWith("", -2),
        idx0: s.indexOf(msg.needle),
        idxA: s.indexOf(msg.needle, msg.a),
        idxEmptyBig: s.indexOf("", 999),
        c0: s.charCodeAt(0),
        cNan: s.charCodeAt(nan),
        cNeg: s.charCodeAt(-1),
        cFloat: s.charCodeAt(1.8),
        cInf: s.charCodeAt(inf),
      },
    ];
  }
  if (msg.op === "arr_ops") {
    const copy = msg.nums.slice();
    const popped1 = copy.pop();
    const sliceNeg = msg.nums.slice(-3, -1);
    const empty: number[] = [];
    const poppedEmpty = empty.pop();
    const nanArr = [0 / 0, -0, 10, 20, 10];
    return [
      state,
      {
        popped1,
        remLen: copy.length,
        poppedEmpty,
        sliceNeg,
        idxPlain: msg.nums.indexOf(msg.want),
        idxFrom: msg.nums.indexOf(msg.want, msg.from),
        idxNan: nanArr.indexOf(0 / 0),
        idxZero: nanArr.indexOf(0),
        idxNegFrom: nanArr.indexOf(10, -3),
        idxInfFrom: nanArr.indexOf(10, 1 / 0),
        idxNinfFrom: nanArr.indexOf(10, -1 / 0),
      },
    ];
  }
  return [
    state,
    {
      plainSize: state.plain.size,
      plainGet: state.plain.get,
      plainHas: state.plain.has,
    },
  ];
}
