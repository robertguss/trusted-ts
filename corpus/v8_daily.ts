import { crunchSeries, type BagPayload, type ExtraCfg } from "./lib/v8_types.ts";

interface PeerSuccess {
  readonly from: "peer";
  readonly ok: number;
}

interface PeerFailure {
  readonly from: "peer";
  readonly error: string;
}

interface TextOp {
  readonly kind: "text";
  readonly raw: string;
  readonly cfg?: ExtraCfg;
}

interface MathOp {
  readonly kind: "math";
  readonly nums: number[];
  readonly rawInt: string;
  readonly radix?: number;
  readonly rawFloat: string;
}

interface ObjectOp {
  readonly kind: "obj";
  readonly bag: BagPayload;
}

type Msg = PeerSuccess | PeerFailure | TextOp | MathOp | ObjectOp;

interface State {
  runs: number;
  tags: string[];
  pair: [number, number];
}

export const start: State = {
  runs: 0,
  tags: ["init"],
  pair: [10, 20],
};

function checkPredicates(v: number | string | null | undefined): boolean[] {
  return [
    Number.isFinite(v),
    Number.isNaN(v),
    Number.isInteger(v),
    Number.isSafeInteger(v),
  ];
}

function bumpIdx(tracker: { calls: number }): number {
  tracker.calls++;
  return 0;
}

function makeOrderPatch(): { b?: string; a: string; z?: number } {
  return { b: "two", a: "eh", z: 9 };
}

export function handle(state: State, msg: Msg) {
  let stepCount = state.runs;
  const preInc = ++stepCount;
  const postInc = stepCount++;
  const postDec = stepCount--;
  const preDec = --stepCount;

  const tupleBox: [number, number] = [...state.pair];
  const old0 = tupleBox[0]++;
  const new1 = --tupleBox[1];
  tupleBox[0] *= 3;
  tupleBox[1] %= 7;

  const counterObj = { v: 5 };
  const cPost = counterObj.v++;
  const cPre = ++counterObj.v;
  counterObj.v /= 2;

  if ("from" in msg) {
    if ("error" in msg) {
      const cleaned = msg.error.trim().toLowerCase();
      const next: State = { ...state, runs: state.runs + 1 };
      return [
        next,
        {
          branch: "peer_err",
          cleaned,
          incs: [preInc, postInc, postDec, preDec, old0, new1, cPost, cPre, counterObj.v],
          tupleBox,
        },
      ];
    }
    const [seriesAcc, seriesSeen] = crunchSeries(msg.ok, 2);
    const next: State = { ...state, runs: state.runs + 1, pair: tupleBox };
    return [
      next,
      {
        branch: "peer_ok",
        seriesAcc,
        seriesSeen,
        clamped: Math.max(0, Math.min(50, Math.round(Math.abs(msg.ok)))),
      },
    ];
  }

  if (msg.kind === "text") {
    const tracker = { calls: 0 };
    const optTag = msg.cfg?.tags?.[bumpIdx(tracker)]?.trim().toUpperCase();
    const pfx = msg.cfg?.prefix?.trimStart().trimEnd() ?? "def";
    const factor = msg.cfg?.factor ?? 2;

    const sigmaLow = "ΣΣ ΟΣ Α\u0301Σ".toLowerCase();
    const sharpUp = "straße".toUpperCase();
    const loneKeep = "\ud83dA".toLowerCase() + "|" + "\ud83da".toUpperCase();
    const wsTrim = "\u00a0\ufeff\t hi \u2028\n".trim();

    const splitChars = "abca".split("", 3);
    const splitZero = "a,b,c".split(",", 0);
    const splitParts = msg.raw.split(",");
    const cleanedParts: string[] = [];
    for (let i = 0; i < splitParts.length; i++) {
      const part = splitParts[i]?.trim() ?? "";
      if (part.length === 0) {
        continue;
      }
      cleanedParts.push(part);
    }

    const substOne = "foo_bar_foo".replace("bar", "[$&|$`|$'|$$|$1]");
    const substAll = "a-a".replaceAll("a", "($&)");
    const emptyRep = "xy".replace("", "^") + "/" + "xy".replaceAll("", ".");
    const padded = pfx.padStart(4, "01").padEnd(7, "xyz").padStart(2, "!");
    const emptyPad = "ok".padStart(5, "");
    const repeated = "ha".repeat(factor) + ":" + "z".repeat(0) + ":" + "z".repeat(0 / 0);

    const strSearch = [
      msg.raw.includes("foo"),
      msg.raw.includes("foo", 4),
      "abca".lastIndexOf("a"),
      "abca".lastIndexOf("a", 2),
      "abca".lastIndexOf("a", 0 / 0),
    ];

    const mergedTags = [...state.tags, ...cleanedParts].concat([padded]);
    const next: State = { ...state, runs: state.runs + 1, tags: mergedTags };
    return [
      next,
      {
        optTag: optTag ?? "NONE",
        sideEffects: tracker.calls,
        sigmaLow,
        sharpUp,
        loneKeep,
        wsTrim,
        splitChars,
        splitZero,
        substOne,
        substAll,
        emptyRep,
        emptyPad,
        repeated,
        strSearch,
        joined: mergedTags.join("|"),
        joinedDefault: [1, null, undefined, true, "x"].join(),
      },
    ];
  }

  if (msg.kind === "math") {
    const nan = 0 / 0;
    const negZeroRound = 1 / Math.round(-0.5);
    const negZeroCeil = 1 / Math.ceil(-0.5);
    const negZeroTrunc = 1 / Math.trunc(-0.5);
    const minSignedZero = 1 / Math.min(0, -0);
    const maxSignedZero = 1 / Math.max(-0, 0);
    const nearHalf = Math.round(0.49999999999999994);
    const rounds = [
      Math.floor(1.9),
      Math.floor(-1.1),
      Math.ceil(1.1),
      Math.round(0.5),
      Math.round(-0.51),
      Math.round(-2.5),
      Math.trunc(-2.9),
      Math.abs(-3.5),
      nearHalf,
    ];
    const arrWithNan = [10, nan, 20, 10];
    const arrChecks = [
      arrWithNan.includes(nan),
      arrWithNan.includes(20, -2),
      arrWithNan.lastIndexOf(10),
      arrWithNan.lastIndexOf(10, 2),
      arrWithNan.lastIndexOf(10, undefined),
      arrWithNan.lastIndexOf(nan),
    ];
    const pInt =
      msg.radix !== undefined ? parseInt(msg.rawInt, msg.radix) : parseInt(msg.rawInt);
    const pFlt = parseFloat(msg.rawFloat);
    const preds = [
      ...checkPredicates(42),
      ...checkPredicates(9007199254740991),
      ...checkPredicates(9007199254740992),
      ...checkPredicates(nan),
      ...checkPredicates(1 / 0),
      ...checkPredicates("42"),
    ];
    const next: State = { ...state, runs: state.runs + 1 };
    return [
      next,
      {
        negZeroSigns: [
          negZeroRound < 0 && !Number.isFinite(negZeroRound),
          negZeroCeil < 0 && !Number.isFinite(negZeroCeil),
          negZeroTrunc < 0 && !Number.isFinite(negZeroTrunc),
          minSignedZero < 0 && !Number.isFinite(minSignedZero),
          maxSignedZero > 0 && !Number.isFinite(maxSignedZero),
        ],
        rounds,
        arrChecks,
        pInt: Number.isNaN(pInt) ? "NaN" : pInt,
        pFlt: Number.isNaN(pFlt) ? "NaN" : !Number.isFinite(pFlt) ? (pFlt > 0 ? "+Inf" : "-Inf") : pFlt,
        preds,
      },
    ];
  }

  const presentUndef = { a: undefined, b: 1 };
  const orderObj = { z: 1, m: 2, ...makeOrderPatch(), tail: 3 };
  const bagKeys = Object.keys(msg.bag);
  const jsonText = JSON.stringify({
    bagKeys,
    orderKeys: Object.keys(orderObj),
    hasAlpha: "alpha" in msg.bag,
    hasBeta: "beta" in msg.bag,
    undefKeyPresent: "a" in presentUndef,
    omittedUndef: undefined,
    arr: [1, undefined, 0 / 0, 1 / 0],
    lone: "\ud83d",
    pairEmoji: "\ud83d\ude00",
    esc: "a\"b\\c\n\t\u0001",
  });
  const topUndef = JSON.stringify(undefined) === undefined;
  const next: State = { ...state, runs: state.runs + 1 };
  return [next, { jsonText, topUndef }];
}
