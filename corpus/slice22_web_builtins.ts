const EMAIL_RE = /^([a-z0-9._-]+)@([a-z0-9.-]+\.[a-z]{2,})$/i;
const WORD_G = /[a-z]+/gi;
const SEP_RE = /\s*,\s*/;
const CAP_SEP = /(,)|(;)/;
const MULTI_START = /^./gm;
const DOT_ALL = /a.b/s;
const BOUND_RE = /\bfoo\b/;
const LAZY_RE = /(a+?)(a+)/;
const QUANT_RE = /^[a-f0-9]{2,4}$/i;
const EVIL_RE = /^(a+)+$/;

interface Msg {
  readonly kind: "uri" | "b64" | "regex" | "edge" | "redos";
  readonly text: string;
  readonly extra?: string;
}

export const start: number = 0;

export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.kind === "uri") {
    const enc = encodeURIComponent(msg.text);
    const dec = decodeURIComponent(enc);
    let badEnc = false;
    try {
      encodeURIComponent("\uD800");
    } catch {
      badEnc = true;
    }
    let badDec = false;
    try {
      decodeURIComponent("%E0%A4%A");
    } catch {
      badDec = true;
    }
    return [state + 1, { enc, dec, badEnc, badDec }];
  }
  if (msg.kind === "b64") {
    const b64 = btoa(msg.text);
    const raw = atob(" \t\n\r" + b64 + "\f ");
    let badBtoa = false;
    try {
      btoa("\u0100");
    } catch {
      badBtoa = true;
    }
    let badAtob = false;
    try {
      atob("!!!");
    } catch {
      badAtob = true;
    }
    return [
      state + 1,
      {
        b64,
        same: raw === msg.text,
        unpadded: atob("YQ"),
        badBtoa,
        badAtob,
      },
    ];
  }
  if (msg.kind === "regex") {
    const localRe = /([a-z]+)=(\d+)/;
    const emailOk = EMAIL_RE.test(msg.text);
    const emailMatch = msg.text.match(EMAIL_RE);
    const words = msg.text.match(WORD_G);
    const swapped = msg.text.replace(EMAIL_RE, "$2::$1::$$::$&::$01");
    const extra = msg.extra ?? "";
    const localM = extra.match(localRe);
    const parts = extra.split(SEP_RE);
    const capParts = extra.split(CAP_SEP);
    return [
      state + 1,
      { emailOk, emailMatch, words, swapped, localM, parts, capParts },
    ];
  }
  if (msg.kind === "edge") {
    const ml = msg.text.match(MULTI_START);
    const ds = DOT_ALL.test(msg.text);
    const wb = BOUND_RE.test(msg.text);
    const nwb = /\Bfoo\B/.test(msg.text);
    const lazy = msg.text.match(LAZY_RE);
    const quant = QUANT_RE.test(msg.text);
    const zwMatch = "ab".match(/a*/g);
    const zwRepl = "abc".replace(/(?:)/g, "-");
    const zwSplit = "abc".split(/(?:)/);
    const emptySplit = "".split(/(?:)/);
    const optMatch = "a".match(/(a)(b)?/);
    const optRepl = "ab".replace(/(a)(x)?/, "$1|$2|$3|$`|$'");
    return [
      state + 1,
      {
        ml,
        ds,
        wb,
        nwb,
        lazy,
        quant,
        zwMatch,
        zwRepl,
        zwSplit,
        emptySplit,
        optMatch,
        optRepl,
      },
    ];
  }
  return [state + 1, { matched: EVIL_RE.test(msg.text) }];
}
