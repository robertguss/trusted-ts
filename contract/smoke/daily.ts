interface PeerOk {
  readonly from: "peer";
  readonly tag: number;
  readonly ok: number;
}

interface PeerErr {
  readonly from: "peer";
  readonly tag: number;
  readonly error: string;
}

interface IngestMsg {
  readonly kind: "ingest";
  readonly raw: string;
  readonly extra?: { readonly source?: string; readonly mult?: number };
}

interface InspectMsg {
  readonly kind: "inspect";
  readonly bag: { readonly a?: number; readonly b?: string };
}

type Msg = IngestMsg | InspectMsg | PeerOk | PeerErr;

interface State {
  count: number;
  tags: string[];
  lastSource: string;
}

export const start: State = { count: 0, tags: [], lastSource: "none" };

export function invariant(state: State): boolean {
  return Number.isInteger(state.count) && Number.isSafeInteger(state.count) && state.count >= 0;
}

export function handle(state: State, msg: Msg): [State, string] {
  if ("from" in msg) {
    if ("error" in msg) {
      return [state, "err:" + msg.error.trim().toLowerCase()];
    }
    const rounded = Math.max(0, Math.min(100, Math.round(Math.abs(msg.ok))));
    const next: State = { ...state, count: state.count + rounded };
    return [next, `${next.count}:${Math.floor(1.9)}:${Math.ceil(1.1)}:${Math.trunc(-2.7)}`];
  }
  if (msg.kind === "ingest") {
    const src = msg.extra?.source?.trimStart().trimEnd() ?? "default";
    const mult = msg.extra?.mult ?? 2;
    const parts = msg.raw.split(",");
    const added: string[] = [];
    let score = 1;
    for (let i = 0; i < parts.length; i++) {
      const rawItem = parts[i];
      const item = rawItem?.trim() ?? "";
      if (item.length === 0) {
        continue;
      }
      const clean = item.replaceAll("_", "-").replace("foo", "bar").toUpperCase();
      added.push(clean);
      const parsed = parseInt(clean, 10);
      if (!Number.isNaN(parsed) && Number.isFinite(parsed)) {
        score += parsed;
      } else {
        ++score;
      }
    }
    score *= mult;
    score /= 2;
    score %= 10;
    let bonus = 3;
    bonus--;
    const merged = [...state.tags, ...added].concat([src.padStart(3, "0").padEnd(4, "!")]);
    const f = parseFloat("2.5px");
    const summary = [
      merged.join("|"),
      merged.includes("BAR-1"),
      "" + merged.lastIndexOf("BAR-1"),
      src.includes("a"),
      "" + "abca".lastIndexOf("a"),
      "ha".repeat(bonus),
      "" + (score + Math.floor(f)),
    ].join("#");
    const next: State = { ...state, count: state.count + bonus, tags: merged, lastSource: src };
    return [next, summary];
  }
  const keys = Object.keys(msg.bag);
  const hasA = "a" in msg.bag;
  return [state, JSON.stringify({ bagKeys: keys, hasA, count: state.count })];
}
