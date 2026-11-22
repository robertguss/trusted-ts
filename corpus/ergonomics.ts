import { scoreItem as computeScore, type SharedItem } from "./lib/shared.ts";

type State = {
  scores: Map<string, number>;
  history: string[];
  total: number;
};

// Same internal helper name `clampPositive` in entry module tests per-module symbol hygiene!
function clampPositive(n: number): number {
  return n + 1000;
}

export const start: State = {
  scores: new Map<string, number>([["seed", 5]]),
  history: [],
  total: 0,
};

type Msg =
  | { kind: "ingest"; items: SharedItem[] }
  | { kind: "classify"; code: number; fallback?: string }
  | { kind: "dump" };

export function handle(state: State, msg: Msg) {
  switch (msg.kind) {
    case "ingest": {
      for (const item of msg.items) {
        const [label, pts] = computeScore(item);
        if (pts === 0) {
          continue;
        }
        if (pts > 500) {
          break;
        }
        const prev = state.scores.get(label) ?? 0;
        state.scores.set(label, prev + pts);
        state.total += pts;
        state.history.push(`${label}=${prev + pts}`);
      }
      return [state, { total: state.total, count: state.scores.size, localCheck: clampPositive(1) }];
    }
    case "classify": {
      let tag = "";
      let steps = 0;
      // Default placed before `case 2` exercises ECMA-262 dispatch + fallthrough!
      switch (msg.code) {
        case 1:
          tag += "one;";
          break;
        default:
          tag += "def->";
        case 2:
          tag += "two;";
          break;
        case 3:
          tag += "three;";
      }
      const nums: [number, number, number] = [10, 20, 30];
      nums[1] += 5;
      nums[2] -= 3;
      for (const n of nums) {
        switch (n) {
          case 25:
            continue;
          default:
            steps += n;
        }
      }
      const chosen = msg.fallback ?? "none";
      const zeroOpt: number | null = msg.code === -999 ? null : 0;
      const emptyOpt: string | undefined = msg.code === -999 ? undefined : "";
      const zeroKeep = zeroOpt ?? 99;
      const emptyKeep = emptyOpt ?? "x";
      return [
        state,
        {
          tag,
          steps,
          chosen,
          zeroKeep,
          emptyKeep,
          polarity: steps > 20 ? "high" : "low",
        },
      ];
    }
    default: {
      const pairs: [string, number][] = [];
      for (const [k, v] of state.scores) {
        pairs.push([k, v]);
      }
      const { total, scores: { size } } = state;
      return [state, { total, size, pairs }];
    }
  }
}
