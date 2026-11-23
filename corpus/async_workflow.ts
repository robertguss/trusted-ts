type BoxAns =
  | { readonly ok: [number, string] }
  | { readonly error: string; readonly code?: string; readonly text?: string };

interface PeerAns {
  readonly ok: { readonly bonus: number };
}
type PeerReply = PeerAns | { readonly error: string };

interface HttpResp {
  readonly status: number;
  readonly headers: [string, string][];
  readonly body: string;
}
type HttpAns = { readonly ok: HttpResp } | { readonly error: string };
type TimerAns = { readonly ok: true } | { readonly error: string };

interface HttpReq {
  readonly origin: "audit";
  readonly method: "POST";
  readonly path: string;
  readonly body?: string;
}

interface Caps {
  ask(box: "calc", fn: "step", args: [number, string]): Promise<BoxAns>;
  readonly peer: (to: string, msg: { readonly key: string }) => Promise<PeerReply>;
  http(req: HttpReq): Promise<HttpAns>;
  timer(afterMs: number): Promise<TimerAns>;
}

type EntryMsg =
  | {
      readonly kind: "pipeline";
      readonly mode: "fast" | "full" | "skip";
      readonly items: number[];
      readonly preBump: number;
      readonly postBump: number;
    }
  | { readonly kind: "mutate"; readonly delta: number; readonly note: string }
  | { readonly from: "peer"; readonly peer: string; readonly msg: string };

interface State {
  total: number;
  runs: number;
  notes: string[];
}

export const start: State = { total: 10, runs: 0, notes: ["init"] };

export function invariant(state: State): boolean {
  return Number.isInteger(state.total) && state.total >= 0 && state.runs >= 0;
}

export async function handle(
  state: State,
  msg: EntryMsg,
  caps: Caps,
): Promise<[State, { readonly out: string | number; readonly seenTotal: number }]> {
  if ("from" in msg) {
    return [state, { out: `peer:${msg.peer}:${msg.msg}`, seenTotal: state.total }];
  }
  if (msg.kind === "mutate") {
    state.total += msg.delta;
    state.notes.push(msg.note);
    return [state, { out: state.notes.join(","), seenTotal: state.total }];
  }

  state.total += msg.preBump;
  state.notes.push("pre");

  let acc = 0;
  const labels = new Map<string, number>();
  for (let i = 0; i < msg.items.length; i++) {
    const v = msg.items[i] ?? 0;
    const stepRes = await caps.ask("calc", "step", [v, `i${i}`]);
    if ("error" in stepRes) {
      const extra = stepRes.code ?? "none";
      await caps.timer(5);
      return [state, { out: `ask_err:${stepRes.error}:${extra}`, seenTotal: state.total }];
    }
    const [scaled, tagLabel] = stepRes.ok;
    acc += scaled;
    labels.set(tagLabel, scaled);
  }

  let bonus = 0;
  for (const [k, v] of labels) {
    let pRes: PeerReply = { ok: { bonus: 0 } };
    pRes = await caps.peer(" directory ".trim(), { key: k });
    if ("ok" in pRes) {
      bonus += v + pRes.ok.bonus;
    } else {
      bonus -= 1;
    }
  }

  switch (msg.mode) {
    case "fast":
    case "full": {
      let retries = msg.mode === "full" ? 2 : 1;
      while (retries > 0) {
        const t = await caps.timer(retries);
        if ("error" in t) {
          return [state, { out: `timer_err:${t.error}`, seenTotal: state.total }];
        }
        retries--;
      }
      const post = await caps.http({
        origin: "audit",
        method: "POST",
        path: "/commit",
        body: `${acc}:${bonus}`,
      });
      if ("error" in post) {
        return [state, { out: `http_err:${post.error}`, seenTotal: state.total }];
      }
      const next: State = {
        total: state.total + acc + bonus + msg.postBump,
        runs: state.runs + 1,
        notes: [...state.notes, `done:${post.ok.status}`],
      };
      return [next, { out: `${next.total}:${post.ok.body}`, seenTotal: state.total }];
    }
    default: {
      const next: State = {
        total: state.total + acc + bonus + msg.postBump,
        runs: state.runs + 1,
        notes: [...state.notes, "skip"],
      };
      return [next, { out: `skip:${next.total}`, seenTotal: state.total }];
    }
  }
}
