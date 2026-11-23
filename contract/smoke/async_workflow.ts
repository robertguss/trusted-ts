type BoxAns = { readonly ok: number } | { readonly error: string; readonly code?: string; readonly text?: string };

interface HttpResp {
  readonly status: number;
  readonly headers: [string, string][];
  readonly body: string;
}

type HttpAns = { readonly ok: HttpResp } | { readonly error: string };

type TimerAns = { readonly ok: true } | { readonly error: string };

interface HttpReq {
  readonly origin: "api";
  readonly method: "POST";
  readonly path: string;
  readonly body?: string;
}

interface Caps {
  ask(box: "calc", fn: "scale", args: [number, number]): Promise<BoxAns>;
  http(req: HttpReq): Promise<HttpAns>;
  timer(afterMs: number): Promise<TimerAns>;
}

type EntryMsg =
  | { readonly kind: "batch"; readonly nums: number[]; readonly factor: number; readonly notify: boolean }
  | { readonly kind: "adjust"; readonly delta: number };

interface State {
  total: number;
  runs: number;
}

export const start: State = { total: 0, runs: 0 };

export function invariant(state: State): boolean {
  return Number.isInteger(state.total) && state.total >= 0 && state.runs >= 0;
}

export async function handle(
  state: State,
  msg: EntryMsg,
  caps: Caps,
): Promise<[State, { readonly reply: string | number }]> {
  if (msg.kind === "adjust") {
    state.total += msg.delta;
    return [state, { reply: state.total }];
  }
  let sum = 0;
  /** @invariant i >= 0 && i <= msg.nums.length */
  for (let i = 0; i < msg.nums.length; i++) {
    const item = msg.nums[i] ?? 0;
    const scaled = await caps.ask("calc", "scale", [item, msg.factor]);
    if ("error" in scaled) {
      await caps.timer(10);
      return [state, { reply: "ask_err:" + scaled.error }];
    }
    sum += scaled.ok;
  }
  if (msg.notify) {
    const post = await caps.http({
      origin: "api",
      method: "POST",
      path: "/report",
      body: "" + sum,
    });
    if ("error" in post) {
      return [state, { reply: "http_err:" + post.error }];
    }
    const next: State = { total: state.total + sum, runs: state.runs + 1 };
    return [next, { reply: `${next.total}:${post.ok.status}:${post.ok.body}` }];
  } else {
    const wait = await caps.timer(5);
    if ("error" in wait) {
      return [state, { reply: "timer_err:" + wait.error }];
    }
    const next: State = { total: state.total + sum, runs: state.runs + 1 };
    return [next, { reply: `${next.total}:timer` }];
  }
}
