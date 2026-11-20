type In =
  | { from: "caller"; msg: number }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };

type State = { asked: number };

export const start: State = { asked: 0 };

export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    const ask = { box: "plain", fn: "double", args: [msg.msg], tag: state.asked };
    return [{ asked: state.asked + 1 }, { ask }];
  }
  return [state, { reply: msg }];
}
