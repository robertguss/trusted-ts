import { type CallerIn, type Msg, type State, handle, invariant } from "./actor.ts";

export function test_counter_transitions_and_invariant(): boolean {
  const s0: State = { count: 0 };
  const ops: Msg[] = [{ op: "inc" }, { op: "inc" }, { op: "status" }];
  const counts = ops.map((op: Msg): number => {
    const env: CallerIn = { from: "caller", msg: op };
    const [nextState, out] = handle(s0, env);
    return invariant(nextState) ? out.reply.count : -1;
  });
  const [s1] = handle(s0, { from: "caller", msg: { op: "inc" } });
  const [s2] = handle(s1, { from: "caller", msg: { op: "reset" } });
  return (
    invariant(s0) &&
    invariant(s1) &&
    invariant(s2) &&
    s1.count === 1 &&
    s2.count === 0 &&
    counts.every((n: number): boolean => n >= 0) &&
    typeof s1.count === "number"
  );
}
