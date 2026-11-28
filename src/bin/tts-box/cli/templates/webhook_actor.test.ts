import { type State, clampDelayMs, invariant, recordWebhook } from "./actor.ts";

export function test_clamp_delay_and_record_webhook(): boolean {
  const samples: number[] = [-5, 0, 25, 1500];
  const clamped = samples.map((ms: number): number => clampDelayMs(ms));
  const totalWait = clamped.reduce((acc: number, ms: number): number => acc + ms, 0);
  const initial: State = { accepted: 0, lastEvent: "none" };
  const [next, out] = recordWebhook(initial, "deploy");
  return (
    totalWait === 25 &&
    clampDelayMs(undefined) === 0 &&
    invariant(initial) &&
    invariant(next) &&
    out.reply.status === 200 &&
    next.accepted === 1 &&
    typeof next.lastEvent === "string"
  );
}
