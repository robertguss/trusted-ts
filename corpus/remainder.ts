type Msg = { a: number; b: number };

export const start: number = 0;

export function handle(state: number, msg: Msg): [number, (number | string)[]] {
  const r = msg.a % msg.b;
  return [
    state + 1,
    [r, "" + r, "" + 1 / r, -msg.a % msg.b, msg.a % -msg.b, ((msg.a % msg.b) + msg.b) % msg.b, state],
  ];
}
