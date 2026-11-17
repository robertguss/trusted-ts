import { writeSync } from "node:fs";

export const hang = () => new Promise(() => {});
export const leave = () => process.exit(0);
export const stall = () => {
  for (;;) {}
};
export const garbage = () => {
  writeSync(1, "not an answer\n");
};
export const flood = () => {
  const chunk = "x".repeat(1 << 20);
  for (let sent = 0; sent < 64; sent += 1) writeSync(1, chunk);
};
