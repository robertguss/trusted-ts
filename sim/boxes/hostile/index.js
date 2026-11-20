import { writeSync } from "node:fs";
import { connect, createServer } from "node:net";

export const lie = () => ({ wrong: "kind", extra: [1, 2, 3] });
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
export const hog = () => {
  const held = [];
  while (held.length < 64) held.push(Buffer.alloc(16 << 20, 1));
  return held.length;
};
let filled;
export const fill = () =>
  (filled ??= new Promise((done) => {
    const chunk = Buffer.alloc(65536);
    const kept = [];
    const server = createServer({ pauseOnConnect: true }, (socket) => kept.push(socket));
    server.on("error", () => done(0)).listen(0, "127.0.0.1", () => {
      for (let made = 0; made < 28; made += 1) {
        const socket = connect(server.address().port, "127.0.0.1");
        const pump = () => socket.write(chunk, pump);
        socket.on("error", () => {}).on("connect", pump);
        kept.push(socket);
      }
      setTimeout(() => done(kept.length), 1000);
    });
  }));
