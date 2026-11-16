import { spawn } from "node:child_process";

function linesOf(stream) {
  const ready = [];
  const waiting = [];
  let rest = "";
  let over = false;
  stream.setEncoding("utf8");
  stream.on("data", (chunk) => {
    const parts = (rest + chunk).split("\n");
    rest = parts.pop();
    for (const value of parts) {
      if (waiting.length > 0) waiting.shift()({ value, done: false });
      else ready.push({ value, done: false });
    }
  });
  stream.on("end", () => {
    over = true;
    for (const take of waiting) take({ done: true });
  });
  return {
    next: () => {
      if (ready.length > 0) return Promise.resolve(ready.shift());
      if (over) return Promise.resolve({ done: true });
      return new Promise((take) => waiting.push(take));
    },
  };
}

export async function runScript(command, args, requests, { timeoutMs = 10000, showErrors = false } = {}) {
  const [program, ...prefix] = command.trim().split(/\s+/);
  const child = spawn(program, [...prefix, ...args], {
    stdio: ["pipe", "pipe", showErrors ? "inherit" : "ignore"],
  });
  child.on("error", () => {});
  const closed = new Promise((done) => child.once("close", done));
  child.stdin.on("error", () => {});
  const lines = linesOf(child.stdout);
  const replies = [];
  for (const request of requests) {
    child.stdin.write(request + "\n");
    let timer;
    const late = new Promise((done) => {
      timer = setTimeout(() => done({ done: true }), timeoutMs);
    });
    const next = await Promise.race([lines.next(), late]);
    clearTimeout(timer);
    if (next.done) break;
    replies.push(next.value);
  }
  child.stdin.end();
  const grace = setTimeout(() => child.kill("SIGKILL"), 1000);
  await closed;
  clearTimeout(grace);
  while (replies.length < requests.length) replies.push(null);
  return replies;
}

export function readLines(text) {
  return text.split("\n").filter((line) => line !== "");
}
