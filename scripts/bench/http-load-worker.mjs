import http from "node:http";
import https from "node:https";
import { parentPort, workerData } from "node:worker_threads";

const { port, httpsMode, ca, urlPath, method, body, connections, warmup, reqs } = workerData;
const mod = httpsMode ? https : http;
const agent = new mod.Agent({ keepAlive: true, maxSockets: connections, ...(ca ? { ca } : {}) });
const headers = body !== null ? { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) } : {};

function doOne() {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const req = mod.request(
      { host: "127.0.0.1", port, method, path: urlPath, headers, agent, ...(httpsMode ? { ca, servername: "localhost", rejectUnauthorized: true } : {}) },
      (res) => {
        res.resume();
        res.on("end", () => {
          if (res.statusCode !== 200) reject(new Error(`bench status=${res.statusCode}`));
          else resolve(performance.now() - t0);
        });
      },
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

for (let i = 0; i < warmup; i++) await doOne();
parentPort.postMessage("ready");
await new Promise((resolve) => parentPort.once("message", resolve));
const lats = [];
let cursor = 0;
await Promise.all(
  Array.from({ length: connections }, async () => {
    while (cursor++ < reqs) lats.push(await doOne());
  }),
);
agent.destroy();
parentPort.postMessage(lats);
