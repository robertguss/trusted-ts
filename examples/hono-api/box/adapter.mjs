// Zero-socket WinterCG Fetch bridge for Hono inside a tts-box sandbox.
// Runs without opening any listening TCP socket (`grant.net: false`).
import { app } from "./app/routes.ts";

const HOP_BY_HOP = new Set(["content-length", "transfer-encoding", "connection"]);

function isTextContentType(ct) {
  if (!ct) return true;
  const mime = ct.split(";")[0].trim().toLowerCase();
  return (
    mime.startsWith("text/") ||
    mime === "application/json" ||
    mime.endsWith("+json") ||
    mime === "application/xml" ||
    mime.endsWith("+xml") ||
    mime === "application/javascript" ||
    mime === "application/x-www-form-urlencoded"
  );
}

function toRequest(input) {
  const headers = new Headers();
  for (const [k, v] of input.headers ?? []) {
    headers.append(k, v);
  }
  const init = { method: input.method, headers };
  if (input.method !== "GET" && input.method !== "HEAD") {
    if (typeof input.bodyBase64 === "string" && input.bodyBase64.length > 0) {
      init.body = Buffer.from(input.bodyBase64, "base64");
    } else if (typeof input.body === "string" && input.body.length > 0) {
      init.body = input.body;
    }
  }
  return new Request(`http://sandbox.local${input.path}`, init);
}

export async function handleHttp(input) {
  const res = await app.fetch(toRequest(input));

  const outHeaders = [];
  for (const [k, v] of res.headers.entries()) {
    const lower = k.toLowerCase();
    if (lower === "set-cookie" || HOP_BY_HOP.has(lower)) continue;
    outHeaders.push([lower, v]);
  }
  if (typeof res.headers.getSetCookie === "function") {
    for (const cookie of res.headers.getSetCookie()) {
      outHeaders.push(["set-cookie", cookie]);
    }
  }

  const ct = res.headers.get("content-type") ?? "";
  const ce = (res.headers.get("content-encoding") ?? "").trim().toLowerCase();
  const encoded = ce !== "" && ce !== "identity";
  if (!encoded && isTextContentType(ct)) {
    return {
      status: res.status,
      headers: outHeaders,
      body: await res.text(),
    };
  }
  const raw = Buffer.from(await res.arrayBuffer());
  return {
    status: res.status,
    headers: outHeaders,
    bodyBase64: raw.toString("base64"),
  };
}

// Live SSE streaming bridge for Hono routes using `streamSSE(...)` via policy `streamBox`.
export async function streamHttp(input) {
  return await app.fetch(toRequest(input));
}
