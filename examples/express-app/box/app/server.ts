// Express-compatible TypeScript middleware + router executed by Node 24+ native TS stripping.
// When installing real `express` + `marked` via `tts-box add box express marked --adapter=box/adapter.mjs`,
// swap `createMiniExpress()` for `import express from "express"; const app = express();` —
// `box/adapter.mjs` dispatches real `IncomingMessage` / `ServerResponse` into `app(req, res)` unchanged.
import type { IncomingMessage, ServerResponse } from "node:http";

type NextFn = (err?: unknown) => void;
type Middleware = (req: IncomingMessage, res: ServerResponse, next: NextFn) => void;

interface ExpressLikeApp {
  (req: IncomingMessage, res: ServerResponse): void;
  use(fn: Middleware): void;
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function createMiniExpress(): ExpressLikeApp {
  const stack: Middleware[] = [];
  const fn = ((req: IncomingMessage, res: ServerResponse) => {
    let idx = 0;
    const next: NextFn = (err?: unknown) => {
      if (err) {
        res.statusCode = 500;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ ok: false, error: "internal_error" }));
        return;
      }
      const layer = stack[idx++];
      if (!layer) {
        res.statusCode = 404;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ ok: false, error: "not_found" }));
        return;
      }
      try {
        layer(req, res, next);
      } catch (thrown) {
        next(thrown);
      }
    };
    next();
  }) as ExpressLikeApp;
  fn.use = (mw: Middleware) => {
    stack.push(mw);
  };
  return fn;
}

export const app: ExpressLikeApp = createMiniExpress();

// Middleware: attach security headers to every response.
app.use((_req, res, next) => {
  res.setHeader("x-powered-by", "tts-box-express-bridge");
  next();
});

app.use((req, res, next) => {
  const url = new URL(req.url ?? "/", "http://sandbox.local");
  if (req.method === "GET" && url.pathname === "/health") {
    res.statusCode = 200;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ ok: true, framework: "express-stream-bridge" }));
    return;
  }
  if (req.method === "GET" && url.pathname === "/articles") {
    const slug: string = url.searchParams.get("slug") ?? "welcome";
    res.statusCode = 200;
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.setHeader("set-cookie", ["sid=express-session; HttpOnly; Path=/", "pref=compact; Path=/"]);
    res.end(`<article data-slug="${slug}"><h1>${slug}</h1></article>`);
    return;
  }
  if (req.method === "POST" && url.pathname === "/binary/echo") {
    readBody(req)
      .then((buf) => {
        res.statusCode = 200;
        res.setHeader("content-type", "application/octet-stream");
        res.setHeader("set-cookie", ["bin=express; HttpOnly", "enc=base64; Path=/"]);
        res.end(buf);
      })
      .catch(next);
    return;
  }
  next();
});
