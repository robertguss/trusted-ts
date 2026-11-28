// Hono-style TypeScript routes executed directly by Node 24+ native TS stripping.
// When installing real `hono` via `tts-box add box hono zod --adapter=box/adapter.mjs`,
// replace MiniHono below with `import { Hono } from "hono";` — the WinterCG `app.fetch(req)`
// contract in `box/adapter.mjs` stays completely unchanged.

interface Route {
  readonly method: string;
  readonly path: string;
  readonly handler: (req: Request, url: URL) => Response | Promise<Response>;
}

class MiniHono {
  private readonly routes: Route[] = [];

  get(path: string, handler: Route["handler"]): void {
    this.routes.push({ method: "GET", path, handler });
  }

  post(path: string, handler: Route["handler"]): void {
    this.routes.push({ method: "POST", path, handler });
  }

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    for (const route of this.routes) {
      if (route.method === req.method && route.path === url.pathname) {
        return await route.handler(req, url);
      }
    }
    return new Response(JSON.stringify({ ok: false, error: "not_found" }), {
      status: 404,
      headers: { "content-type": "application/json" },
    });
  }
}

export const app = new MiniHono();

app.get("/health", () => {
  return new Response(JSON.stringify({ ok: true, framework: "hono-fetch-bridge" }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
});

app.get("/api/items", (_req: Request, url: URL) => {
  const tag: string = url.searchParams.get("tag") ?? "default";
  const headers = new Headers({ "content-type": "application/json" });
  headers.append("set-cookie", "sid=hono-session; HttpOnly; Path=/");
  headers.append("set-cookie", "theme=dark; Path=/");
  return new Response(JSON.stringify({ ok: true, tag, items: ["alpha", "beta"] }), {
    status: 200,
    headers,
  });
});

app.post("/api/echo", async (req: Request) => {
  const text: string = await req.text();
  return new Response(JSON.stringify({ ok: true, echoed: text }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
});

app.post("/binary/echo", async (req: Request) => {
  const bytes = new Uint8Array(await req.arrayBuffer());
  const headers = new Headers({ "content-type": "application/octet-stream" });
  headers.append("set-cookie", "bin=1; HttpOnly");
  headers.append("set-cookie", "fmt=raw; Path=/");
  return new Response(bytes, { status: 200, headers });
});
