//! Phase 4.3 integration tests: zero-glue `bridge.json` bridges, `tts-box cage`, SSE disconnect cleanup, and security guards.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tts_kernel::crypto::sha256_hex;

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "tts-p43-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn finish_sigterm(mut self) -> (Option<i32>, String) {
        let Some(mut c) = self.0.take() else {
            return (None, String::new());
        };
        // SAFETY: `c.id()` is the live child PID owned by this test guard.
        unsafe { libc::kill(c.id() as libc::pid_t, libc::SIGTERM) };
        let dl = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl && c.try_wait().ok().flatten().is_none() {
            thread::sleep(Duration::from_millis(20));
        }
        if c.try_wait().ok().flatten().is_none() {
            let _ = c.kill();
        }
        let out = c.wait_with_output().unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn wait_listen_addr(file: &Path, name: &str) -> SocketAddr {
    let dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < dl {
        if let Ok(raw) = fs::read_to_string(file) {
            let needle = format!(r#""{name}":""#);
            if let Some(i) = raw.find(&needle) {
                let rest = &raw[i + needle.len()..];
                if let Some(end) = rest.find('"') {
                    return rest[..end].parse().expect("parse listen addr");
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "timed out waiting for listener {name} in {}",
        file.display()
    );
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResp {
    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResp {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header separator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    let mut out_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            out_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    HttpResp {
        status,
        headers: out_headers,
        body: raw[split + 4..].to_vec(),
    }
}

fn zero_dep_lock(name: &str) -> String {
    format!(
        r#"{{"name":"{name}","lockfileVersion":3,"requires":true,"packages":{{"":{{"name":"{name}","dependencies":{{}}}}}}}}"#
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn cage_wraps_fetch_node_fastify_and_nextjs_without_mutating_source_and_refuses_unbuilt() {
    let tmp = TempDir::new("cage-e2e");

    let fetch_src = tmp.0.join("fetch-app");
    fs::create_dir_all(&fetch_src).unwrap();
    fs::write(
        fetch_src.join("package.json"),
        r#"{"name":"@demo/hono-svc","type":"module","main":"server.mjs"}"#,
    )
    .unwrap();
    fs::write(
        fetch_src.join("server.mjs"),
        r#"export default {
  async fetch(req) {
    const url = new URL(req.url);
    return new Response(JSON.stringify({ ok: true, path: url.pathname }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  },
};
"#,
    )
    .unwrap();

    let fetch_out = tmp.0.join("fetch-caged");
    let out = Command::new(TTS_BOX)
        .args([
            "cage",
            fetch_src.to_str().unwrap(),
            &format!("--out={}", fetch_out.display()),
            "--name=hono-svc",
            "--port=8091",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "cage fetch failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!fetch_out.join("box/adapter.mjs").exists());
    assert!(fetch_out.join("box/bridge.json").is_file());
    assert!(fetch_out.join("box/installed/bridge.mjs").is_file());
    assert!(!fetch_src.join(".tts-cage").exists());
    let fetch_manifest = fs::read_to_string(fetch_out.join("manifest.json")).unwrap();
    assert!(!fetch_manifest.contains("--cap"));
    assert!(fetch_manifest.contains("127.0.0.1:8091"));
    assert_eq!(
        fs::read_to_string(fetch_out.join("box/app/package.json"))
            .unwrap()
            .trim(),
        r#"{"type":"module"}"#
    );
    let prove = Command::new(TTS)
        .args(["prove", fetch_out.join("policy.ts").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        prove.status.code(),
        Some(0),
        "tts prove on caged policy failed: {} {}",
        String::from_utf8_lossy(&prove.stdout),
        String::from_utf8_lossy(&prove.stderr)
    );

    let cjs_src = tmp.0.join("express-cjs");
    fs::create_dir_all(&cjs_src).unwrap();
    fs::write(
        cjs_src.join("package.json"),
        r#"{"name":"express-cjs","main":"server.cjs"}"#,
    )
    .unwrap();
    fs::write(
        cjs_src.join("server.cjs"),
        r#"module.exports = function app(req, res) {
  res.statusCode = 200;
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify({ ok: true, cjs: true, url: req.url }));
};
"#,
    )
    .unwrap();
    let cjs_out = tmp.0.join("express-caged");
    let out = Command::new(TTS_BOX)
        .args([
            "cage",
            cjs_src.to_str().unwrap(),
            &format!("--out={}", cjs_out.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "cage cjs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!cjs_out.join("box/adapter.mjs").exists());
    assert_eq!(
        fs::read_to_string(cjs_out.join("box/app/package.json"))
            .unwrap()
            .trim(),
        r#"{"type":"commonjs"}"#
    );
    assert!(
        fs::read_to_string(cjs_out.join("box/bridge.json"))
            .unwrap()
            .contains(r#""kind":"node-http""#)
    );

    let fastify_src = tmp.0.join("fastify-like");
    fs::create_dir_all(&fastify_src).unwrap();
    fs::write(
        fastify_src.join("package.json"),
        r#"{"name":"fast-app","type":"module","main":"server.mjs"}"#,
    )
    .unwrap();
    fs::write(
        fastify_src.join("server.mjs"),
        r#"let isReady = false;
export default {
  async ready() { isReady = true; },
  routing(req, res) {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: isReady, framework: "fastify", url: req.url }));
  },
};
"#,
    )
    .unwrap();
    let fastify_out = tmp.0.join("fastify-caged");
    let out = Command::new(TTS_BOX)
        .args([
            "cage",
            fastify_src.to_str().unwrap(),
            &format!("--out={}", fastify_out.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "cage fastify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        fs::read_to_string(fastify_out.join("box/bridge.json"))
            .unwrap()
            .contains(r#""kind":"node-http""#)
    );

    let next_src = tmp.0.join("next-built");
    fs::create_dir_all(next_src.join(".next")).unwrap();
    fs::create_dir_all(next_src.join("pages")).unwrap();
    fs::write(next_src.join(".next/BUILD_ID"), "build-43\n").unwrap();
    fs::write(
        next_src.join("pages/index.tsx"),
        "export default () => <div/>;\n",
    )
    .unwrap();
    fs::write(
        next_src.join("package.json"),
        r#"{"name":"next-demo","type":"module","devDependencies":{"next":"15.0.0"},"main":"server.mjs"}"#,
    )
    .unwrap();
    fs::write(
        next_src.join("server.mjs"),
        format!(
            r#"import fs from "node:fs";
const NEXT_DIR = {:?};
export default {{
  async prepare() {{}},
  getRequestHandler() {{
    return (_req, res) => {{
      const buildId = fs.readFileSync(NEXT_DIR + "/BUILD_ID", "utf8").trim();
      res.writeHead(200, {{ "content-type": "application/json" }});
      res.end(JSON.stringify({{ ok: true, buildId }}));
    }};
  }},
}};
"#,
            next_src.join(".next").canonicalize().unwrap()
        ),
    )
    .unwrap();
    let next_out = tmp.0.join("next-caged");
    let out = Command::new(TTS_BOX)
        .args([
            "cage",
            next_src.to_str().unwrap(),
            &format!("--out={}", next_out.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "cage nextjs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!next_out.join("box/app/.next").exists());
    let next_manifest = fs::read_to_string(next_out.join("manifest.json")).unwrap();
    assert!(next_manifest.contains(".next"), "{next_manifest}");

    let tsx_src = tmp.0.join("unbuilt-tsx");
    fs::create_dir_all(tsx_src.join("src")).unwrap();
    fs::write(
        tsx_src.join("package.json"),
        r#"{"name":"tsx-app","type":"module","main":"src/index.tsx"}"#,
    )
    .unwrap();
    fs::write(
        tsx_src.join("src/index.tsx"),
        "export default { fetch: () => new Response(<div/>) };\n",
    )
    .unwrap();
    let tsx_out = tmp.0.join("tsx-caged");
    let out = Command::new(TTS_BOX)
        .args([
            "cage",
            tsx_src.to_str().unwrap(),
            &format!("--out={}", tsx_out.display()),
            "--no-install",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("npm run build"), "{err}");
    assert!(!tsx_out.exists());
    assert!(!tsx_src.join(".tts-cage").exists());

    let paths_src = tmp.0.join("tsconfig-paths");
    fs::create_dir_all(paths_src.join("src")).unwrap();
    fs::write(
        paths_src.join("package.json"),
        r#"{"name":"paths-app","type":"module","main":"src/index.ts"}"#,
    )
    .unwrap();
    fs::write(
        paths_src.join("tsconfig.json"),
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@/*":["src/*"]}}}"#,
    )
    .unwrap();
    fs::write(
        paths_src.join("src/index.ts"),
        "export default { fetch: () => new Response('ok') };\n",
    )
    .unwrap();
    let paths_out = tmp.0.join("paths-caged");
    let out = Command::new(TTS_BOX)
        .args([
            "cage",
            paths_src.to_str().unwrap(),
            &format!("--out={}", paths_out.display()),
            "--no-install",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("npm run build"), "{err}");
    assert!(!paths_out.exists());

    let dup_out = Command::new(TTS_BOX)
        .args([
            "cage",
            fetch_src.to_str().unwrap(),
            &format!("--out={}", fetch_out.display()),
            "--no-install",
        ])
        .output()
        .unwrap();
    assert_eq!(dup_out.status.code(), Some(2));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn live_sandboxed_fetch_and_node_http_bridges_handle_http_cookies_gzip_errors_sse_cancel_and_confinement()
 {
    let tmp = TempDir::new("live-bridges");
    let outside_secret = tmp.0.join("host-only-secret.txt");
    fs::write(&outside_secret, "TOP-SECRET-HOST-DATA").unwrap();

    let policy = tmp.0.join("policy.ts");
    fs::write(
        &policy,
        r#"export interface BoxReq {
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body?: string;
}
export interface BoxResp {
  readonly status: number;
  readonly headers: [string, string][];
  readonly body?: string;
  readonly bodyBase64?: string;
}
type BoxAns =
  | { readonly ok: BoxResp }
  | { readonly error: string; readonly code?: string; readonly text?: string };
interface Caps {
  ask(box: "fetchbox" | "nodebox", fn: "handleHttp", args: [BoxReq]): Promise<BoxAns>;
}
export type In = {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
};
export const start = 0;
export async function handle(state: number, msg: In, caps: Caps): Promise<[number, unknown]> {
  const isNode = msg.path.startsWith("/node");
  const box: "fetchbox" | "nodebox" = isNode ? "nodebox" : "fetchbox";
  const subPath = isNode ? msg.path.slice(5) || "/" : msg.path.slice(6) || "/";
  if (subPath.startsWith("/sse")) {
    return [
      state + 1,
      {
        reply: {
          status: 200,
          streamBox: {
            box,
            fn: "streamHttp",
            args: [{ method: msg.method, path: subPath, headers: msg.headers, body: msg.body }],
          },
        },
      },
    ];
  }
  const ans = await caps.ask(box, "handleHttp", [
    { method: msg.method, path: subPath, headers: msg.headers, body: msg.body },
  ]);
  if ("error" in ans) {
    return [state + 1, { reply: { status: 502, json: { ok: false, error: ans.error, code: ans.code ?? "" } } }];
  }
  const r = ans.ok;
  if (r.bodyBase64 !== undefined) {
    return [state + 1, { reply: { status: r.status, headers: r.headers, bodyBase64: r.bodyBase64 } }];
  }
  return [state + 1, { reply: { status: r.status, headers: r.headers, body: r.body ?? "" } }];
}
"#,
    )
    .unwrap();

    let fetch_src = tmp.0.join("fetch-src");
    fs::create_dir_all(fetch_src.join("app")).unwrap();
    fs::write(
        fetch_src.join("package.json"),
        r#"{"name":"fetchbox","private":true,"dependencies":{}}"#,
    )
    .unwrap();
    fs::write(
        fetch_src.join("package-lock.json"),
        zero_dep_lock("fetchbox"),
    )
    .unwrap();
    fs::write(
        fetch_src.join("bridge.json"),
        r#"{"kind":"fetch","entry":"app/handler.mjs"}"#,
    )
    .unwrap();
    fs::write(fetch_src.join("app/package.json"), r#"{"type":"module"}"#).unwrap();
    fs::write(
        fetch_src.join("app/handler.mjs"),
        format!(
            r#"import fs from "node:fs";
import zlib from "node:zlib";
const SECRET_PATH = {:?};
export default {{
  async fetch(req) {{
    const url = new URL(req.url);
    if (url.pathname === "/echo") {{
      const text = await req.text();
      const headers = new Headers({{ "content-type": "application/json" }});
      headers.append("set-cookie", "fa=1; Path=/");
      headers.append("set-cookie", "fb=2; HttpOnly");
      return new Response(JSON.stringify({{
        pid: process.pid,
        method: req.method,
        cookie: req.headers.get("cookie"),
        body: text,
      }}), {{ status: 200, headers }});
    }}
    if (url.pathname === "/gz") {{
      const raw = zlib.gzipSync(Buffer.from("hello-fetch-gzip", "utf8"));
      return new Response(raw, {{
        status: 200,
        headers: {{ "content-type": "text/plain", "content-encoding": "gzip" }},
      }});
    }}
    if (url.pathname === "/reject") {{
      throw new Error("fetch-async-boom");
    }}
    if (url.pathname === "/confine") {{
      let blocked = false;
      try {{ fs.readFileSync(SECRET_PATH, "utf8"); }} catch {{ blocked = true; }}
      return new Response(JSON.stringify({{ blocked }}), {{
        status: 200,
        headers: {{ "content-type": "application/json" }},
      }});
    }}
    if (url.pathname === "/sse/not-sse") {{
      return new Response(JSON.stringify({{ error: "not_stream" }}), {{
        status: 404,
        headers: {{ "content-type": "application/json" }},
      }});
    }}
    if (url.pathname === "/sse/live") {{
      const enc = new TextEncoder();
      const body = new ReadableStream({{
        start(c) {{
          c.enqueue(enc.encode("event: hi\ndata: fetch-one\n\n"));
          c.close();
        }},
      }});
      return new Response(body, {{ status: 200, headers: {{ "content-type": "text/event-stream" }} }});
    }}
    return new Response("ok", {{ status: 200 }});
  }},
}};
"#,
            outside_secret
        ),
    )
    .unwrap();

    let node_src = tmp.0.join("node-src");
    fs::create_dir_all(node_src.join("app")).unwrap();
    fs::write(
        node_src.join("package.json"),
        r#"{"name":"nodebox","private":true,"dependencies":{}}"#,
    )
    .unwrap();
    fs::write(node_src.join("package-lock.json"), zero_dep_lock("nodebox")).unwrap();
    fs::write(
        node_src.join("bridge.json"),
        r#"{"kind":"node-http","entry":"app/server.mjs"}"#,
    )
    .unwrap();
    fs::write(node_src.join("app/package.json"), r#"{"type":"module"}"#).unwrap();
    fs::write(
        node_src.join("app/server.mjs"),
        format!(
            r#"import fs from "node:fs";
import zlib from "node:zlib";
const SECRET_PATH = {:?};
let sseTicks = 0;
let sseClosed = 0;
export default async function app(req, res) {{
  const url = new URL(req.url, "http://sandbox.local");
  if (url.pathname === "/echo") {{
    const chunks = [];
    for await (const c of req) chunks.push(c);
    res.setHeader("content-type", "application/json");
    res.setHeader("set-cookie", ["na=1; Path=/", "nb=2; HttpOnly"]);
    res.end(JSON.stringify({{
      pid: process.pid,
      method: req.method,
      cookie: req.headers.cookie,
      body: Buffer.concat(chunks).toString("utf8"),
    }}));
    return;
  }}
  if (url.pathname === "/gz") {{
    res.writeHead(200, {{ "content-type": "text/plain", "content-encoding": "gzip" }});
    res.end(zlib.gzipSync(Buffer.from("hello-node-gzip", "utf8")));
    return;
  }}
  if (url.pathname === "/reject") {{
    throw new Error("node-async-boom");
  }}
  if (url.pathname === "/confine") {{
    let blocked = false;
    try {{ fs.readFileSync(SECRET_PATH, "utf8"); }} catch {{ blocked = true; }}
    res.writeHead(200, {{ "content-type": "application/json" }});
    res.end(JSON.stringify({{ blocked }}));
    return;
  }}
  if (url.pathname === "/stats") {{
    res.writeHead(200, {{ "content-type": "application/json" }});
    res.end(JSON.stringify({{ pid: process.pid, sseTicks, sseClosed }}));
    return;
  }}
  if (url.pathname === "/sse/not-sse") {{
    res.writeHead(404, {{ "content-type": "application/json" }});
    res.end(JSON.stringify({{ error: "not_stream" }}));
    return;
  }}
  if (url.pathname === "/sse/timer") {{
    res.writeHead(200, {{ "content-type": "text/event-stream; charset=utf-8" }});
    sseTicks++;
    res.write(`data: tick-${{sseTicks}}\n\n`);
    const timer = setInterval(() => {{
      sseTicks++;
      res.write(`data: tick-${{sseTicks}}\n\n`);
    }}, 30);
    res.on("close", () => {{
      clearInterval(timer);
      sseClosed++;
    }});
    return;
  }}
  res.writeHead(200, {{ "content-type": "text/plain" }});
  res.end("ok");
}}
"#,
            outside_secret
        ),
    )
    .unwrap();

    for (src, name) in [(&fetch_src, "fetch"), (&node_src, "node")] {
        let audit = Command::new(TTS_BOX)
            .args(["audit", "--offline", src.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(audit.status.code(), Some(0), "audit {name}: {:?}", audit);
        assert_eq!(
            String::from_utf8_lossy(&audit.stdout).trim(),
            r#"{"packages":0,"advisories":0,"offline":true}"#
        );
    }

    let fetch_inst = tmp.0.join("fetch-installed");
    let node_inst = tmp.0.join("node-installed");
    for (src, dst) in [(&fetch_src, &fetch_inst), (&node_src, &node_inst)] {
        let inst = Command::new(TTS_BOX)
            .args(["install", src.to_str().unwrap(), dst.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            inst.status.code(),
            Some(0),
            "install failed: {}",
            String::from_utf8_lossy(&inst.stderr)
        );
        assert!(dst.join("bridge.mjs").is_file());
        assert!(dst.join("bridge.json").is_file());
        assert!(!dst.join("adapter.mjs").exists());
    }
    let fetch_stamp = fs::read_to_string(tmp.0.join("fetch-installed.stamp"))
        .unwrap()
        .trim()
        .to_string();
    let node_stamp = fs::read_to_string(tmp.0.join("node-installed.stamp"))
        .unwrap()
        .trim()
        .to_string();

    let memory = if cfg!(target_os = "macos") {
        256 << 20
    } else {
        1 << 30
    };
    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [{{ "name": "policy", "program": "policy.ts", "boxes": ["fetchbox", "nodebox"] }}],
  "boxes": [
    {{ "name": "fetchbox", "folder": "fetch-installed", "lockfile": "{fetch_stamp}", "grant": {{ "read": [], "write": [], "env": [], "net": false }} }},
    {{ "name": "nodebox", "folder": "node-installed", "lockfile": "{node_stamp}", "grant": {{ "read": [], "write": [], "env": [], "net": false }} }}
  ],
  "listen": [{{ "name": "edge", "bind": "127.0.0.1:0", "routes": [{{ "prefix": "/", "to": "policy", "parse": "text" }}] }}],
  "limits": {{ "deadline": 8000, "waiting": 16, "memory": {memory} }}
}}"#
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let child = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addr = wait_listen_addr(&listen_file, "edge");

    for (prefix, c1, c2) in [
        ("/fetch", "fa=1; Path=/", "fb=2; HttpOnly"),
        ("/node", "na=1; Path=/", "nb=2; HttpOnly"),
    ] {
        let r = http_request(
            addr,
            "POST",
            &format!("{prefix}/echo"),
            &[("Cookie", "a=1"), ("Cookie", "b=2")],
            b"payload-43",
        );
        assert_eq!(r.status, 200, "{prefix} echo: {}", r.body_text());
        assert_eq!(r.header_values("set-cookie"), vec![c1, c2]);
        let body = r.body_text();
        assert!(body.contains(r#""cookie":"a=1; b=2""#), "{prefix}: {body}");
        assert!(body.contains(r#""body":"payload-43""#), "{prefix}: {body}");
        let pid_marker = body
            .split(r#""pid":"#)
            .nth(1)
            .and_then(|s| s.split(',').next())
            .expect("pid field")
            .to_string();

        let gz = http_request(addr, "GET", &format!("{prefix}/gz"), &[], &[]);
        assert_eq!(gz.status, 200);
        assert_eq!(gz.header_values("content-encoding"), vec!["gzip"]);
        assert_eq!(&gz.body[..2], &[0x1f, 0x8b], "{prefix} gzip magic");

        let rej = http_request(addr, "GET", &format!("{prefix}/reject"), &[], &[]);
        assert_eq!(rej.status, 502, "{prefix} reject: {}", rej.body_text());
        assert!(
            rej.body_text().contains("box_error"),
            "{prefix}: {}",
            rej.body_text()
        );

        let conf = http_request(addr, "GET", &format!("{prefix}/confine"), &[], &[]);
        assert_eq!(conf.status, 200);
        assert!(
            conf.body_text().contains(r#""blocked":true"#),
            "{prefix}: {}",
            conf.body_text()
        );

        let bad_sse = http_request(addr, "GET", &format!("{prefix}/sse/not-sse"), &[], &[]);
        assert!(
            !bad_sse.body_text().contains("data:"),
            "{prefix} non-SSE stream must emit zero SSE data events: {}",
            bad_sse.body_text()
        );

        let alive = http_request(addr, "POST", &format!("{prefix}/echo"), &[], b"still-alive");
        assert_eq!(
            alive.status, 200,
            "{prefix} box must survive non-SSE streamHttp"
        );
        assert!(alive.body_text().contains("still-alive"));
        assert!(
            alive
                .body_text()
                .contains(&format!(r#""pid":{pid_marker},"#)),
            "{prefix} box PID must be unchanged after non-SSE streamHttp: {}",
            alive.body_text()
        );
    }

    let fetch_sse = http_request(addr, "GET", "/fetch/sse/live", &[], &[]);
    assert_eq!(fetch_sse.status, 200);
    assert!(fetch_sse.body_text().contains("data: fetch-one"));

    let before = http_request(addr, "GET", "/node/stats", &[], &[]).body_text();
    assert!(before.contains(r#""sseClosed":0"#), "{before}");

    let mut sse_sock = TcpStream::connect(addr).unwrap();
    sse_sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    sse_sock
        .write_all(b"GET /node/sse/timer HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    let mut reader = BufReader::new(sse_sock);
    let mut saw_tick = false;
    for _ in 0..20 {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if line.contains("data: tick-") {
            saw_tick = true;
            break;
        }
    }
    assert!(saw_tick, "expected at least one SSE tick before disconnect");
    drop(reader);

    thread::sleep(Duration::from_millis(200));
    let stats1 = http_request(addr, "GET", "/node/stats", &[], &[]).body_text();
    assert!(
        stats1.contains(r#""sseClosed":1"#),
        "SSE cancel must emit close: {stats1}"
    );
    thread::sleep(Duration::from_millis(200));
    let stats2 = http_request(addr, "GET", "/node/stats", &[], &[]).body_text();
    assert_eq!(stats1, stats2, "SSE timer must stop after disconnect");

    let (code, stderr) = child.finish_sigterm();
    assert_eq!(code, Some(0), "serve stderr: {stderr}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn bridge_json_security_guards_and_domain_separated_stamps() {
    let tmp = TempDir::new("bridge-sec");
    let src = tmp.0.join("src");
    fs::create_dir_all(src.join("app")).unwrap();
    let pkg = br#"{"name":"secbox","private":true,"dependencies":{}}"#;
    let lock = zero_dep_lock("secbox").into_bytes();
    let app_file = b"export default { fetch: () => new Response('ok') };\n";
    let bridge = br#"{"kind":"fetch","entry":"app/index.mjs"}"#;
    fs::write(src.join("package.json"), pkg).unwrap();
    fs::write(src.join("package-lock.json"), &lock).unwrap();
    fs::write(src.join("app/index.mjs"), app_file).unwrap();
    fs::write(src.join("bridge.json"), bridge).unwrap();

    let inst = tmp.0.join("inst-ok");
    let res = Command::new(TTS_BOX)
        .args(["install", src.to_str().unwrap(), inst.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(0),
        "install failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let actual_stamp = fs::read_to_string(tmp.0.join("inst-ok.stamp"))
        .unwrap()
        .trim()
        .to_string();
    let expected_bridge_stamp = sha256_hex(
        format!(
            "bridge\n{}\n{}\napp/index.mjs\t{}\n",
            sha256_hex(&lock),
            sha256_hex(bridge),
            sha256_hex(app_file),
        )
        .as_bytes(),
    );
    let hypothetical_adapter_stamp = sha256_hex(
        format!(
            "{}\n{}\napp/index.mjs\t{}\n",
            sha256_hex(&lock),
            sha256_hex(bridge),
            sha256_hex(app_file),
        )
        .as_bytes(),
    );
    assert_eq!(actual_stamp, expected_bridge_stamp);
    assert_ne!(actual_stamp, hypothetical_adapter_stamp);

    let check_refused = |label: &str, dir: &Path| {
        let audit = Command::new(TTS_BOX)
            .args(["audit", "--offline", dir.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            audit.status.code(),
            Some(2),
            "audit should refuse {label}, got {:?}: {}",
            audit.status.code(),
            String::from_utf8_lossy(&audit.stderr)
        );
        let dst = tmp.0.join(format!("inst-{label}"));
        let install = Command::new(TTS_BOX)
            .args(["install", dir.to_str().unwrap(), dst.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            install.status.code(),
            Some(2),
            "install should refuse {label}, got {:?}: {}",
            install.status.code(),
            String::from_utf8_lossy(&install.stderr)
        );
        assert!(!dst.exists());
    };

    let outside_bridge = tmp.0.join("outside-bridge.json");
    fs::write(&outside_bridge, bridge).unwrap();
    fs::remove_file(src.join("bridge.json")).unwrap();
    symlink(&outside_bridge, src.join("bridge.json")).unwrap();
    check_refused("symlink-bridge-json", &src);
    fs::remove_file(src.join("bridge.json")).unwrap();

    fs::write(src.join("bridge.json"), bridge).unwrap();
    fs::write(src.join("adapter.mjs"), b"export const x = 1;\n").unwrap();
    check_refused("adapter-and-bridge-coexist", &src);

    let entry_probe = Command::new("node")
        .arg(inst.join("entry.mjs"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(entry_probe.status.success());
    fs::write(inst.join("adapter.mjs"), b"export const x = 1;\n").unwrap();
    let entry_both = Command::new("node")
        .arg(inst.join("entry.mjs"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(entry_both.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&entry_both.stderr).contains("mutually exclusive"),
        "{}",
        String::from_utf8_lossy(&entry_both.stderr)
    );
    fs::remove_file(inst.join("adapter.mjs")).unwrap();
    fs::remove_file(src.join("adapter.mjs")).unwrap();

    for (label, bad_json) in [
        (
            "traversal-entry",
            r#"{"kind":"fetch","entry":"../outside-bridge.json"}"#,
        ),
        ("abs-entry", r#"{"kind":"fetch","entry":"/etc/passwd"}"#),
        (
            "backslash-entry",
            r#"{"kind":"fetch","entry":"app\\index.mjs"}"#,
        ),
        (
            "unknown-key",
            r#"{"kind":"fetch","entry":"app/index.mjs","extra":1}"#,
        ),
        ("bad-kind", r#"{"kind":"wsgi","entry":"app/index.mjs"}"#),
        (
            "missing-entry",
            r#"{"kind":"fetch","entry":"app/missing.mjs"}"#,
        ),
    ] {
        fs::write(src.join("bridge.json"), bad_json).unwrap();
        check_refused(label, &src);
    }

    fs::write(src.join("bridge.json"), bridge).unwrap();
    fs::write(
        src.join("app/index.mjs"),
        b"export default { fetch: () => new Response('v2') };\n",
    )
    .unwrap();
    let inst2 = tmp.0.join("inst-v2");
    let res2 = Command::new(TTS_BOX)
        .args(["install", src.to_str().unwrap(), inst2.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(res2.status.code(), Some(0));
    let stamp2 = fs::read_to_string(tmp.0.join("inst-v2.stamp"))
        .unwrap()
        .trim()
        .to_string();
    assert_ne!(stamp2, actual_stamp);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn cage_astro_sveltekit_default_out_export_override_and_refusal_matrix() {
    let tmp = TempDir::new("cage-extra");

    let astro_src = tmp.0.join("astro-built");
    fs::create_dir_all(astro_src.join("dist/server")).unwrap();
    fs::write(
        astro_src.join("package.json"),
        r#"{"name":"astro-demo","type":"module","devDependencies":{"astro":"5.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        astro_src.join("dist/server/entry.mjs"),
        r#"export function handler(_req, res) {
  res.writeHead(200, { "content-type": "text/plain" });
  res.end("astro-ok");
}
"#,
    )
    .unwrap();
    let astro_out = tmp.0.join("astro-caged");
    let res = Command::new(TTS_BOX)
        .args([
            "cage",
            astro_src.to_str().unwrap(),
            &format!("--out={}", astro_out.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(0),
        "astro cage failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(
        fs::read_to_string(astro_out.join("box/bridge.json"))
            .unwrap()
            .contains(r#""entry":"app/server/entry.mjs""#)
    );

    let svelte_src = tmp.0.join("svelte-built");
    fs::create_dir_all(svelte_src.join("build")).unwrap();
    fs::write(
        svelte_src.join("package.json"),
        r#"{"name":"sk-demo","type":"module","devDependencies":{"@sveltejs/kit":"2.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        svelte_src.join("build/handler.js"),
        r#"export const handler = (_req, res) => {
  res.writeHead(200, { "content-type": "text/plain" });
  res.end("svelte-ok");
};
"#,
    )
    .unwrap();
    let svelte_out = tmp.0.join("svelte-caged");
    let res = Command::new(TTS_BOX)
        .args([
            "cage",
            svelte_src.to_str().unwrap(),
            &format!("--out={}", svelte_out.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(0),
        "sveltekit cage failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );

    let default_src = tmp.0.join("default-out-app");
    fs::create_dir_all(&default_src).unwrap();
    fs::write(
        default_src.join("package.json"),
        r#"{"name":"default-out","type":"module","main":"index.mjs"}"#,
    )
    .unwrap();
    fs::write(
        default_src.join("index.mjs"),
        "export async function fetch() { return new Response('ok'); }\n",
    )
    .unwrap();
    let res = Command::new(TTS_BOX)
        .args(["cage", default_src.to_str().unwrap(), "--no-install"])
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(0),
        "default --out cage failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(default_src.join(".tts-cage/box/bridge.json").is_file());

    let unbuilt_next = tmp.0.join("unbuilt-next");
    fs::create_dir_all(&unbuilt_next).unwrap();
    fs::write(
        unbuilt_next.join("package.json"),
        r#"{"name":"unbuilt-next","devDependencies":{"next":"15.0.0"}}"#,
    )
    .unwrap();
    let res = Command::new(TTS_BOX)
        .args(["cage", unbuilt_next.to_str().unwrap(), "--no-install"])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&res.stderr).contains("npm run build"));

    let empty_dir = tmp.0.join("empty-project");
    fs::create_dir_all(&empty_dir).unwrap();
    for bad_args in [
        vec!["cage"],
        vec!["cage", empty_dir.to_str().unwrap(), "--no-install"],
        vec!["cage", default_src.to_str().unwrap(), "--port=0"],
        vec!["cage", default_src.to_str().unwrap(), "--port=70000"],
        vec!["cage", default_src.to_str().unwrap(), "--name=bad:name"],
        vec!["cage", default_src.to_str().unwrap(), "--unknown"],
        vec!["cage", "/nonexistent/tts-cage-dir-43"],
    ] {
        let out = Command::new(TTS_BOX).args(&bad_args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected refusal for {bad_args:?}"
        );
    }

    let exp_src = tmp.0.join("named-export");
    fs::create_dir_all(exp_src.join("app")).unwrap();
    fs::write(
        exp_src.join("package.json"),
        r#"{"name":"named","private":true,"dependencies":{}}"#,
    )
    .unwrap();
    fs::write(exp_src.join("package-lock.json"), zero_dep_lock("named")).unwrap();
    fs::write(
        exp_src.join("bridge.json"),
        r#"{"kind":"fetch","entry":"app/custom.mjs","export":"customApp"}"#,
    )
    .unwrap();
    fs::write(exp_src.join("app/package.json"), r#"{"type":"module"}"#).unwrap();
    fs::write(
        exp_src.join("app/custom.mjs"),
        r#"export const customApp = {
  fetch() {
    return new Response(JSON.stringify({ named: true }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  },
};
"#,
    )
    .unwrap();
    let exp_inst = tmp.0.join("named-installed");
    let inst = Command::new(TTS_BOX)
        .args([
            "install",
            exp_src.to_str().unwrap(),
            exp_inst.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(inst.status.code(), Some(0));
    let mut node = Command::new("node")
        .arg(exp_inst.join("entry.mjs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = node.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"id":1,"fn":"handleHttp","args":[{{"method":"GET","path":"/","headers":[]}}]}}"#
        )
        .unwrap();
    }
    let out = node.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(r#"\"named\":true"#), "{stdout}");

    let exports_src = tmp.0.join("exports-jsonc-hono");
    fs::create_dir_all(exports_src.join("src")).unwrap();
    fs::write(
        exports_src.join("package.json"),
        r#"{"name":"!!!","type":"module","devDependencies":{"hono":"4.0.0"},"exports":{".":{"import":"./src/entry.mjs"}}}"#,
    )
    .unwrap();
    fs::write(
        exports_src.join("tsconfig.json"),
        "// line comment\n/* block comment */\n{\"compilerOptions\":{\"strict\":true,},}\n",
    )
    .unwrap();
    fs::write(
        exports_src.join("src/entry.mjs"),
        "export default { fetch: () => new Response('hono-ok') };\n",
    )
    .unwrap();
    let exports_out = tmp.0.join("exports-caged");
    let res = Command::new(TTS_BOX)
        .args([
            "cage",
            exports_src.to_str().unwrap(),
            &format!("--out={}", exports_out.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(0),
        "exports/jsonc hono cage failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(
        fs::read_to_string(exports_out.join("box/bridge.json"))
            .unwrap()
            .contains(r#""entry":"app/src/entry.mjs""#)
    );

    let next_stub_src = tmp.0.join("next-stub-only");
    fs::create_dir_all(next_stub_src.join(".next")).unwrap();
    fs::write(
        next_stub_src.join("package.json"),
        r#"{"name":"next-stub","devDependencies":{"next":"15.0.0"}}"#,
    )
    .unwrap();
    let next_stub_out = tmp.0.join("next-stub-caged");
    let res = Command::new(TTS_BOX)
        .args([
            "cage",
            next_stub_src.to_str().unwrap(),
            &format!("--out={}", next_stub_out.display()),
            "--no-install",
        ])
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(0),
        "next stub cage failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(
        fs::read_to_string(next_stub_out.join("box/app/server.mjs"))
            .unwrap()
            .contains("import next from \"next\"")
    );

    let missing_lock = tmp.0.join("deps-no-lock");
    fs::create_dir_all(&missing_lock).unwrap();
    fs::write(
        missing_lock.join("package.json"),
        r#"{"name":"deps-no-lock","type":"module","dependencies":{"express":"4.0.0"},"main":"index.mjs"}"#,
    )
    .unwrap();
    fs::write(
        missing_lock.join("index.mjs"),
        "export default (req, res) => { res.end('ok'); };\n",
    )
    .unwrap();
    let res = Command::new(TTS_BOX)
        .args(["cage", missing_lock.to_str().unwrap(), "--no-install"])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&res.stderr).contains("package-lock.json"));

    let with_dep = tmp.0.join("deps-with-tgz");
    fs::create_dir_all(&with_dep).unwrap();
    let pkg_stage = tmp.0.join("tgz-stage/package");
    fs::create_dir_all(&pkg_stage).unwrap();
    fs::write(
        pkg_stage.join("package.json"),
        r#"{"name":"mini-greeter","version":"1.0.0","type":"module","main":"./index.mjs"}"#,
    )
    .unwrap();
    fs::write(
        pkg_stage.join("index.mjs"),
        "export const greet = () => 'hi-tgz';\n",
    )
    .unwrap();
    let tgz_path = with_dep.join("mini-greeter-1.0.0.tgz");
    let tar = Command::new("tar")
        .args([
            "-czf",
            tgz_path.to_str().unwrap(),
            "-C",
            tmp.0.join("tgz-stage").to_str().unwrap(),
            "package",
        ])
        .output()
        .unwrap();
    assert!(tar.status.success());
    let add_seed = Command::new(TTS_BOX)
        .args([
            "add",
            with_dep.to_str().unwrap(),
            "file:mini-greeter-1.0.0.tgz",
            "--before=0d",
        ])
        .output()
        .unwrap();
    assert!(
        add_seed.status.success(),
        "{}",
        String::from_utf8_lossy(&add_seed.stderr)
    );
    fs::write(
        with_dep.join("index.mjs"),
        "import { greet } from 'mini-greeter';\nexport default { fetch: () => new Response(greet()) };\n",
    )
    .unwrap();
    let with_dep_out = tmp.0.join("deps-caged");
    let res = Command::new(TTS_BOX)
        .args([
            "cage",
            with_dep.to_str().unwrap(),
            &format!("--out={}", with_dep_out.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(0),
        "cage with dep tgz failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(
        with_dep_out
            .join("box/installed/node_modules/mini-greeter/index.mjs")
            .is_file()
    );

    let broken_src = tmp.0.join("broken-boot");
    fs::create_dir_all(&broken_src).unwrap();
    fs::write(
        broken_src.join("package.json"),
        r#"{"name":"broken-boot","type":"module","main":"server.mjs"}"#,
    )
    .unwrap();
    fs::write(
        broken_src.join("server.mjs"),
        "export default { async fetch() { throw new Error('boot-boom'); } };\n",
    )
    .unwrap();
    let broken_out = tmp.0.join("broken-caged");
    let res = Command::new(TTS_BOX)
        .args([
            "cage",
            broken_src.to_str().unwrap(),
            &format!("--out={}", broken_out.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&res.stderr).contains("boot smoke probe"),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(!broken_out.exists(), "failed cage must clean up output dir");
}
