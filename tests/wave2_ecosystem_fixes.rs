//! Regression tests for Wave 2 real-world ecosystem gauntlet fixes:
//! 1. Shipped Express & Hono adapters (and `tts-box init --template=express|hono`) preserve
//!    compressed `content-encoding` responses (`gzip`, `br`, `deflate`) via `bodyBase64` instead
//!    of corrupting binary streams as UTF-8, while keeping `identity`/unencoded text as `body`.
//! 2. `limits.maxLine` automatically scales `tts run`'s default `--alloc` (`4 * line`) and
//!    `--cap` (`8 * line`) so `>= 1 MiB` binary uploads and `bodyBase64` downloads succeed without
//!    manual `flags`, while explicit `--alloc=` / `--cap=` flags remain authoritative.
//! 3. Expanded `box/app/` `APP_EXTS` accepts static web fonts, images, templates, and sourcemaps
//!    while continuing to refuse shell scripts and native binaries.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn tts_box_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts-box"))
}

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tts-wave2-fix-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }
    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wait_listen(file: &Path, key: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(file) {
            let needle = format!(r#""{key}":""#);
            if let Some(start) = raw.find(&needle) {
                let rest = &raw[start + needle.len()..];
                if let Some(end) = rest.find('"') {
                    return rest[..end].to_string();
                }
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for listen file {}", file.display());
}

fn raw_http_bytes(addr: &str, req: &[u8]) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(req).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let split = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header/body delimiter");
    let head = String::from_utf8_lossy(&out[..split]);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, out[split + 4..].to_vec())
}

const B64_ECHO_ACTOR: &str = r#"
interface State { readonly count: number; }
interface HttpIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export const start: State = { count: 0 };
export function handle(
  state: State,
  msg: HttpIn,
): [State, { readonly reply: { readonly status: number; readonly bodyBase64: string } }] {
  return [
    { count: state.count + 1 },
    { reply: { status: 200, bodyBase64: msg.body } },
  ];
}
"#;

#[test]
fn max_line_auto_scales_alloc_and_cap_for_1mib_binary_roundtrip() {
    let dir = fresh_dir("maxline-scale");
    fs::write(dir.join("actor.ts"), B64_ECHO_ACTOR).unwrap();

    // 1. limits.maxLine: 4 MiB with NO manual --alloc or --cap flags must handle a full 1 MiB
    //    binary upload AND 1 MiB binary bodyBase64 download byte-for-byte.
    let manifest = dir.join("manifest.json");
    let listen_file = dir.join("listen.json");
    fs::write(
        &manifest,
        r#"{"processes":[{"name":"p","program":"actor.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","to":"p","parse":"base64"}],"limits":{"maxLine":4194304,"deadline":15000}}"#,
    )
    .unwrap();

    let mut srv = ChildGuard::new(
        Command::new(tts_box_bin())
            .args(["serve", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let addr = wait_listen(&listen_file, "w");

    let payload: Vec<u8> = (0..(1024 * 1024)).map(|i| (i & 0xff) as u8).collect();
    let mut req = format!(
        "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    )
    .into_bytes();
    req.extend_from_slice(&payload);
    let (status, body) = raw_http_bytes(&addr, &req);
    assert_eq!(status, 200, "1 MiB binary round-trip must succeed");
    assert_eq!(body.len(), payload.len());
    assert_eq!(body, payload);
    srv.stop();

    // 2. Explicit --alloc=1048576 in flags must NOT be overridden by maxLine auto-scaling.
    let capped_manifest = dir.join("capped.json");
    let capped_listen = dir.join("capped.listen.json");
    fs::write(
        &capped_manifest,
        r#"{"flags":["--alloc=1048576"],"processes":[{"name":"p","program":"actor.ts"}],"listen":[{"name":"w","bind":"127.0.0.1:0","to":"p","parse":"base64"}],"limits":{"maxLine":4194304,"deadline":15000}}"#,
    )
    .unwrap();
    let mut srv2 = ChildGuard::new(
        Command::new(tts_box_bin())
            .args(["serve", capped_manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &capped_listen)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let addr2 = wait_listen(&capped_listen, "w");

    let small: Vec<u8> = vec![0x42; 100 * 1024];
    let mut req_small = format!(
        "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        small.len()
    )
    .into_bytes();
    req_small.extend_from_slice(&small);
    let (st_small, body_small) = raw_http_bytes(&addr2, &req_small);
    assert_eq!(st_small, 200);
    assert_eq!(body_small, small);

    let over_alloc: Vec<u8> = vec![0x42; 600 * 1024];
    let mut req_big = format!(
        "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        over_alloc.len()
    )
    .into_bytes();
    req_big.extend_from_slice(&over_alloc);
    let (st_big, _) = raw_http_bytes(&addr2, &req_big);
    assert_eq!(
        st_big, 502,
        "explicit --alloc=1048576 must stay enforced on 600 KiB base64 payload"
    );
    srv2.stop();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn app_exts_accepts_fonts_images_templates_and_refuses_executables() {
    let dir = fresh_dir("app-exts-wave2");
    let src = dir.join("box");
    fs::create_dir_all(src.join("app")).unwrap();
    fs::write(
        src.join("adapter.mjs"),
        "export function ping() { return 1; }\n",
    )
    .unwrap();
    fs::write(
        src.join("package.json"),
        r#"{"dependencies":{"demo":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        src.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"demo":"1.0.0"}},"node_modules/demo":{"version":"1.0.0","resolved":"https://registry.npmjs.org/demo/-/demo-1.0.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}"#,
    )
    .unwrap();

    for ext in [
        "njk", "pug", "yaml", "yml", "map", "ttf", "otf", "woff", "woff2", "png", "jpg", "jpeg",
        "webp", "gif", "ico",
    ] {
        let p = src.join("app").join(format!("asset.{ext}"));
        fs::write(&p, b"\x00sample\xff").unwrap();
    }
    let ok = Command::new(tts_box_bin())
        .args(["audit", "--offline", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "expected static font/image/template extensions to pass audit: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    for bad in ["sh", "so", "node", "dll", "bat"] {
        let p = src.join("app").join(format!("bad.{bad}"));
        fs::write(&p, b"nope\n").unwrap();
        let res = Command::new(tts_box_bin())
            .args(["audit", "--offline", src.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected .{bad} to be refused in app/"
        );
        fs::remove_file(&p).unwrap();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shipped_express_and_hono_adapters_preserve_compressed_responses() {
    let dir = fresh_dir("adapters-gzip");

    // Scaffold both templates via `tts-box init` so we verify the embedded binary copies too!
    for tmpl in ["express", "hono"] {
        let target = dir.join(tmpl);
        let init = Command::new(tts_box_bin())
            .args([
                "init",
                target.to_str().unwrap(),
                &format!("--template={tmpl}"),
            ])
            .output()
            .unwrap();
        assert_eq!(
            init.status.code(),
            Some(0),
            "init --template={tmpl} failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );
    }

    // Replace stub routes with minimal zero-dep gzip + identity handlers and invoke adapters in Node
    fs::write(
        dir.join("express/box/app/server.ts"),
        r#"import zlib from "node:zlib";
export function app(req, res) {
  const payload = JSON.stringify({ ok: true, kind: "express", pad: "z".repeat(128) });
  if (req.url === "/gz") {
    res.statusCode = 200;
    res.setHeader("content-type", "application/json; charset=utf-8");
    res.setHeader("content-encoding", "gzip");
    res.end(zlib.gzipSync(Buffer.from(payload, "utf8")));
  } else {
    res.statusCode = 200;
    res.setHeader("content-type", "application/json; charset=utf-8");
    res.setHeader("content-encoding", "identity");
    res.end(payload);
  }
}
"#,
    )
    .unwrap();
    fs::write(
        dir.join("hono/box/app/routes.ts"),
        r#"import zlib from "node:zlib";
export const app = {
  async fetch(req) {
    const payload = JSON.stringify({ ok: true, kind: "hono", pad: "z".repeat(128) });
    if (new URL(req.url).pathname === "/gz") {
      return new Response(zlib.gzipSync(Buffer.from(payload, "utf8")), {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "content-encoding": "gzip",
        },
      });
    }
    return new Response(payload, {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "content-encoding": "identity",
      },
    });
  },
};
"#,
    )
    .unwrap();

    fs::write(
        dir.join("bridge.mjs"),
        include_str!("../src/bin/tts-box/bridge.mjs"),
    )
    .unwrap();
    assert!(!dir.join("express/box/adapter.mjs").exists());
    assert!(!dir.join("hono/box/adapter.mjs").exists());
    let runner = dir.join("verify_adapters.mjs");
    fs::write(
        &runner,
        r#"import assert from "node:assert/strict";
import zlib from "node:zlib";
import { createBridge } from "./bridge.mjs";

const { handleHttp: expressHandle } = await createBridge(new URL("./express/box/bridge.json", import.meta.url));
const { handleHttp: honoHandle } = await createBridge(new URL("./hono/box/bridge.json", import.meta.url));

for (const [name, fn] of [["express", expressHandle], ["hono", honoHandle]]) {
  const gz = await fn({ method: "GET", path: "/gz", headers: [["accept-encoding", "gzip"]], body: "" });
  assert.equal(gz.status, 200, `${name} /gz status`);
  assert.equal(gz.body, undefined, `${name} /gz must NOT return UTF-8 body`);
  assert.equal(typeof gz.bodyBase64, "string", `${name} /gz must return bodyBase64`);
  const decoded = zlib.gunzipSync(Buffer.from(gz.bodyBase64, "base64")).toString("utf8");
  assert.equal(JSON.parse(decoded).kind, name, `${name} /gz gunzip round-trip`);

  const id = await fn({ method: "GET", path: "/id", headers: [], body: "" });
  assert.equal(id.status, 200, `${name} /id status`);
  assert.equal(id.bodyBase64, undefined, `${name} /id identity must emit UTF-8 body`);
  assert.equal(JSON.parse(id.body).kind, name, `${name} /id text round-trip`);
}
"#,
    )
    .unwrap();

    let out = Command::new("node")
        .arg(&runner)
        .output()
        .expect("node must run adapter verification");
    assert_eq!(
        out.status.code(),
        Some(0),
        "adapter gzip verification failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}
