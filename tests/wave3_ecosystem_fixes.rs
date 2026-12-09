//! Regression tests for Wave 3 meta-framework & SSR gauntlet fixes:
//! 1. Shipped Express `VirtualSocket` adapter (`examples/express-app/box/adapter.mjs` &
//!    `tts-box init --template=express`) forwards socket `drain` events to `ServerResponse` in
//!    both `handleHttp` and `streamHttp` so `fs.createReadStream().pipe(res)` (`express.static`,
//!    `res.sendFile`, Next.js `/_next/static/*`) never deadlocks past 64 KiB, and defaults
//!    `req.headers.host` to `"sandbox.local"` when absent.
//! 2. `box/app/` `APP_EXTS` accepts pre-compressed static web assets (`.br`, `.gz`) and web
//!    metadata/images (`.avif`, `.xml`, `.webmanifest`) emitted by SvelteKit/Vite/Astro builds
//!    while continuing to refuse hidden dot-entries (`.vite`) and executables.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn tts_box_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts-box"))
}

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tts-wave3-fix-{name}-{}-{}",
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

#[test]
fn shipped_express_adapter_streams_large_files_without_drain_deadlock_and_defaults_host() {
    let dir = fresh_dir("virtual-socket-drain");
    let target = dir.join("express");
    let init = Command::new(tts_box_bin())
        .args(["init", target.to_str().unwrap(), "--template=express"])
        .output()
        .unwrap();
    assert_eq!(
        init.status.code(),
        Some(0),
        "init --template=express failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let fixture = dir.join("big-static.bin");
    let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i & 0xff) as u8).collect();
    fs::write(&fixture, &payload).unwrap();

    fs::write(
        target.join("box/app/server.ts"),
        format!(
            r#"import fs from "node:fs";
const FIXTURE = {:?};
export function app(req, res) {{
  if (req.url === "/host") {{
    res.statusCode = 200;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({{ host: req.headers.host }}));
    return;
  }}
  if (req.url === "/static") {{
    res.statusCode = 200;
    res.setHeader("content-type", "application/octet-stream");
    fs.createReadStream(FIXTURE).pipe(res);
    return;
  }}
  if (req.url === "/sse-big") {{
    res.statusCode = 200;
    res.setHeader("content-type", "text/event-stream");
    fs.createReadStream(FIXTURE).pipe(res);
    return;
  }}
  res.statusCode = 404;
  res.end("not found");
}}
"#,
            fixture.to_string_lossy()
        ),
    )
    .unwrap();

    fs::write(
        dir.join("bridge.mjs"),
        include_str!("../src/bin/tts-box/bridge.mjs"),
    )
    .unwrap();
    assert!(!target.join("box/adapter.mjs").exists());
    let runner = dir.join("verify_drain.mjs");
    fs::write(
        &runner,
        r#"import assert from "node:assert/strict";
import fs from "node:fs";
import { createBridge } from "./bridge.mjs";

const { handleHttp, streamHttp } = await createBridge(new URL("./express/box/bridge.json", import.meta.url));
const expected = fs.readFileSync("./big-static.bin");

const hostRes = await handleHttp({ method: "GET", path: "/host", headers: [], body: "" });
assert.equal(hostRes.status, 200);
assert.equal(JSON.parse(hostRes.body).host, "sandbox.local");

const stRes = await Promise.race([
  handleHttp({ method: "GET", path: "/static", headers: [], body: "" }),
  new Promise((_, rej) => setTimeout(() => rej(new Error("handleHttp pipe deadlocked")), 5000)),
]);
assert.equal(stRes.status, 200);
assert.equal(typeof stRes.bodyBase64, "string");
const decoded = Buffer.from(stRes.bodyBase64, "base64");
assert.equal(decoded.length, expected.length);
assert.equal(Buffer.compare(decoded, expected), 0);

const sseRes = await streamHttp({ method: "GET", path: "/sse-big", headers: [], body: "" });
const streamed = Buffer.from(
  await Promise.race([
    sseRes.arrayBuffer(),
    new Promise((_, rej) => setTimeout(() => rej(new Error("streamHttp pipe deadlocked")), 5000)),
  ]),
);
assert.equal(streamed.length, expected.length);
assert.equal(Buffer.compare(streamed, expected), 0);
"#,
    )
    .unwrap();

    let out = Command::new("node")
        .current_dir(&dir)
        .arg(&runner)
        .output()
        .expect("node must run drain verification");
    assert_eq!(
        out.status.code(),
        Some(0),
        "drain verification failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn app_exts_accepts_precompressed_and_web_assets_while_refusing_dotfiles_and_executables() {
    let dir = fresh_dir("app-exts-wave3");
    let src = dir.join("box");
    fs::create_dir_all(src.join("app/client/_app")).unwrap();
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

    for name in [
        "client/_app/version.json.br",
        "client/_app/app.js.gz",
        "client/hero.avif",
        "client/sitemap.xml",
        "client/site.webmanifest",
    ] {
        fs::write(src.join("app").join(name), b"\x00compressed\xff").unwrap();
    }
    let ok = Command::new(tts_box_bin())
        .args(["audit", "--offline", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "expected precompressed/web asset extensions to pass audit: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Hidden dot-entry (e.g. Vite `.vite/`) remains refused
    fs::create_dir_all(src.join("app/server/.vite")).unwrap();
    fs::write(src.join("app/server/.vite/manifest.json"), b"{}").unwrap();
    let dot = Command::new(tts_box_bin())
        .args(["audit", "--offline", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        dot.status.code(),
        Some(2),
        "hidden .vite dot-entry must stay refused"
    );
    fs::remove_dir_all(src.join("app/server")).unwrap();

    // Unsafe extensions remain refused
    for bad in ["sh", "exe"] {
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
