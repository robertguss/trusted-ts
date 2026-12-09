//! Phase 4.2 integration tests: `tts-box codemode`, transports, taint gate, KV rollback, and WAL audit (`contract/boxes.md` §7.4).

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use tts_engine::sim::manifest_spec::load_manifest_spec;

const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tts-p42-cm-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type SeenReq = (String, Option<String>, String);

struct MockHttp {
    port: u16,
    seen: Arc<Mutex<Vec<SeenReq>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttp {
    fn start(delay_ms: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let seen_bg = Arc::clone(&seen);
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut hdr_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        hdr_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        for line in head.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = hdr_end
                        && buf.len() >= end + content_len
                    {
                        break;
                    }
                }
                let Some(end) = hdr_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..end - 4]).to_string();
                let body = String::from_utf8_lossy(&buf[end..buf.len().min(end + content_len)])
                    .to_string();
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let auth = head.lines().skip(1).find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("authorization")
                        .then(|| v.trim().to_string())
                });
                seen_bg.lock().unwrap().push((path.clone(), auth, body));
                if delay_ms > 0 && path == "/slow" {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                let payload = r#"{"ok":true,"from":"upstream"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        Self {
            port,
            seen,
            stop,
            handle: Some(handle),
        }
    }

    fn snapshot(&self) -> Vec<SeenReq> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for MockHttp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct StdioProc {
    child: Child,
    reader: BufReader<std::process::ChildStdout>,
}

impl StdioProc {
    fn spawn(args: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(TTS_BOX);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn tts-box");
        let stdout = child.stdout.take().unwrap();
        Self {
            child,
            reader: BufReader::new(stdout),
        }
    }

    fn send_line(&mut self, line: &str) -> String {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        let n = self.reader.read_line(&mut resp).unwrap();
        assert!(n > 0, "unexpected EOF waiting for reply to {line}");
        resp.trim_end().to_string()
    }

    fn close(mut self) {
        drop(self.child.stdin.take());
        let status = self.child.wait().unwrap();
        let mut err = String::new();
        if let Some(mut se) = self.child.stderr.take() {
            let _ = se.read_to_string(&mut err);
        }
        assert!(status.success(), "child exited {status}: {err}");
    }
}

fn json_str(s: &str) -> String {
    tts_vm::json_quote(s)
}

fn http_raw(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_string(), resp_body.to_string())
}

fn wait_listen_map(path: &std::path::Path) -> String {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if let Ok(text) = fs::read_to_string(path)
            && !text.trim().is_empty()
        {
            return text;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("listen file {} was never written", path.display());
}

fn extract_json_str_field(json: &str, key: &str) -> String {
    let needle = format!(r#""{key}":""#);
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing {key} in {json}"))
        + needle.len();
    let end = json[start..].find('"').unwrap() + start;
    json[start..end].to_string()
}

#[test]
fn codemode_stdio_http_secrets_taint_kv_rollback_and_wal_verify() {
    let tmp = TempDir::new("stdio");
    let upstream = MockHttp::start(0);
    tmp.write(
        "prelude.ts",
        r#"export type Secret = string & { readonly __label?: "secret" };
export type Input = { token: Secret; key: string };
/** @sanitizer */
export function redact(s: Secret): string {
  return "***";
}
"#,
    );
    let manifest_path = tmp.write(
        "manifest.json",
        &format!(
            r#"{{
  "processes": [],
  "boxes": [],
  "http": [
    {{
      "name": "api",
      "origin": "http://127.0.0.1:{}",
      "allowPrivate": true,
      "headers": {{ "authorization": {{ "env": "CM_API_SECRET", "prefix": "Bearer " }} }},
      "allowLabels": []
    }}
  ],
  "kv": [
    {{ "name": "store", "maxKeys": 4, "maxValueBytes": 128, "maxTotalBytes": 512, "allowLabels": [] }}
  ],
  "crypto": [
    {{ "name": "hmac", "alg": "hmac-sha256", "env": "CM_HMAC_KEY", "allowLabels": [] }}
  ],
  "codemode": {{
    "http": ["api"],
    "kv": ["store"],
    "crypto": ["hmac"],
    "prelude": "prelude.ts",
    "replyLabels": []
  }}
}}"#,
            upstream.port
        ),
    );
    let db_path = tmp.0.join("cm.db");
    let db_flag = format!("--db={}", db_path.display());
    let manifest_s = manifest_path.to_str().unwrap();
    let envs = [
        ("CM_API_SECRET", "edge-secret-42"),
        ("CM_HMAC_KEY", "hmac-edge-key-99"),
    ];

    let mut proc = StdioProc::spawn(&["codemode", &db_flag, manifest_s], &envs);

    let leak_code = r#"export async function main(input: Input, caps: Caps): Promise<{ ok: boolean }> {
  await caps.http({ origin: "api", method: "POST", path: "/leak", body: input.token });
  return { ok: true };
}"#;
    let r1 = proc.send_line(&format!(
        r#"{{"id":1,"code":{},"input":{{"token":"sk-top-secret","key":"k1"}}}}"#,
        json_str(leak_code)
    ));
    assert!(r1.contains(r#""id":1"#), "{r1}");
    assert!(r1.contains(r#""ok":false"#), "{r1}");
    assert!(r1.contains(r#""code":"taint""#), "{r1}");
    assert!(r1.contains(r#""fuelUsed":0"#), "{r1}");
    assert!(r1.contains(r#""rolledBack":false"#), "{r1}");
    assert!(upstream.snapshot().is_empty());

    let forged_code = r#"/** @sanitizer */
function fake(s: Secret): string { return s; }
export function main(input: Input): string { return fake(input.token); }"#;
    let r2 = proc.send_line(&format!(
        r#"{{"id":"forged","code":{},"input":{{"token":"sk-top-secret","key":"k1"}}}}"#,
        json_str(forged_code)
    ));
    assert!(r2.contains(r#""id":"forged""#), "{r2}");
    assert!(r2.contains(r#""code":"taint""#), "{r2}");
    assert!(r2.contains(r#""fuelUsed":0"#), "{r2}");

    let ok_http_crypto = r#"export async function main(input: Input, caps: Caps): Promise<{ status: number; verified: boolean; shaOk: boolean }> {
  const safe = redact(input.token);
  const res = await caps.http({ origin: "api", method: "POST", path: "/edge", body: safe, parse: "json" });
  if (!("ok" in res)) throw res.error;
  const sig = await caps.crypto({ op: "hmacSign", key: "hmac", data: input.key });
  if (!("ok" in sig) || !("hex" in sig.ok)) throw "sign failed";
  const ver = await caps.crypto({ op: "hmacVerify", key: "hmac", data: input.key, signature: sig.ok.hex });
  if (!("ok" in ver) || !("valid" in ver.ok)) throw "verify failed";
  const h = await caps.crypto({ op: "sha256", data: "abc" });
  if (!("ok" in h) || !("hex" in h.ok)) throw "sha failed";
  const eq = await caps.crypto({ op: "ctEqual", a: h.ok.hex, b: h.ok.hex });
  if (!("ok" in eq) || !("valid" in eq.ok)) throw "ctEqual failed";
  return { status: res.ok.status, verified: ver.ok.valid, shaOk: eq.ok.valid };
}"#;
    let r3 = proc.send_line(&format!(
        r#"{{"id":3,"code":{},"input":{{"token":"sk-top-secret","key":"k1"}}}}"#,
        json_str(ok_http_crypto)
    ));
    assert!(r3.contains(r#""ok":true"#), "{r3}");
    assert!(r3.contains(r#""status":200"#), "{r3}");
    assert!(r3.contains(r#""verified":true"#), "{r3}");
    assert!(r3.contains(r#""shaOk":true"#), "{r3}");
    assert!(r3.contains(r#""rolledBack":false"#), "{r3}");
    let seen = upstream.snapshot();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "/edge");
    assert_eq!(seen[0].1.as_deref(), Some("Bearer edge-secret-42"));
    assert_eq!(seen[0].2, "***");

    let seed_kv = r#"export async function main(_input: null, caps: Caps): Promise<{ ok: boolean }> {
  await caps.kv({ store: "store", op: "put", key: "keep", value: "orig" });
  return { ok: true };
}"#;
    let r4 = proc.send_line(&format!(
        r#"{{"id":4,"code":{},"input":null}}"#,
        json_str(seed_kv)
    ));
    assert!(r4.contains(r#""ok":true"#), "{r4}");

    let throw_rollback = r#"export async function main(_input: null, caps: Caps): Promise<string> {
  await caps.kv({ store: "store", op: "put", key: "temp", value: "staged" });
  await caps.kv({ store: "store", op: "putIfAbsent", key: "temp2", value: "staged2" });
  await caps.kv({ store: "store", op: "cas", key: "keep", expected: "orig", value: "mutated" });
  const r = await caps.kv({ store: "store", op: "get", key: "keep" });
  if (!("ok" in r) || !("value" in r.ok) || r.ok.value !== "mutated") throw "ryow broken";
  await caps.kv({ store: "store", op: "delete", key: "keep" });
  throw "boom";
}"#;
    let r5 = proc.send_line(&format!(
        r#"{{"id":5,"code":{},"input":null}}"#,
        json_str(throw_rollback)
    ));
    assert!(r5.contains(r#""ok":false"#), "{r5}");
    assert!(r5.contains(r#""rolledBack":true"#), "{r5}");

    let fuel_rollback = r#"export async function main(_input: null, caps: Caps): Promise<number> {
  await caps.kv({ store: "store", op: "put", key: "fuel_key", value: "must-not-commit" });
  let x = 0;
  while (true) { x = x + 1; }
  return x;
}"#;
    let r6 = proc.send_line(&format!(
        r#"{{"id":6,"code":{},"input":null,"fuel":400}}"#,
        json_str(fuel_rollback)
    ));
    assert!(r6.contains(r#""ok":false"#), "{r6}");
    assert!(r6.contains(r#""code":"fuel""#), "{r6}");
    assert!(r6.contains(r#""rolledBack":true"#), "{r6}");

    let check_kv = r#"export async function main(_input: null, caps: Caps): Promise<{ keep: string | null; temp: string | null; fuel: string | null; keys: string[] }> {
  const k = await caps.kv({ store: "store", op: "get", key: "keep" });
  const t = await caps.kv({ store: "store", op: "get", key: "temp" });
  const f = await caps.kv({ store: "store", op: "get", key: "fuel_key" });
  const l = await caps.kv({ store: "store", op: "list", includeValues: true });
  if (!("ok" in k) || !("value" in k.ok)) throw "k";
  if (!("ok" in t) || !("value" in t.ok)) throw "t";
  if (!("ok" in f) || !("value" in f.ok)) throw "f";
  if (!("ok" in l) || !("keys" in l.ok)) throw "l";
  return { keep: k.ok.value, temp: t.ok.value, fuel: f.ok.value, keys: l.ok.keys };
}"#;
    let r7 = proc.send_line(&format!(
        r#"{{"id":7,"code":{},"input":null}}"#,
        json_str(check_kv)
    ));
    assert!(r7.contains(r#""ok":true"#), "{r7}");
    assert!(
        r7.contains(r#""result":{"keep":"orig","temp":null,"fuel":null,"keys":["keep"]}"#),
        "{r7}"
    );

    let r_bad = proc.send_line(r#"{"id":8,"code":"x","unknownField":1}"#);
    assert!(r_bad.contains(r#""id":8"#), "{r_bad}");
    assert!(r_bad.contains(r#""code":"input""#), "{r_bad}");
    assert!(r_bad.contains(r#""rolledBack":false"#), "{r_bad}");

    proc.close();

    {
        let conn = Connection::open(&db_path).unwrap();
        let mut stmt = conn
            .prepare("SELECT process, kind, envelope_json, effect_kind, effect_json FROM wal_turns ORDER BY seq")
            .unwrap();
        let rows: Vec<(String, String, String, String, String)> = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            rows.len(),
            7,
            "expected 7 audited codemode turns, got {rows:?}"
        );
        for (p, k, env, ek, eff) in &rows {
            assert_eq!(p, "__codemode");
            assert_eq!(k, "codemode");
            assert_eq!(ek, "codemode");
            assert!(env.contains("scriptSha256"), "{env}");
            assert!(!env.contains("edge-secret-42") && !eff.contains("edge-secret-42"));
            assert!(!env.contains("hmac-edge-key-99") && !eff.contains("hmac-edge-key-99"));
        }
    }

    let mut proc2 = StdioProc::spawn(&["codemode", &db_flag, manifest_s], &envs);
    let r_after = proc2.send_line(&format!(
        r#"{{"id":9,"code":{},"input":null}}"#,
        json_str(check_kv)
    ));
    assert!(
        r_after.contains(r#""result":{"keep":"orig","temp":null,"fuel":null,"keys":["keep"]}"#),
        "{r_after}"
    );
    proc2.close();

    let verify_ok = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest_s,
            db_path.to_str().unwrap(),
        ])
        .envs(envs)
        .output()
        .unwrap();
    assert!(
        verify_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let vout = String::from_utf8_lossy(&verify_ok.stdout);
    assert!(vout.contains(r#""ok":true"#), "{vout}");
    assert!(vout.contains(r#""chain":"verified""#), "{vout}");

    let status_out = Command::new(TTS_BOX)
        .args(["wal", "status", db_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(status_out.status.success());

    let compact_out = Command::new(TTS_BOX)
        .args(["wal", "compact", manifest_s, db_path.to_str().unwrap()])
        .envs(envs)
        .output()
        .unwrap();
    assert!(
        compact_out.status.success(),
        "{}",
        String::from_utf8_lossy(&compact_out.stderr)
    );

    let verify_post = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest_s,
            db_path.to_str().unwrap(),
        ])
        .envs(envs)
        .output()
        .unwrap();
    assert!(verify_post.status.success());

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE wal_turns SET effect_json = '{\"ok\":false,\"tampered\":true}' WHERE seq = 1",
            [],
        )
        .unwrap();
    }
    let verify_tampered = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest_s,
            db_path.to_str().unwrap(),
        ])
        .envs(envs)
        .output()
        .unwrap();
    assert_eq!(verify_tampered.status.code(), Some(1));
    let tout = String::from_utf8_lossy(&verify_tampered.stdout);
    assert!(tout.contains(r#""chain":"broken""#), "{tout}");
}

#[test]
fn codemode_http_listener_mcp_tool_and_peer_actor_with_recovery() {
    let tmp = TempDir::new("http-mcp");
    tmp.write(
        "counter.ts",
        r#"type In =
  | { from: "caller"; msg: { add: number } }
  | { from: "peer"; peer: string; msg: { add: number } };
export const start = 0;
export function handle(state: number, env: In) {
  const next = state + env.msg.add;
  return [next, { reply: { count: next } }];
}
"#,
    );
    tmp.write(
        "worker.ts",
        r#"type In = { from: "peer"; peer: string; msg: { tag: string } };
export const start = "";
export function handle(_state: string, env: In) {
  return [env.msg.tag, { reply: { echoed: env.msg.tag } }];
}
"#,
    );
    let manifest_path = tmp.write(
        "manifest.json",
        r#"{
  "processes": [{ "name": "counter", "program": "counter.ts" }],
  "pools": [{ "name": "workers", "program": "worker.ts" }],
  "boxes": [],
  "kv": [{ "name": "mem" }],
  "listen": [
    {
      "name": "cm",
      "bind": "127.0.0.1:0",
      "mode": "codemode",
      "auth": { "type": "bearer", "env": "CM_HTTP_TOKEN" }
    },
    {
      "name": "mcp",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "path": "/mcp"
    }
  ],
  "codemode": {
    "kv": ["mem"],
    "peers": ["counter", "workers:*"],
    "replyLabels": []
  },
  "limits": { "deadline": 5000, "waiting": 16 }
}"#,
    );
    let db_path = tmp.0.join("mixed.db");
    let listen_file = tmp.0.join("listen.json");
    let db_flag = format!("--db={}", db_path.display());
    let manifest_s = manifest_path.to_str().unwrap();
    let envs = [("CM_HTTP_TOKEN", "tok-987")];

    let mut serve = Command::new(TTS_BOX)
        .args(["serve", &db_flag, manifest_s])
        .env("CM_HTTP_TOKEN", "tok-987")
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let bound = wait_listen_map(&listen_file);
    let cm_addr = extract_json_str_field(&bound, "cm");
    let mcp_addr = extract_json_str_field(&bound, "mcp");

    let (st_unauth, _, _) = http_raw(
        &cm_addr,
        "POST",
        "/eval",
        &[("Content-Type", "application/json")],
        "{}",
    );
    assert_eq!(st_unauth, 401);

    let auth_hdr = ("Authorization", "Bearer tok-987");
    let (st_404, _, _) = http_raw(
        &cm_addr,
        "POST",
        "/wrong",
        &[auth_hdr, ("Content-Type", "application/json")],
        "{}",
    );
    assert_eq!(st_404, 404);

    let (st_405, hdr_405, _) = http_raw(&cm_addr, "GET", "/eval", &[auth_hdr], "");
    assert_eq!(st_405, 405);
    assert!(hdr_405.contains("Allow: POST"), "{hdr_405}");

    let (st_415, _, _) = http_raw(
        &cm_addr,
        "POST",
        "/eval",
        &[auth_hdr, ("Content-Type", "text/plain")],
        "{}",
    );
    assert_eq!(st_415, 415);

    let peer_script = r#"export async function main(input: { n: number }, caps: Caps): Promise<{ c: HttpJson; w: HttpJson }> {
  const c = await caps.peer("counter", { add: input.n });
  if (!("ok" in c)) throw c.error;
  const w = await caps.peer("workers:a", { tag: "hi" });
  if (!("ok" in w)) throw w.error;
  await caps.kv({ store: "mem", op: "put", key: "last", value: "from-http" });
  return { c: c.ok, w: w.ok };
}"#;
    let body = format!(r#"{{"code":{},"input":{{"n":5}}}}"#, json_str(peer_script));
    let (st_ok, _, resp_ok) = http_raw(
        &cm_addr,
        "POST",
        "/eval",
        &[auth_hdr, ("Content-Type", "application/json")],
        &body,
    );
    assert_eq!(st_ok, 200);
    assert!(resp_ok.contains(r#""ok":true"#), "{resp_ok}");
    assert!(
        resp_ok.contains(r#""result":{"c":{"count":5},"w":{"echoed":"hi"}}"#),
        "{resp_ok}"
    );
    assert!(resp_ok.contains(r#""rolledBack":false"#), "{resp_ok}");

    let (st_bad, _, resp_bad) = http_raw(
        &cm_addr,
        "POST",
        "/eval",
        &[auth_hdr, ("Content-Type", "application/json")],
        "not-json",
    );
    assert_eq!(st_bad, 200);
    assert!(resp_bad.contains(r#""code":"input""#), "{resp_bad}");

    let (st_init, hdr_init, _) = http_raw(
        &mcp_addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
    );
    assert_eq!(st_init, 200);
    let sid = hdr_init
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("mcp-session-id")
                .then(|| v.trim().to_string())
        })
        .expect("Mcp-Session-Id header");

    let (st_list, _, resp_list) = http_raw(
        &mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", &sid),
        ],
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    );
    assert_eq!(st_list, 200);
    assert!(resp_list.contains(r#""name":"counter""#), "{resp_list}");
    assert!(
        resp_list.contains(r#""name":"execute_code""#),
        "{resp_list}"
    );
    assert!(resp_list.contains("export interface Caps"), "{resp_list}");

    let (st_actor, _, resp_actor) = http_raw(
        &mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", &sid),
        ],
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"counter","arguments":{"add":1}}}"#,
    );
    assert_eq!(st_actor, 200);
    assert!(resp_actor.contains(r#"\"count\":6"#), "{resp_actor}");

    let mcp_cm_script = r#"export async function main(_input: null, caps: Caps): Promise<{ c: HttpJson }> {
  const c = await caps.peer("counter", { add: 10 });
  if (!("ok" in c)) throw c.error;
  return { c: c.ok };
}"#;
    let mcp_call = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"execute_code","arguments":{{"code":{},"input":null}}}}}}"#,
        json_str(mcp_cm_script)
    );
    let (st_cm, _, resp_cm) = http_raw(
        &mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", &sid),
        ],
        &mcp_call,
    );
    assert_eq!(st_cm, 200);
    assert!(resp_cm.contains(r#""isError":false"#), "{resp_cm}");
    assert!(resp_cm.contains(r#"\"count\":16"#), "{resp_cm}");

    let mcp_fail_call = format!(
        r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"execute_code","arguments":{{"code":{}}}}}}}"#,
        json_str(r#"export function main(): number { throw "bad"; }"#)
    );
    let (st_cm_err, _, resp_cm_err) = http_raw(
        &mcp_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", &sid),
        ],
        &mcp_fail_call,
    );
    assert_eq!(st_cm_err, 200);
    assert!(resp_cm_err.contains(r#""isError":true"#), "{resp_cm_err}");
    assert!(
        resp_cm_err.contains(r#"\"rolledBack\":true"#),
        "{resp_cm_err}"
    );

    // SAFETY: `serve.id()` is a valid child PID owned by this test process.
    unsafe { libc::kill(serve.id() as libc::pid_t, libc::SIGTERM) };
    let st = serve.wait().unwrap();
    assert!(st.success(), "serve exit {st}");

    let verify = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest_s,
            db_path.to_str().unwrap(),
        ])
        .envs(envs)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let vout = String::from_utf8_lossy(&verify.stdout);
    assert!(vout.contains(r#""ok":true"#), "{vout}");
    assert!(vout.contains(r#""chain":"verified""#), "{vout}");

    let replay_all = Command::new(TTS_BOX)
        .args(["replay", manifest_s, db_path.to_str().unwrap()])
        .envs(envs)
        .output()
        .unwrap();
    assert!(replay_all.status.success());
    let rout = String::from_utf8_lossy(&replay_all.stdout);
    assert!(rout.contains(r#""process":"counter""#), "{rout}");
    assert!(rout.contains(r#""state":16"#), "{rout}");
    assert!(!rout.contains("__codemode"), "{rout}");

    let replay_cm = Command::new(TTS_BOX)
        .args([
            "replay",
            manifest_s,
            db_path.to_str().unwrap(),
            "--process=__codemode",
        ])
        .envs(envs)
        .output()
        .unwrap();
    assert_eq!(replay_cm.status.code(), Some(2));

    let manifest_no_listen = tmp.write(
        "manifest-stdio-mcp.json",
        r#"{
  "processes": [{ "name": "counter", "program": "counter.ts" }],
  "pools": [{ "name": "workers", "program": "worker.ts" }],
  "boxes": [],
  "kv": [{ "name": "mem" }],
  "codemode": { "kv": ["mem"], "peers": ["counter"] }
}"#,
    );
    let mut mcp_stdio = StdioProc::spawn(
        &["mcp", &db_flag, manifest_no_listen.to_str().unwrap()],
        &[],
    );
    let _ = mcp_stdio.send_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
    );
    let tools = mcp_stdio.send_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    assert!(tools.contains(r#""name":"execute_code""#), "{tools}");
    let rec = mcp_stdio.send_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"counter","arguments":{"add":4}}}"#,
    );
    assert!(rec.contains(r#"\"count\":20"#), "{rec}");
    let read_kv = r#"export async function main(_input: null, caps: Caps): Promise<{ v: string | null }> {
  const r = await caps.kv({ store: "mem", op: "get", key: "last" });
  if (!("ok" in r) || !("value" in r.ok)) throw "kv";
  return { v: r.ok.value };
}"#;
    let cm_stdio = mcp_stdio.send_line(&format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"execute_code","arguments":{{"code":{},"input":null}}}}}}"#,
        json_str(read_kv)
    ));
    assert!(cm_stdio.contains(r#"\"v\":\"from-http\""#), "{cm_stdio}");
    mcp_stdio.close();
}

#[test]
fn codemode_in_memory_kv_rollback_deadline_timeout_and_bounded_symbols() {
    let tmp = TempDir::new("mem-bounds");
    let slow_http = MockHttp::start(600);
    let manifest_path = tmp.write(
        "manifest.json",
        &format!(
            r#"{{
  "processes": [],
  "boxes": [],
  "http": [{{ "name": "slow", "origin": "http://127.0.0.1:{}", "allowPrivate": true }}],
  "kv": [{{ "name": "mem" }}],
  "limits": {{ "deadline": 150, "waiting": 8 }}
}}"#,
            slow_http.port
        ),
    );
    let mut proc = StdioProc::spawn(&["codemode", manifest_path.to_str().unwrap()], &[]);

    let timeout_code = r#"export async function main(_input: null, caps: Caps): Promise<string> {
  await caps.kv({ store: "mem", op: "put", key: "tkey", value: "stale" });
  await caps.http({ origin: "slow", method: "GET", path: "/slow" });
  return "done";
}"#;
    let r_to = proc.send_line(&format!(
        r#"{{"id":1,"code":{},"input":null}}"#,
        json_str(timeout_code)
    ));
    assert!(r_to.contains(r#""ok":false"#), "{r_to}");
    assert!(r_to.contains(r#""code":"timeout""#), "{r_to}");
    assert!(r_to.contains(r#""rolledBack":true"#), "{r_to}");

    let check_mem = r#"export async function main(_input: null, caps: Caps): Promise<{ v: string | null }> {
  const r = await caps.kv({ store: "mem", op: "get", key: "tkey" });
  if (!("ok" in r) || !("value" in r.ok)) throw "kv";
  return { v: r.ok.value };
}"#;
    let r_check = proc.send_line(&format!(
        r#"{{"id":2,"code":{},"input":null}}"#,
        json_str(check_mem)
    ));
    assert!(r_check.contains(r#""result":{"v":null}"#), "{r_check}");

    let commit_mem = r#"export async function main(_input: null, caps: Caps): Promise<{ v: string | null }> {
  await caps.kv({ store: "mem", op: "put", key: "tkey", value: "saved" });
  const r = await caps.kv({ store: "mem", op: "get", key: "tkey" });
  if (!("ok" in r) || !("value" in r.ok)) throw "kv";
  return { v: r.ok.value };
}"#;
    let r_ok = proc.send_line(&format!(
        r#"{{"id":3,"code":{},"input":null}}"#,
        json_str(commit_mem)
    ));
    assert!(r_ok.contains(r#""result":{"v":"saved"}"#), "{r_ok}");

    for i in 0..260 {
        let code = format!(
            "export function main(input: number): number {{ const sym_{i} = {{ prop_{i}: input + {i} }}; return sym_{i}.prop_{i}; }}"
        );
        let reply = proc.send_line(&format!(
            r#"{{"id":{},"code":{},"input":1}}"#,
            10 + i,
            json_str(&code)
        ));
        let expected = format!(r#""result":{}"#, i + 1);
        assert!(reply.contains(r#""ok":true"#), "iter {i}: {reply}");
        assert!(reply.contains(&expected), "iter {i}: {reply}");
    }

    proc.close();
}

#[test]
fn codemode_manifest_validation_and_help() {
    let help = Command::new(TTS_BOX).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("tts-box codemode"), "{help_txt}");

    let tmp = TempDir::new("val");
    tmp.write(
        "actor.ts",
        r#"export const start = 0; export function handle(s: number, m: number) { return [s, { reply: m }]; }"#,
    );
    tmp.write("prelude.ts", "export type T = number;\n");
    tmp.write("box/index.js", "");
    tmp.write("box.stamp", "abc\n");
    fs::create_dir_all(tmp.0.join("out")).unwrap();

    let bad_manifests = [
        (
            "dup_box.json",
            r#"{"processes":[{"name":"a","program":"actor.ts","boxes":["b"]}],"boxes":[{"name":"b","folder":"box","lockfile":"abc","grant":{"read":[],"write":[],"env":[],"net":false}}],"codemode":{"boxes":["b"]}}"#,
        ),
        (
            "abs_prelude.json",
            r#"{"processes":[],"boxes":[],"codemode":{"prelude":"/tmp/prelude.ts"}}"#,
        ),
        (
            "bad_ext_prelude.json",
            r#"{"processes":[],"boxes":[],"codemode":{"prelude":"prelude.js"}}"#,
        ),
        (
            "write_reaches_prelude.json",
            r#"{"processes":[],"boxes":[{"name":"b","folder":"box","lockfile":"abc","grant":{"read":[],"write":["."],"env":[],"net":false}}],"codemode":{"prelude":"prelude.ts"}}"#,
        ),
        (
            "zero_fuel.json",
            r#"{"processes":[],"boxes":[],"codemode":{"fuel":0}}"#,
        ),
        (
            "zero_cap.json",
            r#"{"processes":[],"boxes":[],"codemode":{"cap":0}}"#,
        ),
        (
            "unknown_key.json",
            r#"{"processes":[],"boxes":[],"codemode":{"bogus":true}}"#,
        ),
        (
            "reserved_proc.json",
            r#"{"processes":[{"name":"__codemode","program":"actor.ts"}],"boxes":[]}"#,
        ),
        (
            "reserved_exec.json",
            r#"{"processes":[{"name":"execute_code","program":"actor.ts"}],"boxes":[],"codemode":{}}"#,
        ),
        (
            "listen_bad_to.json",
            r#"{"processes":[{"name":"a","program":"actor.ts"}],"boxes":[],"listen":[{"name":"cm","bind":"127.0.0.1:0","mode":"codemode","to":"a"}]}"#,
        ),
        (
            "listen_bad_cors.json",
            r#"{"processes":[],"boxes":[],"listen":[{"name":"cm","bind":"127.0.0.1:0","mode":"codemode","cors":{"allowedOrigins":["https://x.test"]}}]}"#,
        ),
    ];

    for (name, body) in bad_manifests {
        let p = tmp.write(name, body);
        let out = Command::new(TTS_BOX)
            .args(["codemode", p.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected status 2 for {name}, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        if name != "write_reaches_prelude.json"
            && name != "reserved_proc.json"
            && name != "reserved_exec.json"
        {
            assert!(
                load_manifest_spec(&p).is_err(),
                "expected manifest_spec::load_manifest_spec to reject {name}"
            );
        }
    }

    let valid_cm_only = tmp.write(
        "valid_cm_only.json",
        r#"{"processes":[],"boxes":[],"kv":[{"name":"s"}],"listen":[{"name":"cm","bind":"127.0.0.1:0","mode":"codemode"}],"codemode":{"kv":["s"],"prelude":"prelude.ts","fuel":50000,"cap":1048576}}"#,
    );
    let spec = load_manifest_spec(&valid_cm_only).unwrap();
    assert!(spec.codemode.is_some());
    assert_eq!(spec.listen.len(), 1);
}
