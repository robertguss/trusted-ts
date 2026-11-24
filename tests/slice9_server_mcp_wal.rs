#[path = "common/boxes.rs"]
mod boxes;
mod common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use boxes::{BOX, beside, installed, pack, runtime};

const _: &str = env!("CARGO_BIN_EXE_tts");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-slice9-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(dir: &Path, rel: &str, content: &str) -> PathBuf {
    let p = dir.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, content).unwrap();
    p
}

fn wait_listen_addr(file: &Path, listener_name: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(file)
            && text.ends_with('\n')
        {
            let needle = format!(r#""{listener_name}":""#);
            if let Some(start) = text.find(&needle) {
                let rest = &text[start + needle.len()..];
                if let Some(end) = rest.find('"') {
                    return rest[..end].to_string();
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "listener {listener_name} did not write address to {}",
        file.display()
    );
}

fn collect_child(mut child: Child) -> (Option<i32>, String, String) {
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_string(&mut out).unwrap();
    }
    if let Some(mut stderr) = child.stderr.take() {
        stderr.read_to_string(&mut err).unwrap();
    }
    let status = child.wait().unwrap();
    (status.code(), out, err)
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct KeepAliveConn {
    reader: BufReader<TcpStream>,
}

impl KeepAliveConn {
    fn connect(addr: &str) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        Self {
            reader: BufReader::new(stream),
        }
    }

    fn send_raw(&mut self, wire: &[u8], is_head: bool) -> HttpResp {
        self.reader.get_mut().write_all(wire).unwrap();
        self.reader.get_mut().flush().unwrap();
        let mut status_line = String::new();
        let n = self.reader.read_line(&mut status_line).unwrap();
        assert!(n > 0, "unexpected EOF reading status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = Vec::new();
        let mut content_len: usize = 0;
        loop {
            let mut line = String::new();
            self.reader.read_line(&mut line).unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            let (k, v) = trimmed.split_once(':').unwrap();
            let v = v.trim_matches([' ', '\t']);
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse().unwrap();
            }
            headers.push((k.to_string(), v.to_string()));
        }
        let no_body = is_head || (100..200).contains(&status) || status == 204 || status == 304;
        let mut body_bytes = vec![0u8; if no_body { 0 } else { content_len }];
        if !body_bytes.is_empty() {
            self.reader.read_exact(&mut body_bytes).unwrap();
        }
        HttpResp {
            status,
            headers,
            body: String::from_utf8(body_bytes).unwrap(),
        }
    }

    fn at_eof(&mut self) -> bool {
        let mut b = [0u8; 1];
        matches!(self.reader.read(&mut b), Ok(0))
    }
}

fn hmac_node(key: &str, raw_body: &str, encoding: &str) -> String {
    let out = Command::new("node")
        .args([
            "-e",
            "const c=require('node:crypto');process.stdout.write(c.createHmac('sha256',process.argv[1]).update(process.argv[2],'utf8').digest(process.argv[3]));",
            key,
            raw_body,
            encoding,
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn listen_auth_bearer_hmac_strip_header_and_manifest_secret_refusals() {
    let dir = TempDir::new("auth");
    let webhook_ts = write_file(
        &dir.0,
        "webhook.ts",
        r#"
type In = {
  from: "listen";
  listener: string;
  method: string;
  path: string;
  headers: [string, string][];
  body: { event: string; n: number } | null;
};

export const start = 0;

export function handle(state: number, msg: In) {
  const next = state + 1;
  return [
    next,
    {
      reply: {
        status: 200,
        json: { calls: next, headers: msg.headers, body: msg.body },
      },
    },
  ];
}
"#,
    );
    let listen_only_ts = write_file(
        &dir.0,
        "no_caller.ts",
        r#"
type In = { from: "box"; tag: number; ok: number };
export const start = 0;
export function handle(state: number, _msg: In) {
  return [state, { reply: state }];
}
"#,
    );

    // 1. Manifest refusals: missing/empty/control-char secret env var (never printing secret!), mode/key mismatches, and MCP without caller member.
    let canary = "SUPER_SECRET_CANARY_999";
    let bad_cases: &[(&str, Option<(&str, String)>)] = &[
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","to":"wh","auth":{"type":"bearer","env":"UNSET_VAR_S9"}}]"#,
            None,
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","to":"wh","auth":{"type":"bearer","env":"BAD_SEC_S9"}}]"#,
            Some(("BAD_SEC_S9", String::new())),
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","to":"wh","auth":{"type":"bearer","env":"BAD_SEC_S9"}}]"#,
            Some(("BAD_SEC_S9", format!("{canary}\tcontrol"))),
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","to":"wh","auth":{"type":"hmac-sha256","header":"X-Sig","env":"BAD_SEC_S9"}}]"#,
            Some(("BAD_SEC_S9", format!("{canary}\x7f"))),
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","mode":"grpc","to":"wh"}]"#,
            None,
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","mode":"http","to":"wh","path":"/x"}]"#,
            None,
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","mode":"http","to":"wh","allowedOrigins":["http://localhost"]}]"#,
            None,
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","mode":"mcp","to":"wh"}]"#,
            None,
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","mode":"mcp","parse":"json"}]"#,
            None,
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","mode":"mcp","path":"no-slash"}]"#,
            None,
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","mode":"mcp","path":"/mcp?bad=1"}]"#,
            None,
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","mode":"mcp","allowedOrigins":["https://ok.com/with-path"]}]"#,
            None,
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","to":"wh","auth":{"type":"bearer","env":"OK_S9","encoding":"hex"}}]"#,
            Some(("OK_S9", "valid".to_string())),
        ),
        (
            r#"[{"name":"w","bind":"127.0.0.1:0","to":"wh","auth":{"type":"hmac-sha256","header":"bad header","env":"OK_S9"}}]"#,
            Some(("OK_S9", "valid".to_string())),
        ),
    ];
    for (idx, (listen_json, env_pair)) in bad_cases.iter().enumerate() {
        let mf = write_file(
            &dir.0,
            &format!("bad_{idx}.json"),
            &format!(
                r#"{{"processes":[{{"name":"wh","program":{webhook_ts:?}}}],"listen":{listen_json},"boxes":[]}}"#
            ),
        );
        let mut cmd = Command::new(BOX);
        cmd.args(["serve", mf.to_str().unwrap()])
            .env_remove("UNSET_VAR_S9")
            .stdin(Stdio::null());
        if let Some((k, v)) = &env_pair {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(2), "case {idx} did not exit 2");
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(canary),
            "secret leaked in stderr: {stderr}"
        );
    }

    // `"mode": "mcp"` on `tts-box serve` when a process has no `{ from: "caller"; msg: <T> }` refuses with exit 2.
    let bad_mcp_mf = write_file(
        &dir.0,
        "bad_mcp_proc.json",
        &format!(
            r#"{{"processes":[{{"name":"nc","program":{listen_only_ts:?}}}],"listen":[{{"name":"m","bind":"127.0.0.1:0","mode":"mcp"}}],"boxes":[]}}"#
        ),
    );
    let bad_mcp_out = Command::new(BOX)
        .args(["serve", bad_mcp_mf.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(bad_mcp_out.status.code(), Some(2));
    assert!(bad_mcp_out.stdout.is_empty());

    // 2. Live `tts-box serve --db=...` testing bearer + HMAC-SHA256 (hex & base64), raw pretty-printed JSON signing,
    //    `401` before JSON parsing, `WWW-Authenticate: Bearer`, and `stripHeader: true` (default) vs `false`.
    let db_path = dir.0.join("auth.sqlite");
    let listen_file = dir.0.join("auth_listen.json");
    let bearer_secret = "bearer-secret-value-42";
    let hmac_secret = "hmac-webhook-secret-99";
    let auth_mf = write_file(
        &dir.0,
        "auth_ok.json",
        &format!(
            r#"{{"processes":[{{"name":"wh","program":{webhook_ts:?}}}],"listen":[{{"name":"bearer_in","bind":"127.0.0.1:0","to":"wh","parse":"json","auth":{{"type":"bearer","env":"S9_BEARER"}}}},{{"name":"hmac_hex","bind":"127.0.0.1:0","to":"wh","parse":"json","auth":{{"type":"hmac-sha256","header":"X-Hub-Signature-256","env":"S9_HMAC","prefix":"sha256=","encoding":"hex"}}}},{{"name":"hmac_b64","bind":"127.0.0.1:0","to":"wh","parse":"json","auth":{{"type":"hmac-sha256","header":"X-Sig-B64","env":"S9_HMAC","prefix":"v1,","encoding":"base64","stripHeader":false}}}}],"boxes":[],"limits":{{"deadline":3000,"waiting":16}}}}"#
        ),
    );

    let mut srv = Command::new(BOX);
    srv.args([
        "serve",
        &format!("--db={}", db_path.display()),
        auth_mf.to_str().unwrap(),
    ])
    .env("TTS_BOX_LISTEN_FILE", &listen_file)
    .env("S9_BEARER", bearer_secret)
    .env("S9_HMAC", hmac_secret)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        srv.env("XDG_RUNTIME_DIR", runtime());
    }
    let child = srv.spawn().unwrap();
    let bearer_addr = wait_listen_addr(&listen_file, "bearer_in");
    let hex_addr = wait_listen_addr(&listen_file, "hmac_hex");
    let b64_addr = wait_listen_addr(&listen_file, "hmac_b64");

    // Reject missing/wrong/duplicate Bearer even when body is malformed JSON (`401` BEFORE JSON parse!).
    for bad_hdr in [
        "",
        "Authorization: Basic abc\r\n",
        "Authorization: Bearer wrong\r\n",
        "Authorization: Bearer bearer-secret-value-42\r\nAuthorization: Bearer bearer-secret-value-42\r\n",
    ] {
        let mut c = KeepAliveConn::connect(&bearer_addr);
        let req = format!(
            "POST /hook HTTP/1.1\r\nHost: localhost\r\n{bad_hdr}Content-Length: 5\r\n\r\n{{bad!"
        );
        let r = c.send_raw(req.as_bytes(), false);
        assert_eq!(r.status, 401);
        assert_eq!(r.header("WWW-Authenticate"), Some("Bearer"));
        assert_eq!(r.header("Connection"), Some("close"));
        assert!(c.at_eof());
    }

    // Valid Bearer succeeds (`calls == 1` proves zero rejected requests reached `tts`!), and `authorization` is stripped!
    {
        let mut c = KeepAliveConn::connect(&bearer_addr);
        let body = r#"{"event":"deploy","n":1}"#;
        let req = format!(
            "POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_secret}\r\nX-Trace: t1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let r = c.send_raw(req.as_bytes(), false);
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(r.body.contains(r#""calls":1"#), "{}", r.body);
        assert!(!r.body.contains("authorization"), "{}", r.body);
        assert!(!r.body.contains(bearer_secret), "{}", r.body);
        assert!(r.body.contains(r#"["x-trace","t1"]"#), "{}", r.body);
    }

    // Pretty-printed JSON body signed with HMAC-SHA256 (uppercase hex over chunked wire, and base64 with `stripHeader: false`).
    let pretty = "{\n  \"event\": \"push\",\n  \"n\": 7\n}";
    let mac_hex_upper = hmac_node(hmac_secret, pretty, "hex").to_ascii_uppercase();
    let mac_compacted = hmac_node(hmac_secret, r#"{"event":"push","n":7}"#, "hex");
    let mac_b64 = hmac_node(hmac_secret, pretty, "base64");

    // Signing compacted instead of raw pretty body -> 401 (no `WWW-Authenticate` on non-Authorization HMAC).
    {
        let mut c = KeepAliveConn::connect(&hex_addr);
        let req = format!(
            "POST /wh HTTP/1.1\r\nHost: localhost\r\nX-Hub-Signature-256: sha256={mac_compacted}\r\nContent-Length: {}\r\n\r\n{pretty}",
            pretty.len()
        );
        let r = c.send_raw(req.as_bytes(), false);
        assert_eq!(r.status, 401);
        assert_eq!(r.header("WWW-Authenticate"), None);
    }

    // Valid chunked pretty JSON with uppercase hex HMAC -> 200 OK (`calls == 2`), `x-hub-signature-256` stripped!
    {
        let mut c = KeepAliveConn::connect(&hex_addr);
        let (p1, p2) = pretty.split_at(10);
        let req = format!(
            "POST /wh HTTP/1.1\r\nHost: localhost\r\nX-Hub-Signature-256: sha256={mac_hex_upper}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{p1}\r\n{:x}\r\n{p2}\r\n0\r\n\r\n",
            p1.len(),
            p2.len()
        );
        let r = c.send_raw(req.as_bytes(), false);
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(r.body.contains(r#""calls":2"#), "{}", r.body);
        assert!(!r.body.contains("x-hub-signature-256"), "{}", r.body);
    }

    // Valid base64 HMAC with `stripHeader: false` -> 200 OK (`calls == 3`), `x-sig-b64` retained in envelope!
    {
        let mut c = KeepAliveConn::connect(&b64_addr);
        let req = format!(
            "POST /wh HTTP/1.1\r\nHost: localhost\r\nX-Sig-B64: v1,{mac_b64}\r\nContent-Length: {}\r\n\r\n{pretty}",
            pretty.len()
        );
        let r = c.send_raw(req.as_bytes(), false);
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(r.body.contains(r#""calls":3"#), "{}", r.body);
        assert!(r.body.contains("x-sig-b64"), "{}", r.body);
    }

    // SAFETY: `child` is a live un-waited child process spawned in this test.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let (code, out, err) = collect_child(child);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.is_empty());

    // Verify stripped secrets never appear anywhere in SQLite WAL or main DB bytes!
    let mut raw_db = fs::read(&db_path).unwrap();
    if let Ok(w) = fs::read(beside(&db_path, "-wal")) {
        raw_db.extend_from_slice(&w);
    }
    let db_lossy = String::from_utf8_lossy(&raw_db);
    assert!(!db_lossy.contains(bearer_secret));
    assert!(!db_lossy.contains(&mac_hex_upper));
    assert!(db_lossy.contains(&mac_b64)); // stripHeader: false kept X-Sig-B64
}

#[test]
fn streamable_http_mcp_2025_03_26_keep_alive_sessions_origin_guard_and_wal() {
    let dir = TempDir::new("mcp-http");
    let mul_box = installed(&pack(
        "mulbox",
        r#","type":"module","exports":"./index.js""#,
        &[("index.js", "export const triple = (n) => n * 3;\n")],
    ));
    let stamp = fs::read_to_string(beside(&mul_box, ".stamp")).unwrap();

    let tool_ts = write_file(
        &dir.0,
        "calc_tool.ts",
        r#"type Cmd = { op: "triple"; n: number } | { op: "slow_add"; n: number } | { op: "total" };
type In = { from: "caller"; msg: Cmd } | { from: "box"; tag: number; ok: number } | { from: "box"; tag: number; error: string } | { from: "timer"; tag: number; error?: string };
type State = { total: number; pendingAdd: number };
export const start: State = { total: 0, pendingAdd: 0 };
function boxOk(m: { ok?: number; error?: string }): number | undefined { return m.ok; }
/** Durable Streamable HTTP MCP calculator tool. */
export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg.op === "total") return [state, { reply: { total: state.total } }];
    if (msg.msg.op === "slow_add") { state.pendingAdd = msg.msg.n; return [state, { timer: { afterMs: 180, tag: 1 } }]; }
    return [state, { ask: { box: "mul", fn: "triple", args: [msg.msg.n], tag: 2 } }];
  }
  if (msg.from === "timer") { state.total += state.pendingAdd; state.pendingAdd = 0; return [state, { reply: { total: state.total } }]; }
  const v = boxOk(msg);
  if (v !== undefined) { state.total += v; return [state, { reply: { added: v, total: state.total } }]; }
  return [state, { reply: { error: "box_failed" } }];
}
"#,
    );
    let db_path = dir.0.join("mcp_http.sqlite");
    let listen_file = dir.0.join("mcp_listen.json");
    let mcp_secret = "mcp-edge-key-777";
    let mf = write_file(
        &dir.0,
        "mcp_serve.json",
        &format!(
            r#"{{"processes":[{{"name":"calc","program":{tool_ts:?},"boxes":["mul"],"timer":true}}],"listen":[{{"name":"mcp_http","bind":"127.0.0.1:0","mode":"mcp","path":"/v1/mcp","allowedOrigins":["https://console.example.com:8443"],"auth":{{"type":"bearer","env":"S9_MCP_KEY","header":"X-Api-Key","prefix":"Key "}}}}],"boxes":[{{"name":"mul","folder":{mul_box:?},"lockfile":{:?},"grant":{{"read":[],"write":[],"env":[],"net":false}}}}],"limits":{{"deadline":3000,"waiting":16,"snapshotEvery":3}}}}"#,
            stamp.trim_end()
        ),
    );

    let mut srv = Command::new(BOX);
    srv.args([
        "serve",
        &format!("--db={}", db_path.display()),
        mf.to_str().unwrap(),
    ])
    .env("TTS_BOX_LISTEN_FILE", &listen_file)
    .env("S9_MCP_KEY", mcp_secret)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        srv.env("XDG_RUNTIME_DIR", runtime());
    }
    let child = srv.spawn().unwrap();
    let addr = wait_listen_addr(&listen_file, "mcp_http");

    // 1. Auth runs before path/method/Origin: unauthenticated GET /wrong or POST /v1/mcp -> 401!
    for path in ["/wrong", "/v1/mcp"] {
        let mut c = KeepAliveConn::connect(&addr);
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let r = c.send_raw(req.as_bytes(), false);
        assert_eq!(r.status, 401);
        assert_eq!(r.header("WWW-Authenticate"), None);
        assert_eq!(r.header("Connection"), Some("close"));
    }

    // 2. Origin DNS-rebinding guard: non-loopback non-allowlisted Origins -> 403 Forbidden (Connection: close).
    for bad_origin in [
        "https://evil.example.com",
        "http://localhost.evil.com",
        "http://127.0.0.1:0",
    ] {
        let mut c = KeepAliveConn::connect(&addr);
        let req = format!(
            "POST /v1/mcp HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: Key {mcp_secret}\r\nOrigin: {bad_origin}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let r = c.send_raw(req.as_bytes(), false);
        assert_eq!(r.status, 403, "expected 403 for {bad_origin}");
        assert_eq!(r.header("Connection"), Some("close"));
        assert!(c.at_eof());
    }

    // 3. Full Streamable HTTP MCP 2025-03-26 lifecycle over ONE persistent HTTP/1.1 keep-alive TCP socket!
    let mut ka = KeepAliveConn::connect(&addr);
    let mcp_req = |ka: &mut KeepAliveConn,
                   method: &str,
                   path: &str,
                   extra_hdrs: &str,
                   body: &str| {
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: Key {mcp_secret}\r\n{extra_hdrs}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        ka.send_raw(req.as_bytes(), false)
    };

    let r404 = mcp_req(&mut ka, "POST", "/mcp", "", "");
    assert_eq!(
        (r404.status, r404.header("Connection")),
        (404, Some("keep-alive"))
    );

    let r405 = mcp_req(
        &mut ka,
        "GET",
        "/v1/mcp",
        "Origin: http://127.0.0.1:3000\r\n",
        "",
    );
    assert_eq!(
        (r405.status, r405.header("Allow"), r405.header("Connection")),
        (405, Some("POST, DELETE"), Some("keep-alive"))
    );

    let r415 = mcp_req(
        &mut ka,
        "POST",
        "/v1/mcp",
        "Content-Type: text/plain\r\n",
        "hi",
    );
    assert_eq!(
        (r415.status, r415.header("Connection")),
        (415, Some("keep-alive"))
    );

    let r_parse = mcp_req(
        &mut ka,
        "POST",
        "/v1/mcp",
        "Content-Type: application/json; charset=utf-8\r\n",
        "{bad",
    );
    assert_eq!(r_parse.status, 200);
    assert!(r_parse.body.contains("-32700"), "{}", r_parse.body);

    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
    let r_init = mcp_req(
        &mut ka,
        "POST",
        "/v1/mcp",
        "Origin: https://console.example.com:8443\r\nContent-Type: application/json\r\n",
        init_body,
    );
    assert_eq!(r_init.status, 200, "{}", r_init.body);
    assert!(r_init.body.contains(r#""protocolVersion":"2025-03-26""#));
    let sid = r_init
        .header("Mcp-Session-Id")
        .expect("missing Mcp-Session-Id")
        .to_string();
    assert!(sid.len() == 32 && sid.bytes().all(|b| b.is_ascii_hexdigit()));
    let sid_json_hdrs = format!("Mcp-Session-Id: {sid}\r\nContent-Type: application/json\r\n");

    let r_notif = mcp_req(
        &mut ka,
        "POST",
        "/v1/mcp",
        &format!("Origin: http://[::1]:5173\r\n{sid_json_hdrs}"),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    );
    assert_eq!((r_notif.status, r_notif.body.as_str()), (202, ""));

    let ping_body = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
    let r_ping = mcp_req(&mut ka, "POST", "/v1/mcp", &sid_json_hdrs, ping_body);
    assert!(r_ping.status == 200 && r_ping.body.contains(r#""result":{}"#));

    let r_list = mcp_req(
        &mut ka,
        "POST",
        "/v1/mcp",
        &sid_json_hdrs,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
    );
    assert!(
        r_list.status == 200
            && r_list
                .body
                .contains("Durable Streamable HTTP MCP calculator tool.")
            && r_list.body.contains(r#""type":"object","anyOf":["#)
    );

    let r_call = mcp_req(
        &mut ka,
        "POST",
        "/v1/mcp",
        &sid_json_hdrs,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"calc","arguments":{"op":"triple","n":7}}}"#,
    );
    assert!(
        r_call.status == 200
            && r_call.body.contains(r#""isError":false"#)
            && r_call.body.contains(r#"\"total\":21"#)
    );

    assert_eq!(
        mcp_req(
            &mut ka,
            "POST",
            "/v1/mcp",
            "Mcp-Session-Id: unknown-session\r\nContent-Type: application/json\r\n",
            ping_body
        )
        .status,
        404
    );
    assert_eq!(mcp_req(&mut ka, "DELETE", "/v1/mcp", "", "").status, 404);
    assert_eq!(
        mcp_req(
            &mut ka,
            "DELETE",
            "/v1/mcp",
            &format!("Mcp-Session-Id: {sid}\r\n"),
            ""
        )
        .status,
        204
    );

    let r_post_del = mcp_req(
        &mut ka,
        "POST",
        "/v1/mcp",
        &format!("Connection: close\r\n{sid_json_hdrs}"),
        ping_body,
    );
    assert_eq!(
        (r_post_del.status, r_post_del.header("Connection")),
        (404, Some("close"))
    );
    assert!(ka.at_eof());

    // 4. Verify 100-request keep-alive ceiling on a single TCP connection (`1..=99` keep-alive, `100` closes cleanly!).
    let mut c100 = KeepAliveConn::connect(&addr);
    for req_num in 1..=100 {
        let r = c100.send_raw(
            format!(
                "POST /v1/mcp HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: Key {mcp_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
                ping_body.len()
            )
            .as_bytes(),
            false,
        );
        assert_eq!(r.status, 200);
        if req_num < 100 {
            assert_eq!(r.header("Connection"), Some("keep-alive"));
        } else {
            assert_eq!(r.header("Connection"), Some("close"));
            assert!(c100.at_eof());
        }
    }

    // 5. Graceful SIGTERM drain while an MCP `tools/call` (`slow_add`: 180ms timer, `+9`) is in flight!
    let mut drain_conn = KeepAliveConn::connect(&addr);
    let slow_body = r#"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"calc","arguments":{"op":"slow_add","n":9}}}"#;
    let slow_wire = format!(
        "POST /v1/mcp HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: Key {mcp_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{slow_body}",
        slow_body.len()
    );
    drain_conn
        .reader
        .get_mut()
        .write_all(slow_wire.as_bytes())
        .unwrap();
    thread::sleep(Duration::from_millis(40));
    // SAFETY: `child` is a live un-waited child process spawned in this test.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    // Read completed response after SIGTERM drain (`21 + 9 = 30`)!
    let r_drained = drain_conn.send_raw(b"", false);
    assert_eq!(r_drained.status, 200);
    assert!(
        r_drained.body.contains(r#"\"total\":30"#),
        "{}",
        r_drained.body
    );

    let (code, out, err) = collect_child(child);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.is_empty());

    // Confirm durable WAL replay sees `total: 30`!
    let rep = Command::new(BOX)
        .args(["replay", mf.to_str().unwrap(), db_path.to_str().unwrap()])
        .env("S9_MCP_KEY", mcp_secret)
        .output()
        .unwrap();
    assert_eq!(rep.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&rep.stdout).contains(r#""total":30"#));
}

fn parse_u64_field(json_line: &str, key: &str) -> u64 {
    let needle = format!(r#""{key}":"#);
    let start = json_line
        .find(&needle)
        .unwrap_or_else(|| panic!("missing {key} in {json_line}"))
        + needle.len();
    let rest = &json_line[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().unwrap()
}

#[test]
fn wal_status_and_wal_compact_preserve_replay_recovery_maps_and_pending_workflows() {
    let dir = TempDir::new("wal-compact");
    let hold_dir = dir.0.join("hold_data");
    fs::create_dir_all(&hold_dir).unwrap();
    let hold_flag = hold_dir.join("hold.flag");
    let entered_flag = hold_dir.join("entered.flag");
    let done_log = hold_dir.join("done.log");

    let hold_box = installed(&pack(
        "holdbox",
        r#","type":"module","exports":"./index.js""#,
        &[(
            "index.js",
            &format!(
                r#"import {{ appendFileSync, existsSync }} from "node:fs";
export const work = async (tag) => {{
  if (existsSync({hold_flag:?})) {{
    appendFileSync({entered_flag:?}, tag + "\n");
    await new Promise((r) => setTimeout(r, 30000));
  }}
  appendFileSync({done_log:?}, tag + "\n");
  return `done:${{tag}}`;
}};
"#
            ),
        )],
    ));
    let stamp = fs::read_to_string(beside(&hold_box, ".stamp")).unwrap();

    let counter_ts = write_file(
        &dir.0,
        "counter.ts",
        r#"type Cmd = { op: "add"; n: number } | { op: "peer_inc"; key: string } | { op: "read" };
type In = { from: "caller"; msg: Cmd } | { from: "peer"; tag: number; ok: number } | { from: "peer"; tag: number; error: string };
type State = { sum: number; peerLast: number };
export const start: State = { sum: 0, peerLast: 0 };
function peerOk(m: { ok?: number; error?: string }): number { return m.ok ?? -1; }
export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg.op === "read") return [state, { reply: state }];
    if (msg.msg.op === "peer_inc") return [state, { peer: { to: `poolw:${msg.msg.key}`, msg: 5, tag: 1 } }];
    state.sum += msg.msg.n;
    return [state, { reply: state.sum }];
  }
  state.peerLast = peerOk(msg);
  return [state, { reply: state.peerLast }];
}
"#,
    );
    let pool_ts = write_file(
        &dir.0,
        "poolw.ts",
        r#"type In = { from: "peer"; peer: string; msg: number };
export const start = { hits: 0 };
export function handle(state: { hits: number }, msg: In) {
  state.hits += msg.msg;
  return [state, { reply: state.hits }];
}
"#,
    );
    let mapper_ts = write_file(
        &dir.0,
        "mapper.ts",
        r#"type Cmd = { op: "put"; k: string; v: number } | { op: "sum3" };
type In = { from: "caller"; msg: Cmd };
type State = { kv: Map<string, number> };
export const start: State = { kv: new Map<string, number>() };
export function handle(state: State, msg: In) {
  if (msg.msg.op === "put") {
    state.kv.set(msg.msg.k, msg.msg.v);
    return [state, { reply: state.kv.get(msg.msg.k) ?? 0 }];
  }
  return [state, { reply: (state.kv.get("a") ?? 0) + (state.kv.get("b") ?? 0) + (state.kv.get("c") ?? 0) }];
}
"#,
    );
    let inflight_ts = write_file(
        &dir.0,
        "inflight.ts",
        r#"type In = { from: "caller"; msg: string } | { from: "box"; tag: string; ok: string } | { from: "box"; tag: string; error: string };
type State = { finished: string[] };
export const start: State = { finished: [] };
function boxVal(m: { ok?: string; error?: string }): string { return m.ok ?? "err"; }
export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg === "status") return [state, { reply: state.finished }];
    return [state, { ask: { box: "hb", fn: "work", args: [msg.msg], tag: msg.msg } }];
  }
  state.finished.push(boxVal(msg));
  return [state, { reply: state.finished }];
}
"#,
    );
    let db_path = dir.0.join("wal_test.sqlite");
    let mf = write_file(
        &dir.0,
        "manifest.json",
        &format!(
            r#"{{"processes":[{{"name":"counter","program":{counter_ts:?},"peers":["poolw:*"]}},{{"name":"mapper","program":{mapper_ts:?}}},{{"name":"inflight","program":{inflight_ts:?},"boxes":["hb"]}}],"pools":[{{"name":"poolw","program":{pool_ts:?}}}],"boxes":[{{"name":"hb","folder":{hold_box:?},"lockfile":{:?},"grant":{{"read":[{hold_dir:?}],"write":[{hold_dir:?}],"env":[],"net":false}}}}],"limits":{{"deadline":5000,"waiting":16,"snapshotEvery":2}}}}"#,
            stamp.trim_end()
        ),
    );

    // 1. CLI refusals for `wal status` & `wal compact` (exit 2, empty stdout).
    let bogus_db = write_file(&dir.0, "not_wal.txt", "not a sqlite file");
    for bad_args in [
        vec!["wal"],
        vec!["wal", "bogus"],
        vec!["wal", "status"],
        vec!["wal", "status", "--extra", db_path.to_str().unwrap()],
        vec!["wal", "status", db_path.to_str().unwrap()], // missing file
        vec!["wal", "status", dir.0.to_str().unwrap()],   // directory
        vec!["wal", "status", bogus_db.to_str().unwrap()], // corrupt/non-WAL
        vec![
            "wal",
            "compact",
            mf.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ], // missing DB
        vec![
            "wal",
            "compact",
            "--keep-snapshots=0",
            mf.to_str().unwrap(),
            bogus_db.to_str().unwrap(),
        ],
    ] {
        let out = Command::new(BOX).args(&bad_args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}"
        );
        assert!(out.stdout.is_empty());
    }

    // 2. Populate multi-actor history + 1 uncommitted pending workflow via SIGKILL!
    fs::write(&hold_flag, "1").unwrap();
    let mut cmd1 = Command::new(BOX);
    cmd1.args([
        "host",
        &format!("--db={}", db_path.display()),
        mf.to_str().unwrap(),
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd1.env("XDG_RUNTIME_DIR", runtime());
    }
    let mut host1 = cmd1.spawn().unwrap();
    {
        let mut stdin = host1.stdin.take().unwrap();
        let mut stdout = BufReader::new(host1.stdout.take().unwrap());
        let mut send_sync = |id: u64, to: &str, msg_json: &str| -> String {
            writeln!(
                stdin,
                r#"{{"id":{id},"op":"send","to":"{to}","msg":{msg_json}}}"#
            )
            .unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            line
        };
        // 6 `add` turns + 1 `peer_inc` workflow (2 turns on `counter` + 1 on `poolw:alpha`) -> multiple snapshots on `counter` + un-snapshotted tail!
        for i in 1..=7 {
            let r = send_sync(i, "counter", &format!(r#"{{"op":"add","n":{i}}}"#));
            assert!(r.contains(r#""reply":"#), "{r}");
        }
        let rp = send_sync(8, "counter", r#"{"op":"peer_inc","key":"alpha"}"#);
        assert!(rp.contains(r#""reply":5"#), "{rp}");

        // 3 `Map`-state turns on `mapper` (`snapshot` returns `bad_reply`, so zero snapshots!).
        for (id, k, v) in [(9, "a", 10), (10, "b", 20), (11, "c", 30)] {
            let rm = send_sync(
                id,
                "mapper",
                &format!(r#"{{"op":"put","k":"{k}","v":{v}}}"#),
            );
            assert!(rm.contains(&format!(r#""reply":{v}"#)), "{rm}");
        }

        // Start `inflight` workflow `"job1"` and SIGKILL while box ask is open (`pendingWorkflows == 1`)!
        stdin
            .write_all(br#"{"id":12,"op":"send","to":"inflight","msg":"job1"}"#)
            .unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !entered_flag.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(entered_flag.exists());
        // SAFETY: `host1` is a live un-waited child process spawned in this test.
        unsafe { libc::kill(host1.id() as i32, libc::SIGKILL) };
        let _ = host1.wait();
    }

    let box_stdout = |args: &[&str]| -> String {
        let out = Command::new(BOX).args(args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let db_s = db_path.to_str().unwrap();
    let mf_s = mf.to_str().unwrap();

    // 3. `tts-box wal status <db>` and `replay` before compaction:
    let st1 = box_stdout(&["wal", "status", db_s]);
    assert_eq!(parse_u64_field(&st1, "pendingWorkflows"), 1, "{st1}");
    assert!(
        parse_u64_field(&st1, "turns") >= 14
            && parse_u64_field(&st1, "snapshots") >= 3
            && parse_u64_field(&st1, "bytes") > 0,
        "{st1}"
    );

    let counter_before = box_stdout(&["replay", mf_s, db_s, "--process=counter"]);
    let pool_before = box_stdout(&["replay", mf_s, db_s, "--process=poolw:alpha"]);

    // 4. Compact with `--keep-snapshots=2`, then default `--keep-snapshots=1`!
    let c2 = box_stdout(&["wal", "compact", "--keep-snapshots=2", mf_s, db_s]);
    assert!(
        parse_u64_field(&c2, "compactedTurns") >= 8
            && parse_u64_field(&c2, "compactedSnapshots") >= 2,
        "{c2}"
    );
    assert_eq!(parse_u64_field(&c2, "retainedTurns"), 4, "{c2}");

    let c1 = box_stdout(&["wal", "compact", mf_s, db_s]);
    assert_eq!(
        (
            parse_u64_field(&c1, "compactedSnapshots"),
            parse_u64_field(&c1, "retainedSnapshots")
        ),
        (1, 2),
        "{c1}"
    );

    // Byte-for-byte identical `tts-box replay` before vs after compaction!
    assert_eq!(
        box_stdout(&["replay", mf_s, db_s, "--process=counter"]),
        counter_before
    );
    assert_eq!(
        box_stdout(&["replay", mf_s, db_s, "--process=poolw:alpha"]),
        pool_before
    );

    // 5. Release hold and recover `tts-box host --db=...` from compacted DB!
    fs::remove_file(&hold_flag).unwrap();
    let mut cmd2 = Command::new(BOX);
    cmd2.args(["host", &format!("--db={}", db_path.display()), mf_s])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd2.env("XDG_RUNTIME_DIR", runtime());
    }
    let mut host2 = cmd2.spawn().unwrap();
    {
        let mut stdin = host2.stdin.take().unwrap();
        let mut stdout = BufReader::new(host2.stdout.take().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            stdin
                .write_all(b"{\"id\":1,\"op\":\"send\",\"to\":\"inflight\",\"msg\":\"status\"}\n")
                .unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            if line.contains("done:job1") {
                break;
            }
            assert!(Instant::now() < deadline, "inflight did not finish: {line}");
            thread::sleep(Duration::from_millis(20));
        }

        stdin
            .write_all(b"{\"id\":2,\"op\":\"send\",\"to\":\"mapper\",\"msg\":{\"op\":\"sum3\"}}\n")
            .unwrap();
        stdin
            .write_all(b"{\"id\":3,\"op\":\"send\",\"to\":\"counter\",\"msg\":{\"op\":\"read\"}}\n")
            .unwrap();
        stdin.flush().unwrap();
        let (mut m_line, mut c_line) = (String::new(), String::new());
        stdout.read_line(&mut m_line).unwrap();
        stdout.read_line(&mut c_line).unwrap();
        assert!(m_line.contains(r#""reply":60"#), "{m_line}");
        assert!(
            c_line.contains(r#""sum":28"#) && c_line.contains(r#""peerLast":5"#),
            "{c_line}"
        );
    }
    assert!(host2.wait().unwrap().success());

    // 6. Final compaction when `pendingWorkflows == 0`: prunes `inflight` turns too, keeps `mapper`'s 4 Map turns, truncates `-wal`!
    let cf = box_stdout(&["wal", "compact", mf_s, db_s]);
    assert_eq!(parse_u64_field(&cf, "retainedTurns"), 4, "{cf}");
    assert_eq!(
        fs::metadata(beside(&db_path, "-wal")).map_or(0, |m| m.len()),
        0
    );

    let st2 = box_stdout(&["wal", "status", db_s]);
    assert_eq!(
        (
            parse_u64_field(&st2, "pendingWorkflows"),
            parse_u64_field(&st2, "turns")
        ),
        (0, 4),
        "{st2}"
    );
}
