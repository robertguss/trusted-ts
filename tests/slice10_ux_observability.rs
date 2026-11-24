//! Integration tests for `v0.10.0` (Slice 10) operational polish (`tts`/`tts-box` `--help`, `tts-box init`, and `listen[].mode: "admin"` `/healthz` + `/metrics`).

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s10-ux-obs-{tag}-{}-{id}", std::process::id()));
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

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("active child").id()
    }

    fn finish(mut self) -> (Option<i32>, Vec<u8>, String) {
        let mut child = self.0.take().expect("active child");
        let mut out = Vec::new();
        let mut err = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            stdout.read_to_end(&mut out).expect("read stdout");
        }
        if let Some(mut stderr) = child.stderr.take() {
            stderr.read_to_string(&mut err).expect("read stderr");
        }
        let status = child.wait().expect("wait child");
        (status.code(), out, err)
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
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
        let stream = TcpStream::connect(addr).expect("connect listener");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        Self {
            reader: BufReader::new(stream),
        }
    }

    fn send_raw(&mut self, wire: &[u8]) -> HttpResp {
        self.reader.get_mut().write_all(wire).expect("write req");
        self.reader.get_mut().flush().expect("flush req");
        let mut status_line = String::new();
        let n = self
            .reader
            .read_line(&mut status_line)
            .expect("read status");
        assert!(n > 0, "unexpected EOF reading HTTP status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("numeric status");
        let mut headers = Vec::new();
        let mut content_len: usize = 0;
        loop {
            let mut line = String::new();
            self.reader.read_line(&mut line).expect("read header");
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            let (k, v) = trimmed.split_once(':').expect("header colon");
            let v = v.trim_matches([' ', '\t']);
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse().expect("content-length");
            }
            headers.push((k.to_string(), v.to_string()));
        }
        let no_body = (100..200).contains(&status) || status == 204 || status == 304;
        let mut body_bytes = vec![0u8; if no_body { 0 } else { content_len }];
        if !body_bytes.is_empty() {
            self.reader.read_exact(&mut body_bytes).expect("read body");
        }
        HttpResp {
            status,
            headers,
            body: String::from_utf8(body_bytes).expect("utf8 body"),
        }
    }
}

fn run_bin(bin: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(bin).args(args).output().expect("spawn binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_help_version_and_invalid_usage_work_cleanly() {
    let _tmp = TempDir::new("cli-help");
    for flag in ["--help", "-h"] {
        let (code, stdout, stderr) = run_bin(TTS, &[flag]);
        assert_eq!(code, Some(0), "tts {flag} failed: {stderr}");
        assert!(stderr.is_empty(), "tts {flag} wrote stderr: {stderr}");
        for sub in ["run", "check", "sim", "prove", "--help", "--version"] {
            assert!(stdout.contains(sub), "tts {flag} missing {sub}: {stdout}");
        }

        let (bcode, bstdout, bstderr) = run_bin(TTS_BOX, &[flag]);
        assert_eq!(bcode, Some(0), "tts-box {flag} failed: {bstderr}");
        assert!(bstderr.is_empty(), "tts-box {flag} wrote stderr: {bstderr}");
        for sub in ["init", "serve", "audit", "mcp", "wal", "host", "--version"] {
            assert!(
                bstdout.contains(sub),
                "tts-box {flag} missing {sub}: {bstdout}"
            );
        }
    }

    for bin in [TTS, TTS_BOX] {
        let (code, stdout, stderr) = run_bin(bin, &["--version"]);
        assert_eq!(code, Some(0));
        assert!(stderr.is_empty());
        assert_eq!(stdout.len(), 41, "unexpected --version output: {stdout:?}");
        assert!(stdout.trim_end().bytes().all(|b| b.is_ascii_hexdigit()));
    }

    for bad_args in [&[][..], &["unknown-sub"][..], &["--help", "extra"][..]] {
        let (code, stdout, stderr) = run_bin(TTS, bad_args);
        assert_eq!(code, Some(2), "tts {bad_args:?} expected exit 2");
        assert!(stdout.is_empty());
        assert!(!stderr.is_empty());

        let (bcode, bstdout, bstderr) = run_bin(TTS_BOX, bad_args);
        assert_eq!(bcode, Some(2), "tts-box {bad_args:?} expected exit 2");
        assert!(bstdout.is_empty());
        assert!(!bstderr.is_empty());
    }
}

#[test]
fn tts_box_init_templates_check_sim_prove_and_refusals() {
    let dir = TempDir::new("init");
    let root = &dir.0;

    // Relative-path invocation inside cwd (exercises empty `Path::parent()` -> `.` resolution).
    let cwd_sub = root.join("workspace");
    fs::create_dir_all(&cwd_sub).expect("create workspace");
    let rel_out = Command::new(TTS_BOX)
        .current_dir(&cwd_sub)
        .args(["init", "rel-basic"])
        .output()
        .expect("spawn init rel");
    assert_eq!(
        rel_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rel_out.stderr)
    );
    assert!(cwd_sub.join("rel-basic/actor.ts").is_file());
    assert!(cwd_sub.join("rel-basic/actor.test.ts").is_file());

    // Negative controls: missing dir, existing dir, existing file, broken symlink, missing parent,
    // invalid template, duplicate --template, unknown flag, and extra positional argument.
    let existing_dir = root.join("existing-dir");
    fs::create_dir_all(&existing_dir).expect("mkdir");
    let existing_file = root.join("existing-file");
    fs::write(&existing_file, "x").expect("write file");
    let broken_link = root.join("broken-link");
    std::os::unix::fs::symlink(root.join("nonexistent-target"), &broken_link).expect("symlink");
    let missing_parent = root.join("no-such-parent").join("child");
    let fresh = root.join("never-created");

    let bad_cases: Vec<Vec<String>> = vec![
        vec!["init".into()],
        vec!["init".into(), "".into()],
        vec!["init".into(), existing_dir.display().to_string()],
        vec!["init".into(), existing_file.display().to_string()],
        vec!["init".into(), broken_link.display().to_string()],
        vec!["init".into(), missing_parent.display().to_string()],
        vec![
            "init".into(),
            fresh.display().to_string(),
            "--template=bogus".into(),
        ],
        vec![
            "init".into(),
            fresh.display().to_string(),
            "--template=basic".into(),
            "--template=mcp".into(),
        ],
        vec![
            "init".into(),
            fresh.display().to_string(),
            "--unknown-flag".into(),
        ],
        vec![
            "init".into(),
            fresh.display().to_string(),
            "extra-arg".into(),
        ],
    ];
    for case in &bad_cases {
        let refs: Vec<&str> = case.iter().map(String::as_str).collect();
        let (code, stdout, stderr) = run_bin(TTS_BOX, &refs);
        assert_eq!(code, Some(2), "expected exit 2 for {refs:?}, got {code:?}");
        assert!(stdout.is_empty(), "expected empty stdout for {refs:?}");
        assert!(
            stderr.starts_with("tts-box:"),
            "expected tts-box: prefix for {refs:?}, got {stderr:?}"
        );
        assert!(
            !fresh.exists(),
            "refused init must not create {}",
            fresh.display()
        );
    }

    // Positive controls: basic, webhook, and mcp templates pass check + test + sim + prove out of the box.
    for (tpl, extra_flag) in [
        ("basic", Some("--template=basic")),
        ("webhook", Some("--template=webhook")),
        ("mcp", Some("--template=mcp")),
    ] {
        let proj = root.join(format!("proj-{tpl}"));
        let proj_str = proj.display().to_string();
        let mut init_args = vec!["init", proj_str.as_str()];
        if let Some(f) = extra_flag {
            init_args.push(f);
        }
        let (code, stdout, stderr) = run_bin(TTS_BOX, &init_args);
        assert_eq!(code, Some(0), "init {tpl} failed: {stderr}");
        assert!(stderr.is_empty());
        assert!(
            stdout.contains("actor.ts")
                && stdout.contains("actor.test.ts")
                && stdout.contains("manifest.json")
                && stdout.contains("tts test")
        );

        let actor_path = proj.join("actor.ts");
        let actor_test_path = proj.join("actor.test.ts");
        let manifest_path = proj.join("manifest.json");
        let readme_path = proj.join("README.md");
        assert!(
            actor_path.is_file()
                && actor_test_path.is_file()
                && manifest_path.is_file()
                && readme_path.is_file()
        );

        let readme_raw = fs::read_to_string(&readme_path).expect("read README");
        assert!(readme_raw.contains("actor.test.ts") && readme_raw.contains("tts test"));

        let manifest_raw = fs::read_to_string(&manifest_path).expect("read manifest");
        if tpl == "webhook" || tpl == "mcp" {
            assert!(
                manifest_raw.contains(r#""mode": "admin""#),
                "{tpl} manifest should include admin listener: {manifest_raw}"
            );
        }

        let (chk_code, chk_out, chk_err) = run_bin(
            TTS,
            &[
                "check",
                actor_path.to_str().expect("utf8"),
                actor_test_path.to_str().expect("utf8"),
            ],
        );
        assert_eq!(chk_code, Some(0), "tts check ({tpl}): {chk_out}\n{chk_err}");

        let (tst_code, tst_out, tst_err) =
            run_bin(TTS, &["test", actor_test_path.to_str().expect("utf8")]);
        assert_eq!(tst_code, Some(0), "tts test ({tpl}): {tst_out}\n{tst_err}");

        let (sim_code, sim_out, sim_err) = run_bin(
            TTS,
            &[
                "sim",
                "--seeds=1..20",
                manifest_path.to_str().expect("utf8"),
            ],
        );
        assert_eq!(sim_code, Some(0), "tts sim ({tpl}): {sim_out}\n{sim_err}");

        let (prv_code, prv_out, prv_err) =
            run_bin(TTS, &["prove", manifest_path.to_str().expect("utf8")]);
        assert_eq!(prv_code, Some(0), "tts prove ({tpl}): {prv_out}\n{prv_err}");
        assert!(prv_out.contains("VERIFIED"), "{prv_out}");
    }
}

fn hmac_sha256_hex(secret: &str, body: &str) -> String {
    let out = Command::new("node")
        .args([
            "-e",
            r#"const { createHmac } = require("node:crypto"); process.stdout.write(createHmac("sha256", process.argv[1]).update(process.argv[2]).digest("hex"));"#,
            secret,
            body,
        ])
        .output()
        .expect("run node hmac");
    assert!(out.status.success());
    String::from_utf8(out.stdout).expect("hex utf8")
}

fn parse_listen_addr(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let rest = raw.split_once(&needle)?.1;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

#[test]
fn admin_observability_healthz_metrics_keep_alive_and_manifest_refusals() {
    let dir = TempDir::new("admin-obs");
    let root = &dir.0;

    let actor_path = root.join("gateway.ts");
    fs::write(
        &actor_path,
        r#"interface State { events: number; lastTag: string }
type CallerMsg = { readonly op: "record"; readonly tagName: string } | { readonly op: "status" };
interface HookBody { readonly tagName: string }
type In =
  | { readonly from: "caller"; readonly msg: CallerMsg }
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: HookBody | null;
    };
export const start: State = { events: 0, lastTag: "none" };
export function invariant(state: State): boolean {
  return Number.isInteger(state.events) && state.events >= 0;
}
export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg.op === "record") {
      const next: State = { events: state.events + 1, lastTag: msg.msg.tagName };
      return [next, { reply: { ok: true, events: next.events, lastTag: next.lastTag } }];
    }
    return [state, { reply: { ok: true, events: state.events, lastTag: state.lastTag } }];
  }
  const tagName = msg.body !== null ? msg.body.tagName : "empty";
  const next: State = { events: state.events + 1, lastTag: tagName };
  return [next, { reply: { status: 200, json: { ok: true, events: next.events, lastTag: next.lastTag } } }];
}
"#,
    )
    .expect("write gateway.ts");

    // 1. Manifest refusals when mode:"admin" includes forbidden fields or invalid mode.
    for (idx, bad_listen) in [
        r#"{"name":"admin","bind":"127.0.0.1:0","mode":"admin","to":"gateway"}"#,
        r#"{"name":"admin","bind":"127.0.0.1:0","mode":"admin","parse":"json"}"#,
        r#"{"name":"admin","bind":"127.0.0.1:0","mode":"admin","path":"/admin"}"#,
        r#"{"name":"admin","bind":"127.0.0.1:0","mode":"admin","allowedOrigins":["http://localhost:3000"]}"#,
        r#"{"name":"admin","bind":"127.0.0.1:0","mode":"bogus"}"#,
    ]
    .into_iter()
    .enumerate()
    {
        let bad_manifest = root.join(format!("bad-{idx}.json"));
        fs::write(
            &bad_manifest,
            format!(
                r#"{{"processes":[{{"name":"gateway","program":"gateway.ts"}}],"listen":[{bad_listen}],"boxes":[]}}"#
            ),
        )
        .expect("write bad manifest");
        let (bcode, bout, berr) = run_bin(TTS_BOX, &["serve", bad_manifest.to_str().expect("utf8")]);
        assert_eq!(bcode, Some(2), "expected exit 2 for {bad_listen}: {berr}");
        assert!(bout.is_empty());
        assert!(berr.starts_with("tts-box:"), "{berr}");

        let (scode, _, serr) = run_bin(
            TTS,
            &["sim", "--seeds=1..2", bad_manifest.to_str().expect("utf8")],
        );
        assert_eq!(scode, Some(2), "tts sim should refuse {bad_listen}: {serr}");
    }

    // 2. Live tts-box serve with HMAC http + Bearer mcp + Bearer admin + SQLite WAL snapshots.
    let manifest_path = root.join("manifest.json");
    fs::write(
        &manifest_path,
        r#"{
  "processes": [{ "name": "gateway", "program": "gateway.ts", "description": "Gateway actor" }],
  "listen": [
    {
      "name": "hook",
      "bind": "127.0.0.1:0",
      "mode": "http",
      "to": "gateway",
      "parse": "json",
      "auth": {
        "type": "hmac-sha256",
        "header": "X-Hub-Signature-256",
        "env": "HOOK_SECRET",
        "prefix": "sha256=",
        "encoding": "hex",
        "stripHeader": true
      }
    },
    {
      "name": "mcp",
      "bind": "127.0.0.1:0",
      "mode": "mcp",
      "path": "/mcp",
      "auth": { "type": "bearer", "env": "MCP_SECRET", "stripHeader": true }
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin",
      "auth": { "type": "bearer", "env": "ADMIN_SECRET", "stripHeader": true }
    }
  ],
  "boxes": [],
  "limits": { "deadline": 5000, "waiting": 32, "snapshotEvery": 2 }
}"#,
    )
    .expect("write manifest");

    let db_path = root.join("state.db");
    let listen_file = root.join("listen.json");
    let hook_secret = "s10-hook-secret";
    let mcp_secret = "s10-mcp-secret";
    let admin_secret = "s10-admin-secret";

    let child = Command::new(TTS_BOX)
        .current_dir(root)
        .arg("serve")
        .arg(format!("--db={}", db_path.display()))
        .arg(&manifest_path)
        .env("HOOK_SECRET", hook_secret)
        .env("MCP_SECRET", mcp_secret)
        .env("ADMIN_SECRET", admin_secret)
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts-box serve");
    let guard = ChildGuard::new(child);

    let deadline = Instant::now() + Duration::from_secs(5);
    let (hook_addr, mcp_addr, admin_addr) = loop {
        if let Ok(raw) = fs::read_to_string(&listen_file)
            && let (Some(h), Some(m), Some(a)) = (
                parse_listen_addr(&raw, "hook"),
                parse_listen_addr(&raw, "mcp"),
                parse_listen_addr(&raw, "admin"),
            )
        {
            break (h, m, a);
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for listen.json"
        );
        thread::sleep(Duration::from_millis(20));
    };

    // Unauthenticated & bad-token requests on admin return 401 with WWW-Authenticate: Bearer.
    for path in ["/healthz", "/metrics"] {
        let mut c = KeepAliveConn::connect(&admin_addr);
        let resp = c.send_raw(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        assert_eq!(resp.status, 401);
        assert_eq!(resp.header("www-authenticate"), Some("Bearer"));
    }
    {
        let mut c = KeepAliveConn::connect(&admin_addr);
        let resp = c.send_raw(
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(resp.status, 401);
    }

    // Bad HMAC webhook (401) + two valid HMAC webhooks (200, triggering snapshotEvery=2).
    {
        let mut c = KeepAliveConn::connect(&hook_addr);
        let r_bad = c.send_raw(
            b"POST /hook HTTP/1.1\r\nHost: localhost\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"tagName\":\"x\"}",
        );
        assert_eq!(r_bad.status, 401);
    }
    for tag in ["hook-1", "hook-2"] {
        let body = format!(r#"{{"tagName":"{tag}"}}"#);
        let sig = hmac_sha256_hex(hook_secret, &body);
        let mut c = KeepAliveConn::connect(&hook_addr);
        let req = format!(
            "POST /hook HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Hub-Signature-256: sha256={sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let resp = c.send_raw(req.as_bytes());
        assert_eq!(resp.status, 200, "{}", resp.body);
    }

    // MCP initialize + tools/call over Streamable HTTP.
    let mut mcp_conn = KeepAliveConn::connect(&mcp_addr);
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
    let init_resp = mcp_conn.send_raw(
        format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {mcp_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(init_resp.status, 200);
    let sid = init_resp
        .header("mcp-session-id")
        .expect("mcp-session-id")
        .to_string();
    let call_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gateway","arguments":{"op":"record","tagName":"mcp-3"}}}"#;
    let call_resp = mcp_conn.send_raw(
        format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {mcp_secret}\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{call_body}",
            call_body.len()
        )
        .as_bytes(),
    );
    assert_eq!(call_resp.status, 200, "{}", call_resp.body);
    assert!(
        call_resp.body.contains(r#"\"events\":3"#),
        "{}",
        call_resp.body
    );

    // Persistent keep-alive session on admin: GET /healthz?q=1 -> POST /healthz (405) -> GET /unknown (404) -> GET /metrics.
    let mut admin_conn = KeepAliveConn::connect(&admin_addr);
    let h_resp = admin_conn.send_raw(
        format!(
            "GET /healthz?probe=1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_secret}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(h_resp.status, 200);
    assert_eq!(h_resp.header("content-type"), Some("application/json"));
    assert_eq!(h_resp.header("connection"), Some("keep-alive"));
    for fragment in [
        r#""ok":true"#,
        r#""liveActors":1"#,
        r#""endedActors":0"#,
        r#""boxes":0"#,
        r#""pendingWorkflows":0"#,
        r#""walTurns":3"#,
        r#""uptimeSeconds":"#,
    ] {
        assert!(
            h_resp.body.contains(fragment),
            "healthz missing {fragment}: {}",
            h_resp.body
        );
    }

    let post_resp = admin_conn.send_raw(
        format!(
            "POST /healthz HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_secret}\r\nContent-Length: 0\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(post_resp.status, 405);
    assert_eq!(post_resp.header("allow"), Some("GET"));
    assert_eq!(post_resp.header("connection"), Some("keep-alive"));

    let unk_resp = admin_conn.send_raw(
        format!(
            "GET /unknown HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_secret}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(unk_resp.status, 404);
    assert_eq!(unk_resp.header("connection"), Some("keep-alive"));

    let m_resp = admin_conn.send_raw(
        format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_secret}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(m_resp.status, 200);
    assert_eq!(
        m_resp.header("content-type"),
        Some("text/plain; version=0.0.4")
    );
    for expected in [
        "# TYPE tts_box_http_requests_total counter\ntts_box_http_requests_total 12\n",
        "# TYPE tts_box_http_auth_failures_total counter\ntts_box_http_auth_failures_total 4\n",
        "# TYPE tts_box_mcp_calls_total counter\ntts_box_mcp_calls_total 1\n",
        "# TYPE tts_box_actors_live gauge\ntts_box_actors_live 1\n",
        "# TYPE tts_box_actors_ended gauge\ntts_box_actors_ended 0\n",
        "# TYPE tts_box_box_restarts_total counter\ntts_box_box_restarts_total 0\n",
        "# TYPE tts_box_pending_workflows gauge\ntts_box_pending_workflows 0\n",
        "# TYPE tts_box_wal_turns gauge\ntts_box_wal_turns 3\n",
        "# TYPE tts_box_wal_snapshots gauge\ntts_box_wal_snapshots 1\n",
    ] {
        assert!(
            m_resp.body.contains(expected),
            "metrics missing {expected:?} in:\n{}",
            m_resp.body
        );
    }

    drop(admin_conn);
    // SAFETY: `guard.id()` is the live child PID spawned above.
    unsafe { libc::kill(guard.id() as i32, libc::SIGTERM) };
    let (exit_code, stdout_bytes, stderr_str) = guard.finish();
    assert_eq!(
        exit_code,
        Some(0),
        "expected clean SIGTERM exit: {stderr_str}"
    );
    assert!(stdout_bytes.is_empty());
}
