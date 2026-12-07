//! Integration tests for `v0.11.0` (Slice 11) 4-file `tts-box init` (`actor.test.ts`),
//! Node-free strict-actor `host`/`serve`/`mcp`/`audit`/`wal`/`replay`, and POSIX portability.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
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
            std::env::temp_dir().join(format!("tts-s11-box-{tag}-{}-{id}", std::process::id()));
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
        if let Some(mut s) = child.stdout.take() {
            s.read_to_end(&mut out).expect("stdout");
        }
        if let Some(mut s) = child.stderr.take() {
            s.read_to_string(&mut err).expect("stderr");
        }
        (child.wait().expect("wait").code(), out, err)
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

fn run_cmd(
    bin: &str,
    args: &[&str],
    path_override: Option<&Path>,
) -> (Option<i32>, String, String) {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if let Some(p) = path_override {
        cmd.env("PATH", p);
    }
    let out = cmd.output().expect("spawn cmd");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn parse_listen_addr(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let rest = raw.split_once(&needle)?.1;
    Some(rest[..rest.find('"')?].to_string())
}

fn http_oneshot(addr: &str, wire: &[u8]) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    stream.write_all(wire).expect("write");
    stream.flush().expect("flush");
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse()
        .expect("u16");
    let mut headers = Vec::new();
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("hdr");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let (k, v) = trimmed.split_once(':').expect("colon");
        let v = v.trim_matches([' ', '\t']);
        if k.eq_ignore_ascii_case("content-length") {
            len = v.parse().expect("len");
        }
        headers.push((k.to_ascii_lowercase(), v.to_string()));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body).expect("body");
    }
    (status, headers, String::from_utf8(body).expect("utf8"))
}

#[test]
fn init_templates_scaffold_four_files_and_pass_check_test_compare_node_sim_and_prove() {
    let tmp = TempDir::new("init-four-files");
    for tpl in ["basic", "webhook", "mcp"] {
        let proj = tmp.0.join(format!("tpl-{tpl}"));
        let proj_s = proj.display().to_string();
        let flag = format!("--template={tpl}");
        let (code, stdout, stderr) = run_cmd(TTS_BOX, &["init", &proj_s, &flag], None);
        assert_eq!(code, Some(0), "init {tpl}: {stderr}");
        assert!(stderr.is_empty());
        assert!(stdout.contains("actor.test.ts") && stdout.contains("tts test"));

        let actor = proj.join("actor.ts");
        let actor_test = proj.join("actor.test.ts");
        let manifest = proj.join("manifest.json");
        let readme = proj.join("README.md");
        for f in [&actor, &actor_test, &manifest, &readme] {
            assert!(f.is_file(), "missing {}", f.display());
        }
        let readme_txt = fs::read_to_string(&readme).expect("readme");
        assert!(readme_txt.contains("actor.test.ts") && readme_txt.contains("tts test"));

        for target in [&actor, &actor_test] {
            let (c, out, err) = run_cmd(TTS, &["check", target.to_str().expect("utf8")], None);
            assert_eq!(
                c,
                Some(0),
                "tts check {} ({tpl}): {out}\n{err}",
                target.display()
            );
        }
        for args in [
            vec!["test", actor_test.to_str().expect("utf8")],
            vec![
                "test",
                "--compare-node",
                "--json",
                actor_test.to_str().expect("utf8"),
            ],
            vec!["test", proj.to_str().expect("utf8")],
        ] {
            let (c, out, err) = run_cmd(TTS, &args, None);
            assert_eq!(c, Some(0), "tts {args:?} ({tpl}): {out}\n{err}");
            if args.contains(&"--json") {
                assert!(
                    out.contains(r#""failed":0"#) && !out.contains(r#""passed":0"#),
                    "{out}"
                );
            }
        }
        let (sc, sout, serr) = run_cmd(
            TTS,
            &["sim", "--seeds=1..20", manifest.to_str().expect("utf8")],
            None,
        );
        assert_eq!(sc, Some(0), "tts sim ({tpl}): {sout}\n{serr}");

        let (pc, pout, perr) = run_cmd(TTS, &["prove", manifest.to_str().expect("utf8")], None);
        assert_eq!(pc, Some(0), "tts prove ({tpl}): {pout}\n{perr}");
        assert!(pout.contains("VERIFIED"), "{pout}");
    }
}

#[test]
fn strict_only_host_serve_mcp_audit_and_wal_run_without_node_on_path() {
    let tmp = TempDir::new("no-node");
    let empty_bin = tmp.0.join("empty-bin");
    fs::create_dir_all(&empty_bin).expect("empty bin");

    // 1. Offline supply-chain audit needs no `node` on PATH.
    let audit_dir = tmp.0.join("pkg-src");
    fs::create_dir_all(&audit_dir).expect("audit dir");
    fs::write(
        audit_dir.join("package.json"),
        r#"{"name":"box","private":true,"dependencies":{"demo":"1.0.0"}}"#,
    )
    .expect("pkg");
    fs::write(
        audit_dir.join("package-lock.json"),
        r#"{"name":"box","lockfileVersion":3,"packages":{"":{"dependencies":{"demo":"1.0.0"}},"node_modules/demo":{"version":"1.0.0","resolved":"https://registry.npmjs.org/demo/-/demo-1.0.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}"#,
    )
    .expect("lock");
    let (ac, aout, aerr) = run_cmd(
        TTS_BOX,
        &["audit", "--offline", audit_dir.to_str().expect("utf8")],
        Some(&empty_bin),
    );
    assert_eq!(ac, Some(0), "{aerr}");
    assert_eq!(
        aout.trim(),
        r#"{"packages":1,"advisories":0,"offline":true}"#
    );

    // 2. Strict-only actor manifest omitting `boxes` (defaults to `[]`) + `host`, `mcp`, `serve`, `wal`, `replay` with empty PATH.
    let actor_path = tmp.0.join("counter.ts");
    fs::write(
        &actor_path,
        r#"interface State { count: number }
type In =
  | { readonly from: "caller"; readonly msg: { readonly delta: number } }
  | { readonly from: "listen"; readonly listener: string; readonly method: string; readonly path: string; readonly headers: [string, string][]; readonly body: { readonly delta: number } | null };
export const start: State = { count: 0 };
export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    const next: State = { count: state.count + msg.msg.delta };
    return [next, { reply: { count: next.count } }];
  }
  const d = msg.body !== null ? msg.body.delta : 1;
  const next: State = { count: state.count + d };
  return [next, { reply: { status: 200, json: { count: next.count } } }];
}
"#,
    )
    .expect("actor");

    let manifest_path = tmp.0.join("manifest.json");
    fs::write(
        &manifest_path,
        r#"{
  "processes": [{ "name": "counter", "program": "counter.ts", "description": "Counter tool" }],
  "listen": [
    { "name": "web", "bind": "127.0.0.1:0", "mode": "http", "to": "counter", "parse": "json" },
    { "name": "mcp", "bind": "127.0.0.1:0", "mode": "mcp", "path": "/mcp" },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ]
}"#,
    )
    .expect("manifest");

    let db_path = tmp.0.join("strict.db");
    let db_flag = format!("--db={}", db_path.display());

    // 2a. `tts-box host` line protocol without node on PATH.
    let mut host_child = Command::new(TTS_BOX)
        .args(["host", &db_flag, manifest_path.to_str().expect("utf8")])
        .env("PATH", &empty_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn host");
    {
        let mut sin = host_child.stdin.take().expect("stdin");
        let mut sout = BufReader::new(host_child.stdout.take().expect("stdout"));
        writeln!(
            sin,
            r#"{{"id":1,"op":"send","to":"counter","msg":{{"delta":4}}}}"#
        )
        .expect("w");
        sin.flush().expect("f");
        let mut line = String::new();
        sout.read_line(&mut line).expect("r");
        assert_eq!(line.trim(), r#"{"id":1,"reply":{"count":4}}"#);
    }
    assert_eq!(host_child.wait().expect("wait host").code(), Some(0));

    // 2b. `tts-box mcp` stdio without node on PATH (recovers count=4 from WAL -> +3 = 7).
    let mut mcp_child = Command::new(TTS_BOX)
        .args(["mcp", &db_flag, manifest_path.to_str().expect("utf8")])
        .env("PATH", &empty_bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    {
        let mut sin = mcp_child.stdin.take().expect("stdin");
        let mut sout = BufReader::new(mcp_child.stdout.take().expect("stdout"));
        writeln!(
            sin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"counter","arguments":{{"delta":3}}}}}}"#
        )
        .expect("w");
        sin.flush().expect("f");
        let mut line = String::new();
        sout.read_line(&mut line).expect("r");
        assert!(line.contains(r#"\"count\":7"#), "{line}");
    }
    assert_eq!(mcp_child.wait().expect("wait mcp").code(), Some(0));

    // 2c. `tts-box serve` HTTP + Streamable HTTP MCP + Admin without node on PATH (+5 = 12).
    let listen_file = tmp.0.join("listen.json");
    let srv = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", &db_flag, manifest_path.to_str().expect("utf8")])
            .env("PATH", &empty_bin)
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve"),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let (web_addr, mcp_addr, admin_addr) = loop {
        if let Ok(raw) = fs::read_to_string(&listen_file)
            && let (Some(w), Some(m), Some(a)) = (
                parse_listen_addr(&raw, "web"),
                parse_listen_addr(&raw, "mcp"),
                parse_listen_addr(&raw, "admin"),
            )
        {
            break (w, m, a);
        }
        assert!(Instant::now() < deadline, "listen.json timeout");
        thread::sleep(Duration::from_millis(20));
    };
    let (st, _, body) = http_oneshot(
        &web_addr,
        b"POST /inc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"delta\":5}",
    );
    assert_eq!(st, 200);
    assert_eq!(body, r#"{"count":12}"#);

    let init_rpc = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
    let (mst, mhdrs, _) = http_oneshot(
        &mcp_addr,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_rpc}",
            init_rpc.len()
        )
        .as_bytes(),
    );
    assert_eq!(mst, 200);
    assert!(
        mhdrs
            .iter()
            .any(|(k, v)| k == "mcp-session-id" && v.len() == 32)
    );

    let (ast, _, abody) = http_oneshot(
        &admin_addr,
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(ast, 200);
    assert!(
        abody.contains(r#""ok":true"#) && abody.contains(r#""walTurns":3"#),
        "{abody}"
    );

    // SAFETY: `srv.id()` is the live child PID spawned above.
    unsafe { libc::kill(srv.id() as i32, libc::SIGTERM) };
    let (exit_code, _, srv_err) = srv.finish();
    assert_eq!(exit_code, Some(0), "{srv_err}");

    // 2d. Offline `wal status`, `wal compact`, and `replay` without node on PATH.
    let (wc, wout, werr) = run_cmd(
        TTS_BOX,
        &["wal", "status", db_path.to_str().expect("utf8")],
        Some(&empty_bin),
    );
    assert_eq!(wc, Some(0), "{werr}");
    assert!(wout.contains(r#""turns":3"#), "{wout}");

    let (cc, _, cerr) = run_cmd(
        TTS_BOX,
        &[
            "wal",
            "compact",
            manifest_path.to_str().expect("utf8"),
            db_path.to_str().expect("utf8"),
        ],
        Some(&empty_bin),
    );
    assert_eq!(cc, Some(0), "{cerr}");

    let (rc, rout, rerr) = run_cmd(
        TTS_BOX,
        &[
            "replay",
            manifest_path.to_str().expect("utf8"),
            db_path.to_str().expect("utf8"),
        ],
        Some(&empty_bin),
    );
    assert_eq!(rc, Some(0), "{rerr}");
    assert_eq!(
        rout.trim(),
        r#"{"process":"counter","seq":3,"state":{"count":12}}"#
    );
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[test]
fn unsupported_os_refuses_sandbox_subcommands_and_non_empty_boxes_with_exit_2() {
    let tmp = TempDir::new("non-linux-refusal");
    for args in [
        &["status"][..],
        &["run", "1", "/tmp", "--", "node"][..],
        &["add", "/tmp/src", "demo"][..],
        &["install", "/tmp/src", "/tmp/out"][..],
    ] {
        let (code, stdout, stderr) = run_cmd(TTS_BOX, args, None);
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("requires Linux (Landlock + seccomp)"),
            "{stderr}"
        );
    }
    let actor = tmp.0.join("a.ts");
    fs::write(
        &actor,
        "export const start = 0; export function handle(s: number, m: number) { return [s, m]; }\n",
    )
    .expect("a.ts");
    let manifest = tmp.0.join("m.json");
    fs::write(
        &manifest,
        r#"{"processes":[{"name":"a","program":"a.ts"}],"boxes":[{"name":"b","folder":"missing","lockfile":"0","grant":{"read":[],"write":[],"env":[],"net":false}}]}"#,
    )
    .expect("m.json");
    let (code, stdout, stderr) =
        run_cmd(TTS_BOX, &["host", manifest.to_str().expect("utf8")], None);
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("requires Linux (Landlock + seccomp)"),
        "{stderr}"
    );
}
