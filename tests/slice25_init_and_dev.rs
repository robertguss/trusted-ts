//! Slice 25 PR 25.1 integration tests: `tts-box init --template=hono|express` and `tts-box dev`.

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
        let path = std::env::temp_dir().join(format!(
            "tts-s25-init-dev-{tag}-{}-{id}",
            std::process::id()
        ));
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

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn id(&self) -> u32 {
        self.0.as_ref().expect("active child").id()
    }

    fn try_exited(&mut self) -> Option<i32> {
        self.0
            .as_mut()
            .expect("active child")
            .try_wait()
            .expect("try_wait")
            .and_then(|s| s.code())
    }

    fn stop_sigterm(mut self) -> (Option<i32>, String, String) {
        let mut child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is the live child PID spawned by this test.
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let mut out = String::new();
        let mut err = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_string(&mut out);
        }
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut err);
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

fn run_bin(bin: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(bin).args(args).output().expect("spawn binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn parse_listen_addr(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let rest = raw.split_once(&needle)?.1;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn wait_listen_addr(listen_file: &Path, key: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(listen_file)
            && let Some(addr) = parse_listen_addr(&raw, key)
        {
            return addr;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {key} in {}", listen_file.display());
}

fn http_get(addr: &str, path: &str) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("EOF reading status".into());
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing status")?
        .parse()
        .map_err(|_| "bad status")?;
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    }
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

#[test]
fn init_hono_and_express_templates_verify_out_of_the_box() {
    let dir = TempDir::new("init-fw");
    let root = &dir.0;

    let (hcode, hstdout, hstderr) = run_bin(TTS_BOX, &["--help"]);
    assert_eq!(hcode, Some(0));
    assert!(hstderr.is_empty());
    assert!(
        hstdout.contains("basic|webhook|mcp|hono|express"),
        "{hstdout}"
    );
    assert!(hstdout.contains("tts-box dev"), "{hstdout}");

    for (tpl, app_file) in [("hono", "routes.ts"), ("express", "server.ts")] {
        let proj = root.join(format!("proj-{tpl}"));
        let proj_str = proj.display().to_string();
        let flag = format!("--template={tpl}");
        let (code, stdout, stderr) = run_bin(TTS_BOX, &["init", &proj_str, &flag]);
        assert_eq!(code, Some(0), "init {tpl} failed: {stderr}");
        assert!(stderr.is_empty());
        for rel in [
            "policy.ts",
            "policy.test.ts",
            "manifest.json",
            "README.md",
            "box/bridge.json",
            "box/app/package.json",
        ] {
            assert!(proj.join(rel).is_file(), "missing {rel} in {tpl}");
            assert!(stdout.contains(rel), "stdout missing {rel}: {stdout}");
        }
        assert!(
            !proj.join("box/adapter.mjs").exists(),
            "unexpected adapter.mjs in {tpl}"
        );
        let app_rel = format!("box/app/{app_file}");
        assert!(proj.join(&app_rel).is_file(), "missing {app_rel}");
        assert!(stdout.contains(&app_rel), "stdout missing {app_rel}");
        assert!(stdout.contains("tts-box dev"), "{stdout}");
        assert!(stdout.contains("tts test --compare-node"), "{stdout}");

        let readme = fs::read_to_string(proj.join("README.md")).expect("read README");
        assert!(readme.contains("tts-box dev") && readme.contains("tts-box add"));

        let policy = proj.join("policy.ts");
        let policy_test = proj.join("policy.test.ts");
        let (c_code, c_out, c_err) = run_bin(
            TTS,
            &[
                "check",
                policy.to_str().expect("utf8"),
                policy_test.to_str().expect("utf8"),
            ],
        );
        assert_eq!(c_code, Some(0), "tts check ({tpl}): {c_out}\n{c_err}");

        let (t_code, t_out, t_err) = run_bin(
            TTS,
            &[
                "test",
                "--compare-node",
                policy_test.to_str().expect("utf8"),
            ],
        );
        assert_eq!(t_code, Some(0), "tts test ({tpl}): {t_out}\n{t_err}");

        let (p_code, p_out, p_err) = run_bin(TTS, &["prove", policy.to_str().expect("utf8")]);
        assert_eq!(p_code, Some(0), "tts prove ({tpl}): {p_out}\n{p_err}");
    }

    // Existing basic/webhook/mcp still work identically and invalid template mentions hono/express.
    let basic = root.join("proj-basic");
    let (bcode, bout, berr) = run_bin(TTS_BOX, &["init", basic.to_str().expect("utf8")]);
    assert_eq!(bcode, Some(0), "{berr}");
    assert!(bout.contains("actor.ts") && basic.join("actor.ts").is_file());

    let fresh = root.join("invalid-tpl");
    let (icode, iout, ierr) = run_bin(
        TTS_BOX,
        &["init", fresh.to_str().expect("utf8"), "--template=nope"],
    );
    assert_eq!(icode, Some(2));
    assert!(iout.is_empty());
    assert!(ierr.contains("hono or express"), "{ierr}");
    assert!(!fresh.exists());

    // Refusal on existing directory
    let (ecode, eout, eerr) = run_bin(
        TTS_BOX,
        &["init", basic.to_str().expect("utf8"), "--template=hono"],
    );
    assert_eq!(ecode, Some(2));
    assert!(eout.is_empty());
    assert!(eerr.starts_with("tts-box:"), "{eerr}");
}

#[test]
fn mcp_template_typechecks_and_persists_more_than_32_notes() {
    let temp = TempDir::new("mcp-template");
    let dir = temp.0.join("notes");
    let (code, out, err) = run_bin(TTS_BOX, &["init", dir.to_str().unwrap(), "--template=mcp"]);
    assert_eq!(code, Some(0), "{out}\n{err}");
    let manifest_path = dir.join("manifest.json");
    let manifest = fs::read_to_string(&manifest_path).unwrap();
    fs::write(
        &manifest_path,
        manifest
            .replace("127.0.0.1:8080", "127.0.0.1:0")
            .replace("127.0.0.1:9090", "127.0.0.1:0"),
    )
    .unwrap();
    let actor = dir.join("actor.ts");
    let tests = dir.join("actor.test.ts");
    let (code, out, err) = run_bin(
        TTS,
        &["check", actor.to_str().unwrap(), tests.to_str().unwrap()],
    );
    assert_eq!(code, Some(0), "{out}\n{err}");
    let (code, out, err) = run_bin(TTS, &["test", "--compare-node", tests.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{out}\n{err}");

    let mut host = Command::new(TTS_BOX)
        .arg("host")
        .arg(format!("--db={}", dir.join("notes.db").display()))
        .arg(&manifest_path)
        .env("MCP_TOKEN", "fixture-token")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = host.stdin.take().unwrap();
    let mut output = BufReader::new(host.stdout.take().unwrap());
    for id in 1..=34 {
        writeln!(
            input,
            r#"{{"id":{id},"op":"send","to":"actor","msg":{{"op":"add","title":"Note {id}"}}}}"#
        )
        .unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert!(line.contains(&format!(r#""total":{id}"#)), "{line}");
    }
    writeln!(
        input,
        r#"{{"id":35,"op":"send","to":"actor","msg":{{"op":"list"}}}}"#
    )
    .unwrap();
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let result = tts_engine::sim::manifest_spec::parse_json(&line).unwrap();
    let notes = result
        .get("reply")
        .unwrap()
        .get("notes")
        .unwrap()
        .as_arr()
        .unwrap();
    assert_eq!(notes.len(), 34);
    assert_eq!(
        notes[33]
            .get("title")
            .and_then(tts_engine::sim::manifest_spec::JsonVal::as_str),
        Some("Note 34")
    );
    drop(input);
    assert!(host.wait().unwrap().success());
}

#[test]
fn dev_cli_refusals_exit_2_cleanly() {
    let dir = TempDir::new("dev-refusals");
    let missing = dir.0.join("missing.json");
    let missing_s = missing.display().to_string();

    for args in [
        vec!["dev"],
        vec!["dev", &missing_s],
        vec!["dev", "--box-src=bad", &missing_s],
        vec!["dev", "--db=a.db", "--db=b.db", &missing_s],
        vec!["dev", "--log-format=bogus", &missing_s],
        vec!["dev", "--unknown", &missing_s],
        vec!["dev", "a.json", "b.json"],
    ] {
        let (code, stdout, stderr) = run_bin(TTS_BOX, &args);
        assert_eq!(
            code,
            Some(2),
            "expected exit 2 for {args:?}, stderr={stderr}"
        );
        assert!(stdout.is_empty(), "expected empty stdout for {args:?}");
        assert!(stderr.starts_with("tts-box:"), "stderr={stderr}");
    }
}

#[test]
fn dev_live_reload_transitive_import_and_broken_edit_guard() {
    let dir = TempDir::new("dev-reload");
    let root = &dir.0;

    let msg_file = root.join("msg.ts");
    fs::write(&msg_file, "export const VERSION: string = \"v1\";\n").expect("write msg.ts");

    let actor_file = root.join("app.ts");
    fs::write(
        &actor_file,
        r#"import { VERSION } from "./msg.ts";
export interface State { readonly hits: number; }
export const start: State = { hits: 0 };
export interface ListenIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export function handle(state: State, _req: ListenIn): [State, { readonly reply: { readonly status: number; readonly json: { readonly version: string; readonly hits: number } } }] {
  const next: State = { hits: state.hits + 1 };
  return [next, { reply: { status: 200, json: { version: VERSION, hits: next.hits } } }];
}
"#,
    )
    .expect("write app.ts");

    let manifest_file = root.join("manifest.json");
    fs::write(
        &manifest_file,
        r#"{"processes":[{"name":"app","program":"app.ts"}],"boxes":[],"listen":[{"name":"api","bind":"127.0.0.1:0","mode":"http","to":"app"}]}"#,
    )
    .expect("write manifest");

    let listen_file = root.join("listen.json");
    let db_file = root.join("dev.db");
    let db_flag = format!("--db={}", db_file.display());
    let child = Command::new(TTS_BOX)
        .args([
            "dev",
            &db_flag,
            "--log-format=json",
            manifest_file.to_str().expect("utf8"),
        ])
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts-box dev");
    let mut guard = ChildGuard::new(child);

    let addr = wait_listen_addr(&listen_file, "api", Duration::from_secs(10));
    let (status, body) = http_get(&addr, "/").expect("GET v1");
    assert_eq!(status, 200);
    assert!(body.contains(r#""version":"v1""#), "{body}");

    // Write broken edit to imported file: dev must stay alive and keep serving v1.
    fs::write(&msg_file, "export const VERSION: number = \"broken\";\n").expect("write broken");
    thread::sleep(Duration::from_millis(600));
    assert_eq!(guard.try_exited(), None, "dev exited on broken edit");
    let (status2, body2) = http_get(&addr, "/").expect("GET v1 after broken edit");
    assert_eq!(status2, 200);
    assert!(body2.contains(r#""version":"v1""#), "{body2}");

    // Fix imported file to v2: dev must detect transitive import change, reload, and serve v2.
    fs::write(&msg_file, "export const VERSION: string = \"v2\";\n").expect("write v2");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_v2 = false;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&listen_file)
            && let Some(cur_addr) = parse_listen_addr(&raw, "api")
            && let Ok((200, b)) = http_get(&cur_addr, "/")
            && b.contains(r#""version":"v2""#)
        {
            saw_v2 = true;
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(
        saw_v2,
        "dev did not reload to v2 after transitive import edit"
    );

    let (code, stdout, stderr) = guard.stop_sigterm();
    assert_eq!(
        code,
        Some(0),
        "expected clean SIGTERM exit; stderr={stderr}"
    );
    assert!(stdout.is_empty(), "expected empty stdout; got {stdout:?}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn dev_box_fast_sync_and_symlink_refusal() {
    let dir = TempDir::new("dev-box-sync");
    let root = &dir.0;

    // Build a tiny local npm tarball
    let pkg_dir = root.join("pkg-src");
    fs::create_dir_all(pkg_dir.join("package")).expect("mkdir pkg");
    fs::write(
        pkg_dir.join("package/package.json"),
        r#"{"name":"s25-dev-pkg","version":"1.0.0","type":"module","main":"index.mjs"}"#,
    )
    .expect("write pkg.json");
    fs::write(
        pkg_dir.join("package/index.mjs"),
        "export const prefix = 'pkg';\n",
    )
    .expect("write index.mjs");
    // Prepare box source with adapter.mjs + app/handler.ts and install into box/installed
    let box_src = root.join("box");
    fs::create_dir_all(box_src.join("app")).expect("mkdir box/app");
    let tgz = box_src.join("s25-dev-pkg-1.0.0.tgz");
    let tar = Command::new("tar")
        .args([
            "-czf",
            tgz.to_str().expect("utf8"),
            "-C",
            pkg_dir.to_str().expect("utf8"),
            "package",
        ])
        .status()
        .expect("run tar");
    assert!(tar.success(), "tar failed");

    let adapter = box_src.join("adapter.mjs");
    fs::write(
        &adapter,
        "import { label } from './app/handler.ts';\nexport function greet() { return label(); }\n",
    )
    .expect("write adapter");
    let handler = box_src.join("app/handler.ts");
    fs::write(
        &handler,
        "export function label(): string { return 'box-v1'; }\n",
    )
    .expect("write handler");

    let file_spec = "file:s25-dev-pkg-1.0.0.tgz";
    let adapter_flag = format!("--adapter={}", adapter.display());
    let (add_code, add_out, add_err) = run_bin(
        TTS_BOX,
        &[
            "add",
            box_src.to_str().expect("utf8"),
            file_spec,
            &adapter_flag,
        ],
    );
    assert_eq!(add_code, Some(0), "add failed: {add_err}");
    let stamp = add_out.trim().to_string();

    let box_installed = box_src.join("installed");
    let (inst_code, _, inst_err) = run_bin(
        TTS_BOX,
        &[
            "install",
            box_src.to_str().expect("utf8"),
            box_installed.to_str().expect("utf8"),
        ],
    );
    assert_eq!(inst_code, Some(0), "install failed: {inst_err}");

    let actor_file = root.join("gate.ts");
    fs::write(
        &actor_file,
        r#"type BoxAns = { readonly ok: string } | { readonly error: string };
interface Caps { ask(box: "web", fn: "greet", args: []): Promise<BoxAns>; }
export interface State { readonly n: number; }
export const start: State = { n: 0 };
export interface ListenIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
function unpack(a: { readonly ok?: string; readonly error?: string }): string {
  return a.ok !== undefined ? a.ok : "err";
}
export async function handle(state: State, _req: ListenIn, caps: Caps) {
  const ans = await caps.ask("web", "greet", []);
  const tag = unpack(ans);
  return [{ n: state.n + 1 }, { reply: { status: 200, json: { tag } } }];
}
"#,
    )
    .expect("write gate.ts");

    let manifest_file = root.join("manifest.json");
    fs::write(
        &manifest_file,
        format!(
            r#"{{
  "processes": [{{"name":"gate","program":"gate.ts","boxes":["web"]}}],
  "boxes": [{{
    "name": "web",
    "folder": "box/installed",
    "lockfile": "{stamp}",
    "grant": {{"read":[],"write":[],"env":[],"net":false}}
  }}],
  "listen": [{{"name":"api","bind":"127.0.0.1:0","mode":"http","to":"gate"}}],
  "limits": {{"deadline": 8000, "waiting": 16, "addressSpace": 2147483648}}
}}"#
        ),
    )
    .expect("write manifest");

    let listen_file = root.join("listen.json");
    let db_file = root.join("dev.db");
    let db_flag = format!("--db={}", db_file.display());
    let child = Command::new(TTS_BOX)
        .args([
            "dev",
            &db_flag,
            "--log-format=json",
            manifest_file.to_str().expect("utf8"),
        ])
        .env("TTS_BOX_LISTEN_FILE", &listen_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dev with box");
    let mut guard = ChildGuard::new(child);
    let dev_pid = guard.id();

    let addr1 = wait_listen_addr(&listen_file, "api", Duration::from_secs(10));
    let (s1, b1) = http_get(&addr1, "/").expect("GET box-v1");
    assert_eq!(s1, 200);
    assert!(b1.contains(r#""tag":"box-v1""#), "{b1}");

    // Plant a symlink inside app/: dev must refuse it and keep serving box-v1!
    let bad_link = box_src.join("app/escape.ts");
    std::os::unix::fs::symlink("/etc/hosts", &bad_link).expect("symlink");
    thread::sleep(Duration::from_millis(600));
    assert_eq!(guard.try_exited(), None, "dev exited on symlink in app/");
    let (s_link, b_link) = http_get(&addr1, "/").expect("GET box-v1 after symlink");
    assert_eq!(s_link, 200);
    assert!(b_link.contains(r#""tag":"box-v1""#), "{b_link}");
    fs::remove_file(&bad_link).expect("remove symlink");

    // Edit app/handler.ts to box-v2: dev must fast-sync app/ + .stamp and reload!
    fs::write(
        &handler,
        "export function label(): string { return 'box-v2'; }\n",
    )
    .expect("write box-v2");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_v2 = false;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&listen_file)
            && let Some(cur_addr) = parse_listen_addr(&raw, "api")
            && let Ok((200, b)) = http_get(&cur_addr, "/")
            && b.contains(r#""tag":"box-v2""#)
        {
            saw_v2 = true;
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }
    assert!(saw_v2, "dev did not fast-sync and reload box-v2");

    // Touch package-lock.json (append newline) to exercise full audit --offline + install rebuild.
    let lock_path = box_src.join("package-lock.json");
    let mut lock_txt = fs::read_to_string(&lock_path).expect("read package-lock.json");
    lock_txt.push('\n');
    fs::write(&lock_path, lock_txt).expect("write package-lock.json");
    fs::write(
        &handler,
        "export function label(): string { return 'box-v3'; }\n",
    )
    .expect("write box-v3");
    let deadline3 = Instant::now() + Duration::from_secs(15);
    let mut saw_v3 = false;
    while Instant::now() < deadline3 {
        if let Ok(raw) = fs::read_to_string(&listen_file)
            && let Some(cur_addr) = parse_listen_addr(&raw, "api")
            && let Ok((200, b)) = http_get(&cur_addr, "/")
            && b.contains(r#""tag":"box-v3""#)
        {
            saw_v3 = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        saw_v3,
        "dev did not rebuild box on package-lock.json change"
    );

    let temp_manifest = root.join(format!(".tts-box-dev.{dev_pid}.manifest.json"));
    assert!(
        temp_manifest.is_file(),
        "expected temp dev manifest while running"
    );

    let (code, stdout, stderr) = guard.stop_sigterm();
    assert_eq!(
        code,
        Some(0),
        "expected clean SIGTERM exit; stderr={stderr}"
    );
    assert!(stdout.is_empty());
    assert!(
        !temp_manifest.exists(),
        "temp dev manifest should be cleaned up on exit"
    );
}
