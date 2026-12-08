use std::fs;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(target_os = "linux")]
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(target_os = "linux")]
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tts-slice8-daily-{tag}-{}-{id}",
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

#[cfg(target_os = "linux")]
struct ChildGuard(Option<Child>);

#[cfg(target_os = "linux")]
impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().unwrap().id()
    }

    fn finish(mut self) -> (Option<i32>, Vec<u8>, String) {
        let mut child = self.0.take().unwrap();
        let mut out = Vec::new();
        let mut err = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            stdout.read_to_end(&mut out).unwrap();
        }
        if let Some(mut stderr) = child.stderr.take() {
            stderr.read_to_string(&mut err).unwrap();
        }
        let status = child.wait().unwrap();
        (status.code(), out, err)
    }
}

#[cfg(target_os = "linux")]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(target_os = "linux")]
struct McpClient {
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    guard: ChildGuard,
}

#[cfg(target_os = "linux")]
impl McpClient {
    fn spawn(mut cmd: Command) -> Self {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn tts-box mcp");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            stdin,
            stdout,
            guard: ChildGuard::new(child),
        }
    }

    fn send_notification(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn call(&mut self, line: &str) -> JVal {
        self.send_notification(line);
        let mut reply = String::new();
        let n = self.stdout.read_line(&mut reply).unwrap();
        assert!(n > 0, "unexpected EOF reading MCP reply for {line}");
        JVal::parse(reply.trim_end())
    }

    fn shutdown(mut self) -> (Option<i32>, String) {
        drop(self.stdin.take());
        let (code, _, err) = self.guard.finish();
        (code, err)
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq)]
enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

#[cfg(target_os = "linux")]
impl JVal {
    fn parse(input: &str) -> Self {
        let mut p = JParser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.value();
        p.skip_ws();
        assert_eq!(p.pos, p.bytes.len(), "trailing bytes in JSON: {input}");
        val
    }

    fn get(&self, key: &str) -> Option<&JVal> {
        match self {
            JVal::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_num(&self) -> Option<f64> {
        match self {
            JVal::Num(n) => Some(*n),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

#[cfg(target_os = "linux")]
struct JParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

#[cfg(target_os = "linux")]
impl JParser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> JVal {
        self.skip_ws();
        match self.bytes[self.pos] {
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                JVal::Null
            }
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                JVal::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                JVal::Bool(false)
            }
            b'"' => JVal::Str(self.string()),
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                let mut items = Vec::new();
                if self.bytes[self.pos] == b']' {
                    self.pos += 1;
                    return JVal::Arr(items);
                }
                loop {
                    items.push(self.value());
                    self.skip_ws();
                    if self.bytes[self.pos] == b',' {
                        self.pos += 1;
                    } else {
                        assert_eq!(self.bytes[self.pos], b']');
                        self.pos += 1;
                        break;
                    }
                }
                JVal::Arr(items)
            }
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                let mut entries = Vec::new();
                if self.bytes[self.pos] == b'}' {
                    self.pos += 1;
                    return JVal::Obj(entries);
                }
                loop {
                    self.skip_ws();
                    let key = self.string();
                    self.skip_ws();
                    assert_eq!(self.bytes[self.pos], b':');
                    self.pos += 1;
                    let val = self.value();
                    entries.push((key, val));
                    self.skip_ws();
                    if self.bytes[self.pos] == b',' {
                        self.pos += 1;
                    } else {
                        assert_eq!(self.bytes[self.pos], b'}');
                        self.pos += 1;
                        break;
                    }
                }
                JVal::Obj(entries)
            }
            _ => {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && !matches!(
                        self.bytes[self.pos],
                        b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}'
                    )
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
                JVal::Num(s.parse::<f64>().expect("valid JSON number"))
            }
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.bytes[self.pos], b'"');
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return out;
            }
            if b == b'\\' {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).unwrap();
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16).unwrap();
                        out.push(char::from_u32(code).unwrap());
                    }
                    other => panic!("unexpected escape: {other}"),
                }
            } else {
                self.pos -= 1;
                let rest = std::str::from_utf8(&self.bytes[self.pos..]).unwrap();
                let ch = rest.chars().next().unwrap();
                self.pos += ch.len_utf8();
                out.push(ch);
            }
        }
        panic!("unterminated JSON string");
    }
}

#[cfg(target_os = "linux")]
fn raw_http(addr: &str, request: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request).unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let text = String::from_utf8(resp).unwrap();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("valid HTTP/1.1 header terminator");
    let status_line = head.lines().next().unwrap();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, body.to_string())
}

#[cfg(target_os = "linux")]
fn wait_listen_addr(file: &Path, listener_name: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(file)
            && text.ends_with('\n')
        {
            let parsed = JVal::parse(text.trim_end());
            if let Some(addr) = parsed.get(listener_name).and_then(JVal::as_str) {
                return addr.to_string();
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "listener {listener_name} did not publish bound address to {}",
        file.display()
    );
}

#[test]
fn slice8_daily_driver_ops_desk_end_to_end() {
    let dir = TempDir::new("ops-desk");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. `tts check examples/ops-desk/desk.ts examples/ops-desk/board.ts` succeeds.
    let check_out = Command::new(TTS)
        .current_dir(repo_root)
        .args([
            "check",
            "examples/ops-desk/desk.ts",
            "examples/ops-desk/board.ts",
        ])
        .output()
        .unwrap();
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "tts check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );

    // 2. `tts sim --seeds=1..100 examples/ops-desk/manifest.json` succeeds with 0 violations.
    let sim_out = Command::new(TTS)
        .current_dir(repo_root)
        .args(["sim", "--seeds=1..100", "examples/ops-desk/manifest.json"])
        .output()
        .unwrap();
    let sim_stdout = String::from_utf8_lossy(&sim_out.stdout);
    assert_eq!(
        sim_out.status.code(),
        Some(0),
        "tts sim failed:\nstdout: {sim_stdout}\nstderr: {}",
        String::from_utf8_lossy(&sim_out.stderr)
    );
    assert!(
        sim_stdout.contains("tts sim: PASS (100 seeds,") && sim_stdout.contains("0 violations)"),
        "unexpected tts sim output: {sim_stdout}"
    );

    // 3. `tts prove --cert=<tmp>/ops-desk-cert.md examples/ops-desk/manifest.json` succeeds
    //    (`VERIFIED`, 0 taint violations), with portable relative paths in the Markdown certificate.
    let cert_path = dir.0.join("ops-desk-cert.md");
    let prove_out = Command::new(TTS)
        .current_dir(repo_root)
        .args([
            "prove",
            &format!("--cert={}", cert_path.display()),
            "examples/ops-desk/manifest.json",
        ])
        .output()
        .unwrap();
    let prove_stdout = String::from_utf8_lossy(&prove_out.stdout);
    let prove_stderr = String::from_utf8_lossy(&prove_out.stderr);
    assert_eq!(
        prove_out.status.code(),
        Some(0),
        "tts prove failed:\nstdout: {prove_stdout}\nstderr: {prove_stderr}"
    );
    assert!(
        prove_stderr.is_empty(),
        "expected 0 taint/proof errors on stderr, got: {prove_stderr}"
    );

    let cert_md = fs::read_to_string(&cert_path).expect("read generated certificate");
    assert!(
        cert_md.contains("- **Verdict**: **VERIFIED**"),
        "certificate not VERIFIED:\n{cert_md}"
    );
    assert!(
        !cert_md.contains("REFUSED") && cert_md.contains("| **PASS** |"),
        "expected 0 taint violations in certificate:\n{cert_md}"
    );
    let repo_abs = repo_root.to_string_lossy();
    let tmp_abs = dir.0.to_string_lossy();
    assert!(
        !cert_md.contains(repo_abs.as_ref()) && !cert_md.contains(tmp_abs.as_ref()),
        "certificate leaked absolute path:\n{cert_md}"
    );
    for rel in [
        "`examples/ops-desk/manifest.json`",
        "`examples/ops-desk/desk.ts`",
        "`examples/ops-desk/board.ts`",
        "`examples/ops-desk/lib/triage.ts`",
    ] {
        assert!(
            cert_md.contains(rel),
            "expected portable relative path {rel} in certificate:\n{cert_md}"
        );
    }

    #[cfg(target_os = "macos")]
    {
        let status = Command::new(TTS_BOX).arg("status").output().unwrap();
        assert!(status.status.success() && status.stderr.is_empty());
        assert!(status.stdout.starts_with(b"sandbox macos-seatbelt\n"));
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let non_linux = Command::new(TTS_BOX).arg("status").output().unwrap();
        assert_eq!(non_linux.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&non_linux.stderr)
                .contains("tts-box: status requires Linux (Landlock + seccomp)")
        );
    }

    #[cfg(target_os = "linux")]
    run_linux_serve_replay_and_mcp(&dir.0, repo_root);
}

#[cfg(target_os = "linux")]
fn run_linux_serve_replay_and_mcp(tmp: &Path, repo_root: &Path) {
    // Prepare a temp copy of `examples/ops-desk` with an ephemeral loopback port (`127.0.0.1:0`).
    let app_dir = tmp.join("ops-desk");
    fs::create_dir_all(app_dir.join("lib")).unwrap();
    for rel in ["desk.ts", "board.ts", "lib/triage.ts"] {
        fs::copy(
            repo_root.join("examples/ops-desk").join(rel),
            app_dir.join(rel),
        )
        .unwrap();
    }
    let orig_manifest = fs::read_to_string(repo_root.join("examples/ops-desk/manifest.json"))
        .expect("read examples/ops-desk/manifest.json");
    let temp_manifest_text = orig_manifest.replace("127.0.0.1:8787", "127.0.0.1:0");
    assert_ne!(orig_manifest, temp_manifest_text);
    let temp_manifest = app_dir.join("manifest.json");
    fs::write(&temp_manifest, temp_manifest_text).unwrap();

    let db_path = tmp.join("ops-desk.db");
    let listen_file_1 = tmp.join("listen-1.json");

    // 4a. Start `tts-box serve --db=<tmp>/ops-desk.db <temp-manifest>` with `TTS_BOX_LOG_HTTP=1`.
    let spawn_serve = |listen_file: &Path| -> ChildGuard {
        let mut cmd = Command::new(TTS_BOX);
        cmd.args([
            "serve",
            &format!("--db={}", db_path.display()),
            temp_manifest.to_str().unwrap(),
        ])
        .env("TTS_BOX_LOG_HTTP", "1")
        .env("TTS_BOX_LISTEN_FILE", listen_file)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        ChildGuard::new(cmd.spawn().expect("spawn tts-box serve"))
    };

    let serve1 = spawn_serve(&listen_file_1);
    let addr1 = wait_listen_addr(&listen_file_1, "http");

    // - POST /projects/alpha/tasks with `Content-Length` JSON body -> 200 + created ticket #1 JSON.
    let cl_body =
        r#"{"title":"Database failover drill","severity":1,"note":"internal-secret-note-1"}"#;
    let cl_req = format!(
        "POST /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{cl_body}",
        cl_body.len()
    );
    let (s1, b1) = raw_http(&addr1, cl_req.as_bytes());
    assert_eq!(s1, 200, "body: {b1}");
    let j1 = JVal::parse(&b1);
    assert_eq!(j1.get("ok").and_then(JVal::as_bool), Some(true));
    let t1 = j1.get("board").unwrap().get("ticket").unwrap();
    assert_eq!(t1.get("id").and_then(JVal::as_num), Some(1.0));
    assert_eq!(
        t1.get("title").and_then(JVal::as_str),
        Some("Database failover drill")
    );
    assert_eq!(t1.get("status").and_then(JVal::as_str), Some("open"));
    assert!(!b1.contains("internal-secret-note-1"), "{b1}");

    // - POST /projects/alpha/tasks with `Transfer-Encoding: chunked` JSON body -> 200 + created ticket #2 JSON.
    let chunk_json = "{\n  \"title\": \"Rotate edge TLS certs\",\n  \"severity\": 2\n}";
    let mid = chunk_json.len() / 2;
    let (part_a, part_b) = chunk_json.split_at(mid);
    let chunk_req = format!(
        "POST /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{part_a}\r\n{:x}\r\n{part_b}\r\n0\r\n\r\n",
        part_a.len(),
        part_b.len()
    );
    let (s2, b2) = raw_http(&addr1, chunk_req.as_bytes());
    assert_eq!(s2, 200, "body: {b2}");
    let j2 = JVal::parse(&b2);
    assert_eq!(j2.get("ok").and_then(JVal::as_bool), Some(true));
    let t2 = j2.get("board").unwrap().get("ticket").unwrap();
    assert_eq!(t2.get("id").and_then(JVal::as_num), Some(2.0));
    assert_eq!(
        t2.get("title").and_then(JVal::as_str),
        Some("Rotate edge TLS certs")
    );

    // - POST /projects/alpha/tasks with schema-invalid JSON body -> 400.
    let bad_body = r#"{"title":123,"unexpected":true}"#;
    let bad_req = format!(
        "POST /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_body}",
        bad_body.len()
    );
    let (s_bad, _) = raw_http(&addr1, bad_req.as_bytes());
    assert_eq!(s_bad, 400);

    // - GET /projects/alpha/tasks returns both persisted tickets.
    let (s_list1, b_list1) = raw_http(
        &addr1,
        b"GET /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(s_list1, 200, "{b_list1}");
    let j_list1 = JVal::parse(&b_list1);
    let tickets1 = j_list1
        .get("board")
        .unwrap()
        .get("tickets")
        .and_then(JVal::as_arr)
        .unwrap();
    assert_eq!(tickets1.len(), 2, "{b_list1}");
    assert_eq!(
        tickets1[0].get("title").and_then(JVal::as_str),
        Some("Database failover drill")
    );
    assert_eq!(
        tickets1[1].get("title").and_then(JVal::as_str),
        Some("Rotate edge TLS certs")
    );

    // - Send SIGKILL mid-run; verify 0 bytes written to stdout and structured HTTP logs on stderr.
    // SAFETY: `serve1` is a live un-waited child process owned by `ChildGuard`.
    unsafe {
        libc::kill(serve1.id() as i32, libc::SIGKILL);
    }
    let (kill_code, serve1_stdout, serve1_stderr) = serve1.finish();
    assert_eq!(
        kill_code, None,
        "expected termination by SIGKILL, got code {kill_code:?}"
    );
    assert_eq!(
        serve1_stdout.len(),
        0,
        "tts-box serve must write 0 bytes to stdout, got: {:?}",
        String::from_utf8_lossy(&serve1_stdout)
    );
    assert!(
        serve1_stderr.contains("listen http POST /projects/alpha/tasks -> 200 ")
            && serve1_stderr.contains("listen http POST /projects/alpha/tasks -> 400 ")
            && serve1_stderr.contains("listen http GET /projects/alpha/tasks -> 200 "),
        "missing structured HTTP logs on stderr:\n{serve1_stderr}"
    );

    // 4b. Restart `tts-box serve --db=<tmp>/ops-desk.db`, verify both tickets survive crash recovery,
    //     then send SIGTERM and assert graceful exit (code 0).
    let listen_file_2 = tmp.join("listen-2.json");
    let serve2 = spawn_serve(&listen_file_2);
    let addr2 = wait_listen_addr(&listen_file_2, "http");

    let (s_list2, b_list2) = raw_http(
        &addr2,
        b"GET /projects/alpha/tasks HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(s_list2, 200, "{b_list2}");
    let j_list2 = JVal::parse(&b_list2);
    let tickets2 = j_list2
        .get("board")
        .unwrap()
        .get("tickets")
        .and_then(JVal::as_arr)
        .unwrap();
    assert_eq!(tickets2.len(), 2, "{b_list2}");
    assert_eq!(
        tickets2[0].get("title").and_then(JVal::as_str),
        Some("Database failover drill")
    );
    assert_eq!(
        tickets2[1].get("title").and_then(JVal::as_str),
        Some("Rotate edge TLS certs")
    );

    // SAFETY: `serve2` is a live un-waited child process owned by `ChildGuard`.
    unsafe {
        libc::kill(serve2.id() as i32, libc::SIGTERM);
    }
    let (term_code, serve2_stdout, serve2_stderr) = serve2.finish();
    assert_eq!(term_code, Some(0), "stderr:\n{serve2_stderr}");
    assert_eq!(serve2_stdout.len(), 0);
    assert!(
        serve2_stderr.contains("listen http GET /projects/alpha/tasks -> 200 "),
        "stderr:\n{serve2_stderr}"
    );

    // 4c. Run `tts-box replay <temp-manifest> <tmp>/ops-desk.db` and verify reconstructed offline state.
    let replay_out = Command::new(TTS_BOX)
        .args([
            "replay",
            temp_manifest.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        replay_out.status.code(),
        Some(0),
        "replay stderr: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_stdout = String::from_utf8(replay_out.stdout).unwrap();
    let replay_rows: Vec<JVal> = replay_stdout
        .lines()
        .filter(|l| !l.is_empty())
        .map(JVal::parse)
        .collect();
    let board_row = replay_rows
        .iter()
        .find(|r| r.get("process").and_then(JVal::as_str) == Some("board:alpha"))
        .expect("board:alpha state in replay output");
    let state = board_row.get("state").unwrap();
    assert_eq!(state.get("totalCreated").and_then(JVal::as_num), Some(2.0));
    assert_eq!(state.get("nextId").and_then(JVal::as_num), Some(3.0));

    // 5. `tts-box mcp --db=<tmp>/ops-desk.db <temp-manifest>` against the same SQLite DB after `serve` exits.
    let listen_file_3 = tmp.join("listen-3.json");
    let mut mcp_cmd = Command::new(TTS_BOX);
    mcp_cmd
        .args([
            "mcp",
            &format!("--db={}", db_path.display()),
            temp_manifest.to_str().unwrap(),
        ])
        .env("TTS_BOX_LISTEN_FILE", &listen_file_3);
    let mut mcp = McpClient::spawn(mcp_cmd);

    let init_resp = mcp.call(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"daily-driver","version":"0.8.0"}}}"#,
    );
    assert_eq!(
        init_resp
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JVal::as_str),
        Some("2025-03-26")
    );

    mcp.send_notification(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);

    let list_resp = mcp.call(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    let tools = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JVal::as_arr)
        .expect("tools array in tools/list response");
    assert!(!tools.is_empty(), "expected at least one exposed MCP tool");
    for tool in tools {
        let desc = tool.get("description").and_then(JVal::as_str);
        assert!(
            desc.is_some_and(|d| !d.trim().is_empty()),
            "every tool must have a non-empty description, got: {tool:?}"
        );
        let root_type = tool
            .get("inputSchema")
            .and_then(|s| s.get("type"))
            .and_then(JVal::as_str);
        assert_eq!(
            root_type,
            Some("object"),
            "every tool must have inputSchema.type == \"object\", got: {tool:?}"
        );
    }

    // Read persisted tickets via `tools/call` on `desk`.
    let read_resp = mcp.call(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"desk","arguments":{"op":"list","project":"alpha"}}}"#,
    );
    let read_res = read_resp.get("result").unwrap();
    assert_eq!(read_res.get("isError").and_then(JVal::as_bool), Some(false));
    let read_text = read_res.get("content").and_then(JVal::as_arr).unwrap()[0]
        .get("text")
        .and_then(JVal::as_str)
        .unwrap();
    let read_payload = JVal::parse(read_text);
    assert_eq!(
        read_payload
            .get("board")
            .unwrap()
            .get("tickets")
            .and_then(JVal::as_arr)
            .unwrap()
            .len(),
        2
    );

    // Advance ticket #1 (created during `tts-box serve`) to `in_progress` via MCP `tools/call`.
    let adv_resp = mcp.call(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"desk","arguments":{"op":"advance","project":"alpha","id":1,"to":"in_progress"}}}"#,
    );
    let adv_res = adv_resp.get("result").unwrap();
    assert_eq!(adv_res.get("isError").and_then(JVal::as_bool), Some(false));
    let adv_text = adv_res.get("content").and_then(JVal::as_arr).unwrap()[0]
        .get("text")
        .and_then(JVal::as_str)
        .unwrap();
    let adv_payload = JVal::parse(adv_text);
    assert_eq!(adv_payload.get("ok").and_then(JVal::as_bool), Some(true));
    let adv_board = adv_payload.get("board").unwrap();
    assert_eq!(adv_board.get("open").and_then(JVal::as_num), Some(1.0));
    assert_eq!(
        adv_board.get("inProgress").and_then(JVal::as_num),
        Some(1.0)
    );
    assert_eq!(
        adv_board
            .get("ticket")
            .unwrap()
            .get("status")
            .and_then(JVal::as_str),
        Some("in_progress")
    );

    for id in 5..=15 {
        let create = mcp.call(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"desk","arguments":{{"op":"create","project":"alpha","title":"Extra ticket {id}","severity":2}}}}}}"#
        ));
        let result = create.get("result").unwrap();
        let payload = result.get("content").and_then(JVal::as_arr).unwrap()[0]
            .get("text")
            .and_then(JVal::as_str)
            .unwrap();
        assert_eq!(
            JVal::parse(payload).get("ok").and_then(JVal::as_bool),
            Some(true),
            "{payload}"
        );
    }
    let listed = mcp.call(r#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"desk","arguments":{"op":"list","project":"alpha"}}}"#);
    let text = listed
        .get("result")
        .unwrap()
        .get("content")
        .and_then(JVal::as_arr)
        .unwrap()[0]
        .get("text")
        .and_then(JVal::as_str)
        .unwrap();
    let listed = JVal::parse(text);
    let tickets = listed
        .get("board")
        .unwrap()
        .get("tickets")
        .and_then(JVal::as_arr)
        .unwrap();
    assert_eq!(tickets.len(), 13);

    let (mcp_code, mcp_err) = mcp.shutdown();
    assert_eq!(mcp_code, Some(0), "mcp stderr:\n{mcp_err}");
}
