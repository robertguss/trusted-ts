#[path = "common/boxes.rs"]
mod boxes;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use boxes::{BOX, beside, fresh, installed, pack, runtime};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const _: &str = env!("CARGO_BIN_EXE_tts");

const BOX_CODE: &str = r#"import { createSocket } from 'node:dgram';
import { connect, createServer } from 'node:net';
import { Worker } from 'node:worker_threads';

export const pid = () => process.pid;
export const ping = () => 'pong';
export const tcpConnect = (port) => new Promise((done) => {
  const s = connect({ port, host: '127.0.0.1' });
  s.on('connect', () => { s.destroy(); done('open'); });
  s.on('error', (e) => done(e.code));
});
export const tcpBind = (port) => new Promise((done) => {
  const srv = createServer();
  srv.on('error', (e) => done(e.code));
  srv.listen(port, '127.0.0.1', () => srv.close(() => done('open')));
});
export const udpProbe = () => new Promise((done) => {
  try {
    const s = createSocket('udp4');
    s.on('error', (e) => done(e.code));
    s.bind(0, '127.0.0.1', () => { s.close(); done('open'); });
  } catch (e) { done(e.code); }
});
export const spawnWorkers = (count) => new Promise((done) => {
  let answered = 0;
  let settled = false;
  const held = [];
  const finish = (capped) => {
    if (settled) return;
    settled = true;
    for (const w of held) w.terminate();
    done({ spawned: answered, capped });
  };
  for (let i = 0; i < count; i++) {
    try {
      const w = new Worker('require("node:worker_threads").parentPort.postMessage(1); setInterval(() => {}, 1000)', { eval: true });
      held.push(w);
      w.on('message', () => { if (++answered === count) finish(false); });
      w.on('error', () => finish(true));
    } catch {
      return finish(true);
    }
  }
  setTimeout(() => finish(answered < count), 400);
});
"#;

fn probe_box() -> &'static Path {
    static FOLDER: OnceLock<PathBuf> = OnceLock::new();
    FOLDER.get_or_init(|| {
        let src = pack(
            "probe",
            r#","type":"module","exports":"./index.js""#,
            &[("index.js", BOX_CODE)],
        );
        installed(&src)
    })
}

fn box_entry(name: &str, folder: &Path, grant: &str) -> String {
    let stamp = fs::read_to_string(beside(folder, ".stamp")).unwrap();
    format!(
        r#"{{"name":"{name}","folder":"{}","lockfile":"{}","grant":{grant}}}"#,
        folder.display(),
        stamp.trim_end()
    )
}

struct HostSession {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl HostSession {
    fn start(mut cmd: Command) -> Self {
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            cmd.env("XDG_RUNTIME_DIR", runtime());
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        HostSession {
            child,
            stdin,
            stdout,
        }
    }

    fn send(&mut self, id: u64, to: &str, msg: &str) {
        writeln!(
            self.stdin.as_mut().unwrap(),
            r#"{{"id":{id},"op":"send","to":"{to}","msg":{msg}}}"#
        )
        .unwrap();
    }

    fn read_reply(&mut self) -> String {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        line.trim_end().to_string()
    }

    fn ask(&mut self, id: u64, to: &str, msg: &str) -> String {
        self.send(id, to, msg);
        self.read_reply()
    }

    fn finish(mut self) -> (Option<i32>, String) {
        drop(self.stdin.take());
        let mut err = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        (self.child.wait().unwrap().code(), err)
    }
}

fn assert_host_refused(mut cmd: Command, expected: &str) {
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd.env("XDG_RUNTIME_DIR", runtime());
    }
    let out = cmd.stdin(Stdio::null()).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(out.stdout.is_empty(), "stdout was non-empty");
    assert!(
        stderr.starts_with("tts-box: ") && stderr.contains(expected),
        "expected {expected:?} in {stderr:?}"
    );
}

#[test]
fn host_enforces_port_scoped_tcp_and_cgroup_tasks_and_cpu_weight() {
    let listener_ok = TcpListener::bind("127.0.0.1:0").unwrap();
    let listener_no = TcpListener::bind("127.0.0.1:0").unwrap();
    let p_ok = listener_ok.local_addr().unwrap().port();
    let p_no = listener_no.local_addr().unwrap().port();

    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let p_bind = free.local_addr().unwrap().port();
    drop(free);

    let dir = fresh("port-cgroup");
    let asker_ts = r#"type Val = number | string | boolean | { spawned: number; capped: boolean };
type In =
  | { from: "caller"; msg: { fn: string; arg?: number } }
  | { from: "box"; tag: number; ok: Val }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };
export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.from === "caller") {
    const args = [];
    if (msg.msg.arg !== undefined) {
      args.push(msg.msg.arg);
    }
    return [state + 1, { ask: { box: "probe", fn: msg.msg.fn, args, tag: state } }];
  }
  if (msg.ok !== undefined) return [state, { reply: msg.ok }];
  return [state, { reply: msg.error }];
}
"#;
    let echo_ts = r#"export const start = 0;
export function handle(state: number, msg: { from: "caller"; msg: number }) {
  return [state + 1, { reply: msg.msg * 2 }];
}
"#;
    fs::write(dir.join("asker.ts"), asker_ts).unwrap();
    fs::write(dir.join("echo.ts"), echo_ts).unwrap();

    let grant = format!(
        r#"{{"read":[],"write":[],"env":[],"net":false,"connectTcp":[{p_ok}],"bindTcp":[{p_bind}]}}"#
    );
    let mf = dir.join("manifest.json");
    fs::write(
        &mf,
        format!(
            r#"{{"processes":[{{"name":"asker","program":"asker.ts","boxes":["probe"]}},{{"name":"echo","program":"echo.ts","boxes":[]}}],"boxes":[{}],"limits":{{"memory":268435456,"tasks":22,"cpuWeight":37}}}}"#,
            box_entry("probe", probe_box(), &grant)
        ),
    )
    .unwrap();

    let mut cmd = Command::new(BOX);
    cmd.arg("host").arg(&mf);
    let mut session = HostSession::start(cmd);

    let pid_reply = session.ask(1, "asker", r#"{"fn":"pid"}"#);
    let pid: u32 = pid_reply
        .strip_prefix(r#"{"id":1,"reply":"#)
        .unwrap()
        .strip_suffix('}')
        .unwrap()
        .parse()
        .unwrap();
    let cg_rel = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let cg_dir = PathBuf::from(format!(
        "/sys/fs/cgroup{}",
        cg_rel.trim().strip_prefix("0::").unwrap()
    ));
    assert_eq!(
        fs::read_to_string(cg_dir.join("pids.max")).unwrap().trim(),
        "22"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("cpu.weight"))
            .unwrap()
            .trim(),
        "37"
    );

    assert_eq!(
        session.ask(
            2,
            "asker",
            &format!(r#"{{"fn":"tcpConnect","arg":{p_ok}}}"#)
        ),
        r#"{"id":2,"reply":"open"}"#
    );
    assert_eq!(
        session.ask(
            3,
            "asker",
            &format!(r#"{{"fn":"tcpConnect","arg":{p_no}}}"#)
        ),
        r#"{"id":3,"reply":"EACCES"}"#
    );
    assert_eq!(
        session.ask(4, "asker", &format!(r#"{{"fn":"tcpBind","arg":{p_bind}}}"#)),
        r#"{"id":4,"reply":"open"}"#
    );
    assert_eq!(
        session.ask(5, "asker", r#"{"fn":"tcpBind","arg":0}"#),
        r#"{"id":5,"reply":"EACCES"}"#
    );
    assert_eq!(
        session.ask(6, "asker", r#"{"fn":"udpProbe"}"#),
        r#"{"id":6,"reply":"EPERM"}"#
    );
    let workers_reply = session.ask(7, "asker", r#"{"fn":"spawnWorkers","arg":40}"#);
    assert!(
        workers_reply.contains(r#""capped":true"#) || workers_reply.contains(r#""box_dead""#),
        "{workers_reply}"
    );
    assert_eq!(session.ask(8, "echo", "21"), r#"{"id":8,"reply":42}"#);
    assert_eq!(session.finish().0, Some(0));

    // Manifest refusals for invalid port / limit combinations.
    for (bad_grant, bad_limits, reason) in [
        (
            r#"{"read":[],"write":[],"env":[],"net":true,"connectTcp":[443]}"#,
            r#""limits":{"addressSpace":2147483648}"#,
            "connectTcp and bindTcp cannot be used with net: true",
        ),
        (
            r#"{"read":[],"write":[],"env":[],"net":false,"connectTcp":[80,80]}"#,
            r#""limits":{"addressSpace":2147483648}"#,
            "lists port 80 twice",
        ),
        (
            r#"{"read":[],"write":[],"env":[],"net":false}"#,
            r#""limits":{"addressSpace":2147483648,"tasks":64}"#,
            "both tasks and addressSpace",
        ),
        (
            r#"{"read":[],"write":[],"env":[],"net":false}"#,
            r#""limits":{"cpuWeight":10001}"#,
            "cpuWeight must be at most 10000",
        ),
    ] {
        let bad_mf = fresh("bad-mf").join("manifest.json");
        fs::write(
            &bad_mf,
            format!(
                r#"{{"processes":[{{"name":"echo","program":"{}","boxes":["probe"]}}],"boxes":[{}],{bad_limits}}}"#,
                dir.join("echo.ts").display(),
                box_entry("probe", probe_box(), bad_grant)
            ),
        )
        .unwrap();
        let mut c = Command::new(BOX);
        c.arg("host").arg(&bad_mf);
        assert_host_refused(c, reason);
    }
}

#[test]
fn host_refuses_write_grants_on_home_credentials_and_git_workspaces() {
    let fake_home = fresh("fake-home");
    for sub in [".ssh", ".gnupg", "data"] {
        fs::create_dir_all(fake_home.join(sub)).unwrap();
    }
    fs::write(
        fake_home.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=x",
    )
    .unwrap();
    fs::write(fake_home.join(".bashrc"), "# shell").unwrap();

    let repo = fresh("fake-repo");
    for sub in [".git/hooks", ".github/workflows", "data"] {
        fs::create_dir_all(repo.join(sub)).unwrap();
    }
    fs::write(repo.join("CLAUDE.md"), "# instructions").unwrap();
    fs::write(repo.join("AGENTS.md"), "# agents").unwrap();
    fs::write(repo.join("package.json"), "{}").unwrap();
    fs::write(repo.join("package-lock.json"), "{}").unwrap();

    let sym_dir = fresh("symlinks");
    let link_to_home = sym_dir.join("home-link");
    let link_to_repo = sym_dir.join("repo-link");
    symlink(&fake_home, &link_to_home).unwrap();
    symlink(&repo, &link_to_repo).unwrap();

    let echo_ts = repo.join("echo.ts");
    fs::write(
        &echo_ts,
        r#"export const start = 0;
export function handle(state: number, msg: { from: "caller"; msg: number }) {
  return [state + 1, { reply: msg.msg + 1 }];
}
"#,
    )
    .unwrap();

    let blocked = [
        fake_home.clone(),
        fake_home.join(".ssh"),
        fake_home.join(".npmrc"),
        fake_home.join(".bashrc"),
        repo.clone(),
        repo.join(".git"),
        repo.join(".git/hooks"),
        repo.join(".github"),
        repo.join(".github/workflows"),
        repo.join("CLAUDE.md"),
        repo.join("AGENTS.md"),
        repo.join("package.json"),
        link_to_home,
        link_to_repo,
    ];

    for limits in ["", r#","limits":{"addressSpace":2147483648}"#] {
        let make_cmd = |write_path: &Path| {
            let mf = repo.join("manifest.json");
            let grant = format!(
                r#"{{"read":[],"write":["{}"],"env":[],"net":false}}"#,
                write_path.display()
            );
            fs::write(
                &mf,
                format!(
                    r#"{{"processes":[{{"name":"echo","program":"echo.ts","boxes":["probe"]}}],"boxes":[{}]{limits}}}"#,
                    box_entry("probe", probe_box(), &grant)
                ),
            )
            .unwrap();
            let mut cmd = Command::new(BOX);
            cmd.arg("host")
                .arg(&mf)
                .current_dir(&repo)
                .env("HOME", &fake_home);
            cmd
        };

        for bad_path in &blocked {
            assert_host_refused(make_cmd(bad_path), "the write path");
        }

        // Control manifests on dedicated `repo/data` and `fake_home/data` serve cleanly.
        for allowed_data in [repo.join("data"), fake_home.join("data")] {
            let mut session = HostSession::start(make_cmd(&allowed_data));
            assert_eq!(session.ask(1, "echo", "9"), r#"{"id":1,"reply":10}"#);
            assert_eq!(session.finish().0, Some(0));
        }
    }
}

fn generate_test_ca_and_localhost_cert(dir: &Path) -> (PathBuf, Arc<rustls::ServerConfig>) {
    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_pem = dir.join("srv.pem");
    let ext = dir.join("ext.cnf");
    fs::write(
        &ext,
        "basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n",
    )
    .unwrap();

    let run_ossl = |args: &[&str]| {
        let status = Command::new("openssl")
            .args(args)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "openssl {args:?} failed");
    };
    run_ossl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_pem.to_str().unwrap(),
        "-days",
        "2",
        "-subj",
        "/CN=TestCA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    run_ossl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-subj",
        "/CN=localhost",
    ]);
    run_ossl(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_pem.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        srv_pem.to_str().unwrap(),
        "-days",
        "2",
        "-extfile",
        ext.to_str().unwrap(),
    ]);

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&srv_pem)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_file(&srv_key).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    (ca_pem, Arc::new(server_cfg))
}

#[test]
fn host_brokers_https_and_http_with_edge_secrets_and_blocks_private_and_imds() {
    let canary = "canary-secret-token-9f8e7d6c5b4a";
    let cert_dir = fresh("tls-certs");
    let (ca_pem, server_cfg) = generate_test_ca_and_localhost_cert(&cert_dir);

    let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    let stop_tls = Arc::new(AtomicBool::new(false));
    let stop_tls_bg = Arc::clone(&stop_tls);
    let expected_auth = format!("authorization: Bearer {canary}");

    thread::spawn(move || {
        while !stop_tls_bg.load(Ordering::Relaxed) {
            let Ok((tcp, _)) = tls_listener.accept() else {
                break;
            };
            let cfg = Arc::clone(&server_cfg);
            let auth_line = expected_auth.clone();
            thread::spawn(move || {
                let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let hdr_end = loop {
                    let Ok(n) = stream.read(&mut chunk) else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
                let clen: usize = hdr_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while raw.len() < hdr_end + 4 + clen {
                    let Ok(n) = stream.read(&mut chunk) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                let body_in = String::from_utf8_lossy(&raw[hdr_end + 4..]).to_string();
                let first_line = hdr_str.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let saw_secret = hdr_str.lines().any(|l| l.eq_ignore_ascii_case(&auth_line));

                let resp = if path == "/redirect" {
                    "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n".to_string()
                } else if path == "/chunked" {
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n-world\r\n0\r\n\r\n".to_string()
                } else if path == "/bad-json" {
                    "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{broken".to_string()
                } else if path == "/wrong-shape" {
                    let b = r#"{"unexpected":true}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
                        b.len()
                    )
                } else if path == "/slow" {
                    thread::sleep(Duration::from_millis(600));
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow".to_string()
                } else {
                    let reply_json =
                        format!(r#"{{"authed":{saw_secret},"echoLen":{}}}"#, body_in.len());
                    format!(
                        "HTTP/1.1 200 OK\r\nX-Check: passed\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply_json}",
                        reply_json.len()
                    )
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    let dir = fresh("http-broker");
    let broker_ts = r#"type JsonBody = { authed: boolean; echoLen: number };
type CallSpec = {
  origin: string;
  method: "GET" | "POST";
  path: string;
  headers?: [string, string][];
  json?: { hello: string };
  parse?: "text" | "json";
};
type In =
  | { from: "caller"; msg: CallSpec | "box_pid" }
  | { from: "box"; tag: number; ok: number }
  | { from: "box"; tag: number; error: string; code?: string; text?: string }
  | { from: "http"; tag: number; ok: { status: number; headers: [string, string][]; body: string | JsonBody } }
  | { from: "http"; tag: number; error: string };
export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg === "box_pid") {
      return [state + 1, { ask: { box: "probe", fn: "pid", args: [], tag: state } }];
    }
    const c = msg.msg;
    return [state + 1, { http: { origin: c.origin, method: c.method, path: c.path, headers: c.headers, json: c.json, parse: c.parse, tag: state } }];
  }
  return [state, { reply: msg }];
}
"#;
    let echo_ts = r#"export const start = 0;
export function handle(state: number, msg: { from: "caller"; msg: number }) {
  return [state + 1, { reply: msg.msg + 100 }];
}
"#;
    fs::write(dir.join("broker.ts"), broker_ts).unwrap();
    fs::write(dir.join("echo.ts"), echo_ts).unwrap();

    let mf = dir.join("manifest.json");
    fs::write(
        &mf,
        format!(
            r#"{{
  "processes": [
    {{ "name": "broker", "program": "broker.ts", "boxes": ["probe"], "http": ["api", "publicOnly", "imds4", "imds6"] }},
    {{ "name": "echo", "program": "echo.ts", "boxes": [] }}
  ],
  "boxes": [
    {}
  ],
  "http": [
    {{
      "name": "api",
      "origin": "https://localhost:{tls_port}",
      "headers": {{ "Authorization": {{ "env": "SECRET_API_KEY", "prefix": "Bearer " }} }},
      "allowPrivate": true
    }},
    {{
      "name": "publicOnly",
      "origin": "https://localhost:{tls_port}",
      "allowPrivate": false
    }},
    {{
      "name": "imds4",
      "origin": "http://169.254.169.254",
      "allowPrivate": true
    }},
    {{
      "name": "imds6",
      "origin": "http://[fd00:ec2::254]",
      "allowPrivate": true
    }}
  ],
  "limits": {{ "deadline": 300, "waiting": 2, "addressSpace": 2147483648 }}
}}"#,
            box_entry(
                "probe",
                probe_box(),
                r#"{"read":[],"write":[],"env":[],"net":false}"#
            )
        ),
    )
    .unwrap();

    // Missing secret env var refuses host startup with status 2 and prints no secret.
    let mut missing_cmd = Command::new(BOX);
    missing_cmd
        .arg("host")
        .arg(&mf)
        .env_remove("SECRET_API_KEY");
    assert_host_refused(missing_cmd, "SECRET_API_KEY");

    // Start host with SECRET_API_KEY and SSL_CERT_FILE.
    let mut cmd = Command::new(BOX);
    cmd.arg("host")
        .arg(&mf)
        .env("SECRET_API_KEY", canary)
        .env("SSL_CERT_FILE", &ca_pem);
    let mut session = HostSession::start(cmd);

    // Check /proc/<box_pid>/environ and /proc/<engine_pid>/environ hold NO secret canary!
    let pid_line = session.ask(1, "broker", r#""box_pid""#);
    let box_pid: u32 = pid_line
        .split(r#""ok":"#)
        .nth(1)
        .unwrap()
        .trim_end_matches('}')
        .parse()
        .unwrap();
    let host_pid = session.child.id();
    let children =
        fs::read_to_string(format!("/proc/{host_pid}/task/{host_pid}/children")).unwrap();
    for child_pid in children.split_whitespace() {
        let env_bytes = fs::read(format!("/proc/{child_pid}/environ")).unwrap();
        let env_str = String::from_utf8_lossy(&env_bytes);
        assert!(
            !env_str.contains(canary),
            "secret leaked into child pid {child_pid} (box_pid={box_pid})"
        );
    }

    // 1. Authenticated TLS POST with JSON request + crossing-checked JSON response.
    let ok_reply = session.ask(
        2,
        "broker",
        r#"{"origin":"api","method":"POST","path":"/v1/run","headers":[["X-Req","1"]],"json":{"hello":"world"},"parse":"json"}"#,
    );
    assert!(ok_reply.contains(r#""status":200"#), "{ok_reply}");
    assert!(
        ok_reply.contains(r#""body":{"authed":true,"echoLen":17}"#),
        "{ok_reply}"
    );
    assert!(!ok_reply.contains(canary));

    // 2. Overriding Authorization (case-insensitive) or Host -> forbidden_header.
    let override_reply = session.ask(
        3,
        "broker",
        r#"{"origin":"api","method":"GET","path":"/","headers":[["authorization","Bearer evil"]]}"#,
    );
    assert!(
        override_reply.contains(r#""error":"forbidden_header""#),
        "{override_reply}"
    );

    // 3. Ungranted origin -> no_origin.
    let no_origin = session.ask(
        4,
        "broker",
        r#"{"origin":"unknown","method":"GET","path":"/"}"#,
    );
    assert!(no_origin.contains(r#""error":"no_origin""#), "{no_origin}");

    // 4. Path traversal -> bad_path.
    let bad_path = session.ask(
        5,
        "broker",
        r#"{"origin":"api","method":"GET","path":"/v1/../secret"}"#,
    );
    assert!(bad_path.contains(r#""error":"bad_path""#), "{bad_path}");

    // 5. 302 redirect to IMDS is NOT followed; returned as ok with status 302.
    let redir = session.ask(
        6,
        "broker",
        r#"{"origin":"api","method":"GET","path":"/redirect"}"#,
    );
    assert!(redir.contains(r#""status":302"#), "{redir}");

    // 6. Chunked transfer-encoding decoded cleanly.
    let chunked = session.ask(
        7,
        "broker",
        r#"{"origin":"api","method":"GET","path":"/chunked"}"#,
    );
    assert!(
        chunked.contains(r#""status":200"#) && chunked.contains(r#""body":"hello-world""#),
        "{chunked}"
    );

    // 7. Invalid JSON under parse:"json" -> bad_json; schema mismatch -> bad_answer.
    let bad_json = session.ask(
        8,
        "broker",
        r#"{"origin":"api","method":"GET","path":"/bad-json","parse":"json"}"#,
    );
    assert!(bad_json.contains(r#""error":"bad_json""#), "{bad_json}");

    let wrong_shape = session.ask(
        9,
        "broker",
        r#"{"origin":"api","method":"GET","path":"/wrong-shape","parse":"json"}"#,
    );
    assert!(
        wrong_shape.contains(r#""error":"bad_answer""#),
        "{wrong_shape}"
    );

    // 8. Post-DNS private blocking (`allowPrivate: false`) and unconditional IMDS blocking (`allowPrivate: true`).
    for origin_name in ["publicOnly", "imds4", "imds6"] {
        let blocked = session.ask(
            10,
            "broker",
            &format!(r#"{{"origin":"{origin_name}","method":"GET","path":"/"}}"#),
        );
        assert!(
            blocked.contains(r#""error":"blocked_address""#),
            "{origin_name}: {blocked}"
        );
    }

    // 9. Slow HTTP call times out without stalling honest neighbour `echo`, and waiting cap returns `http_busy`.
    session.send(
        20,
        "broker",
        r#"{"origin":"api","method":"GET","path":"/slow"}"#,
    );
    session.send(
        21,
        "broker",
        r#"{"origin":"api","method":"GET","path":"/slow"}"#,
    );
    session.send(
        22,
        "broker",
        r#"{"origin":"api","method":"GET","path":"/slow"}"#,
    );
    // Neighbour `echo` answers immediately while `broker` HTTP calls are in flight!
    let mut got_echo = false;
    let mut replies = Vec::new();
    session.send(23, "echo", "5");
    for _ in 0..4 {
        let r = session.read_reply();
        if r == r#"{"id":23,"reply":105}"# {
            got_echo = true;
        }
        replies.push(r);
    }
    assert!(got_echo, "{replies:?}");
    assert!(
        replies.iter().any(|r| r.contains(r#""error":"http_busy""#)),
        "{replies:?}"
    );
    assert!(
        replies.iter().any(|r| r.contains(r#""error":"timeout""#)),
        "{replies:?}"
    );

    let (code, stderr) = session.finish();
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains(canary));

    // 10. Without SSL_CERT_FILE, untrusted TLS certificate fails with `network_error`.
    let mut untrusted_cmd = Command::new(BOX);
    untrusted_cmd
        .arg("host")
        .arg(&mf)
        .env("SECRET_API_KEY", canary)
        .env_remove("SSL_CERT_FILE");
    let mut untrusted = HostSession::start(untrusted_cmd);
    let tls_err = untrusted.ask(1, "broker", r#"{"origin":"api","method":"GET","path":"/"}"#);
    assert!(tls_err.contains(r#""error":"network_error""#), "{tls_err}");
    assert_eq!(untrusted.finish().0, Some(0));

    stop_tls.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(("127.0.0.1", tls_port));
}
