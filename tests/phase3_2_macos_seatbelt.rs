#[path = "../src/bin/tts-box/sandbox/seatbelt.rs"]
mod seatbelt;

#[cfg(target_os = "macos")]
mod live {
    use std::fs;
    use std::io;
    use std::net::TcpListener;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BOX: &str = env!("CARGO_BIN_EXE_tts-box");
    const DETAIL: &str = "macos-seatbelt (local sandbox: FS/net/no-fork enforced; no Linux cgroup v2 or seccomp-BPF)";

    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "tts-seatbelt-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn launcher(parent: u32, folder: &Path, flags: &[&str]) -> Command {
        let mut cmd = Command::new(BOX);
        cmd.arg("run")
            .arg(parent.to_string())
            .arg(folder)
            .args(flags)
            .arg("--")
            .env("HOME", folder.join("../home"))
            .env("SEATBELT_TEST_SECRET", "probe")
            .stdin(Stdio::null());
        cmd
    }

    fn node_run(folder: &Path, flags: &[&str], script: &str) -> Command {
        let node = Command::new("node")
            .args(["-p", "process.execPath"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(node.status.success());
        let mut cmd = launcher(std::process::id(), folder, flags);
        cmd.arg(String::from_utf8(node.stdout).unwrap().trim())
            .args(["-e", script]);
        cmd
    }

    fn run(folder: &Path, flags: &[&str], script: &str) -> Output {
        node_run(folder, flags, script).output().unwrap()
    }

    fn success(out: Output, expected: &str) {
        assert!(
            out.status.success(),
            "status {}\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim_end(), expected);
    }

    #[test]
    fn status_doctor_and_raw_limit_refusals() {
        let status = Command::new(BOX).arg("status").output().unwrap();
        assert!(status.status.success() && status.stderr.is_empty());
        let stdout = String::from_utf8(status.stdout).unwrap();
        assert!(stdout.starts_with("sandbox macos-seatbelt\n"));
        assert!(stdout.lines().skip(1).any(|line| line == "read /usr/lib"));
        for line in stdout.lines().skip(1) {
            assert!(Path::new(line.strip_prefix("read ").unwrap()).exists());
        }
        let doctor = Command::new(BOX)
            .args(["doctor", "--json"])
            .output()
            .unwrap();
        assert!(
            doctor.status.success() && doctor.stderr.is_empty(),
            "{doctor:?}"
        );
        let report = String::from_utf8(doctor.stdout).unwrap();
        assert!(report.contains(r#""ok":true"#), "{report}");
        assert!(
            report.contains(&format!(
                r#""name":"sandbox","ok":true,"detail":"{DETAIL}""#
            )),
            "{report}"
        );
        let tmp = Temp::new();
        for name in [
            "--memory",
            "--address-space",
            "--tasks",
            "--cpu-weight",
            "--min-landlock-abi",
        ] {
            let value = if name == "--min-landlock-abi" { 4 } else { 64 };
            let out = run(
                &tmp.0,
                &[&format!("{name}={value}")],
                "console.log('unexpected')",
            );
            assert_eq!(out.status.code(), Some(2), "{out:?}");
            assert!(out.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&out.stderr)
                    .contains(&format!("{name} is unavailable in macos-seatbelt"))
            );
        }
    }

    #[test]
    fn denies_ungranted_files_processes_and_sockets() {
        let tmp = Temp::new();
        let folder = tmp.0.join("box-\"quoted\"");
        let writable = tmp.0.join("data");
        fs::create_dir(&folder).unwrap();
        fs::create_dir(&writable).unwrap();
        let secret = tmp.0.join("home/.ssh/probe");
        fs::create_dir_all(secret.parent().unwrap()).unwrap();
        fs::write(&secret, "outside").unwrap();
        std::os::unix::fs::symlink(&secret, folder.join("linked-secret")).unwrap();
        fs::write(folder.join("allowed"), "inside").unwrap();
        let flags = [format!("--write={}", writable.display())];
        let flags: Vec<_> = flags.iter().map(String::as_str).collect();
        success(
            run(
                &folder,
                &flags,
                r#"
const assert = require('node:assert/strict');
const fs = require('node:fs');
const child = require('node:child_process');
const net = require('node:net');
const denied = { code: /^(EPERM|EACCES)$/ };
assert.equal(process.env.HOME, undefined);
assert.equal(process.env.SEATBELT_TEST_SECRET, undefined);
assert.equal(fs.readFileSync('allowed', 'utf8'), 'inside');
assert.throws(() => fs.readFileSync('../home/.ssh/probe'), denied);
assert.throws(() => fs.readFileSync('linked-secret'), denied);
assert.throws(() => fs.writeFileSync('../home/.ssh/probe', 'changed'), denied);
assert.throws(() => fs.writeFileSync('workspace', 'new'), denied);
fs.writeFileSync('../data/allowed', 'granted');
assert.equal(fs.readFileSync('../data/allowed', 'utf8'), 'granted');
assert.throws(() => fs.chmodSync('../data/allowed', 0o755), denied);
assert.throws(() => fs.utimesSync('../data/allowed', 0, 0), denied);
fs.unlinkSync('../data/allowed');
assert.throws(() => child.execFileSync(process.execPath, ['--version']), denied);
function deniedBind(open) {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    open(server, () => server.close(resolve));
  });
}
(async () => {
  await assert.rejects(deniedBind((s, cb) => s.listen(0, '127.0.0.1', cb)), denied);
  await assert.rejects(deniedBind((s, cb) => s.listen('../data/box.sock', cb)), denied);
  console.log('confined');
})().catch(err => { console.error(err); process.exitCode = 1; });
"#,
            ),
            "confined",
        );
        assert_eq!(fs::read_to_string(secret).unwrap(), "outside");
    }

    #[test]
    fn permits_only_the_granted_tcp_destination() {
        let tmp = Temp::new();
        let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
        let denied = TcpListener::bind("127.0.0.1:0").unwrap();
        let good = allowed.local_addr().unwrap().port();
        let bad = denied.local_addr().unwrap().port();
        let script = format!(
            r#"
const net = require('node:net');
const assert = require('node:assert/strict');
const open = net.connect({good}, '127.0.0.1');
open.setTimeout(2000, () => assert.fail('granted port timed out'));
open.on('connect', () => {{
  open.destroy();
  const blocked = net.connect({bad}, '127.0.0.1');
  blocked.setTimeout(2000, () => assert.fail('ungranted port timed out'));
  blocked.on('error', err => {{
    assert.match(err.code, /^(EPERM|EACCES)$/);
    console.log('scoped');
  }});
  blocked.on('connect', () => {{
    blocked.destroy();
    assert.fail('unexpected connect');
  }});
}});
"#
        );
        success(
            run(&tmp.0, &[&format!("--connect-tcp={good}")], &script),
            "scoped",
        );
    }

    #[test]
    fn enforces_tcp_bind_net_listen_and_install_grants() {
        let tmp = Temp::new();
        let outgoing = TcpListener::bind("127.0.0.1:0").unwrap();
        outgoing.set_nonblocking(true).unwrap();
        let remote = outgoing.local_addr().unwrap().port();
        let preferred = TcpListener::bind("127.0.0.1:0").unwrap();
        let local = preferred.local_addr().unwrap().port();
        drop(preferred);
        let scoped = format!("--bind-tcp={local}");
        for (flags, connect, bind, scoped_bind) in [
            (&[scoped.as_str()][..], false, true, true),
            (&["--net"][..], true, false, false),
            (&["--net", "--listen"][..], true, true, false),
            (&["--install"][..], false, false, false),
        ] {
            let port = if scoped_bind { local } else { 0 };
            let script = format!(
                r#"
const net = require('node:net');
const assert = require('node:assert/strict');
const denied = {{ code: /^(EPERM|EACCES)$/ }};
function connect() {{
  return new Promise((resolve, reject) => {{
    const socket = net.connect({remote}, '127.0.0.1');
    socket.once('error', reject);
    socket.setTimeout(2000, () => {{ socket.destroy(); reject(new Error('connect timed out')); }});
    socket.once('connect', () => {{ socket.destroy(); resolve(); }});
  }});
}}
function bind(port) {{
  return new Promise((resolve, reject) => {{
    const server = net.createServer();
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => server.close(resolve));
  }});
}}
(async () => {{
  if ({connect}) await connect();
  else await assert.rejects(connect(), denied);
  if ({bind}) await bind({port});
  else await assert.rejects(bind({port}), denied);
  if ({scoped_bind}) await assert.rejects(bind({remote}), denied);
  console.log('network policy enforced');
}})().catch(err => {{ console.error(err); process.exitCode = 1; }});
"#
            );
            success(run(&tmp.0, flags, &script), "network policy enforced");
        }
    }

    #[test]
    fn clears_inherited_descriptors_and_enforces_parent_and_resource_limits() {
        let tmp = Temp::new();
        let inherited = fs::File::open("/dev/null").unwrap();
        let fd = inherited.as_raw_fd();
        let mut cmd = node_run(
            &tmp.0,
            &[],
            r#"
const assert = require('node:assert/strict');
const fs = require('node:fs');
assert.throws(() => fs.fstatSync(199), { code: 'EBADF' });
console.log('descriptor closed');
"#,
        );
        // SAFETY: The source descriptor stays open through spawn. The child callback only calls dup2 and reads errno.
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(fd, 199) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        success(cmd.output().unwrap(), "descriptor closed");
        let mismatch = launcher(std::process::id() + 1, &tmp.0, &[])
            .args(["/bin/bash", "--noprofile", "--norc", "-c", "exit 0"])
            .output()
            .unwrap();
        assert_eq!(mismatch.status.code(), Some(2), "{mismatch:?}");
        assert!(
            String::from_utf8_lossy(&mismatch.stderr)
                .contains("parent pid changed or does not match")
        );

        success(
            run(
                &tmp.0,
                &["--descriptors=24"],
                r#"
const assert = require('node:assert/strict');
const fs = require('node:fs');
const open = [];
assert.throws(() => {
  for (let i = 0; i < 24; i++) open.push(fs.openSync('/dev/null', 'r'));
}, { code: 'EMFILE' });
for (const fd of open) fs.closeSync(fd);
console.log('descriptor limit enforced');
"#,
            ),
            "descriptor limit enforced",
        );
        let core = launcher(std::process::id(), &tmp.0, &[])
            .args(["/bin/bash", "--noprofile", "--norc", "-c", "ulimit -c"])
            .output()
            .unwrap();
        success(core, "0");
    }

    #[test]
    fn refuses_writes_to_dyld_search_paths() {
        let tmp = Temp::new();
        let guarded = tmp.0.join("libraries");
        fs::create_dir(&guarded).unwrap();
        fs::create_dir(tmp.0.join("box")).unwrap();
        let stamp = "0".repeat(64);
        fs::write(tmp.0.join("box.stamp"), format!("{stamp}\n")).unwrap();
        fs::write(
            tmp.0.join("actor.ts"),
            "export const start = 0; export function handle(state: number, msg: { from: \"caller\", msg: number }) { return [state, { reply: msg.msg }]; }",
        ).unwrap();
        let manifest = tmp.0.join("manifest.json");
        fs::write(
            &manifest,
            format!(r#"{{"processes":[{{"name":"actor","program":"actor.ts"}}],"boxes":[{{"name":"test","folder":"box","lockfile":"{stamp}","grant":{{"read":[],"write":["libraries"],"env":[],"net":false}}}}]}}"#),
        ).unwrap();
        for var in [
            "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH",
            "DYLD_FALLBACK_LIBRARY_PATH",
        ] {
            let out = Command::new(BOX)
                .arg("host")
                .arg(&manifest)
                .env(var, &guarded)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "{var}: {out:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("the write path") && stderr.contains("libraries"),
                "{var}: {stderr}"
            );
        }
    }
}
