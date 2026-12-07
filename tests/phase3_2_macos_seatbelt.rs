#[path = "../src/bin/tts-box/sandbox/seatbelt.rs"]
mod seatbelt;

#[cfg(target_os = "macos")]
mod live {
    use std::fs;
    use std::net::TcpListener;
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

    fn run(folder: &Path, flags: &[&str], script: &str) -> Output {
        let node = Command::new("node")
            .args(["-p", "process.execPath"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(node.status.success());
        Command::new(BOX)
            .arg("run")
            .arg(std::process::id().to_string())
            .arg(folder)
            .args(flags)
            .arg("--")
            .arg(String::from_utf8(node.stdout).unwrap().trim())
            .args(["-e", script])
            .env("HOME", folder.join("../home"))
            .env("SEATBELT_TEST_SECRET", "probe")
            .stdin(Stdio::null())
            .output()
            .unwrap()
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
        for name in ["--memory", "--address-space", "--tasks", "--cpu-weight"] {
            let out = run(
                &tmp.0,
                &[&format!("{name}=64")],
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
fs.unlinkSync('../data/allowed');
assert.throws(() => child.execFileSync(process.execPath, ['--version']), denied);
const server = net.createServer();
server.once('error', err => {
  assert.match(err.code, denied.code);
  console.log('confined');
});
server.listen(0, '127.0.0.1', () => {
  server.close();
  assert.fail('unexpected bind');
});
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
}
