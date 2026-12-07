#![cfg(target_os = "linux")]

#[path = "common/boxes.rs"]
mod fixtures;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio, id};

use fixtures::{BOX, fresh, node};

const STAMP: &str = "0000000000000000000000000000000000000000000000000000000000000000";

struct Project(PathBuf);

impl Project {
    fn new() -> Self {
        let dir = fresh("linux-portability");
        fs::create_dir(dir.join("box")).unwrap();
        fs::write(dir.join("box.stamp"), format!("{STAMP}\n")).unwrap();
        fs::write(
            dir.join("box/entry.mjs"),
            r#"import { createInterface } from "node:readline";
for await (const line of createInterface({ input: process.stdin })) {
  const { id } = JSON.parse(line);
  process.stdout.write(JSON.stringify({ id, reply: process.env.UV_THREADPOOL_SIZE }) + "\n");
}
"#,
        )
        .unwrap();
        fs::write(
            dir.join("actor.ts"),
            r#"export const start = 0;
type In =
  | { from: "caller"; msg: { probe: string } }
  | { from: "box"; tag: number; ok: string }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };
export function handle(state: number, msg: In) {
  if (msg.from === "caller") return [state, { ask: { box: "test", fn: msg.msg.probe, args: [], tag: state } }];
  return [state, { reply: msg }];
}
"#,
        )
        .unwrap();
        Self(dir)
    }

    fn manifest(&self, mode: &str, grant: &str) -> PathBuf {
        let file = self.0.join("manifest.json");
        fs::write(
            &file,
            format!(
                r#"{{"processes":[{{"name":"actor","program":"actor.ts","boxes":["test"]}}],
            "boxes":[{{"name":"test","folder":"box","lockfile":"{STAMP}","grant":{grant}}}],
            "limits":{{"resourceMode":"{mode}","tasks":2}}}}"#,
            ),
        )
        .unwrap();
        file
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const GRANT: &str = r#"{"read":[],"write":[],"env":[],"net":false}"#;

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn no_systemd(program: &str, path: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .args(["host"])
        .arg(path)
        .env("XDG_RUNTIME_DIR", "")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .stdin(Stdio::null());
    command
}

#[test]
fn explicit_container_bounds_allow_a_live_box_without_user_systemd() {
    let project = Project::new();
    let path = project.manifest("container", GRANT);
    let mut child = Command::new("timeout");
    child
        .args(["15", BOX, "host"])
        .arg(path)
        .env("XDG_RUNTIME_DIR", "")
        .env_remove("DBUS_SESSION_BUS_ADDRESS");
    let mut child = child
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap());
    writeln!(
        input,
        r#"{{"id":1,"op":"send","to":"actor","msg":{{"probe":"pool"}}}}"#
    )
    .unwrap();
    let mut reply = String::new();
    lines.read_line(&mut reply).unwrap();
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(reply.contains(r#""ok":"2""#), "{reply}");
}

#[test]
fn bare_metal_auto_without_resource_controllers_refuses() {
    let project = Project::new();
    let path = project.manifest("auto", GRANT);
    let diagnostic = Command::new(BOX)
        .args(["doctor", "--json"])
        .env("XDG_RUNTIME_DIR", "")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    let detail = String::from_utf8(diagnostic.stdout).unwrap();
    if detail.contains("mode=direct-cgroup") || detail.contains("mode=container") {
        eprintln!("requires bare metal without a delegated cgroup; doctor reported {detail}");
        return;
    }
    let out = no_systemd(BOX, &path).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("no Linux resource mode"),
        "{}",
        stderr(&out)
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn disabled_landlock_and_invalid_minimum_refuse_before_execution() {
    let project = Project::new();
    let probe = project.0.join("reach");
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/reach.c");
    assert!(
        Command::new("cc")
            .arg("-o")
            .arg(&probe)
            .arg(source)
            .status()
            .unwrap()
            .success()
    );
    let parent = id().to_string();
    let launch = ["run", &parent, project.0.to_str().unwrap()];
    let without = Command::new(&probe)
        .args(["without-landlock", BOX])
        .args(launch)
        .args(["--min-landlock-abi=1", "--", "/usr/bin/true"])
        .output()
        .unwrap();
    assert_eq!(without.status.code(), Some(2), "{}", stderr(&without));
    assert!(
        stderr(&without).contains("Landlock ABI 0"),
        "{}",
        stderr(&without)
    );
    for flags in [
        vec!["--min-landlock-abi=7"],
        vec!["--min-landlock-abi=0"],
        vec!["--min-landlock-abi=1", "--min-landlock-abi=2"],
    ] {
        let out = Command::new(BOX)
            .args(launch)
            .args(flags)
            .args(["--", "/usr/bin/true"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("--min-landlock-abi"),
            "{}",
            stderr(&out)
        );
    }
    let status = Command::new(BOX).arg("status").output().unwrap();
    let text = String::from_utf8(status.stdout).unwrap();
    let abi: i64 = text
        .lines()
        .next()
        .unwrap()
        .strip_prefix("landlock ")
        .unwrap()
        .parse()
        .unwrap();
    if (1..6).contains(&abi) {
        let out = Command::new(BOX)
            .args(launch)
            .args(["--min-landlock-abi=6", "--", "/usr/bin/true"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    }
}

#[test]
fn node_shim_resolves_and_guards_the_real_program() {
    let project = Project::new();
    let shims = project.0.join("shims");
    fs::create_dir(&shims).unwrap();
    let shim = project.0.join("mise");
    fs::write(&shim, "#!/bin/sh\nexec \"$TTS_TEST_NODE\" \"$@\"\n").unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&shim, shims.join("node")).unwrap();
    let search = std::env::join_paths([shims, PathBuf::from("/usr/bin")]).unwrap();
    let doctor = Command::new(BOX)
        .args(["doctor", "--json"])
        .env("PATH", &search)
        .env("TTS_TEST_NODE", node())
        .output()
        .unwrap();
    let report = String::from_utf8(doctor.stdout).unwrap();
    assert!(
        report.contains(&format!(r#""name":"node","ok":true,"detail":"{} "#, node())),
        "{report}"
    );
    for guarded in [&shim, Path::new(node())] {
        let grant = format!(
            r#"{{"read":[],"write":["{}"],"env":[],"net":false}}"#,
            guarded.display()
        );
        let path = project.manifest("container", &grant);
        let out = no_systemd(BOX, &path)
            .env("PATH", &search)
            .env("TTS_TEST_NODE", node())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(stderr(&out).contains("the write path"), "{}", stderr(&out));
    }
}

#[test]
fn launcher_clears_inherited_effective_permitted_and_ambient_capabilities() {
    let project = Project::new();
    // SAFETY: getuid and getgid read this process's credentials without pointers.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let out = Command::new("sudo")
        .args(["-n", "setpriv"])
        .args([format!("--reuid={uid}"), format!("--regid={gid}")])
        .args([
            "--clear-groups",
            "--inh-caps=+net_bind_service",
            "--ambient-caps=+net_bind_service",
            "/bin/sh",
            "-ec",
            r#"
test "$(awk '/^CapAmb:/ { print $2 }' /proc/$$/status)" = 0000000000000400
"$1" run "$$" "$2" --read=/proc/self/status -- /usr/bin/cat /proc/self/status
"#,
            "phase3-capabilities",
            BOX,
        ])
        .arg(&project.0)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let info = String::from_utf8(out.stdout).unwrap();
    for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        assert!(
            info.lines().any(|line| line
                .strip_prefix(field)
                .is_some_and(|v| v.trim() == "0000000000000000")),
            "{field}"
        );
    }
}
