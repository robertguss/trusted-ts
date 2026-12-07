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
    let doctor = Command::new(&probe)
        .args(["without-seccomp", BOX, "doctor", "--json"])
        .arg(project.manifest("container", GRANT))
        .output()
        .unwrap();
    assert_eq!(doctor.status.code(), Some(1), "{}", stderr(&doctor));
    assert!(String::from_utf8_lossy(&doctor.stdout).contains("seccomp=unavailable"));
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
fn host_uses_the_node_selected_during_guard_validation() {
    let project = Project::new();
    let bin = project.0.join("bin");
    fs::create_dir(&bin).unwrap();
    fs::create_dir_all(project.0.join("lib/node_modules/npm")).unwrap();
    let shim = bin.join("node");
    fs::write(
        &shim,
        r#"#!/bin/sh
test -z "${NODE_OPTIONS:-}" || exit 10
test ! -e "$TTS_TEST_MARK" || exit 11
: > "$TTS_TEST_MARK"
exec "$TTS_TEST_NODE" "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    let mark = project.0.join("probed");
    let path = project.manifest("container", GRANT);
    let out = no_systemd(BOX, &path)
        .env(
            "PATH",
            std::env::join_paths([bin, PathBuf::from("/usr/bin")]).unwrap(),
        )
        .env("TTS_TEST_MARK", &mark)
        .env("TTS_TEST_NODE", node())
        .env("NODE_OPTIONS", "--invalid-for-node")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(mark.is_file());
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

#[test]
fn simulator_rejects_invalid_resource_bounds_like_the_host() {
    let project = Project::new();
    let manifest = project.0.join("manifest.json");
    fs::write(
        project.0.join("strict.ts"),
        "export const start = 0; export function handle(s: number, msg: { from: \"caller\"; msg: number }) { return [s, { reply: msg.msg }]; }",
    ).unwrap();
    for limit in [
        r#""memory":0"#,
        r#""tasks":-1"#,
        r#""cpuWeight":10001"#,
        r#""descriptors":"64""#,
        r#""addressSpace":false"#,
    ] {
        fs::write(
            &manifest,
            format!(r#"{{"processes":[{{"name":"actor","program":"strict.ts"}}],"limits":{{"resourceMode":"container",{limit}}}}}"#),
        )
        .unwrap();
        for (program, args) in [
            (BOX, &["host"][..]),
            (env!("CARGO_BIN_EXE_tts"), &["sim", "--seeds=1..1"][..]),
        ] {
            let out = Command::new(program)
                .args(args)
                .arg(&manifest)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "{limit}: {}", stderr(&out));
            assert!(stderr(&out).contains("limit"), "{limit}: {}", stderr(&out));
        }
    }
}

#[test]
fn direct_cgroup_is_removed_after_host_sigkill() {
    const NESTED: &str = "TTS_TEST_DELEGATED_SCOPE";
    const ROOT: &str = "TTS_DELEGATED_CGROUP_ROOT";
    if std::env::var_os(NESTED).is_none() {
        if !Command::new("systemctl")
            .args(["--user", "show", "-p", "Version", "--value"])
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
        {
            eprintln!("delegated scope fixture requires a user systemd manager");
            return;
        }
        let uuid = fs::read_to_string("/proc/sys/kernel/random/uuid").unwrap();
        let unit = format!("tts-cgroup-test-{}.scope", uuid.trim());
        let result = Command::new("timeout")
            .args(["--kill-after=5s", "30s", "systemd-run"])
            .arg(format!("--unit={unit}"))
            .args([
                "--user",
                "--scope",
                "--quiet",
                "-p",
                "Delegate=yes",
                "--",
                "/bin/sh",
                "-ec",
                r#"
scope="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
test "${scope##*/}" = "$TTS_TEST_DELEGATED_SCOPE"
mkdir "$scope/manager"
echo $$ > "$scope/manager/cgroup.procs"
# A transient scope can still contain a setup process. The kernel accepts
# domain controllers only once the scope itself has no tasks.
attempt=0
until echo '+memory +pids' > "$scope/cgroup.subtree_control"; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 50 ]; then
    cat "$scope/cgroup.procs" "$scope/cgroup.controllers" >&2
    exit 1
  fi
  sleep 0.1
done
exec "$1" --exact direct_cgroup_is_removed_after_host_sigkill --nocapture
"#,
                "delegated-scope",
            ])
            .arg(std::env::current_exe().unwrap())
            .env(NESTED, &unit)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{} {}",
            String::from_utf8_lossy(&result.stdout),
            stderr(&result)
        );
        return;
    }

    let group_for = |pid| {
        let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
        let group = text
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
            .unwrap();
        Path::new("/sys/fs/cgroup").join(group)
    };
    let manager = group_for(id());
    let unit = std::env::var(NESTED).unwrap();
    assert!(unit.starts_with("tts-cgroup-test-") && unit.ends_with(".scope"));
    assert_eq!(manager.file_name().unwrap(), "manager");
    assert_eq!(
        manager.parent().unwrap().file_name().unwrap().to_str(),
        Some(unit.as_str())
    );
    let project = Project::new();
    let path = project.manifest("cgroup", GRANT);
    let text = fs::read_to_string(&path)
        .unwrap()
        .replace(r#""tasks":2"#, r#""tasks":64"#);
    fs::write(&path, text).unwrap();
    fs::write(
        project.0.join("box/entry.mjs"),
        r#"
import { createInterface } from "node:readline";
for await (const line of createInterface({input: process.stdin})) {
  console.log(JSON.stringify({id: JSON.parse(line).id, reply: String(process.pid)}));
}
"#,
    )
    .unwrap();

    let policy_root = manager.parent().unwrap();
    // A fresh manager with default resource knobs is not an attestation
    // that sibling placement preserves policy. Only the exact root opts in.
    for selected in [None, Some(manager.as_path()), policy_root.parent()] {
        let mut launch = Command::new(BOX);
        launch.env_remove(ROOT);
        if let Some(selected) = selected {
            launch.env(ROOT, selected);
        }
        let refused = launch
            .arg("host")
            .arg(&path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
        assert!(
            stderr(&refused).contains("no Linux resource mode"),
            "{}",
            stderr(&refused)
        );
    }
    let mut host = Command::new(BOX)
        .env(ROOT, policy_root)
        .arg("host")
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        host.stdin.as_mut().unwrap(),
        r#"{{"id":1,"op":"send","to":"actor","msg":{{"probe":"pid"}}}}"#
    )
    .unwrap();
    let mut answer = String::new();
    BufReader::new(host.stdout.take().unwrap())
        .read_line(&mut answer)
        .unwrap();
    let pid = answer
        .split_once(r#""ok":""#)
        .and_then(|(_, tail)| tail.split('"').next())
        .unwrap()
        .parse::<u32>()
        .unwrap();
    let leaf = group_for(pid);
    assert_eq!(leaf.parent(), Some(policy_root));
    assert_eq!(
        fs::read_to_string(leaf.join("pids.max")).unwrap().trim(),
        "64"
    );
    assert_eq!(
        fs::read_to_string(leaf.join("memory.max")).unwrap().trim(),
        "1073741824"
    );
    host.kill().unwrap();
    host.wait().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while leaf.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(!leaf.exists(), "orphaned cgroup {}", leaf.display());

    assert_eq!(group_for(id()), manager);
    // The owner removes the leaf before it exits its own manager cgroup.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let own_pid = id().to_string();
    loop {
        let members = fs::read_to_string(manager.join("cgroup.procs")).unwrap();
        if members.trim() == own_pid {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "manager still contains {members}"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    fs::write(manager.join("pids.max"), "256").unwrap();
    let refused = Command::new(BOX)
        .env(ROOT, policy_root)
        .arg("host")
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
    assert!(
        stderr(&refused).contains("no Linux resource mode"),
        "{}",
        stderr(&refused)
    );
}

#[test]
fn container_mode_guards_live_manager_paths_and_refuses_bad_replies() {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixListener;
    let project = Project::new();
    let runtime = project.0.join("runtime");
    let bin = project.0.join("bin");
    let units = project.0.join("custom-units");
    for dir in [runtime.join("systemd"), bin.clone(), units.clone()] {
        fs::create_dir_all(dir).unwrap();
    }
    // Coverage builds can put the fixture beyond sockaddr_un's path limit.
    let dir = fs::File::open(runtime.join("systemd")).unwrap();
    let _socket = UnixListener::bind(format!("/proc/self/fd/{}/private", dir.as_raw_fd())).unwrap();
    let ctl = bin.join("systemctl");
    let grant = format!(
        r#"{{"write":["{}"],"read":[],"env":[],"net":false}}"#,
        units.display()
    );
    let path = project.manifest("container", &grant);
    for (response, expected) in [
        (units.to_str().unwrap(), "the write path"),
        ("relative", "does not report its unit folders"),
    ] {
        fs::write(&ctl, format!("#!/bin/sh\nprintf '%s\\n' '{response}'\n")).unwrap();
        fs::set_permissions(&ctl, fs::Permissions::from_mode(0o755)).unwrap();
        let out = no_systemd(BOX, &path)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
        assert!(stderr(&out).contains(expected), "{}", stderr(&out));
    }
}

#[test]
fn container_mode_guards_outer_cgroup_and_user_units_without_a_bus() {
    let project = Project::new();
    let config = project.0.join("config");
    let data = project.0.join("data");
    let runtime = project.0.join("runtime");
    for guarded in [
        PathBuf::from("/sys/fs/cgroup"),
        config.join("systemd/user"),
        data.join("systemd/user"),
        runtime.join("systemd/transient"),
    ] {
        fs::create_dir_all(&guarded).unwrap();
        let grant = format!(
            r#"{{"read":[],"write":["{}"],"env":[],"net":false}}"#,
            guarded.display()
        );
        let path = project.manifest("container", &grant);
        let out = no_systemd(BOX, &path)
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_DATA_HOME", &data)
            .env("XDG_RUNTIME_DIR", &runtime)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(stderr(&out).contains("the write path"), "{}", stderr(&out));
    }
}
