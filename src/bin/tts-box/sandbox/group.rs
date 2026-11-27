use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use super::path::{links, settled};

const TREE: &str = "/sys/fs/cgroup";
const OWN: &str = "/proc/self/cgroup";

pub fn held(
    wanted: u64,
    tasks: Option<u64>,
    cpu_weight: Option<u64>,
) -> Result<[PathBuf; 2], String> {
    let text = fs::read_to_string(OWN).map_err(|error| format!("{OWN}: {error}"))?;
    let inner = text.lines().find_map(|line| line.strip_prefix("0::"));
    let inner = inner.ok_or("this process is in no control group of version 2")?;
    let folder = Path::new(TREE).join(inner.trim_start_matches('/'));
    // SAFETY: `sysconf(_SC_PAGESIZE)` is a pure thread-safe query of the kernel page size.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    let mut limits = vec![
        ("memory.max", wanted - wanted % page),
        ("memory.swap.max", 0),
    ];
    if let Some(tasks) = tasks {
        limits.push(("pids.max", tasks));
    }
    if let Some(weight) = cpu_weight {
        limits.push(("cpu.weight", weight));
    }
    for (file, needed) in limits {
        let path = folder.join(file);
        let held =
            fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        if held.trim() != needed.to_string() {
            let held = held.trim();
            return Err(format!("{}: holds {held}, not {needed}", path.display()));
        }
    }
    Ok([PathBuf::from(OWN), folder])
}

pub fn said(ended: ExitStatus, written: &[&[u8]]) -> String {
    let mut text = ended.to_string();
    for part in written {
        text.push(' ');
        text.push_str(&String::from_utf8_lossy(part));
    }
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn user(program: &str) -> Command {
    let mut command = Command::new(program);
    command.arg("--user");
    let named = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];
    if named.iter().all(|name| std::env::var_os(name).is_none()) {
        // SAFETY: `getuid()` is an infallible thread-safe read of the calling process's real UID.
        let uid = unsafe { libc::getuid() };
        let own = format!("/run/user/{uid}");
        command.env(named[0], own);
    }
    command
}

pub fn guarded() -> Result<Vec<PathBuf>, String> {
    let failed =
        |reason: String| format!("the user's systemd does not report its unit folders: {reason}");
    let mut asked = user("systemctl");
    asked.args(["show", "-p", "UnitPath", "--value"]);
    let output = asked.stdin(Stdio::null()).output();
    let output = output.map_err(|error| failed(format!("systemctl: {error}")))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let folders: Vec<&str> = text.split_whitespace().collect();
    let absolute = folders.iter().all(|folder| folder.starts_with('/'));
    if !output.status.success() || folders.is_empty() || !absolute {
        let written = [&output.stdout[..], &output.stderr];
        return Err(failed(said(output.status, &written)));
    }
    let mut kept = Vec::new();
    for folder in [TREE].into_iter().chain(folders) {
        links(Path::new(folder), &mut kept);
        kept.push(settled(Path::new(folder)));
    }
    Ok(kept)
}

pub fn scope(memory: u64, tasks: u64, cpu_weight: u64, program: &Path) -> Command {
    let mut command = user("systemd-run");
    command.args(["--scope", "-q", "--collect"]);
    command.arg("-p").arg(format!("MemoryMax={memory}"));
    command.args(["-p", "MemorySwapMax=0"]);
    command.arg("-p").arg(format!("TasksMax={tasks}"));
    command.arg("-p").arg(format!("CPUWeight={cpu_weight}"));
    command.arg("--").arg(program);
    command
}
