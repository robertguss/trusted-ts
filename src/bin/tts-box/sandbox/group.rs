use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use super::path::guard_settled;

const TREE: &str = "/sys/fs/cgroup";
const OWN: &str = "/proc/self/cgroup";

pub fn held(
    wanted: u64,
    tasks: Option<u64>,
    cpu_weight: Option<u64>,
) -> Result<[PathBuf; 2], String> {
    let text = fs::read_to_string(OWN).map_err(|e| format!("{OWN}: {e}"))?;
    let inner = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("this process is in no control group of version 2")?;
    let folder = Path::new(TREE).join(inner.trim_start_matches('/'));
    // SAFETY: `sysconf(_SC_PAGESIZE)` is a pure thread-safe query of the kernel page size.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    let limits = [
        Some(("memory.max", wanted - wanted % page)),
        Some(("memory.swap.max", 0)),
        tasks.map(|v| ("pids.max", v)),
        cpu_weight.map(|v| ("cpu.weight", v)),
    ];
    for (file, needed) in limits.into_iter().flatten() {
        let path = folder.join(file);
        let held = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let held = held.trim();
        if held != needed.to_string() {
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
    let mut cmd = Command::new(program);
    cmd.arg("--user");
    let named = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];
    if named.iter().all(|name| std::env::var_os(name).is_none()) {
        // SAFETY: `getuid()` is an infallible thread-safe read of the calling process's real UID.
        cmd.env(named[0], format!("/run/user/{}", unsafe { libc::getuid() }));
    }
    cmd
}

pub fn guarded() -> Result<Vec<PathBuf>, String> {
    let failed = |r: String| format!("the user's systemd does not report its unit folders: {r}");
    let out = user("systemctl")
        .args(["show", "-p", "UnitPath", "--value"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| failed(format!("systemctl: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let folders: Vec<&str> = text.split_whitespace().collect();
    if !out.status.success() || folders.is_empty() || !folders.iter().all(|f| f.starts_with('/')) {
        return Err(failed(said(out.status, &[&out.stdout, &out.stderr])));
    }
    let mut kept = Vec::new();
    for folder in [TREE].into_iter().chain(folders) {
        guard_settled(Path::new(folder), &mut kept);
    }
    Ok(kept)
}

pub fn scope(memory: u64, tasks: u64, cpu_weight: u64, program: &Path) -> Command {
    let mut cmd = user("systemd-run");
    cmd.args([
        "--scope",
        "-q",
        "--collect",
        "-p",
        &format!("MemoryMax={memory}"),
        "-p",
        "MemorySwapMax=0",
        "-p",
        &format!("TasksMax={tasks}"),
        "-p",
        &format!("CPUWeight={cpu_weight}"),
        "--",
    ])
    .arg(program);
    cmd
}
