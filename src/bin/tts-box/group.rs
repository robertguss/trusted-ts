use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const TREE: &str = "/sys/fs/cgroup";
const OWN: &str = "/proc/self/cgroup";

pub fn held(wanted: u64) -> Result<[PathBuf; 2], String> {
    let text = fs::read_to_string(OWN).map_err(|error| format!("{OWN}: {error}"))?;
    let inner = text.lines().find_map(|line| line.strip_prefix("0::"));
    let inner = inner.ok_or("this process is in no control group of version 2")?;
    let folder = Path::new(TREE).join(inner.trim_start_matches('/'));
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    let limits = [
        ("memory.max", wanted - wanted % page),
        ("memory.swap.max", 0),
    ];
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

pub fn line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn settled(path: &Path) -> PathBuf {
    let mut missing = Vec::new();
    let mut found = path;
    loop {
        if let Ok(real) = found.canonicalize() {
            return missing
                .iter()
                .rev()
                .fold(real, |path, part| path.join(part));
        }
        let (Some(parent), Some(name)) = (found.parent(), found.file_name()) else {
            return path.to_path_buf();
        };
        missing.push(name);
        found = parent;
    }
}

pub fn guarded() -> Result<Vec<PathBuf>, String> {
    let failed =
        |reason: String| format!("the user's systemd does not report its unit folders: {reason}");
    let mut asked = Command::new("systemctl");
    asked.args(["--user", "show", "-p", "UnitPath", "--value"]);
    let output = asked.stdin(Stdio::null()).output();
    let output = output.map_err(|error| failed(format!("systemctl: {error}")))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let folders: Vec<&str> = text.split_whitespace().collect();
    let absolute = folders.iter().all(|folder| folder.starts_with('/'));
    if !output.status.success() || folders.is_empty() || !absolute {
        let ended = output.status.to_string();
        let said = [ended.as_bytes(), b" ", &output.stdout, b" ", &output.stderr].concat();
        return Err(failed(line(&said)));
    }
    let listed = [TREE].into_iter().chain(folders);
    Ok(listed.map(|folder| settled(Path::new(folder))).collect())
}

pub fn scope(memory: u64, program: &Path) -> Command {
    let mut command = Command::new("systemd-run");
    command.args(["--user", "--scope", "-q", "--collect", "-p"]);
    command.arg(format!("MemoryMax={memory}"));
    command.args(["-p", "MemorySwapMax=0", "--"]).arg(program);
    command
}
