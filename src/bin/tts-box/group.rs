use std::fs;
use std::path::{Path, PathBuf};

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
