use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use super::path::guard_settled;
use super::{Bound, ResourceMode};

const TREE: &str = "/sys/fs/cgroup";
const OWN: &str = "/proc/self/cgroup";

pub(crate) enum ActiveResourceMode {
    DirectCgroup(PathBuf),
    SystemdUser,
    Container,
}

impl ActiveResourceMode {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::DirectCgroup(_) => "direct-cgroup",
            Self::SystemdUser => "systemd-user",
            Self::Container => "container",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Selection {
    Direct,
    Systemd,
    Container,
    Unavailable,
}

fn select(mode: ResourceMode, direct: bool, systemd: bool, container: bool) -> Selection {
    match mode {
        ResourceMode::Auto | ResourceMode::Cgroup if direct => Selection::Direct,
        ResourceMode::Auto | ResourceMode::Systemd if systemd => Selection::Systemd,
        ResourceMode::Auto if container => Selection::Container,
        ResourceMode::Container => Selection::Container,
        _ => Selection::Unavailable,
    }
}

fn runtime_path(path: &str) -> bool {
    path.split('/').any(|part| {
        matches!(
            part,
            "docker" | "kubepods" | "containerd" | "libpod" | "lxc"
        ) || part.starts_with("kubepods-")
            || ["docker-", "libpod-", "cri-containerd-", "crio-", "lxc-"]
                .iter()
                .any(|prefix| part.starts_with(prefix) && part.ends_with(".scope"))
    })
}

fn container_markers(docker: bool, podman: bool, groups: &str, init_env: &[u8]) -> bool {
    docker
        || podman
        || groups
            .lines()
            .filter_map(|line| line.splitn(3, ':').nth(2))
            .any(runtime_path)
        || init_env.split(|&b| b == 0).any(|entry| {
            matches!(
                entry,
                b"container=docker"
                    | b"container=podman"
                    | b"container=containerd"
                    | b"container=lxc"
                    | b"container=lxc-libvirt"
                    | b"container=systemd-nspawn"
                    | b"container=oci"
                    | b"container=crio"
            )
        })
}

fn in_container() -> bool {
    container_markers(
        Path::new("/.dockerenv").is_file(),
        Path::new("/run/.containerenv").is_file(),
        &fs::read_to_string(OWN).unwrap_or_default(),
        &fs::read("/proc/1/environ").unwrap_or_default(),
    )
}

pub(crate) fn resolve(
    mode: ResourceMode,
    bound: Bound,
) -> Result<(ActiveResourceMode, Vec<PathBuf>), String> {
    if matches!(bound, Bound::Space(_)) || mode == ResourceMode::Container {
        return Ok((ActiveResourceMode::Container, Vec::new()));
    }
    let direct = matches!(mode, ResourceMode::Auto | ResourceMode::Cgroup)
        .then(probe_direct)
        .transpose();
    let systemd = if matches!(&direct, Ok(Some(_))) || mode == ResourceMode::Cgroup {
        None
    } else {
        Some(systemd_paths())
    };
    let selection = select(
        mode,
        matches!(&direct, Ok(Some(_))),
        systemd.as_ref().is_some_and(Result::is_ok),
        mode == ResourceMode::Auto && in_container(),
    );
    match selection {
        Selection::Direct => {
            let parent = direct
                .map_err(|e| e.to_string())?
                .ok_or("no delegated cgroup v2 subtree")?;
            let mut guarded = Vec::new();
            guard_settled(Path::new(TREE), &mut guarded);
            Ok((ActiveResourceMode::DirectCgroup(parent), guarded))
        }
        Selection::Systemd => Ok((
            ActiveResourceMode::SystemdUser,
            systemd.transpose()?.unwrap_or_default(),
        )),
        Selection::Container => Ok((ActiveResourceMode::Container, Vec::new())),
        Selection::Unavailable => {
            let cause = direct
                .err()
                .map_or_else(String::new, |e| format!(" (cgroup v2: {e})"));
            let systemd = systemd
                .and_then(Result::err)
                .map_or_else(String::new, |e| format!(" ({e})"));
            Err(format!(
                "no Linux resource mode is available{cause}{systemd}; provide delegated cgroup v2, systemd --user, or set limits.resourceMode to \"container\""
            ))
        }
    }
}

pub(crate) fn container_bounds(memory: u64, tasks: u64) -> (u64, u64, u64) {
    (
        (memory / (1 << 20)).max(64),
        memory.saturating_mul(2).max(2 << 30),
        tasks.min(4),
    )
}

fn group_path(groups: &str, mountinfo: &str) -> Option<PathBuf> {
    let own = Path::new(groups.lines().find_map(|line| line.strip_prefix("0::"))?);
    let relative = own.strip_prefix("/").ok()?;
    if relative
        .components()
        .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return None;
    }
    let root = mountinfo.lines().find_map(|line| {
        let (left, right) = line.split_once(" - ")?;
        let mut fields = left.split_whitespace().skip(3);
        let root = fields.next()?;
        (fields.next()? == TREE && right.starts_with("cgroup2 ")).then_some(root)
    })?;
    Some(Path::new(TREE).join(own.strip_prefix(root).unwrap_or(relative)))
}

fn own_group() -> io::Result<PathBuf> {
    group_path(
        &fs::read_to_string(OWN)?,
        &fs::read_to_string("/proc/self/mountinfo")?,
    )
    .ok_or_else(|| io::Error::other("this process is in no accessible control group of version 2"))
}

fn probe_direct() -> io::Result<PathBuf> {
    let current = own_group()?;
    let mut failure = io::Error::other("no writable delegated cgroup v2 subtree");
    let parent = current.parent().filter(|parent| {
        parent.starts_with(TREE)
            && parent
                .extension()
                .is_none_or(|extension| extension != "slice")
    });
    for parent in std::iter::once(current.as_path()).chain(parent) {
        let probe = OpenOptions::new()
            .write(true)
            .open(parent.join("cgroup.procs"))
            .and_then(|_| Leaf::new(parent, 1 << 30, 64, 100));
        match probe {
            Ok(_) => return Ok(parent.to_path_buf()),
            Err(err) => failure = err,
        }
    }
    Err(failure)
}

pub(crate) struct Leaf(PathBuf);

impl Leaf {
    pub(crate) fn new(
        parent: &Path,
        memory: u64,
        tasks: u64,
        cpu: u64,
    ) -> io::Result<(Self, bool)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let leaf = loop {
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("tts-box-{}-{serial}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => break Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        };
        fs::write(leaf.0.join("memory.max"), memory.to_string())?;
        fs::write(leaf.0.join("pids.max"), tasks.to_string())?;
        match OpenOptions::new()
            .write(true)
            .open(leaf.0.join("memory.swap.max"))
        {
            Ok(mut file) => io::Write::write_all(&mut file, b"0")?,
            Err(e) if swapless(&e, &fs::read_to_string("/proc/swaps")) => (),
            Err(e) => return Err(e),
        }
        let cpu_enabled = match OpenOptions::new()
            .write(true)
            .open(leaf.0.join("cpu.weight"))
        {
            Ok(mut file) => {
                io::Write::write_all(&mut file, cpu.to_string().as_bytes())?;
                true
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        Ok((leaf, cpu_enabled))
    }

    pub(crate) fn attach(&self, command: &mut Command) -> io::Result<()> {
        let procs = OpenOptions::new()
            .write(true)
            .open(self.0.join("cgroup.procs"))?;
        // SAFETY: The child writes the fixed buffer to an already open cgroup descriptor using an async-signal-safe syscall.
        unsafe {
            command.pre_exec(move || {
                if libc::write(procs.as_raw_fd(), b"0".as_ptr().cast(), 1) == 1 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        }
        Ok(())
    }
}

impl Drop for Leaf {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn swapless(error: &io::Error, swaps: &io::Result<String>) -> bool {
    error.kind() == io::ErrorKind::NotFound
        && (swaps.as_ref().is_ok_and(|text| {
            let mut lines = text.lines();
            lines
                .next()
                .is_some_and(|header| header.starts_with("Filename"))
                && lines.all(|line| line.trim().is_empty())
        }) || swaps
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound))
}

fn check_limit(
    path: &Path,
    value: io::Result<String>,
    needed: u64,
    unaccounted: bool,
) -> Result<(), String> {
    match value {
        Ok(text) if text.trim().parse::<u64>() == Ok(needed) => Ok(()),
        Ok(text) => Err(format!(
            "{}: holds {}, not {needed}",
            path.display(),
            text.trim()
        )),
        Err(e) if unaccounted && e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn held(
    wanted: u64,
    tasks: Option<u64>,
    cpu_weight: Option<u64>,
) -> Result<[PathBuf; 2], String> {
    let folder = own_group().map_err(|e| format!("{OWN}: {e}"))?;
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
        let value = fs::read_to_string(&path);
        let unaccounted = file == "memory.swap.max"
            && value
                .as_ref()
                .is_err_and(|e| swapless(e, &fs::read_to_string("/proc/swaps")));
        check_limit(&path, value, needed, unaccounted)?;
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

fn systemd_paths() -> Result<Vec<PathBuf>, String> {
    let paths = guarded()?;
    use std::os::unix::fs::PermissionsExt;
    let runnable = std::env::var_os("PATH").is_some_and(|value| {
        std::env::split_paths(&value).any(|folder| {
            folder
                .join("systemd-run")
                .metadata()
                .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
        })
    });
    if !runnable {
        return Err("systemd-run is not executable on PATH".into());
    }
    if !Path::new(TREE).join("cgroup.controllers").is_file() {
        return Err("systemd-run needs a cgroup v2 mount".into());
    }
    Ok(paths)
}

fn guarded() -> Result<Vec<PathBuf>, String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_requires_a_container_for_the_last_fallback() {
        assert_eq!(
            select(ResourceMode::Auto, true, true, true),
            Selection::Direct
        );
        assert_eq!(
            select(ResourceMode::Auto, false, true, true),
            Selection::Systemd
        );
        assert_eq!(
            select(ResourceMode::Auto, false, false, true),
            Selection::Container
        );
        assert_eq!(
            select(ResourceMode::Auto, false, false, false),
            Selection::Unavailable
        );
        assert_eq!(
            select(ResourceMode::Cgroup, false, true, true),
            Selection::Unavailable
        );
        assert_eq!(
            select(ResourceMode::Systemd, true, false, true),
            Selection::Unavailable
        );
        assert_eq!(
            select(ResourceMode::Cgroup, true, true, true),
            Selection::Direct
        );
        assert_eq!(
            select(ResourceMode::Systemd, true, true, true),
            Selection::Systemd
        );
        assert_eq!(
            select(ResourceMode::Container, true, true, false),
            Selection::Container
        );
    }

    #[test]
    fn container_markers_distinguish_runtime_membership_from_service_names() {
        assert!(container_markers(true, false, "", b""));
        assert!(container_markers(false, true, "", b""));
        assert!(container_markers(
            false,
            false,
            "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-a.scope",
            b""
        ));
        assert!(container_markers(
            false,
            false,
            "0::/machine.slice/libpod-a.scope",
            b""
        ));
        assert!(container_markers(
            false,
            false,
            "0::/",
            b"HOME=/\0container=systemd-nspawn\0"
        ));
        assert!(!container_markers(
            false,
            false,
            "0::/system.slice/docker.service",
            b"other=container=docker\0"
        ));
        assert!(!container_markers(
            false,
            false,
            "0::/user.slice/notdocker-worker.scope",
            b"container=unknown\0"
        ));
    }

    #[test]
    fn container_bounds_fit_the_runtime_and_saturate() {
        assert_eq!(container_bounds(1 << 20, 2), (64, 2 << 30, 2));
        assert_eq!(container_bounds(1 << 30, 64), (1024, 2 << 30, 4));
        assert_eq!(container_bounds(4 << 30, 64), (4096, 8 << 30, 4));
        assert_eq!(container_bounds(u64::MAX, 1).1, u64::MAX);
    }

    #[test]
    fn unified_group_paths_are_mapped_through_the_mount_root() {
        let mount = "31 20 0:27 /slice /sys/fs/cgroup rw - cgroup2 cgroup rw";
        assert_eq!(
            group_path("0::/slice/child\n", mount),
            Some(PathBuf::from("/sys/fs/cgroup/child"))
        );
        assert_eq!(
            group_path("0::/\n", mount),
            Some(PathBuf::from("/sys/fs/cgroup"))
        );
        assert_eq!(
            group_path("0::/child\n", mount),
            Some(PathBuf::from("/sys/fs/cgroup/child"))
        );
        assert_eq!(group_path("0::/../outside\n", mount), None);
        assert_eq!(group_path("5:memory:/slice\n", mount), None);
        assert_eq!(group_path("0::/\n", ""), None);
    }

    #[test]
    fn swapless_kernels_may_omit_the_file_but_present_limits_must_be_zero() {
        let missing = || io::Error::from_raw_os_error(libc::ENOENT);
        let empty = Ok("Filename\tType\tSize\tUsed\tPriority\n".into());
        let active = Ok("Filename\tType\tSize\tUsed\tPriority\n/dev/test file 1 0 -2".into());
        assert!(swapless(&missing(), &empty));
        assert!(swapless(&missing(), &Err(missing())));
        assert!(!swapless(&missing(), &active));
        assert!(!swapless(&missing(), &Ok(String::new())));
        assert!(!swapless(
            &io::Error::from_raw_os_error(libc::EACCES),
            &empty
        ));
        let path = Path::new("memory.swap.max");
        assert!(check_limit(path, Err(missing()), 0, true).is_ok());
        assert!(check_limit(path, Err(missing()), 0, false).is_err());
        assert!(check_limit(path, Ok("0\n".into()), 0, false).is_ok());
        for nonzero in ["max\n", "1\n"] {
            assert!(check_limit(path, Ok(nonzero.into()), 0, true).is_err());
        }
    }
}
