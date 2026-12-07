use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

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

fn container_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn runtime_path(path: &str) -> bool {
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        if matches!(part, "docker" | "containerd" | "libpod" | "kubepods")
            && parts.peek().is_some_and(|id| container_id(id))
        {
            return true;
        }
        if part == "kubepods.slice" || part == "kubepods" {
            // The hierarchy also contains kubelet infrastructure outside a container.
            return parts.any(|next| container_id(next) || runtime_scope(next));
        }
        if runtime_scope(part) || (part == "lxc" && parts.peek().is_some_and(|p| !p.is_empty())) {
            return true;
        }
    }
    false
}

fn runtime_scope(part: &str) -> bool {
    let Some(unit) = part.strip_suffix(".scope") else {
        return false;
    };
    ["docker-", "libpod-", "cri-containerd-", "crio-"]
        .into_iter()
        .filter_map(|prefix| unit.strip_prefix(prefix))
        .any(container_id)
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

// Guard user-manager inputs without requiring a running systemd or a bus.
// An explicit legacy addressSpace manifest keeps its original grant rules.
fn local_resource_paths() -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    let mut guard = |path: PathBuf| guard_settled(&path, &mut paths);
    guard(PathBuf::from(TREE));
    let absolute = |name| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let home = absolute("HOME");
    let config = absolute("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|p| p.join(".config")));
    let data = absolute("XDG_DATA_HOME").or_else(|| home.as_ref().map(|p| p.join(".local/share")));
    if let Some(folder) = config {
        guard(folder.join("systemd/user"));
        guard(folder.join("systemd/user.control"));
    }
    if let Some(folder) = data {
        guard(folder.join("systemd/user"));
    }
    let runtime = absolute("XDG_RUNTIME_DIR")
        // SAFETY: getuid reads this process's real user ID without pointers.
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() })));
    for name in [
        "user",
        "user.control",
        "transient",
        "generator",
        "generator.early",
        "generator.late",
    ] {
        guard(runtime.join("systemd").join(name));
    }
    for (name, fallback) in [
        ("XDG_CONFIG_DIRS", "/etc/xdg"),
        ("XDG_DATA_DIRS", "/usr/local/share:/usr/share"),
    ] {
        let values = std::env::var_os(name)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback.into());
        for folder in std::env::split_paths(&values).filter(|p| p.is_absolute()) {
            guard(folder.join("systemd/user"));
        }
    }
    for prefix in ["/etc", "/run", "/usr/local/lib", "/usr/lib"] {
        guard(Path::new(prefix).join("systemd/user"));
    }
    if let Some(value) = std::env::var_os("SYSTEMD_UNIT_PATH") {
        for folder in std::env::split_paths(&value).filter(|p| p.is_absolute()) {
            guard(folder);
        }
    }
    // A running manager may have different XDG and SYSTEMD_UNIT_PATH settings.
    // SAFETY: getuid only reads this process's real user ID.
    let standard = PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
    let mut runtimes = vec![standard];
    if !runtimes.contains(&runtime) {
        runtimes.push(runtime);
    }
    for dir in runtimes {
        let socket = dir.join("systemd/private");
        if socket
            .try_exists()
            .map_err(|e| format!("{}: {e}", socket.display()))?
        {
            let mut cmd = user("systemctl");
            cmd.env("XDG_RUNTIME_DIR", dir)
                .env_remove("DBUS_SESSION_BUS_ADDRESS");
            paths.extend(manager_paths(cmd)?);
        }
    }
    Ok(paths)
}

pub(crate) fn resolve(
    mode: ResourceMode,
    bound: Bound,
) -> Result<(ActiveResourceMode, Vec<PathBuf>), String> {
    if matches!(bound, Bound::Space(_)) {
        return Ok((ActiveResourceMode::Container, Vec::new()));
    }
    if mode == ResourceMode::Container {
        return Ok((ActiveResourceMode::Container, local_resource_paths()?));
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
            Ok((
                ActiveResourceMode::DirectCgroup(parent),
                local_resource_paths()?,
            ))
        }
        Selection::Systemd => Ok((
            ActiveResourceMode::SystemdUser,
            systemd.transpose()?.unwrap_or_default(),
        )),
        Selection::Container => Ok((ActiveResourceMode::Container, local_resource_paths()?)),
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
    let group = group_path(
        &fs::read_to_string(OWN)?,
        &fs::read_to_string("/proc/self/mountinfo")?,
    )
    .ok_or_else(|| {
        io::Error::other("this process is in no accessible control group of version 2")
    })?;
    // A subtree mount and a cgroup namespace can use different path origins.
    // Verify membership before relying on limits read from the candidate directory.
    let procs = io::BufReader::new(fs::File::open(group.join("cgroup.procs"))?);
    let pid = std::process::id().to_string();
    for line in procs.lines() {
        if line? == pid {
            return Ok(group);
        }
    }
    Err(io::Error::other(
        "mapped cgroup does not contain the current process",
    ))
}

// For sibling placement, the administrator must provision a dedicated domain,
// attach ALL inherited policy (including cgroup BPF) there or above, enable
// the delegated controllers, and put the host in its policy-free "manager"
// child. Set TTS_DELEGATED_CGROUP_ROOT in the trusted host environment to
// that domain's absolute cgroupfs path. The layout and policy must remain
// stable while the host runs. Controller defaults alone cannot attest this.
const DELEGATED_ROOT: &str = "TTS_DELEGATED_CGROUP_ROOT";

fn delegated_parent<'a>(group: &'a Path, selected: Option<&Path>) -> Option<&'a Path> {
    let parent = group.parent()?;
    (selected == Some(parent)
        && parent.starts_with(TREE)
        && parent != Path::new(TREE)
        && group.file_name()? == "manager"
        && parent.extension().is_none_or(|ext| ext != "slice")
        && manager_limits_default(group, parent))
    .then_some(parent)
}

fn manager_limits_default(group: &Path, parent: &Path) -> bool {
    let Ok(controllers) = fs::read_to_string(parent.join("cgroup.subtree_control")) else {
        return false;
    };
    if controllers
        .split_whitespace()
        .any(|c| !matches!(c, "cpu" | "memory" | "pids"))
    {
        return false;
    }
    [
        ("cpu.max", "max 100000"),
        ("cpu.max.burst", "0"),
        ("cpu.weight", "100"),
        ("cpu.idle", "0"),
        ("cpu.uclamp.min", "0.00"),
        ("cpu.uclamp.max", "max"),
        ("memory.max", "max"),
        ("memory.high", "max"),
        ("memory.min", "0"),
        ("memory.low", "0"),
        ("memory.swap.max", "max"),
        ("memory.swap.high", "max"),
        ("memory.zswap.max", "max"),
        ("memory.zswap.writeback", "1"),
        ("memory.oom.group", "0"),
        ("pids.max", "max"),
    ]
    .iter()
    .all(
        |(file, expected)| match fs::read_to_string(group.join(file)) {
            Ok(value) => value.trim() == *expected,
            Err(error) => error.kind() == io::ErrorKind::NotFound,
        },
    )
}

fn probe_direct() -> io::Result<PathBuf> {
    let current = own_group()?;
    let mut failure = io::Error::other("no writable delegated cgroup v2 subtree");
    let selected = std::env::var_os(DELEGATED_ROOT).map(PathBuf::from);
    let parent = delegated_parent(&current, selected.as_deref());
    for parent in std::iter::once(current.as_path()).chain(parent) {
        let probe = (|| {
            let (leaf, _) = Leaf::new(parent, 1 << 30, 64, 100)?;
            let mut child = Command::new("/bin/true");
            leaf.attach(&mut child)?;
            if child.status()?.success() {
                Ok(())
            } else {
                Err(io::Error::other("delegated cgroup migration probe failed"))
            }
        })();
        match probe {
            Ok(_) => return Ok(parent.to_path_buf()),
            Err(err) => failure = err,
        }
    }
    Err(failure)
}

pub(crate) struct Leaf {
    path: PathBuf,
    owner: Child,
}

// The directory must have a live owner even if the host dies during setup.
// Its owner runs outside the leaf, watches the host's close-on-exec pipe,
// and survives signals sent to the host's process group.
pub(crate) fn own_leaf(parent: &Path) -> io::Result<()> {
    let parent = parent.canonicalize()?;
    if !parent.starts_with(TREE) {
        return Err(io::Error::other("expected a cgroup v2 parent"));
    }
    let mut serial = 0u64;
    let path = loop {
        let path = parent.join(format!("tts-box-{}-{serial}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => break path,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => serial += 1,
            Err(e) => return Err(e),
        }
    };
    let ready = writeln!(io::stdout().lock(), "{serial}");
    if ready.is_ok() {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
    }
    // Parent death kills the launcher concurrently with closing the pipe.
    // The cgroup may still be populated for a moment.
    loop {
        match fs::remove_dir(&path) {
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

impl Leaf {
    pub(crate) fn new(
        parent: &Path,
        memory: u64,
        tasks: u64,
        cpu: u64,
    ) -> io::Result<(Self, bool)> {
        let mut owner = Command::new("/proc/self/exe")
            .arg("--own-cgroup-leaf")
            .arg(parent)
            .env_clear()
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut message = String::new();
        let stdout = owner.stdout.take().expect("owner stdout is piped");
        let ready = io::BufReader::new(stdout).read_line(&mut message);
        let path =
            match ready.and_then(|_| message.trim_end().parse::<u64>().map_err(io::Error::other)) {
                Ok(serial) => parent.join(format!("tts-box-{}-{serial}", owner.id())),
                Err(error) => {
                    let _ = owner.wait();
                    return Err(io::Error::other(format!(
                        "cannot create cgroup leaf in {}: {message} ({error})",
                        parent.display()
                    )));
                }
            };
        let leaf = Self { path, owner };
        fs::write(leaf.path.join("memory.max"), memory.to_string())?;
        fs::write(leaf.path.join("pids.max"), tasks.to_string())?;
        match OpenOptions::new()
            .write(true)
            .open(leaf.path.join("memory.swap.max"))
        {
            Ok(mut file) => io::Write::write_all(&mut file, b"0")?,
            Err(e) if swap_limit_absent(&leaf.path, &e) => (),
            Err(e) => return Err(e),
        }
        let cpu_enabled = match OpenOptions::new()
            .write(true)
            .open(leaf.path.join("cpu.weight"))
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
            .open(self.path.join("cgroup.procs"))?;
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
        // Child::wait closes stdin first, releasing the owner.
        let _ = self.owner.wait();
    }
}

fn swap_limit_absent(group: &Path, error: &io::Error) -> bool {
    // memory.max has already been verified. A kernel without memcg swap
    // accounting exposes neither swap control, even when the host uses swap.
    error.kind() == io::ErrorKind::NotFound
        && (matches!(group.join("memory.swap.current").try_exists(), Ok(false))
            || swapless(error, &fs::read_to_string("/proc/swaps")))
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
            && value.as_ref().is_err_and(|e| swap_limit_absent(&folder, e));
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
    manager_paths(user("systemctl"))
}

fn manager_paths(mut cmd: Command) -> Result<Vec<PathBuf>, String> {
    let failed = |r: String| format!("the user's systemd does not report its unit folders: {r}");
    let out = cmd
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
            "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope",
            b""
        ));
        assert!(container_markers(
            false,
            false,
            "0::/machine.slice/libpod-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope",
            b""
        ));
        assert!(container_markers(
            false,
            false,
            "0::/",
            b"HOME=/\0container=systemd-nspawn\0"
        ));
        for path in [
            "/user.slice/docker-backup.scope",
            "/system.slice/kubepods-monitor.service",
            "/docker/build-agent",
            "/kubepods.slice/kubelet.service",
        ] {
            assert!(!runtime_path(path), "{path}");
        }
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
