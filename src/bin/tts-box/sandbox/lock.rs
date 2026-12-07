use std::collections::BTreeMap;
use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus, NetPort,
    PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
    make_bitflags,
};
use tts_kernel::seccomp::SocketMode;

use super::cgroup;
use super::filter;
use super::grant::Grant;

use super::path::node_lib;

const POLICY_ABI: ABI = ABI::V6;
const SYSTEM: [&str; 10] = [
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/etc/ld.so.cache",
    "/etc/ssl/openssl.cnf",
    "/etc/ssl/certs",
    "/usr/share/ca-certificates",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/proc/self/stat",
];

pub fn abi() -> i64 {
    // SAFETY: `LANDLOCK_CREATE_RULESET_VERSION` (`flags = 1`) with null/zero attr queries the
    // supported Landlock ABI version without dereferencing any pointer.
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0, 0, 1) }
}

pub fn always() -> Vec<PathBuf> {
    existing_paths(SYSTEM, Path::exists)
}

fn existing_paths(
    paths: impl IntoIterator<Item = &'static str>,
    exists: impl Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    paths
        .into_iter()
        .map(PathBuf::from)
        .filter(|p| exists(p))
        .collect()
}

fn checked(result: i32, what: &str) -> Result<(), String> {
    if result == -1 {
        return Err(format!("{what}: {}", io::Error::last_os_error()));
    }
    Ok(())
}

fn capabilities() -> Result<[u32; 6], String> {
    let (header, mut data) = ([0x2008_0522u32, 0], [0u32; 6]);
    // SAFETY: `header` (`_LINUX_CAPABILITY_VERSION_3`, pid 0) and `data` (`2 * 3` `u32` words for
    // v3 capability sets) are valid stack buffers matching `capget(2)` layout.
    let rc = unsafe { libc::syscall(libc::SYS_capget, &header, &mut data) } as i32;
    checked(rc, "capabilities cannot be read")?;
    Ok(data)
}

fn refuse_privilege() -> Result<(), String> {
    // SAFETY: `getuid` and `geteuid` are infallible scalar queries of process credentials.
    if unsafe { libc::getuid() == 0 || libc::geteuid() == 0 } {
        return Err("refusing to run as root".to_string());
    }
    // SAFETY: `isatty` safely probes standard descriptors `0..=2` and returns `0` on non-TTYs.
    if (0..3).any(|d| unsafe { libc::isatty(d) == 1 }) {
        return Err("refusing to run with a terminal on a standard descriptor".to_string());
    }
    Ok(())
}

fn empty_capabilities(capabilities: [u32; 6]) -> Result<(), String> {
    if capabilities != [0; 6] {
        return Err("refusing to run with a capability after clearing capability sets".into());
    }
    Ok(())
}

fn drop_capabilities() -> Result<(), String> {
    // SAFETY: Clearing the calling thread's ambient set takes scalar arguments and no pointers.
    let ambient = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    };
    if ambient < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINVAL) {
            return Err(format!("ambient capabilities cannot be cleared: {error}"));
        }
    }
    let last = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .unwrap_or(63)
        .min(63);
    for cap in 0..=last {
        // SAFETY: The bounding set operation takes a scalar capability index on the calling thread.
        unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
    }
    let (header, zero) = ([0x2008_0522u32, 0], [0u32; 6]);
    // SAFETY: The v3 header targets the calling thread and both buffers match the capset ABI.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &header, &zero) } as i32;
    checked(rc, "capabilities cannot be cleared")?;
    empty_capabilities(capabilities()?)
}

pub(crate) fn effective_abi(raw: i64) -> u8 {
    raw.clamp(0, POLICY_ABI as i64) as u8
}

pub(crate) fn require_abi(active: u8, minimum: u8, scoped_tcp: bool) -> Result<(), String> {
    if active < minimum {
        return Err(format!(
            "Landlock ABI {active} is below required ABI {minimum}"
        ));
    }
    if scoped_tcp && active < ABI::V4 as u8 {
        return Err(
            "port-scoped TCP grants require Linux Landlock ABI >= 4 (kernel >= 6.7)".into(),
        );
    }
    Ok(())
}

fn enforced(status: RulesetStatus) -> Result<(), String> {
    if status == RulesetStatus::NotEnforced {
        return Err("Landlock: the kernel did not enforce the ruleset".into());
    }
    Ok(())
}

fn detach(grant: &Grant) -> Result<(), String> {
    // SAFETY: `SYS_close_range(3, u32::MAX, 0)` closes all inherited descriptors `>= 3` before any
    // Rust `OwnedFd`/`File` above fd 2 exists in this single-threaded launcher process.
    let rc = unsafe { libc::syscall(libc::SYS_close_range, 3, u32::MAX, 0) } as i32;
    checked(rc, "descriptors cannot be closed")?;
    // SAFETY: `setsid()` takes no pointers and starts a new session for the current process.
    checked(unsafe { libc::setsid() }, "a new session cannot be started")?;
    env::set_current_dir(&grant.folder).map_err(|e| format!("{}: {e}", grant.folder.display()))?;
    // SAFETY: `PR_SET_PDEATHSIG` takes an integer signal number (`SIGKILL`) and no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
    checked(rc, "the parent's death cannot be watched")?;
    // SAFETY: `getppid()` is an infallible scalar query of the parent PID.
    if unsafe { libc::getppid() } != grant.parent {
        return Err(format!("process {} is not the parent", grant.parent));
    }
    limit(
        libc::RLIMIT_CORE,
        Some(0),
        "core dumps cannot be turned off",
    )?;
    // SAFETY: `setpriority` takes scalar arguments targeting the current process (`who = 0`).
    let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) };
    checked(rc, "the priority cannot be lowered")?;
    fs::write("/proc/self/oom_score_adj", "1000")
        .map_err(|e| format!("the out-of-memory mark cannot be set: {e}"))?;
    fs::write("/proc/self/coredump_filter", "0")
        .map_err(|e| format!("the core-dump filter cannot be set: {e}"))?;
    no_new_privileges()
}

pub(crate) fn no_new_privileges() -> Result<(), String> {
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes scalar integer arguments (`1, 0, 0, 0`).
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    checked(rc, "new privileges cannot be turned off")
}

fn limit(
    resource: libc::__rlimit_resource_t,
    wanted: Option<u64>,
    what: &str,
) -> Result<(), String> {
    let Some(w) = wanted else { return Ok(()) };
    let both = libc::rlimit64 {
        rlim_cur: w,
        rlim_max: w,
    };
    // SAFETY: `both` is a valid `rlimit64` on the stack, `pid = 0` targets self, and `old_limit` is null.
    let rc = unsafe { libc::prlimit64(0, resource, &both, std::ptr::null_mut()) };
    checked(rc, what)
}

fn rule(path: &Path, access: BitFlags<AccessFs>) -> Result<PathBeneath<PathFd>, String> {
    let opened = PathFd::new(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(PathBeneath::new(
        opened,
        if path.is_dir() {
            access
        } else {
            access & AccessFs::from_file(POLICY_ABI)
        },
    ))
}

// Pin the implicit grant to a real directory in the installation prefix.
fn open_node_lib(lib: &Path) -> Result<Option<fs::File>, String> {
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(lib)
    {
        Ok(dir) => Ok(Some(dir)),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(format!("{}: {e}", lib.display())),
    }
}

fn confine(grant: &Grant, program: &Path, group: &Option<[PathBuf; 2]>) -> Result<u8, String> {
    let minimum = grant.min_landlock_abi.unwrap_or(1) as u8;
    let scoped_tcp = grant.install || !grant.connect_tcp.is_empty() || !grant.bind_tcp.is_empty();
    require_abi(effective_abi(abi()), minimum, scoped_tcp)?;
    let failed = |e: landlock::RulesetError| format!("Landlock: {e}");
    let read = AccessFs::from_read(POLICY_ABI);
    let write = read
        | make_bitflags!(AccessFs::{
            WriteFile | RemoveDir | RemoveFile | MakeDir | MakeReg | MakeSym | Refer | Truncate
        });
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(POLICY_ABI))
        .and_then(|r| r.scope(Scope::from_all(POLICY_ABI)))
        .map_err(failed)?;
    if !grant.net {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(POLICY_ABI))
            .map_err(failed)?;
    }
    let mut created = ruleset.create().map_err(failed)?;
    if grant.install {
        created = created
            .add_rule(NetPort::new(443, AccessNet::ConnectTcp))
            .map_err(failed)?;
    } else if !grant.net {
        let mut net_ports: BTreeMap<u16, BitFlags<AccessNet>> = BTreeMap::new();
        for (ports, flag) in [
            (&grant.connect_tcp, AccessNet::ConnectTcp),
            (&grant.bind_tcp, AccessNet::BindTcp),
        ] {
            for &p in ports {
                *net_ports.entry(p).or_default() |= flag;
            }
        }
        for (p, access) in net_ports {
            created = created.add_rule(NetPort::new(p, access)).map_err(failed)?;
        }
    }
    if let Some(lib) = node_lib(program)
        && let Some(dir) = open_node_lib(&lib)?
    {
        created = created
            .add_rule(PathBeneath::new(dir, read))
            .map_err(failed)?;
    }
    let fixed = always();
    let readable = fixed
        .iter()
        .map(PathBuf::as_path)
        .chain([program, grant.folder.as_path()])
        .chain(
            group
                .iter()
                .flatten()
                .chain(&grant.read)
                .map(PathBuf::as_path),
        );
    for (path, access) in readable
        .map(|p| (p, read))
        .chain(grant.write.iter().map(|p| (p.as_path(), write)))
    {
        created = created.add_rule(rule(path, access)?).map_err(failed)?;
    }
    let status = created.restrict_self().map_err(failed)?;
    enforced(status.ruleset)?;
    let active = match status.landlock {
        LandlockStatus::Available {
            effective_abi: active,
            ..
        } => effective_abi(active as i64),
        LandlockStatus::NotEnabled | LandlockStatus::NotImplemented => 0,
    };
    require_abi(active, minimum, scoped_tcp)?;
    Ok(active)
}

pub fn enter(grant: &Grant, program: &Path, arguments: &[OsString]) -> Result<Infallible, String> {
    refuse_privilege()?;
    drop_capabilities()?;
    let program = program
        .canonicalize()
        .map_err(|e| format!("{}: {e}", program.display()))?;
    let kept: Vec<_> = grant
        .env
        .iter()
        .filter_map(|n| env::var_os(n).map(|v| (n, v)))
        .collect();
    let group = grant
        .memory
        .map(|m| cgroup::held(m, grant.tasks, grant.cpu_weight))
        .transpose()?;
    detach(grant)?;
    let abi = confine(grant, &program, &group)?;
    let mode = if grant.net || grant.install {
        SocketMode::Full
    } else if !grant.connect_tcp.is_empty() || !grant.bind_tcp.is_empty() {
        SocketMode::TcpOnly
    } else {
        SocketMode::Off
    };
    filter::install(mode, grant.listen || !grant.bind_tcp.is_empty(), abi)?;
    let mut command = Command::new(&program);
    command.args(arguments).env_clear().envs(kept);
    limit(
        libc::RLIMIT_AS,
        grant.address_space,
        "the address-space limit cannot be set",
    )?;
    limit(
        libc::RLIMIT_NOFILE,
        grant.descriptors,
        "the limit on open descriptors cannot be set",
    )?;
    // SAFETY: `PR_SET_THP_DISABLE` takes scalar integer arguments (`0, 0, 0, 0`) so sandboxed
    // child boxes reset any parent in-process runtime `PR_SET_THP_DISABLE` flag before `exec`.
    unsafe {
        libc::prctl(libc::PR_SET_THP_DISABLE, 0, 0, 0, 0);
    }
    Err(format!("{}: {}", program.display(), command.exec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_enforcement_is_required_at_every_abi() {
        assert!(enforced(RulesetStatus::NotEnforced).is_err());
        assert!(enforced(RulesetStatus::PartiallyEnforced).is_ok());
        assert!(enforced(RulesetStatus::FullyEnforced).is_ok());
        for active in 1..=6 {
            assert!(require_abi(active, 1, false).is_ok());
            assert_eq!(require_abi(active, 1, true).is_ok(), active >= 4);
            for minimum in 1..=6 {
                assert_eq!(
                    require_abi(active, minimum, false).is_ok(),
                    active >= minimum
                );
            }
        }
        assert!(require_abi(0, 1, false).is_err());
        assert_eq!(effective_abi(-1), 0);
        assert_eq!(effective_abi(1), 1);
        assert_eq!(effective_abi(12), 6);
    }

    #[test]
    fn every_capability_word_must_be_zero() {
        assert!(empty_capabilities([0; 6]).is_ok());
        for index in 0..6 {
            let mut leftover = [0; 6];
            leftover[index] = 1;
            assert!(empty_capabilities(leftover).is_err(), "{index}");
        }
    }

    #[test]
    fn implicit_runtime_library_grant_requires_a_real_directory() {
        let root = std::env::temp_dir().join(format!("tts-node-lib-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let lib = root.join("lib");
        assert!(open_node_lib(&lib).unwrap().is_none());
        std::os::unix::fs::symlink(&root, &lib).unwrap();
        assert!(open_node_lib(&lib).unwrap().is_none());
        fs::remove_file(&lib).unwrap();
        fs::create_dir(&lib).unwrap();
        assert!(open_node_lib(&lib).unwrap().is_some());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn existing_tls_roots_are_included() {
        let roots = existing_paths(SYSTEM, |path| path.starts_with("/etc"));
        for path in ["/etc/ssl/certs", "/etc/pki/tls/certs/ca-bundle.crt"] {
            assert!(roots.contains(&PathBuf::from(path)));
        }
        assert!(
            !roots
                .iter()
                .any(|root| Path::new("/etc/pki/tls/private").starts_with(root))
        );
        let roots = existing_paths(SYSTEM, |path| path.starts_with("/usr"));
        assert!(roots.contains(&PathBuf::from("/usr/share/ca-certificates")));
        assert!(!roots.contains(&PathBuf::from("/etc/ssl/certs")));
    }
}
