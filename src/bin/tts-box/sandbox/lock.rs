use std::collections::BTreeMap;
use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
    PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope, make_bitflags,
};
use tts_kernel::seccomp::SocketMode;

use super::filter;
use super::grant::Grant;
use super::group;

const REQUIRED: ABI = ABI::V6;
const SYSTEM: [&str; 6] = [
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/etc/ld.so.cache",
    "/etc/ssl/openssl.cnf",
];

pub fn abi() -> i64 {
    // SAFETY: `LANDLOCK_CREATE_RULESET_VERSION` (`flags = 1`) with null/zero attr queries the
    // supported Landlock ABI version without dereferencing any pointer.
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0, 0, 1) }
}

pub fn always() -> Vec<PathBuf> {
    let paths = SYSTEM.iter().map(PathBuf::from);
    paths.filter(|path| path.exists()).collect()
}

fn checked(result: i32, what: &str) -> Result<(), String> {
    if result == -1 {
        return Err(format!("{what}: {}", io::Error::last_os_error()));
    }
    Ok(())
}

fn capabilities() -> Result<[u32; 6], String> {
    let header: [u32; 2] = [0x2008_0522, 0];
    let mut data = [0u32; 6];
    // SAFETY: `header` (`_LINUX_CAPABILITY_VERSION_3`, pid 0) and `data` (`2 * 3` `u32` words for
    // v3 capability sets) are valid stack buffers matching `capget(2)` layout.
    let read = unsafe { libc::syscall(libc::SYS_capget, &header, &mut data) };
    checked(read as i32, "capabilities cannot be read")?;
    Ok(data)
}

fn refuse_privilege() -> Result<(), String> {
    // SAFETY: `getuid` and `geteuid` are infallible scalar queries of process credentials.
    if unsafe { libc::getuid() == 0 || libc::geteuid() == 0 } {
        return Err("refusing to run as root".to_string());
    }
    if capabilities()? != [0; 6] {
        return Err("refusing to run with a capability".to_string());
    }
    if (0..3).any(|descriptor| {
        // SAFETY: `isatty` safely probes standard descriptors `0..=2` and returns `0` on non-TTYs.
        unsafe { libc::isatty(descriptor) == 1 }
    }) {
        return Err("refusing to run with a terminal on a standard descriptor".to_string());
    }
    Ok(())
}

fn detach(grant: &Grant) -> Result<(), String> {
    // SAFETY: `SYS_close_range(3, u32::MAX, 0)` closes all inherited descriptors `>= 3` before any
    // Rust `OwnedFd`/`File` above fd 2 exists in this single-threaded launcher process.
    let closed = unsafe { libc::syscall(libc::SYS_close_range, 3, u32::MAX, 0) };
    checked(closed as i32, "descriptors cannot be closed")?;
    // SAFETY: `setsid()` takes no pointers and starts a new session for the current process.
    let sid = unsafe { libc::setsid() };
    checked(sid, "a new session cannot be started")?;
    env::set_current_dir(&grant.folder)
        .map_err(|error| format!("{}: {error}", grant.folder.display()))?;
    // SAFETY: `PR_SET_PDEATHSIG` takes an integer signal number (`SIGKILL`) and no pointers.
    let tied = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
    checked(tied, "the parent's death cannot be watched")?;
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
    let lowered = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) };
    checked(lowered, "the priority cannot be lowered")?;
    fs::write("/proc/self/oom_score_adj", "1000")
        .map_err(|error| format!("the out-of-memory mark cannot be set: {error}"))?;
    fs::write("/proc/self/coredump_filter", "0")
        .map_err(|error| format!("the core-dump filter cannot be set: {error}"))?;
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes scalar integer arguments (`1, 0, 0, 0`).
    let fixed = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    checked(fixed, "new privileges cannot be turned off")
}

fn limit(
    resource: libc::__rlimit_resource_t,
    wanted: Option<u64>,
    what: &str,
) -> Result<(), String> {
    let Some(wanted) = wanted else {
        return Ok(());
    };
    let both = libc::rlimit64 {
        rlim_cur: wanted,
        rlim_max: wanted,
    };
    // SAFETY: `both` is a valid `rlimit64` on the stack, `pid = 0` targets self, and `old_limit` is null.
    let set = unsafe { libc::prlimit64(0, resource, &both, std::ptr::null_mut()) };
    checked(set, what)
}

fn rule(path: &Path, access: BitFlags<AccessFs>) -> Result<PathBeneath<PathFd>, String> {
    let opened = PathFd::new(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let fitting = if path.is_dir() {
        access
    } else {
        access & AccessFs::from_file(REQUIRED)
    };
    Ok(PathBeneath::new(opened, fitting))
}

fn confine(grant: &Grant, program: &Path, group: &Option<[PathBuf; 2]>) -> Result<(), String> {
    let failed = |error: landlock::RulesetError| format!("Landlock: {error}");
    let read = AccessFs::from_read(REQUIRED);
    let write = read
        | make_bitflags!(AccessFs::{
            WriteFile | RemoveDir | RemoveFile | MakeDir | MakeReg | MakeSym | Refer | Truncate
        });
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(REQUIRED))
        .and_then(|ruleset| ruleset.scope(Scope::from_all(REQUIRED)))
        .map_err(failed)?;
    if !grant.net {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(REQUIRED))
            .map_err(failed)?;
    }
    let mut created = ruleset.create().map_err(failed)?;
    if grant.install {
        created = created
            .add_rule(NetPort::new(443, AccessNet::ConnectTcp))
            .map_err(failed)?;
    } else if !grant.net {
        let mut net_ports: BTreeMap<u16, BitFlags<AccessNet>> = BTreeMap::new();
        for &port in &grant.connect_tcp {
            *net_ports.entry(port).or_default() |= AccessNet::ConnectTcp;
        }
        for &port in &grant.bind_tcp {
            *net_ports.entry(port).or_default() |= AccessNet::BindTcp;
        }
        for (port, access) in net_ports {
            created = created
                .add_rule(NetPort::new(port, access))
                .map_err(failed)?;
        }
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
    for path in readable {
        created = created.add_rule(rule(path, read)?).map_err(failed)?;
    }
    for path in &grant.write {
        created = created.add_rule(rule(path, write)?).map_err(failed)?;
    }
    let status = created.restrict_self().map_err(failed)?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err("Landlock: the kernel did not enforce every rule".to_string());
    }
    Ok(())
}

pub fn enter(grant: &Grant, program: &Path, arguments: &[OsString]) -> Result<Infallible, String> {
    refuse_privilege()?;
    let program = program
        .canonicalize()
        .map_err(|error| format!("{}: {error}", program.display()))?;
    let kept: Vec<(&OsString, OsString)> = grant
        .env
        .iter()
        .filter_map(|name| env::var_os(name).map(|value| (name, value)))
        .collect();
    let group = grant
        .memory
        .map(|memory| group::held(memory, grant.tasks, grant.cpu_weight))
        .transpose()?;
    detach(grant)?;
    confine(grant, &program, &group)?;
    let mode = if grant.net || grant.install {
        SocketMode::Full
    } else if !grant.connect_tcp.is_empty() || !grant.bind_tcp.is_empty() {
        SocketMode::TcpOnly
    } else {
        SocketMode::Off
    };
    let listen = grant.listen || !grant.bind_tcp.is_empty();
    filter::install(mode, listen)?;
    let mut command = Command::new(&program);
    command.args(arguments).env_clear().envs(kept);
    let space = "the address-space limit cannot be set";
    limit(libc::RLIMIT_AS, grant.address_space, space)?;
    let open = "the limit on open descriptors cannot be set";
    limit(libc::RLIMIT_NOFILE, grant.descriptors, open)?;
    let error = command.exec();
    Err(format!("{}: {error}", program.display()))
}
