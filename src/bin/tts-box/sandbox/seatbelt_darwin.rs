use std::convert::Infallible;
use std::ffi::{CStr, CString, OsString};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;
use std::{env, fs, ptr};

use super::seatbelt::{SeatbeltSpec, build_profile, devices, roots, validate_flags};
use super::{grant::Grant, path};

unsafe extern "C" {
    fn sandbox_init_with_parameters(
        profile: *const libc::c_char,
        flags: u64,
        parameters: *const *const libc::c_char,
        errorbuf: *mut *mut libc::c_char,
    ) -> libc::c_int;
    fn sandbox_free_error(errorbuf: *mut libc::c_char);
}

fn install_profile(spec: &SeatbeltSpec<'_>) -> Result<(), String> {
    let (profile, params) = build_profile(spec);
    let profile = CString::new(profile).map_err(|e| e.to_string())?;
    let params = params
        .into_iter()
        .flat_map(|(key, value)| [key, value])
        .map(CString::new)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let mut pointers: Vec<_> = params.iter().map(|parameter| parameter.as_ptr()).collect();
    pointers.push(ptr::null());
    let mut error = ptr::null_mut();
    // SAFETY: The profile and parameter pairs are NUL-terminated and live through the call.
    // The pointer array ends with NULL and the output points to writable storage.
    let status =
        unsafe { sandbox_init_with_parameters(profile.as_ptr(), 0, pointers.as_ptr(), &mut error) };
    let message = if error.is_null() {
        io::Error::last_os_error().to_string()
    } else {
        // SAFETY: Seatbelt returns an owned C string that must be released with sandbox_free_error.
        unsafe {
            let message = CStr::from_ptr(error).to_string_lossy().into_owned();
            sandbox_free_error(error);
            message
        }
    };
    if status == 0 {
        Ok(())
    } else {
        Err(format!("macos-seatbelt: {message}"))
    }
}

fn text_path(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("{}: Seatbelt requires a UTF-8 path", path.display()))
}

fn canonical_rule(path: &Path, tree: bool) -> Result<(String, bool), String> {
    let real = path::real(path)?;
    Ok((text_path(&real)?.to_owned(), tree && real.is_dir()))
}

pub(crate) fn always() -> Vec<PathBuf> {
    roots(Path::new(""), None)
        .into_iter()
        .map(|(path, _)| path)
        .chain(devices().map(Path::to_path_buf))
        .filter(|path| path.exists())
        .collect()
}

fn close_inherited() -> io::Result<()> {
    let mut descriptors = Vec::new();
    for entry in fs::read_dir("/dev/fd")? {
        let name = entry?.file_name();
        if let Some(fd) = name.to_str().and_then(|name| name.parse::<i32>().ok())
            && fd >= 3
        {
            descriptors.push(fd);
        }
    }
    for fd in descriptors {
        // SAFETY: This single-threaded launcher no longer owns the directory iterator and
        // never uses inherited descriptors above stderr. Closing the iterator's old fd can return EBADF.
        if unsafe { libc::close(fd) } == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EBADF) {
                return Err(error);
            }
        }
    }
    Ok(())
}

fn limit(resource: libc::c_int, requested: libc::rlim_t) -> io::Result<()> {
    // SAFETY: getrlimit writes to the allocated rlimit and successful calls initialize it.
    let mut limits = unsafe {
        let mut limits = MaybeUninit::<libc::rlimit>::uninit();
        if libc::getrlimit(resource, limits.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        limits.assume_init()
    };
    limits.rlim_max = limits.rlim_max.min(requested);
    limits.rlim_cur = limits.rlim_max;
    // SAFETY: limits is an initialized rlimit and is borrowed for the duration of setrlimit.
    if unsafe { libc::setrlimit(resource, &limits) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn prepare(grant: &Grant, folder: &Path) -> Result<(), String> {
    close_inherited().map_err(|e| format!("close inherited descriptors: {e}"))?;
    // SAFETY: setsid takes no arguments and affects only this process.
    if unsafe { libc::setsid() } == -1 {
        return Err(format!("setsid: {}", io::Error::last_os_error()));
    }
    env::set_current_dir(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    // SAFETY: getppid takes no arguments.
    if unsafe { libc::getppid() } != grant.parent {
        return Err("parent pid changed or does not match".into());
    }
    // SAFETY: PRIO_PROCESS with who=0 sets the calling process's priority.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) } != 0 {
        return Err(format!("setpriority: {}", io::Error::last_os_error()));
    }
    limit(libc::RLIMIT_CORE, 0).map_err(|e| format!("RLIMIT_CORE: {e}"))?;
    Ok(())
}

pub(crate) fn enter(
    grant: &Grant,
    program: &Path,
    arguments: &[OsString],
) -> Result<Infallible, String> {
    // SAFETY: These queries require no pointers and do not change process state.
    if unsafe {
        libc::getuid() == 0 || libc::geteuid() == 0 || (0..=2).any(|fd| libc::isatty(fd) == 1)
    } {
        return Err("macos-seatbelt refuses root and terminal descriptors".into());
    }
    validate_flags(&[
        ("--memory", grant.memory),
        ("--tasks", grant.tasks),
        ("--cpu-weight", grant.cpu_weight),
        ("--address-space", grant.address_space),
        ("--min-landlock-abi", grant.min_landlock_abi),
    ])?;
    let folder = path::real(&grant.folder)?;
    let program = path::real(program)?;
    let runtime = roots(&program, path::node_lib(&program))
        .into_iter()
        .filter(|(p, _)| p.exists())
        .map(|(p, tree)| canonical_rule(&p, tree))
        .collect::<Result<Vec<_>, _>>()?;
    let read = grant
        .read
        .iter()
        .map(|p| canonical_rule(p, true))
        .collect::<Result<Vec<_>, _>>()?;
    let write = grant
        .write
        .iter()
        .map(|p| canonical_rule(p, true))
        .collect::<Result<Vec<_>, _>>()?;
    let devices = devices()
        .filter(|p| p.exists())
        .map(|p| canonical_rule(p, false).map(|(p, _)| p))
        .collect::<Result<Vec<_>, _>>()?;
    let spec = SeatbeltSpec {
        program: text_path(&program)?,
        folder: text_path(&folder)?,
        runtime: &runtime,
        read: &read,
        write: &write,
        devices: &devices,
        net: grant.net,
        install: grant.install,
        listen: grant.listen,
        connect_tcp: &grant.connect_tcp,
        bind_tcp: &grant.bind_tcp,
    };
    let mut cmd = Command::new(&program);
    cmd.args(arguments)
        .env_clear()
        .envs(env::vars_os().filter(|(name, _)| grant.env.contains(name)));
    prepare(grant, &folder)?;
    install_profile(&spec)?;
    if let Some(descriptors) = grant.descriptors {
        limit(libc::RLIMIT_NOFILE, descriptors).map_err(|e| format!("RLIMIT_NOFILE: {e}"))?;
    }
    Err(format!("{}: {}", program.display(), cmd.exec()))
}

pub(crate) fn probe() -> Result<(), String> {
    let out = Command::new(env::current_exe().map_err(|e| e.to_string())?)
        .arg("--probe-seatbelt")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() && out.stderr.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Seatbelt probe exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

pub(crate) fn probe_child() -> Result<(), String> {
    let own = env::current_exe().map_err(|e| e.to_string())?;
    let own = text_path(&own)?;
    install_profile(&SeatbeltSpec {
        program: own,
        folder: own,
        runtime: &[("/usr/lib".into(), true)],
        read: &[("/usr/lib".into(), true), (own.into(), false)],
        write: &[("/tmp".into(), true), (own.into(), false)],
        devices: &["/dev/null".into()],
        net: true,
        install: true,
        listen: true,
        connect_tcp: &[443],
        bind_tcp: &[8080],
    })
}

pub(crate) fn footprint(pid: u32) -> io::Result<u64> {
    let pid = i32::try_from(pid).map_err(io::Error::other)?;
    let mut info = MaybeUninit::<libc::rusage_info_v2>::uninit();
    // SAFETY: RUSAGE_INFO_V2 expects writable storage for rusage_info_v2. The pointer
    // is passed directly to libproc and the struct is initialized only on success.
    unsafe {
        if libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V2, info.as_mut_ptr().cast()) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.assume_init().ri_phys_footprint)
    }
}

pub(crate) struct FootprintWake {
    _stop: mpsc::Sender<()>,
    due: Arc<AtomicBool>,
}

impl FootprintWake {
    pub(crate) fn new(wake: Arc<fs::File>) -> io::Result<Self> {
        let (stop, running) = mpsc::channel();
        let due = Arc::new(AtomicBool::new(false));
        let thread_due = Arc::clone(&due);
        thread::Builder::new()
            .name("box-footprint-wake".into())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    running.recv_timeout(Duration::from_millis(25))
                {
                    if !thread_due.swap(true, Ordering::AcqRel) {
                        let _ = (&*wake).write_all(&[0]);
                    }
                }
            })?;
        Ok(Self { _stop: stop, due })
    }

    pub(crate) fn due(&self) -> bool {
        self.due.swap(false, Ordering::AcqRel)
    }
}
