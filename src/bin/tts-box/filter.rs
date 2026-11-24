use std::io;

use libc::sock_fprog;
use tts_kernel::seccomp::{SocketMode, program};

pub fn install(mode: SocketMode, listen: bool) -> Result<(), String> {
    let code = program(mode, listen);
    let len = u16::try_from(code.len())
        .map_err(|_| "the system-call filter exceeds u16 instruction count".to_string())?;
    let filter = sock_fprog {
        len,
        filter: code.as_ptr().cast_mut(),
    };
    // SAFETY: `filter` and `code` outlive the synchronous `SYS_seccomp` call, which copies the
    // cBPF instructions into kernel memory without mutating `code`.
    let installed =
        unsafe { libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &filter) };
    if installed != 0 {
        return Err(format!(
            "the system-call filter cannot be installed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}
