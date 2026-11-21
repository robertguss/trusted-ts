use std::io;

use libc::sock_fprog;
use tts_kernel::seccomp::program;

pub fn install(net: bool, listen: bool) -> Result<(), String> {
    let code = program(net, listen);
    let filter = sock_fprog {
        len: u16::try_from(code.len()).unwrap(),
        filter: code.as_ptr().cast_mut(),
    };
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
