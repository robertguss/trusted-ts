//! Async-signal-safe POSIX signal handlers (`SIGINT`, `SIGTERM`, `SIGHUP`) with self-pipe wake (`contract/boxes.md` §6.7, §7.3).

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

static STOP_SIGNALS: AtomicUsize = AtomicUsize::new(0);
static RELOAD_SIGNALS: AtomicUsize = AtomicUsize::new(0);
static SIGNAL_WAKE_FD: AtomicI32 = AtomicI32::new(-1);

fn wake_signal_pipe(byte: u8) {
    let fd = SIGNAL_WAKE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: `libc::write` on a 1-byte stack buffer is async-signal-safe per POSIX `signal-safety(7)`.
        let _ = unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
    }
}

extern "C" fn on_stop_signal(_sig: libc::c_int) {
    STOP_SIGNALS.fetch_add(1, Ordering::SeqCst);
    wake_signal_pipe(b's');
}

extern "C" fn on_reload_signal(_sig: libc::c_int) {
    RELOAD_SIGNALS.fetch_add(1, Ordering::SeqCst);
    wake_signal_pipe(b'h');
}

pub(crate) fn install_signal_handlers(wake_fd: RawFd) {
    STOP_SIGNALS.store(0, Ordering::SeqCst);
    RELOAD_SIGNALS.store(0, Ordering::SeqCst);
    SIGNAL_WAKE_FD.store(wake_fd, Ordering::SeqCst);
    // SAFETY: `sigaction` is all-bits-zero valid on POSIX (Linux and macOS), `sa_mask` is initialized
    // via `sigemptyset`, and both handlers invoke only async-signal-safe atomic/write operations.
    unsafe {
        let mut stop_act: libc::sigaction = std::mem::zeroed();
        stop_act.sa_sigaction = on_stop_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut stop_act.sa_mask);
        libc::sigaction(libc::SIGINT, &stop_act, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &stop_act, std::ptr::null_mut());

        let mut reload_act: libc::sigaction = std::mem::zeroed();
        reload_act.sa_sigaction = on_reload_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut reload_act.sa_mask);
        libc::sigaction(libc::SIGHUP, &reload_act, std::ptr::null_mut());
    }
}

pub(crate) fn stop_count() -> usize {
    STOP_SIGNALS.load(Ordering::SeqCst)
}

pub(crate) fn take_reload_signals() -> usize {
    RELOAD_SIGNALS.swap(0, Ordering::SeqCst)
}
