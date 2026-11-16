use std::mem;
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicUsize, Ordering};

static MESSAGE: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static LENGTH: AtomicUsize = AtomicUsize::new(0);
static STATUS: AtomicI32 = AtomicI32::new(2);

extern "C" fn refuse(_: libc::c_int) {
    unsafe {
        libc::write(
            2,
            MESSAGE.load(Ordering::Relaxed).cast(),
            LENGTH.load(Ordering::Relaxed),
        );
        libc::_exit(STATUS.load(Ordering::Relaxed));
    }
}

fn handle(handler: libc::sighandler_t) {
    unsafe {
        let mut action: libc::sigaction = mem::zeroed();
        action.sa_sigaction = handler;
        action.sa_flags = libc::SA_ONSTACK;
        libc::sigaction(libc::SIGSEGV, &action, ptr::null_mut());
    }
}

pub fn arm(status: i32) {
    STATUS.store(status, Ordering::Relaxed);
    let stack = vec![0u8; 1 << 16].leak();
    let alternate = libc::stack_t {
        ss_sp: stack.as_mut_ptr().cast(),
        ss_flags: 0,
        ss_size: stack.len(),
    };
    unsafe { libc::sigaltstack(&alternate, ptr::null_mut()) };
    handle(refuse as extern "C" fn(libc::c_int) as libc::sighandler_t);
}

pub fn watch(file: &str) {
    let message = format!("{file}:1:1: the program is nested too deeply\n")
        .into_bytes()
        .leak();
    LENGTH.store(0, Ordering::Relaxed);
    MESSAGE.store(message.as_mut_ptr(), Ordering::Relaxed);
    LENGTH.store(message.len(), Ordering::Relaxed);
}

pub fn disarm() {
    handle(libc::SIG_DFL);
}
