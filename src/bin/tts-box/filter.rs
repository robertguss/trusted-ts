use std::io;

use libc::{c_long, sock_filter, sock_fprog};

struct Test {
    argument: u32,
    mask: u32,
    values: &'static [u32],
}

const fn one_of(argument: u32, values: &'static [u32]) -> Test {
    Test {
        argument,
        mask: u32::MAX,
        values,
    }
}

type Call = (c_long, &'static [Test]);

const THREAD: u32 = (libc::CLONE_THREAD | libc::CLONE_FILES) as u32;
const THREAD_OPTIONAL: u32 = (libc::CLONE_VM
    | libc::CLONE_FS
    | libc::CLONE_SIGHAND
    | libc::CLONE_SYSVSEM
    | libc::CLONE_SETTLS
    | libc::CLONE_PARENT_SETTID
    | libc::CLONE_CHILD_CLEARTID
    | libc::CLONE_DETACHED) as u32;

const CHECKED: [Call; 6] = [
    (
        libc::SYS_clone,
        &[Test {
            argument: 0,
            mask: !THREAD_OPTIONAL,
            values: &[THREAD],
        }],
    ),
    (
        libc::SYS_fcntl,
        &[one_of(
            1,
            &[
                libc::F_DUPFD as u32,
                libc::F_GETFD as u32,
                libc::F_SETFD as u32,
                libc::F_GETFL as u32,
                libc::F_SETFL as u32,
                libc::F_DUPFD_CLOEXEC as u32,
                libc::F_GETPIPE_SZ as u32,
            ],
        )],
    ),
    (
        libc::SYS_ioctl,
        &[one_of(
            1,
            &[
                libc::TCGETS as u32,
                libc::FIONBIO as u32,
                libc::FIOCLEX as u32,
                libc::FIONCLEX as u32,
                libc::FIONREAD as u32,
                libc::TIOCGWINSZ as u32,
            ],
        )],
    ),
    (
        libc::SYS_prctl,
        &[one_of(
            0,
            &[libc::PR_SET_NAME as u32, libc::PR_GET_NAME as u32],
        )],
    ),
    (libc::SYS_prlimit64, &[one_of(0, &[0])]),
    (
        libc::SYS_socketpair,
        &[
            one_of(0, &[libc::AF_UNIX as u32]),
            Test {
                argument: 1,
                mask: 0xf,
                values: &[libc::SOCK_STREAM as u32, libc::SOCK_SEQPACKET as u32],
            },
        ],
    ),
];

const SOCKET: Call = (
    libc::SYS_socket,
    &[
        one_of(0, &[libc::AF_INET as u32, libc::AF_INET6 as u32]),
        Test {
            argument: 1,
            mask: 0xf,
            values: &[libc::SOCK_STREAM as u32, libc::SOCK_DGRAM as u32],
        },
        one_of(2, &[0, libc::IPPROTO_TCP as u32, libc::IPPROTO_UDP as u32]),
    ],
);

const PLAIN: [c_long; 118] = [
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_close,
    libc::SYS_fstat,
    libc::SYS_lstat,
    libc::SYS_stat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_lseek,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_preadv,
    libc::SYS_pwritev,
    libc::SYS_access,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_getdents64,
    libc::SYS_readlink,
    libc::SYS_readlinkat,
    libc::SYS_getcwd,
    libc::SYS_chdir,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_mkdir,
    libc::SYS_mkdirat,
    libc::SYS_rmdir,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_symlink,
    libc::SYS_symlinkat,
    libc::SYS_link,
    libc::SYS_linkat,
    libc::SYS_truncate,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_fadvise64,
    libc::SYS_copy_file_range,
    libc::SYS_sendfile,
    libc::SYS_statfs,
    libc::SYS_fstatfs,
    libc::SYS_umask,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_brk,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_restart_syscall,
    libc::SYS_pipe,
    libc::SYS_pipe2,
    libc::SYS_dup,
    libc::SYS_dup2,
    libc::SYS_dup3,
    libc::SYS_eventfd2,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_select,
    libc::SYS_pselect6,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_gettimeofday,
    libc::SYS_time,
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_getppid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_getgroups,
    libc::SYS_getresuid,
    libc::SYS_getresgid,
    libc::SYS_capget,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_uname,
    libc::SYS_sysinfo,
    libc::SYS_getrusage,
    libc::SYS_times,
    libc::SYS_getrandom,
    libc::SYS_futex,
    libc::SYS_set_tid_address,
    libc::SYS_set_robust_list,
    libc::SYS_rseq,
    libc::SYS_arch_prctl,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_yield,
    libc::SYS_sched_getparam,
    libc::SYS_sched_getscheduler,
    libc::SYS_getpriority,
    libc::SYS_kill,
    libc::SYS_tgkill,
    libc::SYS_tkill,
    libc::SYS_execve,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_accept4,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_getsockopt,
];

const BUFFERS: [i32; 4] = [
    libc::SO_SNDBUF,
    libc::SO_RCVBUF,
    libc::SO_SNDBUFFORCE,
    libc::SO_RCVBUFFORCE,
];

const TRANSFER: [c_long; 7] = [
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_sendmmsg,
    libc::SYS_recvmmsg,
    libc::SYS_shutdown,
];

const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const X86_64: u32 = 0xc000_003e;

const fn refuse(errno: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | errno as u32
}

const fn step(code: u32, k: u32) -> sock_filter {
    sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn load(offset: u32) -> sock_filter {
    step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, offset)
}

const fn give(verdict: u32) -> sock_filter {
    step(libc::BPF_RET | libc::BPF_K, verdict)
}

fn equal(value: u32, hit: usize, miss: usize) -> sock_filter {
    sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt: u8::try_from(hit).unwrap(),
        jf: u8::try_from(miss).unwrap(),
        k: value,
    }
}

fn setsockopt() -> Vec<sock_filter> {
    let mut block = vec![
        load(16 + 8 + 4),
        equal(0, 0, BUFFERS.len() + 6),
        load(16 + 16 + 4),
        equal(0, 0, BUFFERS.len() + 4),
        load(16 + 8),
        equal(libc::SOL_SOCKET as u32, 0, BUFFERS.len() + 1),
        load(16 + 16),
    ];
    for (at, option) in BUFFERS.iter().enumerate() {
        block.push(equal(*option as u32, BUFFERS.len() - at, 0));
    }
    block.push(give(ALLOW));
    block.push(give(refuse(libc::EPERM)));
    block
}

pub fn program(net: bool, listen: bool) -> Vec<sock_filter> {
    let mut code = vec![
        load(4),
        equal(X86_64, 1, 0),
        give(refuse(libc::ENOSYS)),
        load(0),
    ];
    let unchecked = PLAIN.iter().chain(&TRANSFER).map(|call| (*call, &[][..]));
    let calls = unchecked.chain(CHECKED).chain(net.then_some(SOCKET));
    let calls = calls.chain(listen.then_some((libc::SYS_listen, &[][..])));
    for (call, tests) in calls {
        let mut block = Vec::new();
        for test in tests {
            block.push(load(16 + 8 * test.argument + 4));
            block.push(equal(0, 0, test.values.len() + 2));
            block.push(load(16 + 8 * test.argument));
            block.push(step(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, test.mask));
            for (at, value) in test.values.iter().enumerate() {
                block.push(equal(*value, test.values.len() - at, 0));
            }
            block.push(give(refuse(libc::EPERM)));
        }
        block.push(give(ALLOW));
        code.push(equal(call as u32, 0, block.len()));
        code.append(&mut block);
    }
    let mut block = setsockopt();
    code.push(equal(libc::SYS_setsockopt as u32, 0, block.len()));
    code.append(&mut block);
    code.push(give(refuse(libc::ENOSYS)));
    code
}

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
