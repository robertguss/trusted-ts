use libc::{c_long, sock_filter};

pub const MAX_INSNS: usize = 512;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketMode {
    Off,
    TcpOnly,
    Full,
}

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

pub const THREAD: u32 = (libc::CLONE_THREAD | libc::CLONE_FILES) as u32;
pub const THREAD_OPTIONAL: u32 = (libc::CLONE_VM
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

const SOCKET_TCP: Call = (
    libc::SYS_socket,
    &[
        one_of(0, &[libc::AF_INET as u32, libc::AF_INET6 as u32]),
        Test {
            argument: 1,
            mask: 0xf,
            values: &[libc::SOCK_STREAM as u32],
        },
        one_of(2, &[0, libc::IPPROTO_TCP as u32]),
    ],
);

const SOCKET_FULL: Call = (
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

pub const NEVER: [c_long; 96] = [
    libc::SYS_fork,
    libc::SYS_vfork,
    libc::SYS_clone3,
    libc::SYS_execveat,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_send_signal,
    libc::SYS_pidfd_getfd,
    libc::SYS_process_madvise,
    libc::SYS_kcmp,
    libc::SYS_setns,
    libc::SYS_unshare,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_chmod,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_chown,
    libc::SYS_fchown,
    libc::SYS_lchown,
    libc::SYS_fchownat,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
    libc::SYS_utimensat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    libc::SYS_mknod,
    libc::SYS_mknodat,
    libc::SYS_msgget,
    libc::SYS_msgsnd,
    libc::SYS_msgrcv,
    libc::SYS_msgctl,
    libc::SYS_semget,
    libc::SYS_semop,
    libc::SYS_semctl,
    libc::SYS_shmget,
    libc::SYS_shmat,
    libc::SYS_shmctl,
    libc::SYS_mq_open,
    libc::SYS_mq_unlink,
    libc::SYS_mq_timedsend,
    libc::SYS_mq_timedreceive,
    libc::SYS_mq_notify,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_inotify_init,
    libc::SYS_inotify_init1,
    libc::SYS_inotify_add_watch,
    libc::SYS_fanotify_init,
    libc::SYS_setuid,
    libc::SYS_setgid,
    libc::SYS_setreuid,
    libc::SYS_setregid,
    libc::SYS_setresuid,
    libc::SYS_setresgid,
    libc::SYS_setgroups,
    libc::SYS_capset,
    libc::SYS_setpriority,
    libc::SYS_sched_setaffinity,
    libc::SYS_sched_setscheduler,
    libc::SYS_sched_setparam,
    libc::SYS_sched_setattr,
    libc::SYS_ioprio_set,
    libc::SYS_personality,
    libc::SYS_kexec_load,
    libc::SYS_reboot,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_adjtimex,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_quotactl,
    libc::SYS_name_to_handle_at,
    libc::SYS_open_by_handle_at,
];

pub const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
pub const X86_64: u32 = 0xc000_003e;

pub const fn refuse(errno: i32) -> u32 {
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

const fn equal(value: u32, hit: usize, miss: usize) -> sock_filter {
    assert!(hit <= u8::MAX as usize && miss <= u8::MAX as usize);
    sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt: hit as u8,
        jf: miss as u8,
        k: value,
    }
}

struct Cursor<'a> {
    out: &'a mut [sock_filter; MAX_INSNS],
    len: usize,
}

impl Cursor<'_> {
    const fn push(&mut self, insn: sock_filter) {
        self.out[self.len] = insn;
        self.len += 1;
    }

    const fn call_block(&mut self, call: c_long, tests: &[Test]) {
        let mut block_len = 1;
        let mut t = 0;
        while t < tests.len() {
            block_len += 5 + tests[t].values.len();
            t += 1;
        }
        self.push(equal(call as u32, 0, block_len));
        let mut t = 0;
        while t < tests.len() {
            let test = &tests[t];
            self.push(load(16 + 8 * test.argument + 4));
            self.push(equal(0, 0, test.values.len() + 2));
            self.push(load(16 + 8 * test.argument));
            self.push(step(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, test.mask));
            let mut at = 0;
            while at < test.values.len() {
                self.push(equal(test.values[at], test.values.len() - at, 0));
                at += 1;
            }
            self.push(give(refuse(libc::EPERM)));
            t += 1;
        }
        self.push(give(ALLOW));
    }
}

pub const fn write_program(
    mode: SocketMode,
    listen: bool,
    out: &mut [sock_filter; MAX_INSNS],
) -> usize {
    let mut cursor = Cursor { out, len: 0 };
    cursor.push(load(4));
    cursor.push(equal(X86_64, 1, 0));
    cursor.push(give(refuse(libc::ENOSYS)));
    cursor.push(load(0));

    let mut i = 0;
    while i < PLAIN.len() {
        cursor.call_block(PLAIN[i], &[]);
        i += 1;
    }
    let mut i = 0;
    while i < TRANSFER.len() {
        cursor.call_block(TRANSFER[i], &[]);
        i += 1;
    }
    let mut i = 0;
    while i < CHECKED.len() {
        cursor.call_block(CHECKED[i].0, CHECKED[i].1);
        i += 1;
    }
    match mode {
        SocketMode::Off => {}
        SocketMode::TcpOnly => cursor.call_block(SOCKET_TCP.0, SOCKET_TCP.1),
        SocketMode::Full => cursor.call_block(SOCKET_FULL.0, SOCKET_FULL.1),
    }
    if listen {
        cursor.call_block(libc::SYS_listen, &[]);
    }

    let sockopt_len = 9 + BUFFERS.len();
    cursor.push(equal(libc::SYS_setsockopt as u32, 0, sockopt_len));
    cursor.push(load(16 + 8 + 4));
    cursor.push(equal(0, 0, BUFFERS.len() + 6));
    cursor.push(load(16 + 16 + 4));
    cursor.push(equal(0, 0, BUFFERS.len() + 4));
    cursor.push(load(16 + 8));
    cursor.push(equal(libc::SOL_SOCKET as u32, 0, BUFFERS.len() + 1));
    cursor.push(load(16 + 16));
    let mut at = 0;
    while at < BUFFERS.len() {
        cursor.push(equal(BUFFERS[at] as u32, BUFFERS.len() - at, 0));
        at += 1;
    }
    cursor.push(give(ALLOW));
    cursor.push(give(refuse(libc::EPERM)));

    cursor.push(give(refuse(libc::ENOSYS)));
    cursor.len
}

pub fn program(mode: SocketMode, listen: bool) -> Vec<sock_filter> {
    let mut buf = [step(0, 0); MAX_INSNS];
    let len = write_program(mode, listen, &mut buf);
    buf[..len].to_vec()
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

fn word_at(data: &SeccompData, offset: u32) -> Option<u32> {
    match offset {
        0 => Some(data.nr as u32),
        4 => Some(data.arch),
        8 => Some(data.instruction_pointer as u32),
        12 => Some((data.instruction_pointer >> 32) as u32),
        16..=60 if offset.is_multiple_of(4) => {
            let arg = ((offset - 16) / 8) as usize;
            let shift = ((offset - 16) % 8) * 8;
            Some((data.args[arg] >> shift) as u32)
        }
        _ => None,
    }
}

pub fn evaluate(code: &[sock_filter], data: &SeccompData) -> u32 {
    let mut acc: u32 = 0;
    let mut target: usize = 0;
    let mut i: usize = 0;
    while i < code.len() {
        let insn = code[i];
        if i == target {
            target = i + 1;
            match u32::from(insn.code) {
                c if c == (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) => {
                    acc = word_at(data, insn.k).expect("valid seccomp_data word offset");
                }
                c if c == (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) => {
                    acc &= insn.k;
                }
                c if c == (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) => {
                    let skip = if acc == insn.k { insn.jt } else { insn.jf };
                    target += usize::from(skip);
                }
                c if c == (libc::BPF_RET | libc::BPF_K) => {
                    return insn.k;
                }
                _ => panic!("unsupported BPF opcode"),
            }
        }
        i += 1;
    }
    panic!("BPF program fell off end without return")
}

pub fn spec_verdict(mode: SocketMode, listen: bool, data: &SeccompData) -> u32 {
    if data.arch != X86_64 {
        return refuse(libc::ENOSYS);
    }
    let nr = c_long::from(data.nr);
    if PLAIN.contains(&nr) || TRANSFER.contains(&nr) || (listen && nr == libc::SYS_listen) {
        return ALLOW;
    }
    let u32_arg = |at: usize| u32::try_from(data.args[at]).ok();
    let verdict = |ok: bool| if ok { ALLOW } else { refuse(libc::EPERM) };
    match nr {
        libc::SYS_clone => {
            verdict(u32_arg(0).is_some_and(|flags| (flags & !THREAD_OPTIONAL) == THREAD))
        }
        libc::SYS_fcntl => verdict(u32_arg(1).is_some_and(|cmd| {
            matches!(
                cmd as i32,
                libc::F_DUPFD
                    | libc::F_GETFD
                    | libc::F_SETFD
                    | libc::F_GETFL
                    | libc::F_SETFL
                    | libc::F_DUPFD_CLOEXEC
                    | libc::F_GETPIPE_SZ
            )
        })),
        libc::SYS_ioctl => verdict(u32_arg(1).is_some_and(|req| {
            matches!(
                u64::from(req),
                libc::TCGETS
                    | libc::FIONBIO
                    | libc::FIOCLEX
                    | libc::FIONCLEX
                    | libc::FIONREAD
                    | libc::TIOCGWINSZ
            )
        })),
        libc::SYS_prctl => verdict(
            u32_arg(0)
                .is_some_and(|opt| matches!(opt as i32, libc::PR_SET_NAME | libc::PR_GET_NAME)),
        ),
        libc::SYS_prlimit64 => verdict(data.args[0] == 0),
        libc::SYS_socketpair => verdict(
            data.args[0] == libc::AF_UNIX as u64
                && u32_arg(1).is_some_and(|kind| {
                    matches!(
                        (kind & 0xf) as i32,
                        libc::SOCK_STREAM | libc::SOCK_SEQPACKET
                    )
                }),
        ),
        libc::SYS_socket if mode == SocketMode::TcpOnly => verdict(
            u32_arg(0)
                .is_some_and(|domain| matches!(domain as i32, libc::AF_INET | libc::AF_INET6))
                && u32_arg(1).is_some_and(|kind| (kind & 0xf) as i32 == libc::SOCK_STREAM)
                && u32_arg(2).is_some_and(|proto| matches!(proto as i32, 0 | libc::IPPROTO_TCP)),
        ),
        libc::SYS_socket if mode == SocketMode::Full => verdict(
            u32_arg(0)
                .is_some_and(|domain| matches!(domain as i32, libc::AF_INET | libc::AF_INET6))
                && u32_arg(1).is_some_and(|kind| {
                    matches!((kind & 0xf) as i32, libc::SOCK_STREAM | libc::SOCK_DGRAM)
                })
                && u32_arg(2).is_some_and(|proto| {
                    matches!(proto as i32, 0 | libc::IPPROTO_TCP | libc::IPPROTO_UDP)
                }),
        ),
        libc::SYS_setsockopt => verdict(match (u32_arg(1), u32_arg(2)) {
            (Some(level), Some(opt)) => {
                level as i32 != libc::SOL_SOCKET
                    || !matches!(
                        opt as i32,
                        libc::SO_SNDBUF
                            | libc::SO_RCVBUF
                            | libc::SO_SNDBUFFORCE
                            | libc::SO_RCVBUFFORCE
                    )
            }
            _ => false,
        }),
        _ => refuse(libc::ENOSYS),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ALLOW, NEVER, SeccompData, SocketMode, THREAD, THREAD_OPTIONAL, X86_64, evaluate, program,
        refuse, spec_verdict,
    };

    #[test]
    fn evaluator_and_spec_agree_across_modes_and_high_bits() {
        for (mode, listen) in [
            (SocketMode::Off, false),
            (SocketMode::TcpOnly, false),
            (SocketMode::TcpOnly, true),
            (SocketMode::Full, false),
            (SocketMode::Full, true),
        ] {
            let code = program(mode, listen);
            let check = |nr: i64, arch: u32, args: [u64; 6]| {
                let data = SeccompData {
                    nr: nr as i32,
                    arch,
                    instruction_pointer: 0,
                    args,
                };
                let got = evaluate(&code, &data);
                assert_eq!(got, spec_verdict(mode, listen, &data));
                got
            };
            assert_eq!(
                check(libc::SYS_read, 0x4000_0003, [0; 6]),
                refuse(libc::ENOSYS)
            );
            assert_eq!(check(libc::SYS_read, X86_64, [0; 6]), ALLOW);
            for &never in &NEVER {
                assert_eq!(check(never, X86_64, [0; 6]), refuse(libc::ENOSYS));
            }
            assert_eq!(
                check(
                    libc::SYS_clone,
                    X86_64,
                    [u64::from(THREAD | THREAD_OPTIONAL), 0, 0, 0, 0, 0]
                ),
                ALLOW
            );
            assert_eq!(
                check(
                    libc::SYS_clone,
                    X86_64,
                    [(1 << 32) | u64::from(THREAD), 0, 0, 0, 0, 0]
                ),
                refuse(libc::EPERM)
            );
            assert_eq!(
                check(
                    libc::SYS_fcntl,
                    X86_64,
                    [0, libc::F_GETFD as u64, 0, 0, 0, 0]
                ),
                ALLOW
            );
            assert_eq!(
                check(
                    libc::SYS_fcntl,
                    X86_64,
                    [0, (1 << 32) | libc::F_GETFD as u64, 0, 0, 0, 0]
                ),
                refuse(libc::EPERM)
            );
            assert_eq!(
                check(
                    libc::SYS_socket,
                    X86_64,
                    [libc::AF_INET as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
                ),
                if mode == SocketMode::Off {
                    refuse(libc::ENOSYS)
                } else {
                    ALLOW
                }
            );
            assert_eq!(
                check(
                    libc::SYS_socket,
                    X86_64,
                    [libc::AF_INET as u64, libc::SOCK_DGRAM as u64, 0, 0, 0, 0]
                ),
                match mode {
                    SocketMode::Off => refuse(libc::ENOSYS),
                    SocketMode::TcpOnly => refuse(libc::EPERM),
                    SocketMode::Full => ALLOW,
                }
            );
            assert_eq!(
                check(libc::SYS_listen, X86_64, [0; 6]),
                if listen { ALLOW } else { refuse(libc::ENOSYS) }
            );
        }
    }
}

#[cfg(kani)]
mod proofs {
    use libc::sock_filter;

    use super::{
        MAX_INSNS, NEVER, SeccompData, SocketMode, evaluate, refuse, spec_verdict, step,
        write_program,
    };

    const fn compiled(mode: SocketMode, listen: bool) -> ([sock_filter; MAX_INSNS], usize) {
        let mut buf = [step(0, 0); MAX_INSNS];
        let len = write_program(mode, listen, &mut buf);
        (buf, len)
    }

    const CODE_OFF: ([sock_filter; MAX_INSNS], usize) = compiled(SocketMode::Off, false);
    const CODE_TCP: ([sock_filter; MAX_INSNS], usize) = compiled(SocketMode::TcpOnly, false);
    const CODE_TCP_LISTEN: ([sock_filter; MAX_INSNS], usize) = compiled(SocketMode::TcpOnly, true);
    const CODE_NET: ([sock_filter; MAX_INSNS], usize) = compiled(SocketMode::Full, false);
    const CODE_LISTEN: ([sock_filter; MAX_INSNS], usize) = compiled(SocketMode::Full, true);

    #[kani::proof]
    #[kani::unwind(400)]
    fn cbpf_matches_64bit_spec_in_every_mode() {
        let data = SeccompData {
            nr: kani::any(),
            arch: kani::any(),
            instruction_pointer: kani::any(),
            args: kani::any(),
        };
        assert_eq!(
            evaluate(&CODE_OFF.0[..CODE_OFF.1], &data),
            spec_verdict(SocketMode::Off, false, &data)
        );
        assert_eq!(
            evaluate(&CODE_TCP.0[..CODE_TCP.1], &data),
            spec_verdict(SocketMode::TcpOnly, false, &data)
        );
        assert_eq!(
            evaluate(&CODE_TCP_LISTEN.0[..CODE_TCP_LISTEN.1], &data),
            spec_verdict(SocketMode::TcpOnly, true, &data)
        );
        assert_eq!(
            evaluate(&CODE_NET.0[..CODE_NET.1], &data),
            spec_verdict(SocketMode::Full, false, &data)
        );
        assert_eq!(
            evaluate(&CODE_LISTEN.0[..CODE_LISTEN.1], &data),
            spec_verdict(SocketMode::Full, true, &data)
        );
    }

    #[kani::proof]
    #[kani::unwind(400)]
    fn never_list_is_always_refused_with_enosys() {
        let idx: usize = kani::any();
        kani::assume(idx < NEVER.len());
        let data = SeccompData {
            nr: NEVER[idx] as i32,
            arch: kani::any(),
            instruction_pointer: kani::any(),
            args: kani::any(),
        };
        assert_eq!(
            evaluate(&CODE_OFF.0[..CODE_OFF.1], &data),
            refuse(libc::ENOSYS)
        );
        assert_eq!(
            evaluate(&CODE_TCP.0[..CODE_TCP.1], &data),
            refuse(libc::ENOSYS)
        );
        assert_eq!(
            evaluate(&CODE_TCP_LISTEN.0[..CODE_TCP_LISTEN.1], &data),
            refuse(libc::ENOSYS)
        );
        assert_eq!(
            evaluate(&CODE_NET.0[..CODE_NET.1], &data),
            refuse(libc::ENOSYS)
        );
        assert_eq!(
            evaluate(&CODE_LISTEN.0[..CODE_LISTEN.1], &data),
            refuse(libc::ENOSYS)
        );
    }
}
