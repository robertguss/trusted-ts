use libc::{c_long, sock_filter};

use super::seccomp_arch::{AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, Arch, NEVER_X86_64, syscalls_of};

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

pub const THREAD: u32 = (libc::CLONE_THREAD | libc::CLONE_FILES) as u32;
pub const THREAD_OPTIONAL: u32 = (libc::CLONE_VM
    | libc::CLONE_FS
    | libc::CLONE_SIGHAND
    | libc::CLONE_SYSVSEM
    | libc::CLONE_SETTLS
    | libc::CLONE_PARENT_SETTID
    | libc::CLONE_CHILD_CLEARTID
    | libc::CLONE_DETACHED) as u32;

const TEST_CLONE: [Test; 1] = [Test {
    argument: 0,
    mask: !THREAD_OPTIONAL,
    values: &[THREAD],
}];

const TEST_FCNTL: [Test; 1] = [one_of(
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
)];

const TEST_IOCTL: [Test; 1] = [one_of(
    1,
    &[
        libc::TCGETS as u32,
        libc::FIONBIO as u32,
        libc::FIOCLEX as u32,
        libc::FIONCLEX as u32,
        libc::FIONREAD as u32,
        libc::TIOCGWINSZ as u32,
    ],
)];

const TEST_PRCTL: [Test; 1] = [one_of(
    0,
    &[libc::PR_SET_NAME as u32, libc::PR_GET_NAME as u32],
)];

const TEST_PRLIMIT64: [Test; 1] = [one_of(0, &[0])];

const TEST_SOCKETPAIR: [Test; 2] = [
    one_of(0, &[libc::AF_UNIX as u32]),
    Test {
        argument: 1,
        mask: 0xf,
        values: &[libc::SOCK_STREAM as u32, libc::SOCK_SEQPACKET as u32],
    },
];

const TEST_SOCKET_TCP: [Test; 3] = [
    one_of(0, &[libc::AF_INET as u32, libc::AF_INET6 as u32]),
    Test {
        argument: 1,
        mask: 0xf,
        values: &[libc::SOCK_STREAM as u32],
    },
    one_of(2, &[0, libc::IPPROTO_TCP as u32]),
];

const TEST_SOCKET_FULL: [Test; 3] = [
    one_of(0, &[libc::AF_INET as u32, libc::AF_INET6 as u32]),
    Test {
        argument: 1,
        mask: 0xf,
        values: &[libc::SOCK_STREAM as u32, libc::SOCK_DGRAM as u32],
    },
    one_of(2, &[0, libc::IPPROTO_TCP as u32, libc::IPPROTO_UDP as u32]),
];

const BUFFERS: [i32; 4] = [
    libc::SO_SNDBUF,
    libc::SO_RCVBUF,
    libc::SO_SNDBUFFORCE,
    libc::SO_RCVBUFFORCE,
];

pub const NEVER: [c_long; 96] = {
    let mut out = [0 as c_long; 96];
    let mut i = 0;
    while i < 96 {
        out[i] = NEVER_X86_64[i] as c_long;
        i += 1;
    }
    out
};

pub const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
pub const X86_64: u32 = AUDIT_ARCH_X86_64;
pub const AARCH64: u32 = AUDIT_ARCH_AARCH64;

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

    const fn call_block(&mut self, call: i32, tests: &[Test]) {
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

pub const fn write_program_for(
    arch: Arch,
    mode: SocketMode,
    listen: bool,
    out: &mut [sock_filter; MAX_INSNS],
) -> usize {
    let sys = syscalls_of(arch);
    let mut cursor = Cursor { out, len: 0 };
    cursor.push(load(4));
    cursor.push(equal(arch.audit_arch(), 1, 0));
    cursor.push(give(refuse(libc::ENOSYS)));
    cursor.push(load(0));

    let mut i = 0;
    while i < sys.plain.len() {
        cursor.call_block(sys.plain[i], &[]);
        i += 1;
    }
    let mut i = 0;
    while i < sys.transfer.len() {
        cursor.call_block(sys.transfer[i], &[]);
        i += 1;
    }
    cursor.call_block(sys.clone, &TEST_CLONE);
    cursor.call_block(sys.fcntl, &TEST_FCNTL);
    cursor.call_block(sys.ioctl, &TEST_IOCTL);
    cursor.call_block(sys.prctl, &TEST_PRCTL);
    cursor.call_block(sys.prlimit64, &TEST_PRLIMIT64);
    cursor.call_block(sys.socketpair, &TEST_SOCKETPAIR);

    match mode {
        SocketMode::Off => {}
        SocketMode::TcpOnly => cursor.call_block(sys.socket, &TEST_SOCKET_TCP),
        SocketMode::Full => cursor.call_block(sys.socket, &TEST_SOCKET_FULL),
    }
    if listen {
        cursor.call_block(sys.listen, &[]);
    }

    let sockopt_len = 9 + BUFFERS.len();
    cursor.push(equal(sys.setsockopt as u32, 0, sockopt_len));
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

pub const fn write_program(
    mode: SocketMode,
    listen: bool,
    out: &mut [sock_filter; MAX_INSNS],
) -> usize {
    write_program_for(Arch::native(), mode, listen, out)
}

pub fn program_for(arch: Arch, mode: SocketMode, listen: bool) -> Vec<sock_filter> {
    let mut buf = [step(0, 0); MAX_INSNS];
    let len = write_program_for(arch, mode, listen, &mut buf);
    buf[..len].to_vec()
}

pub fn program(mode: SocketMode, listen: bool) -> Vec<sock_filter> {
    program_for(Arch::native(), mode, listen)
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

pub fn spec_verdict_for(arch: Arch, mode: SocketMode, listen: bool, data: &SeccompData) -> u32 {
    if data.arch != arch.audit_arch() {
        return refuse(libc::ENOSYS);
    }
    let sys = syscalls_of(arch);
    let nr = data.nr;
    if sys.plain.contains(&nr) || sys.transfer.contains(&nr) || (listen && nr == sys.listen) {
        return ALLOW;
    }
    let u32_arg = |at: usize| u32::try_from(data.args[at]).ok();
    let verdict = |ok: bool| if ok { ALLOW } else { refuse(libc::EPERM) };
    if nr == sys.clone {
        verdict(u32_arg(0).is_some_and(|flags| (flags & !THREAD_OPTIONAL) == THREAD))
    } else if nr == sys.fcntl {
        verdict(u32_arg(1).is_some_and(|cmd| {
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
        }))
    } else if nr == sys.ioctl {
        verdict(u32_arg(1).is_some_and(|req| {
            matches!(
                u64::from(req),
                libc::TCGETS
                    | libc::FIONBIO
                    | libc::FIOCLEX
                    | libc::FIONCLEX
                    | libc::FIONREAD
                    | libc::TIOCGWINSZ
            )
        }))
    } else if nr == sys.prctl {
        verdict(
            u32_arg(0)
                .is_some_and(|opt| matches!(opt as i32, libc::PR_SET_NAME | libc::PR_GET_NAME)),
        )
    } else if nr == sys.prlimit64 {
        verdict(data.args[0] == 0)
    } else if nr == sys.socketpair {
        verdict(
            data.args[0] == libc::AF_UNIX as u64
                && u32_arg(1).is_some_and(|kind| {
                    matches!(
                        (kind & 0xf) as i32,
                        libc::SOCK_STREAM | libc::SOCK_SEQPACKET
                    )
                }),
        )
    } else if nr == sys.socket && mode == SocketMode::TcpOnly {
        verdict(
            u32_arg(0)
                .is_some_and(|domain| matches!(domain as i32, libc::AF_INET | libc::AF_INET6))
                && u32_arg(1).is_some_and(|kind| (kind & 0xf) as i32 == libc::SOCK_STREAM)
                && u32_arg(2).is_some_and(|proto| matches!(proto as i32, 0 | libc::IPPROTO_TCP)),
        )
    } else if nr == sys.socket && mode == SocketMode::Full {
        verdict(
            u32_arg(0)
                .is_some_and(|domain| matches!(domain as i32, libc::AF_INET | libc::AF_INET6))
                && u32_arg(1).is_some_and(|kind| {
                    matches!((kind & 0xf) as i32, libc::SOCK_STREAM | libc::SOCK_DGRAM)
                })
                && u32_arg(2).is_some_and(|proto| {
                    matches!(proto as i32, 0 | libc::IPPROTO_TCP | libc::IPPROTO_UDP)
                }),
        )
    } else if nr == sys.setsockopt {
        verdict(match (u32_arg(1), u32_arg(2)) {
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
        })
    } else {
        refuse(libc::ENOSYS)
    }
}

pub fn spec_verdict(mode: SocketMode, listen: bool, data: &SeccompData) -> u32 {
    spec_verdict_for(Arch::native(), mode, listen, data)
}

#[cfg(test)]
mod tests {
    use super::{
        AARCH64, ALLOW, Arch, SeccompData, SocketMode, THREAD, THREAD_OPTIONAL, X86_64, evaluate,
        program_for, refuse, spec_verdict_for, syscalls_of,
    };

    #[test]
    fn evaluator_and_spec_agree_across_x86_64_and_aarch64_modes_and_high_bits() {
        for arch in [Arch::X86_64, Arch::Aarch64] {
            let sys = syscalls_of(arch);
            let arch_id = arch.audit_arch();
            let wrong_arch = if arch == Arch::X86_64 {
                AARCH64
            } else {
                X86_64
            };
            for (mode, listen) in [
                (SocketMode::Off, false),
                (SocketMode::TcpOnly, false),
                (SocketMode::TcpOnly, true),
                (SocketMode::Full, false),
                (SocketMode::Full, true),
            ] {
                let code = program_for(arch, mode, listen);
                let check = |nr: i32, a: u32, args: [u64; 6]| {
                    let data = SeccompData {
                        nr,
                        arch: a,
                        instruction_pointer: 0,
                        args,
                    };
                    let got = evaluate(&code, &data);
                    assert_eq!(got, spec_verdict_for(arch, mode, listen, &data));
                    got
                };
                assert_eq!(
                    check(sys.plain[0], 0x4000_0003, [0; 6]),
                    refuse(libc::ENOSYS)
                );
                assert_eq!(
                    check(sys.plain[0], wrong_arch, [0; 6]),
                    refuse(libc::ENOSYS)
                );
                assert_eq!(check(sys.plain[0], arch_id, [0; 6]), ALLOW);
                for &never in sys.never {
                    assert_eq!(check(never, arch_id, [0; 6]), refuse(libc::ENOSYS));
                }
                assert_eq!(
                    check(
                        sys.clone,
                        arch_id,
                        [u64::from(THREAD | THREAD_OPTIONAL), 0, 0, 0, 0, 0]
                    ),
                    ALLOW
                );
                assert_eq!(
                    check(
                        sys.clone,
                        arch_id,
                        [(1 << 32) | u64::from(THREAD), 0, 0, 0, 0, 0]
                    ),
                    refuse(libc::EPERM)
                );
                assert_eq!(
                    check(sys.fcntl, arch_id, [0, libc::F_GETFD as u64, 0, 0, 0, 0]),
                    ALLOW
                );
                assert_eq!(
                    check(
                        sys.fcntl,
                        arch_id,
                        [0, (1 << 32) | libc::F_GETFD as u64, 0, 0, 0, 0]
                    ),
                    refuse(libc::EPERM)
                );
                assert_eq!(
                    check(
                        sys.socket,
                        arch_id,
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
                        sys.socket,
                        arch_id,
                        [libc::AF_INET as u64, libc::SOCK_DGRAM as u64, 0, 0, 0, 0]
                    ),
                    match mode {
                        SocketMode::Off => refuse(libc::ENOSYS),
                        SocketMode::TcpOnly => refuse(libc::EPERM),
                        SocketMode::Full => ALLOW,
                    }
                );
                assert_eq!(
                    check(sys.listen, arch_id, [0; 6]),
                    if listen { ALLOW } else { refuse(libc::ENOSYS) }
                );
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_64_table_matches_host_libc_constants() {
        let sys = syscalls_of(Arch::X86_64);
        assert_eq!(sys.clone as i64, libc::SYS_clone);
        assert_eq!(sys.fcntl as i64, libc::SYS_fcntl);
        assert_eq!(sys.ioctl as i64, libc::SYS_ioctl);
        assert_eq!(sys.prctl as i64, libc::SYS_prctl);
        assert_eq!(sys.prlimit64 as i64, libc::SYS_prlimit64);
        assert_eq!(sys.socketpair as i64, libc::SYS_socketpair);
        assert_eq!(sys.socket as i64, libc::SYS_socket);
        assert_eq!(sys.listen as i64, libc::SYS_listen);
        assert_eq!(sys.setsockopt as i64, libc::SYS_setsockopt);
    }
}

#[cfg(kani)]
mod proofs {
    use libc::sock_filter;

    use super::super::seccomp_arch::NEVER_AARCH64;
    use super::{
        Arch, MAX_INSNS, NEVER_X86_64, SeccompData, SocketMode, evaluate, refuse, spec_verdict_for,
        step, write_program_for,
    };

    const fn compiled(
        arch: Arch,
        mode: SocketMode,
        listen: bool,
    ) -> ([sock_filter; MAX_INSNS], usize) {
        let mut buf = [step(0, 0); MAX_INSNS];
        let len = write_program_for(arch, mode, listen, &mut buf);
        (buf, len)
    }

    const X64_OFF: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::X86_64, SocketMode::Off, false);
    const X64_TCP: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::X86_64, SocketMode::TcpOnly, false);
    const X64_TCP_LISTEN: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::X86_64, SocketMode::TcpOnly, true);
    const X64_NET: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::X86_64, SocketMode::Full, false);
    const X64_LISTEN: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::X86_64, SocketMode::Full, true);

    const ARM_OFF: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::Aarch64, SocketMode::Off, false);
    const ARM_TCP: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::Aarch64, SocketMode::TcpOnly, false);
    const ARM_TCP_LISTEN: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::Aarch64, SocketMode::TcpOnly, true);
    const ARM_NET: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::Aarch64, SocketMode::Full, false);
    const ARM_LISTEN: ([sock_filter; MAX_INSNS], usize) =
        compiled(Arch::Aarch64, SocketMode::Full, true);

    #[kani::proof]
    #[kani::unwind(400)]
    fn cbpf_matches_64bit_spec_in_every_mode_x86_64() {
        let data = SeccompData {
            nr: kani::any(),
            arch: kani::any(),
            instruction_pointer: kani::any(),
            args: kani::any(),
        };
        assert_eq!(
            evaluate(&X64_OFF.0[..X64_OFF.1], &data),
            spec_verdict_for(Arch::X86_64, SocketMode::Off, false, &data)
        );
        assert_eq!(
            evaluate(&X64_TCP.0[..X64_TCP.1], &data),
            spec_verdict_for(Arch::X86_64, SocketMode::TcpOnly, false, &data)
        );
        assert_eq!(
            evaluate(&X64_TCP_LISTEN.0[..X64_TCP_LISTEN.1], &data),
            spec_verdict_for(Arch::X86_64, SocketMode::TcpOnly, true, &data)
        );
        assert_eq!(
            evaluate(&X64_NET.0[..X64_NET.1], &data),
            spec_verdict_for(Arch::X86_64, SocketMode::Full, false, &data)
        );
        assert_eq!(
            evaluate(&X64_LISTEN.0[..X64_LISTEN.1], &data),
            spec_verdict_for(Arch::X86_64, SocketMode::Full, true, &data)
        );
    }

    #[kani::proof]
    #[kani::unwind(400)]
    fn cbpf_matches_64bit_spec_in_every_mode_aarch64() {
        let data = SeccompData {
            nr: kani::any(),
            arch: kani::any(),
            instruction_pointer: kani::any(),
            args: kani::any(),
        };
        assert_eq!(
            evaluate(&ARM_OFF.0[..ARM_OFF.1], &data),
            spec_verdict_for(Arch::Aarch64, SocketMode::Off, false, &data)
        );
        assert_eq!(
            evaluate(&ARM_TCP.0[..ARM_TCP.1], &data),
            spec_verdict_for(Arch::Aarch64, SocketMode::TcpOnly, false, &data)
        );
        assert_eq!(
            evaluate(&ARM_TCP_LISTEN.0[..ARM_TCP_LISTEN.1], &data),
            spec_verdict_for(Arch::Aarch64, SocketMode::TcpOnly, true, &data)
        );
        assert_eq!(
            evaluate(&ARM_NET.0[..ARM_NET.1], &data),
            spec_verdict_for(Arch::Aarch64, SocketMode::Full, false, &data)
        );
        assert_eq!(
            evaluate(&ARM_LISTEN.0[..ARM_LISTEN.1], &data),
            spec_verdict_for(Arch::Aarch64, SocketMode::Full, true, &data)
        );
    }

    #[kani::proof]
    #[kani::unwind(400)]
    fn never_list_is_always_refused_with_enosys() {
        let use_arm: bool = kani::any();
        if use_arm {
            let idx: usize = kani::any();
            kani::assume(idx < NEVER_AARCH64.len());
            let data = SeccompData {
                nr: NEVER_AARCH64[idx],
                arch: kani::any(),
                instruction_pointer: kani::any(),
                args: kani::any(),
            };
            assert_eq!(
                evaluate(&ARM_OFF.0[..ARM_OFF.1], &data),
                refuse(libc::ENOSYS)
            );
            assert_eq!(
                evaluate(&ARM_TCP.0[..ARM_TCP.1], &data),
                refuse(libc::ENOSYS)
            );
            assert_eq!(
                evaluate(&ARM_TCP_LISTEN.0[..ARM_TCP_LISTEN.1], &data),
                refuse(libc::ENOSYS)
            );
            assert_eq!(
                evaluate(&ARM_NET.0[..ARM_NET.1], &data),
                refuse(libc::ENOSYS)
            );
            assert_eq!(
                evaluate(&ARM_LISTEN.0[..ARM_LISTEN.1], &data),
                refuse(libc::ENOSYS)
            );
        } else {
            let idx: usize = kani::any();
            kani::assume(idx < NEVER_X86_64.len());
            let data = SeccompData {
                nr: NEVER_X86_64[idx],
                arch: kani::any(),
                instruction_pointer: kani::any(),
                args: kani::any(),
            };
            assert_eq!(
                evaluate(&X64_OFF.0[..X64_OFF.1], &data),
                refuse(libc::ENOSYS)
            );
            assert_eq!(
                evaluate(&X64_TCP.0[..X64_TCP.1], &data),
                refuse(libc::ENOSYS)
            );
            assert_eq!(
                evaluate(&X64_TCP_LISTEN.0[..X64_TCP_LISTEN.1], &data),
                refuse(libc::ENOSYS)
            );
            assert_eq!(
                evaluate(&X64_NET.0[..X64_NET.1], &data),
                refuse(libc::ENOSYS)
            );
            assert_eq!(
                evaluate(&X64_LISTEN.0[..X64_LISTEN.1], &data),
                refuse(libc::ENOSYS)
            );
        }
    }
}
