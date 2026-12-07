use libc::*;

use super::seccomp_arch::{AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, Arch, NEVER_X86_64, syscalls_of};

pub const MAX_INSNS: usize = 512;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketMode {
    Off,
    TcpOnly,
    Full,
}

struct Test<'a>(u32, u32, &'a [u32]);

const fn one_of(arg: u32, vals: &[u32]) -> Test<'_> {
    Test(arg, u32::MAX, vals)
}

pub const THREAD: u32 = (CLONE_THREAD | CLONE_FILES) as u32;
pub const THREAD_OPTIONAL: u32 = (CLONE_VM
    | CLONE_FS
    | CLONE_SIGHAND
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_DETACHED) as u32;

const fn u32s<const N: usize>(xs: [i32; N]) -> [u32; N] {
    let (mut out, mut i) = ([0u32; N], 0);
    while i < N {
        out[i] = xs[i] as u32;
        i += 1;
    }
    out
}
const FCNTL_CMDS: [u32; 13] = u32s([
    F_DUPFD,
    F_GETFD,
    F_SETFD,
    F_GETFL,
    F_SETFL,
    F_GETLK,
    F_SETLK,
    F_SETLKW,
    F_OFD_GETLK,
    F_OFD_SETLK,
    F_OFD_SETLKW,
    F_DUPFD_CLOEXEC,
    F_GETPIPE_SZ,
]);
const IOCTL_REQS: [u32; 6] = [
    TCGETS as u32,
    FIONBIO as u32,
    FIOCLEX as u32,
    FIONCLEX as u32,
    FIONREAD as u32,
    TIOCGWINSZ as u32,
];
const PRCTL_OPS: [u32; 2] = u32s([PR_SET_NAME, PR_GET_NAME]);
const SOCK_DOMS: [u32; 2] = u32s([AF_INET, AF_INET6]);
const BUFFERS: [i32; 4] = [SO_SNDBUF, SO_RCVBUF, SO_SNDBUFFORCE, SO_RCVBUFFORCE];

pub const NEVER: [c_long; 96] = {
    let (mut out, mut i) = ([0 as c_long; 96], 0);
    while i < 96 {
        out[i] = NEVER_X86_64[i] as c_long;
        i += 1;
    }
    out
};

pub const ALLOW: u32 = SECCOMP_RET_ALLOW;
pub const X86_64: u32 = AUDIT_ARCH_X86_64;
pub const AARCH64: u32 = AUDIT_ARCH_AARCH64;

pub const fn refuse(errno: i32) -> u32 {
    SECCOMP_RET_ERRNO | errno as u32
}
const fn insn(code: u32, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}
const fn step(code: u32, k: u32) -> sock_filter {
    insn(code, 0, 0, k)
}
const fn load(offset: u32) -> sock_filter {
    step(BPF_LD | BPF_W | BPF_ABS, offset)
}
const fn give(verdict: u32) -> sock_filter {
    step(BPF_RET | BPF_K, verdict)
}
const fn equal(value: u32, hit: usize, miss: usize) -> sock_filter {
    assert!(hit <= u8::MAX as usize && miss <= u8::MAX as usize);
    insn(BPF_JMP | BPF_JEQ | BPF_K, hit as u8, miss as u8, value)
}

struct Cursor<'a> {
    out: &'a mut [sock_filter; MAX_INSNS],
    len: usize,
}

impl Cursor<'_> {
    const fn push(&mut self, i: sock_filter) {
        self.out[self.len] = i;
        self.len += 1;
    }

    const fn push_all(&mut self, insns: &[sock_filter]) {
        let mut i = 0;
        while i < insns.len() {
            self.push(insns[i]);
            i += 1;
        }
    }

    const fn call_block(&mut self, call: i32, tests: &[Test<'_>]) {
        let (mut block_len, mut t) = (1, 0);
        while t < tests.len() {
            block_len += 5 + tests[t].2.len();
            t += 1;
        }
        self.push(equal(call as u32, 0, block_len));
        let mut t = 0;
        while t < tests.len() {
            let Test(arg, mask, vals) = tests[t];
            let (off, n) = (16 + 8 * arg, vals.len());
            self.push_all(&[
                load(off + 4),
                equal(0, 0, n + 2),
                load(off),
                step(BPF_ALU | BPF_AND | BPF_K, mask),
            ]);
            let mut at = 0;
            while at < n {
                self.push(equal(vals[at], n - at, 0));
                at += 1;
            }
            self.push(give(refuse(EPERM)));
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
    let mut c = Cursor { out, len: 0 };
    c.push_all(&[
        load(4),
        equal(arch.audit_arch(), 1, 0),
        give(refuse(ENOSYS)),
        load(0),
    ]);
    let (lists, mut li) = ([sys.plain, sys.transfer], 0);
    while li < 2 {
        let mut i = 0;
        while i < lists[li].len() {
            c.call_block(lists[li][i], &[]);
            i += 1;
        }
        li += 1;
    }
    c.call_block(sys.clone, &[Test(0, !THREAD_OPTIONAL, &[THREAD])]);
    c.call_block(sys.fcntl, &[one_of(1, &FCNTL_CMDS)]);
    c.call_block(sys.ioctl, &[one_of(1, &IOCTL_REQS)]);
    c.call_block(sys.prctl, &[one_of(0, &PRCTL_OPS)]);
    c.call_block(sys.prlimit64, &[one_of(0, &[0])]);
    c.call_block(
        sys.socketpair,
        &[
            one_of(0, &[AF_UNIX as u32]),
            Test(1, 0xf, &u32s([SOCK_STREAM, SOCK_SEQPACKET])),
        ],
    );
    match mode {
        SocketMode::Off => {}
        SocketMode::TcpOnly => c.call_block(
            sys.socket,
            &[
                one_of(0, &SOCK_DOMS),
                Test(1, 0xf, &[SOCK_STREAM as u32]),
                one_of(2, &u32s([0, IPPROTO_TCP])),
            ],
        ),
        SocketMode::Full => c.call_block(
            sys.socket,
            &[
                one_of(0, &SOCK_DOMS),
                Test(1, 0xf, &u32s([SOCK_STREAM, SOCK_DGRAM])),
                one_of(2, &u32s([0, IPPROTO_TCP, IPPROTO_UDP])),
            ],
        ),
    }
    if listen {
        c.call_block(sys.listen, &[]);
    }
    let bl = BUFFERS.len();
    c.push_all(&[
        equal(sys.setsockopt as u32, 0, 9 + bl),
        load(28),
        equal(0, 0, bl + 6),
        load(36),
        equal(0, 0, bl + 4),
        load(24),
        equal(SOL_SOCKET as u32, 0, bl + 1),
        load(32),
    ]);
    let mut at = 0;
    while at < bl {
        c.push(equal(BUFFERS[at] as u32, bl - at, 0));
        at += 1;
    }
    c.push_all(&[give(ALLOW), give(refuse(EPERM)), give(refuse(ENOSYS))]);
    c.len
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

/// Extra restrictions for operations older Landlock kernels cannot mediate.
/// Stack with the normal allowlist. A thread group ID stays fixed through exec,
/// and the normal filter permits only thread creation.
pub fn landlock_fallback(abi: u8, pid: u32) -> Vec<sock_filter> {
    let mut buf = [step(0, 0); MAX_INSNS];
    let mut c = Cursor {
        out: &mut buf,
        len: 0,
    };
    c.push_all(&[
        load(4),
        equal(Arch::native().audit_arch(), 1, 0),
        give(refuse(ENOSYS)),
        load(0),
    ]);
    if abi < 6 {
        for call in [SYS_kill, SYS_tkill, SYS_tgkill] {
            c.call_block(call as i32, &[one_of(0, &[pid])]);
        }
    }
    if abi < 3 {
        c.push_all(&[equal(SYS_truncate as u32, 0, 1), give(refuse(EPERM))]);
        // Truncating opens need a write-capable mode so Landlock checks WRITE_FILE.
        let modes = u32s([
            O_RDONLY,
            O_WRONLY,
            O_RDWR,
            O_TRUNC | O_WRONLY,
            O_TRUNC | O_RDWR,
        ]);
        let flags = |arg| Test(arg, (O_TRUNC | O_ACCMODE) as u32, &modes);
        #[cfg(target_arch = "x86_64")]
        c.call_block(SYS_open as i32, &[flags(1)]);
        c.call_block(SYS_openat as i32, &[flags(2)]);
    }
    c.push(give(ALLOW));
    c.out[..c.len].to_vec()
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
    let (mut acc, mut target, mut i) = (0u32, 0usize, 0usize);
    while i < code.len() {
        let insn = code[i];
        if i == target {
            target = i + 1;
            match u32::from(insn.code) {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = word_at(data, insn.k).expect("offset")
                }
                c if c == (BPF_ALU | BPF_AND | BPF_K) => acc &= insn.k,
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    target += usize::from(if acc == insn.k { insn.jt } else { insn.jf })
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                _ => panic!("unsupported BPF opcode"),
            }
        }
        i += 1;
    }
    panic!("BPF program fell off end without return")
}

pub fn spec_verdict_for(arch: Arch, mode: SocketMode, listen: bool, data: &SeccompData) -> u32 {
    if data.arch != arch.audit_arch() {
        return refuse(ENOSYS);
    }
    let (sys, nr) = (syscalls_of(arch), data.nr);
    if sys.plain.contains(&nr) || sys.transfer.contains(&nr) || (listen && nr == sys.listen) {
        return ALLOW;
    }
    let arg = |at: usize| u32::try_from(data.args[at]).ok();
    let ok = if nr == sys.clone {
        arg(0).is_some_and(|f| (f & !THREAD_OPTIONAL) == THREAD)
    } else if nr == sys.fcntl {
        arg(1).is_some_and(|c| FCNTL_CMDS.contains(&c))
    } else if nr == sys.ioctl {
        arg(1).is_some_and(|r| IOCTL_REQS.contains(&r))
    } else if nr == sys.prctl {
        arg(0).is_some_and(|o| PRCTL_OPS.contains(&o))
    } else if nr == sys.prlimit64 {
        data.args[0] == 0
    } else if nr == sys.socketpair {
        data.args[0] == AF_UNIX as u64
            && arg(1).is_some_and(|k| matches!((k & 0xf) as i32, SOCK_STREAM | SOCK_SEQPACKET))
    } else if nr == sys.socket && mode != SocketMode::Off {
        let full = mode == SocketMode::Full;
        arg(0).is_some_and(|d| SOCK_DOMS.contains(&d))
            && arg(1).is_some_and(|k| {
                (k & 0xf) as i32 == SOCK_STREAM || (full && (k & 0xf) as i32 == SOCK_DGRAM)
            })
            && arg(2).is_some_and(|p| {
                matches!(p as i32, 0 | IPPROTO_TCP) || (full && p as i32 == IPPROTO_UDP)
            })
    } else if nr == sys.setsockopt {
        arg(1)
            .zip(arg(2))
            .is_some_and(|(l, o)| l as i32 != SOL_SOCKET || !BUFFERS.contains(&(o as i32)))
    } else {
        return refuse(ENOSYS);
    };
    if ok { ALLOW } else { refuse(EPERM) }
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
                    check(sys.fcntl, arch_id, [0, libc::F_SETLK as u64, 0, 0, 0, 0]),
                    ALLOW
                );
                assert_eq!(
                    check(
                        sys.fcntl,
                        arch_id,
                        [0, libc::F_OFD_SETLKW as u64, 0, 0, 0, 0]
                    ),
                    ALLOW
                );
                assert_eq!(
                    check(sys.fcntl, arch_id, [0, libc::F_SETOWN as u64, 0, 0, 0, 0]),
                    refuse(libc::EPERM)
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

    #[test]
    fn fallback_covers_operations_missing_from_older_landlock_abis() {
        const PID: u32 = 42;
        for abi in 1..=6 {
            let code = super::landlock_fallback(abi, PID);
            let allowed = |nr, args| {
                evaluate(
                    &code,
                    &SeccompData {
                        arch: Arch::native().audit_arch(),
                        nr: nr as i32,
                        instruction_pointer: 0,
                        args,
                    },
                ) == ALLOW
            };
            for signal in [libc::SYS_kill, libc::SYS_tkill, libc::SYS_tgkill] {
                assert!(allowed(signal, [PID.into(), 0, 0, 0, 0, 0]));
                for other in [0, 99, u64::MAX] {
                    assert_eq!(allowed(signal, [other, 0, 0, 0, 0, 0]), abi >= 6);
                }
            }
            assert_eq!(allowed(libc::SYS_truncate, [0; 6]), abi >= 3);
            for (flags, legacy_allowed) in [
                (libc::O_RDONLY, true),
                (libc::O_RDONLY | libc::O_TRUNC, false),
                (libc::O_WRONLY | libc::O_TRUNC | libc::O_CREAT, true),
                (libc::O_RDWR | libc::O_TRUNC, true),
                (libc::O_ACCMODE | libc::O_TRUNC, false),
            ] {
                let expected = abi >= 3 || legacy_allowed;
                assert_eq!(
                    allowed(libc::SYS_openat, [0, 0, flags as u64, 0, 0, 0]),
                    expected
                );
                #[cfg(target_arch = "x86_64")]
                assert_eq!(
                    allowed(libc::SYS_open, [0, flags as u64, 0, 0, 0, 0]),
                    expected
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

    type Progs = [([sock_filter; MAX_INSNS], usize); 5];
    const MODES: [(SocketMode, bool); 5] = [
        (SocketMode::Off, false),
        (SocketMode::TcpOnly, false),
        (SocketMode::TcpOnly, true),
        (SocketMode::Full, false),
        (SocketMode::Full, true),
    ];

    const fn compiled_all(arch: Arch) -> Progs {
        let (mut out, mut i) = ([([step(0, 0); MAX_INSNS], 0); 5], 0);
        while i < 5 {
            out[i].1 = write_program_for(arch, MODES[i].0, MODES[i].1, &mut out[i].0);
            i += 1;
        }
        out
    }
    const X64: Progs = compiled_all(Arch::X86_64);
    const ARM: Progs = compiled_all(Arch::Aarch64);

    fn any_data(nr: i32) -> SeccompData {
        SeccompData {
            nr,
            arch: kani::any(),
            instruction_pointer: kani::any(),
            args: kani::any(),
        }
    }
    fn check_all_modes(arch: Arch, progs: &Progs) {
        let data = any_data(kani::any());
        for i in 0..5 {
            let (mode, listen) = MODES[i];
            assert_eq!(
                evaluate(&progs[i].0[..progs[i].1], &data),
                spec_verdict_for(arch, mode, listen, &data)
            );
        }
    }

    fn check_never(never: &[i32], progs: &Progs) {
        let idx: usize = kani::any();
        kani::assume(idx < never.len());
        let data = any_data(never[idx]);
        for i in 0..5 {
            assert_eq!(
                evaluate(&progs[i].0[..progs[i].1], &data),
                refuse(libc::ENOSYS)
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(400)]
    fn cbpf_matches_64bit_spec_in_every_mode_x86_64() {
        check_all_modes(Arch::X86_64, &X64);
    }

    #[kani::proof]
    #[kani::unwind(400)]
    fn cbpf_matches_64bit_spec_in_every_mode_aarch64() {
        check_all_modes(Arch::Aarch64, &ARM);
    }

    #[kani::proof]
    #[kani::unwind(400)]
    fn never_list_is_always_refused_with_enosys() {
        if kani::any() {
            check_never(&NEVER_AARCH64, &ARM);
        } else {
            check_never(&NEVER_X86_64, &X64);
        }
    }
}
