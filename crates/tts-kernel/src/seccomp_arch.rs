//! Linux `x86_64` and `aarch64` 64-bit syscall ABI tables for seccomp cBPF generation and verification.

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;

impl Arch {
    pub const fn native() -> Arch {
        #[cfg(target_arch = "x86_64")]
        return Arch::X86_64;
        #[cfg(target_arch = "aarch64")]
        return Arch::Aarch64;
    }

    pub const fn audit_arch(self) -> u32 {
        match self {
            Arch::X86_64 => AUDIT_ARCH_X86_64,
            Arch::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }
}

pub struct Syscalls {
    pub plain: &'static [i32],
    pub transfer: &'static [i32],
    pub never: &'static [i32],
    pub clone: i32,
    pub fcntl: i32,
    pub ioctl: i32,
    pub prctl: i32,
    pub prlimit64: i32,
    pub socketpair: i32,
    pub socket: i32,
    pub listen: i32,
    pub setsockopt: i32,
}

const fn syscalls(
    plain: &'static [i32],
    transfer: &'static [i32],
    never: &'static [i32],
    g: [i32; 9],
) -> Syscalls {
    Syscalls {
        plain,
        transfer,
        never,
        clone: g[0],
        fcntl: g[1],
        ioctl: g[2],
        prctl: g[3],
        prlimit64: g[4],
        socketpair: g[5],
        socket: g[6],
        listen: g[7],
        setsockopt: g[8],
    }
}

const PLAIN_X86_64: [i32; 118] = [
    0, 1, 3, 5, 6, 4, 262, 332, 8, 17, 18, 19, 20, 295, 296, 21, 269, 439, 2, 257, 217, 89, 267,
    79, 80, 82, 264, 316, 83, 258, 84, 87, 263, 88, 266, 86, 265, 76, 77, 285, 74, 75, 221, 326,
    40, 137, 138, 95, 9, 10, 11, 25, 28, 12, 13, 14, 15, 131, 219, 22, 293, 32, 33, 292, 290, 291,
    233, 232, 281, 441, 7, 271, 23, 270, 35, 230, 228, 229, 96, 201, 39, 186, 110, 102, 107, 104,
    108, 115, 118, 120, 125, 60, 231, 63, 99, 98, 100, 318, 202, 218, 273, 334, 158, 204, 24, 143,
    145, 140, 62, 234, 200, 59, 42, 49, 288, 51, 52, 55,
];

const TRANSFER_X86_64: [i32; 7] = [44, 45, 46, 47, 307, 299, 48];

pub const NEVER_X86_64: [i32; 96] = [
    57, 58, 435, 322, 101, 310, 311, 434, 424, 438, 440, 312, 308, 272, 165, 166, 155, 161, 90, 91,
    268, 92, 93, 94, 260, 132, 235, 261, 280, 188, 189, 190, 197, 198, 199, 133, 259, 68, 69, 70,
    71, 64, 65, 66, 29, 30, 31, 240, 241, 242, 243, 244, 248, 249, 250, 321, 298, 323, 425, 426,
    427, 253, 294, 254, 300, 105, 106, 113, 114, 117, 119, 116, 126, 141, 203, 144, 142, 314, 251,
    135, 246, 169, 175, 313, 176, 167, 168, 163, 164, 227, 159, 170, 171, 179, 303, 304,
];

const PLAIN_AARCH64: [i32; 100] = [
    63, 64, 57, 80, 79, 291, 62, 67, 68, 65, 66, 69, 70, 48, 439, 56, 61, 78, 17, 49, 38, 276, 34,
    35, 36, 37, 45, 46, 47, 82, 83, 223, 285, 71, 43, 44, 166, 222, 226, 215, 216, 233, 214, 134,
    135, 139, 132, 128, 59, 23, 24, 19, 20, 21, 22, 441, 73, 72, 101, 115, 113, 114, 169, 172, 178,
    173, 174, 175, 176, 177, 158, 148, 150, 90, 93, 94, 160, 179, 165, 153, 278, 98, 96, 99, 293,
    123, 124, 121, 120, 141, 129, 131, 130, 221, 203, 200, 242, 204, 205, 209,
];

const TRANSFER_AARCH64: [i32; 7] = [206, 207, 211, 212, 269, 243, 210];

pub const NEVER_AARCH64: [i32; 88] = [
    435, 281, 117, 270, 271, 434, 424, 438, 440, 272, 268, 97, 40, 39, 41, 51, 52, 53, 55, 54, 88,
    5, 6, 7, 14, 15, 16, 33, 186, 189, 188, 187, 190, 193, 191, 194, 196, 195, 180, 181, 182, 183,
    184, 217, 218, 219, 280, 241, 282, 425, 426, 427, 26, 27, 262, 146, 144, 145, 143, 147, 149,
    159, 91, 140, 122, 119, 118, 274, 30, 92, 104, 142, 105, 273, 106, 224, 225, 89, 170, 112, 171,
    161, 162, 60, 264, 265, // Also refuse legacy numbers 1079/1071 if probed:
    1079, 1071,
];

pub const X86_64_SYSCALLS: Syscalls = syscalls(
    &PLAIN_X86_64,
    &TRANSFER_X86_64,
    &NEVER_X86_64,
    [56, 72, 16, 157, 302, 53, 41, 50, 54],
);

pub const AARCH64_SYSCALLS: Syscalls = syscalls(
    &PLAIN_AARCH64,
    &TRANSFER_AARCH64,
    &NEVER_AARCH64,
    [220, 25, 29, 167, 261, 199, 198, 201, 208],
);

pub const fn syscalls_of(arch: Arch) -> &'static Syscalls {
    match arch {
        Arch::X86_64 => &X86_64_SYSCALLS,
        Arch::Aarch64 => &AARCH64_SYSCALLS,
    }
}
