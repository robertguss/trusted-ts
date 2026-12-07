//! Linux Landlock and macOS Seatbelt box sandboxes and path canonicalization helpers.

#[cfg(target_os = "linux")]
pub(crate) mod cgroup;
#[cfg(target_os = "linux")]
pub(crate) mod filter;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod grant;
#[cfg(target_os = "linux")]
pub(crate) mod lock;
pub(crate) mod path;
#[cfg(any(target_os = "macos", test))]
pub(crate) mod seatbelt;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ResourceMode {
    #[default]
    Auto,
    Cgroup,
    Systemd,
    Container,
}

#[derive(Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum Bound {
    Group {
        memory: u64,
        tasks: u64,
        cpu_weight: u64,
    },
    Space(u64),
}

impl Bound {
    pub(crate) const DEFAULT_MEMORY: u64 = 1 << 30;
    pub(crate) const DEFAULT_TASKS: u64 = 64;
    pub(crate) const DEFAULT_CPU_WEIGHT: u64 = 100;
}

impl Default for Bound {
    fn default() -> Self {
        Self::Group {
            memory: Self::DEFAULT_MEMORY,
            tasks: Self::DEFAULT_TASKS,
            cpu_weight: Self::DEFAULT_CPU_WEIGHT,
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod seatbelt_darwin;
