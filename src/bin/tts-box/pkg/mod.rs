//! Supply-chain npm package resolution, lockfile verification, installation, and OSV auditing.

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod add;
pub(crate) mod audit;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod install;
pub(crate) mod lockfile;
