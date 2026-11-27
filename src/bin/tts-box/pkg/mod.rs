//! Supply-chain npm package resolution, lockfile verification, installation, and OSV auditing.

#[cfg(target_os = "linux")]
pub(crate) mod add;
pub(crate) mod audit;
#[cfg(target_os = "linux")]
pub(crate) mod install;
pub(crate) mod lockfile;
