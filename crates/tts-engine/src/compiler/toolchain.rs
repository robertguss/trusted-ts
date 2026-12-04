use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const TSC_FLAGS: [&str; 12] = [
    "--noEmit",
    "--strict",
    "--noUncheckedIndexedAccess",
    "--exactOptionalPropertyTypes",
    "--erasableSyntaxOnly",
    "--allowImportingTsExtensions",
    "--types",
    "",
    "--target",
    "esnext",
    "--module",
    "nodenext",
];

fn first_ts_binary(dir: &Path) -> Option<PathBuf> {
    ["tsgo", "tsc"]
        .iter()
        .map(|name| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn resolve_tsc(
    explicit: Option<&OsStr>,
    local_starts: &[PathBuf],
    exe_dir: Option<&Path>,
    toolchain_dir: Option<&OsStr>,
    home: Option<&Path>,
    path_dirs: &[PathBuf],
) -> PathBuf {
    if let Some(explicit) = explicit.filter(|v| !v.is_empty()) {
        return PathBuf::from(explicit);
    }
    let toolchain = toolchain_dir.filter(|v| !v.is_empty()).map(PathBuf::from);
    let mut dirs: Vec<PathBuf> = local_starts
        .iter()
        .flat_map(|start| start.ancestors().map(|a| a.join("node_modules/.bin")))
        .collect();
    dirs.extend(exe_dir.map(|dir| dir.join("toolchain/bin")));
    if let Some(dir) = &toolchain {
        dirs.push(dir.clone());
        dirs.push(dir.join("bin"));
    }
    dirs.extend(home.map(|dir| dir.join(".local/share/trusted-ts/toolchain/bin")));
    dirs.extend(path_dirs.iter().cloned());
    dirs.iter()
        .find_map(|dir| first_ts_binary(dir))
        .unwrap_or_else(|| PathBuf::from("tsc"))
}

pub fn find_tsc() -> PathBuf {
    let current_exe = env::current_exe().ok();
    let argv0 = env::args_os().next().map(PathBuf::from);
    let local_starts = [env::current_dir().ok(), argv0, current_exe.clone()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let path_dirs = env::var_os("PATH").map_or_else(Vec::new, |paths| {
        env::split_paths(&paths).collect::<Vec<_>>()
    });
    resolve_tsc(
        env::var_os("TTS_TSC").as_deref(),
        &local_starts,
        current_exe.as_deref().and_then(Path::parent),
        env::var_os("TTS_TOOLCHAIN_DIR").as_deref(),
        env::var_os("HOME").as_deref().map(Path::new),
        &path_dirs,
    )
}

pub fn typecheck_files<P: AsRef<OsStr>>(files: &[P]) -> bool {
    match Command::new(find_tsc())
        .args(TSC_FLAGS)
        .args(files)
        .status()
    {
        Ok(status) => status.success(),
        Err(error) => {
            eprintln!("tsc could not be run: {error}");
            false
        }
    }
}

#[cfg(test)]
#[path = "toolchain_tests.rs"]
mod tests;
