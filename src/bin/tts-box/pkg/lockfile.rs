//! Cross-platform lockfile, optional adapter, program guard, and Linux-box support checks (`contract/boxes.md` §1, §3.1).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::super::json::{DEPTH, Json, Kind};
use super::super::sandbox::path::{links, real, settled};

const UNWANTED: [&str; 4] = [
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
    "workspaces",
];
const REGISTRY: &str = "https://registry.npmjs.org/";

pub enum Failed {
    Refused(String),
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Npm(Vec<u8>),
}

pub(crate) fn linux_only_refusal(subject: &str) -> String {
    format!("{subject} requires Linux (Landlock + seccomp)")
}

pub(crate) fn check_boxes_supported(has_boxes: bool, is_linux: bool) -> Result<(), String> {
    if has_boxes && !is_linux {
        Err(linux_only_refusal("boxes"))
    } else {
        Ok(())
    }
}

pub(super) fn refused(path: &Path, reason: impl std::fmt::Display) -> Failed {
    Failed::Refused(format!("{}: {reason}", path.display()))
}

pub(super) fn io(path: &Path) -> impl Fn(io::Error) -> Failed + '_ {
    move |error| refused(path, error)
}

pub(super) fn parsed<'a>(path: &Path, bytes: &'a [u8]) -> Result<Json<'a>, Failed> {
    let text = std::str::from_utf8(bytes).ok();
    let json = text.and_then(|text| Json::parse(text, DEPTH));
    json.ok_or_else(|| refused(path, "not valid JSON"))
}

fn here() -> Result<PathBuf, String> {
    env::current_dir().map_err(|error| error.to_string())
}

fn named() -> Result<PathBuf, String> {
    let here = here()?;
    let folders = env::var_os("PATH").unwrap_or_default();
    let found = env::split_paths(&folders)
        .map(|folder| here.join(folder).join("node"))
        .find(|file| file.is_file());
    found.ok_or_else(|| "no node on PATH".to_string())
}

pub fn node() -> Result<PathBuf, String> {
    real(&named()?)
}

pub(super) fn shipped(node: &Path) -> PathBuf {
    let prefix = node.ancestors().nth(2).unwrap_or(node);
    prefix.join("lib/node_modules/npm")
}

pub fn programs() -> Result<Vec<PathBuf>, String> {
    let here = here()?;
    let named = named()?;
    let mut found = vec![named, shipped(&node()?)];
    for name in ["PATH", "LD_LIBRARY_PATH"] {
        let folders = env::var_os(name);
        let folders = folders.iter().flat_map(env::split_paths);
        found.extend(folders.map(|folder| here.join(folder)));
    }
    let mut kept = Vec::new();
    for path in found {
        links(&path, &mut kept);
        kept.push(settled(&path));
    }
    Ok(kept)
}

pub(super) fn regular_tarball_name(tarball: &str) -> bool {
    let Some(stem) = tarball.strip_suffix(".tgz") else {
        return false;
    };
    !stem.is_empty()
        && !stem.contains('/')
        && !stem.contains('\\')
        && !stem.contains("..")
        && !stem.contains('\0')
}

fn valid_resolved(resolved: &str, source: &Path) -> bool {
    if let Some(rest) = resolved.strip_prefix(REGISTRY) {
        return rest.ends_with(".tgz")
            && rest.len() > ".tgz".len()
            && !rest
                .bytes()
                .any(|b| b <= b' ' || matches!(b, b'\\' | b'?' | b'#'))
            && !rest
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    }
    if let Some(tarball) = resolved.strip_prefix("file:")
        && regular_tarball_name(tarball)
    {
        return fs::symlink_metadata(source.join(tarball))
            .is_ok_and(|meta| meta.file_type().is_file());
    }
    false
}

pub(super) fn check(package: &Json, lock: &Json, source: &Path) -> Result<(), String> {
    let deps = package.get("dependencies").map_or(&[][..], Json::entries);
    if deps.len() != 1 || deps[0].1.text().is_none() {
        return Err("package.json must name exactly one package under dependencies".to_string());
    }
    if let Some(key) = UNWANTED.iter().find(|key| package.get(key).is_some()) {
        return Err(format!("package.json may not have {key}"));
    }
    if lock.get("lockfileVersion").and_then(Json::whole) != Some(3) {
        return Err("package-lock.json must have lockfileVersion 3".to_string());
    }
    let Some(Kind::Object(packages)) = lock.get("packages").map(|p| &p.kind) else {
        return Err("package-lock.json names no packages".to_string());
    };
    let non_root: Vec<_> = packages
        .iter()
        .filter(|(name, _)| !name.is_empty())
        .collect();
    if non_root.is_empty() {
        return Err("package-lock.json names no packages".to_string());
    }
    for (name, entry) in non_root {
        let integrity = entry.get("integrity").and_then(Json::text).unwrap_or("");
        if integrity.len() <= 7 || !integrity.starts_with("sha512-") {
            return Err(format!("package-lock.json: {name} has no sha512 integrity"));
        }
        let Some(resolved) = entry.get("resolved").and_then(Json::text) else {
            return Err(format!("package-lock.json: {name} has no resolved URL"));
        };
        if !valid_resolved(resolved, source) {
            return Err(format!(
                "package-lock.json: {name} has unapproved resolved URL {resolved}"
            ));
        }
    }
    Ok(())
}

pub(super) fn read_regular(path: &Path) -> Result<Vec<u8>, Failed> {
    let meta = fs::symlink_metadata(path).map_err(io(path))?;
    if !meta.file_type().is_file() {
        return Err(refused(path, "not a regular file"));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(io(path))?;
    if !file.metadata().map_err(io(path))?.file_type().is_file() {
        return Err(refused(path, "not a regular file"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io(path))?;
    Ok(bytes)
}

pub(super) fn optional_adapter(source: &Path) -> Result<Option<Vec<u8>>, Failed> {
    let path = source.join("adapter.mjs");
    match fs::symlink_metadata(&path) {
        Ok(_) => read_regular(&path).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(refused(&path, error)),
    }
}

#[cfg(test)]
mod tests {
    use super::{check_boxes_supported, linux_only_refusal};

    #[test]
    fn linux_only_refusal_and_boxes_gate_format_cleanly() {
        for sub in ["run", "add", "install", "status"] {
            let msg = linux_only_refusal(sub);
            assert_eq!(msg, format!("{sub} requires Linux (Landlock + seccomp)"));
        }
        assert!(check_boxes_supported(false, false).is_ok());
        assert!(check_boxes_supported(false, true).is_ok());
        assert!(check_boxes_supported(true, true).is_ok());
        assert_eq!(
            check_boxes_supported(true, false),
            Err("boxes requires Linux (Landlock + seccomp)".to_string())
        );
    }
}
