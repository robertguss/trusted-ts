use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, id};

use super::json::{DEPTH, Json, Kind};
use super::path::{beside, flag, links, real, settled};

const ENTRY: &str = include_str!("entry.mjs");
const RESOLVER: [&str; 3] = ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"];
const UNWANTED: [&str; 4] = [
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
    "workspaces",
];
const OLDEST: (u32, u32) = (11, 10);
const REGISTRY: &str = "https://registry.npmjs.org/";

pub enum Failed {
    Refused(String),
    Npm(Vec<u8>),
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
    found.ok_or("no node on PATH".to_string())
}

pub fn node() -> Result<PathBuf, String> {
    real(&named()?)
}

fn shipped(node: &Path) -> PathBuf {
    let prefix = node.ancestors().nth(2).unwrap_or(node);
    prefix.join("lib/node_modules/npm")
}

pub fn programs() -> Result<Vec<PathBuf>, String> {
    let here = here()?;
    let named = named()?;
    let mut found = vec![named.clone(), shipped(&real(&named)?)];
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

pub(super) fn npm(node: &Path) -> Result<PathBuf, Failed> {
    let folder = shipped(node);
    let file = folder.join("package.json");
    let bytes = fs::read(&file).map_err(|error| refused(&file, error))?;
    let package = parsed(&file, &bytes)?;
    let version = package.get("version").and_then(Json::text).unwrap_or("");
    let mut parts = version.split('.').map(|part| part.parse::<u32>().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(major), Some(minor)) if (major, minor) >= OLDEST => folder
            .canonicalize()
            .map_err(|error| refused(&folder, error)),
        _ => Err(Failed::Refused(format!(
            "npm {version} is older than {}.{}",
            OLDEST.0, OLDEST.1
        ))),
    }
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

fn hash(bytes: &[u8]) -> io::Result<String> {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(bytes)?;
    let output = child.wait_with_output()?;
    let digits = String::from_utf8_lossy(&output.stdout);
    let digits = digits.split(' ').next().unwrap_or("");
    let lower_hex = digits
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !output.status.success() || digits.len() != 64 || !lower_hex {
        return Err(io::Error::other("sha256sum gave no hash"));
    }
    Ok(digits.to_string())
}

pub(super) fn stamp(lock: &[u8], adapter: Option<&[u8]>) -> io::Result<String> {
    let Some(adapter_bytes) = adapter else {
        return hash(lock);
    };
    let lock_hash = hash(lock)?;
    let adapter_hash = hash(adapter_bytes)?;
    let combined = format!("{lock_hash}\n{adapter_hash}\n");
    debug_assert_eq!(combined.len(), 130);
    hash(combined.as_bytes())
}

pub(super) fn clear(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(found) if found.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(_) => Ok(()),
    }
}

pub(super) fn place(path: &Path, bytes: &[u8]) -> io::Result<()> {
    clear(path)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)
}

fn copy(source: &Path, held: &Path) -> io::Result<()> {
    for found in fs::read_dir(source)? {
        let found = found?;
        let file = found.path();
        if file.extension().is_some_and(|ending| ending == "tgz") && found.file_type()?.is_file() {
            fs::copy(&file, held.join(file.file_name().unwrap()))?;
        }
    }
    Ok(())
}

pub(super) fn run_npm(
    node: &Path,
    npm: &Path,
    staging: &Path,
    held: &Path,
    npm_args: &[&str],
) -> io::Result<Option<Vec<u8>>> {
    let mut command = Command::new(env::current_exe()?);
    command.arg("run").arg(id().to_string()).arg(held);
    command.arg("--install").arg(flag("--write=", staging));
    command.arg(flag("--read=", npm)).arg("--env=HOME");
    let resolver = RESOLVER.iter().map(Path::new).filter(|file| file.exists());
    command.args(resolver.map(|file| flag("--read=", file)));
    command.arg("--").arg(node).arg(npm.join("bin/npm-cli.js"));
    command.args(npm_args);
    command.args([
        "--ignore-scripts",
        "--no-bin-links",
        "--allow-git=none",
        "--allow-remote=none",
        "--no-audit",
        "--no-fund",
        "--no-update-notifier",
    ]);
    command.arg(flag("--cache=", &staging.join("cache")));
    command.arg(flag("--userconfig=", &staging.join("npmrc")));
    command.arg(flag("--globalconfig=", &staging.join("npmrc-global")));
    command.env("HOME", staging).stdin(Stdio::null());
    let output = command.output()?;
    Ok((!output.status.success()).then_some(output.stderr))
}

pub fn install(source: &Path, folder: &Path) -> Result<(), Failed> {
    let parent = folder
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let parent = parent.unwrap_or(Path::new(".")).canonicalize();
    let name = folder
        .file_name()
        .ok_or_else(|| refused(folder, "not a folder name"))?;
    let folder = parent.map_err(io(folder))?.join(name);
    if fs::symlink_metadata(&folder).is_ok() {
        return Err(refused(&folder, "already exists"));
    }
    let (manifest, lockfile) = (
        source.join("package.json"),
        source.join("package-lock.json"),
    );
    let package = fs::read(&manifest).map_err(io(&manifest))?;
    let lock = fs::read(&lockfile).map_err(io(&lockfile))?;
    let adapter = optional_adapter(source)?;
    check(
        &parsed(&manifest, &package)?,
        &parsed(&lockfile, &lock)?,
        source,
    )
    .map_err(Failed::Refused)?;
    let node = node().map_err(Failed::Refused)?;
    let npm = npm(&node)?;
    let mark_hash = stamp(&lock, adapter.as_deref()).map_err(io(Path::new("sha256sum")))?;

    let staging = beside(&folder, ".staging");
    let held = staging.join("box");
    clear(&staging).map_err(io(&staging))?;
    fs::create_dir_all(&held).map_err(io(&held))?;
    fs::write(held.join("package.json"), &package).map_err(io(&held))?;
    fs::write(held.join("package-lock.json"), &lock).map_err(io(&held))?;
    copy(source, &held).map_err(io(source))?;
    if let Some(error) = run_npm(&node, &npm, &staging, &held, &["ci"]).map_err(io(&staging))? {
        clear(&staging).map_err(io(&staging))?;
        return Err(Failed::Npm(error));
    }
    if !fs::symlink_metadata(&held).map_err(io(&held))?.is_dir() {
        return Err(refused(&held, "is no longer a folder"));
    }
    place(&held.join("entry.mjs"), ENTRY.as_bytes()).map_err(io(&held))?;
    match &adapter {
        Some(bytes) => place(&held.join("adapter.mjs"), bytes).map_err(io(&held))?,
        None => clear(&held.join("adapter.mjs")).map_err(io(&held))?,
    }
    let mark = beside(&folder, ".stamp");
    place(&mark, format!("{mark_hash}\n").as_bytes()).map_err(io(&mark))?;
    fs::rename(&held, &folder).map_err(io(&folder))?;
    clear(&staging).map_err(io(&staging))
}
