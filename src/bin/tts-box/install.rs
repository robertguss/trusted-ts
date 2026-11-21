use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, id};

use super::json::{DEPTH, Json};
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

pub enum Failed {
    Refused(String),
    Npm(Vec<u8>),
}

fn refused(path: &Path, reason: impl std::fmt::Display) -> Failed {
    Failed::Refused(format!("{}: {reason}", path.display()))
}

fn io(path: &Path) -> impl Fn(io::Error) -> Failed + '_ {
    move |error| refused(path, error)
}

fn parsed<'a>(path: &Path, bytes: &'a [u8]) -> Result<Json<'a>, Failed> {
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

fn npm(node: &Path) -> Result<PathBuf, Failed> {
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

fn check(package: &Json, lock: &Json) -> Result<(), String> {
    let named = package
        .get("dependencies")
        .map_or(0, |all| all.entries().len());
    if named != 1 {
        return Err("package.json must name exactly one package under dependencies".to_string());
    }
    if let Some(key) = UNWANTED.iter().find(|key| package.get(key).is_some()) {
        return Err(format!("package.json may not have {key}"));
    }
    if lock.get("lockfileVersion").and_then(Json::whole) != Some(3) {
        return Err("package-lock.json must have lockfileVersion 3".to_string());
    }
    let packages = lock.get("packages").map_or(&[][..], Json::entries);
    if packages.is_empty() {
        return Err("package-lock.json names no packages".to_string());
    }
    for (name, entry) in packages.iter().filter(|(name, _)| !name.is_empty()) {
        let integrity = entry.get("integrity").and_then(Json::text).unwrap_or("");
        if integrity.len() <= 7 || !integrity.starts_with("sha512-") {
            return Err(format!("package-lock.json: {name} has no sha512 integrity"));
        }
    }
    Ok(())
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
    if !output.status.success() || digits.len() != 64 {
        return Err(io::Error::other("sha256sum gave no hash"));
    }
    Ok(digits.to_string())
}

fn clear(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(found) if found.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(_) => Ok(()),
    }
}

fn place(path: &Path, bytes: &[u8]) -> io::Result<()> {
    clear(path)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)
}

fn copy(source: &Path, held: &Path) -> io::Result<()> {
    for found in fs::read_dir(source)? {
        let file = found?.path();
        if file.extension().is_some_and(|ending| ending == "tgz") && file.is_file() {
            fs::copy(&file, held.join(file.file_name().unwrap()))?;
        }
    }
    Ok(())
}

fn ci(node: &Path, npm: &Path, staging: &Path, held: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut command = Command::new(env::current_exe()?);
    command.arg("run").arg(id().to_string()).arg(held);
    command.arg("--install").arg(flag("--write=", staging));
    command.arg(flag("--read=", npm)).arg("--env=HOME");
    let resolver = RESOLVER.iter().map(Path::new).filter(|file| file.exists());
    command.args(resolver.map(|file| flag("--read=", file)));
    command.arg("--").arg(node).arg(npm.join("bin/npm-cli.js"));
    command.args([
        "ci",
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
    check(&parsed(&manifest, &package)?, &parsed(&lockfile, &lock)?).map_err(Failed::Refused)?;
    let node = node().map_err(Failed::Refused)?;
    let npm = npm(&node)?;
    let stamp = hash(&lock).map_err(io(Path::new("sha256sum")))?;

    let staging = beside(&folder, ".staging");
    let held = staging.join("box");
    clear(&staging).map_err(io(&staging))?;
    fs::create_dir_all(&held).map_err(io(&held))?;
    fs::write(held.join("package.json"), &package).map_err(io(&held))?;
    fs::write(held.join("package-lock.json"), &lock).map_err(io(&held))?;
    copy(source, &held).map_err(io(source))?;
    if let Some(error) = ci(&node, &npm, &staging, &held).map_err(io(&staging))? {
        clear(&staging).map_err(io(&staging))?;
        return Err(Failed::Npm(error));
    }
    if !fs::symlink_metadata(&held).map_err(io(&held))?.is_dir() {
        return Err(refused(&held, "is no longer a folder"));
    }
    place(&held.join("entry.mjs"), ENTRY.as_bytes()).map_err(io(&held))?;
    let mark = beside(&folder, ".stamp");
    place(&mark, format!("{stamp}\n").as_bytes()).map_err(io(&mark))?;
    fs::rename(&held, &folder).map_err(io(&folder))?;
    clear(&staging).map_err(io(&staging))
}
