use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, id};

use tts_kernel::crypto::sha256_hex;

use super::super::json::Json;
use super::super::sandbox::path::{beside, flag};
use super::lockfile::{
    BoxEntry, Failed, check, io, node, optional_app, optional_entry, parsed, refused, shipped,
};

const ENTRY: &str = include_str!("../entry.mjs");
pub(crate) const BRIDGE: &str = include_str!("../bridge.mjs");
const RESOLVER: [&str; 3] = ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"];
const OLDEST: (u32, u32) = (11, 10);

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

pub(crate) fn stamp(lock: &[u8], entry: &BoxEntry, app_files: &[(String, Vec<u8>)]) -> String {
    let lock_hash = sha256_hex(lock);
    let mut combined = match entry {
        BoxEntry::Plain => return lock_hash,
        BoxEntry::Adapter(bytes) => format!("{lock_hash}\n{}\n", sha256_hex(bytes)),
        BoxEntry::Bridge(bytes) => format!("bridge\n{lock_hash}\n{}\n", sha256_hex(bytes)),
    };
    for (rel, bytes) in app_files {
        combined.push_str(rel);
        combined.push('\t');
        combined.push_str(&sha256_hex(bytes));
        combined.push('\n');
    }
    sha256_hex(combined.as_bytes())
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
    let mut cmd = Command::new(env::current_exe()?);
    cmd.args(["run", &id().to_string()])
        .arg(held)
        .arg("--install")
        .arg(flag("--write=", staging))
        .arg(flag("--read=", npm))
        .arg("--env=HOME");
    if let Some(root) = super::lockfile::distro_npm_read(npm) {
        cmd.arg(flag("--read=", root));
    }
    for f in RESOLVER.iter().map(Path::new).filter(|f| f.exists()) {
        cmd.arg(flag("--read=", f));
    }
    cmd.arg("--")
        .arg(node)
        .arg(npm.join("bin/npm-cli.js"))
        .args(npm_args)
        .args([
            "--ignore-scripts",
            "--no-bin-links",
            "--allow-git=none",
            "--allow-remote=none",
            "--no-audit",
            "--no-fund",
            "--no-update-notifier",
        ]);
    for (k, v) in [
        ("--cache=", "cache"),
        ("--userconfig=", "npmrc"),
        ("--globalconfig=", "npmrc-global"),
    ] {
        cmd.arg(flag(k, &staging.join(v)));
    }
    let out = cmd.env("HOME", staging).stdin(Stdio::null()).output()?;
    Ok((!out.status.success()).then_some(out.stderr))
}

pub fn install(source: &Path, folder: &Path) -> Result<(), Failed> {
    let parent = folder
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize();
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
    let (package, lock) = (
        fs::read(&manifest).map_err(io(&manifest))?,
        fs::read(&lockfile).map_err(io(&lockfile))?,
    );
    let entry = optional_entry(source)?;
    let app_files = optional_app(source, entry.allows_app())?;
    let dep_count = check(
        &parsed(&manifest, &package)?,
        &parsed(&lockfile, &lock)?,
        source,
        &entry,
    )
    .map_err(Failed::Refused)?;
    let skip_npm = matches!(entry, BoxEntry::Bridge(_)) && dep_count == 0;
    let mark_hash = stamp(&lock, &entry, &app_files);
    let (staging, held) = (
        beside(&folder, ".staging"),
        beside(&folder, ".staging").join("box"),
    );
    clear(&staging).map_err(io(&staging))?;
    fs::create_dir_all(&held).map_err(io(&held))?;
    fs::write(held.join("package.json"), &package).map_err(io(&held))?;
    fs::write(held.join("package-lock.json"), &lock).map_err(io(&held))?;
    copy(source, &held).map_err(io(source))?;
    if !skip_npm {
        let node = node().map_err(Failed::Refused)?;
        let npm = npm(&node)?;
        if let Some(error) = run_npm(&node, &npm, &staging, &held, &["ci"]).map_err(io(&staging))? {
            clear(&staging).map_err(io(&staging))?;
            return Err(Failed::Npm(error));
        }
    }
    if !fs::symlink_metadata(&held).map_err(io(&held))?.is_dir() {
        return Err(refused(&held, "is no longer a folder"));
    }
    place(&held.join("entry.mjs"), ENTRY.as_bytes()).map_err(io(&held))?;
    match &entry {
        BoxEntry::Plain => {
            clear(&held.join("adapter.mjs")).map_err(io(&held))?;
            clear(&held.join("bridge.json")).map_err(io(&held))?;
            clear(&held.join("bridge.mjs")).map_err(io(&held))?;
        }
        BoxEntry::Adapter(bytes) => {
            place(&held.join("adapter.mjs"), bytes).map_err(io(&held))?;
            clear(&held.join("bridge.json")).map_err(io(&held))?;
            clear(&held.join("bridge.mjs")).map_err(io(&held))?;
        }
        BoxEntry::Bridge(bytes) => {
            clear(&held.join("adapter.mjs")).map_err(io(&held))?;
            place(&held.join("bridge.json"), bytes).map_err(io(&held))?;
            place(&held.join("bridge.mjs"), BRIDGE.as_bytes()).map_err(io(&held))?;
        }
    }
    clear(&held.join("app")).map_err(io(&held))?;
    for (rel, bytes) in &app_files {
        let dst = held.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(io(parent))?;
        }
        place(&dst, bytes).map_err(io(&dst))?;
    }
    let mark = beside(&folder, ".stamp");
    place(&mark, format!("{mark_hash}\n").as_bytes()).map_err(io(&mark))?;
    fs::rename(&held, &folder).map_err(io(&folder))?;
    clear(&staging).map_err(io(&staging))
}
