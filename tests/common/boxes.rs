#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, id};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const BOX: &str = env!("CARGO_BIN_EXE_tts-box");
pub const PLAIN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/boxes/plain");
static NEXT: AtomicUsize = AtomicUsize::new(0);

pub fn fresh(name: &str) -> PathBuf {
    let unique = format!(
        "box-{}-{}-{name}",
        id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(unique);
    fs::create_dir_all(&folder).unwrap();
    folder
}

pub fn runtime() -> String {
    // SAFETY: `getuid()` is an infallible thread-safe read of the real UID.
    let uid = unsafe { libc::getuid() };
    let own = format!("/run/user/{uid}");
    std::env::var("XDG_RUNTIME_DIR").unwrap_or(own)
}

pub fn node() -> &'static str {
    static NODE: OnceLock<String> = OnceLock::new();
    NODE.get_or_init(|| {
        let output = Command::new("node")
            .args(["-p", "process.execPath"])
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    })
}

pub fn npm(folder: &Path, arguments: &[&str]) {
    let quiet = ["--silent", "--no-audit", "--no-fund"];
    let mut command = Command::new("npm");
    command.args(arguments).args(quiet).current_dir(folder);
    assert!(command.status().unwrap().success(), "npm {arguments:?}");
}

pub fn pack(name: &str, manifest: &str, files: &[(&str, &str)]) -> PathBuf {
    let root = fresh(name);
    let (package, held) = (root.join("package"), root.join("box"));
    fs::create_dir_all(&package).unwrap();
    fs::create_dir_all(&held).unwrap();
    let described = format!(r#"{{"name":"{name}","version":"1.0.0"{manifest}}}"#);
    fs::write(package.join("package.json"), described).unwrap();
    for (file, text) in files {
        fs::write(package.join(file), text).unwrap();
    }
    npm(&held, &["pack", "../package"]);
    let wanted = format!(
        r#"{{"name":"box","private":true,"dependencies":{{"{name}":"file:{name}-1.0.0.tgz"}}}}"#
    );
    fs::write(held.join("package.json"), wanted).unwrap();
    npm(
        &held,
        &["install", "--package-lock-only", "--ignore-scripts"],
    );
    held
}

pub fn copied(source: &Path) -> PathBuf {
    let copy = fresh("source");
    for file in fs::read_dir(source).unwrap() {
        let file = file.unwrap().path();
        fs::copy(&file, copy.join(file.file_name().unwrap())).unwrap();
    }
    copy
}

pub fn changed(source: &Path, file: &str, from: &str, to: &str) -> PathBuf {
    let copy = copied(source);
    let text = fs::read_to_string(copy.join(file)).unwrap();
    assert!(text.contains(from), "{file} lacks {from}");
    fs::write(copy.join(file), text.replacen(from, to, 1)).unwrap();
    copy
}

pub fn installing(source: &Path, folder: &Path) -> Command {
    let mut command = Command::new(BOX);
    command.arg("install").arg(source).arg(folder);
    command.stdin(Stdio::null());
    command
}

pub fn installed(source: &Path) -> PathBuf {
    let folder = fresh("boxes").join("b");
    let output = installing(source, &folder).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{error}");
    folder
}

pub fn beside(folder: &Path, ending: &str) -> PathBuf {
    PathBuf::from(format!("{}{ending}", folder.display()))
}
