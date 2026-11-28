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
pub(super) const MAX_DEPS: usize = 64;
const MAX_APP_FILES: usize = 64;
const MAX_APP_DEPTH: usize = 8;
const MAX_APP_BYTES: usize = 4 * 1024 * 1024;
const APP_EXTS: [&str; 5] = ["ts", "mts", "js", "mjs", "json"];

#[derive(Debug)]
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

pub(super) fn check(
    package: &Json,
    lock: &Json,
    source: &Path,
    has_adapter: bool,
) -> Result<(), String> {
    let deps = package.get("dependencies").map_or(&[][..], Json::entries);
    if !has_adapter {
        if deps.len() != 1 || deps[0].1.text().is_none() {
            return Err(
                "package.json must name exactly one package under dependencies".to_string(),
            );
        }
    } else if deps.is_empty()
        || deps.len() > MAX_DEPS
        || deps.iter().any(|(_, v)| v.text().is_none())
    {
        return Err(format!(
            "package.json must name 1 to {MAX_DEPS} packages under dependencies"
        ));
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

fn check_real_dir(path: &Path) -> Result<(), Failed> {
    let meta = fs::symlink_metadata(path).map_err(io(path))?;
    if !meta.file_type().is_dir() {
        return Err(refused(path, "not a directory"));
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)
        .map_err(io(path))?;
    if !dir.metadata().map_err(io(path))?.file_type().is_dir() {
        return Err(refused(path, "not a directory"));
    }
    Ok(())
}

fn walk_app(
    dir: &Path,
    rel: &str,
    depth: usize,
    total_bytes: &mut usize,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), Failed> {
    check_real_dir(dir)?;
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let entry = entry.map_err(io(dir))?;
        let path = entry.path();
        let Ok(name) = entry.file_name().into_string() else {
            return Err(refused(&path, "file name is not valid UTF-8"));
        };
        if name.starts_with('.') {
            return Err(refused(&path, "hidden dot-entry not allowed in app/"));
        }
        if name == "node_modules" {
            return Err(refused(&path, "node_modules not allowed in app/"));
        }
        let next_depth = depth + 1;
        if next_depth > MAX_APP_DEPTH {
            return Err(refused(&path, "app/ nesting depth exceeds 8"));
        }
        let meta = fs::symlink_metadata(&path).map_err(io(&path))?;
        let ft = meta.file_type();
        let rel_path = format!("{rel}/{name}");
        if ft.is_dir() {
            walk_app(&path, &rel_path, next_depth, total_bytes, out)?;
        } else if ft.is_file() {
            let ext_ok = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| APP_EXTS.contains(&e));
            if !ext_ok {
                return Err(refused(&path, "disallowed file extension in app/"));
            }
            if out.len() >= MAX_APP_FILES {
                return Err(refused(&path, "app/ contains more than 64 files"));
            }
            if meta.len() > (MAX_APP_BYTES - *total_bytes) as u64 {
                return Err(refused(&path, "app/ exceeds 4 MiB"));
            }
            let bytes = read_regular(&path)?;
            if bytes.len() > MAX_APP_BYTES - *total_bytes {
                return Err(refused(&path, "app/ exceeds 4 MiB"));
            }
            *total_bytes += bytes.len();
            out.push((rel_path, bytes));
        } else {
            return Err(refused(&path, "not a regular file or directory in app/"));
        }
    }
    Ok(())
}

pub(super) fn optional_app(
    source: &Path,
    has_adapter: bool,
) -> Result<Vec<(String, Vec<u8>)>, Failed> {
    let root = source.join("app");
    match fs::symlink_metadata(&root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(refused(&root, error)),
        Ok(_) => {}
    }
    if !has_adapter {
        return Err(refused(&root, "app/ requires adapter.mjs"));
    }
    let mut files = Vec::new();
    let mut total_bytes = 0usize;
    walk_app(&root, "app", 0, &mut total_bytes, &mut files)?;
    if files.is_empty() {
        return Err(refused(&root, "app/ contains no files"));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::super::super::json::{DEPTH, Json};
    use super::{check, check_boxes_supported, linux_only_refusal, optional_app};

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

        let dir = std::env::temp_dir().join(format!("tts-lockfile-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lock = Json::parse(
            r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"integrity":"sha512-abc","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}}"#,
            DEPTH,
        )
        .unwrap();
        let pkg2 = Json::parse(r#"{"dependencies":{"a":"1.0.0","b":"2.0.0"}}"#, DEPTH).unwrap();
        assert!(check(&pkg2, &lock, &dir, false).is_err());
        assert!(check(&pkg2, &lock, &dir, true).is_ok());

        let pkg_empty = Json::parse(r#"{"dependencies":{}}"#, DEPTH).unwrap();
        assert!(check(&pkg_empty, &lock, &dir, true).is_err());

        // No app/ dir => empty list
        assert!(optional_app(&dir, false).unwrap().is_empty());

        // Valid app/ tree with sorted POSIX paths
        let app = dir.join("app");
        fs::create_dir_all(app.join("sub")).unwrap();
        fs::write(app.join("sub/b.ts"), b"export const b = 1;\n").unwrap();
        fs::write(app.join("a.json"), b"{}\n").unwrap();
        assert!(optional_app(&dir, false).is_err());
        let files = optional_app(&dir, true).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].0, "app/a.json");
        assert_eq!(files[1].0, "app/sub/b.ts");

        // Disallowed extension
        fs::write(app.join("bad.sh"), b"echo hi").unwrap();
        assert!(optional_app(&dir, true).is_err());
        fs::remove_file(app.join("bad.sh")).unwrap();

        // Dotfile
        fs::write(app.join(".env"), b"SECRET=1").unwrap();
        assert!(optional_app(&dir, true).is_err());
        fs::remove_file(app.join(".env")).unwrap();

        // node_modules dir
        fs::create_dir_all(app.join("node_modules")).unwrap();
        assert!(optional_app(&dir, true).is_err());
        fs::remove_dir_all(app.join("node_modules")).unwrap();

        // Symlink inside app/
        symlink(app.join("a.json"), app.join("link.json")).unwrap();
        assert!(optional_app(&dir, true).is_err());
        fs::remove_file(app.join("link.json")).unwrap();

        // Empty app/
        fs::remove_dir_all(&app).unwrap();
        fs::create_dir_all(&app).unwrap();
        assert!(optional_app(&dir, true).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
