//! Cross-platform lockfile, optional adapter, program guard, and Linux-box support checks (`contract/boxes.md` §1, §3.1).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::super::json::{DEPTH, Json, Kind};
use super::super::sandbox::path::{guard_settled, real};

const UNWANTED: [&str; 4] = [
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
    "workspaces",
];
const REGISTRY: &str = "https://registry.npmjs.org/";
pub(super) const MAX_DEPS: usize = 64;
const MAX_APP_FILES: usize = 256;
const MAX_APP_DEPTH: usize = 8;
const MAX_APP_BYTES: usize = 16 * 1024 * 1024;
const APP_EXTS: &str = "ts mts js mjs cjs json html css sql svg txt md wasm ejs hbs njk pug yaml yml map ttf otf woff woff2 png jpg jpeg webp gif ico avif xml webmanifest br gz";

#[derive(Debug)]
pub enum Failed {
    Refused(String),
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Npm(Vec<u8>),
}

impl Failed {
    pub(crate) fn into_msg(self) -> String {
        match self {
            Self::Refused(m) => m,
            Self::Npm(b) => String::from_utf8_lossy(&b).into_owned(),
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn manifest_lockfile_span(
    manifest: &Path,
    box_name: &str,
) -> Result<(String, usize, usize), Failed> {
    let raw = fs::read_to_string(manifest).map_err(io(manifest))?;
    let json = parsed(manifest, raw.as_bytes())?;
    for item in json.get("boxes").and_then(Json::items).unwrap_or(&[]) {
        if item.get("name").and_then(Json::text) == Some(box_name) {
            let Some(lockfile) = item.get("lockfile") else {
                return Err(Failed::Refused(format!(
                    "{}: box {box_name} has no lockfile",
                    manifest.display()
                )));
            };
            let len = lockfile.raw.len();
            let off = lockfile.raw.as_ptr() as usize - raw.as_ptr() as usize;
            return Ok((raw, off, len));
        }
    }
    Err(Failed::Refused(format!(
        "{}: box {box_name} not found",
        manifest.display()
    )))
}

#[cfg(target_os = "linux")]
pub(crate) fn write_manifest_lockfile(
    manifest: &Path,
    prepared: (String, usize, usize),
    mark: &str,
) -> Result<(), Failed> {
    let (mut out, off, len) = prepared;
    out.replace_range(off..off + len, &super::super::json::quoted(mark));
    let tmp = manifest.with_extension("json.tmp");
    fs::write(&tmp, out).map_err(io(&tmp))?;
    fs::rename(&tmp, manifest).map_err(io(manifest))
}

pub(crate) fn sibling_bin(name: &str) -> Result<PathBuf, String> {
    let bin = env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name(name);
    if bin.is_file() {
        Ok(bin)
    } else {
        Err(format!(
            "sibling {name} binary not found at {}",
            bin.display()
        ))
    }
}

pub(crate) fn run_tts_dx_sync(manifest: &Path) -> Result<(), String> {
    let dx = sibling_bin("tts-dx")?;
    let out = Command::new(&dx)
        .arg("sync")
        .arg(manifest)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{}: {e}", dx.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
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
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|t| Json::parse(t, DEPTH))
        .ok_or_else(|| refused(path, "not valid JSON"))
}

fn here() -> Result<PathBuf, String> {
    env::current_dir().map_err(|e| e.to_string())
}

fn named() -> Result<PathBuf, String> {
    let here = here()?;
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|f| here.join(f).join("node"))
        .find(|f| f.is_file())
        .ok_or_else(|| "no node on PATH".into())
}

pub fn node() -> Result<PathBuf, String> {
    real(&named()?)
}

pub(super) fn shipped(node: &Path) -> PathBuf {
    node.ancestors()
        .nth(2)
        .unwrap_or(node)
        .join("lib/node_modules/npm")
}

pub fn programs() -> Result<Vec<PathBuf>, String> {
    let here = here()?;
    let mut found = vec![named()?, shipped(&node()?)];
    for name in ["PATH", "LD_LIBRARY_PATH"] {
        if let Some(val) = env::var_os(name) {
            found.extend(env::split_paths(&val).map(|f| here.join(f)));
        }
    }
    let mut kept = Vec::new();
    found.iter().for_each(|p| guard_settled(p, &mut kept));
    Ok(kept)
}

pub(super) fn regular_tarball_name(tarball: &str) -> bool {
    tarball.strip_suffix(".tgz").is_some_and(|s| {
        !s.is_empty()
            && !s.contains('/')
            && !s.contains('\\')
            && !s.contains("..")
            && !s.contains('\0')
    })
}

fn valid_resolved(resolved: &str, source: &Path) -> bool {
    if let Some(rest) = resolved.strip_prefix(REGISTRY) {
        return rest.ends_with(".tgz")
            && rest.len() > 4
            && !rest
                .bytes()
                .any(|b| b <= b' ' || matches!(b, b'\\' | b'?' | b'#'))
            && !rest
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    }
    resolved
        .strip_prefix("file:")
        .filter(|t| regular_tarball_name(t))
        .is_some_and(|t| {
            fs::symlink_metadata(source.join(t)).is_ok_and(|m| m.file_type().is_file())
        })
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
            return Err("package.json must name exactly one package under dependencies".into());
        }
    } else if deps.is_empty()
        || deps.len() > MAX_DEPS
        || deps.iter().any(|(_, v)| v.text().is_none())
    {
        return Err(format!(
            "package.json must name 1 to {MAX_DEPS} packages under dependencies"
        ));
    }
    if let Some(key) = UNWANTED.iter().find(|k| package.get(k).is_some()) {
        return Err(format!("package.json may not have {key}"));
    }
    if lock.get("lockfileVersion").and_then(Json::whole) != Some(3) {
        return Err("package-lock.json must have lockfileVersion 3".into());
    }
    let Some(Kind::Object(packages)) = lock.get("packages").map(|p| &p.kind) else {
        return Err("package-lock.json names no packages".into());
    };
    let non_root: Vec<_> = packages.iter().filter(|(n, _)| !n.is_empty()).collect();
    if non_root.is_empty() {
        return Err("package-lock.json names no packages".into());
    }
    for (name, entry) in non_root {
        let integrity = entry.get("integrity").and_then(Json::text).unwrap_or("");
        if integrity.len() <= 7 || !integrity.starts_with("sha512-") {
            return Err(format!("package-lock.json: {name} has no sha512 integrity"));
        }
        let resolved = entry
            .get("resolved")
            .and_then(Json::text)
            .ok_or_else(|| format!("package-lock.json: {name} has no resolved URL"))?;
        if !valid_resolved(resolved, source) {
            return Err(format!(
                "package-lock.json: {name} has unapproved resolved URL {resolved}"
            ));
        }
    }
    Ok(())
}

fn open_nofollow(path: &Path, want_dir: bool) -> Result<fs::File, Failed> {
    let check = |ft: fs::FileType| if want_dir { ft.is_dir() } else { ft.is_file() };
    let msg = if want_dir {
        "not a directory"
    } else {
        "not a regular file"
    };
    if !check(fs::symlink_metadata(path).map_err(io(path))?.file_type()) {
        return Err(refused(path, msg));
    }
    let flags = libc::O_NOFOLLOW | if want_dir { libc::O_DIRECTORY } else { 0 };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(io(path))?;
    if !check(file.metadata().map_err(io(path))?.file_type()) {
        return Err(refused(path, msg));
    }
    Ok(file)
}

pub(super) fn read_regular(path: &Path) -> Result<Vec<u8>, Failed> {
    let mut bytes = Vec::new();
    open_nofollow(path, false)?
        .read_to_end(&mut bytes)
        .map_err(io(path))?;
    Ok(bytes)
}

pub(crate) fn optional_adapter(source: &Path) -> Result<Option<Vec<u8>>, Failed> {
    let path = source.join("adapter.mjs");
    match fs::symlink_metadata(&path) {
        Ok(_) => read_regular(&path).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(refused(&path, e)),
    }
}

fn walk_app(
    dir: &Path,
    rel: &str,
    depth: usize,
    total: &mut usize,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), Failed> {
    open_nofollow(dir, true)?;
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let entry = entry.map_err(io(dir))?;
        let path = entry.path();
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| refused(&path, "file name is not valid UTF-8"))?;
        if name.starts_with('.') {
            return Err(refused(&path, "hidden dot-entry not allowed in app/"));
        }
        if name == "node_modules" {
            return Err(refused(&path, "node_modules not allowed in app/"));
        }
        if depth + 1 > MAX_APP_DEPTH {
            return Err(refused(&path, "app/ nesting depth exceeds 8"));
        }
        let meta = fs::symlink_metadata(&path).map_err(io(&path))?;
        let (ft, rel_path) = (meta.file_type(), format!("{rel}/{name}"));
        if ft.is_dir() {
            walk_app(&path, &rel_path, depth + 1, total, out)?;
        } else if ft.is_file() {
            if !path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| APP_EXTS.split(' ').any(|x| x == e))
            {
                return Err(refused(&path, "disallowed file extension in app/"));
            }
            if out.len() >= MAX_APP_FILES {
                return Err(refused(&path, "app/ contains more than 256 files"));
            }
            if meta.len() > (MAX_APP_BYTES - *total) as u64 {
                return Err(refused(&path, "app/ exceeds 16 MiB"));
            }
            let bytes = read_regular(&path)?;
            if bytes.len() > MAX_APP_BYTES - *total {
                return Err(refused(&path, "app/ exceeds 16 MiB"));
            }
            *total += bytes.len();
            out.push((rel_path, bytes));
        } else {
            return Err(refused(&path, "not a regular file or directory in app/"));
        }
    }
    Ok(())
}

pub(crate) fn optional_app(
    source: &Path,
    has_adapter: bool,
) -> Result<Vec<(String, Vec<u8>)>, Failed> {
    let root = source.join("app");
    match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(refused(&root, e)),
        Ok(_) => {}
    }
    if !has_adapter {
        return Err(refused(&root, "app/ requires adapter.mjs"));
    }
    let (mut files, mut total) = (Vec::new(), 0usize);
    walk_app(&root, "app", 0, &mut total, &mut files)?;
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
