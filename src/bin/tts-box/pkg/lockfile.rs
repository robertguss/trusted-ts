//! Cross-platform lockfile, optional adapter, program guard, and sandbox support checks (`contract/boxes.md` §1, §3.1).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::super::json::{DEPTH, Json, Kind};
use super::super::sandbox::path::{guard_settled, node_lib, real};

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
const APP_EXTS: &str = "ts mts cts js mjs cjs json html css sql svg txt md wasm ejs hbs njk pug yaml yml map ttf otf woff woff2 png jpg jpeg webp gif ico avif xml webmanifest br gz";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BoxEntry {
    Plain,
    Adapter(Vec<u8>),
    Bridge(Vec<u8>),
}

impl BoxEntry {
    pub(crate) fn allows_app(&self) -> bool {
        !matches!(self, Self::Plain)
    }
}

#[derive(Debug)]
pub enum Failed {
    Refused(String),
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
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

pub(crate) fn run_tts_dx_sync(manifest: &Path) -> Result<(), String> {
    tts_dx::sync::sync_manifest_file(manifest)
}

pub(crate) fn unsupported_sandbox(subject: &str) -> String {
    format!("{subject} requires Linux (Landlock + seccomp) or macOS (macos-seatbelt)")
}

pub(crate) fn check_boxes_supported(has_boxes: bool, supported: bool) -> Result<(), String> {
    if has_boxes && !supported {
        Err(unsupported_sandbox("boxes"))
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

fn named(here: &Path, program: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .map(|folder| here.join(folder).join(program))
        .find(|file| {
            file.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

fn node_path(here: &Path) -> Result<PathBuf, String> {
    named(here, "node").ok_or_else(|| "no node on PATH".into())
}

fn bundled_npm(node: &Path) -> [PathBuf; 2] {
    let prefix = node.ancestors().nth(2).unwrap_or(node);
    ["lib/node_modules/npm", "libexec/lib/node_modules/npm"].map(|path| prefix.join(path))
}

fn npm_layout(node: &Path, is_file: impl Fn(&Path) -> bool) -> PathBuf {
    let [default, alternate] = bundled_npm(node);
    let has_cli = |path: &Path| is_file(&path.join("bin/npm-cli.js"));
    if let Some(path) = [&default, &alternate]
        .into_iter()
        .find(|path| is_file(&path.join("package.json")) || has_cli(path))
    {
        return path.clone();
    }
    [
        "/usr/share/nodejs/npm",
        "/usr/share/npm",
        "/usr/lib/node_modules/npm",
        "/usr/local/lib/node_modules/npm",
    ]
    .into_iter()
    .find(|path| has_cli(Path::new(path)))
    .map(PathBuf::from)
    .unwrap_or(default)
}

fn resolve_node(named: &Path) -> Result<PathBuf, String> {
    let probed = Command::new(named)
        .args(["-p", "process.execPath"])
        .env_remove("NODE_OPTIONS")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{}: {e}", named.display()))?;
    let reported = std::str::from_utf8(&probed.stdout)
        .unwrap_or_default()
        .trim_end_matches(['\r', '\n']);
    let executable = Path::new(reported);
    if !probed.status.success() || !executable.is_absolute() || !executable.is_file() {
        return Err(format!(
            "{}: node did not report an absolute executable path",
            named.display()
        ));
    }
    real(executable)
}

pub(crate) fn node() -> Result<PathBuf, String> {
    resolve_node(&node_path(&here()?)?)
}

pub(super) fn shipped(node: &Path) -> PathBuf {
    npm_layout(node, Path::is_file)
}

pub(crate) fn guard_programs(guarded: &mut Vec<PathBuf>) -> Result<PathBuf, String> {
    let here = here()?;
    let named_node = node_path(&here)?;
    let node = resolve_node(&named_node)?;
    let npm = shipped(&node);
    let mut found = vec![named_node, node.clone(), npm.clone()];
    found.extend(node_lib(&node));
    #[cfg(target_os = "macos")]
    found.extend(
        super::super::sandbox::seatbelt::roots(&node, None)
            .into_iter()
            .map(|(p, _)| p),
    );
    found.extend(named(&here, "npm"));
    if let Some(distro) = npm.canonicalize().ok().as_deref().and_then(distro_npm_read) {
        found.push(distro.to_path_buf());
    }
    for name in [
        "PATH",
        "LD_LIBRARY_PATH",
        #[cfg(target_os = "macos")]
        "DYLD_LIBRARY_PATH",
        #[cfg(target_os = "macos")]
        "DYLD_FRAMEWORK_PATH",
        #[cfg(target_os = "macos")]
        "DYLD_FALLBACK_LIBRARY_PATH",
    ] {
        if let Some(val) = env::var_os(name) {
            found.extend(env::split_paths(&val).map(|f| here.join(f)));
        }
    }
    found.iter().for_each(|p| guard_settled(p, guarded));
    Ok(node)
}

pub(super) fn distro_npm_read(npm: &Path) -> Option<&'static Path> {
    let root = Path::new("/usr/share/nodejs");
    npm.starts_with(root).then_some(root)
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
    entry: &BoxEntry,
) -> Result<usize, String> {
    let deps = match package.get("dependencies") {
        None => &[][..],
        Some(v) => match &v.kind {
            Kind::Object(entries) => entries.as_slice(),
            _ => return Err("package.json dependencies must be an object".into()),
        },
    };
    match entry {
        BoxEntry::Plain => {
            if deps.len() != 1 || deps[0].1.text().is_none() {
                return Err("package.json must name exactly one package under dependencies".into());
            }
        }
        BoxEntry::Adapter(_) => {
            if deps.is_empty()
                || deps.len() > MAX_DEPS
                || deps.iter().any(|(_, v)| v.text().is_none())
            {
                return Err(format!(
                    "package.json must name 1 to {MAX_DEPS} packages under dependencies"
                ));
            }
        }
        BoxEntry::Bridge(_) => {
            if deps.len() > MAX_DEPS || deps.iter().any(|(_, v)| v.text().is_none()) {
                return Err(format!(
                    "package.json must name 0 to {MAX_DEPS} packages under dependencies"
                ));
            }
        }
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
    if packages.is_empty() {
        return Err("package-lock.json names no packages".into());
    }
    let non_root: Vec<_> = packages.iter().filter(|(n, _)| !n.is_empty()).collect();
    let allow_zero = matches!(entry, BoxEntry::Bridge(_)) && deps.is_empty();
    if non_root.is_empty() && !allow_zero {
        return Err("package-lock.json names no packages".into());
    }
    for (name, pkg_entry) in non_root {
        let integrity = pkg_entry
            .get("integrity")
            .and_then(Json::text)
            .unwrap_or("");
        if integrity.len() <= 7 || !integrity.starts_with("sha512-") {
            return Err(format!("package-lock.json: {name} has no sha512 integrity"));
        }
        let resolved = pkg_entry
            .get("resolved")
            .and_then(Json::text)
            .ok_or_else(|| format!("package-lock.json: {name} has no resolved URL"))?;
        if !valid_resolved(resolved, source) {
            return Err(format!(
                "package-lock.json: {name} has unapproved resolved URL {resolved}"
            ));
        }
    }
    Ok(deps.len())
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

fn validate_bridge_json(source: &Path, path: &Path, bytes: &[u8]) -> Result<(), Failed> {
    let json = parsed(path, bytes)?;
    let Kind::Object(entries) = &json.kind else {
        return Err(refused(path, "bridge.json must be a JSON object"));
    };
    for (k, _) in entries {
        if !matches!(k.as_str(), "kind" | "entry" | "export") {
            return Err(refused(path, format!("unknown key {k} in bridge.json")));
        }
    }
    match json.get("kind").and_then(Json::text) {
        Some("fetch" | "node-http") => {}
        _ => {
            return Err(refused(
                path,
                "bridge.json kind must be \"fetch\" or \"node-http\"",
            ));
        }
    }
    let Some(entry) = json.get("entry").and_then(Json::text) else {
        return Err(refused(path, "bridge.json entry must be a string"));
    };
    if entry.is_empty()
        || entry.starts_with('/')
        || entry.contains('\\')
        || entry.contains('\0')
        || entry.contains("..")
        || entry.split('/').any(|seg| seg.is_empty() || seg == ".")
    {
        return Err(refused(
            path,
            "bridge.json entry must be a safe relative path",
        ));
    }
    if let Some(exp) = json.get("export") {
        let Some(name) = exp.text() else {
            return Err(refused(path, "bridge.json export must be a string"));
        };
        if name.is_empty() || name.contains('\0') {
            return Err(refused(
                path,
                "bridge.json export must be a non-empty string",
            ));
        }
    }
    let segments: Vec<&str> = entry.split('/').collect();
    let mut cur = source.to_path_buf();
    for (i, seg) in segments.iter().enumerate() {
        cur.push(seg);
        open_nofollow(&cur, i + 1 < segments.len())?;
    }
    Ok(())
}

pub(crate) fn optional_bridge(source: &Path) -> Result<Option<Vec<u8>>, Failed> {
    let path = source.join("bridge.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let bytes = read_regular(&path)?;
            validate_bridge_json(source, &path, &bytes)?;
            Ok(Some(bytes))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(refused(&path, e)),
    }
}

pub(crate) fn optional_entry(source: &Path) -> Result<BoxEntry, Failed> {
    let adapter = optional_adapter(source)?;
    let bridge = optional_bridge(source)?;
    match (adapter, bridge) {
        (Some(_), Some(_)) => Err(refused(
            &source.join("bridge.json"),
            "adapter.mjs and bridge.json are mutually exclusive",
        )),
        (Some(bytes), None) => Ok(BoxEntry::Adapter(bytes)),
        (None, Some(bytes)) => Ok(BoxEntry::Bridge(bytes)),
        (None, None) => Ok(BoxEntry::Plain),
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
    allow_app: bool,
) -> Result<Vec<(String, Vec<u8>)>, Failed> {
    let root = source.join("app");
    match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(refused(&root, e)),
        Ok(_) => {}
    }
    if !allow_app {
        return Err(refused(&root, "app/ requires adapter.mjs or bridge.json"));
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
    use super::{
        BoxEntry, Path, check, check_boxes_supported, distro_npm_read, npm_layout, optional_app,
        optional_entry, unsupported_sandbox,
    };

    #[test]
    fn unsupported_sandbox_and_boxes_gate_format_cleanly() {
        for sub in ["run", "add", "install", "status"] {
            let msg = unsupported_sandbox(sub);
            assert_eq!(
                msg,
                format!("{sub} requires Linux (Landlock + seccomp) or macOS (macos-seatbelt)")
            );
        }
        assert!(check_boxes_supported(false, false).is_ok());
        assert!(check_boxes_supported(false, true).is_ok());
        assert!(check_boxes_supported(true, true).is_ok());
        assert_eq!(
            check_boxes_supported(true, false),
            Err("boxes requires Linux (Landlock + seccomp) or macOS (macos-seatbelt)".to_string())
        );

        let dir = std::env::temp_dir().join(format!("tts-lockfile-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lock = Json::parse(
            r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"integrity":"sha512-abc","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}}"#,
            DEPTH,
        )
        .unwrap();
        let lock_empty = Json::parse(r#"{"lockfileVersion":3,"packages":{"":{}}}"#, DEPTH).unwrap();
        let pkg2 = Json::parse(r#"{"dependencies":{"a":"1.0.0","b":"2.0.0"}}"#, DEPTH).unwrap();
        let adapter_entry = BoxEntry::Adapter(Vec::new());
        let bridge_entry = BoxEntry::Bridge(Vec::new());
        assert!(check(&pkg2, &lock, &dir, &BoxEntry::Plain).is_err());
        assert_eq!(check(&pkg2, &lock, &dir, &adapter_entry), Ok(2));
        assert_eq!(check(&pkg2, &lock, &dir, &bridge_entry), Ok(2));

        let pkg_empty = Json::parse(r#"{"dependencies":{}}"#, DEPTH).unwrap();
        assert!(check(&pkg_empty, &lock, &dir, &adapter_entry).is_err());
        assert_eq!(check(&pkg_empty, &lock_empty, &dir, &bridge_entry), Ok(0));
        assert!(check(&pkg2, &lock_empty, &dir, &bridge_entry).is_err());

        assert!(optional_app(&dir, false).unwrap().is_empty());

        let app = dir.join("app");
        fs::create_dir_all(app.join("sub")).unwrap();
        fs::write(app.join("sub/b.ts"), b"export const b = 1;\n").unwrap();
        fs::write(app.join("a.json"), b"{}\n").unwrap();
        fs::write(app.join("c.cts"), b"export const c = 2;\n").unwrap();
        assert!(optional_app(&dir, false).is_err());
        let files = optional_app(&dir, true).unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(files[0].0, "app/a.json");
        assert_eq!(files[1].0, "app/c.cts");
        assert_eq!(files[2].0, "app/sub/b.ts");

        fs::write(
            dir.join("bridge.json"),
            br#"{"kind":"fetch","entry":"app/sub/b.ts"}"#,
        )
        .unwrap();
        assert!(matches!(optional_entry(&dir), Ok(BoxEntry::Bridge(_))));
        fs::write(dir.join("adapter.mjs"), b"export const x = 1;\n").unwrap();
        assert!(optional_entry(&dir).is_err());
        fs::remove_file(dir.join("adapter.mjs")).unwrap();
        fs::remove_file(dir.join("bridge.json")).unwrap();

        fs::write(app.join("bad.sh"), b"echo hi").unwrap();
        assert!(optional_app(&dir, true).is_err());
        fs::remove_file(app.join("bad.sh")).unwrap();

        fs::write(app.join(".env"), b"SECRET=1").unwrap();
        assert!(optional_app(&dir, true).is_err());
        fs::remove_file(app.join(".env")).unwrap();

        fs::create_dir_all(app.join("node_modules")).unwrap();
        assert!(optional_app(&dir, true).is_err());
        fs::remove_dir_all(app.join("node_modules")).unwrap();

        symlink(app.join("a.json"), app.join("link.json")).unwrap();
        assert!(optional_app(&dir, true).is_err());
        fs::remove_file(app.join("link.json")).unwrap();

        fs::remove_dir_all(&app).unwrap();
        fs::create_dir_all(&app).unwrap();
        assert!(optional_app(&dir, true).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundled_npm_precedes_distro_layouts() {
        let node = Path::new("/opt/runtime/bin/node");
        for (path, alternate) in [
            (
                "/opt/runtime/lib/node_modules/npm",
                "/opt/runtime/libexec/lib/node_modules/npm",
            ),
            (
                "/opt/runtime/libexec/lib/node_modules/npm",
                "/usr/share/nodejs/npm",
            ),
            ("/usr/share/nodejs/npm", "/usr/share/npm"),
            ("/usr/share/npm", "/usr/lib/node_modules/npm"),
            (
                "/usr/lib/node_modules/npm",
                "/usr/local/lib/node_modules/npm",
            ),
        ] {
            let cli = Path::new(path).join("bin/npm-cli.js");
            let alternate_cli = Path::new(alternate).join("bin/npm-cli.js");
            assert_eq!(
                npm_layout(node, |p| p == cli || p == alternate_cli),
                Path::new(path)
            );
        }
        assert_eq!(
            npm_layout(node, |_| false),
            Path::new("/opt/runtime/lib/node_modules/npm")
        );
    }

    #[test]
    fn bundled_npm_manifest_precedes_distro_cli() {
        let node = Path::new("/opt/runtime/bin/node");
        let distro_cli = Path::new("/usr/local/lib/node_modules/npm/bin/npm-cli.js");
        for bundled in [
            "/opt/runtime/lib/node_modules/npm",
            "/opt/runtime/libexec/lib/node_modules/npm",
        ] {
            let bundle = Path::new(bundled);
            let manifest = bundle.join("package.json");
            assert_eq!(
                npm_layout(node, |p| p == manifest || p == distro_cli),
                bundle
            );
        }
    }

    #[test]
    fn distro_npm_can_read_its_shared_modules() {
        assert_eq!(
            distro_npm_read(Path::new("/usr/share/nodejs/npm")),
            Some(Path::new("/usr/share/nodejs"))
        );
        assert_eq!(
            distro_npm_read(Path::new("/opt/node/lib/node_modules/npm")),
            None
        );
    }
}
