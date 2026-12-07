use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

pub fn real(path: &Path) -> Result<PathBuf, String> {
    path.canonicalize()
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn plain(path: &Path) -> PathBuf {
    path.components().collect()
}

pub fn settled(path: &Path) -> PathBuf {
    let (mut missing, mut found, mut links) = (Vec::new(), plain(path), 0);
    loop {
        if let Ok(real) = found.canonicalize() {
            return missing.iter().rev().fold(real, |p, part| p.join(part));
        }
        let (Some(parent), Some(name)) = (found.parent(), found.components().next_back()) else {
            return path.to_path_buf();
        };
        found = match fs::read_link(&found) {
            Ok(target) if links < 40 => {
                links += 1;
                plain(&parent.join(target))
            }
            _ => {
                missing.push(name.as_os_str().to_owned());
                parent.to_path_buf()
            }
        };
    }
}

pub fn links(path: &Path, found: &mut Vec<PathBuf>) {
    for at in plain(path).ancestors() {
        if let (Ok(target), Some(parent), Some(name)) =
            (fs::read_link(at), at.parent(), at.file_name())
        {
            let link = settled(parent).join(name);
            if !found.contains(&link) {
                found.push(link);
                links(&parent.join(target), found);
            }
        }
    }
}

pub fn beside(folder: &Path, ending: &str) -> PathBuf {
    let mut name = OsString::from(folder);
    name.push(ending);
    PathBuf::from(name)
}

pub fn guard_settled(path: &Path, guarded: &mut Vec<PathBuf>) {
    links(path, guarded);
    guarded.push(settled(path));
}

pub fn flag(name: &str, path: &Path) -> OsString {
    let mut flag = OsString::from(name);
    flag.push(path);
    flag
}

pub(crate) fn is_node(program: &Path) -> bool {
    matches!(
        program.file_name().and_then(|name| name.to_str()),
        Some("node" | "nodejs")
    )
}

pub(crate) fn node_lib(program: &Path) -> Option<PathBuf> {
    if !is_node(program) {
        return None;
    }
    let bin = program.parent()?;
    let prefix = bin.parent()?;
    if bin.file_name()? != "bin"
        || ["/", "/usr", "/usr/local"]
            .iter()
            .any(|p| prefix == Path::new(p))
    {
        return None;
    }
    let lib = prefix.join("lib");
    lib.is_dir().then_some(lib)
}
