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
    let mut missing = Vec::new();
    let mut found = plain(path);
    let mut links = 0;
    loop {
        if let Ok(real) = found.canonicalize() {
            return missing
                .iter()
                .rev()
                .fold(real, |path, part| path.join(part));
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
        let (Ok(target), Some(parent), Some(name)) =
            (fs::read_link(at), at.parent(), at.file_name())
        else {
            continue;
        };
        let link = settled(parent).join(name);
        if !found.contains(&link) {
            found.push(link);
            links(&parent.join(target), found);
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
