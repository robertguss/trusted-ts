use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

pub fn real(path: &Path) -> Result<PathBuf, String> {
    path.canonicalize()
        .map_err(|error| format!("{}: {error}", path.display()))
}

pub fn settled(path: &Path) -> PathBuf {
    let mut missing = Vec::new();
    let mut found = path.to_path_buf();
    let mut links = 0;
    loop {
        if let Ok(real) = found.canonicalize() {
            return missing
                .iter()
                .rev()
                .fold(real, |path, part| path.join(part));
        }
        let (Some(parent), Some(name)) = (found.parent(), found.file_name()) else {
            return path.to_path_buf();
        };
        found = match fs::read_link(&found) {
            Ok(target) if links < 40 => {
                links += 1;
                parent.join(target)
            }
            _ => {
                missing.push(name.to_owned());
                parent.to_path_buf()
            }
        };
    }
}

pub fn beside(folder: &Path, ending: &str) -> PathBuf {
    let mut name = OsString::from(folder);
    name.push(ending);
    PathBuf::from(name)
}

pub fn flag(name: &str, path: &Path) -> OsString {
    let mut flag = OsString::from(name);
    flag.push(path);
    flag
}
