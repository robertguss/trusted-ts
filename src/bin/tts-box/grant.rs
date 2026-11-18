use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

pub struct Grant {
    pub parent: i32,
    pub folder: PathBuf,
    pub read: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub env: Vec<OsString>,
    pub net: bool,
    pub listen: bool,
    pub install: bool,
    pub memory: Option<u64>,
    pub address_space: Option<u64>,
    pub descriptors: Option<u64>,
}

fn absolute(path: &OsStr) -> Result<PathBuf, String> {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(format!("{}: not an absolute path", path.display()))
    }
}

fn limit(held: &mut Option<u64>, flag: &OsStr, value: &OsStr) -> Result<(), String> {
    let flag = flag.to_string_lossy();
    if held.is_some() {
        return Err(format!("{flag}: given twice"));
    }
    let whole = value.to_str().and_then(|text| text.parse().ok());
    let wanted = whole.filter(|wanted| *wanted > 0);
    *held = Some(wanted.ok_or_else(|| format!("{flag}: not a whole number above 0"))?);
    Ok(())
}

impl Grant {
    pub fn parse(arguments: &[OsString]) -> Result<Grant, String> {
        let [parent, folder, flags @ ..] = arguments else {
            return Err("a parent pid and a box folder are required".to_string());
        };
        let parent = parent
            .to_str()
            .and_then(|text| text.parse().ok())
            .filter(|pid| *pid > 1)
            .ok_or_else(|| format!("{}: not a parent pid", parent.to_string_lossy()))?;
        let mut grant = Grant {
            parent,
            folder: absolute(folder)?,
            read: Vec::new(),
            write: Vec::new(),
            env: Vec::new(),
            net: false,
            listen: false,
            install: false,
            memory: None,
            address_space: None,
            descriptors: None,
        };
        for flag in flags {
            let bytes = flag.as_bytes();
            let value = |prefix: &[u8]| bytes.strip_prefix(prefix).map(OsStr::from_bytes);
            if let Some(path) = value(b"--read=") {
                grant.read.push(absolute(path)?);
            } else if let Some(path) = value(b"--write=") {
                grant.write.push(absolute(path)?);
            } else if let Some(name) = value(b"--env=") {
                grant.env.push(name.to_os_string());
            } else if let Some(wanted) = value(b"--memory=") {
                limit(&mut grant.memory, flag, wanted)?;
            } else if let Some(wanted) = value(b"--address-space=") {
                limit(&mut grant.address_space, flag, wanted)?;
            } else if let Some(wanted) = value(b"--descriptors=") {
                limit(&mut grant.descriptors, flag, wanted)?;
            } else if bytes == b"--net" {
                grant.net = true;
            } else if bytes == b"--listen" {
                grant.listen = true;
            } else if bytes == b"--install" {
                grant.install = true;
            } else {
                return Err(format!(
                    "{}: not a flag of tts-box run",
                    flag.to_string_lossy()
                ));
            }
        }
        if grant.net && grant.install {
            return Err("--install cannot be used with --net".to_string());
        }
        if grant.listen && !grant.net {
            return Err("--listen needs --net".to_string());
        }
        Ok(grant)
    }
}
