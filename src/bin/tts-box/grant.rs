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
    pub connect_tcp: Vec<u16>,
    pub bind_tcp: Vec<u16>,
    pub memory: Option<u64>,
    pub tasks: Option<u64>,
    pub cpu_weight: Option<u64>,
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

fn positive_whole(value: &OsStr) -> Option<u64> {
    let text = value.to_str()?;
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse::<u64>().ok())
        .flatten()
        .filter(|wanted| *wanted > 0)
}

fn limit(held: &mut Option<u64>, flag: &OsStr, value: &OsStr) -> Result<(), String> {
    let flag = flag.to_string_lossy();
    if held.is_some() {
        return Err(format!("{flag}: given twice"));
    }
    let wanted =
        positive_whole(value).ok_or_else(|| format!("{flag}: not a whole number above 0"))?;
    *held = Some(wanted);
    Ok(())
}

fn tcp_port(ports: &mut Vec<u16>, flag: &OsStr, value: &OsStr) -> Result<(), String> {
    let flag = flag.to_string_lossy();
    let port = positive_whole(value)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| format!("{flag}: not a TCP port from 1 to 65535"))?;
    if ports.contains(&port) {
        return Err(format!("{flag}: given twice"));
    }
    ports.push(port);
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
            connect_tcp: Vec::new(),
            bind_tcp: Vec::new(),
            memory: None,
            tasks: None,
            cpu_weight: None,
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
            } else if let Some(port) = value(b"--connect-tcp=") {
                tcp_port(&mut grant.connect_tcp, flag, port)?;
            } else if let Some(port) = value(b"--bind-tcp=") {
                tcp_port(&mut grant.bind_tcp, flag, port)?;
            } else if let Some(wanted) = value(b"--memory=") {
                limit(&mut grant.memory, flag, wanted)?;
            } else if let Some(wanted) = value(b"--tasks=") {
                limit(&mut grant.tasks, flag, wanted)?;
            } else if let Some(wanted) = value(b"--cpu-weight=") {
                limit(&mut grant.cpu_weight, flag, wanted)?;
                if grant.cpu_weight.is_some_and(|w| w > 10_000) {
                    return Err(format!("{}: must be at most 10000", flag.to_string_lossy()));
                }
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
        if (!grant.connect_tcp.is_empty() || !grant.bind_tcp.is_empty())
            && (grant.net || grant.install)
        {
            return Err(
                "--connect-tcp and --bind-tcp cannot be used with --net or --install".to_string(),
            );
        }
        if grant.listen && !grant.net && grant.bind_tcp.is_empty() {
            return Err("--listen needs --net or --bind-tcp".to_string());
        }
        if (grant.tasks.is_some() || grant.cpu_weight.is_some()) && grant.memory.is_none() {
            return Err("--tasks and --cpu-weight need --memory".to_string());
        }
        Ok(grant)
    }
}
