use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

#[derive(Default)]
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
    pub(crate) min_landlock_abi: Option<u64>,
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
        let mut g = Grant {
            parent,
            folder: absolute(folder)?,
            ..Grant::default()
        };
        for flag in flags {
            let b = flag.as_bytes();
            let v = |pre: &[u8]| b.strip_prefix(pre).map(OsStr::from_bytes);
            if let Some(p) = v(b"--read=") {
                g.read.push(absolute(p)?);
            } else if let Some(p) = v(b"--write=") {
                g.write.push(absolute(p)?);
            } else if let Some(n) = v(b"--env=") {
                g.env.push(n.into());
            } else if let Some(p) = v(b"--connect-tcp=") {
                tcp_port(&mut g.connect_tcp, flag, p)?;
            } else if let Some(p) = v(b"--bind-tcp=") {
                tcp_port(&mut g.bind_tcp, flag, p)?;
            } else if let Some(w) = v(b"--memory=") {
                limit(&mut g.memory, flag, w)?;
            } else if let Some(w) = v(b"--tasks=") {
                limit(&mut g.tasks, flag, w)?;
            } else if let Some(w) = v(b"--cpu-weight=") {
                limit(&mut g.cpu_weight, flag, w)?;
                if g.cpu_weight.is_some_and(|x| x > 10_000) {
                    return Err(format!("{}: must be at most 10000", flag.to_string_lossy()));
                }
            } else if let Some(w) = v(b"--address-space=") {
                limit(&mut g.address_space, flag, w)?;
            } else if let Some(w) = v(b"--min-landlock-abi=") {
                limit(&mut g.min_landlock_abi, flag, w)?;
                if g.min_landlock_abi.is_some_and(|abi| abi > 6) {
                    return Err("--min-landlock-abi must be from 1 to 6".into());
                }
            } else if let Some(w) = v(b"--descriptors=") {
                limit(&mut g.descriptors, flag, w)?;
            } else {
                match b {
                    b"--net" => g.net = true,
                    b"--listen" => g.listen = true,
                    b"--install" => g.install = true,
                    _ => {
                        return Err(format!(
                            "{}: not a flag of tts-box run",
                            flag.to_string_lossy()
                        ));
                    }
                }
            }
        }
        if g.net && g.install {
            return Err("--install cannot be used with --net".into());
        }
        if (!g.connect_tcp.is_empty() || !g.bind_tcp.is_empty()) && (g.net || g.install) {
            return Err(
                "--connect-tcp and --bind-tcp cannot be used with --net or --install".into(),
            );
        }
        if g.listen && !g.net && g.bind_tcp.is_empty() {
            return Err("--listen needs --net or --bind-tcp".into());
        }
        if cfg!(target_os = "linux")
            && (g.tasks.is_some() || g.cpu_weight.is_some())
            && g.memory.is_none()
        {
            return Err("--tasks and --cpu-weight need --memory".into());
        }
        Ok(g)
    }
}
