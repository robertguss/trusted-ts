//! Subcommand front-ends (`init`, `cage`, `dev`, `doctor`, `mcp` schema builder, `wal` admin/verify).

pub(crate) mod cage;
pub(crate) mod dev;
pub(crate) mod doctor;
pub(crate) mod init;
pub(crate) mod mcp;
pub(crate) mod wal_verify;
mod watch;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use tts_wal::WalReader;

use super::replay::compact_wal;

pub(crate) fn run_wal_cli(arguments: &[OsString], usage: &str) -> Result<i32, String> {
    let (sub, rest) = arguments.split_first().ok_or(usage)?;
    let summary = match sub.to_str() {
        Some("verify") => return wal_verify::run_verify_cli(rest),
        Some("status") => {
            let [arg] = rest else {
                return Err(usage.into());
            };
            let arg = arg
                .to_str()
                .filter(|s| !s.is_empty() && !s.starts_with("--"))
                .ok_or(usage)?;
            WalReader::open(Path::new(arg))?.status_json()?
        }
        Some("compact") => {
            let (mut pos, mut keep) = (Vec::new(), None);
            for raw in rest {
                let s = raw.to_str().ok_or(usage)?;
                if let Some(val) = s.strip_prefix("--keep-snapshots=") {
                    let n = val
                        .parse()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| format!("invalid --keep-snapshots value {val:?}"))?;
                    if keep.replace(n).is_some() {
                        return Err(usage.into());
                    }
                } else if s.starts_with("--") {
                    return Err(usage.into());
                } else {
                    pos.push(PathBuf::from(s));
                }
            }
            let [a, b] = pos.as_slice() else {
                return Err(usage.into());
            };
            compact_wal(a, b, keep.unwrap_or(1))?
        }
        Some("backup") => {
            let [a, b] = rest else {
                return Err(usage.into());
            };
            fn ok(o: &OsString) -> Option<&str> {
                o.to_str().filter(|s| !s.is_empty() && !s.starts_with('-'))
            }
            WalReader::backup(ok(a).ok_or(usage)?, ok(b).ok_or(usage)?)?
        }
        _ => return Err(usage.into()),
    };
    println!("{summary}");
    Ok(0)
}
