//! Subcommand front-ends (`init`, `doctor`, `mcp` schema builder, `wal` admin/verify).

pub(crate) mod doctor;
pub(crate) mod init;
pub(crate) mod mcp;
pub(crate) mod wal_verify;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::replay::compact_wal;
use super::wal::{wal_backup, wal_status};

pub(crate) fn run_wal_cli(arguments: &[OsString], usage: &str) -> Result<i32, String> {
    let Some((sub, rest)) = arguments.split_first() else {
        return Err(usage.to_string());
    };
    match sub.to_str() {
        Some("status") => {
            if rest.len() != 1 {
                return Err(usage.to_string());
            }
            let arg = rest[0].to_str().ok_or(usage)?;
            if arg.starts_with("--") || arg.is_empty() {
                return Err(usage.to_string());
            }
            let summary = wal_status(Path::new(arg))?;
            println!("{summary}");
            Ok(0)
        }
        Some("compact") => {
            let mut positional: Vec<PathBuf> = Vec::new();
            let mut keep_snapshots: Option<usize> = None;
            for raw in rest {
                let s = raw.to_str().ok_or(usage)?;
                if let Some(val) = s.strip_prefix("--keep-snapshots=") {
                    if keep_snapshots.is_some() {
                        return Err(usage.to_string());
                    }
                    let n: usize = val
                        .parse()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| format!("invalid --keep-snapshots value {val:?}"))?;
                    keep_snapshots = Some(n);
                } else if s.starts_with("--") {
                    return Err(usage.to_string());
                } else {
                    positional.push(PathBuf::from(s));
                }
            }
            if positional.len() != 2 {
                return Err(usage.to_string());
            }
            let summary = compact_wal(&positional[0], &positional[1], keep_snapshots.unwrap_or(1))?;
            println!("{summary}");
            Ok(0)
        }
        Some("backup") => {
            if rest.len() != 2 {
                return Err(usage.to_string());
            }
            let db_raw = rest[0].to_str().ok_or(usage)?;
            let dest_raw = rest[1].to_str().ok_or(usage)?;
            if db_raw.is_empty()
                || dest_raw.is_empty()
                || db_raw.starts_with('-')
                || dest_raw.starts_with('-')
            {
                return Err(usage.to_string());
            }
            let summary = wal_backup(db_raw, dest_raw)?;
            println!("{summary}");
            Ok(0)
        }
        Some("verify") => wal_verify::run_verify_cli(rest),
        _ => Err(usage.to_string()),
    }
}
