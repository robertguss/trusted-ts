//! Locked single-package resolution and stamping (`contract/boxes.md` §3.5).

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::install::{clear, npm, place, run_npm, stamp};
use super::lockfile::{
    Failed, check, io, node, optional_adapter, parsed, read_regular, refused, regular_tarball_name,
};
use super::path::beside;

const DEFAULT_COOLDOWN_DAYS: u64 = 7;

fn resolve_source(source: &Path) -> Result<(PathBuf, bool), Failed> {
    match fs::symlink_metadata(source) {
        Ok(meta) if meta.is_dir() => {
            let resolved = source.canonicalize().map_err(io(source))?;
            if resolved.file_name().is_none() {
                return Err(refused(source, "not a folder name"));
            }
            Ok((resolved, true))
        }
        Ok(_) => Err(refused(source, "not a folder")),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let parent = source
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = parent.canonicalize().map_err(io(source))?;
            let name = source
                .file_name()
                .ok_or_else(|| refused(source, "not a folder name"))?;
            Ok((parent.join(name), false))
        }
        Err(error) => Err(refused(source, error)),
    }
}

fn check_spec(spec: &str, source: Option<&Path>) -> Result<Option<String>, Failed> {
    if spec.is_empty()
        || spec.starts_with('-')
        || spec.bytes().any(|b| b < b' ' || b == 0x7f)
        || spec.contains('\\')
        || spec.contains("..")
    {
        return Err(Failed::Refused(format!("invalid package spec: {spec}")));
    }
    if let Some(tarball) = spec.strip_prefix("file:") {
        if !regular_tarball_name(tarball) {
            return Err(Failed::Refused(format!(
                "local tarball spec must be file:<name>.tgz in <source>: {spec}"
            )));
        }
        let Some(dir) = source else {
            return Err(Failed::Refused(format!("{spec}: <source> does not exist")));
        };
        let tgz = dir.join(tarball);
        let meta = fs::symlink_metadata(&tgz).map_err(io(&tgz))?;
        if !meta.file_type().is_file() {
            return Err(refused(&tgz, "not a regular file"));
        }
        return Ok(Some(tarball.to_string()));
    }
    if spec.contains(':') {
        return Err(Failed::Refused(format!(
            "unapproved package source in spec: {spec}"
        )));
    }
    if let Some(rest) = spec.strip_prefix('@') {
        let mut parts = rest.split('/');
        let (Some(scope), Some(pkg), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Failed::Refused(format!("invalid scoped spec: {spec}")));
        };
        if scope.is_empty() || pkg.is_empty() || scope == "." || pkg == "." || scope.contains('@') {
            return Err(Failed::Refused(format!("invalid scoped spec: {spec}")));
        }
    } else if spec.contains('/') {
        return Err(Failed::Refused(format!(
            "unapproved package source in spec: {spec}"
        )));
    }
    Ok(None)
}

fn format_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let (hour, minute, second) = (rem / 3_600, (rem % 3_600) / 60, rem % 60);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn digits(slice: &str) -> Option<u32> {
    (!slice.is_empty() && slice.bytes().all(|b| b.is_ascii_digit()))
        .then(|| slice.parse::<u32>().ok())
        .flatten()
}

fn valid_date(date: &str) -> bool {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let (Some(year), Some(month), Some(day)) = (
        digits(&date[0..4]),
        digits(&date[5..7]),
        digits(&date[8..10]),
    ) else {
        return false;
    };
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    year >= 1970 && (1..=max_day).contains(&day)
}

fn valid_timestamp(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() != 20 || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return false;
    }
    let (Some(h), Some(m), Some(s)) = (
        digits(&ts[11..13]),
        digits(&ts[14..16]),
        digits(&ts[17..19]),
    ) else {
        return false;
    };
    valid_date(&ts[0..10]) && h <= 23 && m <= 59 && s <= 59
}

fn parse_whole(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse::<u64>().ok())
        .flatten()
}

fn parse_cutoff(raw: Option<&str>, now_secs: u64) -> Result<Option<String>, Failed> {
    let Some(raw) = raw else {
        let cutoff = now_secs.saturating_sub(DEFAULT_COOLDOWN_DAYS * 86_400);
        return Ok(Some(format_utc(cutoff)));
    };
    if let Some(days) = raw.strip_suffix('d').and_then(parse_whole) {
        if days == 0 {
            return Ok(None);
        }
        let delta = days
            .checked_mul(86_400)
            .ok_or_else(|| Failed::Refused(format!("--before={raw}: out of range")))?;
        let cutoff = now_secs
            .checked_sub(delta)
            .ok_or_else(|| Failed::Refused(format!("--before={raw}: precedes 1970-01-01")))?;
        return Ok(Some(format_utc(cutoff)));
    }
    if let Some(hours) = raw.strip_suffix('h').and_then(parse_whole) {
        if hours == 0 {
            return Ok(None);
        }
        let delta = hours
            .checked_mul(3_600)
            .ok_or_else(|| Failed::Refused(format!("--before={raw}: out of range")))?;
        let cutoff = now_secs
            .checked_sub(delta)
            .ok_or_else(|| Failed::Refused(format!("--before={raw}: precedes 1970-01-01")))?;
        return Ok(Some(format_utc(cutoff)));
    }
    if valid_date(raw) || valid_timestamp(raw) {
        return Ok(Some(raw.to_string()));
    }
    Err(Failed::Refused(format!("--before={raw}: invalid cutoff")))
}

pub fn add(arguments: &[OsString], usage: &str) -> Result<String, Failed> {
    if arguments.len() < 2 {
        return Err(Failed::Refused(usage.to_string()));
    }
    let source_arg = Path::new(&arguments[0]);
    let spec = arguments[1]
        .to_str()
        .ok_or_else(|| Failed::Refused("package spec is not valid UTF-8".to_string()))?;

    let mut before_raw: Option<&str> = None;
    let mut adapter_arg: Option<&Path> = None;
    for flag_os in &arguments[2..] {
        let Some(flag_str) = flag_os.to_str() else {
            return Err(Failed::Refused("flag is not valid UTF-8".to_string()));
        };
        if let Some(value) = flag_str.strip_prefix("--before=") {
            if before_raw.replace(value).is_some() {
                return Err(Failed::Refused("--before given twice".to_string()));
            }
        } else if let Some(value) = flag_str.strip_prefix("--adapter=") {
            if value.is_empty() {
                return Err(Failed::Refused("--adapter needs a path".to_string()));
            }
            if adapter_arg.replace(Path::new(value)).is_some() {
                return Err(Failed::Refused("--adapter given twice".to_string()));
            }
        } else {
            return Err(Failed::Refused(format!("unknown flag {flag_str}")));
        }
    }

    let (source, exists) = resolve_source(source_arg)?;
    let new_adapter = match adapter_arg {
        Some(path) => Some(read_regular(path)?),
        None => None,
    };
    let final_adapter = match &new_adapter {
        Some(bytes) => Some(bytes.clone()),
        None if exists => optional_adapter(&source)?,
        None => None,
    };

    let tarball = check_spec(spec, exists.then_some(source.as_path()))?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let cutoff = parse_cutoff(before_raw, now_secs)?;
    let node = node().map_err(Failed::Refused)?;
    let npm = npm(&node)?;

    let staging = beside(&source, ".staging");
    let held = staging.join("box");
    clear(&staging).map_err(io(&staging))?;
    fs::create_dir_all(&held).map_err(io(&held))?;
    if let Some(tgz_name) = &tarball {
        let bytes = read_regular(&source.join(tgz_name))?;
        place(&held.join(tgz_name), &bytes).map_err(io(&held))?;
    }
    place(
        &held.join("package.json"),
        br#"{"name":"box","private":true}"#,
    )
    .map_err(io(&held))?;

    let before_flag = cutoff.map(|ts| format!("--before={ts}"));
    let mut npm_args = vec!["install", spec, "--save-exact", "--package-lock-only"];
    if let Some(flag_str) = &before_flag {
        npm_args.push(flag_str.as_str());
    }
    if let Some(error) = run_npm(&node, &npm, &staging, &held, &npm_args).map_err(io(&staging))? {
        clear(&staging).map_err(io(&staging))?;
        return Err(Failed::Npm(error));
    }

    let (staged_pkg, staged_lock) = (held.join("package.json"), held.join("package-lock.json"));
    let checked = (|| -> Result<(Vec<u8>, Vec<u8>), Failed> {
        let pkg_bytes = read_regular(&staged_pkg)?;
        let lock_bytes = read_regular(&staged_lock)?;
        let pkg_json = parsed(&staged_pkg, &pkg_bytes)?;
        let lock_json = parsed(&staged_lock, &lock_bytes)?;
        check(&pkg_json, &lock_json, &source).map_err(Failed::Refused)?;
        Ok((pkg_bytes, lock_bytes))
    })();
    let (pkg_bytes, lock_bytes) = match checked {
        Ok(pair) => pair,
        Err(error) => {
            let _ = clear(&staging);
            return Err(error);
        }
    };

    let mark_hash = match stamp(&lock_bytes, final_adapter.as_deref()) {
        Ok(digits) => digits,
        Err(error) => {
            let _ = clear(&staging);
            return Err(refused(Path::new("sha256sum"), error));
        }
    };

    fs::create_dir_all(&source).map_err(io(&source))?;
    place(&source.join("package.json"), &pkg_bytes).map_err(io(&source))?;
    place(&source.join("package-lock.json"), &lock_bytes).map_err(io(&source))?;
    if let Some(bytes) = &new_adapter {
        place(&source.join("adapter.mjs"), bytes).map_err(io(&source))?;
    }
    clear(&staging).map_err(io(&staging))?;
    Ok(mark_hash)
}
