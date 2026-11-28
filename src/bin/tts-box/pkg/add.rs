//! Locked package resolution and stamping (`contract/boxes.md` §3.5).

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::sandbox::path::beside;
use super::install::{clear, npm, place, run_npm, stamp};
use super::lockfile::{
    Failed, MAX_DEPS, check, io, node, optional_adapter, optional_app, parsed, read_regular,
    refused, regular_tarball_name,
};

const DEFAULT_COOLDOWN_DAYS: u64 = 7;

fn resolve_source(source: &Path) -> Result<(PathBuf, bool), Failed> {
    match fs::symlink_metadata(source) {
        Ok(m) if m.is_dir() => {
            let r = source.canonicalize().map_err(io(source))?;
            if r.file_name().is_none() {
                return Err(refused(source, "not a folder name"));
            }
            Ok((r, true))
        }
        Ok(_) => Err(refused(source, "not a folder")),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let p = source
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let p = p.canonicalize().map_err(io(source))?;
            let name = source
                .file_name()
                .ok_or_else(|| refused(source, "not a folder name"))?;
            Ok((p.join(name), false))
        }
        Err(e) => Err(refused(source, e)),
    }
}

fn check_spec(spec: &str, source: Option<&Path>) -> Result<Option<String>, Failed> {
    let bad = |msg: String| Err(Failed::Refused(msg));
    if spec.is_empty()
        || spec.starts_with('-')
        || spec.bytes().any(|b| b < b' ' || b == 0x7f)
        || spec.contains('\\')
        || spec.contains("..")
    {
        return bad(format!("invalid package spec: {spec}"));
    }
    if let Some(tarball) = spec.strip_prefix("file:") {
        if !regular_tarball_name(tarball) {
            return bad(format!(
                "local tarball spec must be file:<name>.tgz in <source>: {spec}"
            ));
        }
        let dir =
            source.ok_or_else(|| Failed::Refused(format!("{spec}: <source> does not exist")))?;
        let tgz = dir.join(tarball);
        if !fs::symlink_metadata(&tgz)
            .map_err(io(&tgz))?
            .file_type()
            .is_file()
        {
            return Err(refused(&tgz, "not a regular file"));
        }
        return Ok(Some(tarball.to_string()));
    }
    if spec.contains(':') {
        return bad(format!("unapproved package source in spec: {spec}"));
    }
    if let Some(rest) = spec.strip_prefix('@') {
        let mut parts = rest.split('/');
        let ok = matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(sc), Some(pk), None) if !sc.is_empty() && !pk.is_empty() && sc != "." && pk != "." && !sc.contains('@')
        );
        if !ok {
            return bad(format!("invalid scoped spec: {spec}"));
        }
    } else if spec.contains('/') {
        return bad(format!("unapproved package source in spec: {spec}"));
    }
    Ok(None)
}

fn format_utc(epoch_secs: u64) -> String {
    super::super::listen::log::format_utc_iso8601(epoch_secs.saturating_mul(1000))
        .replace(".000Z", "Z")
}

fn digits(slice: &str) -> Option<u32> {
    (!slice.is_empty() && slice.bytes().all(|b| b.is_ascii_digit()))
        .then(|| slice.parse().ok())
        .flatten()
}

fn valid_date(date: &str) -> bool {
    let b = date.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let (Some(y), Some(m), Some(d)) = (
        digits(&date[0..4]),
        digits(&date[5..7]),
        digits(&date[8..10]),
    ) else {
        return false;
    };
    let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u32::from(leap),
        _ => return false,
    };
    y >= 1970 && (1..=max_d).contains(&d)
}

fn valid_timestamp(ts: &str) -> bool {
    let b = ts.as_bytes();
    b.len() == 20
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && valid_date(&ts[0..10])
        && digits(&ts[11..13]).is_some_and(|h| h <= 23)
        && digits(&ts[14..16]).is_some_and(|m| m <= 59)
        && digits(&ts[17..19]).is_some_and(|s| s <= 59)
}

fn parse_cutoff(raw: Option<&str>, now_secs: u64) -> Result<Option<String>, Failed> {
    let Some(raw) = raw else {
        return Ok(Some(format_utc(
            now_secs.saturating_sub(DEFAULT_COOLDOWN_DAYS * 86_400),
        )));
    };
    for (sfx, unit) in [('d', 86_400u64), ('h', 3_600)] {
        if let Some(s) = raw
            .strip_suffix(sfx)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            && let Ok(n) = s.parse::<u64>()
        {
            if n == 0 {
                return Ok(None);
            }
            let delta = n
                .checked_mul(unit)
                .ok_or_else(|| Failed::Refused(format!("--before={raw}: out of range")))?;
            let cut = now_secs
                .checked_sub(delta)
                .ok_or_else(|| Failed::Refused(format!("--before={raw}: precedes 1970-01-01")))?;
            return Ok(Some(format_utc(cut)));
        }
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
    let (mut specs, mut before_raw, mut adapter_arg) = (Vec::new(), None, None);
    let refused = |m: String| Failed::Refused(m);
    for arg_os in &arguments[1..] {
        let s = arg_os
            .to_str()
            .ok_or_else(|| refused("argument is not valid UTF-8".into()))?;
        if let Some(v) = s.strip_prefix("--before=") {
            if before_raw.replace(v).is_some() {
                return Err(refused("--before given twice".into()));
            }
        } else if let Some(v) = s.strip_prefix("--adapter=") {
            if v.is_empty() {
                return Err(refused("--adapter needs a path".into()));
            }
            if adapter_arg.replace(Path::new(v)).is_some() {
                return Err(refused("--adapter given twice".into()));
            }
        } else if s.starts_with('-') {
            return Err(refused(format!("unknown flag {s}")));
        } else {
            specs.push(s);
        }
    }
    if specs.is_empty() {
        return Err(refused(usage.into()));
    }
    if specs.len() > MAX_DEPS {
        return Err(refused(format!(
            "at most {MAX_DEPS} package specs are allowed"
        )));
    }
    let (source, exists) = resolve_source(Path::new(&arguments[0]))?;
    let new_adapter = adapter_arg.map(read_regular).transpose()?;
    let final_adapter = match &new_adapter {
        Some(bytes) => Some(bytes.clone()),
        None if exists => optional_adapter(&source)?,
        None => None,
    };
    let has_adapter = final_adapter.is_some();
    if specs.len() >= 2 && !has_adapter {
        return Err(refused(
            "adding multiple packages requires --adapter=<file> or an existing adapter.mjs".into(),
        ));
    }
    let app_files = if exists {
        optional_app(&source, has_adapter)?
    } else {
        Vec::new()
    };
    let mut tarballs = Vec::new();
    for spec in &specs {
        if let Some(tgz) = check_spec(spec, exists.then_some(source.as_path()))?
            && !tarballs.contains(&tgz)
        {
            tarballs.push(tgz);
        }
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let cutoff = parse_cutoff(before_raw, now_secs)?;
    let node = node().map_err(refused)?;
    let npm = npm(&node)?;
    let staging = beside(&source, ".staging");
    let held = staging.join("box");
    clear(&staging).map_err(io(&staging))?;
    fs::create_dir_all(&held).map_err(io(&held))?;
    for tgz in &tarballs {
        place(&held.join(tgz), &read_regular(&source.join(tgz))?).map_err(io(&held))?;
    }
    place(
        &held.join("package.json"),
        br#"{"name":"box","private":true}"#,
    )
    .map_err(io(&held))?;
    let before_flag = cutoff.map(|ts| format!("--before={ts}"));
    let mut npm_args = vec!["install"];
    npm_args.extend(specs.iter().copied());
    npm_args.extend(["--save-exact", "--package-lock-only"]);
    npm_args.extend(before_flag.as_deref());
    if let Some(error) = run_npm(&node, &npm, &staging, &held, &npm_args).map_err(io(&staging))? {
        clear(&staging).map_err(io(&staging))?;
        return Err(Failed::Npm(error));
    }
    let (staged_pkg, staged_lock) = (held.join("package.json"), held.join("package-lock.json"));
    let (pkg_bytes, lock_bytes) = (|| -> Result<(Vec<u8>, Vec<u8>), Failed> {
        let (pb, lb) = (read_regular(&staged_pkg)?, read_regular(&staged_lock)?);
        check(
            &parsed(&staged_pkg, &pb)?,
            &parsed(&staged_lock, &lb)?,
            &source,
            has_adapter,
        )
        .map_err(refused)?;
        Ok((pb, lb))
    })()
    .inspect_err(|_| {
        let _ = clear(&staging);
    })?;
    let mark_hash = stamp(&lock_bytes, final_adapter.as_deref(), &app_files);
    fs::create_dir_all(&source).map_err(io(&source))?;
    place(&source.join("package.json"), &pkg_bytes).map_err(io(&source))?;
    place(&source.join("package-lock.json"), &lock_bytes).map_err(io(&source))?;
    if let Some(bytes) = &new_adapter {
        place(&source.join("adapter.mjs"), bytes).map_err(io(&source))?;
    }
    clear(&staging).map_err(io(&staging))?;
    Ok(mark_hash)
}
