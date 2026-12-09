//! Locked package resolution and stamping (`contract/boxes.md` §3.5).

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::sandbox::path::beside;
use super::install::{clear, npm, place, run_npm, stamp};
use super::lockfile::{
    BoxEntry, Failed, MAX_DEPS, check, io, manifest_lockfile_span, node, optional_app,
    optional_bridge, optional_entry, parsed, read_regular, refused, regular_tarball_name,
    run_tts_dx_sync, write_manifest_lockfile,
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

fn parse_cutoff(raw: Option<&str>, now: u64) -> Result<Option<String>, Failed> {
    let Some(raw) = raw else {
        return Ok(Some(format_utc(
            now.saturating_sub(DEFAULT_COOLDOWN_DAYS * 86_400),
        )));
    };
    for (sfx, unit) in [('d', 86_400u64), ('h', 3_600)] {
        if let Some(n) = raw.strip_suffix(sfx).and_then(|s| s.parse::<u64>().ok()) {
            if n == 0 {
                return Ok(None);
            }
            let d = n
                .checked_mul(unit)
                .ok_or_else(|| Failed::Refused(format!("--before={raw}: out of range")))?;
            let cut = now
                .checked_sub(d)
                .ok_or_else(|| Failed::Refused(format!("--before={raw}: precedes 1970-01-01")))?;
            return Ok(Some(format_utc(cut)));
        }
    }
    if valid_date(raw) || valid_timestamp(raw) {
        return Ok(Some(raw.into()));
    }
    Err(Failed::Refused(format!("--before={raw}: invalid cutoff")))
}

pub fn add(arguments: &[OsString], usage: &str) -> Result<String, Failed> {
    let (mut specs, mut before_raw, mut adapter_arg) = (Vec::new(), None, None);
    let (mut manifest_arg, mut box_arg) = (None, None);
    let refused = Failed::Refused;
    for arg in arguments.get(1..).ok_or_else(|| refused(usage.into()))? {
        let s = arg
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
        } else if let Some(v) = s.strip_prefix("--manifest=") {
            if v.is_empty() || manifest_arg.replace(PathBuf::from(v)).is_some() {
                return Err(refused("invalid or duplicate --manifest".into()));
            }
        } else if let Some(v) = s.strip_prefix("--box=") {
            if v.is_empty() || box_arg.replace(v.to_string()).is_some() {
                return Err(refused("invalid or duplicate --box".into()));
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
    if manifest_arg.is_some() != box_arg.is_some() {
        return Err(refused(
            "--manifest=<path> and --box=<name> must be passed together".into(),
        ));
    }
    let manifest_lock = match (&manifest_arg, &box_arg) {
        (Some(manifest), Some(box_name)) => Some(manifest_lockfile_span(manifest, box_name)?),
        _ => None,
    };
    if specs.len() > MAX_DEPS {
        return Err(refused(format!(
            "at most {MAX_DEPS} package specs are allowed"
        )));
    }
    let (source, exists) = resolve_source(Path::new(&arguments[0]))?;
    let new_adapter = adapter_arg.map(read_regular).transpose()?;
    let entry = match &new_adapter {
        Some(b) => {
            if exists && optional_bridge(&source)?.is_some() {
                return Err(refused(
                    "adapter.mjs and bridge.json are mutually exclusive".into(),
                ));
            }
            BoxEntry::Adapter(b.clone())
        }
        None if exists => optional_entry(&source)?,
        None => BoxEntry::Plain,
    };
    if specs.len() >= 2 && !entry.allows_app() {
        return Err(refused(
            "adding multiple packages requires --adapter=<file>, an existing adapter.mjs, or bridge.json"
                .into(),
        ));
    }
    let app_files = if exists {
        optional_app(&source, entry.allows_app())?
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
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let before_flag = parse_cutoff(before_raw, now)?.map(|ts| format!("--before={ts}"));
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
    let mut npm_args = vec!["install"];
    npm_args.extend(specs.iter().copied());
    npm_args.extend(["--save-exact", "--package-lock-only"]);
    npm_args.extend(before_flag.as_deref());
    if let Some(error) = run_npm(&node, &npm, &staging, &held, &npm_args).map_err(io(&staging))? {
        clear(&staging).map_err(io(&staging))?;
        return Err(Failed::Npm(error));
    }
    let (spkg, slock) = (held.join("package.json"), held.join("package-lock.json"));
    let (pb, lb) = (|| -> Result<(Vec<u8>, Vec<u8>), Failed> {
        let (pb, lb) = (read_regular(&spkg)?, read_regular(&slock)?);
        check(&parsed(&spkg, &pb)?, &parsed(&slock, &lb)?, &source, &entry).map_err(refused)?;
        Ok((pb, lb))
    })()
    .inspect_err(|_| {
        let _ = clear(&staging);
    })?;
    let mark = stamp(&lb, &entry, &app_files);
    fs::create_dir_all(&source).map_err(io(&source))?;
    place(&source.join("package.json"), &pb).map_err(io(&source))?;
    place(&source.join("package-lock.json"), &lb).map_err(io(&source))?;
    if let Some(bytes) = &new_adapter {
        place(&source.join("adapter.mjs"), bytes).map_err(io(&source))?;
    }
    clear(&staging).map_err(io(&staging))?;
    if let (Some(manifest), Some(prepared)) = (&manifest_arg, manifest_lock) {
        write_manifest_lockfile(manifest, prepared, &mark)?;
        if manifest
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".tts/caps.ts")
            .is_file()
        {
            run_tts_dx_sync(manifest).map_err(Failed::Refused)?;
        }
    }
    Ok(mark)
}
