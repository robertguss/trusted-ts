//! Supply-chain lockfile and OSV advisory auditing (`contract/boxes.md` §1, §3.6).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::super::json::{DEPTH, Json, Kind, quoted};
use super::super::net::http::{self, HttpResult, HttpSpec};
use super::super::net::http_pool::HttpPool;
use super::super::net::http_util::{parse_origin_url, valid_path};
use super::lockfile::{Failed, check, optional_app, optional_entry, parsed, read_regular};

const DEFAULT_OSV_URL: &str = "https://api.osv.dev/v1/querybatch";

enum AuditMode {
    Offline,
    OsvFile(PathBuf),
    Online(Option<String>),
}

pub(crate) type Advisory = (String, String, String, String);

pub(crate) enum OsvQueryMode<'a> {
    File(&'a Path),
    Url(Option<&'a str>),
}

fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

fn parse_osv_url(url: &str) -> Result<(bool, String, u16, String, String, bool), String> {
    let (scheme, rest) = url
        .strip_prefix("https://")
        .map(|r| ("https", r))
        .or_else(|| url.strip_prefix("http://").map(|r| ("http", r)))
        .ok_or_else(|| format!("invalid OSV URL {url}: must start with https:// or http://"))?;
    let (auth, path) = rest
        .find('/')
        .map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
    if auth.is_empty() || !valid_path(path) {
        return Err(format!("invalid OSV URL {url}"));
    }
    let (https, host, port, hh) = parse_origin_url(&format!("{scheme}://{auth}"), true)?;
    let lb = is_loopback_host(&host);
    if !https && !lb {
        return Err(format!(
            "insecure OSV URL {url}: http:// is only allowed on loopback"
        ));
    }
    Ok((https, host, port, hh, path.into(), lb))
}

fn set_once<'a, T: From<&'a str>>(
    slot: &mut Option<T>,
    flag: &str,
    val: &'a str,
    missing: &str,
) -> Result<(), String> {
    if val.is_empty() {
        return Err(missing.into());
    }
    if slot.replace(T::from(val)).is_some() {
        return Err(format!("{flag} given twice"));
    }
    Ok(())
}

fn parse_args(arguments: &[OsString], usage: &str) -> Result<(PathBuf, AuditMode), String> {
    let (mut source, mut offline, mut osv_file, mut osv_url) = (None, false, None, None);
    for arg in arguments {
        let s = arg.to_str().ok_or("argument is not valid UTF-8")?;
        if s == "--offline" {
            if std::mem::replace(&mut offline, true) {
                return Err("--offline given twice".into());
            }
        } else if let Some(val) = s.strip_prefix("--osv-file=") {
            set_once(
                &mut osv_file,
                "--osv-file",
                val,
                "--osv-file requires a path",
            )?;
        } else if let Some(val) = s.strip_prefix("--osv-url=") {
            set_once(&mut osv_url, "--osv-url", val, "--osv-url requires a URL")?;
        } else if s.starts_with('-') {
            return Err(format!("unknown flag {s}"));
        } else if source.replace(PathBuf::from(s)).is_some() {
            return Err(usage.into());
        }
    }
    let source = source.ok_or_else(|| usage.to_string())?;
    let mode = match (offline, osv_file, osv_url) {
        (true, None, None) => AuditMode::Offline,
        (true, _, _) => {
            return Err("--offline cannot be combined with --osv-file or --osv-url".into());
        }
        (false, Some(_), Some(_)) => {
            return Err("--osv-file and --osv-url cannot both be given".into());
        }
        (false, Some(f), None) => AuditMode::OsvFile(f),
        (false, None, u) => AuditMode::Online(u),
    };
    Ok((source, mode))
}

fn clean_one_line(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .into()
}

fn parse_vulns_array(
    arr: &[Json<'_>],
    pkg: &str,
    ver: &str,
    out: &mut Vec<Advisory>,
) -> Result<(), String> {
    for item in arr {
        if !matches!(item.kind, Kind::Object(_)) {
            return Err("malformed OSV vuln entry".into());
        }
        let id = item
            .get("id")
            .and_then(Json::text)
            .map(clean_one_line)
            .filter(|s| !s.is_empty())
            .ok_or("OSV vuln entry missing string id")?;
        let summary = item
            .get("summary")
            .and_then(Json::text)
            .or_else(|| {
                item.get("details")
                    .and_then(Json::text)?
                    .lines()
                    .find(|l| !l.trim().is_empty())
            })
            .map_or_else(String::new, clean_one_line);
        out.push((pkg.into(), ver.into(), id, summary));
    }
    Ok(())
}

fn extract_advisories(
    osv: &Json<'_>,
    queries: &[(String, String)],
    allow_keyed: bool,
) -> Result<Vec<Advisory>, String> {
    let Kind::Object(top) = &osv.kind else {
        return Err("OSV response must be a JSON object".into());
    };
    let mut advisories = Vec::new();
    if let Some(rv) = osv.get("results") {
        let results = rv.items().ok_or("OSV response results must be an array")?;
        if !allow_keyed && results.len() != queries.len() {
            return Err(format!(
                "OSV response results length {} does not match queries length {}",
                results.len(),
                queries.len()
            ));
        }
        let (mut by_key, mut all_keyed) = (BTreeMap::new(), !results.is_empty());
        for r in results {
            if !matches!(r.kind, Kind::Object(_)) {
                return Err("OSV result item must be an object".into());
            }
            let p = r
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(Json::text);
            match (p, r.get("version").and_then(Json::text)) {
                (Some(p), Some(v)) => {
                    by_key.insert((p, v), r);
                }
                _ => all_keyed = false,
            }
        }
        let mut push = |n: &str, v: &str, r: &Json<'_>| match r.get("vulns") {
            Some(vs) => parse_vulns_array(
                vs.items().ok_or("OSV vulns field must be an array")?,
                n,
                v,
                &mut advisories,
            ),
            None => Ok(()),
        };
        if all_keyed {
            for (n, v) in queries {
                if let Some(&r) = by_key.get(&(n.as_str(), v.as_str())) {
                    push(n, v, r)?;
                }
            }
        } else {
            if results.len() > queries.len() {
                return Err("OSV results exceed package query count".into());
            }
            for ((n, v), r) in queries.iter().zip(results) {
                push(n, v, r)?;
            }
        }
    } else if allow_keyed
        && !top.is_empty()
        && top
            .iter()
            .all(|(k, v)| k.contains('@') && v.items().is_some())
    {
        for (n, v) in queries {
            if let Some(arr) = osv.get(&format!("{n}@{v}")).and_then(Json::items) {
                parse_vulns_array(arr, n, v, &mut advisories)?;
            }
        }
    } else {
        return Err("OSV response missing results array".into());
    }
    advisories.sort();
    advisories.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1 && a.2 == b.2);
    Ok(advisories)
}

pub(crate) fn audit_offline(source: &Path) -> Result<usize, String> {
    let (total, _) = validate_source(source)?;
    Ok(total)
}

fn validate_source(source: &Path) -> Result<(usize, Vec<(String, String)>), String> {
    if !fs::symlink_metadata(source)
        .map_err(|e| format!("{}: {e}", source.display()))?
        .is_dir()
    {
        return Err(format!("{}: not a folder", source.display()));
    }
    let (pkg_p, lock_p) = (
        source.join("package.json"),
        source.join("package-lock.json"),
    );
    let pkg_b = read_regular(&pkg_p).map_err(Failed::into_msg)?;
    let lock_b = read_regular(&lock_p).map_err(Failed::into_msg)?;
    let entry = optional_entry(source).map_err(Failed::into_msg)?;
    let _ = optional_app(source, entry.allows_app()).map_err(Failed::into_msg)?;
    let pkg_j = parsed(&pkg_p, &pkg_b).map_err(Failed::into_msg)?;
    let lock_j = parsed(&lock_p, &lock_b).map_err(Failed::into_msg)?;
    check(&pkg_j, &lock_j, source, &entry)?;
    let Some(Kind::Object(packages)) = lock_j.get("packages").map(|p| &p.kind) else {
        return Err("package-lock.json names no packages".into());
    };
    let (mut queries, mut total) = (BTreeSet::new(), 0usize);
    for (key, pkg_entry) in packages.iter().filter(|(k, _)| !k.is_empty()) {
        total += 1;
        let resolved = pkg_entry.get("resolved").and_then(Json::text).unwrap_or("");
        let name = pkg_entry
            .get("name")
            .and_then(Json::text)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                key.rsplit_once("node_modules/")
                    .map(|(_, p)| p)
                    .filter(|p| !p.is_empty())
            });
        let ver = pkg_entry
            .get("version")
            .and_then(Json::text)
            .filter(|s| !s.is_empty());
        match (name, ver) {
            (Some(n), Some(v)) => {
                queries.insert((n.to_string(), v.to_string()));
            }
            _ if !resolved.starts_with("file:") => {
                return Err(format!(
                    "package-lock.json: {key} is missing package name or version"
                ));
            }
            _ => {}
        }
    }
    Ok((total, queries.into_iter().collect()))
}

pub(crate) fn audit_installed_box(
    source: &Path,
    mode: OsvQueryMode<'_>,
) -> Result<(usize, Vec<Advisory>), String> {
    let (total, queries) = validate_source(source)?;
    let adv = match mode {
        OsvQueryMode::File(path) => audit_from_file(path, &queries)?,
        OsvQueryMode::Url(url_opt) => audit_online(url_opt, &queries)?,
    };
    Ok((total, adv))
}

fn audit_from_file(path: &Path, queries: &[(String, String)]) -> Result<Vec<Advisory>, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| format!("{}: not valid UTF-8", path.display()))?;
    let osv =
        Json::parse(text, DEPTH).ok_or_else(|| format!("{}: not valid JSON", path.display()))?;
    extract_advisories(&osv, queries, true).map_err(|e| format!("{}: {e}", path.display()))
}

fn audit_online(
    url_opt: Option<&str>,
    queries: &[(String, String)],
) -> Result<Vec<Advisory>, String> {
    let url = url_opt.unwrap_or(DEFAULT_OSV_URL);
    let (https, host, port, host_header, path, allow_private) = parse_osv_url(url)?;
    if queries.is_empty() && url_opt.is_none() {
        return Ok(Vec::new());
    }
    let items: Vec<_> = queries
        .iter()
        .map(|(n, v)| {
            format!(
                r#"{{"package":{{"name":{},"ecosystem":"npm"}},"version":{}}}"#,
                quoted(n),
                quoted(v)
            )
        })
        .collect();
    let tls = https.then(http::tls_config).transpose()?;
    let spec = HttpSpec {
        origin_idx: 0,
        https,
        host,
        port,
        host_header,
        allow_private,
        keep_alive: None,
        tls_gen: 0,
        retry: None,
        method: "POST".into(),
        path,
        headers: Vec::new(),
        secret_headers: Vec::new(),
        body: Some(format!(r#"{{"queries":[{}]}}"#, items.join(",")).into_bytes()),
        default_json_ct: true,
        deadline: Instant::now() + Duration::from_secs(15),
        max_body: 16 * 1024 * 1024,
        require_utf8: true,
    };
    match http::execute(spec, tls.as_ref(), &HttpPool::new()).result {
        HttpResult::Ok {
            status: 200, body, ..
        } => {
            let osv = std::str::from_utf8(&body)
                .ok()
                .and_then(|body| Json::parse(body, DEPTH))
                .ok_or_else(|| format!("{url}: malformed OSV JSON response"))?;
            extract_advisories(&osv, queries, false).map_err(|e| format!("{url}: {e}"))
        }
        HttpResult::Ok { status, .. } => {
            Err(format!("OSV query to {url} failed with HTTP {status}"))
        }
        HttpResult::Err(r) => Err(format!("OSV query to {url} failed: {r}")),
    }
}

fn run_audit(arguments: &[OsString], usage: &str) -> Result<(usize, Vec<Advisory>, bool), String> {
    let (source, mode) = parse_args(arguments, usage)?;
    let (total, queries) = validate_source(&source)?;
    match mode {
        AuditMode::Offline => Ok((total, Vec::new(), true)),
        AuditMode::OsvFile(path) => Ok((total, audit_from_file(&path, &queries)?, false)),
        AuditMode::Online(url_opt) => {
            Ok((total, audit_online(url_opt.as_deref(), &queries)?, false))
        }
    }
}

pub(crate) fn cli(arguments: &[OsString], usage: &str) -> i32 {
    match run_audit(arguments, usage) {
        Err(reason) => {
            eprintln!("tts-box: {reason}");
            2
        }
        Ok((packages, advisories, offline)) => {
            println!(
                r#"{{"packages":{packages},"advisories":{},"offline":{offline}}}"#,
                advisories.len()
            );
            for (name, ver, id, summary) in &advisories {
                let tail = if summary.is_empty() { "" } else { " " };
                eprintln!("tts-box audit: {name}@{ver}: {id}{tail}{summary}");
            }
            i32::from(!advisories.is_empty())
        }
    }
}
