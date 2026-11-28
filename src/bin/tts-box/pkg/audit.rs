//! Supply-chain lockfile and OSV advisory auditing (`contract/boxes.md` §1, §3.6).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::super::json::{DEPTH, Json, Kind, quoted};
use super::super::net::http::{self, HttpResult, HttpSpec};
use super::super::net::http_pool::HttpPool;
use super::super::net::http_util::{parse_origin_url, valid_path};
use super::lockfile::{Failed, check, optional_adapter, optional_app, parsed, read_regular};

const DEFAULT_OSV_URL: &str = "https://api.osv.dev/v1/querybatch";

enum AuditMode {
    Offline,
    OsvFile(PathBuf),
    Online(Option<String>),
}

type Advisory = (String, String, String, String);

fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

fn parse_osv_url(url: &str) -> Result<(bool, String, u16, String, String, bool), String> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(format!(
            "invalid OSV URL {url}: must start with https:// or http://"
        ));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || !valid_path(path) {
        return Err(format!("invalid OSV URL {url}"));
    }
    let origin = format!("{scheme}://{authority}");
    let (https, host, port, host_header) = parse_origin_url(&origin, true)?;
    let loopback = is_loopback_host(&host);
    if !https && !loopback {
        return Err(format!(
            "insecure OSV URL {url}: http:// is only allowed on loopback"
        ));
    }
    Ok((https, host, port, host_header, path.to_string(), loopback))
}

fn set_once<'a, T: From<&'a str>>(
    slot: &mut Option<T>,
    flag: &str,
    val: &'a str,
    missing: &str,
) -> Result<(), String> {
    if val.is_empty() {
        return Err(missing.to_string());
    }
    if slot.replace(T::from(val)).is_some() {
        return Err(format!("{flag} given twice"));
    }
    Ok(())
}

fn parse_args(arguments: &[OsString], usage: &str) -> Result<(PathBuf, AuditMode), String> {
    let mut source: Option<PathBuf> = None;
    let mut offline = false;
    let mut osv_file: Option<PathBuf> = None;
    let mut osv_url: Option<String> = None;

    for arg in arguments {
        let s = arg
            .to_str()
            .ok_or_else(|| "argument is not valid UTF-8".to_string())?;
        if s == "--offline" {
            if offline {
                return Err("--offline given twice".to_string());
            }
            offline = true;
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
            return Err(usage.to_string());
        }
    }

    let Some(source) = source else {
        return Err(usage.to_string());
    };
    if offline && (osv_file.is_some() || osv_url.is_some()) {
        return Err("--offline cannot be combined with --osv-file or --osv-url".to_string());
    }
    if osv_file.is_some() && osv_url.is_some() {
        return Err("--osv-file and --osv-url cannot both be given".to_string());
    }
    let mode = if offline {
        AuditMode::Offline
    } else if let Some(f) = osv_file {
        AuditMode::OsvFile(f)
    } else {
        AuditMode::Online(osv_url)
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
        .to_string()
}

fn parse_vulns_array(
    arr: &[Json<'_>],
    pkg: &str,
    ver: &str,
    out: &mut Vec<Advisory>,
) -> Result<(), String> {
    for item in arr {
        if !matches!(item.kind, Kind::Object(_)) {
            return Err("malformed OSV vuln entry".to_string());
        }
        let id = item
            .get("id")
            .and_then(Json::text)
            .map(clean_one_line)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "OSV vuln entry missing string id".to_string())?;
        let summary = item
            .get("summary")
            .and_then(Json::text)
            .or_else(|| {
                item.get("details")
                    .and_then(Json::text)
                    .and_then(|d| d.lines().find(|l| !l.trim().is_empty()))
            })
            .map_or_else(String::new, clean_one_line);
        out.push((pkg.to_string(), ver.to_string(), id, summary));
    }
    Ok(())
}

fn extract_advisories(
    osv: &Json<'_>,
    queries: &[(String, String)],
    allow_keyed_fixture: bool,
) -> Result<Vec<Advisory>, String> {
    let Kind::Object(top_entries) = &osv.kind else {
        return Err("OSV response must be a JSON object".to_string());
    };
    let mut advisories = Vec::new();

    if let Some(results_val) = osv.get("results") {
        let Some(results) = results_val.items() else {
            return Err("OSV response results must be an array".to_string());
        };
        if !allow_keyed_fixture && results.len() != queries.len() {
            return Err(format!(
                "OSV response results length {} does not match queries length {}",
                results.len(),
                queries.len()
            ));
        }
        let mut by_key: BTreeMap<(String, String), &Json<'_>> = BTreeMap::new();
        let mut all_keyed = !results.is_empty();
        for r in results {
            if !matches!(r.kind, Kind::Object(_)) {
                return Err("OSV result item must be an object".to_string());
            }
            if let Some(pname) = r
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(Json::text)
                && let Some(pver) = r.get("version").and_then(Json::text)
            {
                by_key.insert((pname.to_string(), pver.to_string()), r);
            } else {
                all_keyed = false;
            }
        }
        let mut push_result_vulns = |name: &str, ver: &str, r: &Json<'_>| -> Result<(), String> {
            if let Some(vulns_val) = r.get("vulns") {
                let vulns = vulns_val
                    .items()
                    .ok_or_else(|| "OSV vulns field must be an array".to_string())?;
                parse_vulns_array(vulns, name, ver, &mut advisories)?;
            }
            Ok(())
        };
        if all_keyed {
            for (name, ver) in queries {
                if let Some(&r) = by_key.get(&(name.clone(), ver.clone())) {
                    push_result_vulns(name, ver, r)?;
                }
            }
        } else {
            if results.len() > queries.len() {
                return Err("OSV results exceed package query count".to_string());
            }
            for ((name, ver), r) in queries.iter().zip(results.iter()) {
                push_result_vulns(name, ver, r)?;
            }
        }
    } else if allow_keyed_fixture
        && !top_entries.is_empty()
        && top_entries
            .iter()
            .all(|(k, v)| k.contains('@') && v.items().is_some())
    {
        for (name, ver) in queries {
            let key = format!("{name}@{ver}");
            if let Some(arr) = osv.get(&key).and_then(Json::items) {
                parse_vulns_array(arr, name, ver, &mut advisories)?;
            }
        }
    } else {
        return Err("OSV response missing results array".to_string());
    }

    advisories.sort();
    advisories.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1 && a.2 == b.2);
    Ok(advisories)
}

fn unwrap_failed<T>(res: Result<T, Failed>) -> Result<T, String> {
    res.map_err(|f| match f {
        Failed::Refused(m) => m,
        Failed::Npm(b) => String::from_utf8_lossy(&b).into_owned(),
    })
}

fn run_audit(arguments: &[OsString], usage: &str) -> Result<(usize, Vec<Advisory>, bool), String> {
    let (source, mode) = parse_args(arguments, usage)?;
    let meta = fs::symlink_metadata(&source).map_err(|e| format!("{}: {e}", source.display()))?;
    if !meta.is_dir() {
        return Err(format!("{}: not a folder", source.display()));
    }
    let pkg_path = source.join("package.json");
    let lock_path = source.join("package-lock.json");
    let pkg_bytes = unwrap_failed(read_regular(&pkg_path))?;
    let lock_bytes = unwrap_failed(read_regular(&lock_path))?;
    let adapter = unwrap_failed(optional_adapter(&source))?;
    let _ = unwrap_failed(optional_app(&source, adapter.is_some()))?;
    let pkg_json = unwrap_failed(parsed(&pkg_path, &pkg_bytes))?;
    let lock_json = unwrap_failed(parsed(&lock_path, &lock_bytes))?;
    check(&pkg_json, &lock_json, &source, adapter.is_some())?;

    let Some(Kind::Object(packages)) = lock_json.get("packages").map(|p| &p.kind) else {
        return Err("package-lock.json names no packages".to_string());
    };
    let mut total_packages = 0usize;
    let mut queries_set: BTreeSet<(String, String)> = BTreeSet::new();
    for (key, entry) in packages {
        if key.is_empty() {
            continue;
        }
        total_packages += 1;
        let resolved = entry.get("resolved").and_then(Json::text).unwrap_or("");
        let derived_name = entry
            .get("name")
            .and_then(Json::text)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                key.rsplit_once("node_modules/")
                    .map(|(_, p)| p)
                    .filter(|p| !p.is_empty())
            });
        let ver = entry
            .get("version")
            .and_then(Json::text)
            .filter(|s| !s.is_empty());
        match (derived_name, ver) {
            (Some(n), Some(v)) => {
                queries_set.insert((n.to_string(), v.to_string()));
            }
            _ if !resolved.starts_with("file:") => {
                return Err(format!(
                    "package-lock.json: {key} is missing package name or version"
                ));
            }
            _ => {}
        }
    }
    let queries: Vec<(String, String)> = queries_set.into_iter().collect();

    match mode {
        AuditMode::Offline => Ok((total_packages, Vec::new(), true)),
        AuditMode::OsvFile(path) => {
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| format!("{}: not valid UTF-8", path.display()))?;
            let osv_json = Json::parse(text, DEPTH)
                .ok_or_else(|| format!("{}: not valid JSON", path.display()))?;
            let advs = extract_advisories(&osv_json, &queries, true)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok((total_packages, advs, false))
        }
        AuditMode::Online(url_opt) => {
            let target_url = url_opt.as_deref().unwrap_or(DEFAULT_OSV_URL);
            let (https, host, port, host_header, path, allow_private) = parse_osv_url(target_url)?;
            if queries.is_empty() && url_opt.is_none() {
                return Ok((total_packages, Vec::new(), false));
            }
            let items: Vec<String> = queries
                .iter()
                .map(|(n, v)| {
                    format!(
                        r#"{{"package":{{"name":{},"ecosystem":"npm"}},"version":{}}}"#,
                        quoted(n),
                        quoted(v)
                    )
                })
                .collect();
            let req_body = format!(r#"{{"queries":[{}]}}"#, items.join(",")).into_bytes();
            let tls = if https {
                Some(http::tls_config()?)
            } else {
                None
            };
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
                method: "POST".to_string(),
                path,
                headers: Vec::new(),
                secret_headers: Vec::new(),
                body: Some(req_body),
                default_json_ct: true,
                deadline: Instant::now() + Duration::from_secs(15),
                max_body: 16 * 1024 * 1024,
            };
            let pool = HttpPool::new();
            match http::execute(spec, tls.as_ref(), &pool).result {
                HttpResult::Ok {
                    status: 200, body, ..
                } => {
                    let osv_json = Json::parse(&body, DEPTH)
                        .ok_or_else(|| format!("{target_url}: malformed OSV JSON response"))?;
                    let advs = extract_advisories(&osv_json, &queries, false)
                        .map_err(|e| format!("{target_url}: {e}"))?;
                    Ok((total_packages, advs, false))
                }
                HttpResult::Ok { status, .. } => Err(format!(
                    "OSV query to {target_url} failed with HTTP {status}"
                )),
                HttpResult::Err(reason) => {
                    Err(format!("OSV query to {target_url} failed: {reason}"))
                }
            }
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
            if advisories.is_empty() {
                0
            } else {
                for (name, ver, id, summary) in advisories {
                    if summary.is_empty() {
                        eprintln!("tts-box audit: {name}@{ver}: {id}");
                    } else {
                        eprintln!("tts-box audit: {name}@{ver}: {id} {summary}");
                    }
                }
                1
            }
        }
    }
}
