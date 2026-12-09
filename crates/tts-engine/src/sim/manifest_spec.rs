//! Lightweight manifest capability reader for `tts sim` and `tts prove` (`contract.md` §10, `boxes.md` §5).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::runtime::Config;

pub use super::json_doc::{JsonVal, parse_json};

#[derive(Clone, Debug)]
pub struct ActorSpec {
    pub name: String,
    pub kind: String,
    pub program: PathBuf,
    pub is_pool: bool,
    pub cap: Option<u64>,
    pub boxes: Vec<String>,
    pub http: Vec<String>,
    pub peers: Vec<String>,
    pub kv: Vec<String>,
    pub crypto: Vec<String>,
    pub timer: bool,
    pub allow_labels: Vec<String>,
    pub reply_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct KvGrantSpec {
    pub encrypted: bool,
    pub name: String,
    pub max_keys: u64,
    pub max_value_bytes: u64,
    pub max_total_bytes: u64,
    pub allow_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CryptoGrantSpec {
    pub name: String,
    pub alg: String,
    pub env: String,
    pub prev_env: Option<String>,
    pub allow_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct BoxGrantSpec {
    pub name: String,
    pub folder: PathBuf,
    pub lockfile: String,
    pub allow_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct HttpTlsSpec {
    pub ca: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct HttpGrantSpec {
    pub name: String,
    pub origin: String,
    pub timeout_ms: Option<u64>,
    pub tls: Option<HttpTlsSpec>,
    pub allow_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ListenTlsSpec {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct ListenGrantSpec {
    pub name: String,
    pub bind: String,
    pub to: String,
    pub tls: Option<ListenTlsSpec>,
}

#[derive(Clone, Debug)]
pub struct CodeModeSpec {
    pub http: Vec<String>,
    pub kv: Vec<String>,
    pub crypto: Vec<String>,
    pub boxes: Vec<String>,
    pub peers: Vec<String>,
    pub reply_labels: Vec<String>,
    pub prelude: Option<PathBuf>,
    pub cap: usize,
    pub fuel: u64,
}

#[derive(Clone, Debug)]
pub struct ManifestSpec {
    pub path: PathBuf,
    pub raw_bytes: Vec<u8>,
    pub flags: Vec<String>,
    pub config: Config,
    pub actors: Vec<ActorSpec>,
    pub boxes: BTreeMap<String, BoxGrantSpec>,
    pub http: BTreeMap<String, HttpGrantSpec>,
    pub kv: BTreeMap<String, KvGrantSpec>,
    pub crypto: BTreeMap<String, CryptoGrantSpec>,
    pub listen: Vec<ListenGrantSpec>,
    pub schedule: Vec<(String, String)>,
    pub codemode: Option<CodeModeSpec>,
}

fn string_list(val: Option<&JsonVal>, place: &str) -> Result<Vec<String>, String> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    val.as_arr()
        .ok_or_else(|| format!("{place} must be an array"))?
        .iter()
        .map(|i| {
            i.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("{place} must hold strings"))
        })
        .collect()
}

fn label_list(val: Option<&JsonVal>, place: &str) -> Result<Vec<String>, String> {
    let list = string_list(val, place)?;
    let mut seen = HashSet::new();
    for tag in &list {
        if tag.is_empty() || !tag.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(format!("{place} must hold non-empty ASCII label tags"));
        }
        if !seen.insert(tag.as_str()) {
            return Err(format!("{place} lists label {tag} twice"));
        }
    }
    Ok(list)
}

fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_exact_origin_spec(origin: &str) -> bool {
    let Some(rest) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        return false;
    };
    let bad =
        |b: u8| b <= b' ' || b == 0x7f || matches!(b, b'?' | b'#' | b'@' | b'\\' | b'/' | b'*');
    if rest.is_empty() || rest.bytes().any(bad) {
        return false;
    }
    let port_ok = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n > 0)
    };
    if let Some(v6) = rest.strip_prefix('[') {
        let Some((ip, after)) = v6.split_once(']') else {
            return false;
        };
        ip.parse::<std::net::Ipv6Addr>().is_ok()
            && (after.is_empty() || after.strip_prefix(':').is_some_and(port_ok))
    } else if let Some((h, p)) = rest.rsplit_once(':') {
        !h.is_empty() && !h.contains([':', '[', ']']) && port_ok(p)
    } else {
        !rest.contains(['[', ']'])
    }
}

fn validate_cors_spec(cors: &JsonVal, listener: &str) -> Result<(), String> {
    const METHODS: &str = "GET HEAD POST PUT PATCH DELETE OPTIONS";
    cors.check_spec(
        "allowedOrigins allowedMethods allowedHeaders maxAgeSeconds",
        &format!("listen {listener}: cors"),
        &[("maxAgeSeconds", false, 0..=86_400)],
        &[],
        || format!("listen {listener}: invalid cors.maxAgeSeconds"),
    )?;
    let origins = cors
        .get("allowedOrigins")
        .ok_or_else(|| format!("listen {listener}: cors missing allowedOrigins"))?;
    let list = string_list(
        Some(origins),
        &format!("listen {listener} cors.allowedOrigins"),
    )?;
    if list.is_empty() || !list.iter().all(|o| is_exact_origin_spec(o)) {
        return Err(format!("listen {listener}: invalid cors.allowedOrigins"));
    }
    cors.check_opt("allowedMethods", |mv| {
        let ms = string_list(Some(mv), "cors.allowedMethods")?;
        if ms.is_empty() || !ms.iter().all(|m| METHODS.split(' ').any(|x| x == m)) {
            return Err(format!("listen {listener}: invalid cors.allowedMethods"));
        }
        Ok(())
    })?;
    cors.check_opt("allowedHeaders", |hv| {
        if !string_list(Some(hv), "cors.allowedHeaders")?
            .iter()
            .all(|h| is_header_token(h))
        {
            return Err(format!("listen {listener}: invalid cors.allowedHeaders"));
        }
        Ok(())
    })
}

fn validate_retry_spec(val: &JsonVal, name: &str) -> Result<(), String> {
    val.check_spec(
        "maxAttempts initialBackoffMs maxBackoffMs retryStatuses",
        &format!("http {name}: retry"),
        &[
            ("maxAttempts", true, 2..=5),
            ("initialBackoffMs", false, 10..=5000),
            ("maxBackoffMs", false, 10..=30_000),
        ],
        &[],
        || format!("http {name}: invalid retry field"),
    )?;
    let u64_or = |k, def| val.get(k).and_then(JsonVal::as_u64).unwrap_or(def);
    if u64_or("initialBackoffMs", 50) > u64_or("maxBackoffMs", 2000) {
        return Err(format!(
            "http {name}: retry.initialBackoffMs exceeds maxBackoffMs"
        ));
    }
    val.check_opt("retryStatuses", |sv| {
        let arr = sv
            .as_arr()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| format!("http {name}: retryStatuses must be a non-empty array"))?;
        let mut seen = HashSet::new();
        for item in arr {
            let code = item
                .as_u64()
                .filter(|&c| matches!(c, 408 | 429 | 500 | 502 | 503 | 504))
                .ok_or_else(|| format!("http {name}: invalid status in retryStatuses"))?;
            if !seen.insert(code) {
                return Err(format!("http {name}: duplicate status in retryStatuses"));
            }
        }
        Ok(())
    })
}

fn validate_circuit_breaker_spec(val: &JsonVal, name: &str) -> Result<(), String> {
    val.check_spec(
        "failureThreshold resetTimeoutMs halfOpenMaxCalls",
        &format!("http {name}: circuitBreaker"),
        &[
            ("failureThreshold", true, 1..=100),
            ("resetTimeoutMs", true, 100..=300_000),
            ("halfOpenMaxCalls", false, 1..=10),
        ],
        &[],
        || format!("http {name}: invalid circuitBreaker"),
    )
}

fn validate_cidr_list_spec(val: &JsonVal, field: &str, listener: &str) -> Result<(), String> {
    let cidrs = string_list(Some(val), &format!("listen {listener} {field}"))?;
    let valid_cidr = |raw: &str| {
        let Some((ip, pfx)) = raw.split_once('/') else {
            return false;
        };
        let Ok(bits) = pfx.parse::<u8>() else {
            return false;
        };
        !pfx.is_empty()
            && pfx.bytes().all(|b| b.is_ascii_digit())
            && ((ip.parse::<std::net::Ipv4Addr>().is_ok() && bits <= 32)
                || (ip.parse::<std::net::Ipv6Addr>().is_ok() && bits <= 128))
    };
    if cidrs.is_empty() || cidrs.len() > 64 || !cidrs.iter().all(|c| valid_cidr(c)) {
        return Err(format!("listen {listener}: invalid {field}"));
    }
    Ok(())
}

fn parse_field_ok(obj: &JsonVal) -> bool {
    obj.opt_str_ok("parse", |p| matches!(p, "text" | "json" | "base64"))
}

fn validate_rate_limit_spec(rl: &JsonVal, listener: &str) -> Result<(), String> {
    rl.check_spec(
        "requestsPerSecond burst key maxKeys",
        &format!("listen {listener}: rateLimit"),
        &[
            ("requestsPerSecond", true, 1..=u64::MAX),
            ("burst", true, 1..=u64::MAX),
        ],
        &[],
        || format!("listen {listener}: invalid rateLimit"),
    )?;
    let key = match rl.get("key") {
        None => "global",
        Some(v) => v
            .as_str()
            .filter(|&k| matches!(k, "global" | "ip"))
            .ok_or_else(|| format!("listen {listener}: invalid rateLimit.key"))?,
    };
    let max_ok = match (key, rl.get("maxKeys")) {
        (_, None) => true,
        ("ip", Some(_)) => rl.u64_ok("maxKeys", false, 16..=65_536),
        _ => false,
    };
    if !max_ok {
        return Err(format!("listen {listener}: invalid rateLimit"));
    }
    Ok(())
}

fn validate_routes_spec(
    val: &JsonVal,
    procs: &HashSet<String>,
    listener: &str,
) -> Result<String, String> {
    let arr = val
        .as_arr()
        .filter(|a| (1..=64).contains(&a.len()))
        .ok_or_else(|| format!("listen {listener}: invalid routes"))?;
    let mut seen = HashSet::with_capacity(arr.len());
    for r in arr {
        r.check_keys("prefix to parse auth rateLimit", "listen route")?;
        let (pfx, to) = (r.req_str("prefix", "prefix")?, r.req_str("to", "to")?);
        let bad_ch = |b: u8| b <= b' ' || b == 0x7f || b == b'?' || b == b'#';
        if !pfx.starts_with('/')
            || (pfx != "/" && pfx.ends_with('/'))
            || pfx.bytes().any(bad_ch)
            || pfx.chars().any(char::is_whitespace)
            || !seen.insert(pfx)
            || !procs.contains(&to)
            || !parse_field_ok(r)
        {
            return Err(format!("listen {listener}: invalid route entry"));
        }
        r.check_opt_non_null("auth", |v| validate_auth_spec(v, listener))?;
        r.check_opt_non_null("rateLimit", |v| validate_rate_limit_spec(v, listener))?;
    }
    arr[0].req_str("to", "to")
}

fn validate_schedule_spec(
    val: &JsonVal,
    procs: &HashSet<String>,
) -> Result<Vec<(String, String)>, String> {
    let arr = val
        .as_arr()
        .filter(|a| a.len() <= 64)
        .ok_or_else(|| "schedule must hold 0 to 64 entries".to_string())?;
    let (mut seen, mut out) = (
        HashSet::with_capacity(arr.len()),
        Vec::with_capacity(arr.len()),
    );
    for item in arr {
        item.check_spec(
            "name to everyMs startImmediately",
            "schedule entry",
            &[("everyMs", true, 50..=86_400_000)],
            &["startImmediately"],
            || "invalid schedule entry".to_string(),
        )?;
        let (name, to) = (
            item.req_str("name", "schedule missing name")?,
            item.req_str("to", "schedule missing to")?,
        );
        if name.is_empty()
            || name.bytes().any(|b| b <= 0x1f || b == 0x7f)
            || !seen.insert(name.clone())
            || !procs.contains(&to)
        {
            return Err(format!("schedule {name:?}: invalid schedule entry"));
        }
        out.push((name, to));
    }
    Ok(out)
}

fn validate_hsts_spec(val: &JsonVal, has_tls: bool, listener: &str) -> Result<(), String> {
    if !has_tls {
        return Err(format!("listen {listener}: hsts requires tls"));
    }
    if matches!(val, JsonVal::Bool(_)) {
        return Ok(());
    }
    val.check_spec(
        "maxAgeSeconds includeSubDomains",
        &format!("listen {listener}: hsts"),
        &[("maxAgeSeconds", true, 0..=63_072_000)],
        &["includeSubDomains"],
        || format!("listen {listener}: invalid hsts"),
    )
}

fn validate_auth_spec(val: &JsonVal, listener: &str) -> Result<(), String> {
    let allowed = match val.get("type").and_then(JsonVal::as_str) {
        Some("bearer") => "type env prevEnv header prefix stripHeader",
        Some("hmac-sha256") if val.get("header").is_some() => {
            "type header env prevEnv prefix encoding stripHeader"
        }
        _ => return Err(format!("listen {listener}: invalid auth type or header")),
    };
    val.check_keys(allowed, &format!("listen {listener}: auth"))?;
    let env_name = val
        .get("env")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("listen {listener}: invalid auth env"))?;
    if !val.opt_str_ok("prevEnv", |s| !s.is_empty() && s != env_name)
        || !val.opt_str_ok("header", is_header_token)
        || !val.opt_str_ok("prefix", |s| {
            !s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
        })
        || !val.opt_str_ok("encoding", |e| matches!(e, "hex" | "base64"))
        || !val.opt_bool_ok("stripHeader")
    {
        return Err(format!("listen {listener}: invalid auth field"));
    }
    Ok(())
}

fn is_clean_name(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

fn checked_grant_list<T>(
    val: Option<&JsonVal>,
    known: &BTreeMap<String, T>,
    place: &str,
) -> Result<Vec<String>, String> {
    let list = string_list(val, place)?;
    let mut seen = HashSet::with_capacity(list.len());
    for item in &list {
        if !known.contains_key(item) {
            return Err(format!("{place} names unknown entry {item}"));
        }
        if !seen.insert(item.as_str()) {
            return Err(format!("{place} lists {item} twice"));
        }
    }
    Ok(list)
}

fn validate_kv_spec(val: &JsonVal) -> Result<BTreeMap<String, KvGrantSpec>, String> {
    let arr = val
        .as_arr()
        .filter(|a| a.len() <= 64)
        .ok_or_else(|| "kv must hold 0 to 64 entries".to_string())?;
    let mut out = BTreeMap::new();
    for item in arr {
        item.check_spec(
            "name maxKeys maxValueBytes maxTotalBytes maxReadBytesPerTurn allowLabels encrypted keyEnv",
            "kv entry",
            &[
                ("maxKeys", false, 1..=1_000_000),
                ("maxValueBytes", false, 1..=1_048_576),
                ("maxTotalBytes", false, 1..=1_073_741_824),
                ("maxReadBytesPerTurn", false, 1..=1_073_741_824),
            ],
            &[],
            || "invalid kv entry".to_string(),
        )?;
        let name = item.req_str("name", "kv entry missing name")?;
        if !is_clean_name(&name) {
            return Err(format!("kv {name:?}: invalid kv store name"));
        }
        let u64_or = |k, def| item.get(k).and_then(JsonVal::as_u64).unwrap_or(def);
        let encrypted = item
            .get("encrypted")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        if !item.opt_bool_ok("encrypted")
            || !item.opt_str_ok("keyEnv", |name| !name.is_empty())
            || encrypted != item.get("keyEnv").is_some()
        {
            return Err(format!("kv {name}: encrypted stores require keyEnv"));
        }
        let spec = KvGrantSpec {
            encrypted,
            max_keys: u64_or("maxKeys", 10_000),
            max_value_bytes: u64_or("maxValueBytes", 65_536),
            max_total_bytes: u64_or("maxTotalBytes", 16_777_216),
            allow_labels: label_list(item.get("allowLabels"), &format!("kv {name} allowLabels"))?,
            name: name.clone(),
        };
        if out.insert(name, spec).is_some() {
            return Err("duplicate kv store name in manifest".to_string());
        }
    }
    Ok(out)
}

fn validate_crypto_spec(val: &JsonVal) -> Result<BTreeMap<String, CryptoGrantSpec>, String> {
    let arr = val
        .as_arr()
        .filter(|a| a.len() <= 64)
        .ok_or_else(|| "crypto must hold 0 to 64 entries".to_string())?;
    let mut out = BTreeMap::new();
    for item in arr {
        item.check_keys("name alg env prevEnv allowLabels", "crypto entry")?;
        let name = item.req_str("name", "crypto entry missing name")?;
        let alg = item.req_str("alg", "crypto entry missing alg")?;
        let env = item.req_str("env", "crypto entry missing env")?;
        let prev_env = item
            .get("prevEnv")
            .map(|v| {
                v.as_str()
                    .filter(|s| is_clean_name(s) && *s != env)
                    .map(str::to_string)
                    .ok_or_else(|| format!("crypto {name}: invalid prevEnv"))
            })
            .transpose()?;
        if !is_clean_name(&name) || alg != "hmac-sha256" || !is_clean_name(&env) {
            return Err(format!("crypto {name:?}: invalid crypto entry"));
        }
        let spec = CryptoGrantSpec {
            alg,
            env,
            prev_env,
            allow_labels: label_list(
                item.get("allowLabels"),
                &format!("crypto {name} allowLabels"),
            )?,
            name: name.clone(),
        };
        if out.insert(name, spec).is_some() {
            return Err("duplicate crypto grant name in manifest".to_string());
        }
    }
    Ok(out)
}

struct Grants<'a> {
    boxes: &'a BTreeMap<String, BoxGrantSpec>,
    http: &'a BTreeMap<String, HttpGrantSpec>,
    kv: &'a BTreeMap<String, KvGrantSpec>,
    crypto: &'a BTreeMap<String, CryptoGrantSpec>,
}

fn parse_actor_entry(
    name: String,
    p: &JsonVal,
    is_pool: bool,
    base: &Path,
    grants: &Grants<'_>,
) -> Result<ActorSpec, String> {
    let role = if is_pool { "pool" } else { "process" };
    let program = base.join(p.req_str("program", &format!("a {role} is missing program"))?);
    let stem = program
        .file_name()
        .ok_or("invalid program path")?
        .to_string_lossy();
    let kind = stem.strip_suffix(".ts").unwrap_or(&stem).to_string();
    let cap = is_pool
        .then(|| {
            p.get("cap")
                .map(|v| v.as_u64().filter(|&c| c >= 1).ok_or("invalid pool cap"))
                .transpose()
        })
        .transpose()?
        .flatten();
    let actor_boxes = if is_pool {
        Vec::new()
    } else {
        let bs = string_list(p.get("boxes"), "boxes")?;
        if let Some(bx) = bs.iter().find(|bx| !grants.boxes.contains_key(*bx)) {
            return Err(format!("process {name} names unknown box {bx}"));
        }
        bs
    };
    let actor_http = string_list(p.get("http"), "http")?;
    if let Some(ho) = actor_http.iter().find(|ho| !grants.http.contains_key(*ho)) {
        return Err(format!("{role} {name} names unknown http origin {ho}"));
    }
    let actor_kv = checked_grant_list(p.get("kv"), grants.kv, &format!("{role} {name} kv"))?;
    let actor_crypto = checked_grant_list(
        p.get("crypto"),
        grants.crypto,
        &format!("{role} {name} crypto"),
    )?;
    let timer = p.get("timer").map_or(Ok(false), |v| {
        v.as_bool()
            .ok_or_else(|| format!("{role} timer must be boolean"))
    })?;
    Ok(ActorSpec {
        kind,
        program,
        is_pool,
        cap,
        boxes: actor_boxes,
        http: actor_http,
        peers: string_list(p.get("peers"), "peers")?,
        kv: actor_kv,
        crypto: actor_crypto,
        timer,
        allow_labels: label_list(p.get("allowLabels"), &format!("{role} {name} allowLabels"))?,
        reply_labels: label_list(p.get("replyLabels"), &format!("{role} {name} replyLabels"))?,
        name,
    })
}

fn parse_http_grant(h: &JsonVal, base: &Path) -> Result<HttpGrantSpec, String> {
    let name = h.req_str("name", "an http entry is missing name")?;
    let origin = h.req_str("origin", "an http entry is missing origin")?;
    if !h.u64_ok("maxResponseBytes", false, 1..=1_073_741_824) {
        return Err(format!("http {name}: invalid maxResponseBytes"));
    }
    if !h.u64_ok("timeoutMs", false, 100..=300_000) {
        return Err(format!(
            "http {name}: timeoutMs must be a whole number from 100 to 300000"
        ));
    }
    h.check_opt("keepAlive", |v| {
        if matches!(v, JsonVal::Bool(_)) {
            return Ok(());
        }
        v.check_spec(
            "maxIdle idleTimeoutMs",
            &format!("http {name}: keepAlive"),
            &[
                ("maxIdle", false, 1..=32),
                ("idleTimeoutMs", false, 1000..=300_000),
            ],
            &[],
            || format!("http {name}: keepAlive out of range"),
        )
    })?;
    h.check_opt("retry", |v| validate_retry_spec(v, &name))?;
    h.check_opt("circuitBreaker", |v| {
        validate_circuit_breaker_spec(v, &name)
    })?;
    let tls = h
        .get("tls")
        .map(|tv| -> Result<HttpTlsSpec, String> {
            if !origin.starts_with("https://") {
                return Err(format!(
                    "http {name}: tls is only allowed on https:// origins"
                ));
            }
            let place = format!("http {name}: tls");
            tv.check_keys("ca cert key", &place)?;
            let (ca, cert, key) = (
                tv.opt_path("ca", base, &place)?,
                tv.opt_path("cert", base, &place)?,
                tv.opt_path("key", base, &place)?,
            );
            if cert.is_some() != key.is_some() || (ca.is_none() && cert.is_none()) {
                return Err(format!("http {name}: invalid tls ca/cert/key combination"));
            }
            Ok(HttpTlsSpec { ca, cert, key })
        })
        .transpose()?;
    Ok(HttpGrantSpec {
        origin,
        timeout_ms: h.get("timeoutMs").and_then(JsonVal::as_u64),
        tls,
        allow_labels: label_list(h.get("allowLabels"), &format!("http {name} allowLabels"))?,
        name,
    })
}

fn parse_listen_grant(
    l: &JsonVal,
    base: &Path,
    line_limit: u64,
    procs: &HashSet<String>,
) -> Result<ListenGrantSpec, String> {
    const ADMIN_BAN: &str = "to routes parse path allowedOrigins cors rateLimit maxBodyBytes";
    let name = l.req_str("name", "listen missing name")?;
    let bind = l.req_str("bind", "listen missing bind")?;
    let to = match l.get("mode").and_then(JsonVal::as_str).unwrap_or("http") {
        "http" if !l.has_any("path allowedOrigins") && parse_field_ok(l) => {
            let top_to = l
                .get("to")
                .map(|v| {
                    v.as_str()
                        .filter(|s| procs.contains(*s))
                        .map(str::to_string)
                        .ok_or_else(|| format!("listen {name}: invalid to"))
                })
                .transpose()?;
            let route_to = l
                .get("routes")
                .map(|rv| validate_routes_spec(rv, procs, &name))
                .transpose()?;
            top_to
                .or(route_to)
                .ok_or_else(|| format!("listen {name} missing to or routes"))?
        }
        "mcp" if !l.has_any("to routes parse cors") => String::new(),
        "codemode"
            if !l.has_any("to routes parse cors allowedOrigins")
                && l.opt_str_ok("path", |p| {
                    p.starts_with('/')
                        && !p
                            .bytes()
                            .any(|b| b <= b' ' || b == 0x7f || b == b'?' || b == b'#')
                        && !p.chars().any(char::is_whitespace)
                }) =>
        {
            String::new()
        }
        "admin" if !l.has_any(ADMIN_BAN) => String::new(),
        _ => return Err("invalid listen mode or listener field".to_string()),
    };
    if !l.u64_ok("maxBodyBytes", false, 1..=line_limit) {
        return Err(format!("listen {name}: invalid maxBodyBytes"));
    }
    l.check_opt("auth", |v| validate_auth_spec(v, &name))?;
    for fld in ["allowCidrs", "trustedProxies"] {
        l.check_opt(fld, |v| validate_cidr_list_spec(v, fld, &name))?;
    }
    l.check_opt("cors", |v| validate_cors_spec(v, &name))?;
    l.check_opt("rateLimit", |v| validate_rate_limit_spec(v, &name))?;
    let tls = l
        .get("tls")
        .map(|tv| -> Result<ListenTlsSpec, String> {
            let place = format!("listen {name}: tls");
            tv.check_keys("cert key clientCa", &place)?;
            let req = |k| {
                tv.opt_path(k, base, &place)?
                    .ok_or_else(|| format!("{place}.{k} is required"))
            };
            Ok(ListenTlsSpec {
                cert: req("cert")?,
                key: req("key")?,
                client_ca: tv.opt_path("clientCa", base, &place)?,
            })
        })
        .transpose()?;
    l.check_opt("hsts", |v| validate_hsts_spec(v, tls.is_some(), &name))?;
    Ok(ListenGrantSpec {
        name,
        bind,
        to,
        tls,
    })
}

pub fn load_manifest_spec(path: &Path) -> Result<ManifestSpec, String> {
    const LIMIT_KEYS: &str = "deadline waiting maxLine snapshotEvery compactEvery memory tasks cpuWeight addressSpace descriptors resourceMode minLandlockAbi";
    let raw_bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let content = std::str::from_utf8(&raw_bytes)
        .map_err(|_| format!("{}: manifest is not valid UTF-8", path.display()))?;
    let root = parse_json(content).map_err(|e| format!("{}: {e}", path.display()))?;
    if !matches!(&root, JsonVal::Obj(_)) {
        return Err(format!(
            "{}: manifest must be a JSON object",
            path.display()
        ));
    }
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let flags = string_list(root.get("flags"), "flags")?;
    let mut config = Config::default();
    let mut has_line_flag = false;
    for flag in &flags {
        if flag.starts_with("--line=") {
            has_line_flag = true;
        }
        config
            .set(flag)
            .ok_or_else(|| format!("flags: {flag} is not a flag of tts run"))?;
    }
    let mut max_line_opt = None;
    root.check_opt("limits", |limits| {
        limits.check_keys(LIMIT_KEYS, "limits")?;
        let max_whole = tts_kernel::MAX_ID as u64;
        for (key, range) in [
            ("deadline", 1..=max_whole),
            ("waiting", 1..=max_whole),
            ("snapshotEvery", 1..=1_000_000),
            ("compactEvery", 10..=1_000_000),
            ("maxLine", 1024..=16_777_216),
            ("minLandlockAbi", 1..=6),
            ("cpuWeight", 1..=10_000),
            ("memory", 1..=max_whole),
            ("tasks", 1..=max_whole),
            ("descriptors", 1..=max_whole),
            ("addressSpace", 1..=max_whole),
        ] {
            if !limits.u64_ok(key, false, range) {
                return Err(format!("limits.{key} out of range"));
            }
        }
        if !limits.opt_str_ok("resourceMode", |s| matches!(s, "auto" | "cgroup" | "systemd" | "container")) {
            return Err("limits.resourceMode must be auto, cgroup, systemd or container".into());
        }
        let mode = limits.get("resourceMode").and_then(JsonVal::as_str);
        if limits.get("addressSpace").is_some()
            && (limits.has_any("memory tasks cpuWeight") || matches!(mode, Some("cgroup" | "systemd")))
        {
            return Err("limits.addressSpace cannot be combined with memory, tasks, cpuWeight, or cgroup or systemd resourceMode".into());
        }
        max_line_opt = limits.get("maxLine").and_then(JsonVal::as_u64);
        Ok(())
    })?;
    if let Some(ml) = max_line_opt {
        if has_line_flag {
            return Err("manifest sets both flags --line and limits.maxLine".to_string());
        }
        config.line = ml as usize;
    } else if !has_line_flag {
        config.line = 1_048_576;
    }

    let mut boxes = BTreeMap::new();
    for b in root.opt_arr("boxes", || {
        format!("{}: boxes must be an array", path.display())
    })? {
        let name = b.req_str("name", "a box is missing name")?;
        let folder_raw = b.get("folder").and_then(JsonVal::as_str).unwrap_or("");
        let folder = if folder_raw.is_empty() {
            PathBuf::new()
        } else {
            base.join(folder_raw)
        };
        let lockfile = b
            .get("lockfile")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let allow_labels = label_list(b.get("allowLabels"), &format!("box {name} allowLabels"))?;
        let spec = BoxGrantSpec {
            folder,
            lockfile,
            allow_labels,
            name: name.clone(),
        };
        if boxes.insert(name, spec).is_some() {
            return Err("duplicate box name in manifest".to_string());
        }
    }

    let mut http = BTreeMap::new();
    for h in root.opt_arr("http", || "http must be an array".to_string())? {
        let grant = parse_http_grant(h, base)?;
        if http.insert(grant.name.clone(), grant).is_some() {
            return Err("duplicate http entry in manifest".to_string());
        }
    }
    let kv = root
        .get("kv")
        .map(validate_kv_spec)
        .transpose()?
        .unwrap_or_default();
    let crypto = root
        .get("crypto")
        .map(validate_crypto_spec)
        .transpose()?
        .unwrap_or_default();

    let procs_entries: Vec<(String, &JsonVal)> = match root.get("processes") {
        Some(JsonVal::Arr(arr)) => arr
            .iter()
            .map(|p| Ok((p.req_str("name", "a process is missing name")?, p)))
            .collect::<Result<_, String>>()?,
        Some(JsonVal::Obj(map)) => map.iter().map(|(k, v)| (k.clone(), v)).collect(),
        _ => return Err(format!("{}: missing processes array", path.display())),
    };
    let listen_arr = root.opt_arr("listen", || "listen must be an array".to_string())?;
    let has_codemode_listen = listen_arr
        .iter()
        .any(|l| l.get("mode").and_then(JsonVal::as_str) == Some("codemode"));
    if procs_entries.is_empty() && root.get("codemode").is_none() && !has_codemode_listen {
        return Err(format!("{}: processes must not be empty", path.display()));
    }
    let grants = Grants {
        boxes: &boxes,
        http: &http,
        kv: &kv,
        crypto: &crypto,
    };
    let (mut actors, mut seen_proc_names, mut seen_pool_names, mut handed_boxes) =
        (Vec::new(), HashSet::new(), HashSet::new(), HashSet::new());
    for (name, p) in procs_entries {
        if !seen_proc_names.insert(name.clone()) {
            return Err(format!("two processes are named {name}"));
        }
        let actor = parse_actor_entry(name, p, false, base, &grants)?;
        for bx in &actor.boxes {
            if !handed_boxes.insert(bx.clone()) {
                return Err(format!("box {bx} is handed out more than once"));
            }
        }
        actors.push(actor);
    }
    for p in root.opt_arr("pools", || "pools must be an array".to_string())? {
        let name = p.req_str("name", "a pool is missing name")?;
        seen_pool_names.insert(name.clone());
        actors.push(parse_actor_entry(name, p, true, base, &grants)?);
    }

    let listen = listen_arr
        .iter()
        .map(|l| parse_listen_grant(l, base, config.line as u64, &seen_proc_names))
        .collect::<Result<Vec<_>, _>>()?;
    let schedule = root
        .get("schedule")
        .map(|sv| validate_schedule_spec(sv, &seen_proc_names))
        .transpose()?
        .unwrap_or_default();
    let codemode = root
        .get("codemode")
        .map(|cm| {
            let bounds = [
                ("cap", false, 1..=(tts_kernel::region::MAX_BYTES as u64)),
                ("fuel", false, 1..=(i64::MAX as u64)),
            ];
            let keys = "http kv crypto boxes peers replyLabels prelude cap fuel";
            cm.check_spec(keys, "codemode", &bounds, &[], || {
                "codemode: invalid cap or fuel".into()
            })?;
            let cm_boxes = checked_grant_list(cm.get("boxes"), &boxes, "codemode boxes")?;
            for bx in &cm_boxes {
                if !handed_boxes.insert(bx.clone()) {
                    return Err(format!("box {bx} is handed out more than once"));
                }
            }
            let cm_peers = string_list(cm.get("peers"), "codemode peers")?;
            let mut seen_peers = HashSet::new();
            for entry in &cm_peers {
                let ok = entry.strip_suffix(":*").map_or_else(
                    || !entry.contains(':') && seen_proc_names.contains(entry),
                    |pool| seen_pool_names.contains(pool),
                );
                if !ok || !seen_peers.insert(entry.as_str()) {
                    return Err(format!("codemode: invalid or duplicate peer {entry}"));
                }
            }
            let prelude = cm
                .get("prelude")
                .map(|v| {
                    let s = v
                        .as_str()
                        .filter(|s| {
                            !s.is_empty() && !Path::new(s).is_absolute() && s.ends_with(".ts")
                        })
                        .ok_or("codemode.prelude must be a relative .ts file path")?;
                    Ok::<_, String>(base.join(s))
                })
                .transpose()?;
            Ok::<_, String>(CodeModeSpec {
                http: checked_grant_list(cm.get("http"), &http, "codemode http")?,
                kv: checked_grant_list(cm.get("kv"), &kv, "codemode kv")?,
                crypto: checked_grant_list(cm.get("crypto"), &crypto, "codemode crypto")?,
                boxes: cm_boxes,
                peers: cm_peers,
                reply_labels: label_list(cm.get("replyLabels"), "codemode replyLabels")?,
                prelude,
                cap: cm.get("cap").and_then(JsonVal::as_u64).unwrap_or(4_194_304) as usize,
                fuel: cm
                    .get("fuel")
                    .and_then(JsonVal::as_u64)
                    .unwrap_or(100_000_000),
            })
        })
        .transpose()?;

    Ok(ManifestSpec {
        path: path.to_path_buf(),
        raw_bytes,
        flags,
        config,
        actors,
        boxes,
        http,
        kv,
        crypto,
        listen,
        schedule,
        codemode,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{
        JsonVal, checked_grant_list, is_exact_origin_spec, parse_json, validate_cidr_list_spec,
        validate_circuit_breaker_spec, validate_cors_spec, validate_crypto_spec,
        validate_hsts_spec, validate_kv_spec, validate_retry_spec, validate_routes_spec,
        validate_schedule_spec,
    };

    fn jp(s: &str) -> JsonVal {
        parse_json(s).unwrap()
    }

    fn rejects<T>(lines: &str, f: impl Fn(&JsonVal) -> Result<T, String>) {
        for raw in lines.lines().map(str::trim).filter(|s| !s.is_empty()) {
            assert!(f(&jp(raw)).is_err(), "{raw}");
        }
    }

    #[test]
    fn validates_exact_origins_cors_retry_and_hsts_specs() {
        for ok in [
            "https://app.example.com",
            "http://localhost:3000",
            "http://[::1]:8080",
        ] {
            assert!(is_exact_origin_spec(ok), "{ok}");
        }
        for bad in [
            "*",
            "http://*",
            "https://*.example.com",
            "https://app.example.com/",
            "https://app.example.com?x=1",
            "https://u@app.example.com",
            "http://localhost:0",
        ] {
            assert!(!is_exact_origin_spec(bad), "expected {bad} to be rejected");
        }

        assert!(validate_cors_spec(
            &jp(r#"{"allowedOrigins":["https://app.example.com"],"allowedMethods":["GET","POST"],"allowedHeaders":[],"maxAgeSeconds":600}"#),
            "api",
        ).is_ok());
        rejects(
            r#"{}
            {"allowedOrigins":[]}
            {"allowedOrigins":["https://a.com"],"extra":1}
            {"allowedOrigins":["https://a.com"],"allowedMethods":["TRACE"]}
            {"allowedOrigins":["https://a.com"],"allowedHeaders":["bad hdr"]}
            {"allowedOrigins":["https://a.com"],"maxAgeSeconds":86401}"#,
            |v| validate_cors_spec(v, "api"),
        );

        assert!(validate_retry_spec(
            &jp(r#"{"maxAttempts":4,"initialBackoffMs":20,"maxBackoffMs":500,"retryStatuses":[408,429,500,502,503,504]}"#),
            "up",
        ).is_ok());
        rejects(
            r#"true
            {}
            {"maxAttempts":1}
            {"maxAttempts":6}
            {"maxAttempts":3,"initialBackoffMs":9}
            {"maxAttempts":3,"maxBackoffMs":20}
            {"maxAttempts":3,"retryStatuses":[]}
            {"maxAttempts":3,"retryStatuses":[503,503]}
            {"maxAttempts":3,"retryStatuses":[200]}
            {"maxAttempts":3,"extra":1}"#,
            |v| validate_retry_spec(v, "up"),
        );

        assert!(validate_hsts_spec(&jp("true"), true, "api").is_ok());
        assert!(validate_hsts_spec(&jp("false"), false, "api").is_err());
        assert!(
            validate_hsts_spec(
                &jp(r#"{"maxAgeSeconds":0,"includeSubDomains":true}"#),
                true,
                "api"
            )
            .is_ok()
        );
        rejects(
            r#"{}
            {"maxAgeSeconds":63072001}
            {"maxAgeSeconds":10,"includeSubDomains":1}
            {"maxAgeSeconds":10,"preload":true}"#,
            |v| validate_hsts_spec(v, true, "api"),
        );

        assert!(
            validate_circuit_breaker_spec(
                &jp(r#"{"failureThreshold":3,"resetTimeoutMs":250,"halfOpenMaxCalls":2}"#),
                "svc",
            )
            .is_ok()
        );
        rejects(
            r#"{}
            {"failureThreshold":0,"resetTimeoutMs":250}
            {"failureThreshold":101,"resetTimeoutMs":250}
            {"failureThreshold":2,"resetTimeoutMs":99}
            {"failureThreshold":2,"resetTimeoutMs":300001}
            {"failureThreshold":2,"resetTimeoutMs":250,"halfOpenMaxCalls":0}
            {"failureThreshold":2,"resetTimeoutMs":250,"halfOpenMaxCalls":11}
            {"failureThreshold":2,"resetTimeoutMs":250,"extra":1}"#,
            |v| validate_circuit_breaker_spec(v, "svc"),
        );

        assert!(
            validate_cidr_list_spec(&jp(r#"["127.0.0.1/32","::1/128"]"#), "allowCidrs", "api")
                .is_ok()
        );
        rejects(
            r#"[]
            ["127.0.0.1"]
            ["999.0.0.1/24"]
            ["127.0.0.1/33"]
            ["::1/129"]"#,
            |v| validate_cidr_list_spec(v, "trustedProxies", "api"),
        );

        let procs: HashSet<String> = ["wh".to_string(), "api".to_string()].into_iter().collect();
        assert_eq!(
            validate_routes_spec(
                &jp(r#"[{"prefix":"/","to":"wh","auth":null,"rateLimit":null},{"prefix":"/api","to":"api","parse":"json","auth":{"type":"hmac-sha256","header":"x-sig","env":"S"},"rateLimit":{"requestsPerSecond":2,"burst":4,"key":"ip","maxKeys":32}}]"#),
                &procs,
                "edge",
            ).unwrap(),
            "wh"
        );
        rejects(
            r#"[]
            [{"prefix":"api","to":"api"}]
            [{"prefix":"/api/","to":"api"}]
            [{"prefix":"/api?x=1","to":"api"}]
            [{"prefix":"/api","to":"api"},{"prefix":"/api","to":"wh"}]
            [{"prefix":"/api","to":"missing"}]
            [{"prefix":"/api","to":"api","parse":"xml"}]
            [{"prefix":"/api","to":"api","auth":true}]
            [{"prefix":"/api","to":"api","auth":{"type":"bogus","env":"S"}}]
            [{"prefix":"/api","to":"api","rateLimit":false}]
            [{"prefix":"/api","to":"api","rateLimit":{"requestsPerSecond":0,"burst":1}}]
            [{"prefix":"/api","to":"api","rateLimit":{"requestsPerSecond":1,"burst":1,"maxKeys":32}}]
            [{"prefix":"/api","to":"api","extra":1}]"#,
            |v| validate_routes_spec(v, &procs, "edge"),
        );

        assert!(
            validate_schedule_spec(&jp("[]"), &procs)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            validate_schedule_spec(
                &jp(r#"[{"name":"hb","to":"wh","everyMs":50,"startImmediately":true},{"name":"job","to":"api","everyMs":86400000}]"#),
                &procs,
            ).unwrap().len(),
            2
        );
        rejects(
            r#"{}
            [{"name":"","to":"wh","everyMs":50}]
            [{"name":"a\u007fb","to":"wh","everyMs":50}]
            [{"name":"hb","to":"wh","everyMs":50},{"name":"hb","to":"api","everyMs":50}]
            [{"name":"hb","to":"missing","everyMs":50}]
            [{"name":"hb","to":"wh","everyMs":49}]
            [{"name":"hb","to":"wh","everyMs":86400001}]
            [{"name":"hb","to":"wh","everyMs":50,"startImmediately":1}]
            [{"name":"hb","to":"wh","everyMs":50,"unknown":true}]"#,
            |v| validate_schedule_spec(v, &procs),
        );

        let kv_map = validate_kv_spec(&jp(
            r#"[{"name":"sessions"},{"name":"cache","maxKeys":500,"maxValueBytes":1024,"maxTotalBytes":65536,"allowLabels":["pii"]}]"#,
        ))
        .unwrap();
        assert_eq!(kv_map["sessions"].max_keys, 10_000);
        assert_eq!(kv_map["sessions"].max_value_bytes, 65_536);
        assert_eq!(kv_map["sessions"].max_total_bytes, 16_777_216);
        assert_eq!(kv_map["cache"].allow_labels, vec!["pii"]);
        rejects(
            r#"{}
            [{"name":""}]
            [{"name":"a\u001fb"}]
            [{"name":"dup"},{"name":"dup"}]
            [{"name":"s","maxKeys":0}]
            [{"name":"s","maxKeys":1000001}]
            [{"name":"s","maxValueBytes":0}]
            [{"name":"s","maxValueBytes":1048577}]
            [{"name":"s","maxTotalBytes":0}]
            [{"name":"s","maxTotalBytes":1073741825}]
            [{"name":"s","extra":1}]"#,
            validate_kv_spec,
        );

        let cr_map = validate_crypto_spec(&jp(
            r#"[{"name":"jwt","alg":"hmac-sha256","env":"JWT_SECRET","prevEnv":"JWT_PREV","allowLabels":["tok"]}]"#,
        ))
        .unwrap();
        assert_eq!(cr_map["jwt"].prev_env.as_deref(), Some("JWT_PREV"));
        assert_eq!(cr_map["jwt"].allow_labels, vec!["tok"]);
        rejects(
            r#"{}
            [{"name":"","alg":"hmac-sha256","env":"S"}]
            [{"name":"k","alg":"sha256","env":"S"}]
            [{"name":"k","alg":"hmac-sha256","env":""}]
            [{"name":"k","alg":"hmac-sha256","env":"S","prevEnv":"S"}]
            [{"name":"k","alg":"hmac-sha256","env":"S","prevEnv":""}]
            [{"name":"k","alg":"hmac-sha256","env":"S"},{"name":"k","alg":"hmac-sha256","env":"S2"}]
            [{"name":"k","alg":"hmac-sha256","env":"S","extra":true}]"#,
            validate_crypto_spec,
        );
        assert_eq!(
            checked_grant_list(Some(&jp(r#"["sessions"]"#)), &kv_map, "process a kv").unwrap(),
            vec!["sessions"]
        );
        assert!(checked_grant_list(Some(&jp(r#"["missing"]"#)), &kv_map, "process a kv").is_err());
        assert!(
            checked_grant_list(Some(&jp(r#"["sessions","sessions"]"#)), &kv_map, "kv").is_err()
        );
    }
}
