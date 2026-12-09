//! Outbound `http` origin and inbound `listen` manifest parsers (`contract/boxes.md` §5, §6.5, §6.7, §7.2, §7.3).

use std::collections::HashSet;
use std::env;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::super::json::{
    Json, Kind, bool_opt, list, object, opt_whole_range, req_text, req_whole, text, texts, unique,
};
use super::super::listen::auth::parse_listen_auth;
use super::super::listen::cidr::CidrNet;
use super::super::listen::cors::parse_listen_cors;
use super::super::listen::http_resp::{
    HstsSpec, ListenParse, ListenRoute, ListenTarget, Listener, ListenerNetPolicy, RouteOverride,
};
use super::super::listen::rate_limit::{RateLimitKey, RateLimitSpec};
use super::super::net::http::{HttpOrigin, RetrySpec};
use super::super::net::http_cb::CircuitBreakerSpec;
use super::super::net::http_pool::KeepAliveSpec;
use super::super::net::http_util::{
    is_header_token, is_header_value, is_reserved_header, parse_origin_url, validate_allowed_origin,
};
use super::super::net::tls_load::{
    LoadedOutboundTls, LoadedTls, OutboundTlsSpec, TlsSpec, load_client_config, load_server_config,
};
use super::super::sandbox::path::guard_settled;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScheduleEntry {
    pub(crate) name: String,
    pub(crate) to: usize,
    pub(crate) every: Duration,
    pub(crate) start_immediately: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KvStoreSpec {
    pub(crate) key_env: Option<String>,
    pub(crate) key: Option<SecretKvKey>,
    pub(crate) max_read_bytes: u64,
    pub(crate) name: String,
    pub(crate) max_keys: u64,
    pub(crate) max_value_bytes: usize,
    pub(crate) max_total_bytes: u64,
    pub(crate) allow_labels: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SecretKvKey(pub(crate) [u8; 32]);

impl std::fmt::Debug for SecretKvKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKvKey([redacted])")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CryptoGrant {
    pub(crate) name: String,
    pub(crate) env_name: String,
    pub(crate) secret: String,
    pub(crate) prev_env_name: Option<String>,
    pub(crate) prev_secret: Option<String>,
    pub(crate) allow_labels: Vec<String>,
}

impl std::fmt::Debug for CryptoGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CryptoGrant(..)")
    }
}

pub(crate) fn label_tags(json: Option<&Json>, place: &str) -> Result<Vec<String>, String> {
    let Some(json) = json else {
        return Ok(Vec::new());
    };
    let mut tags = Vec::new();
    for tag in texts(json, place)? {
        if tag.is_empty() || !tag.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(format!("{place} must hold non-empty ASCII label tags"));
        }
        if tags.contains(&tag) {
            return Err(format!("{place} lists label {tag} twice"));
        }
        tags.push(tag);
    }
    Ok(tags)
}

fn find_process(procs: &[String], to: &str, ctx: &str) -> Result<usize, String> {
    procs
        .iter()
        .position(|p| p == to)
        .ok_or_else(|| format!("{ctx} names no process {to}"))
}

fn is_clean_path(path: &str) -> bool {
    path.starts_with('/')
        && !path
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'?' || b == b'#')
        && !path.chars().any(char::is_whitespace)
}

fn valid_entry_name(name: &str, scope: &str) -> Result<(), String> {
    if name.is_empty() || name.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(format!(
            "{scope} {name:?}: name must be non-empty and hold no control characters"
        ));
    }
    Ok(())
}

fn refuse_keys(
    found: &Json,
    keys: &[&str],
    name: &str,
    mode: &str,
    msg: &str,
) -> Result<(), String> {
    if keys.iter().any(|k| found.get(k).is_some()) {
        return Err(format!(
            "listen {name}: {msg} are refused in \"{mode}\" mode"
        ));
    }
    Ok(())
}

pub(super) const LISTEN_OPT_KEYS: [&str; 14] = [
    "mode",
    "to",
    "routes",
    "parse",
    "path",
    "allowedOrigins",
    "auth",
    "tls",
    "hsts",
    "allowCidrs",
    "trustedProxies",
    "cors",
    "rateLimit",
    "maxBodyBytes",
];

fn wr(
    obj: &Json,
    key: &str,
    scope: &str,
    pfx: &str,
    r: RangeInclusive<u64>,
) -> Result<Option<u64>, String> {
    let (lo, hi) = (*r.start(), *r.end());
    opt_whole_range(obj.get(key), r, || {
        format!("{scope}: {pfx}{key} must be a whole number from {lo} to {hi}")
    })
}

fn wr_d(
    obj: &Json,
    key: &str,
    scope: &str,
    pfx: &str,
    r: RangeInclusive<u64>,
    def: u64,
) -> Result<u64, String> {
    Ok(wr(obj, key, scope, pfx, r)?.unwrap_or(def))
}

fn capped_list<'a>(
    val: Option<&'a Json<'a>>,
    key: &str,
    max: usize,
) -> Result<&'a [Json<'a>], String> {
    let Some(val) = val else { return Ok(&[]) };
    let items = list(val, key)?;
    if items.len() > max {
        return Err(format!("{key} must hold at most {max} entries"));
    }
    Ok(items)
}

fn opt_tls_path(
    tls: &Json,
    key: &str,
    base: &Path,
    scope: &str,
    name: &str,
) -> Result<Option<PathBuf>, String> {
    let Some(v) = tls.get(key) else {
        return Ok(None);
    };
    let raw = text(v, &format!("{scope} {name} tls.{key}"))?;
    if raw.is_empty() {
        return Err(format!("{scope} {name}: tls.{key} must not be empty"));
    }
    Ok(Some(base.join(&raw)))
}

fn parse_http_tls(
    val: Option<&Json>,
    https: bool,
    base: &Path,
    name: &str,
) -> Result<Option<LoadedOutboundTls>, String> {
    let Some(val) = val else { return Ok(None) };
    if !https {
        return Err(format!(
            "http {name}: tls is only allowed on https:// origins"
        ));
    }
    let tls = object(
        val,
        &format!("http {name} tls"),
        &[],
        &["ca", "cert", "key"],
    )?;
    let ca = opt_tls_path(tls, "ca", base, "http", name)?;
    let identity = match (
        opt_tls_path(tls, "cert", base, "http", name)?,
        opt_tls_path(tls, "key", base, "http", name)?,
    ) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => {
            return Err(format!(
                "http {name}: tls.cert and tls.key must be specified together"
            ));
        }
    };
    if ca.is_none() && identity.is_none() {
        return Err(format!(
            "http {name}: tls must specify ca and/or cert and key"
        ));
    }
    let spec = OutboundTlsSpec { ca, identity };
    Ok(Some(LoadedOutboundTls {
        config: load_client_config(&spec, name)?,
        spec,
    }))
}

pub(crate) fn parse_http_keep_alive(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<KeepAliveSpec>, String> {
    let Some(val) = val else { return Ok(None) };
    let s = format!("http {name}");
    match &val.kind {
        Kind::Bool(false) => Ok(None),
        Kind::Bool(true) => Ok(Some(KeepAliveSpec {
            max_idle: 4,
            idle_timeout: Duration::from_secs(30),
        })),
        Kind::Object(_) => {
            let ka = object(
                val,
                &format!("{s} keepAlive"),
                &[],
                &["maxIdle", "idleTimeoutMs"],
            )?;
            let max_idle = wr_d(ka, "maxIdle", &s, "keepAlive.", 1..=32, 4)? as usize;
            let ms = wr_d(
                ka,
                "idleTimeoutMs",
                &s,
                "keepAlive.",
                1000..=300_000,
                30_000,
            )?;
            Ok(Some(KeepAliveSpec {
                max_idle,
                idle_timeout: Duration::from_millis(ms),
            }))
        }
        _ => Err(format!("{s}: keepAlive must be true, false, or an object")),
    }
}

pub(crate) fn parse_http_retry(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<RetrySpec>, String> {
    let Some(val) = val else { return Ok(None) };
    let s = format!("http {name}");
    let obj = object(
        val,
        &format!("{s} retry"),
        &["maxAttempts"],
        &["initialBackoffMs", "maxBackoffMs", "retryStatuses"],
    )?;
    let max_attempts = wr_d(obj, "maxAttempts", &s, "retry.", 2..=5, 0)? as u8;
    let initial_backoff_ms = wr_d(obj, "initialBackoffMs", &s, "retry.", 10..=5000, 50)?;
    let max_backoff_ms = wr_d(obj, "maxBackoffMs", &s, "retry.", 10..=30_000, 2000)?;
    if initial_backoff_ms > max_backoff_ms {
        return Err(format!(
            "{s}: retry.initialBackoffMs must be at most retry.maxBackoffMs"
        ));
    }
    let mut statuses = [0u16; 6];
    let statuses_len = match obj.get("retryStatuses") {
        None => {
            statuses[..4].copy_from_slice(&[429, 502, 503, 504]);
            4u8
        }
        Some(st_val) => {
            let items = list(st_val, &format!("{s} retry.retryStatuses"))?;
            if items.is_empty() {
                return Err(format!("{s}: retry.retryStatuses must not be empty"));
            }
            let mut len = 0usize;
            for item in items {
                let code = item
                    .whole()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|&c| matches!(c, 408 | 429 | 500 | 502 | 503 | 504))
                    .ok_or_else(|| format!("{s}: retry.retryStatuses must hold statuses in {{408, 429, 500, 502, 503, 504}}"))?;
                if statuses[..len].contains(&code) {
                    return Err(format!(
                        "{s}: retry.retryStatuses lists status {code} twice"
                    ));
                }
                statuses[len] = code;
                len += 1;
            }
            len as u8
        }
    };
    Ok(Some(RetrySpec {
        max_attempts,
        initial_backoff_ms,
        max_backoff_ms,
        statuses,
        statuses_len,
    }))
}

pub(crate) fn parse_http_circuit_breaker(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<CircuitBreakerSpec>, String> {
    let Some(val) = val else { return Ok(None) };
    let s = format!("http {name}");
    let cb = object(
        val,
        &format!("{s} circuitBreaker"),
        &["failureThreshold", "resetTimeoutMs"],
        &["halfOpenMaxCalls"],
    )?;
    let failure_threshold = wr_d(cb, "failureThreshold", &s, "circuitBreaker.", 1..=100, 0)? as u32;
    let reset_ms = wr_d(
        cb,
        "resetTimeoutMs",
        &s,
        "circuitBreaker.",
        100..=300_000,
        0,
    )?;
    let half_open_max_calls =
        wr_d(cb, "halfOpenMaxCalls", &s, "circuitBreaker.", 1..=10, 1)? as u32;
    Ok(Some(CircuitBreakerSpec {
        failure_threshold,
        reset_timeout: Duration::from_millis(reset_ms),
        half_open_max_calls,
    }))
}

pub(crate) fn parse_http_origins(
    json: Option<&Json>,
    base: &Path,
    guarded: &mut Vec<PathBuf>,
) -> Result<Vec<HttpOrigin>, String> {
    let Some(json) = json else {
        return Ok(Vec::new());
    };
    const OPT: [&str; 9] = [
        "headers",
        "allowPrivate",
        "timeoutMs",
        "maxResponseBytes",
        "keepAlive",
        "retry",
        "circuitBreaker",
        "tls",
        "allowLabels",
    ];
    let mut origins = Vec::new();
    for item in list(json, "http")? {
        let item = object(item, "an http entry", &["name", "origin"], &OPT)?;
        let name = req_text(item, "name", "an http entry's name")?;
        let s = format!("http {name}");
        let allow_private = bool_opt(item.get("allowPrivate"), "allowPrivate", false)?;
        let origin_raw = req_text(item, "origin", "origin")?;
        let (https, host, port, host_header) =
            parse_origin_url(&origin_raw, allow_private).map_err(|r| format!("{s}: {r}"))?;
        let timeout = wr(item, "timeoutMs", &s, "", 100..=300_000)?.map(Duration::from_millis);
        let keep_alive = parse_http_keep_alive(item.get("keepAlive"), &name)?;
        let retry = parse_http_retry(item.get("retry"), &name)?;
        let circuit_breaker = parse_http_circuit_breaker(item.get("circuitBreaker"), &name)?;
        let tls = parse_http_tls(item.get("tls"), https, base, &name)?;
        if let Some(ref l) = tls {
            let id = l
                .spec
                .identity
                .as_ref()
                .into_iter()
                .flat_map(|(c, k)| [c, k]);
            for p in l.spec.ca.iter().chain(id) {
                guard_settled(p, guarded);
            }
        }
        let (mut secret_headers, mut secret_envs) = (Vec::new(), Vec::new());
        if let Some(hobj) = item.get("headers") {
            if !matches!(hobj.kind, Kind::Object(_)) {
                return Err(format!("{s}: headers must be an object"));
            }
            let mut seen = HashSet::new();
            for (hname, spec) in hobj.entries() {
                if !is_header_token(hname) || is_reserved_header(hname) {
                    return Err(format!("{s}: invalid or reserved secret header {hname}"));
                }
                if !seen.insert(hname.to_ascii_lowercase()) {
                    return Err(format!("{s}: duplicate secret header {hname}"));
                }
                let spec = object(spec, "a secret header", &["env"], &["prefix"])?;
                let env_name = req_text(spec, "env", "a secret header's env")?;
                if env_name.is_empty() {
                    return Err(format!("{s}: secret header env must not be empty"));
                }
                let prefix = spec
                    .get("prefix")
                    .map_or(Ok(String::new()), |p| text(p, "a secret header's prefix"))?;
                if !is_header_value(&prefix) {
                    return Err(format!("{s}: invalid prefix for header {hname}"));
                }
                let secret = env::var(&env_name)
                    .ok()
                    .filter(|v| !v.is_empty() && is_header_value(v))
                    .ok_or_else(|| {
                        format!(
                            "{s}: secret environment variable {env_name} is unset, empty or invalid"
                        )
                    })?;
                secret_headers.push((hname.clone(), format!("{prefix}{secret}")));
                if !secret_envs.contains(&env_name) {
                    secret_envs.push(env_name);
                }
            }
        }
        let allow_labels = label_tags(item.get("allowLabels"), &format!("{s} allowLabels"))?;
        origins.push(HttpOrigin {
            name,
            https,
            host,
            port,
            host_header,
            allow_private,
            timeout,
            max_response_bytes: wr(item, "maxResponseBytes", &s, "", 1..=1_073_741_824)?
                .map(|n| n as usize),
            keep_alive,
            retry,
            circuit_breaker,
            tls,
            secret_headers,
            secret_envs,
            allow_labels,
        });
    }
    unique(origins.iter().map(|o| &o.name), "http entries")?;
    Ok(origins)
}

pub(crate) fn parse_listen_mode(val: Option<&Json>, name: &str) -> Result<ListenParse, String> {
    match val.map(Json::text) {
        None | Some(Some("text")) => Ok(ListenParse::Text),
        Some(Some("json")) => Ok(ListenParse::Json),
        Some(Some("base64")) => Ok(ListenParse::Base64),
        _ => Err(format!(
            "listen {name}: parse must be \"text\", \"json\" or \"base64\""
        )),
    }
}

pub(crate) fn parse_listen_rate_limit(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<RateLimitSpec>, String> {
    let Some(val) = val else { return Ok(None) };
    let s = format!("listen {name}");
    let rl = object(
        val,
        &format!("{s} rateLimit"),
        &["requestsPerSecond", "burst"],
        &["key", "maxKeys"],
    )?;
    let requests_per_second = req_whole(
        rl,
        "requestsPerSecond",
        &format!("{s} rateLimit.requestsPerSecond"),
    )?;
    let burst = req_whole(rl, "burst", &format!("{s} rateLimit.burst"))?;
    let is_ip = match rl.get("key").map(Json::text) {
        None | Some(Some("global")) => false,
        Some(Some("ip")) => true,
        _ => return Err(format!("{s}: rateLimit.key must be \"global\" or \"ip\"")),
    };
    let key = if is_ip {
        let max_keys = wr(rl, "maxKeys", &s, "rateLimit.", 16..=65_536)?.unwrap_or(4096) as usize;
        RateLimitKey::Ip { max_keys }
    } else if rl.get("maxKeys").is_some() {
        return Err(format!(
            "{s}: rateLimit.maxKeys requires rateLimit.key: \"ip\""
        ));
    } else {
        RateLimitKey::Global
    };
    Ok(Some(RateLimitSpec {
        requests_per_second,
        burst,
        key,
    }))
}

pub(crate) fn is_valid_route_prefix(prefix: &str) -> bool {
    is_clean_path(prefix) && (prefix == "/" || !prefix.ends_with('/'))
}

fn parse_route_override<T>(
    val: Option<&Json>,
    parse_fn: impl FnOnce(Option<&Json>, &str) -> Result<Option<T>, String>,
    name: &str,
) -> Result<RouteOverride<T>, String> {
    match val {
        None => Ok(RouteOverride::Inherit),
        Some(Json {
            kind: Kind::Null, ..
        }) => Ok(RouteOverride::Disabled),
        Some(v) => parse_fn(Some(v), name)?
            .map(RouteOverride::Override)
            .ok_or_else(|| format!("listen {name}: invalid route override")),
    }
}

pub(crate) fn parse_listen_routes(
    val: Option<&Json>,
    default_parse: ListenParse,
    procs: &[String],
    name: &str,
) -> Result<Vec<ListenRoute>, String> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    let items = list(val, &format!("listen {name} routes"))?;
    if items.is_empty() || items.len() > 64 {
        return Err(format!(
            "listen {name}: routes must hold 1 to 64 route entries"
        ));
    }
    let (mut seen, mut routes) = (
        HashSet::with_capacity(items.len()),
        Vec::with_capacity(items.len()),
    );
    for item in items {
        let item = object(
            item,
            &format!("listen {name} route"),
            &["prefix", "to"],
            &["parse", "auth", "rateLimit"],
        )?;
        let prefix = req_text(item, "prefix", &format!("listen {name} route.prefix"))?;
        if !is_valid_route_prefix(&prefix) {
            return Err(format!("listen {name}: invalid route prefix {prefix:?}"));
        }
        if !seen.insert(prefix.clone()) {
            return Err(format!("listen {name}: duplicate route prefix {prefix:?}"));
        }
        let to_name = req_text(item, "to", &format!("listen {name} route.to"))?;
        let to = find_process(procs, &to_name, &format!("listen {name} route {prefix:?}"))?;
        let parse = item
            .get("parse")
            .map_or(Ok(default_parse), |p| parse_listen_mode(Some(p), name))?;
        let auth = parse_route_override(item.get("auth"), parse_listen_auth, name)?;
        let rate_limit =
            parse_route_override(item.get("rateLimit"), parse_listen_rate_limit, name)?;
        routes.push(ListenRoute {
            prefix,
            to,
            parse,
            auth,
            rate_limit,
        });
    }
    routes.sort_by_key(|b| std::cmp::Reverse(b.prefix.len()));
    Ok(routes)
}

pub(crate) fn parse_listen_cidr_list(
    val: Option<&Json>,
    field: &str,
    name: &str,
) -> Result<Option<Vec<CidrNet>>, String> {
    let Some(val) = val else { return Ok(None) };
    let raw = texts(val, &format!("listen {name} {field}"))?;
    if raw.is_empty() || raw.len() > 64 {
        return Err(format!(
            "listen {name}: {field} must hold 1 to 64 CIDR entries"
        ));
    }
    raw.iter()
        .map(|r| CidrNet::parse(r).map_err(|e| format!("listen {name} {field}: {e}")))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

#[cfg(test)]
pub(crate) fn parse_listen_allow_cidrs(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<Vec<CidrNet>>, String> {
    parse_listen_cidr_list(val, "allowCidrs", name)
}

fn parse_listen_tls(
    val: Option<&Json>,
    base: &Path,
    name: &str,
) -> Result<Option<LoadedTls>, String> {
    let Some(val) = val else { return Ok(None) };
    let obj = object(
        val,
        &format!("listen {name} tls"),
        &["cert", "key"],
        &["clientCa"],
    )?;
    let spec = TlsSpec {
        cert: opt_tls_path(obj, "cert", base, "listen", name)?.unwrap(),
        key: opt_tls_path(obj, "key", base, "listen", name)?.unwrap(),
        client_ca: opt_tls_path(obj, "clientCa", base, "listen", name)?,
    };
    Ok(Some(LoadedTls {
        config: load_server_config(&spec, name)?,
        spec,
    }))
}

pub(crate) fn parse_listen_hsts(
    val: Option<&Json>,
    has_tls: bool,
    name: &str,
) -> Result<Option<HstsSpec>, String> {
    let Some(val) = val else { return Ok(None) };
    if !has_tls {
        return Err(format!("listen {name}: hsts requires tls"));
    }
    let s = format!("listen {name}");
    match &val.kind {
        Kind::Bool(false) => Ok(None),
        Kind::Bool(true) => Ok(Some(HstsSpec {
            max_age_seconds: 31_536_000,
            include_sub_domains: false,
        })),
        Kind::Object(_) => {
            let obj = object(
                val,
                &format!("{s} hsts"),
                &["maxAgeSeconds"],
                &["includeSubDomains"],
            )?;
            let max_age_seconds = wr(obj, "maxAgeSeconds", &s, "hsts.", 0..=63_072_000)?.unwrap();
            let include_sub_domains = bool_opt(
                obj.get("includeSubDomains"),
                &format!("{s}: hsts.includeSubDomains"),
                false,
            )?;
            Ok(Some(HstsSpec {
                max_age_seconds,
                include_sub_domains,
            }))
        }
        _ => Err(format!("{s}: hsts must be true, false, or an object")),
    }
}

pub(super) fn parse_listen_name_and_cidrs(
    found: &Json,
) -> Result<(String, ListenerNetPolicy), String> {
    let name = req_text(found, "name", "a listen entry's name")?;
    if name.is_empty() {
        return Err("a listen entry's name must not be empty".to_string());
    }
    let allow = parse_listen_cidr_list(found.get("allowCidrs"), "allowCidrs", &name)?;
    let proxies = parse_listen_cidr_list(found.get("trustedProxies"), "trustedProxies", &name)?;
    Ok((name, (allow, proxies)))
}

pub(crate) fn parse_listen_entries(
    listen_json: Option<&Json>,
    base: &Path,
    procs: &[String],
    max_line: usize,
    guarded: &mut Vec<PathBuf>,
) -> Result<Vec<Listener>, String> {
    let Some(listen_json) = listen_json else {
        return Ok(Vec::new());
    };
    const ADMIN_BAN: [&str; 8] = [
        "to",
        "routes",
        "parse",
        "path",
        "allowedOrigins",
        "cors",
        "rateLimit",
        "maxBodyBytes",
    ];
    let mut listen = Vec::new();
    for found in list(listen_json, "listen")? {
        let found = object(found, "a listen entry", &["name", "bind"], &LISTEN_OPT_KEYS)?;
        let (name, (allow_cidrs, trusted_proxies)) = parse_listen_name_and_cidrs(found)?;
        let bind_raw = req_text(found, "bind", "a listen entry's bind")?;
        let bind: SocketAddr = bind_raw
            .parse()
            .map_err(|_| format!("listen {name}: invalid bind address {bind_raw:?}"))?;
        let mode = match found.get("mode").map(Json::text) {
            None | Some(Some("http")) => "http",
            Some(Some("mcp")) => "mcp",
            Some(Some("admin")) => "admin",
            Some(Some("codemode")) => "codemode",
            _ => {
                return Err(format!(
                    "listen {name}: mode must be \"http\", \"mcp\", \"admin\" or \"codemode\""
                ));
            }
        };
        let target = match mode {
            "http" => {
                refuse_keys(
                    found,
                    &["path", "allowedOrigins"],
                    &name,
                    "http",
                    "path and allowedOrigins",
                )?;
                let default_parse = parse_listen_mode(found.get("parse"), &name)?;
                let fallback = found
                    .get("to")
                    .map(|v| {
                        let to_name = text(v, "a listen entry's to")?;
                        Ok::<_, String>((
                            find_process(procs, &to_name, &format!("listen {name}"))?,
                            default_parse,
                        ))
                    })
                    .transpose()?;
                let routes = parse_listen_routes(found.get("routes"), default_parse, procs, &name)?;
                if fallback.is_none() && routes.is_empty() {
                    return Err(format!("listen {name} has no to or routes"));
                }
                ListenTarget::Http { fallback, routes }
            }
            "mcp" => {
                refuse_keys(
                    found,
                    &["to", "routes", "parse", "cors"],
                    &name,
                    "mcp",
                    "to, routes, parse and cors",
                )?;
                let path = found.get("path").map_or(Ok("/mcp".to_string()), |v| {
                    text(v, &format!("listen {name} path"))
                })?;
                if !is_clean_path(&path) {
                    return Err(format!("listen {name}: invalid mcp path {path:?}"));
                }
                let mut allowed_origins = Vec::new();
                if let Some(ov) = found.get("allowedOrigins") {
                    let place = format!("listen {name} allowedOrigins");
                    for orig in texts(ov, &place)? {
                        validate_allowed_origin(&orig, &place)?;
                        allowed_origins.push(orig);
                    }
                }
                ListenTarget::Mcp {
                    path,
                    allowed_origins,
                }
            }
            "codemode" => {
                refuse_keys(
                    found,
                    &["to", "routes", "parse", "cors", "allowedOrigins"],
                    &name,
                    "codemode",
                    "to, routes, parse, cors and allowedOrigins",
                )?;
                let path = found.get("path").map_or(Ok("/eval".to_string()), |v| {
                    text(v, &format!("listen {name} path"))
                })?;
                if !is_clean_path(&path) {
                    return Err(format!("listen {name}: invalid codemode path {path:?}"));
                }
                ListenTarget::CodeMode { path }
            }
            _ => {
                refuse_keys(
                    found,
                    &ADMIN_BAN,
                    &name,
                    "admin",
                    "to, routes, parse, path, allowedOrigins, cors, rateLimit and maxBodyBytes",
                )?;
                ListenTarget::Admin
            }
        };
        let max_body_bytes = wr(
            found,
            "maxBodyBytes",
            &format!("listen {name}"),
            "",
            1..=(max_line as u64),
        )?
        .map(|n| n as usize);
        let auth = parse_listen_auth(found.get("auth"), &name)?;
        let cors = parse_listen_cors(found.get("cors"), &name)?;
        let rate_limit = parse_listen_rate_limit(found.get("rateLimit"), &name)?;
        let tls = parse_listen_tls(found.get("tls"), base, &name)?;
        let hsts = parse_listen_hsts(found.get("hsts"), tls.is_some(), &name)?;
        if let Some(ref l) = tls {
            for p in [&l.spec.cert, &l.spec.key]
                .into_iter()
                .chain(l.spec.client_ca.as_ref())
            {
                guard_settled(p, guarded);
            }
        }
        listen.push(Listener {
            name,
            bind,
            target,
            auth,
            tls,
            hsts,
            allow_cidrs,
            trusted_proxies,
            cors,
            rate_limit,
            max_body_bytes,
        });
    }
    unique(listen.iter().map(|l| &l.name), "listen entries")?;
    Ok(listen)
}

pub(crate) fn parse_schedule_entries(
    val: Option<&Json>,
    procs: &[String],
) -> Result<Vec<ScheduleEntry>, String> {
    let items = capped_list(val, "schedule", 64)?;
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let item = object(
            item,
            "a schedule entry",
            &["name", "to", "everyMs"],
            &["startImmediately"],
        )?;
        let name = req_text(item, "name", "name")?;
        valid_entry_name(&name, "schedule")?;
        let s = format!("schedule {name}");
        let to = find_process(procs, &req_text(item, "to", "to")?, &s)?;
        let every_ms = wr_d(item, "everyMs", &s, "", 50..=86_400_000, 0)?;
        let start_immediately = bool_opt(item.get("startImmediately"), "startImmediately", false)?;
        entries.push(ScheduleEntry {
            name,
            to,
            every: Duration::from_millis(every_ms),
            start_immediately,
        });
    }
    unique(entries.iter().map(|e| &e.name), "schedule entries")?;
    Ok(entries)
}

pub(crate) fn parse_kv_entries(val: Option<&Json>) -> Result<Vec<KvStoreSpec>, String> {
    let items = capped_list(val, "kv", 64)?;
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let item = object(
            item,
            "a kv entry",
            &["name"],
            &[
                "maxKeys",
                "maxValueBytes",
                "maxTotalBytes",
                "maxReadBytesPerTurn",
                "allowLabels",
                "encrypted",
                "keyEnv",
            ],
        )?;
        let name = req_text(item, "name", "a kv entry's name")?;
        valid_entry_name(&name, "kv")?;
        let s = format!("kv {name}");
        let max_keys = wr_d(item, "maxKeys", &s, "", 1..=1_000_000, 10_000)?;
        let max_value_bytes = wr_d(item, "maxValueBytes", &s, "", 1..=1_048_576, 65_536)? as usize;
        let max_total_bytes = wr_d(item, "maxTotalBytes", &s, "", 1..=1_073_741_824, 16_777_216)?;
        let allow_labels = label_tags(item.get("allowLabels"), &format!("{s} allowLabels"))?;
        let encrypted = bool_opt(item.get("encrypted"), "encrypted", false)?;
        let key_env = item.get("keyEnv").map(|v| text(v, "keyEnv")).transpose()?;
        if encrypted != key_env.is_some() {
            return Err(format!("{s}: encrypted stores require keyEnv"));
        }
        let key = key_env
            .as_ref()
            .map(|env_name| {
                env::var(env_name)
                    .ok()
                    .and_then(|val| tts_kernel::crypto::decode_base64_32(&val))
                    .map(SecretKvKey)
                    .ok_or_else(|| format!("{s}: keyEnv must contain 32 bytes in strict base64"))
            })
            .transpose()?;
        let max_read_bytes = wr_d(
            item,
            "maxReadBytesPerTurn",
            &s,
            "",
            1..=1_073_741_824,
            max_total_bytes,
        )?;
        entries.push(KvStoreSpec {
            name,
            max_read_bytes,
            key_env,
            key,
            max_keys,
            max_value_bytes,
            max_total_bytes,
            allow_labels,
        });
    }
    unique(entries.iter().map(|e| &e.name), "kv entries")?;
    Ok(entries)
}

fn read_crypto_env(env_name: &str, grant_name: &str, field: &str) -> Result<String, String> {
    if env_name.is_empty() {
        return Err(format!("crypto {grant_name}: {field} must not be empty"));
    }
    env::var(env_name)
        .ok()
        .filter(|v| !v.is_empty() && !v.bytes().any(|b| b <= 0x1f || b == 0x7f))
        .ok_or_else(|| {
            format!(
                "crypto {grant_name}: secret environment variable {env_name} is unset, empty or holds control characters"
            )
        })
}

pub(crate) fn parse_crypto_entries(val: Option<&Json>) -> Result<Vec<CryptoGrant>, String> {
    let items = capped_list(val, "crypto", 64)?;
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let item = object(
            item,
            "a crypto entry",
            &["name", "alg", "env"],
            &["prevEnv", "allowLabels"],
        )?;
        let name = req_text(item, "name", "a crypto entry's name")?;
        valid_entry_name(&name, "crypto")?;
        if req_text(item, "alg", &format!("crypto {name} alg"))? != "hmac-sha256" {
            return Err(format!("crypto {name}: alg must be \"hmac-sha256\""));
        }
        let env_name = req_text(item, "env", &format!("crypto {name} env"))?;
        let secret = read_crypto_env(&env_name, &name, "env")?;
        let (prev_env_name, prev_secret) = match item.get("prevEnv") {
            None => (None, None),
            Some(v) => {
                let prev = text(v, &format!("crypto {name} prevEnv"))?;
                if prev == env_name {
                    return Err(format!(
                        "crypto {name}: prevEnv {prev} must differ from env"
                    ));
                }
                let prev_val = read_crypto_env(&prev, &name, "prevEnv")?;
                (Some(prev), Some(prev_val))
            }
        };
        let allow_labels = label_tags(
            item.get("allowLabels"),
            &format!("crypto {name} allowLabels"),
        )?;
        entries.push(CryptoGrant {
            name,
            env_name,
            secret,
            prev_env_name,
            prev_secret,
            allow_labels,
        });
    }
    unique(entries.iter().map(|e| &e.name), "crypto entries")?;
    Ok(entries)
}
