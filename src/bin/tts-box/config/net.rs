//! Outbound `http` origin and inbound `listen` manifest parsers (`contract/boxes.md` §5, §6.5, §6.7, §7.2, §7.3).

use std::collections::HashSet;
use std::env;
use std::net::SocketAddr;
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
    pub(crate) name: String,
    pub(crate) max_keys: u64,
    pub(crate) max_value_bytes: usize,
    pub(crate) max_total_bytes: u64,
    #[allow(dead_code)]
    pub(crate) allow_labels: Vec<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CryptoGrant {
    pub(crate) name: String,
    pub(crate) env_name: String,
    pub(crate) secret: String,
    pub(crate) prev_env_name: Option<String>,
    pub(crate) prev_secret: Option<String>,
    #[allow(dead_code)]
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

fn find_process(process_names: &[String], to_name: &str, ctx: &str) -> Result<usize, String> {
    process_names
        .iter()
        .position(|p| p == to_name)
        .ok_or_else(|| format!("{ctx} names no process {to_name}"))
}

fn is_clean_path(path: &str) -> bool {
    path.starts_with('/')
        && !path
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'?' || b == b'#')
        && !path.chars().any(char::is_whitespace)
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListenMode {
    Http,
    Mcp,
    Admin,
}

fn whole_range(
    obj: &Json,
    key: &str,
    scope: &str,
    label: &str,
    range: std::ops::RangeInclusive<u64>,
) -> Result<Option<u64>, String> {
    let (lo, hi) = (*range.start(), *range.end());
    opt_whole_range(obj.get(key), range, || {
        format!("{scope}: {label} must be a whole number from {lo} to {hi}")
    })
}

fn opt_tls_path(
    tls_obj: &Json,
    key: &str,
    base: &Path,
    scope: &str,
    name: &str,
) -> Result<Option<PathBuf>, String> {
    let Some(v) = tls_obj.get(key) else {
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
    let scope = format!("http {name}");
    match &val.kind {
        Kind::Bool(false) => Ok(None),
        Kind::Bool(true) => Ok(Some(KeepAliveSpec {
            max_idle: 4,
            idle_timeout: Duration::from_secs(30),
        })),
        Kind::Object(_) => {
            let ka = object(
                val,
                &format!("{scope} keepAlive"),
                &[],
                &["maxIdle", "idleTimeoutMs"],
            )?;
            let max_idle = whole_range(ka, "maxIdle", &scope, "keepAlive.maxIdle", 1..=32)?
                .unwrap_or(4) as usize;
            let idle_ms = whole_range(
                ka,
                "idleTimeoutMs",
                &scope,
                "keepAlive.idleTimeoutMs",
                1000..=300_000,
            )?
            .unwrap_or(30_000);
            Ok(Some(KeepAliveSpec {
                max_idle,
                idle_timeout: Duration::from_millis(idle_ms),
            }))
        }
        _ => Err(format!(
            "{scope}: keepAlive must be true, false, or an object"
        )),
    }
}

pub(crate) fn parse_http_retry(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<RetrySpec>, String> {
    let Some(val) = val else { return Ok(None) };
    let scope = format!("http {name}");
    let obj = object(
        val,
        &format!("{scope} retry"),
        &["maxAttempts"],
        &["initialBackoffMs", "maxBackoffMs", "retryStatuses"],
    )?;
    let max_attempts =
        whole_range(obj, "maxAttempts", &scope, "retry.maxAttempts", 2..=5)?.unwrap() as u8;
    let initial_backoff_ms = whole_range(
        obj,
        "initialBackoffMs",
        &scope,
        "retry.initialBackoffMs",
        10..=5000,
    )?
    .unwrap_or(50);
    let max_backoff_ms = whole_range(
        obj,
        "maxBackoffMs",
        &scope,
        "retry.maxBackoffMs",
        10..=30_000,
    )?
    .unwrap_or(2000);
    if initial_backoff_ms > max_backoff_ms {
        return Err(format!(
            "{scope}: retry.initialBackoffMs must be at most retry.maxBackoffMs"
        ));
    }
    let mut statuses = [0u16; 6];
    let statuses_len = match obj.get("retryStatuses") {
        None => {
            statuses[..4].copy_from_slice(&[429, 502, 503, 504]);
            4u8
        }
        Some(st_val) => {
            let items = list(st_val, &format!("{scope} retry.retryStatuses"))?;
            if items.is_empty() {
                return Err(format!("{scope}: retry.retryStatuses must not be empty"));
            }
            let mut len = 0usize;
            for item in items {
                let code = item
                    .whole()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|&c| matches!(c, 408 | 429 | 500 | 502 | 503 | 504))
                    .ok_or_else(|| format!("{scope}: retry.retryStatuses must hold statuses in {{408, 429, 500, 502, 503, 504}}"))?;
                if statuses[..len].contains(&code) {
                    return Err(format!(
                        "{scope}: retry.retryStatuses lists status {code} twice"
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
    let scope = format!("http {name}");
    let cb = object(
        val,
        &format!("{scope} circuitBreaker"),
        &["failureThreshold", "resetTimeoutMs"],
        &["halfOpenMaxCalls"],
    )?;
    let failure_threshold = whole_range(
        cb,
        "failureThreshold",
        &scope,
        "circuitBreaker.failureThreshold",
        1..=100,
    )?
    .unwrap() as u32;
    let reset_ms = whole_range(
        cb,
        "resetTimeoutMs",
        &scope,
        "circuitBreaker.resetTimeoutMs",
        100..=300_000,
    )?
    .unwrap();
    let half_open_max_calls = whole_range(
        cb,
        "halfOpenMaxCalls",
        &scope,
        "circuitBreaker.halfOpenMaxCalls",
        1..=10,
    )?
    .unwrap_or(1) as u32;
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
    let mut origins = Vec::new();
    for item in list(json, "http")? {
        let item = object(
            item,
            "an http entry",
            &["name", "origin"],
            &[
                "headers",
                "allowPrivate",
                "timeoutMs",
                "keepAlive",
                "retry",
                "circuitBreaker",
                "tls",
                "allowLabels",
            ],
        )?;
        let name = req_text(item, "name", "an http entry's name")?;
        let allow_private = bool_opt(item.get("allowPrivate"), "allowPrivate", false)?;
        let origin_raw = req_text(item, "origin", "origin")?;
        let (https, host, port, host_header) = parse_origin_url(&origin_raw, allow_private)
            .map_err(|reason| format!("http {name}: {reason}"))?;

        let timeout = opt_whole_range(item.get("timeoutMs"), 100..=300_000, || {
            format!("http {name}: timeoutMs must be a whole number from 100 to 300000")
        })?
        .map(Duration::from_millis);

        let keep_alive = parse_http_keep_alive(item.get("keepAlive"), &name)?;
        let retry = parse_http_retry(item.get("retry"), &name)?;
        let circuit_breaker = parse_http_circuit_breaker(item.get("circuitBreaker"), &name)?;
        let tls = parse_http_tls(item.get("tls"), https, base, &name)?;
        if let Some(ref loaded) = tls {
            for p in loaded.spec.ca.iter().chain(
                loaded
                    .spec
                    .identity
                    .as_ref()
                    .into_iter()
                    .flat_map(|(c, k)| [c, k]),
            ) {
                guard_settled(p, guarded);
            }
        }

        let mut secret_headers = Vec::new();
        let mut secret_envs = Vec::new();
        if let Some(headers_obj) = item.get("headers") {
            if !matches!(headers_obj.kind, Kind::Object(_)) {
                return Err(format!("http {name}: headers must be an object"));
            }
            let mut seen_lower = HashSet::new();
            for (hname, spec) in headers_obj.entries() {
                if !is_header_token(hname) || is_reserved_header(hname) {
                    return Err(format!(
                        "http {name}: invalid or reserved secret header {hname}"
                    ));
                }
                if !seen_lower.insert(hname.to_ascii_lowercase()) {
                    return Err(format!("http {name}: duplicate secret header {hname}"));
                }
                let spec = object(spec, "a secret header", &["env"], &["prefix"])?;
                let env_name = req_text(spec, "env", "a secret header's env")?;
                if env_name.is_empty() {
                    return Err(format!("http {name}: secret header env must not be empty"));
                }
                let prefix = spec
                    .get("prefix")
                    .map_or(Ok(String::new()), |p| text(p, "a secret header's prefix"))?;
                if !is_header_value(&prefix) {
                    return Err(format!("http {name}: invalid prefix for header {hname}"));
                }
                let secret = env::var(&env_name)
                    .ok()
                    .filter(|v| !v.is_empty() && is_header_value(v))
                    .ok_or_else(|| format!("http {name}: secret environment variable {env_name} is unset, empty or invalid"))?;
                secret_headers.push((hname.clone(), format!("{prefix}{secret}")));
                if !secret_envs.contains(&env_name) {
                    secret_envs.push(env_name);
                }
            }
        }
        let allow_labels =
            label_tags(item.get("allowLabels"), &format!("http {name} allowLabels"))?;
        origins.push(HttpOrigin {
            name,
            https,
            host,
            port,
            host_header,
            allow_private,
            timeout,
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
    let scope = format!("listen {name}");
    let rl = object(
        val,
        &format!("{scope} rateLimit"),
        &["requestsPerSecond", "burst"],
        &["key", "maxKeys"],
    )?;
    let requests_per_second = req_whole(
        rl,
        "requestsPerSecond",
        &format!("{scope} rateLimit.requestsPerSecond"),
    )?;
    let burst = req_whole(rl, "burst", &format!("{scope} rateLimit.burst"))?;
    let is_ip = match rl.get("key").map(Json::text) {
        None | Some(Some("global")) => false,
        Some(Some("ip")) => true,
        _ => {
            return Err(format!(
                "{scope}: rateLimit.key must be \"global\" or \"ip\""
            ));
        }
    };
    let key = if is_ip {
        let max_keys = whole_range(rl, "maxKeys", &scope, "rateLimit.maxKeys", 16..=65_536)?
            .unwrap_or(4096) as usize;
        RateLimitKey::Ip { max_keys }
    } else if rl.get("maxKeys").is_some() {
        return Err(format!(
            "{scope}: rateLimit.maxKeys requires rateLimit.key: \"ip\""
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
    process_names: &[String],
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
    let mut seen = HashSet::with_capacity(items.len());
    let mut routes = Vec::with_capacity(items.len());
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
        let to = find_process(
            process_names,
            &to_name,
            &format!("listen {name} route {prefix:?}"),
        )?;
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
        .map(|r| CidrNet::parse(r).map_err(|reason| format!("listen {name} {field}: {reason}")))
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
    let scope = format!("listen {name}");
    match &val.kind {
        Kind::Bool(false) => Ok(None),
        Kind::Bool(true) => Ok(Some(HstsSpec {
            max_age_seconds: 31_536_000,
            include_sub_domains: false,
        })),
        Kind::Object(_) => {
            let obj = object(
                val,
                &format!("{scope} hsts"),
                &["maxAgeSeconds"],
                &["includeSubDomains"],
            )?;
            let max_age_seconds = whole_range(
                obj,
                "maxAgeSeconds",
                &scope,
                "hsts.maxAgeSeconds",
                0..=63_072_000,
            )?
            .unwrap();
            let include_sub_domains = bool_opt(
                obj.get("includeSubDomains"),
                &format!("{scope}: hsts.includeSubDomains"),
                false,
            )?;
            Ok(Some(HstsSpec {
                max_age_seconds,
                include_sub_domains,
            }))
        }
        _ => Err(format!("{scope}: hsts must be true, false, or an object")),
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
    process_names: &[String],
    max_line: usize,
    guarded: &mut Vec<PathBuf>,
) -> Result<Vec<Listener>, String> {
    let mut listen = Vec::new();
    let Some(listen_json) = listen_json else {
        return Ok(listen);
    };
    for found in list(listen_json, "listen")? {
        let found = object(found, "a listen entry", &["name", "bind"], &LISTEN_OPT_KEYS)?;
        let (name, (allow_cidrs, trusted_proxies)) = parse_listen_name_and_cidrs(found)?;
        let bind_raw = req_text(found, "bind", "a listen entry's bind")?;
        let bind: SocketAddr = bind_raw
            .parse()
            .map_err(|_| format!("listen {name}: invalid bind address {bind_raw:?}"))?;
        let mode = match found.get("mode") {
            None => ListenMode::Http,
            Some(v) => match v.text() {
                Some("http") => ListenMode::Http,
                Some("mcp") => ListenMode::Mcp,
                Some("admin") => ListenMode::Admin,
                _ => {
                    return Err(format!(
                        "listen {name}: mode must be \"http\", \"mcp\" or \"admin\""
                    ));
                }
            },
        };
        let target = match mode {
            ListenMode::Http => {
                refuse_keys(
                    found,
                    &["path", "allowedOrigins"],
                    &name,
                    "http",
                    "path and allowedOrigins",
                )?;
                let default_parse = parse_listen_mode(found.get("parse"), &name)?;
                let fallback = match found.get("to") {
                    None => None,
                    Some(to_val) => {
                        let to_name = text(to_val, "a listen entry's to")?;
                        let to = find_process(process_names, &to_name, &format!("listen {name}"))?;
                        Some((to, default_parse))
                    }
                };
                let routes =
                    parse_listen_routes(found.get("routes"), default_parse, process_names, &name)?;
                if fallback.is_none() && routes.is_empty() {
                    return Err(format!("listen {name} has no to or routes"));
                }
                ListenTarget::Http { fallback, routes }
            }
            ListenMode::Mcp => {
                refuse_keys(
                    found,
                    &["to", "routes", "parse", "cors"],
                    &name,
                    "mcp",
                    "to, routes, parse and cors",
                )?;
                let path = match found.get("path") {
                    None => "/mcp".to_string(),
                    Some(v) => text(v, &format!("listen {name} path"))?,
                };
                if !is_clean_path(&path) {
                    return Err(format!("listen {name}: invalid mcp path {path:?}"));
                }
                let mut allowed_origins = Vec::new();
                if let Some(origins_val) = found.get("allowedOrigins") {
                    let place = format!("listen {name} allowedOrigins");
                    for orig in texts(origins_val, &place)? {
                        validate_allowed_origin(&orig, &place)?;
                        allowed_origins.push(orig);
                    }
                }
                ListenTarget::Mcp {
                    path,
                    allowed_origins,
                }
            }
            ListenMode::Admin => {
                refuse_keys(
                    found,
                    &[
                        "to",
                        "routes",
                        "parse",
                        "path",
                        "allowedOrigins",
                        "cors",
                        "rateLimit",
                        "maxBodyBytes",
                    ],
                    &name,
                    "admin",
                    "to, routes, parse, path, allowedOrigins, cors, rateLimit and maxBodyBytes",
                )?;
                ListenTarget::Admin
            }
        };
        let max_body_bytes =
            opt_whole_range(found.get("maxBodyBytes"), 1..=(max_line as u64), || {
                format!("listen {name}: maxBodyBytes must be a whole number from 1 to {max_line}")
            })?
            .map(|n| n as usize);
        let auth = parse_listen_auth(found.get("auth"), &name)?;
        let cors = parse_listen_cors(found.get("cors"), &name)?;
        let rate_limit = parse_listen_rate_limit(found.get("rateLimit"), &name)?;
        let tls = parse_listen_tls(found.get("tls"), base, &name)?;
        let hsts = parse_listen_hsts(found.get("hsts"), tls.is_some(), &name)?;
        if let Some(ref loaded) = tls {
            for p in [&loaded.spec.cert, &loaded.spec.key]
                .into_iter()
                .chain(loaded.spec.client_ca.as_ref())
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
    process_names: &[String],
) -> Result<Vec<ScheduleEntry>, String> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    let items = list(val, "schedule")?;
    if items.len() > 64 {
        return Err("schedule must hold at most 64 entries".to_string());
    }
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let item = object(
            item,
            "a schedule entry",
            &["name", "to", "everyMs"],
            &["startImmediately"],
        )?;
        let name = req_text(item, "name", "name")?;
        if name.is_empty() || name.bytes().any(|b| b <= 0x1f || b == 0x7f) {
            return Err(format!(
                "schedule {name:?}: name must be non-empty and hold no control characters"
            ));
        }
        let to_name = req_text(item, "to", "to")?;
        let to = find_process(process_names, &to_name, &format!("schedule {name}"))?;
        let every_ms = opt_whole_range(item.get("everyMs"), 50..=86_400_000, || {
            format!("schedule {name}: everyMs must be a whole number from 50 to 86400000")
        })?
        .expect("everyMs required key checked");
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

fn valid_entry_name(name: &str, scope: &str) -> Result<(), String> {
    if name.is_empty() || name.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return Err(format!(
            "{scope} {name:?}: name must be non-empty and hold no control characters"
        ));
    }
    Ok(())
}

pub(crate) fn parse_kv_entries(val: Option<&Json>) -> Result<Vec<KvStoreSpec>, String> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    let items = list(val, "kv")?;
    if items.len() > 64 {
        return Err("kv must hold at most 64 entries".to_string());
    }
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let item = object(
            item,
            "a kv entry",
            &["name"],
            &["maxKeys", "maxValueBytes", "maxTotalBytes", "allowLabels"],
        )?;
        let name = req_text(item, "name", "a kv entry's name")?;
        valid_entry_name(&name, "kv")?;
        let scope = format!("kv {name}");
        let max_keys =
            whole_range(item, "maxKeys", &scope, "maxKeys", 1..=1_000_000)?.unwrap_or(10_000);
        let max_value_bytes = whole_range(
            item,
            "maxValueBytes",
            &scope,
            "maxValueBytes",
            1..=1_048_576,
        )?
        .unwrap_or(65_536) as usize;
        let max_total_bytes = whole_range(
            item,
            "maxTotalBytes",
            &scope,
            "maxTotalBytes",
            1..=1_073_741_824,
        )?
        .unwrap_or(16_777_216);
        let allow_labels = label_tags(item.get("allowLabels"), &format!("{scope} allowLabels"))?;
        entries.push(KvStoreSpec {
            name,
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
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    let items = list(val, "crypto")?;
    if items.len() > 64 {
        return Err("crypto must hold at most 64 entries".to_string());
    }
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
        let alg = req_text(item, "alg", &format!("crypto {name} alg"))?;
        if alg != "hmac-sha256" {
            return Err(format!("crypto {name}: alg must be \"hmac-sha256\""));
        }
        let env_name = req_text(item, "env", &format!("crypto {name} env"))?;
        let secret = read_crypto_env(&env_name, &name, "env")?;
        let (prev_env_name, prev_secret) = match item.get("prevEnv") {
            None => (None, None),
            Some(v) => {
                let prev = text(v, &format!("crypto {name} prevEnv"))?;
                if prev.is_empty() {
                    return Err(format!("crypto {name}: prevEnv must not be empty"));
                }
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
