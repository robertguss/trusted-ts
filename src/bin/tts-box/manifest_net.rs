//! Outbound `http` origin and inbound `listen` manifest parsers (`contract/boxes.md` §5, §6.5, §6.7, §7.2, §7.3).

use std::collections::HashSet;
use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::http::{
    HttpOrigin, RetrySpec, is_header_token, is_header_value, is_reserved_header, parse_origin_url,
};
use super::http_cb::CircuitBreakerSpec;
use super::http_pool::KeepAliveSpec;
use super::json::{Json, Kind};
use super::listen::HstsSpec;
use super::listen::auth::parse_listen_auth;
use super::listen::cidr::CidrNet;
use super::listen::cors::parse_listen_cors;
use super::listen::rate_limit::{RateLimitKey, RateLimitSpec};
use super::listen::tls::{
    LoadedOutboundTls, LoadedTls, OutboundTlsSpec, TlsSpec, load_client_config, load_server_config,
};
use super::manifest::{
    ListenParse, ListenRoute, ListenTarget, Listener, ListenerNetPolicy, Process, RouteOverride,
    ScheduleEntry, bool_opt, guard_settled, label_tags, list, object, opt_whole_range, text, texts,
    unique, whole,
};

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
    let Some(val) = val else {
        return Ok(None);
    };
    if !https {
        return Err(format!(
            "http {name}: tls is only allowed on https:// origins"
        ));
    }
    let tls_obj = object(
        val,
        &format!("http {name} tls"),
        &[],
        &["ca", "cert", "key"],
    )?;
    let ca = opt_tls_path(tls_obj, "ca", base, "http", name)?;
    let cert = opt_tls_path(tls_obj, "cert", base, "http", name)?;
    let key = opt_tls_path(tls_obj, "key", base, "http", name)?;
    let identity = match (cert, key) {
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
    let config = load_client_config(&spec, name)?;
    Ok(Some(LoadedOutboundTls { spec, config }))
}

pub(crate) fn parse_http_keep_alive(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<KeepAliveSpec>, String> {
    let Some(val) = val else {
        return Ok(None);
    };
    match &val.kind {
        Kind::Bool(false) => Ok(None),
        Kind::Bool(true) => Ok(Some(KeepAliveSpec {
            max_idle: 4,
            idle_timeout: Duration::from_secs(30),
        })),
        Kind::Object(_) => {
            let ka_obj = object(
                val,
                &format!("http {name} keepAlive"),
                &[],
                &["maxIdle", "idleTimeoutMs"],
            )?;
            let max_idle = opt_whole_range(ka_obj.get("maxIdle"), 1..=32, || {
                format!("http {name}: keepAlive.maxIdle must be a whole number from 1 to 32")
            })?
            .unwrap_or(4) as usize;
            let idle_ms = opt_whole_range(ka_obj.get("idleTimeoutMs"), 1000..=300_000, || {
                format!(
                    "http {name}: keepAlive.idleTimeoutMs must be a whole number from 1000 to 300000"
                )
            })?
            .unwrap_or(30_000);
            Ok(Some(KeepAliveSpec {
                max_idle,
                idle_timeout: Duration::from_millis(idle_ms),
            }))
        }
        _ => Err(format!(
            "http {name}: keepAlive must be true, false, or an object"
        )),
    }
}

pub(crate) fn parse_http_retry(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<RetrySpec>, String> {
    let Some(val) = val else {
        return Ok(None);
    };
    let retry_obj = object(
        val,
        &format!("http {name} retry"),
        &["maxAttempts"],
        &["initialBackoffMs", "maxBackoffMs", "retryStatuses"],
    )?;
    let max_attempts = opt_whole_range(retry_obj.get("maxAttempts"), 2..=5, || {
        format!("http {name}: retry.maxAttempts must be from 2 to 5")
    })?
    .unwrap() as u8;
    let initial_backoff_ms = opt_whole_range(retry_obj.get("initialBackoffMs"), 10..=5000, || {
        format!("http {name}: retry.initialBackoffMs must be from 10 to 5000")
    })?
    .unwrap_or(50);
    let max_backoff_ms = opt_whole_range(retry_obj.get("maxBackoffMs"), 10..=30_000, || {
        format!("http {name}: retry.maxBackoffMs must be from 10 to 30000")
    })?
    .unwrap_or(2000);
    if initial_backoff_ms > max_backoff_ms {
        return Err(format!(
            "http {name}: retry.initialBackoffMs must be at most retry.maxBackoffMs"
        ));
    }
    let mut statuses = [0u16; 6];
    let statuses_len = match retry_obj.get("retryStatuses") {
        None => {
            statuses[..4].copy_from_slice(&[429, 502, 503, 504]);
            4u8
        }
        Some(st_val) => {
            let items = list(st_val, &format!("http {name} retry.retryStatuses"))?;
            if items.is_empty() {
                return Err(format!(
                    "http {name}: retry.retryStatuses must not be empty"
                ));
            }
            let mut len = 0usize;
            for item in items {
                let code = item
                    .whole()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|&c| matches!(c, 408 | 429 | 500 | 502 | 503 | 504))
                    .ok_or_else(|| {
                        format!(
                            "http {name}: retry.retryStatuses must hold statuses in {{408, 429, 500, 502, 503, 504}}"
                        )
                    })?;
                if statuses[..len].contains(&code) {
                    return Err(format!(
                        "http {name}: retry.retryStatuses lists status {code} twice"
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
    let Some(val) = val else {
        return Ok(None);
    };
    let cb_obj = object(
        val,
        &format!("http {name} circuitBreaker"),
        &["failureThreshold", "resetTimeoutMs"],
        &["halfOpenMaxCalls"],
    )?;
    let failure_threshold = opt_whole_range(cb_obj.get("failureThreshold"), 1..=100, || {
        format!("http {name}: circuitBreaker.failureThreshold must be from 1 to 100")
    })?
    .unwrap() as u32;
    let reset_ms = opt_whole_range(cb_obj.get("resetTimeoutMs"), 100..=300_000, || {
        format!("http {name}: circuitBreaker.resetTimeoutMs must be from 100 to 300000")
    })?
    .unwrap();
    let half_open_max_calls = opt_whole_range(cb_obj.get("halfOpenMaxCalls"), 1..=10, || {
        format!("http {name}: circuitBreaker.halfOpenMaxCalls must be from 1 to 10")
    })?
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
        let name = text(
            item.get("name").ok_or("missing name")?,
            "an http entry's name",
        )?;
        let allow_private = bool_opt(item.get("allowPrivate"), "allowPrivate", false)?;
        let origin_raw = text(item.get("origin").ok_or("missing origin")?, "origin")?;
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
            for (header_name, spec) in headers_obj.entries() {
                if !is_header_token(header_name) || is_reserved_header(header_name) {
                    return Err(format!(
                        "http {name}: invalid or reserved secret header {header_name}"
                    ));
                }
                if !seen_lower.insert(header_name.to_ascii_lowercase()) {
                    return Err(format!(
                        "http {name}: duplicate secret header {header_name}"
                    ));
                }
                let spec = object(spec, "a secret header", &["env"], &["prefix"])?;
                let env_name = text(
                    spec.get("env").ok_or("missing env")?,
                    "a secret header's env",
                )?;
                if env_name.is_empty() {
                    return Err(format!("http {name}: secret header env must not be empty"));
                }
                let prefix = match spec.get("prefix") {
                    Some(p) => text(p, "a secret header's prefix")?,
                    None => String::new(),
                };
                if !is_header_value(&prefix) {
                    return Err(format!(
                        "http {name}: invalid prefix for header {header_name}"
                    ));
                }
                let secret = env::var(&env_name)
                    .ok()
                    .filter(|val| !val.is_empty() && is_header_value(val))
                    .ok_or_else(|| {
                        format!(
                            "http {name}: secret environment variable {env_name} is unset, empty or invalid"
                        )
                    })?;
                secret_headers.push((header_name.clone(), format!("{prefix}{secret}")));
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
    match val {
        None => Ok(ListenParse::Text),
        Some(v) => match v.text() {
            Some("text") => Ok(ListenParse::Text),
            Some("json") => Ok(ListenParse::Json),
            _ => Err(format!("listen {name}: parse must be \"text\" or \"json\"")),
        },
    }
}

pub(crate) fn parse_listen_rate_limit(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<RateLimitSpec>, String> {
    let Some(val) = val else {
        return Ok(None);
    };
    let rl_obj = object(
        val,
        &format!("listen {name} rateLimit"),
        &["requestsPerSecond", "burst"],
        &["key", "maxKeys"],
    )?;
    let requests_per_second = whole(
        rl_obj
            .get("requestsPerSecond")
            .ok_or("missing rateLimit.requestsPerSecond")?,
        &format!("listen {name} rateLimit.requestsPerSecond"),
    )?;
    let burst = whole(
        rl_obj.get("burst").ok_or("missing rateLimit.burst")?,
        &format!("listen {name} rateLimit.burst"),
    )?;
    let is_ip = match rl_obj.get("key") {
        None => false,
        Some(v) => match v.text() {
            Some("global") => false,
            Some("ip") => true,
            _ => {
                return Err(format!(
                    "listen {name}: rateLimit.key must be \"global\" or \"ip\""
                ));
            }
        },
    };
    let key = if is_ip {
        let max_keys = opt_whole_range(rl_obj.get("maxKeys"), 16..=65_536, || {
            format!("listen {name}: rateLimit.maxKeys must be a whole number from 16 to 65536")
        })?
        .unwrap_or(4096) as usize;
        RateLimitKey::Ip { max_keys }
    } else {
        if rl_obj.get("maxKeys").is_some() {
            return Err(format!(
                "listen {name}: rateLimit.maxKeys requires rateLimit.key: \"ip\""
            ));
        }
        RateLimitKey::Global
    };
    Ok(Some(RateLimitSpec {
        requests_per_second,
        burst,
        key,
    }))
}

pub(crate) fn is_valid_route_prefix(prefix: &str) -> bool {
    prefix.starts_with('/')
        && (prefix == "/" || !prefix.ends_with('/'))
        && !prefix
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'?' || b == b'#')
        && !prefix.chars().any(char::is_whitespace)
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
    processes: &[Process],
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
    let mut seen_prefixes = HashSet::with_capacity(items.len());
    let mut routes = Vec::with_capacity(items.len());
    for item in items {
        let item = object(
            item,
            &format!("listen {name} route"),
            &["prefix", "to"],
            &["parse", "auth", "rateLimit"],
        )?;
        let prefix = text(
            item.get("prefix").ok_or("missing route prefix")?,
            &format!("listen {name} route.prefix"),
        )?;
        if !is_valid_route_prefix(&prefix) {
            return Err(format!("listen {name}: invalid route prefix {prefix:?}"));
        }
        if !seen_prefixes.insert(prefix.clone()) {
            return Err(format!("listen {name}: duplicate route prefix {prefix:?}"));
        }
        let to_name = text(
            item.get("to").ok_or("missing route to")?,
            &format!("listen {name} route.to"),
        )?;
        let to = processes
            .iter()
            .position(|p| p.name == to_name)
            .ok_or_else(|| format!("listen {name} route {prefix:?} names no process {to_name}"))?;
        let parse = match item.get("parse") {
            None => default_parse,
            Some(p) => parse_listen_mode(Some(p), name)?,
        };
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
    let Some(val) = val else {
        return Ok(None);
    };
    let raw_list = texts(val, &format!("listen {name} {field}"))?;
    if raw_list.is_empty() || raw_list.len() > 64 {
        return Err(format!(
            "listen {name}: {field} must hold 1 to 64 CIDR entries"
        ));
    }
    raw_list
        .iter()
        .map(|raw| CidrNet::parse(raw).map_err(|reason| format!("listen {name} {field}: {reason}")))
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
    let Some(val) = val else {
        return Ok(None);
    };
    let tls_obj = object(
        val,
        &format!("listen {name} tls"),
        &["cert", "key"],
        &["clientCa"],
    )?;
    let cert = opt_tls_path(tls_obj, "cert", base, "listen", name)?.unwrap();
    let key = opt_tls_path(tls_obj, "key", base, "listen", name)?.unwrap();
    let client_ca = opt_tls_path(tls_obj, "clientCa", base, "listen", name)?;
    let spec = TlsSpec {
        cert,
        key,
        client_ca,
    };
    let config = load_server_config(&spec, name)?;
    Ok(Some(LoadedTls { spec, config }))
}

pub(crate) fn parse_listen_hsts(
    val: Option<&Json>,
    has_tls: bool,
    name: &str,
) -> Result<Option<HstsSpec>, String> {
    let Some(val) = val else {
        return Ok(None);
    };
    if !has_tls {
        return Err(format!("listen {name}: hsts requires tls"));
    }
    match &val.kind {
        Kind::Bool(false) => Ok(None),
        Kind::Bool(true) => Ok(Some(HstsSpec {
            max_age_seconds: 31_536_000,
            include_sub_domains: false,
        })),
        Kind::Object(_) => {
            let hsts_obj = object(
                val,
                &format!("listen {name} hsts"),
                &["maxAgeSeconds"],
                &["includeSubDomains"],
            )?;
            let max_age_seconds =
                opt_whole_range(hsts_obj.get("maxAgeSeconds"), 0..=63_072_000, || {
                    format!(
                        "listen {name}: hsts.maxAgeSeconds must be a whole number from 0 to 63072000"
                    )
                })?
                .unwrap();
            let include_sub_domains = bool_opt(
                hsts_obj.get("includeSubDomains"),
                &format!("listen {name}: hsts.includeSubDomains"),
                false,
            )?;
            Ok(Some(HstsSpec {
                max_age_seconds,
                include_sub_domains,
            }))
        }
        _ => Err(format!(
            "listen {name}: hsts must be true, false, or an object"
        )),
    }
}

pub(super) fn parse_listen_name_and_cidrs(
    found: &Json,
) -> Result<(String, ListenerNetPolicy), String> {
    let name = text(
        found.get("name").ok_or("missing listen name")?,
        "a listen entry's name",
    )?;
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
    processes: &[Process],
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
        let bind_raw = text(
            found.get("bind").ok_or("missing listen bind")?,
            "a listen entry's bind",
        )?;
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
                if found.get("path").is_some() || found.get("allowedOrigins").is_some() {
                    return Err(format!(
                        "listen {name}: path and allowedOrigins are refused in \"http\" mode"
                    ));
                }
                let default_parse = parse_listen_mode(found.get("parse"), &name)?;
                let fallback = match found.get("to") {
                    None => None,
                    Some(to_val) => {
                        let to_name = text(to_val, "a listen entry's to")?;
                        let to = processes
                            .iter()
                            .position(|p| p.name == to_name)
                            .ok_or_else(|| format!("listen {name} names no process {to_name}"))?;
                        Some((to, default_parse))
                    }
                };
                let routes =
                    parse_listen_routes(found.get("routes"), default_parse, processes, &name)?;
                if fallback.is_none() && routes.is_empty() {
                    return Err(format!("listen {name} has no to or routes"));
                }
                ListenTarget::Http { fallback, routes }
            }
            ListenMode::Mcp => {
                if found.get("to").is_some()
                    || found.get("routes").is_some()
                    || found.get("parse").is_some()
                    || found.get("cors").is_some()
                {
                    return Err(format!(
                        "listen {name}: to, routes, parse and cors are refused in \"mcp\" mode"
                    ));
                }
                let path = match found.get("path") {
                    None => "/mcp".to_string(),
                    Some(v) => text(v, &format!("listen {name} path"))?,
                };
                if !path.starts_with('/')
                    || path
                        .bytes()
                        .any(|b| b <= b' ' || b == 0x7f || b == b'?' || b == b'#')
                    || path.chars().any(char::is_whitespace)
                {
                    return Err(format!("listen {name}: invalid mcp path {path:?}"));
                }
                let mut allowed_origins = Vec::new();
                if let Some(origins_val) = found.get("allowedOrigins") {
                    for orig in texts(origins_val, &format!("listen {name} allowedOrigins"))? {
                        if orig.contains('*') {
                            return Err(format!(
                                "listen {name} allowedOrigins: wildcard origin {orig:?} is not allowed"
                            ));
                        }
                        parse_origin_url(&orig, true)
                            .map_err(|reason| format!("listen {name} allowedOrigins: {reason}"))?;
                        allowed_origins.push(orig);
                    }
                }
                ListenTarget::Mcp {
                    path,
                    allowed_origins,
                }
            }
            ListenMode::Admin => {
                if found.get("to").is_some()
                    || found.get("routes").is_some()
                    || found.get("parse").is_some()
                    || found.get("path").is_some()
                    || found.get("allowedOrigins").is_some()
                    || found.get("cors").is_some()
                    || found.get("rateLimit").is_some()
                    || found.get("maxBodyBytes").is_some()
                {
                    return Err(format!(
                        "listen {name}: to, routes, parse, path, allowedOrigins, cors, rateLimit and maxBodyBytes are refused in \"admin\" mode"
                    ));
                }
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
    processes: &[Process],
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
        let name = text(item.get("name").ok_or("missing schedule name")?, "name")?;
        if name.is_empty() || name.bytes().any(|b| b <= 0x1f || b == 0x7f) {
            return Err(format!(
                "schedule {name:?}: name must be non-empty and hold no control characters"
            ));
        }
        let to_name = text(item.get("to").ok_or("missing schedule to")?, "to")?;
        let to = processes
            .iter()
            .position(|p| p.name == to_name)
            .ok_or_else(|| format!("schedule {name} names no process {to_name}"))?;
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
