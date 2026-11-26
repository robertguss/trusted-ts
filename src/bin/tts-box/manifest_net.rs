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
    ListenParse, ListenTarget, Listener, Process, label_tags, list, object, text, texts, unique,
    whole,
};
use super::path::{links, settled};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListenMode {
    Http,
    Mcp,
    Admin,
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
    let opt_path = |key: &str| -> Result<Option<PathBuf>, String> {
        let Some(v) = tls_obj.get(key) else {
            return Ok(None);
        };
        let raw = text(v, &format!("http {name} tls.{key}"))?;
        if raw.is_empty() {
            return Err(format!("http {name}: tls.{key} must not be empty"));
        }
        Ok(Some(base.join(&raw)))
    };
    let ca = opt_path("ca")?;
    let cert = opt_path("cert")?;
    let key = opt_path("key")?;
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
            let max_idle = match ka_obj.get("maxIdle") {
                None => 4usize,
                Some(v) => v
                    .whole()
                    .filter(|&n| (1..=32).contains(&n))
                    .map(|n| n as usize)
                    .ok_or_else(|| {
                        format!(
                            "http {name}: keepAlive.maxIdle must be a whole number from 1 to 32"
                        )
                    })?,
            };
            let idle_ms = match ka_obj.get("idleTimeoutMs") {
                None => 30_000u64,
                Some(v) => v
                    .whole()
                    .filter(|&n| (1000..=300_000).contains(&n))
                    .ok_or_else(|| {
                        format!(
                            "http {name}: keepAlive.idleTimeoutMs must be a whole number from 1000 to 300000"
                        )
                    })?,
            };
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
    let max_attempts = retry_obj
        .get("maxAttempts")
        .and_then(Json::whole)
        .filter(|&n| (2..=5).contains(&n))
        .map(|n| n as u8)
        .ok_or_else(|| format!("http {name}: retry.maxAttempts must be from 2 to 5"))?;
    let initial_backoff_ms = match retry_obj.get("initialBackoffMs") {
        None => 50,
        Some(v) => v
            .whole()
            .filter(|&n| (10..=5000).contains(&n))
            .ok_or_else(|| {
                format!("http {name}: retry.initialBackoffMs must be from 10 to 5000")
            })?,
    };
    let max_backoff_ms = match retry_obj.get("maxBackoffMs") {
        None => 2000,
        Some(v) => v
            .whole()
            .filter(|&n| (10..=30_000).contains(&n))
            .ok_or_else(|| format!("http {name}: retry.maxBackoffMs must be from 10 to 30000"))?,
    };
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
    let failure_threshold = cb_obj
        .get("failureThreshold")
        .and_then(Json::whole)
        .filter(|&n| (1..=100).contains(&n))
        .map(|n| n as u32)
        .ok_or_else(|| {
            format!("http {name}: circuitBreaker.failureThreshold must be from 1 to 100")
        })?;
    let reset_ms = cb_obj
        .get("resetTimeoutMs")
        .and_then(Json::whole)
        .filter(|&n| (100..=300_000).contains(&n))
        .ok_or_else(|| {
            format!("http {name}: circuitBreaker.resetTimeoutMs must be from 100 to 300000")
        })?;
    let half_open_max_calls = match cb_obj.get("halfOpenMaxCalls") {
        None => 1u32,
        Some(v) => v
            .whole()
            .filter(|&n| (1..=10).contains(&n))
            .map(|n| n as u32)
            .ok_or_else(|| {
                format!("http {name}: circuitBreaker.halfOpenMaxCalls must be from 1 to 10")
            })?,
    };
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
        let allow_private = match item.get("allowPrivate").map(|v| &v.kind) {
            None => false,
            Some(Kind::Bool(flag)) => *flag,
            Some(_) => return Err("allowPrivate must be true or false".to_string()),
        };
        let origin_raw = text(item.get("origin").ok_or("missing origin")?, "origin")?;
        let (https, host, port, host_header) = parse_origin_url(&origin_raw, allow_private)
            .map_err(|reason| format!("http {name}: {reason}"))?;

        let timeout = match item.get("timeoutMs") {
            None => None,
            Some(t_val) => {
                let ms = t_val
                    .whole()
                    .filter(|&n| (100..=300_000).contains(&n))
                    .ok_or_else(|| {
                        format!("http {name}: timeoutMs must be a whole number from 100 to 300000")
                    })?;
                Some(Duration::from_millis(ms))
            }
        };

        let keep_alive = parse_http_keep_alive(item.get("keepAlive"), &name)?;
        let retry = parse_http_retry(item.get("retry"), &name)?;
        let circuit_breaker = parse_http_circuit_breaker(item.get("circuitBreaker"), &name)?;
        let tls = parse_http_tls(item.get("tls"), https, base, &name)?;
        if let Some(ref loaded) = tls {
            let mut tls_paths: Vec<&PathBuf> = Vec::new();
            if let Some(ref ca) = loaded.spec.ca {
                tls_paths.push(ca);
            }
            if let Some((ref cert, ref key)) = loaded.spec.identity {
                tls_paths.push(cert);
                tls_paths.push(key);
            }
            for p in tls_paths {
                links(p, guarded);
                guarded.push(settled(p));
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
        let max_keys = match rl_obj.get("maxKeys") {
            None => 4096usize,
            Some(v) => v
                .whole()
                .filter(|&n| (16..=65_536).contains(&n))
                .map(|n| n as usize)
                .ok_or_else(|| {
                    format!(
                        "listen {name}: rateLimit.maxKeys must be a whole number from 16 to 65536"
                    )
                })?,
        };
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

pub(crate) fn parse_listen_allow_cidrs(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<Vec<CidrNet>>, String> {
    let Some(val) = val else {
        return Ok(None);
    };
    let raw_list = texts(val, &format!("listen {name} allowCidrs"))?;
    if raw_list.is_empty() || raw_list.len() > 64 {
        return Err(format!(
            "listen {name}: allowCidrs must hold 1 to 64 CIDR entries"
        ));
    }
    let mut nets = Vec::with_capacity(raw_list.len());
    for raw in &raw_list {
        let net = CidrNet::parse(raw).map_err(|reason| format!("listen {name}: {reason}"))?;
        nets.push(net);
    }
    Ok(Some(nets))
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
    let cert_raw = text(
        tls_obj.get("cert").ok_or("missing tls.cert")?,
        &format!("listen {name} tls.cert"),
    )?;
    let key_raw = text(
        tls_obj.get("key").ok_or("missing tls.key")?,
        &format!("listen {name} tls.key"),
    )?;
    if cert_raw.is_empty() || key_raw.is_empty() {
        return Err(format!(
            "listen {name}: tls.cert and tls.key must not be empty"
        ));
    }
    let client_ca = match tls_obj.get("clientCa") {
        None => None,
        Some(ca_val) => {
            let ca_raw = text(ca_val, &format!("listen {name} tls.clientCa"))?;
            if ca_raw.is_empty() {
                return Err(format!("listen {name}: tls.clientCa must not be empty"));
            }
            Some(base.join(&ca_raw))
        }
    };
    let spec = TlsSpec {
        cert: base.join(&cert_raw),
        key: base.join(&key_raw),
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
            let max_age_seconds = hsts_obj
                .get("maxAgeSeconds")
                .and_then(Json::whole)
                .filter(|&n| n <= 63_072_000)
                .ok_or_else(|| {
                    format!(
                        "listen {name}: hsts.maxAgeSeconds must be a whole number from 0 to 63072000"
                    )
                })?;
            let include_sub_domains = match hsts_obj.get("includeSubDomains").map(|v| &v.kind) {
                None => false,
                Some(Kind::Bool(flag)) => *flag,
                Some(_) => {
                    return Err(format!(
                        "listen {name}: hsts.includeSubDomains must be true or false"
                    ));
                }
            };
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
        let found = object(
            found,
            "a listen entry",
            &["name", "bind"],
            &[
                "mode",
                "to",
                "parse",
                "path",
                "allowedOrigins",
                "auth",
                "tls",
                "hsts",
                "allowCidrs",
                "cors",
                "rateLimit",
                "maxBodyBytes",
            ],
        )?;
        let name = text(
            found.get("name").ok_or("missing listen name")?,
            "a listen entry's name",
        )?;
        if name.is_empty() {
            return Err("a listen entry's name must not be empty".to_string());
        }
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
                let to_val = found
                    .get("to")
                    .ok_or_else(|| format!("listen {name} has no to"))?;
                let to_name = text(to_val, "a listen entry's to")?;
                let to = processes
                    .iter()
                    .position(|p| p.name == to_name)
                    .ok_or_else(|| format!("listen {name} names no process {to_name}"))?;
                let parse = parse_listen_mode(found.get("parse"), &name)?;
                ListenTarget::Http { to, parse }
            }
            ListenMode::Mcp => {
                if found.get("to").is_some()
                    || found.get("parse").is_some()
                    || found.get("cors").is_some()
                {
                    return Err(format!(
                        "listen {name}: to, parse and cors are refused in \"mcp\" mode"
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
                    || found.get("parse").is_some()
                    || found.get("path").is_some()
                    || found.get("allowedOrigins").is_some()
                    || found.get("cors").is_some()
                    || found.get("rateLimit").is_some()
                    || found.get("maxBodyBytes").is_some()
                {
                    return Err(format!(
                        "listen {name}: to, parse, path, allowedOrigins, cors, rateLimit and maxBodyBytes are refused in \"admin\" mode"
                    ));
                }
                ListenTarget::Admin
            }
        };
        let max_body_bytes = match found.get("maxBodyBytes") {
            None => None,
            Some(v) => {
                let max_u64 = max_line as u64;
                let n = v
                    .whole()
                    .filter(|&n| (1..=max_u64).contains(&n))
                    .ok_or_else(|| {
                        format!(
                            "listen {name}: maxBodyBytes must be a whole number from 1 to {max_line}"
                        )
                    })?;
                Some(n as usize)
            }
        };
        let auth = parse_listen_auth(found.get("auth"), &name)?;
        let allow_cidrs = parse_listen_allow_cidrs(found.get("allowCidrs"), &name)?;
        let cors = parse_listen_cors(found.get("cors"), &name)?;
        let rate_limit = parse_listen_rate_limit(found.get("rateLimit"), &name)?;
        let tls = parse_listen_tls(found.get("tls"), base, &name)?;
        let hsts = parse_listen_hsts(found.get("hsts"), tls.is_some(), &name)?;
        if let Some(ref loaded) = tls {
            for p in [&loaded.spec.cert, &loaded.spec.key]
                .into_iter()
                .chain(loaded.spec.client_ca.as_ref())
            {
                links(p, guarded);
                guarded.push(settled(p));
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
            cors,
            rate_limit,
            max_body_bytes,
        });
    }
    unique(listen.iter().map(|l| &l.name), "listen entries")?;
    Ok(listen)
}
