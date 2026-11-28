//! Shared HTTP header/origin/path validators and native TLS root store loader.

use std::net::Ipv6Addr;

use rustls::pki_types::ServerName;

const RESERVED_HEADERS: [&str; 4] = ["host", "content-length", "transfer-encoding", "connection"];

pub(crate) fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub(crate) fn is_header_value(value: &str) -> bool {
    !value.bytes().any(|b| (b < b' ' && b != b'\t') || b == 0x7f)
}

pub(crate) fn is_reserved_header(name: &str) -> bool {
    RESERVED_HEADERS
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

pub(crate) fn single_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let mut found: Option<&str> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(name) {
            if found.is_some() {
                return None;
            }
            found = Some(v.as_str());
        }
    }
    found
}

pub(crate) fn connection_allows_keep_alive(
    version: &str,
    headers: &[(String, String)],
    require_http10_for_keep_alive: bool,
) -> bool {
    let mut saw_keep_alive = false;
    for (k, v) in headers {
        if k == "connection" {
            for tok in v.split(',').map(|t| t.trim_matches([' ', '\t'])) {
                if tok.eq_ignore_ascii_case("close") {
                    return false;
                }
                if tok.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    version == "HTTP/1.1"
        || (saw_keep_alive && (!require_http10_for_keep_alive || version == "HTTP/1.0"))
}

fn parse_port(text: &str) -> Option<u16> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse::<u16>().ok())
        .flatten()
        .filter(|&p| p > 0)
}

pub(crate) fn parse_origin_url(
    origin: &str,
    allow_private: bool,
) -> Result<(bool, String, u16, String), String> {
    let (https, rest) = if let Some(r) = origin.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = origin.strip_prefix("http://") {
        if !allow_private {
            return Err("http:// origin requires allowPrivate: true".to_string());
        }
        (false, r)
    } else {
        return Err("origin must start with https:// (or http:// with allowPrivate)".to_string());
    };
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || matches!(b, b'?' | b'#' | b'@' | b'\\' | b'/'))
    {
        return Err(format!("invalid origin URL {origin}"));
    }
    let default_port = if https { 443 } else { 80 };
    let (bare, bracketed, port) = if let Some(v6_rest) = rest.strip_prefix('[') {
        let (v6, after) = v6_rest
            .split_once(']')
            .ok_or_else(|| format!("invalid IPv6 host in origin {origin}"))?;
        v6.parse::<Ipv6Addr>()
            .map_err(|_| format!("invalid IPv6 address in origin {origin}"))?;
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(p).ok_or_else(|| format!("invalid port in origin {origin}"))?
        } else {
            return Err(format!("invalid authority in origin {origin}"));
        };
        (v6.to_string(), format!("[{v6}]"), port)
    } else if let Some((h, p)) = rest.rsplit_once(':') {
        let port = parse_port(p).ok_or_else(|| format!("invalid port in origin {origin}"))?;
        if h.is_empty() || h.contains([':', '[', ']']) {
            return Err(format!("invalid host in origin {origin}"));
        }
        (h.to_string(), h.to_string(), port)
    } else {
        if rest.contains(['[', ']']) {
            return Err(format!("invalid host in origin {origin}"));
        }
        (rest.to_string(), rest.to_string(), default_port)
    };
    if bare.contains('*') || ServerName::try_from(bare.clone()).is_err() {
        return Err(format!("invalid host name in origin {origin}"));
    }
    let host_hdr = if port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    };
    Ok((https, bare, port, host_hdr))
}

pub(crate) fn validate_allowed_origin(orig: &str, place: &str) -> Result<(), String> {
    if orig.contains('*') {
        return Err(format!("{place}: wildcard origin {orig:?} is not allowed"));
    }
    parse_origin_url(orig, true)
        .map(|_| ())
        .map_err(|r| format!("{place}: {r}"))
}

pub(crate) fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'#')
        && !path.chars().any(char::is_whitespace)
        && !path.split('?').next().unwrap_or(path)[1..]
            .split('/')
            .any(|s| s == "." || s == "..")
}

pub(crate) fn load_default_roots() -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty()
        && let Some(err) = loaded.errors.first()
    {
        return Err(format!("TLS root certificates: {err}"));
    }
    Ok(roots)
}
