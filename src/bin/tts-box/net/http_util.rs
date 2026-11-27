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
    let (https, rest) = if let Some(rest) = origin.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        if !allow_private {
            return Err("http:// origin requires allowPrivate: true".to_string());
        }
        (false, rest)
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
    let (bare_host, bracketed_host, port) = if let Some(v6_rest) = rest.strip_prefix('[') {
        let Some((v6_str, after)) = v6_rest.split_once(']') else {
            return Err(format!("invalid IPv6 host in origin {origin}"));
        };
        if v6_str.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 address in origin {origin}"));
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str).ok_or_else(|| format!("invalid port in origin {origin}"))?
        } else {
            return Err(format!("invalid authority in origin {origin}"));
        };
        (v6_str.to_string(), format!("[{v6_str}]"), port)
    } else if let Some((h, port_str)) = rest.rsplit_once(':') {
        let port =
            parse_port(port_str).ok_or_else(|| format!("invalid port in origin {origin}"))?;
        if h.is_empty() || h.contains(':') || h.contains('[') || h.contains(']') {
            return Err(format!("invalid host in origin {origin}"));
        }
        (h.to_string(), h.to_string(), port)
    } else {
        if rest.contains('[') || rest.contains(']') {
            return Err(format!("invalid host in origin {origin}"));
        }
        (rest.to_string(), rest.to_string(), default_port)
    };
    if bare_host.contains('*') || ServerName::try_from(bare_host.clone()).is_err() {
        return Err(format!("invalid host name in origin {origin}"));
    }
    let host_header = if port == default_port {
        bracketed_host
    } else {
        format!("{bracketed_host}:{port}")
    };
    Ok((https, bare_host, port, host_header))
}

pub(crate) fn validate_allowed_origin(orig: &str, place: &str) -> Result<(), String> {
    if orig.contains('*') {
        return Err(format!("{place}: wildcard origin {orig:?} is not allowed"));
    }
    parse_origin_url(orig, true).map_err(|reason| format!("{place}: {reason}"))?;
    Ok(())
}

pub(crate) fn valid_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    if path.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'#')
        || path.chars().any(char::is_whitespace)
    {
        return false;
    }
    let route = path.split('?').next().unwrap_or(path);
    !route[1..].split('/').any(|seg| seg == "." || seg == "..")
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
