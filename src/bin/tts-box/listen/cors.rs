//! Host-edge CORS configuration, preflight evaluation, and response header helpers (`contract/boxes.md` §5, §6.7).

use super::super::json::{Json, object, opt_whole_range, texts};
use super::super::net::http_util::{is_header_token, single_header_ci, validate_allowed_origin};

const ALLOWED_METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const DEFAULT_METHODS: [&str; 6] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];
const DEFAULT_HEADERS: [&str; 2] = ["content-type", "authorization"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CorsSpec {
    pub(crate) allowed_origins: Vec<String>,
    pub(crate) allowed_methods: Vec<String>,
    pub(crate) methods_header: String,
    pub(crate) headers_header: Option<String>,
    pub(crate) max_age_header: Option<String>,
}

pub(crate) enum PreflightOutcome<'a> {
    Allow {
        origin: &'a str,
        methods: &'a str,
        headers: Option<&'a str>,
        max_age: Option<&'a str>,
    },
    Forbidden,
}

pub(crate) fn parse_listen_cors(
    val: Option<&Json>,
    listener: &str,
) -> Result<Option<CorsSpec>, String> {
    let Some(val) = val else {
        return Ok(None);
    };
    let place = format!("listen {listener} cors");
    let obj = object(
        val,
        &place,
        &["allowedOrigins"],
        &["allowedMethods", "allowedHeaders", "maxAgeSeconds"],
    )?;

    let origins_raw = texts(
        obj.get("allowedOrigins").ok_or("missing allowedOrigins")?,
        &format!("{place}.allowedOrigins"),
    )?;
    if origins_raw.is_empty() {
        return Err(format!("{place}.allowedOrigins must not be empty"));
    }
    for orig in &origins_raw {
        validate_allowed_origin(orig, &format!("{place}.allowedOrigins"))?;
    }

    let allowed_methods = match obj.get("allowedMethods") {
        None => DEFAULT_METHODS.iter().map(|s| (*s).to_string()).collect(),
        Some(m_val) => {
            let items = texts(m_val, &format!("{place}.allowedMethods"))?;
            if items.is_empty() {
                return Err(format!("{place}.allowedMethods must not be empty"));
            }
            if let Some(m) = items
                .iter()
                .find(|m| !ALLOWED_METHODS.contains(&m.as_str()))
            {
                return Err(format!(
                    "{place}.allowedMethods: unsupported HTTP method {m:?}"
                ));
            }
            items
        }
    };
    let allowed_headers = match obj.get("allowedHeaders") {
        None => DEFAULT_HEADERS.iter().map(|s| (*s).to_string()).collect(),
        Some(h_val) => {
            let hdrs = texts(h_val, &format!("{place}.allowedHeaders"))?;
            if let Some(h) = hdrs.iter().find(|h| !is_header_token(h)) {
                return Err(format!(
                    "{place}.allowedHeaders: invalid HTTP header token {h:?}"
                ));
            }
            hdrs
        }
    };

    let max_age_header = opt_whole_range(obj.get("maxAgeSeconds"), 0..=86_400, || {
        format!("{place}.maxAgeSeconds must be a whole number from 0 to 86400")
    })?
    .map(|s| s.to_string());

    let methods_header = allowed_methods.join(", ");
    let headers_header = (!allowed_headers.is_empty()).then(|| allowed_headers.join(", "));
    Ok(Some(CorsSpec {
        allowed_origins: origins_raw,
        allowed_methods,
        methods_header,
        headers_header,
        max_age_header,
    }))
}

impl CorsSpec {
    pub(crate) fn is_preflight(method: &str, headers: &[(String, String)]) -> bool {
        method == "OPTIONS"
            && headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("access-control-request-method"))
    }

    pub(crate) fn match_origin<'a>(&self, headers: &'a [(String, String)]) -> Option<&'a str> {
        let orig = single_header_ci(headers, "origin")?;
        self.allowed_origins
            .iter()
            .any(|allowed| allowed == orig)
            .then_some(orig)
    }

    pub(crate) fn evaluate_preflight<'a>(
        &'a self,
        headers: &'a [(String, String)],
    ) -> PreflightOutcome<'a> {
        let Some(origin) = self.match_origin(headers) else {
            return PreflightOutcome::Forbidden;
        };
        if single_header_ci(headers, "access-control-request-method")
            .is_none_or(|m| !self.allowed_methods.iter().any(|a| a == m))
        {
            return PreflightOutcome::Forbidden;
        }
        PreflightOutcome::Allow {
            origin,
            methods: &self.methods_header,
            headers: self.headers_header.as_deref(),
            max_age: self.max_age_header.as_deref(),
        }
    }

    pub(crate) fn peek_raw_origin(&self, buf: &[u8]) -> Option<String> {
        let end = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or(buf.len().min(8192));
        let mut lines = std::str::from_utf8(&buf[..end]).ok()?.split("\r\n");
        let is_options = lines.next()?.starts_with("OPTIONS ");
        let (mut origin, mut saw_acrm) = (None, false);
        for line in lines.take_while(|l| !l.is_empty()) {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            if k.eq_ignore_ascii_case("access-control-request-method") {
                saw_acrm = true;
            } else if k.eq_ignore_ascii_case("origin")
                && origin.replace(v.trim_matches([' ', '\t'])).is_some()
            {
                return None;
            }
        }
        let orig = (!is_options || !saw_acrm).then_some(origin).flatten()?;
        self.allowed_origins
            .iter()
            .any(|a| a == orig)
            .then(|| orig.to_string())
    }
}

pub(crate) fn append_cors_headers(headers: &mut Vec<(String, String)>, origin: Option<&str>) {
    let Some(origin) = origin else {
        return;
    };
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin"))
    {
        headers.push(("Access-Control-Allow-Origin".into(), origin.into()));
    }
    let has_vary = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("vary")
            && v.split(',').any(|t| {
                let t = t.trim_matches([' ', '\t']);
                t.eq_ignore_ascii_case("origin") || t == "*"
            })
    });
    if !has_vary {
        match headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case("vary"))
        {
            Some((_, v)) if v.trim().is_empty() => *v = "Origin".into(),
            Some((_, v)) => v.push_str(", Origin"),
            None => headers.push(("Vary".into(), "Origin".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::json::{DEPTH, Json};
    use super::{CorsSpec, PreflightOutcome, append_cors_headers, parse_listen_cors};

    #[test]
    fn parses_cors_spec_defaults_and_rejects_invalid_configs() {
        let j = Json::parse(r#"{"allowedOrigins":["https://app.example.com"]}"#, DEPTH).unwrap();
        let spec = parse_listen_cors(Some(&j), "api").unwrap().unwrap();
        assert_eq!(spec.methods_header, "GET, HEAD, POST, PUT, PATCH, DELETE");
        assert_eq!(
            spec.headers_header.as_deref(),
            Some("content-type, authorization")
        );
        assert_eq!(spec.max_age_header, None);

        let empty_hdrs = Json::parse(
            r#"{"allowedOrigins":["http://localhost:3000"],"allowedHeaders":[],"maxAgeSeconds":0}"#,
            DEPTH,
        )
        .unwrap();
        let spec2 = parse_listen_cors(Some(&empty_hdrs), "api")
            .unwrap()
            .unwrap();
        assert_eq!(spec2.headers_header, None);
        assert_eq!(spec2.max_age_header.as_deref(), Some("0"));

        for bad in [
            r#"{}"#,
            r#"{"allowedOrigins":[]}"#,
            r#"{"allowedOrigins":["*"]}"#,
            r#"{"allowedOrigins":["http://*"]}"#,
            r#"{"allowedOrigins":["https://app.example.com/path"]}"#,
            r#"{"allowedOrigins":["https://user@app.example.com"]}"#,
            r#"{"allowedOrigins":["https://app.example.com"],"allowedMethods":[]}"#,
            r#"{"allowedOrigins":["https://app.example.com"],"allowedMethods":["TRACE"]}"#,
            r#"{"allowedOrigins":["https://app.example.com"],"allowedHeaders":["bad header"]}"#,
            r#"{"allowedOrigins":["https://app.example.com"],"maxAgeSeconds":86401}"#,
            r#"{"allowedOrigins":["https://app.example.com"],"maxAgeSeconds":-1}"#,
            r#"{"allowedOrigins":["https://app.example.com"],"extra":true}"#,
        ] {
            let parsed = Json::parse(bad, DEPTH).unwrap();
            assert!(
                parse_listen_cors(Some(&parsed), "api").is_err(),
                "expected error for {bad}"
            );
        }

        let hdrs = vec![
            ("origin".to_string(), "https://app.example.com".to_string()),
            (
                "access-control-request-method".to_string(),
                "POST".to_string(),
            ),
        ];
        assert!(CorsSpec::is_preflight("OPTIONS", &hdrs));
        assert!(matches!(
            spec.evaluate_preflight(&hdrs),
            PreflightOutcome::Allow {
                origin: "https://app.example.com",
                ..
            }
        ));

        let mut resp_hdrs = vec![("Vary".to_string(), "Accept-Encoding".to_string())];
        append_cors_headers(&mut resp_hdrs, Some("https://app.example.com"));
        assert_eq!(resp_hdrs[0].1, "Accept-Encoding, Origin");
        assert_eq!(resp_hdrs[1].0, "Access-Control-Allow-Origin");
    }
}
