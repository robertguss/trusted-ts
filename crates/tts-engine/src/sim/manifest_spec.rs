//! Lightweight manifest capability reader for `tts sim` and `tts prove` (`contract.md` §10, `boxes.md` §5).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::runtime::Config;

#[derive(Clone, Debug)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        let JsonVal::Obj(entries) = self else {
            return None;
        };
        entries.iter().rfind(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonVal::Num(n) if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Arr(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_comma_seq<T>(
        &mut self,
        close: u8,
        err_msg: &str,
        mut parse_elem: impl FnMut(&mut Self) -> Result<T, String>,
    ) -> Result<Vec<T>, String> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.bytes.get(self.pos) == Some(&close) {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(parse_elem(self)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(&c) if c == close => {
                    self.pos += 1;
                    return Ok(items);
                }
                _ => return Err(err_msg.to_string()),
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 64 {
            return Err("JSON exceeds maximum nesting depth".to_string());
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err("unexpected end of JSON".to_string());
        };
        match b {
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(JsonVal::Null)
            }
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(JsonVal::Bool(true))
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(JsonVal::Bool(false))
            }
            b'"' => self.parse_string().map(JsonVal::Str),
            b'[' => self
                .parse_comma_seq(b']', "expected ',' or ']' in JSON array", |p| {
                    p.parse_value(depth + 1)
                })
                .map(JsonVal::Arr),
            b'{' => self
                .parse_comma_seq(b'}', "expected ',' or '}' in JSON object", |p| {
                    p.skip_ws();
                    if p.bytes.get(p.pos) != Some(&b'"') {
                        return Err("expected string key in JSON object".to_string());
                    }
                    let key = p.parse_string()?;
                    p.skip_ws();
                    if p.bytes.get(p.pos) != Some(&b':') {
                        return Err("expected ':' after object key".to_string());
                    }
                    p.pos += 1;
                    Ok((key, p.parse_value(depth + 1)?))
                })
                .map(JsonVal::Obj),
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                while self.pos < self.bytes.len()
                    && matches!(
                        self.bytes[self.pos],
                        b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
                    )
                {
                    self.pos += 1;
                }
                let raw = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid UTF-8 in number".to_string())?;
                raw.parse::<f64>()
                    .map(JsonVal::Num)
                    .map_err(|_| format!("invalid JSON number {raw}"))
            }
            _ => Err("invalid JSON token".to_string()),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut units: Vec<u16> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(String::from_utf16_lossy(&units));
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err("unterminated escape in JSON string".to_string());
                };
                self.pos += 1;
                let unit = match esc {
                    b'"' | b'\\' | b'/' => u16::from(esc),
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => u16::from(b'\n'),
                    b'r' => u16::from(b'\r'),
                    b't' => u16::from(b'\t'),
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| "short \\u escape".to_string())
                            .and_then(|s| {
                                std::str::from_utf8(s).map_err(|_| "invalid \\u escape".to_string())
                            })?;
                        let code = u16::from_str_radix(hex, 16)
                            .map_err(|_| "invalid \\u hex digits".to_string())?;
                        self.pos += 4;
                        code
                    }
                    _ => return Err("invalid escape character in JSON string".to_string()),
                };
                units.push(unit);
            } else {
                if b < 0x20 {
                    return Err("control character in JSON string".to_string());
                }
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = rest.chars().next().unwrap();
                let mut buf = [0u16; 2];
                units.extend_from_slice(ch.encode_utf16(&mut buf));
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }
}

pub fn parse_json(text: &str) -> Result<JsonVal, String> {
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(1)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing characters after JSON value".to_string());
    }
    Ok(val)
}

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
    pub timer: bool,
    pub allow_labels: Vec<String>,
    pub reply_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct BoxGrantSpec {
    pub name: String,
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
pub struct ManifestSpec {
    pub path: PathBuf,
    pub raw_bytes: Vec<u8>,
    pub flags: Vec<String>,
    pub config: Config,
    pub actors: Vec<ActorSpec>,
    pub boxes: BTreeMap<String, BoxGrantSpec>,
    pub http: BTreeMap<String, HttpGrantSpec>,
    pub listen: Vec<ListenGrantSpec>,
    pub schedule: Vec<(String, String)>,
}

fn string_list(val: Option<&JsonVal>, place: &str) -> Result<Vec<String>, String> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_arr()
        .ok_or_else(|| format!("{place} must be an array"))?;
    arr.iter()
        .map(|item| {
            item.as_str()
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

fn is_header_token_spec(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn u64_in(val: Option<&JsonVal>, range: std::ops::RangeInclusive<u64>) -> bool {
    val.and_then(JsonVal::as_u64)
        .is_some_and(|n| range.contains(&n))
}

fn opt_u64_ok(obj: &JsonVal, key: &str, range: std::ops::RangeInclusive<u64>) -> bool {
    obj.get(key)
        .is_none_or(|v| v.as_u64().is_some_and(|n| range.contains(&n)))
}

fn is_exact_origin_spec(origin: &str) -> bool {
    let Some(rest) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        return false;
    };
    if rest.is_empty()
        || rest.bytes().any(|b| {
            b <= b' ' || b == 0x7f || matches!(b, b'?' | b'#' | b'@' | b'\\' | b'/' | b'*')
        })
    {
        return false;
    }
    let valid_port = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n > 0)
    };
    if let Some(v6_rest) = rest.strip_prefix('[') {
        let Some((v6_str, after)) = v6_rest.split_once(']') else {
            return false;
        };
        if v6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        after.is_empty() || after.strip_prefix(':').is_some_and(valid_port)
    } else if let Some((h, port_str)) = rest.rsplit_once(':') {
        !h.is_empty() && !h.contains([':', '[', ']']) && valid_port(port_str)
    } else {
        !rest.contains(['[', ']'])
    }
}

fn check_obj_keys(val: &JsonVal, allowed: &[&str], place: &str) -> Result<(), String> {
    let JsonVal::Obj(entries) = val else {
        return Err(format!("{place} must be an object"));
    };
    if let Some((unknown, _)) = entries.iter().find(|(k, _)| !allowed.contains(&k.as_str())) {
        return Err(format!("{place} has unknown key {unknown}"));
    }
    Ok(())
}

fn opt_nonempty_path(
    obj: &JsonVal,
    key: &str,
    base: &Path,
    place: &str,
) -> Result<Option<PathBuf>, String> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    let s = v
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{place}.{key} must be a non-empty string"))?;
    Ok(Some(base.join(s)))
}

fn validate_cors_spec(cors_val: &JsonVal, listener: &str) -> Result<(), String> {
    check_obj_keys(
        cors_val,
        &[
            "allowedOrigins",
            "allowedMethods",
            "allowedHeaders",
            "maxAgeSeconds",
        ],
        &format!("listen {listener}: cors"),
    )?;
    let origins = cors_val
        .get("allowedOrigins")
        .ok_or_else(|| format!("listen {listener}: cors missing allowedOrigins"))?;
    let origins_list = string_list(
        Some(origins),
        &format!("listen {listener} cors.allowedOrigins"),
    )?;
    if origins_list.is_empty() || !origins_list.iter().all(|o| is_exact_origin_spec(o)) {
        return Err(format!("listen {listener}: invalid cors.allowedOrigins"));
    }
    if let Some(methods_val) = cors_val.get("allowedMethods") {
        let methods = string_list(Some(methods_val), "cors.allowedMethods")?;
        const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
        if methods.is_empty() || !methods.iter().all(|m| METHODS.contains(&m.as_str())) {
            return Err(format!("listen {listener}: invalid cors.allowedMethods"));
        }
    }
    if let Some(hdrs_val) = cors_val.get("allowedHeaders") {
        let hdrs = string_list(Some(hdrs_val), "cors.allowedHeaders")?;
        if !hdrs.iter().all(|h| is_header_token_spec(h)) {
            return Err(format!("listen {listener}: invalid cors.allowedHeaders"));
        }
    }
    if cors_val
        .get("maxAgeSeconds")
        .is_some_and(|v| v.as_u64().is_none_or(|n| n > 86_400))
    {
        return Err(format!("listen {listener}: invalid cors.maxAgeSeconds"));
    }
    Ok(())
}

fn validate_keep_alive_spec(val: &JsonVal, name: &str) -> Result<(), String> {
    if matches!(val, JsonVal::Bool(_)) {
        return Ok(());
    }
    check_obj_keys(
        val,
        &["maxIdle", "idleTimeoutMs"],
        &format!("http {name}: keepAlive"),
    )?;
    if !opt_u64_ok(val, "maxIdle", 1..=32) || !opt_u64_ok(val, "idleTimeoutMs", 1000..=300_000) {
        return Err(format!("http {name}: keepAlive out of range"));
    }
    Ok(())
}

fn validate_retry_spec(val: &JsonVal, name: &str) -> Result<(), String> {
    check_obj_keys(
        val,
        &[
            "maxAttempts",
            "initialBackoffMs",
            "maxBackoffMs",
            "retryStatuses",
        ],
        &format!("http {name}: retry"),
    )?;
    if !u64_in(val.get("maxAttempts"), 2..=5)
        || !opt_u64_ok(val, "initialBackoffMs", 10..=5000)
        || !opt_u64_ok(val, "maxBackoffMs", 10..=30_000)
    {
        return Err(format!("http {name}: invalid retry field"));
    }
    let init_ms = val
        .get("initialBackoffMs")
        .and_then(JsonVal::as_u64)
        .unwrap_or(50);
    let max_ms = val
        .get("maxBackoffMs")
        .and_then(JsonVal::as_u64)
        .unwrap_or(2000);
    if init_ms > max_ms {
        return Err(format!(
            "http {name}: retry.initialBackoffMs exceeds maxBackoffMs"
        ));
    }
    if let Some(st_val) = val.get("retryStatuses") {
        let arr = st_val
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
    }
    Ok(())
}

fn validate_circuit_breaker_spec(val: &JsonVal, name: &str) -> Result<(), String> {
    check_obj_keys(
        val,
        &["failureThreshold", "resetTimeoutMs", "halfOpenMaxCalls"],
        &format!("http {name}: circuitBreaker"),
    )?;
    if !u64_in(val.get("failureThreshold"), 1..=100)
        || !u64_in(val.get("resetTimeoutMs"), 100..=300_000)
        || !opt_u64_ok(val, "halfOpenMaxCalls", 1..=10)
    {
        return Err(format!("http {name}: invalid circuitBreaker"));
    }
    Ok(())
}

fn is_valid_cidr_spec(raw: &str) -> bool {
    let Some((ip_str, prefix_str)) = raw.split_once('/') else {
        return false;
    };
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };
    (ip_str.parse::<std::net::Ipv4Addr>().is_ok() && prefix <= 32)
        || (ip_str.parse::<std::net::Ipv6Addr>().is_ok() && prefix <= 128)
}

fn validate_cidr_list_spec(val: &JsonVal, field: &str, listener: &str) -> Result<(), String> {
    let cidrs = string_list(Some(val), &format!("listen {listener} {field}"))?;
    if cidrs.is_empty() || cidrs.len() > 64 || !cidrs.iter().all(|c| is_valid_cidr_spec(c)) {
        return Err(format!("listen {listener}: invalid {field}"));
    }
    Ok(())
}

fn parse_field_ok(obj: &JsonVal) -> bool {
    obj.get("parse")
        .is_none_or(|p| matches!(p.as_str(), Some("text" | "json")))
}

fn validate_rate_limit_spec(rl_val: &JsonVal, listener: &str) -> Result<(), String> {
    check_obj_keys(
        rl_val,
        &["requestsPerSecond", "burst", "key", "maxKeys"],
        &format!("listen {listener}: rateLimit"),
    )?;
    let key = match rl_val.get("key") {
        None => "global",
        Some(v) => v
            .as_str()
            .filter(|&k| matches!(k, "global" | "ip"))
            .ok_or_else(|| format!("listen {listener}: invalid rateLimit.key"))?,
    };
    let max_keys_ok = match (key, rl_val.get("maxKeys")) {
        (_, None) => true,
        ("ip", Some(_)) => opt_u64_ok(rl_val, "maxKeys", 16..=65_536),
        _ => false,
    };
    if !u64_in(rl_val.get("requestsPerSecond"), 1..=u64::MAX)
        || !u64_in(rl_val.get("burst"), 1..=u64::MAX)
        || !max_keys_ok
    {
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
        check_obj_keys(
            r,
            &["prefix", "to", "parse", "auth", "rateLimit"],
            "listen route",
        )?;
        let (pfx, to) = (req_str(r, "prefix", "prefix")?, req_str(r, "to", "to")?);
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
        if let Some(av) = r.get("auth")
            && !matches!(av, JsonVal::Null)
        {
            validate_auth_spec(av, listener)?;
        }
        if let Some(rv) = r.get("rateLimit")
            && !matches!(rv, JsonVal::Null)
        {
            validate_rate_limit_spec(rv, listener)?;
        }
    }
    req_str(&arr[0], "to", "to")
}

fn validate_schedule_spec(
    val: &JsonVal,
    procs: &HashSet<String>,
) -> Result<Vec<(String, String)>, String> {
    let arr = val
        .as_arr()
        .filter(|a| a.len() <= 64)
        .ok_or_else(|| "schedule must hold 0 to 64 entries".to_string())?;
    let mut seen = HashSet::with_capacity(arr.len());
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        check_obj_keys(
            item,
            &["name", "to", "everyMs", "startImmediately"],
            "schedule entry",
        )?;
        let name = req_str(item, "name", "schedule missing name")?;
        let to = req_str(item, "to", "schedule missing to")?;
        let imm_bad = item
            .get("startImmediately")
            .is_some_and(|v| v.as_bool().is_none());
        if name.is_empty()
            || name.bytes().any(|b| b <= 0x1f || b == 0x7f)
            || !seen.insert(name.clone())
            || !procs.contains(&to)
            || !u64_in(item.get("everyMs"), 50..=86_400_000)
            || imm_bad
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
    check_obj_keys(
        val,
        &["maxAgeSeconds", "includeSubDomains"],
        &format!("listen {listener}: hsts"),
    )?;
    if !u64_in(val.get("maxAgeSeconds"), 0..=63_072_000)
        || val
            .get("includeSubDomains")
            .is_some_and(|v| v.as_bool().is_none())
    {
        return Err(format!("listen {listener}: invalid hsts"));
    }
    Ok(())
}

fn validate_auth_spec(val: &JsonVal, listener: &str) -> Result<(), String> {
    let allowed: &[&str] = match val.get("type").and_then(JsonVal::as_str) {
        Some("bearer") => &["type", "env", "prevEnv", "header", "prefix", "stripHeader"],
        Some("hmac-sha256") if val.get("header").is_some() => &[
            "type",
            "header",
            "env",
            "prevEnv",
            "prefix",
            "encoding",
            "stripHeader",
        ],
        _ => return Err(format!("listen {listener}: invalid auth type or header")),
    };
    check_obj_keys(val, allowed, &format!("listen {listener}: auth"))?;
    let env_name = val
        .get("env")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("listen {listener}: invalid auth env"))?;
    if val
        .get("prevEnv")
        .is_some_and(|p| !p.as_str().is_some_and(|s| !s.is_empty() && s != env_name))
        || val
            .get("header")
            .is_some_and(|h| !h.as_str().is_some_and(is_header_token_spec))
        || val.get("prefix").is_some_and(|p| {
            !p.as_str()
                .is_some_and(|s| !s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')))
        })
        || val
            .get("encoding")
            .is_some_and(|e| !matches!(e.as_str(), Some("hex" | "base64")))
        || val
            .get("stripHeader")
            .is_some_and(|s| s.as_bool().is_none())
    {
        return Err(format!("listen {listener}: invalid auth field"));
    }
    Ok(())
}

fn parse_actor_entry(
    name: String,
    p: &JsonVal,
    is_pool: bool,
    base: &Path,
    boxes: &BTreeMap<String, BoxGrantSpec>,
    http: &BTreeMap<String, HttpGrantSpec>,
) -> Result<ActorSpec, String> {
    let role = if is_pool { "pool" } else { "process" };
    let prog_rel = p
        .get("program")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| format!("a {role} is missing program"))?;
    let program = base.join(prog_rel);
    let stem = program
        .file_name()
        .ok_or("invalid program path")?
        .to_string_lossy();
    let kind = stem.strip_suffix(".ts").unwrap_or(&stem).to_string();
    let cap = if is_pool {
        match p.get("cap") {
            None => None,
            Some(v) => Some(v.as_u64().filter(|&c| c >= 1).ok_or("invalid pool cap")?),
        }
    } else {
        None
    };
    let actor_boxes = if is_pool {
        Vec::new()
    } else {
        let bs = string_list(p.get("boxes"), "boxes")?;
        for bx in &bs {
            if !boxes.contains_key(bx) {
                return Err(format!("process {name} names unknown box {bx}"));
            }
        }
        bs
    };
    let actor_http = string_list(p.get("http"), "http")?;
    for ho in &actor_http {
        if !http.contains_key(ho) {
            return Err(format!("{role} {name} names unknown http origin {ho}"));
        }
    }
    let peers = string_list(p.get("peers"), "peers")?;
    let timer = match p.get("timer") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("{role} timer must be boolean"))?,
    };
    let allow_labels = label_list(p.get("allowLabels"), &format!("{role} {name} allowLabels"))?;
    let reply_labels = label_list(p.get("replyLabels"), &format!("{role} {name} replyLabels"))?;
    Ok(ActorSpec {
        name,
        kind,
        program,
        is_pool,
        cap,
        boxes: actor_boxes,
        http: actor_http,
        peers,
        timer,
        allow_labels,
        reply_labels,
    })
}

fn req_str(val: &JsonVal, key: &str, err: &str) -> Result<String, String> {
    val.get(key)
        .and_then(JsonVal::as_str)
        .map(str::to_string)
        .ok_or_else(|| err.to_string())
}

pub fn load_manifest_spec(path: &Path) -> Result<ManifestSpec, String> {
    let raw_bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let content = std::str::from_utf8(&raw_bytes)
        .map_err(|_| format!("{}: manifest is not valid UTF-8", path.display()))?;
    let root = parse_json(content).map_err(|e| format!("{}: {e}", path.display()))?;
    let JsonVal::Obj(_) = &root else {
        return Err(format!(
            "{}: manifest must be a JSON object",
            path.display()
        ));
    };
    let base = path.parent().unwrap_or_else(|| Path::new("."));

    let flags = string_list(root.get("flags"), "flags")?;
    let mut config = Config::default();
    for flag in &flags {
        config
            .set(flag)
            .ok_or_else(|| format!("flags: {flag} is not a flag of tts run"))?;
    }
    if let Some(limits_val) = root.get("limits") {
        check_obj_keys(
            limits_val,
            &[
                "deadline",
                "waiting",
                "snapshotEvery",
                "compactEvery",
                "memory",
                "tasks",
                "cpuWeight",
                "addressSpace",
                "descriptors",
            ],
            "limits",
        )?;
        if let Some(ce) = limits_val.get("compactEvery")
            && !ce.as_u64().is_some_and(|n| (10..=1_000_000).contains(&n))
        {
            return Err("limits.compactEvery must be from 10 to 1000000".to_string());
        }
    }

    let mut boxes = BTreeMap::new();
    let boxes_arr: &[JsonVal] = match root.get("boxes") {
        None => &[],
        Some(v) => v
            .as_arr()
            .ok_or_else(|| format!("{}: boxes must be an array", path.display()))?,
    };
    for b in boxes_arr {
        let name = req_str(b, "name", "a box is missing name")?;
        let lockfile = b
            .get("lockfile")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let allow_labels = label_list(b.get("allowLabels"), &format!("box {name} allowLabels"))?;
        if boxes
            .insert(
                name.clone(),
                BoxGrantSpec {
                    name,
                    lockfile,
                    allow_labels,
                },
            )
            .is_some()
        {
            return Err("duplicate box name in manifest".to_string());
        }
    }

    let mut http = BTreeMap::new();
    if let Some(http_arr) = root.get("http").map(JsonVal::as_arr) {
        let http_arr = http_arr.ok_or("http must be an array")?;
        for h in http_arr {
            let name = req_str(h, "name", "an http entry is missing name")?;
            let origin = req_str(h, "origin", "an http entry is missing origin")?;
            if !opt_u64_ok(h, "timeoutMs", 100..=300_000) {
                return Err(format!(
                    "http {name}: timeoutMs must be a whole number from 100 to 300000"
                ));
            }
            let timeout_ms = h.get("timeoutMs").and_then(JsonVal::as_u64);
            if let Some(ka_val) = h.get("keepAlive") {
                validate_keep_alive_spec(ka_val, &name)?;
            }
            if let Some(retry_val) = h.get("retry") {
                validate_retry_spec(retry_val, &name)?;
            }
            if let Some(cb_val) = h.get("circuitBreaker") {
                validate_circuit_breaker_spec(cb_val, &name)?;
            }
            let tls = if let Some(tls_val) = h.get("tls") {
                if !origin.starts_with("https://") {
                    return Err(format!(
                        "http {name}: tls is only allowed on https:// origins"
                    ));
                }
                let place = format!("http {name}: tls");
                check_obj_keys(tls_val, &["ca", "cert", "key"], &place)?;
                let ca = opt_nonempty_path(tls_val, "ca", base, &place)?;
                let cert = opt_nonempty_path(tls_val, "cert", base, &place)?;
                let key = opt_nonempty_path(tls_val, "key", base, &place)?;
                if cert.is_some() != key.is_some() || (ca.is_none() && cert.is_none()) {
                    return Err(format!("http {name}: invalid tls ca/cert/key combination"));
                }
                Some(HttpTlsSpec { ca, cert, key })
            } else {
                None
            };
            let allow_labels =
                label_list(h.get("allowLabels"), &format!("http {name} allowLabels"))?;
            if http
                .insert(
                    name.clone(),
                    HttpGrantSpec {
                        name,
                        origin,
                        timeout_ms,
                        tls,
                        allow_labels,
                    },
                )
                .is_some()
            {
                return Err("duplicate http entry in manifest".to_string());
            }
        }
    }

    let mut actors = Vec::new();
    let procs_entries: Vec<(String, &JsonVal)> = match root.get("processes") {
        Some(JsonVal::Arr(procs_arr)) => procs_arr
            .iter()
            .map(|p| Ok((req_str(p, "name", "a process is missing name")?, p)))
            .collect::<Result<_, String>>()?,
        Some(JsonVal::Obj(procs_map)) => procs_map.iter().map(|(k, v)| (k.clone(), v)).collect(),
        _ => return Err(format!("{}: missing processes array", path.display())),
    };
    if procs_entries.is_empty() {
        return Err(format!("{}: processes must not be empty", path.display()));
    }
    let mut seen_proc_names = HashSet::new();
    for (name, p) in procs_entries {
        if !seen_proc_names.insert(name.clone()) {
            return Err(format!("two processes are named {name}"));
        }
        actors.push(parse_actor_entry(name, p, false, base, &boxes, &http)?);
    }

    if let Some(pools_val) = root.get("pools") {
        for p in pools_val.as_arr().ok_or("pools must be an array")? {
            let name = req_str(p, "name", "a pool is missing name")?;
            actors.push(parse_actor_entry(name, p, true, base, &boxes, &http)?);
        }
    }

    let mut listen = Vec::new();
    if let Some(listen_val) = root.get("listen") {
        for l in listen_val.as_arr().ok_or("listen must be an array")? {
            let name = req_str(l, "name", "listen missing name")?;
            let bind = req_str(l, "bind", "listen missing bind")?;
            let mode = l.get("mode").and_then(JsonVal::as_str).unwrap_or("http");
            let has_any = |keys: &[&str]| keys.iter().any(|k| l.get(k).is_some());
            let to = match mode {
                "http" if !has_any(&["path", "allowedOrigins"]) && parse_field_ok(l) => {
                    let top_to = l
                        .get("to")
                        .map(|v| {
                            v.as_str()
                                .filter(|s| seen_proc_names.contains(*s))
                                .map(str::to_string)
                                .ok_or_else(|| format!("listen {name}: invalid to"))
                        })
                        .transpose()?;
                    let route_to = l
                        .get("routes")
                        .map(|rv| validate_routes_spec(rv, &seen_proc_names, &name))
                        .transpose()?;
                    top_to
                        .or(route_to)
                        .ok_or_else(|| format!("listen {name} missing to or routes"))?
                }
                "mcp" if !has_any(&["to", "routes", "parse", "cors"]) => String::new(),
                "admin"
                    if !has_any(&[
                        "to",
                        "routes",
                        "parse",
                        "path",
                        "allowedOrigins",
                        "cors",
                        "rateLimit",
                        "maxBodyBytes",
                    ]) =>
                {
                    String::new()
                }
                _ => return Err("invalid listen mode or listener field".to_string()),
            };
            if !opt_u64_ok(l, "maxBodyBytes", 1..=(config.line as u64)) {
                return Err(format!("listen {name}: invalid maxBodyBytes"));
            }
            if let Some(auth_val) = l.get("auth") {
                validate_auth_spec(auth_val, &name)?;
            }
            for fld in ["allowCidrs", "trustedProxies"] {
                if let Some(v) = l.get(fld) {
                    validate_cidr_list_spec(v, fld, &name)?;
                }
            }
            if let Some(cors_val) = l.get("cors") {
                validate_cors_spec(cors_val, &name)?;
            }
            if let Some(rl_val) = l.get("rateLimit") {
                validate_rate_limit_spec(rl_val, &name)?;
            }
            let tls = if let Some(tls_val) = l.get("tls") {
                let place = format!("listen {name}: tls");
                check_obj_keys(tls_val, &["cert", "key", "clientCa"], &place)?;
                Some(ListenTlsSpec {
                    cert: opt_nonempty_path(tls_val, "cert", base, &place)?
                        .ok_or_else(|| format!("{place}.cert is required"))?,
                    key: opt_nonempty_path(tls_val, "key", base, &place)?
                        .ok_or_else(|| format!("{place}.key is required"))?,
                    client_ca: opt_nonempty_path(tls_val, "clientCa", base, &place)?,
                })
            } else {
                None
            };
            if let Some(hsts_val) = l.get("hsts") {
                validate_hsts_spec(hsts_val, tls.is_some(), &name)?;
            }
            listen.push(ListenGrantSpec {
                name,
                bind,
                to,
                tls,
            });
        }
    }

    let schedule = match root.get("schedule") {
        None => Vec::new(),
        Some(sv) => validate_schedule_spec(sv, &seen_proc_names)?,
    };

    Ok(ManifestSpec {
        path: path.to_path_buf(),
        raw_bytes,
        flags,
        config,
        actors,
        boxes,
        http,
        listen,
        schedule,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{
        is_exact_origin_spec, parse_json, validate_cidr_list_spec, validate_circuit_breaker_spec,
        validate_cors_spec, validate_hsts_spec, validate_retry_spec, validate_routes_spec,
        validate_schedule_spec,
    };

    #[test]
    fn validates_exact_origins_cors_retry_and_hsts_specs() {
        assert!(is_exact_origin_spec("https://app.example.com"));
        assert!(is_exact_origin_spec("http://localhost:3000"));
        assert!(is_exact_origin_spec("http://[::1]:8080"));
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

        let ok = parse_json(
            r#"{"allowedOrigins":["https://app.example.com"],"allowedMethods":["GET","POST"],"allowedHeaders":[],"maxAgeSeconds":600}"#,
        )
        .unwrap();
        assert!(validate_cors_spec(&ok, "api").is_ok());

        for bad_cors in [
            r#"{}"#,
            r#"{"allowedOrigins":[]}"#,
            r#"{"allowedOrigins":["https://a.com"],"extra":1}"#,
            r#"{"allowedOrigins":["https://a.com"],"allowedMethods":["TRACE"]}"#,
            r#"{"allowedOrigins":["https://a.com"],"allowedHeaders":["bad hdr"]}"#,
            r#"{"allowedOrigins":["https://a.com"],"maxAgeSeconds":86401}"#,
        ] {
            let v = parse_json(bad_cors).unwrap();
            assert!(validate_cors_spec(&v, "api").is_err(), "{bad_cors}");
        }

        let ok_retry = parse_json(
            r#"{"maxAttempts":4,"initialBackoffMs":20,"maxBackoffMs":500,"retryStatuses":[408,429,500,502,503,504]}"#,
        )
        .unwrap();
        assert!(validate_retry_spec(&ok_retry, "up").is_ok());
        for bad_retry in [
            r#"true"#,
            r#"{}"#,
            r#"{"maxAttempts":1}"#,
            r#"{"maxAttempts":6}"#,
            r#"{"maxAttempts":3,"initialBackoffMs":9}"#,
            r#"{"maxAttempts":3,"maxBackoffMs":20}"#,
            r#"{"maxAttempts":3,"retryStatuses":[]}"#,
            r#"{"maxAttempts":3,"retryStatuses":[503,503]}"#,
            r#"{"maxAttempts":3,"retryStatuses":[200]}"#,
            r#"{"maxAttempts":3,"extra":1}"#,
        ] {
            let v = parse_json(bad_retry).unwrap();
            assert!(validate_retry_spec(&v, "up").is_err(), "{bad_retry}");
        }

        assert!(validate_hsts_spec(&parse_json("true").unwrap(), true, "api").is_ok());
        assert!(validate_hsts_spec(&parse_json("false").unwrap(), false, "api").is_err());
        assert!(
            validate_hsts_spec(
                &parse_json(r#"{"maxAgeSeconds":0,"includeSubDomains":true}"#).unwrap(),
                true,
                "api"
            )
            .is_ok()
        );
        for bad_hsts in [
            r#"{}"#,
            r#"{"maxAgeSeconds":63072001}"#,
            r#"{"maxAgeSeconds":10,"includeSubDomains":1}"#,
            r#"{"maxAgeSeconds":10,"preload":true}"#,
        ] {
            let v = parse_json(bad_hsts).unwrap();
            assert!(validate_hsts_spec(&v, true, "api").is_err(), "{bad_hsts}");
        }

        assert!(
            validate_circuit_breaker_spec(
                &parse_json(r#"{"failureThreshold":3,"resetTimeoutMs":250,"halfOpenMaxCalls":2}"#)
                    .unwrap(),
                "svc"
            )
            .is_ok()
        );
        for bad_cb in [
            r#"{}"#,
            r#"{"failureThreshold":0,"resetTimeoutMs":250}"#,
            r#"{"failureThreshold":101,"resetTimeoutMs":250}"#,
            r#"{"failureThreshold":2,"resetTimeoutMs":99}"#,
            r#"{"failureThreshold":2,"resetTimeoutMs":300001}"#,
            r#"{"failureThreshold":2,"resetTimeoutMs":250,"halfOpenMaxCalls":0}"#,
            r#"{"failureThreshold":2,"resetTimeoutMs":250,"halfOpenMaxCalls":11}"#,
            r#"{"failureThreshold":2,"resetTimeoutMs":250,"extra":1}"#,
        ] {
            let v = parse_json(bad_cb).unwrap();
            assert!(
                validate_circuit_breaker_spec(&v, "svc").is_err(),
                "{bad_cb}"
            );
        }

        assert!(
            validate_cidr_list_spec(
                &parse_json(r#"["127.0.0.1/32","::1/128"]"#).unwrap(),
                "allowCidrs",
                "api",
            )
            .is_ok()
        );
        for bad_cidrs in [
            r#"[]"#,
            r#"["127.0.0.1"]"#,
            r#"["999.0.0.1/24"]"#,
            r#"["127.0.0.1/33"]"#,
            r#"["::1/129"]"#,
        ] {
            let v = parse_json(bad_cidrs).unwrap();
            assert!(
                validate_cidr_list_spec(&v, "trustedProxies", "api").is_err(),
                "{bad_cidrs}"
            );
        }

        let procs: HashSet<String> = ["wh".to_string(), "api".to_string()].into_iter().collect();
        assert_eq!(
            validate_routes_spec(
                &parse_json(
                    r#"[{"prefix":"/","to":"wh","auth":null,"rateLimit":null},{"prefix":"/api","to":"api","parse":"json","auth":{"type":"hmac-sha256","header":"x-sig","env":"S"},"rateLimit":{"requestsPerSecond":2,"burst":4,"key":"ip","maxKeys":32}}]"#
                )
                .unwrap(),
                &procs,
                "edge",
            )
            .unwrap(),
            "wh"
        );
        for bad_routes in [
            r#"[]"#,
            r#"[{"prefix":"api","to":"api"}]"#,
            r#"[{"prefix":"/api/","to":"api"}]"#,
            r#"[{"prefix":"/api?x=1","to":"api"}]"#,
            r#"[{"prefix":"/api","to":"api"},{"prefix":"/api","to":"wh"}]"#,
            r#"[{"prefix":"/api","to":"missing"}]"#,
            r#"[{"prefix":"/api","to":"api","parse":"xml"}]"#,
            r#"[{"prefix":"/api","to":"api","auth":true}]"#,
            r#"[{"prefix":"/api","to":"api","auth":{"type":"bogus","env":"S"}}]"#,
            r#"[{"prefix":"/api","to":"api","rateLimit":false}]"#,
            r#"[{"prefix":"/api","to":"api","rateLimit":{"requestsPerSecond":0,"burst":1}}]"#,
            r#"[{"prefix":"/api","to":"api","rateLimit":{"requestsPerSecond":1,"burst":1,"maxKeys":32}}]"#,
            r#"[{"prefix":"/api","to":"api","extra":1}]"#,
        ] {
            let v = parse_json(bad_routes).unwrap();
            assert!(
                validate_routes_spec(&v, &procs, "edge").is_err(),
                "{bad_routes}"
            );
        }

        assert!(
            validate_schedule_spec(&parse_json("[]").unwrap(), &procs)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            validate_schedule_spec(
                &parse_json(
                    r#"[{"name":"hb","to":"wh","everyMs":50,"startImmediately":true},{"name":"job","to":"api","everyMs":86400000}]"#
                )
                .unwrap(),
                &procs,
            )
            .unwrap()
            .len(),
            2
        );
        for bad_sched in [
            r#"{}"#,
            r#"[{"name":"","to":"wh","everyMs":50}]"#,
            r#"[{"name":"a\u007fb","to":"wh","everyMs":50}]"#,
            r#"[{"name":"hb","to":"wh","everyMs":50},{"name":"hb","to":"api","everyMs":50}]"#,
            r#"[{"name":"hb","to":"missing","everyMs":50}]"#,
            r#"[{"name":"hb","to":"wh","everyMs":49}]"#,
            r#"[{"name":"hb","to":"wh","everyMs":86400001}]"#,
            r#"[{"name":"hb","to":"wh","everyMs":50,"startImmediately":1}]"#,
            r#"[{"name":"hb","to":"wh","everyMs":50,"unknown":true}]"#,
        ] {
            let v = parse_json(bad_sched).unwrap();
            assert!(validate_schedule_spec(&v, &procs).is_err(), "{bad_sched}");
        }
    }
}
