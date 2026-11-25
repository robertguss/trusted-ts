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
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                let mut items = Vec::new();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                loop {
                    items.push(self.parse_value(depth + 1)?);
                    self.skip_ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(JsonVal::Arr(items));
                        }
                        _ => return Err("expected ',' or ']' in JSON array".to_string()),
                    }
                }
            }
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                let mut entries = Vec::new();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(entries));
                }
                loop {
                    self.skip_ws();
                    if self.bytes.get(self.pos) != Some(&b'"') {
                        return Err("expected string key in JSON object".to_string());
                    }
                    let key = self.parse_string()?;
                    self.skip_ws();
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return Err("expected ':' after object key".to_string());
                    }
                    self.pos += 1;
                    let val = self.parse_value(depth + 1)?;
                    entries.push((key, val));
                    self.skip_ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(JsonVal::Obj(entries));
                        }
                        _ => return Err("expected ',' or '}' in JSON object".to_string()),
                    }
                }
            }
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
                let num: f64 = raw
                    .parse()
                    .map_err(|_| format!("invalid JSON number {raw}"))?;
                Ok(JsonVal::Num(num))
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
                match esc {
                    b'"' => units.push(b'"' as u16),
                    b'\\' => units.push(b'\\' as u16),
                    b'/' => units.push(b'/' as u16),
                    b'b' => units.push(0x08),
                    b'f' => units.push(0x0c),
                    b'n' => units.push(b'\n' as u16),
                    b'r' => units.push(b'\r' as u16),
                    b't' => units.push(b'\t' as u16),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("short \\u escape".to_string());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| "invalid \\u escape".to_string())?;
                        let code = u16::from_str_radix(hex, 16)
                            .map_err(|_| "invalid \\u hex digits".to_string())?;
                        self.pos += 4;
                        units.push(code);
                    }
                    _ => return Err("invalid escape character in JSON string".to_string()),
                }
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
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'a'..=b'z'
            )
        })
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

fn validate_cors_spec(cors_val: &JsonVal, listener: &str) -> Result<(), String> {
    let JsonVal::Obj(entries) = cors_val else {
        return Err(format!("listen {listener}: cors must be an object"));
    };
    let allowed_keys = [
        "allowedOrigins",
        "allowedMethods",
        "allowedHeaders",
        "maxAgeSeconds",
    ];
    if let Some((unknown, _)) = entries
        .iter()
        .find(|(k, _)| !allowed_keys.contains(&k.as_str()))
    {
        return Err(format!("listen {listener}: cors has unknown key {unknown}"));
    }
    let origins = cors_val
        .get("allowedOrigins")
        .ok_or_else(|| format!("listen {listener}: cors missing allowedOrigins"))?;
    let origins_list = string_list(
        Some(origins),
        &format!("listen {listener} cors.allowedOrigins"),
    )?;
    if origins_list.is_empty() || !origins_list.iter().all(|o| is_exact_origin_spec(o)) {
        return Err(format!(
            "listen {listener}: cors.allowedOrigins must hold one or more exact http(s) origins"
        ));
    }
    if let Some(methods_val) = cors_val.get("allowedMethods") {
        let methods = string_list(
            Some(methods_val),
            &format!("listen {listener} cors.allowedMethods"),
        )?;
        const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
        if methods.is_empty() || !methods.iter().all(|m| METHODS.contains(&m.as_str())) {
            return Err(format!(
                "listen {listener}: cors.allowedMethods must hold valid HTTP methods"
            ));
        }
    }
    if let Some(hdrs_val) = cors_val.get("allowedHeaders") {
        let hdrs = string_list(
            Some(hdrs_val),
            &format!("listen {listener} cors.allowedHeaders"),
        )?;
        if !hdrs.iter().all(|h| is_header_token_spec(h)) {
            return Err(format!(
                "listen {listener}: cors.allowedHeaders must hold valid HTTP header tokens"
            ));
        }
    }
    if let Some(age_val) = cors_val.get("maxAgeSeconds")
        && age_val.as_u64().is_none_or(|n| n > 86_400)
    {
        return Err(format!(
            "listen {listener}: cors.maxAgeSeconds must be a whole number from 0 to 86400"
        ));
    }
    Ok(())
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

    let mut boxes = BTreeMap::new();
    let boxes_arr: &[JsonVal] = match root.get("boxes") {
        None => &[],
        Some(v) => v
            .as_arr()
            .ok_or_else(|| format!("{}: boxes must be an array", path.display()))?,
    };
    for b in boxes_arr {
        let name = b
            .get("name")
            .and_then(JsonVal::as_str)
            .ok_or("a box is missing name")?
            .to_string();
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
            let name = h
                .get("name")
                .and_then(JsonVal::as_str)
                .ok_or("an http entry is missing name")?
                .to_string();
            let origin = h
                .get("origin")
                .and_then(JsonVal::as_str)
                .ok_or("an http entry is missing origin")?
                .to_string();
            let timeout_ms = match h.get("timeoutMs") {
                None => None,
                Some(t_val) => Some(
                    t_val
                        .as_u64()
                        .filter(|&n| (100..=300_000).contains(&n))
                        .ok_or_else(|| {
                            format!(
                                "http {name}: timeoutMs must be a whole number from 100 to 300000"
                            )
                        })?,
                ),
            };
            let tls = match h.get("tls") {
                None => None,
                Some(tls_val) => {
                    if !origin.starts_with("https://") {
                        return Err(format!(
                            "http {name}: tls is only allowed on https:// origins"
                        ));
                    }
                    let JsonVal::Obj(entries) = tls_val else {
                        return Err(format!("http {name}: tls must be an object"));
                    };
                    if let Some((unknown, _)) = entries
                        .iter()
                        .find(|(k, _)| k != "ca" && k != "cert" && k != "key")
                    {
                        return Err(format!("http {name}: tls has unknown key {unknown}"));
                    }
                    let opt_p = |key: &str| -> Result<Option<PathBuf>, String> {
                        let Some(v) = tls_val.get(key) else {
                            return Ok(None);
                        };
                        let s = v.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                            format!("http {name}: tls.{key} must be a non-empty string")
                        })?;
                        Ok(Some(base.join(s)))
                    };
                    let ca = opt_p("ca")?;
                    let cert = opt_p("cert")?;
                    let key = opt_p("key")?;
                    if cert.is_some() != key.is_some() {
                        return Err(format!(
                            "http {name}: tls.cert and tls.key must be specified together"
                        ));
                    }
                    if ca.is_none() && cert.is_none() {
                        return Err(format!(
                            "http {name}: tls must specify ca and/or cert and key"
                        ));
                    }
                    Some(HttpTlsSpec { ca, cert, key })
                }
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
        Some(JsonVal::Arr(procs_arr)) => {
            let mut out = Vec::with_capacity(procs_arr.len());
            for p in procs_arr {
                let name = p
                    .get("name")
                    .and_then(JsonVal::as_str)
                    .ok_or("a process is missing name")?
                    .to_string();
                out.push((name, p));
            }
            out
        }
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
        let prog_rel = p
            .get("program")
            .and_then(JsonVal::as_str)
            .ok_or("a process is missing program")?;
        let program = base.join(prog_rel);
        let stem = program
            .file_name()
            .ok_or("invalid program path")?
            .to_string_lossy();
        let kind = stem.strip_suffix(".ts").unwrap_or(&stem).to_string();
        let proc_boxes = string_list(p.get("boxes"), "boxes")?;
        for bx in &proc_boxes {
            if !boxes.contains_key(bx) {
                return Err(format!("process {name} names unknown box {bx}"));
            }
        }
        let proc_http = string_list(p.get("http"), "http")?;
        for ho in &proc_http {
            if !http.contains_key(ho) {
                return Err(format!("process {name} names unknown http origin {ho}"));
            }
        }
        let peers = string_list(p.get("peers"), "peers")?;
        let timer = match p.get("timer") {
            None => false,
            Some(v) => v.as_bool().ok_or("process timer must be boolean")?,
        };
        let allow_labels =
            label_list(p.get("allowLabels"), &format!("process {name} allowLabels"))?;
        let reply_labels =
            label_list(p.get("replyLabels"), &format!("process {name} replyLabels"))?;
        actors.push(ActorSpec {
            name,
            kind,
            program,
            is_pool: false,
            cap: None,
            boxes: proc_boxes,
            http: proc_http,
            peers,
            timer,
            allow_labels,
            reply_labels,
        });
    }

    if let Some(pools_val) = root.get("pools") {
        let pools_arr = pools_val.as_arr().ok_or("pools must be an array")?;
        for p in pools_arr {
            let name = p
                .get("name")
                .and_then(JsonVal::as_str)
                .ok_or("a pool is missing name")?
                .to_string();
            let prog_rel = p
                .get("program")
                .and_then(JsonVal::as_str)
                .ok_or("a pool is missing program")?;
            let program = base.join(prog_rel);
            let stem = program
                .file_name()
                .ok_or("invalid pool program path")?
                .to_string_lossy();
            let kind = stem.strip_suffix(".ts").unwrap_or(&stem).to_string();
            let cap = match p.get("cap") {
                None => None,
                Some(v) => Some(v.as_u64().filter(|&c| c >= 1).ok_or("invalid pool cap")?),
            };
            let pool_http = string_list(p.get("http"), "http")?;
            for ho in &pool_http {
                if !http.contains_key(ho) {
                    return Err(format!("pool {name} names unknown http origin {ho}"));
                }
            }
            let peers = string_list(p.get("peers"), "peers")?;
            let timer = match p.get("timer") {
                None => false,
                Some(v) => v.as_bool().ok_or("pool timer must be boolean")?,
            };
            let allow_labels =
                label_list(p.get("allowLabels"), &format!("pool {name} allowLabels"))?;
            let reply_labels =
                label_list(p.get("replyLabels"), &format!("pool {name} replyLabels"))?;
            actors.push(ActorSpec {
                name,
                kind,
                program,
                is_pool: true,
                cap,
                boxes: Vec::new(),
                http: pool_http,
                peers,
                timer,
                allow_labels,
                reply_labels,
            });
        }
    }

    let mut listen = Vec::new();
    if let Some(listen_val) = root.get("listen") {
        let listen_arr = listen_val.as_arr().ok_or("listen must be an array")?;
        for l in listen_arr {
            let name = l
                .get("name")
                .and_then(JsonVal::as_str)
                .ok_or("listen missing name")?
                .to_string();
            let bind = l
                .get("bind")
                .and_then(JsonVal::as_str)
                .ok_or("listen missing bind")?
                .to_string();
            let mode = l.get("mode").and_then(JsonVal::as_str).unwrap_or("http");
            let to = match mode {
                "http" if l.get("path").is_none() && l.get("allowedOrigins").is_none() => l
                    .get("to")
                    .and_then(JsonVal::as_str)
                    .ok_or("listen missing to")?
                    .to_string(),
                "mcp"
                    if l.get("to").is_none()
                        && l.get("parse").is_none()
                        && l.get("cors").is_none() =>
                {
                    String::new()
                }
                "admin"
                    if l.get("to").is_none()
                        && l.get("parse").is_none()
                        && l.get("path").is_none()
                        && l.get("allowedOrigins").is_none()
                        && l.get("cors").is_none()
                        && l.get("rateLimit").is_none() =>
                {
                    String::new()
                }
                _ => return Err("invalid listen mode or listener field".to_string()),
            };
            if let Some(cors_val) = l.get("cors") {
                validate_cors_spec(cors_val, &name)?;
            }
            if let Some(rl_val) = l.get("rateLimit") {
                let JsonVal::Obj(entries) = rl_val else {
                    return Err(format!("listen {name}: rateLimit must be an object"));
                };
                if let Some((unknown, _)) = entries
                    .iter()
                    .find(|(k, _)| k != "requestsPerSecond" && k != "burst")
                {
                    return Err(format!(
                        "listen {name}: rateLimit has unknown key {unknown}"
                    ));
                }
                let _ = rl_val
                    .get("requestsPerSecond")
                    .and_then(JsonVal::as_u64)
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| {
                        format!(
                            "listen {name}: rateLimit.requestsPerSecond must be a whole number >= 1"
                        )
                    })?;
                let _ = rl_val
                    .get("burst")
                    .and_then(JsonVal::as_u64)
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| {
                        format!("listen {name}: rateLimit.burst must be a whole number >= 1")
                    })?;
            }
            let tls = match l.get("tls") {
                None => None,
                Some(tls_val) => {
                    let JsonVal::Obj(entries) = tls_val else {
                        return Err(format!("listen {name}: tls must be an object"));
                    };
                    if let Some((unknown, _)) = entries
                        .iter()
                        .find(|(k, _)| k != "cert" && k != "key" && k != "clientCa")
                    {
                        return Err(format!("listen {name}: tls has unknown key {unknown}"));
                    }
                    let cert = tls_val
                        .get("cert")
                        .and_then(JsonVal::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            format!("listen {name}: tls.cert must be a non-empty string")
                        })?;
                    let key = tls_val
                        .get("key")
                        .and_then(JsonVal::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            format!("listen {name}: tls.key must be a non-empty string")
                        })?;
                    let client_ca = match tls_val.get("clientCa") {
                        None => None,
                        Some(ca_val) => {
                            let ca =
                                ca_val.as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
                                    format!(
                                        "listen {name}: tls.clientCa must be a non-empty string"
                                    )
                                })?;
                            Some(base.join(ca))
                        }
                    };
                    Some(ListenTlsSpec {
                        cert: base.join(cert),
                        key: base.join(key),
                        client_ca,
                    })
                }
            };
            listen.push(ListenGrantSpec {
                name,
                bind,
                to,
                tls,
            });
        }
    }

    Ok(ManifestSpec {
        path: path.to_path_buf(),
        raw_bytes,
        flags,
        config,
        actors,
        boxes,
        http,
        listen,
    })
}

#[cfg(test)]
mod tests {
    use super::{is_exact_origin_spec, parse_json, validate_cors_spec};

    #[test]
    fn validates_exact_origins_and_cors_spec() {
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
    }
}
