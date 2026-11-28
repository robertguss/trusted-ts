//! Minimal zero-dependency JSON value model and parser for `tts sim` and `tts prove`.

use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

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

    pub(super) fn req_str(&self, key: &str, err: &str) -> Result<String, String> {
        self.get(key)
            .and_then(JsonVal::as_str)
            .map(str::to_string)
            .ok_or_else(|| err.to_string())
    }

    pub(super) fn opt_arr(
        &self,
        key: &str,
        err: impl FnOnce() -> String,
    ) -> Result<&[JsonVal], String> {
        self.get(key)
            .map_or(Ok(&[]), |v| v.as_arr().ok_or_else(err))
    }

    pub(super) fn check_keys(&self, allowed: &str, place: &str) -> Result<(), String> {
        let JsonVal::Obj(entries) = self else {
            return Err(format!("{place} must be an object"));
        };
        if let Some((k, _)) = entries
            .iter()
            .find(|(k, _)| !allowed.split(' ').any(|a| a == k))
        {
            return Err(format!("{place} has unknown key {k}"));
        }
        Ok(())
    }

    pub(super) fn u64_ok(&self, key: &str, req: bool, r: RangeInclusive<u64>) -> bool {
        match self.get(key) {
            None => !req,
            Some(v) => v.as_u64().is_some_and(|n| r.contains(&n)),
        }
    }

    pub(super) fn check_spec(
        &self,
        keys: &str,
        place: &str,
        u64s: &[(&str, bool, RangeInclusive<u64>)],
        bools: &[&str],
        err: impl FnOnce() -> String,
    ) -> Result<(), String> {
        self.check_keys(keys, place)?;
        if u64s
            .iter()
            .all(|(k, req, r)| self.u64_ok(k, *req, r.clone()))
            && bools.iter().all(|k| self.opt_bool_ok(k))
        {
            Ok(())
        } else {
            Err(err())
        }
    }

    pub(super) fn opt_bool_ok(&self, key: &str) -> bool {
        self.get(key).is_none_or(|v| v.as_bool().is_some())
    }

    pub(super) fn opt_str_ok(&self, key: &str, pred: impl FnOnce(&str) -> bool) -> bool {
        self.get(key).is_none_or(|v| v.as_str().is_some_and(pred))
    }

    pub(super) fn opt_path(
        &self,
        key: &str,
        base: &Path,
        place: &str,
    ) -> Result<Option<PathBuf>, String> {
        self.get(key)
            .map(|v| {
                v.as_str()
                    .filter(|s| !s.is_empty())
                    .map(|s| base.join(s))
                    .ok_or_else(|| format!("{place}.{key} must be a non-empty string"))
            })
            .transpose()
    }

    pub(super) fn check_opt(
        &self,
        key: &str,
        f: impl FnOnce(&JsonVal) -> Result<(), String>,
    ) -> Result<(), String> {
        self.get(key).map_or(Ok(()), f)
    }

    pub(super) fn check_opt_non_null(
        &self,
        key: &str,
        f: impl FnOnce(&JsonVal) -> Result<(), String>,
    ) -> Result<(), String> {
        self.get(key)
            .filter(|v| !matches!(v, JsonVal::Null))
            .map_or(Ok(()), f)
    }

    pub(super) fn has_any(&self, keys: &str) -> bool {
        keys.split(' ').any(|k| self.get(k).is_some())
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn eat_word(&mut self, word: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(val)
        } else {
            Err("invalid JSON token".to_string())
        }
    }

    fn parse_seq<T>(
        &mut self,
        close: u8,
        err: &str,
        mut f: impl FnMut(&mut Self) -> Result<T, String>,
    ) -> Result<Vec<T>, String> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.bytes.get(self.pos) == Some(&close) {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(f(self)?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(&c) if c == close => {
                    self.pos += 1;
                    return Ok(items);
                }
                _ => return Err(err.to_string()),
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 64 {
            return Err("JSON exceeds maximum nesting depth".to_string());
        }
        self.skip_ws();
        let &b = self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "unexpected end of JSON".to_string())?;
        match b {
            b'n' => self.eat_word(b"null", JsonVal::Null),
            b't' => self.eat_word(b"true", JsonVal::Bool(true)),
            b'f' => self.eat_word(b"false", JsonVal::Bool(false)),
            b'"' => self.parse_string().map(JsonVal::Str),
            b'[' => self
                .parse_seq(b']', "expected ',' or ']' in JSON array", |p| {
                    p.parse_value(depth + 1)
                })
                .map(JsonVal::Arr),
            b'{' => self
                .parse_seq(b'}', "expected ',' or '}' in JSON object", |p| {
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
                self.pos += usize::from(b == b'-');
                while matches!(
                    self.bytes.get(self.pos),
                    Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                ) {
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
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(String::from_utf16_lossy(&units));
            }
            if b == b'\\' {
                self.pos += 1;
                let &esc = self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
                self.pos += 1;
                let unit = match esc {
                    b'"' | b'\\' | b'/' => u16::from(esc),
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => u16::from(b'\n'),
                    b'r' => u16::from(b'\r'),
                    b't' => u16::from(b'\t'),
                    b'u' => {
                        let s = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .and_then(|raw| std::str::from_utf8(raw).ok())
                            .ok_or_else(|| "invalid \\u escape".to_string())?;
                        self.pos += 4;
                        u16::from_str_radix(s, 16)
                            .map_err(|_| "invalid \\u hex digits".to_string())?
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
