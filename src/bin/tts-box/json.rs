use std::collections::HashSet;
use std::ops::RangeInclusive;

use tts::runtime::json::{Bad, Reader};
use tts_kernel::MAX_ID;

pub const DEPTH: usize = 64;

pub struct Json<'a> {
    pub raw: &'a str,
    pub kind: Kind<'a>,
}

pub enum Kind<'a> {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Json<'a>>),
    Object(Vec<(String, Json<'a>)>),
}

fn read<'a>(text: &'a str, reader: &mut Reader<'a>, depth: usize) -> Result<Json<'a>, Bad> {
    let first = reader.peek().ok_or(Bad)?;
    let start = reader.at();
    let kind = match first {
        b'{' => {
            let mut entries: Vec<(String, Json)> = Vec::new();
            let mut more = reader.opens(b'{', b'}', depth)?;
            while more {
                reader.string()?;
                let key = String::from_utf16_lossy(&reader.units);
                reader.eat(b':')?;
                let value = read(text, reader, depth + 1)?;
                match entries.iter_mut().find(|(held, _)| *held == key) {
                    Some(entry) => entry.1 = value,
                    None => entries.push((key, value)),
                }
                more = reader.more(b'}')?;
            }
            Kind::Object(entries)
        }
        b'[' => {
            let mut items = Vec::new();
            let mut more = reader.opens(b'[', b']', depth)?;
            while more {
                items.push(read(text, reader, depth + 1)?);
                more = reader.more(b']')?;
            }
            Kind::Array(items)
        }
        b'"' => {
            reader.string()?;
            Kind::String(String::from_utf16_lossy(&reader.units))
        }
        b't' | b'f' | b'n' => {
            reader.value(depth, &mut None)?;
            match first {
                b't' => Kind::Bool(true),
                b'f' => Kind::Bool(false),
                _ => Kind::Null,
            }
        }
        _ => Kind::Number(reader.number()?),
    };
    Ok(Json {
        raw: &text[start..reader.at()],
        kind,
    })
}

pub fn quoted(text: &str) -> String {
    let mut out = String::from('"');
    for ch in text.chars() {
        match ch {
            '"' | '\\' => out.extend(['\\', ch]),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn clipped(line: &[u8], depth: usize) -> Option<Vec<u8>> {
    let (mut level, mut deepest) = (0_usize, 0);
    let (mut quoted, mut escaped) = (false, false);
    let mut kept = Vec::new();
    for &byte in line {
        let outer = level;
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'{' | b'[' if !quoted => level += 1,
            b'}' | b']' if !quoted => level = level.saturating_sub(1),
            _ => {}
        }
        deepest = deepest.max(level);
        match (outer, level) {
            (0 | 1, 0 | 1) => kept.push(byte),
            (1, 2) => kept.extend(b"null"),
            _ => {}
        }
    }
    (deepest > depth).then_some(kept)
}

pub(crate) fn valid_nested(text: &str) -> bool {
    fn validate(text: &str) -> Result<(), Bad> {
        let mut reader = Reader::new(text, 1);
        let mut closes = Vec::new();
        loop {
            match reader.peek().ok_or(Bad)? {
                open @ (b'{' | b'[') => {
                    let close = if open == b'{' { b'}' } else { b']' };
                    if reader.opens(open, close, 1)? {
                        closes.push(close);
                        if close == b'}' {
                            reader.string()?;
                            reader.eat(b':')?;
                        }
                        continue;
                    }
                }
                _ => {
                    reader.value(1, &mut None)?;
                }
            }
            loop {
                let Some(&close) = closes.last() else {
                    return reader.finished().then_some(()).ok_or(Bad);
                };
                if reader.more(close)? {
                    if close == b'}' {
                        reader.string()?;
                        reader.eat(b':')?;
                    }
                    break;
                }
                closes.pop();
            }
        }
    }
    validate(text).is_ok()
}

pub fn fits(text: &str, depth: usize) -> bool {
    Reader::new(text, depth).value(1, &mut None).is_ok()
}

impl<'a> Json<'a> {
    pub fn parse(text: &'a str, depth: usize) -> Option<Json<'a>> {
        let mut reader = Reader::new(text, depth);
        let json = read(text, &mut reader, 1).ok()?;
        reader.finished().then_some(json)
    }

    pub fn entries(&self) -> &[(String, Json<'a>)] {
        match &self.kind {
            Kind::Object(entries) => entries,
            _ => &[],
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json<'a>> {
        self.entries()
            .iter()
            .find(|(held, _)| held == key)
            .map(|(_, v)| v)
    }

    pub fn text(&self) -> Option<&str> {
        match &self.kind {
            Kind::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn items(&self) -> Option<&[Json<'a>]> {
        match &self.kind {
            Kind::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn whole(&self) -> Option<u64> {
        match self.kind {
            Kind::Number(n) if n >= 0.0 && n.fract() == 0.0 && n <= MAX_ID => Some(n as u64),
            _ => None,
        }
    }
}

pub(crate) fn object<'j, 'a>(
    json: &'j Json<'a>,
    place: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<&'j Json<'a>, String> {
    if !matches!(json.kind, Kind::Object(_)) {
        return Err(format!("{place} must be an object"));
    }
    if let Some(missing) = required.iter().find(|k| json.get(k).is_none()) {
        return Err(format!("{place} has no {missing}"));
    }
    match json
        .entries()
        .iter()
        .find(|(k, _)| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        Some((k, _)) => Err(format!("{place} has the unknown key {k}")),
        None => Ok(json),
    }
}

pub(crate) fn text(json: &Json, place: &str) -> Result<String, String> {
    json.text()
        .map(str::to_string)
        .ok_or_else(|| format!("{place} must be a string"))
}

pub(crate) fn req_text(obj: &Json, key: &str, place: &str) -> Result<String, String> {
    text(obj.get(key).ok_or_else(|| format!("missing {key}"))?, place)
}

pub(crate) fn list<'j, 'a>(json: &'j Json<'a>, place: &str) -> Result<&'j [Json<'a>], String> {
    json.items()
        .ok_or_else(|| format!("{place} must be an array"))
}

pub(crate) fn texts(json: &Json, place: &str) -> Result<Vec<String>, String> {
    list(json, place)?.iter().map(|i| text(i, place)).collect()
}

pub(crate) fn whole(json: &Json, place: &str) -> Result<u64, String> {
    json.whole()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("{place} must be a whole number above 0"))
}

pub(crate) fn req_whole(obj: &Json, key: &str, place: &str) -> Result<u64, String> {
    whole(obj.get(key).ok_or_else(|| format!("missing {key}"))?, place)
}

pub(crate) fn count(json: Option<&Json>, place: &str, default: u64) -> Result<u64, String> {
    json.map_or(Ok(default), |j| whole(j, place))
}

pub(crate) fn bool_opt(json: Option<&Json>, place: &str, default: bool) -> Result<bool, String> {
    match json.map(|v| &v.kind) {
        None => Ok(default),
        Some(Kind::Bool(flag)) => Ok(*flag),
        Some(_) => Err(format!("{place} must be true or false")),
    }
}

pub(crate) fn opt_whole_range(
    json: Option<&Json>,
    range: RangeInclusive<u64>,
    err: impl FnOnce() -> String,
) -> Result<Option<u64>, String> {
    json.map(|v| v.whole().filter(|n| range.contains(n)).ok_or_else(err))
        .transpose()
}

pub(crate) fn unique<'n>(
    names: impl Iterator<Item = &'n String>,
    kind: &str,
) -> Result<(), String> {
    let mut seen = HashSet::new();
    names.into_iter().try_for_each(|n| {
        seen.insert(n)
            .then_some(())
            .ok_or_else(|| format!("two {kind} are named {n}"))
    })
}
