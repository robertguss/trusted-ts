//! Minimal JSON scanner and path utilities for SQLite WAL metadata (`contract/boxes.md` §6.8–§6.9, §8).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn quoted(text: &str) -> String {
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

pub(crate) fn beside(folder: &Path, ending: &str) -> PathBuf {
    let mut name = OsString::from(folder);
    name.push(ending);
    PathBuf::from(name)
}

fn plain(path: &Path) -> PathBuf {
    path.components().collect()
}

pub(crate) fn settled(path: &Path) -> PathBuf {
    let (mut missing, mut found, mut links) = (Vec::new(), plain(path), 0);
    loop {
        if let Ok(real) = found.canonicalize() {
            return missing.iter().rev().fold(real, |p, part| p.join(part));
        }
        let (Some(parent), Some(name)) = (found.parent(), found.components().next_back()) else {
            return path.to_path_buf();
        };
        found = match fs::read_link(&found) {
            Ok(target) if links < 40 => {
                links += 1;
                plain(&parent.join(target))
            }
            _ => {
                missing.push(name.as_os_str().to_owned());
                parent.to_path_buf()
            }
        };
    }
}

pub(crate) fn disk_bytes(path: &Path) -> u64 {
    ["", "-wal", "-shm"]
        .into_iter()
        .map(|suffix| {
            let candidate = if suffix.is_empty() {
                path.to_path_buf()
            } else {
                beside(path, suffix)
            };
            fs::metadata(candidate).map_or(0, |meta| meta.len())
        })
        .sum()
}

struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    raw: &'a str,
}

impl<'a> Scanner<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            raw,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_string(&mut self) -> Option<String> {
        self.skip_ws();
        if self.bytes.get(self.pos).copied() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut units = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Some(String::from_utf16_lossy(&units));
            }
            if b < 0x20 {
                return None;
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => units.push(u16::from(b'"')),
                    b'\\' => units.push(u16::from(b'\\')),
                    b'/' => units.push(u16::from(b'/')),
                    b'b' => units.push(0x0008),
                    b'f' => units.push(0x000C),
                    b'n' => units.push(u16::from(b'\n')),
                    b'r' => units.push(u16::from(b'\r')),
                    b't' => units.push(u16::from(b'\t')),
                    b'u' => {
                        let hex = self.raw.get(self.pos..self.pos + 4)?;
                        let unit = u16::from_str_radix(hex, 16).ok()?;
                        units.push(unit);
                        self.pos += 4;
                    }
                    _ => return None,
                }
            } else {
                let ch = self.raw.get(self.pos..)?.chars().next()?;
                self.pos += ch.len_utf8();
                let mut buf = [0u16; 2];
                units.extend_from_slice(ch.encode_utf16(&mut buf));
            }
        }
        None
    }

    fn skip_value(&mut self, depth: usize) -> Option<&'a str> {
        if depth > 64 {
            return None;
        }
        let first = self.peek()?;
        let start = self.pos;
        match first {
            b'"' => {
                let _ = self.parse_string()?;
            }
            b'{' => {
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                } else {
                    loop {
                        let _ = self.parse_string()?;
                        if self.peek() != Some(b':') {
                            return None;
                        }
                        self.pos += 1;
                        let _ = self.skip_value(depth + 1)?;
                        match self.peek()? {
                            b',' => self.pos += 1,
                            b'}' => {
                                self.pos += 1;
                                break;
                            }
                            _ => return None,
                        }
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                } else {
                    loop {
                        let _ = self.skip_value(depth + 1)?;
                        match self.peek()? {
                            b',' => self.pos += 1,
                            b']' => {
                                self.pos += 1;
                                break;
                            }
                            _ => return None,
                        }
                    }
                }
            }
            b't' => {
                if self.raw.get(self.pos..)?.starts_with("true") {
                    self.pos += 4;
                } else {
                    return None;
                }
            }
            b'f' => {
                if self.raw.get(self.pos..)?.starts_with("false") {
                    self.pos += 5;
                } else {
                    return None;
                }
            }
            b'n' => {
                if self.raw.get(self.pos..)?.starts_with("null") {
                    self.pos += 4;
                } else {
                    return None;
                }
            }
            _ => {
                let tail = self.raw.get(self.pos..)?;
                let len = tail
                    .find(|c: char| !matches!(c, '0'..='9' | '-' | '+' | '.' | 'e' | 'E'))
                    .unwrap_or(tail.len());
                if len == 0 || tail[..len].parse::<f64>().is_err() {
                    return None;
                }
                self.pos += len;
            }
        }
        self.raw.get(start..self.pos)
    }

    fn scan_object(&mut self, mut on_field: impl FnMut(String, &str) -> Option<()>) -> Option<()> {
        if self.peek() != Some(b'{') {
            return None;
        }
        self.pos += 1;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return (self.peek().is_none()).then_some(());
        }
        loop {
            let key = self.parse_string()?;
            if self.peek() != Some(b':') {
                return None;
            }
            self.pos += 1;
            let val_raw = self.skip_value(1)?;
            on_field(key, val_raw)?;
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        self.peek().is_none().then_some(())
    }
}

pub(crate) fn parse_schedule_envelope(envelope_json: &str) -> Option<(String, u64)> {
    if !envelope_json.starts_with(r#"{"from":"schedule","#) {
        return None;
    }
    let mut scanner = Scanner::new(envelope_json);
    let mut from_val: Option<String> = None;
    let mut name_val: Option<String> = None;
    let mut tick_val: Option<u64> = None;
    scanner.scan_object(|key, raw| {
        match key.as_str() {
            "from" => from_val = Scanner::new(raw).parse_string(),
            "name" => name_val = Scanner::new(raw).parse_string(),
            "tick" => {
                tick_val = raw
                    .parse::<f64>()
                    .ok()
                    .filter(|n| n.is_finite() && n.fract() == 0.0 && *n >= 1.0)
                    .map(|n| n as u64);
            }
            _ => {}
        }
        Some(())
    })?;
    (from_val.as_deref() == Some("schedule"))
        .then(|| name_val.zip(tick_val))
        .flatten()
}

pub(crate) fn extract_tag_raw(effect_json: &str) -> Option<String> {
    let mut scanner = Scanner::new(effect_json);
    let mut tag_raw = None;
    scanner.scan_object(|key, raw| {
        if key == "tag" {
            tag_raw = Some(raw.to_string());
        }
        Some(())
    })?;
    tag_raw
}
