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
    let mut quoted = String::from('"');
    for character in text.chars() {
        match character {
            '"' | '\\' => quoted.extend(['\\', character]),
            character if character < ' ' => {
                quoted.push_str(&format!("\\u{:04x}", u32::from(character)));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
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
        let found = self.entries().iter().find(|(held, _)| held == key);
        found.map(|(_, value)| value)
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
            Kind::Number(number) if number >= 0.0 && number.fract() == 0.0 => {
                (number <= MAX_ID).then_some(number as u64)
            }
            _ => None,
        }
    }
}
