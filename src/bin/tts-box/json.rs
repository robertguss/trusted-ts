use tts::runtime::json::{Bad, Reader};

const DEPTH: usize = 64;

pub enum Json {
    Number(f64),
    String(String),
    Object(Vec<(String, Json)>),
    Other,
}

fn read(reader: &mut Reader, depth: usize) -> Result<Json, Bad> {
    match reader.peek().ok_or(Bad)? {
        b'{' => {
            let mut entries: Vec<(String, Json)> = Vec::new();
            let mut more = reader.opens(b'{', b'}', depth)?;
            while more {
                reader.string()?;
                let key = String::from_utf16_lossy(&reader.units);
                reader.eat(b':')?;
                let value = read(reader, depth + 1)?;
                match entries.iter_mut().find(|(held, _)| *held == key) {
                    Some(entry) => entry.1 = value,
                    None => entries.push((key, value)),
                }
                more = reader.more(b'}')?;
            }
            Ok(Json::Object(entries))
        }
        b'"' => {
            reader.string()?;
            Ok(Json::String(String::from_utf16_lossy(&reader.units)))
        }
        b'[' | b't' | b'f' | b'n' => reader.value(depth, &mut None).map(|_| Json::Other),
        _ => reader.number().map(Json::Number),
    }
}

impl Json {
    pub fn parse(text: &str) -> Option<Json> {
        let mut reader = Reader::new(text, DEPTH);
        let json = read(&mut reader, 1).ok()?;
        reader.finished().then_some(json)
    }

    pub fn entries(&self) -> &[(String, Json)] {
        match self {
            Json::Object(entries) => entries,
            _ => &[],
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        let found = self.entries().iter().find(|(held, _)| held == key);
        found.map(|(_, value)| value)
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text),
            _ => None,
        }
    }
}
