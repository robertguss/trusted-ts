use std::collections::HashMap;

use crate::engine::image::Image;
use crate::engine::names::Names;
use crate::engine::number::key_index;
use crate::engine::value::Value;

pub struct Bad;

pub struct Sink<'s> {
    pub image: &'s mut Image,
    pub names: &'s Names,
}

pub struct Reader<'a> {
    text: &'a str,
    at: usize,
    depth: usize,
    pub units: Vec<u16>,
    items: Vec<Value>,
    entries: Vec<Entry>,
    keys: HashMap<Vec<u16>, u64>,
}

#[derive(Clone, Copy)]
struct Entry {
    key: u64,
    index: Option<u32>,
    position: usize,
    value: Value,
}

fn order(entries: &mut [Entry]) -> usize {
    entries.sort_unstable_by_key(|entry| (entry.key, entry.position));
    let mut kept = 0;
    for at in 0..entries.len() {
        if kept > 0 && entries[kept - 1].key == entries[at].key {
            entries[kept - 1].value = entries[at].value;
        } else {
            entries[kept] = entries[at];
            kept += 1;
        }
    }
    entries[..kept].sort_unstable_by_key(|entry| match entry.index {
        Some(index) => (0, index as usize),
        None => (1, entry.position),
    });
    kept
}

impl<'a> Reader<'a> {
    pub fn new(text: &'a str, depth: usize) -> Reader<'a> {
        Reader {
            text,
            at: 0,
            depth,
            units: Vec::new(),
            items: Vec::new(),
            entries: Vec::new(),
            keys: HashMap::new(),
        }
    }

    pub fn at(&self) -> usize {
        self.at
    }

    pub fn peek(&mut self) -> Option<u8> {
        let bytes = self.text.as_bytes();
        while matches!(bytes.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
        bytes.get(self.at).copied()
    }

    pub fn eat(&mut self, byte: u8) -> Result<(), Bad> {
        if self.peek() != Some(byte) {
            return Err(Bad);
        }
        self.at += 1;
        Ok(())
    }

    pub fn more(&mut self, close: u8) -> Result<bool, Bad> {
        match self.peek() {
            Some(b',') => self.at += 1,
            Some(byte) if byte == close => {
                self.at += 1;
                return Ok(false);
            }
            _ => return Err(Bad),
        }
        Ok(true)
    }

    pub fn opens(&mut self, open: u8, close: u8, depth: usize) -> Result<bool, Bad> {
        if depth > self.depth {
            return Err(Bad);
        }
        self.eat(open)?;
        let empty = self.peek() == Some(close);
        self.at += usize::from(empty);
        Ok(!empty)
    }

    pub fn finished(&mut self) -> bool {
        self.peek().is_none()
    }

    pub fn string(&mut self) -> Result<(), Bad> {
        self.eat(b'"')?;
        self.units.clear();
        loop {
            let rest = &self.text.as_bytes()[self.at..];
            let plain = rest
                .iter()
                .position(|&byte| byte == b'"' || byte == b'\\' || byte < b' ')
                .ok_or(Bad)?;
            let stop = self.at + plain;
            self.units.extend(self.text[self.at..stop].encode_utf16());
            self.at = stop + 1;
            match rest[plain] {
                b'"' => return Ok(()),
                b'\\' => {
                    let escape = self.text.as_bytes().get(self.at).ok_or(Bad)?;
                    self.at += 1;
                    self.units.push(match escape {
                        b'"' | b'\\' | b'/' => u16::from(*escape),
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => 10,
                        b'r' => 13,
                        b't' => 9,
                        b'u' => {
                            let digits = self.text.get(self.at..self.at + 4).ok_or(Bad)?;
                            if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
                                return Err(Bad);
                            }
                            self.at += 4;
                            u16::from_str_radix(digits, 16).map_err(|_| Bad)?
                        }
                        _ => return Err(Bad),
                    });
                }
                _ => return Err(Bad),
            }
        }
    }

    pub fn number(&mut self) -> Result<f64, Bad> {
        let bytes = self.text.as_bytes();
        let digits = |at: &mut usize| {
            let from = *at;
            while bytes.get(*at).is_some_and(u8::is_ascii_digit) {
                *at += 1;
            }
            *at - from
        };
        let mut at = self.at + usize::from(bytes.get(self.at) == Some(&b'-'));
        let whole = digits(&mut at);
        if whole == 0 || (whole > 1 && bytes[at - whole] == b'0') {
            return Err(Bad);
        }
        if bytes.get(at) == Some(&b'.') {
            at += 1;
            if digits(&mut at) == 0 {
                return Err(Bad);
            }
        }
        if matches!(bytes.get(at), Some(b'e' | b'E')) {
            at += 1 + usize::from(matches!(bytes.get(at + 1), Some(b'+' | b'-')));
            if digits(&mut at) == 0 {
                return Err(Bad);
            }
        }
        let number = self.text[self.at..at].parse().map_err(|_| Bad)?;
        self.at = at;
        Ok(number)
    }

    fn key(&mut self, sink: &mut Sink) -> (u64, Option<u32>) {
        if let Some(name) = sink.names.find(&self.units) {
            return (u64::from(name), sink.names.index(name));
        }
        let index = key_index(&self.units);
        if let Some(&held) = self.keys.get(&self.units) {
            return (held, index);
        }
        let held = sink.image.string(&self.units).bits();
        self.keys.insert(self.units.clone(), held);
        (held, index)
    }

    fn word(&mut self, word: &str, value: Value) -> Result<Value, Bad> {
        if !self.text[self.at..].starts_with(word) {
            return Err(Bad);
        }
        self.at += word.len();
        Ok(value)
    }

    pub fn value(&mut self, depth: usize, sink: &mut Option<Sink>) -> Result<Value, Bad> {
        match self.peek().ok_or(Bad)? {
            b'{' => {
                let mark = self.entries.len();
                let mut more = self.opens(b'{', b'}', depth)?;
                while more {
                    self.string()?;
                    let key = sink.as_mut().map(|sink| self.key(sink));
                    self.eat(b':')?;
                    let value = self.value(depth + 1, sink)?;
                    let position = self.entries.len();
                    self.entries.extend(key.map(|(key, index)| Entry {
                        key,
                        index,
                        position,
                        value,
                    }));
                    more = self.more(b'}')?;
                }
                let Some(sink) = sink else {
                    return Ok(Value::UNDEFINED);
                };
                let kept = mark + order(&mut self.entries[mark..]);
                let object = sink.image.object(
                    self.entries[mark..kept]
                        .iter()
                        .map(|entry| (entry.key, entry.value)),
                );
                self.entries.truncate(mark);
                Ok(object)
            }
            b'[' => {
                let mark = self.items.len();
                let mut more = self.opens(b'[', b']', depth)?;
                while more {
                    let item = self.value(depth + 1, sink)?;
                    self.items.push(item);
                    more = self.more(b']')?;
                }
                let array = sink.as_mut().map_or(Value::UNDEFINED, |sink| {
                    sink.image.array(&self.items[mark..])
                });
                self.items.truncate(mark);
                Ok(array)
            }
            b'"' => {
                self.string()?;
                Ok(sink
                    .as_mut()
                    .map_or(Value::UNDEFINED, |sink| sink.image.string(&self.units)))
            }
            b't' => self.word("true", Value::TRUE),
            b'f' => self.word("false", Value::FALSE),
            b'n' => self.word("null", Value::NULL),
            _ => self.number().map(Value::number),
        }
    }
}
