//! Region-metered ECMA-262 / RFC 8259 `JSON.parse` over VM UTF-16 strings (`contract/contract.md` §3.3, §3.5, §6).

use super::builtins::check_str_capacity;
use super::interp::Machine;
use tts_kernel::End;
use tts_kernel::names::{Names, key_index};
use tts_kernel::object::{object_words, write_object};
use tts_kernel::value::{Tag, Value};

struct RawEntry {
    units: Vec<u16>,
    key: u64,
    index: Option<u32>,
    position: usize,
    value: Value,
}

enum ParseFrame {
    Array(Vec<Value>),
    Object {
        entries: Vec<RawEntry>,
        pending_units: Vec<u16>,
        pending_key: u64,
        pending_index: Option<u32>,
    },
}

fn is_json_ws(u: u16) -> bool {
    matches!(u, 0x0020 | 0x0009 | 0x000A | 0x000D)
}

fn is_ascii_digit(u: u16) -> bool {
    (0x0030..=0x0039).contains(&u)
}

fn hex_val(u: u16) -> Option<u16> {
    match u {
        0x0030..=0x0039 => Some(u - 0x0030),
        0x0041..=0x0046 => Some(u - 0x0041 + 10),
        0x0061..=0x0066 => Some(u - 0x0061 + 10),
        _ => None,
    }
}

struct Cursor<'a> {
    src: &'a [u16],
    pos: usize,
    max_alloc: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&mut self) -> Option<u16> {
        while let Some(&u) = self.src.get(self.pos) {
            if !is_json_ws(u) {
                return Some(u);
            }
            self.pos += 1;
        }
        None
    }

    fn eat(&mut self, expected: u16) -> Result<(), End> {
        if self.peek() != Some(expected) {
            return Err(End::Error);
        }
        self.pos += 1;
        Ok(())
    }

    fn eat_word(&mut self, ascii: &[u8], val: Value) -> Result<Value, End> {
        let slice = self
            .src
            .get(self.pos..self.pos + ascii.len())
            .ok_or(End::Error)?;
        for (&u, &b) in slice.iter().zip(ascii) {
            if u != u16::from(b) {
                return Err(End::Error);
            }
        }
        self.pos += ascii.len();
        Ok(val)
    }

    fn parse_string_units(&mut self, fuel: &mut i64) -> Result<Vec<u16>, End> {
        self.eat(u16::from(b'"'))?;
        let mut out = Vec::new();
        loop {
            let u = *self.src.get(self.pos).ok_or(End::Error)?;
            self.pos += 1;
            if u == u16::from(b'"') {
                *fuel -= out.len() as i64 / 8;
                return Ok(out);
            }
            if u < 0x0020 {
                return Err(End::Error);
            }
            let unit = if u == u16::from(b'\\') {
                let esc = *self.src.get(self.pos).ok_or(End::Error)?;
                self.pos += 1;
                match esc {
                    0x0022 | 0x005C | 0x002F => esc,
                    0x0062 => 0x0008,
                    0x0066 => 0x000C,
                    0x006E => 0x000A,
                    0x0072 => 0x000D,
                    0x0074 => 0x0009,
                    0x0075 => {
                        let hex = self.src.get(self.pos..self.pos + 4).ok_or(End::Error)?;
                        let d0 = hex_val(hex[0]).ok_or(End::Error)?;
                        let d1 = hex_val(hex[1]).ok_or(End::Error)?;
                        let d2 = hex_val(hex[2]).ok_or(End::Error)?;
                        let d3 = hex_val(hex[3]).ok_or(End::Error)?;
                        self.pos += 4;
                        (d0 << 12) | (d1 << 8) | (d2 << 4) | d3
                    }
                    _ => return Err(End::Error),
                }
            } else {
                u
            };
            check_str_capacity(out.len() + 1, self.max_alloc)?;
            out.push(unit);
        }
    }

    fn parse_number(&mut self, fuel: &mut i64) -> Result<Value, End> {
        let start = self.pos;
        if self.src.get(self.pos) == Some(&u16::from(b'-')) {
            self.pos += 1;
        }
        let first = *self.src.get(self.pos).ok_or(End::Error)?;
        if first == u16::from(b'0') {
            self.pos += 1;
            if self.src.get(self.pos).copied().is_some_and(is_ascii_digit) {
                return Err(End::Error);
            }
        } else if (0x0031..=0x0039).contains(&first) {
            self.pos += 1;
            while self.src.get(self.pos).copied().is_some_and(is_ascii_digit) {
                self.pos += 1;
            }
        } else {
            return Err(End::Error);
        }
        if self.src.get(self.pos) == Some(&u16::from(b'.')) {
            self.pos += 1;
            let frac_start = self.pos;
            while self.src.get(self.pos).copied().is_some_and(is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(End::Error);
            }
        }
        if matches!(self.src.get(self.pos), Some(0x0065 | 0x0045)) {
            self.pos += 1;
            if matches!(self.src.get(self.pos), Some(0x002B | 0x002D)) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.src.get(self.pos).copied().is_some_and(is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(End::Error);
            }
        }
        let span = &self.src[start..self.pos];
        *fuel -= span.len() as i64 / 16;
        let ascii: String = span.iter().map(|&u| char::from(u as u8)).collect();
        let num = ascii.parse::<f64>().map_err(|_| End::Error)?;
        Ok(Value::number(num))
    }
}

impl Machine {
    fn intern_or_alloc_key(
        &mut self,
        names: &Names,
        existing: &[RawEntry],
        units: &[u16],
    ) -> Result<(u64, Option<u32>), End> {
        if let Some(id) = names.find(units) {
            return Ok((u64::from(id), names.index(id)));
        }
        if let Some(prev) = existing.iter().find(|e| e.units.as_slice() == units) {
            return Ok((prev.key, prev.index));
        }
        let str_val = self.region.new_string(&mut self.meter, units)?;
        Ok((str_val.bits(), key_index(units)))
    }

    fn finish_parsed_object(
        &mut self,
        mut entries: Vec<RawEntry>,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        entries.sort_unstable_by_key(|e| match e.index {
            Some(idx) => (0usize, idx as usize),
            None => (1usize, e.position),
        });
        let n = entries.len();
        if n > u32::MAX as usize {
            return Err(End::Memory);
        }
        *fuel -= n as i64;
        let at = self.region.alloc(&mut self.meter, object_words(n))?;
        write_object(self.region.words_mut(at, 2), n);
        for (i, entry) in entries.into_iter().enumerate() {
            self.region.set(at + 2 + 2 * i, entry.key);
            self.region.set(at + 3 + 2 * i, entry.value.bits());
        }
        Ok(Value::reference(Tag::Obj, at))
    }

    pub(super) fn builtin_json_parse(
        &mut self,
        names: &Names,
        arg: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        if arg.tag() != Tag::Str {
            return Err(End::Error);
        }
        let src: Vec<u16> = {
            let units = self.region.units(arg);
            *fuel -= (units.len() as i64 / 4).max(1);
            if units.is_empty() {
                return Err(End::Error);
            }
            units.to_vec()
        };
        let max_depth = self.json_depth;
        let mut cur = Cursor {
            src: &src,
            pos: 0,
            max_alloc: self.meter.largest(),
        };
        let mut stack: Vec<ParseFrame> = Vec::new();

        'expect_val: loop {
            *fuel -= 1;
            let b = cur.peek().ok_or(End::Error)?;
            let mut val = match b {
                0x007B => {
                    if stack.len() + 1 > max_depth {
                        return Err(End::Error);
                    }
                    cur.pos += 1;
                    if cur.peek() == Some(u16::from(b'}')) {
                        cur.pos += 1;
                        self.finish_parsed_object(Vec::new(), fuel)?
                    } else {
                        let key_units = cur.parse_string_units(fuel)?;
                        cur.eat(u16::from(b':'))?;
                        let (key, index) = self.intern_or_alloc_key(names, &[], &key_units)?;
                        stack.push(ParseFrame::Object {
                            entries: Vec::new(),
                            pending_units: key_units,
                            pending_key: key,
                            pending_index: index,
                        });
                        continue 'expect_val;
                    }
                }
                0x005B => {
                    if stack.len() + 1 > max_depth {
                        return Err(End::Error);
                    }
                    cur.pos += 1;
                    if cur.peek() == Some(u16::from(b']')) {
                        cur.pos += 1;
                        self.region.new_array(&mut self.meter, 0)?
                    } else {
                        stack.push(ParseFrame::Array(Vec::new()));
                        continue 'expect_val;
                    }
                }
                0x0022 => {
                    let units = cur.parse_string_units(fuel)?;
                    self.region.new_string(&mut self.meter, &units)?
                }
                0x0074 => cur.eat_word(b"true", Value::TRUE)?,
                0x0066 => cur.eat_word(b"false", Value::FALSE)?,
                0x006E => cur.eat_word(b"null", Value::NULL)?,
                _ => cur.parse_number(fuel)?,
            };

            while let Some(frame) = stack.pop() {
                match frame {
                    ParseFrame::Array(mut items) => {
                        if items.len() >= u32::MAX as usize {
                            return Err(End::Memory);
                        }
                        items.push(val);
                        match cur.peek().ok_or(End::Error)? {
                            0x002C => {
                                cur.pos += 1;
                                stack.push(ParseFrame::Array(items));
                                continue 'expect_val;
                            }
                            0x005D => {
                                cur.pos += 1;
                                *fuel -= items.len() as i64;
                                let arr = self.region.new_array(&mut self.meter, items.len())?;
                                for (i, item) in items.into_iter().enumerate() {
                                    self.region.set_item(arr, i, item);
                                }
                                val = arr;
                            }
                            _ => return Err(End::Error),
                        }
                    }
                    ParseFrame::Object {
                        mut entries,
                        pending_units,
                        pending_key,
                        pending_index,
                    } => {
                        if let Some(existing) =
                            entries.iter_mut().find(|e| e.units == pending_units)
                        {
                            existing.value = val;
                        } else {
                            let position = entries.len();
                            entries.push(RawEntry {
                                units: pending_units,
                                key: pending_key,
                                index: pending_index,
                                position,
                                value: val,
                            });
                        }
                        match cur.peek().ok_or(End::Error)? {
                            0x002C => {
                                cur.pos += 1;
                                let next_units = cur.parse_string_units(fuel)?;
                                cur.eat(u16::from(b':'))?;
                                let (key, index) =
                                    self.intern_or_alloc_key(names, &entries, &next_units)?;
                                stack.push(ParseFrame::Object {
                                    entries,
                                    pending_units: next_units,
                                    pending_key: key,
                                    pending_index: index,
                                });
                                continue 'expect_val;
                            }
                            0x007D => {
                                cur.pos += 1;
                                val = self.finish_parsed_object(entries, fuel)?;
                            }
                            _ => return Err(End::Error),
                        }
                    }
                }
            }

            if cur.peek().is_some() {
                return Err(End::Error);
            }
            return Ok(val);
        }
    }
}
