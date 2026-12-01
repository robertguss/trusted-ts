//! Region-metered ECMA-262 / RFC 8259 `JSON.parse` over VM UTF-16 strings (`contract/contract.md` §3.3, §3.5, §6).

use std::borrow::Cow;

use super::alloc::{check_str_capacity, require_tag};
use super::machine::Machine;
use tts_kernel::End;
use tts_kernel::names::{Names, key_index};
use tts_kernel::value::{Tag, Value};

struct RawEntry<'a> {
    units: Cow<'a, [u16]>,
    key: u64,
    index: Option<u32>,
    position: usize,
    value: Value,
}

enum ParseFrame<'a> {
    Array(Vec<Value>),
    Object {
        entries: Vec<RawEntry<'a>>,
        pending_units: Cow<'a, [u16]>,
        pending_key: u64,
        pending_index: Option<u32>,
    },
}

fn is_ascii_digit(u: u16) -> bool {
    (0x0030..=0x0039).contains(&u)
}

fn hex_val(u: u16) -> Option<u16> {
    char::from_u32(u32::from(u))
        .and_then(|c| c.to_digit(16))
        .map(|d| d as u16)
}

struct Cursor<'a> {
    src: &'a [u16],
    pos: usize,
    max_alloc: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&mut self) -> Option<u16> {
        while let Some(&u) = self.src.get(self.pos) {
            if !matches!(u, 0x0020 | 0x0009 | 0x000A | 0x000D) {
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
            .filter(|s| s.iter().zip(ascii).all(|(&u, &b)| u == u16::from(b)))
            .ok_or(End::Error)?;
        self.pos += slice.len();
        Ok(val)
    }

    fn parse_string_units(&mut self, fuel: &mut i64) -> Result<Cow<'a, [u16]>, End> {
        self.eat(u16::from(b'"'))?;
        let start = self.pos;
        let len = self.src.len();
        while self.pos < len {
            let u = self.src[self.pos];
            if u == u16::from(b'"') {
                let slice = &self.src[start..self.pos];
                self.pos += 1;
                check_str_capacity(slice.len(), self.max_alloc)?;
                *fuel -= slice.len() as i64 / 8;
                return Ok(Cow::Borrowed(slice));
            }
            if u < 0x0020 {
                return Err(End::Error);
            }
            if u == u16::from(b'\\') {
                break;
            }
            self.pos += 1;
        }
        if self.pos >= len {
            return Err(End::Error);
        }
        let prefix = &self.src[start..self.pos];
        check_str_capacity(prefix.len(), self.max_alloc)?;
        let mut out = Vec::with_capacity(prefix.len() + 8);
        out.extend_from_slice(prefix);
        loop {
            let u = *self.src.get(self.pos).ok_or(End::Error)?;
            self.pos += 1;
            if u == u16::from(b'"') {
                *fuel -= out.len() as i64 / 8;
                return Ok(Cow::Owned(out));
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
                        let code = hex.iter().try_fold(0u16, |acc, &u| {
                            Ok((acc << 4) | hex_val(u).ok_or(End::Error)?)
                        })?;
                        self.pos += 4;
                        code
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

    fn req_digits(&mut self) -> Result<(), End> {
        let start = self.pos;
        while self.src.get(self.pos).copied().is_some_and(is_ascii_digit) {
            self.pos += 1;
        }
        (self.pos > start).then_some(()).ok_or(End::Error)
    }

    fn parse_number(&mut self, fuel: &mut i64) -> Result<Value, End> {
        let start = self.pos;
        let neg = if self.src.get(self.pos) == Some(&u16::from(b'-')) {
            self.pos += 1;
            true
        } else {
            false
        };
        let digits_start = self.pos;
        match *self.src.get(self.pos).ok_or(End::Error)? {
            0x0030 => {
                self.pos += 1;
                if self.src.get(self.pos).copied().is_some_and(is_ascii_digit) {
                    return Err(End::Error);
                }
            }
            0x0031..=0x0039 => {
                let _ = self.req_digits();
            }
            _ => return Err(End::Error),
        }
        let mut is_int = true;
        if self.src.get(self.pos) == Some(&u16::from(b'.')) {
            is_int = false;
            self.pos += 1;
            self.req_digits()?;
        }
        if matches!(self.src.get(self.pos), Some(0x0065 | 0x0045)) {
            is_int = false;
            self.pos += 1;
            if matches!(self.src.get(self.pos), Some(0x002B | 0x002D)) {
                self.pos += 1;
            }
            self.req_digits()?;
        }
        let span = &self.src[start..self.pos];
        *fuel -= span.len() as i64 / 16;
        if is_int && self.pos - digits_start <= 15 {
            let mut acc = 0u64;
            for &u in &self.src[digits_start..self.pos] {
                acc = acc * 10 + u64::from(u - 0x0030);
            }
            let num = acc as f64;
            return Ok(Value::number(if neg { -num } else { num }));
        }
        if span.len() <= 64 {
            let mut buf = [0u8; 64];
            for (dst, &u) in buf.iter_mut().zip(span) {
                *dst = u as u8;
            }
            let ascii = std::str::from_utf8(&buf[..span.len()]).map_err(|_| End::Error)?;
            return Ok(Value::number(ascii.parse::<f64>().map_err(|_| End::Error)?));
        }
        let ascii: String = span.iter().map(|&u| char::from(u as u8)).collect();
        Ok(Value::number(ascii.parse::<f64>().map_err(|_| End::Error)?))
    }
}

impl Machine {
    fn intern_or_alloc_key(
        &mut self,
        names: &Names,
        existing: &[RawEntry<'_>],
        units: &[u16],
    ) -> Result<(u64, Option<u32>), End> {
        if let Some(id) = names.find(units) {
            return Ok((u64::from(id), names.index(id)));
        }
        if let Some(prev) = existing.iter().find(|e| e.units.as_ref() == units) {
            return Ok((prev.key, prev.index));
        }
        let str_val = self.region.new_string(&mut self.meter, units)?;
        Ok((str_val.bits(), key_index(units)))
    }

    fn finish_parsed_object(
        &mut self,
        mut entries: Vec<RawEntry<'_>>,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        if entries.iter().any(|e| e.index.is_some()) {
            entries.sort_unstable_by_key(|e| match e.index {
                Some(idx) => (0usize, idx as usize),
                None => (1usize, e.position),
            });
        }
        let n = entries.len();
        if n > u32::MAX as usize {
            return Err(End::Memory);
        }
        *fuel -= n as i64;
        self.alloc_obj_entries(entries.into_iter().map(|e| (e.key, e.value)), n)
    }

    fn parse_obj_frame<'a>(
        &mut self,
        names: &Names,
        cur: &mut Cursor<'a>,
        entries: Vec<RawEntry<'a>>,
        fuel: &mut i64,
    ) -> Result<ParseFrame<'a>, End> {
        let pending_units = cur.parse_string_units(fuel)?;
        cur.eat(u16::from(b':'))?;
        let (pending_key, pending_index) =
            self.intern_or_alloc_key(names, &entries, &pending_units)?;
        Ok(ParseFrame::Object {
            entries,
            pending_units,
            pending_key,
            pending_index,
        })
    }

    pub(super) fn builtin_json_parse(
        &mut self,
        names: &Names,
        arg: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        require_tag(arg, Tag::Str)?;
        let src: Vec<u16> = {
            let units = self.region.units(arg);
            *fuel -= (units.len() as i64 / 4).max(1);
            if units.is_empty() {
                return Err(End::Error);
            }
            units.to_vec()
        };
        let max_depth = self.json_depth();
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
                0x007B | 0x005B => {
                    if stack.len() + 1 > max_depth {
                        return Err(End::Error);
                    }
                    cur.pos += 1;
                    let is_obj = b == 0x007B;
                    if cur.peek() == Some(if is_obj { 0x007D } else { 0x005D }) {
                        cur.pos += 1;
                        if is_obj {
                            self.finish_parsed_object(Vec::new(), fuel)?
                        } else {
                            self.region.new_array(&mut self.meter, 0)?
                        }
                    } else {
                        let frame = if is_obj {
                            self.parse_obj_frame(names, &mut cur, Vec::new(), fuel)?
                        } else {
                            ParseFrame::Array(Vec::new())
                        };
                        stack.push(frame);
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
                                val = self.alloc_array_from(items.len(), |_, i| items[i])?;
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
                                stack.push(self.parse_obj_frame(names, &mut cur, entries, fuel)?);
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
