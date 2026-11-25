//! Pure ECMA-262 / Node 24 built-in dispatch, search, case, and math (`contract.md` §2.3, §3.3, §3.6).

use super::interp::Machine;
use tts_kernel::End;
use tts_kernel::bytecode::{Builtin, Program};
use tts_kernel::names::Names;
use tts_kernel::object::str_words;
use tts_kernel::value::{Tag, Value};

pub(super) fn is_ecma_ws(u: u16) -> bool {
    matches!(
        u,
        0x0009..=0x000D
            | 0x0020
            | 0x00A0
            | 0x1680
            | 0x2000..=0x200A
            | 0x2028
            | 0x2029
            | 0x202F
            | 0x205F
            | 0x3000
            | 0xFEFF
    )
}

fn is_cased(c: char) -> bool {
    c.is_lowercase()
        || c.is_uppercase()
        || matches!(
            c as u32,
            0x01C5 | 0x01C8 | 0x01CB | 0x01F2 | 0x1F88..=0x1F8F | 0x1F98..=0x1F9F
            | 0x1FA8..=0x1FAF | 0x1FBC | 0x1FCC | 0x1FFC
        )
}

fn is_case_ignorable(c: char) -> bool {
    matches!(
        c,
        '\'' | '\u{00AD}'
            | '\u{2019}'
            | '\u{200C}'
            | '\u{200D}'
            | '.'
            | ':'
            | '\u{00B7}'
            | '\u{0387}'
    ) || matches!(
        c as u32,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x05BF
            | 0x05C1..=0x05C2
            | 0x05C4..=0x05C5
            | 0x05C7
            | 0x0610..=0x061A
            | 0x064B..=0x065F
            | 0x0670
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
    )
}

fn js_math_round(x: f64) -> f64 {
    if !x.is_finite() || x == 0.0 {
        return x;
    }
    if x > 0.0 {
        if x < 0.5 {
            return 0.0;
        }
        let f = x.floor();
        if x - f >= 0.5 { f + 1.0 } else { f }
    } else {
        if x >= -0.5 {
            return -0.0;
        }
        let c = x.ceil();
        if c - x > 0.5 {
            c - 1.0
        } else if c == 0.0 {
            -0.0
        } else {
            c
        }
    }
}

fn preserve_neg_zero(res: f64, src: f64) -> f64 {
    if res == 0.0 && src.is_sign_negative() {
        -0.0
    } else {
        res
    }
}

pub(super) fn check_str_capacity(units_len: usize, max_alloc_bytes: usize) -> Result<(), End> {
    if units_len > u32::MAX as usize || str_words(units_len).saturating_mul(8) > max_alloc_bytes {
        Err(End::Memory)
    } else {
        Ok(())
    }
}

enum CodeItem {
    Char(char),
    Surrogate(u16),
}

fn decode_items(units: &[u16]) -> Vec<CodeItem> {
    char::decode_utf16(units.iter().copied())
        .map(|r| match r {
            Ok(c) => CodeItem::Char(c),
            Err(e) => CodeItem::Surrogate(e.unpaired_surrogate()),
        })
        .collect()
}

impl Machine {
    fn relative_index(
        &self,
        program: &Program,
        arg: Option<Value>,
        default: usize,
        len: usize,
    ) -> Result<usize, End> {
        let Some(val) = arg.filter(|&v| v != Value::UNDEFINED) else {
            return Ok(default);
        };
        let Some(n) = val.as_number() else {
            return Err(self.unsupported(program, 8));
        };
        if n.is_nan() || n == 0.0 || n == f64::NEG_INFINITY {
            return Ok(0);
        }
        if n == f64::INFINITY {
            return Ok(len);
        }
        let t = n.trunc();
        if t <= -(len as f64) {
            Ok(0)
        } else if t < 0.0 {
            Ok((len as i64 + (t as i64)) as usize)
        } else if t >= len as f64 {
            Ok(len)
        } else {
            Ok(t as usize)
        }
    }

    fn clamped_pos(
        &self,
        program: &Program,
        arg: Option<Value>,
        default: usize,
        len: usize,
    ) -> Result<usize, End> {
        let Some(val) = arg.filter(|&v| v != Value::UNDEFINED) else {
            return Ok(default);
        };
        let Some(n) = val.as_number() else {
            return Err(self.unsupported(program, 8));
        };
        if n.is_nan() || n <= 0.0 {
            Ok(0)
        } else if n >= len as f64 {
            Ok(len)
        } else {
            Ok(n.trunc() as usize)
        }
    }

    fn same_value_zero(&self, a: Value, b: Value, fuel: &mut i64) -> bool {
        if let (Some(x), Some(y)) = (a.as_number(), b.as_number())
            && x.is_nan()
            && y.is_nan()
        {
            return true;
        }
        self.equal(a, b, fuel)
    }

    fn array_from_index(
        &self,
        program: &Program,
        arg: Option<Value>,
        len: usize,
    ) -> Result<Option<usize>, End> {
        match arg.filter(|&v| v != Value::UNDEFINED) {
            None => Ok(Some(0)),
            Some(v) => {
                let Some(n) = v.as_number() else {
                    return Err(self.unsupported(program, 8));
                };
                if n == f64::INFINITY {
                    Ok(None)
                } else if n.is_nan() || n == 0.0 || n == f64::NEG_INFINITY {
                    Ok(Some(0))
                } else {
                    let t = n.trunc();
                    if t >= len as f64 {
                        Ok(None)
                    } else if t >= 0.0 {
                        Ok(Some(t as usize))
                    } else if t <= -(len as f64) {
                        Ok(Some(0))
                    } else {
                        Ok(Some((len as i64 + (t as i64)) as usize))
                    }
                }
            }
        }
    }

    pub(super) fn builtin(
        &mut self,
        program: &Program,
        names: &Names,
        builtin: Builtin,
        argc: u8,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        let mut args = [Value::UNDEFINED; 2];
        for i in (0..argc as usize).rev() {
            args[i] = self.pop();
        }
        let recv = self.pop();
        let arg = |idx: usize| (idx < argc as usize).then_some(args[idx]);

        match builtin {
            Builtin::Pop => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                Ok(self.region.pop_array(recv))
            }
            Builtin::At => {
                let len = match recv.tag() {
                    Tag::Arr => self.region.array_len(recv),
                    Tag::Str => self.region.units(recv).len(),
                    _ => return Err(End::Error),
                };
                let idx_opt = if args[0] == Value::UNDEFINED {
                    (len > 0).then_some(0usize)
                } else {
                    let Some(n) = args[0].as_number() else {
                        return Err(self.unsupported(program, 8));
                    };
                    if n.is_nan() || n == 0.0 {
                        (len > 0).then_some(0usize)
                    } else if !n.is_finite() {
                        None
                    } else {
                        let t = n.trunc();
                        if t >= 0.0 {
                            (t < len as f64).then_some(t as usize)
                        } else if -t <= len as f64 {
                            Some((len as i64 + (t as i64)) as usize)
                        } else {
                            None
                        }
                    }
                };
                match idx_opt {
                    None => Ok(Value::UNDEFINED),
                    Some(k) if recv.tag() == Tag::Arr => Ok(self.region.item(recv, k)),
                    Some(k) => self.region.slice_string(&mut self.meter, recv, k, 1),
                }
            }
            Builtin::Slice => match recv.tag() {
                Tag::Str => {
                    let len = self.region.units(recv).len();
                    let from = self.relative_index(program, arg(0), 0, len)?;
                    let to = self.relative_index(program, arg(1), len, len)?;
                    let count = to.saturating_sub(from);
                    *fuel -= count as i64 / 8;
                    self.region.slice_string(&mut self.meter, recv, from, count)
                }
                Tag::Arr => {
                    let len = self.region.array_len(recv);
                    let from = self.relative_index(program, arg(0), 0, len)?;
                    let to = self.relative_index(program, arg(1), len, len)?;
                    let count = to.saturating_sub(from);
                    *fuel -= count as i64;
                    let out = self.region.new_array(&mut self.meter, count)?;
                    for i in 0..count {
                        let item = self.region.item(recv, from + i);
                        self.region.set_item(out, i, item);
                    }
                    Ok(out)
                }
                _ => Err(End::Error),
            },
            Builtin::IndexOf => match recv.tag() {
                Tag::Str => {
                    if args[0].tag() != Tag::Str {
                        return Err(self.unsupported(program, 8));
                    }
                    let hay_len = self.region.units(recv).len();
                    let start = self.clamped_pos(program, arg(1), 0, hay_len)?;
                    let hay = self.region.units(recv);
                    let needle = self.region.units(args[0]);
                    if needle.is_empty() {
                        return Ok(Value::number(start as f64));
                    }
                    if start + needle.len() > hay.len() {
                        return Ok(Value::number(-1.0));
                    }
                    let last = hay.len() - needle.len();
                    for pos in start..=last {
                        *fuel -= 1 + (needle.len() as i64 / 32);
                        if &hay[pos..pos + needle.len()] == needle {
                            return Ok(Value::number(pos as f64));
                        }
                    }
                    Ok(Value::number(-1.0))
                }
                Tag::Arr => {
                    let len = self.region.array_len(recv);
                    let Some(start) = self.array_from_index(program, arg(1), len)? else {
                        return Ok(Value::number(-1.0));
                    };
                    let search = args[0];
                    for idx in start..len {
                        *fuel -= 1;
                        let item = self.region.item(recv, idx);
                        if self.equal(item, search, fuel) {
                            return Ok(Value::number(idx as f64));
                        }
                    }
                    Ok(Value::number(-1.0))
                }
                _ => Err(End::Error),
            },
            Builtin::Includes => match recv.tag() {
                Tag::Str => {
                    if args[0].tag() != Tag::Str {
                        return Err(self.unsupported(program, 8));
                    }
                    let hay_len = self.region.units(recv).len();
                    let start = self.clamped_pos(program, arg(1), 0, hay_len)?;
                    let hay = self.region.units(recv);
                    let needle = self.region.units(args[0]);
                    if needle.is_empty() {
                        return Ok(Value::TRUE);
                    }
                    if start + needle.len() > hay.len() {
                        return Ok(Value::FALSE);
                    }
                    let last = hay.len() - needle.len();
                    for pos in start..=last {
                        *fuel -= 1 + (needle.len() as i64 / 32);
                        if &hay[pos..pos + needle.len()] == needle {
                            return Ok(Value::TRUE);
                        }
                    }
                    Ok(Value::FALSE)
                }
                Tag::Arr => {
                    let len = self.region.array_len(recv);
                    let Some(start) = self.array_from_index(program, arg(1), len)? else {
                        return Ok(Value::FALSE);
                    };
                    let search = args[0];
                    for idx in start..len {
                        *fuel -= 1;
                        let item = self.region.item(recv, idx);
                        if self.same_value_zero(item, search, fuel) {
                            return Ok(Value::TRUE);
                        }
                    }
                    Ok(Value::FALSE)
                }
                _ => Err(End::Error),
            },
            Builtin::LastIndexOf => match recv.tag() {
                Tag::Str => {
                    if args[0].tag() != Tag::Str {
                        return Err(self.unsupported(program, 8));
                    }
                    let hay_len = self.region.units(recv).len();
                    let start = match arg(1).filter(|&v| v != Value::UNDEFINED) {
                        None => hay_len,
                        Some(v) => {
                            let Some(n) = v.as_number() else {
                                return Err(self.unsupported(program, 8));
                            };
                            if n.is_nan() || n >= hay_len as f64 {
                                hay_len
                            } else if n <= 0.0 {
                                0
                            } else {
                                n.trunc() as usize
                            }
                        }
                    };
                    let hay = self.region.units(recv);
                    let needle = self.region.units(args[0]);
                    if needle.is_empty() {
                        return Ok(Value::number(start as f64));
                    }
                    if needle.len() > hay.len() {
                        return Ok(Value::number(-1.0));
                    }
                    let max_pos = start.min(hay.len() - needle.len());
                    for pos in (0..=max_pos).rev() {
                        *fuel -= 1 + (needle.len() as i64 / 32);
                        if &hay[pos..pos + needle.len()] == needle {
                            return Ok(Value::number(pos as f64));
                        }
                    }
                    Ok(Value::number(-1.0))
                }
                Tag::Arr => {
                    let len = self.region.array_len(recv);
                    let k = match arg(1) {
                        None => {
                            if len == 0 {
                                return Ok(Value::number(-1.0));
                            }
                            len - 1
                        }
                        Some(v) if v == Value::UNDEFINED => {
                            if len == 0 {
                                return Ok(Value::number(-1.0));
                            }
                            0
                        }
                        Some(v) => {
                            let Some(n) = v.as_number() else {
                                return Err(self.unsupported(program, 8));
                            };
                            if len == 0 || n == f64::NEG_INFINITY {
                                return Ok(Value::number(-1.0));
                            }
                            if n == f64::INFINITY {
                                len - 1
                            } else if n.is_nan() || n == 0.0 {
                                0
                            } else {
                                let t = n.trunc();
                                if t >= 0.0 {
                                    (t as usize).min(len - 1)
                                } else if -t > len as f64 {
                                    return Ok(Value::number(-1.0));
                                } else {
                                    (len as i64 + (t as i64)) as usize
                                }
                            }
                        }
                    };
                    let search = args[0];
                    for idx in (0..=k).rev() {
                        *fuel -= 1;
                        let item = self.region.item(recv, idx);
                        if self.equal(item, search, fuel) {
                            return Ok(Value::number(idx as f64));
                        }
                    }
                    Ok(Value::number(-1.0))
                }
                _ => Err(End::Error),
            },
            Builtin::StartsWith => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                let hay_len = self.region.units(recv).len();
                let pos = self.clamped_pos(program, arg(1), 0, hay_len)?;
                let hay = self.region.units(recv);
                let needle = self.region.units(args[0]);
                *fuel -= needle.len() as i64 / 16;
                Ok(Value::boolean(hay[pos..].starts_with(needle)))
            }
            Builtin::EndsWith => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                let hay_len = self.region.units(recv).len();
                let end_pos = self.clamped_pos(program, arg(1), hay_len, hay_len)?;
                let hay = self.region.units(recv);
                let needle = self.region.units(args[0]);
                *fuel -= needle.len() as i64 / 16;
                Ok(Value::boolean(hay[..end_pos].ends_with(needle)))
            }
            Builtin::StrCharAt => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                let len = self.region.units(recv).len();
                let idx_opt = if args[0] == Value::UNDEFINED {
                    (len > 0).then_some(0usize)
                } else {
                    let Some(n) = args[0].as_number() else {
                        return Err(self.unsupported(program, 8));
                    };
                    if n.is_nan() || n == 0.0 {
                        (len > 0).then_some(0usize)
                    } else if !n.is_finite() {
                        None
                    } else {
                        let t = n.trunc();
                        (t >= 0.0 && t < len as f64).then_some(t as usize)
                    }
                };
                match idx_opt {
                    Some(k) => self.region.slice_string(&mut self.meter, recv, k, 1),
                    None => self.region.new_string(&mut self.meter, &[]),
                }
            }
            Builtin::StrSubstring => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                let len = self.region.units(recv).len();
                let start = self.clamped_pos(program, arg(0), 0, len)?;
                let end = self.clamped_pos(program, arg(1), len, len)?;
                let (from, to) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                let count = to - from;
                *fuel -= count as i64 / 8;
                self.region.slice_string(&mut self.meter, recv, from, count)
            }
            Builtin::CharCodeAt => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                let Some(n) = args[0].as_number() else {
                    return Err(self.unsupported(program, 8));
                };
                let units = self.region.units(recv);
                let code = if n.is_nan() || n == 0.0 {
                    units.first().map_or(f64::NAN, |&u| f64::from(u))
                } else if !n.is_finite() {
                    f64::NAN
                } else {
                    let t = n.trunc();
                    if t < 0.0 || t >= units.len() as f64 {
                        f64::NAN
                    } else {
                        f64::from(units[t as usize])
                    }
                };
                Ok(Value::number(code))
            }
            Builtin::Trim | Builtin::TrimStart | Builtin::TrimEnd => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                let units = self.region.units(recv);
                *fuel -= units.len() as i64 / 16;
                let start = if matches!(builtin, Builtin::Trim | Builtin::TrimStart) {
                    units
                        .iter()
                        .position(|&u| !is_ecma_ws(u))
                        .unwrap_or(units.len())
                } else {
                    0
                };
                let end = if matches!(builtin, Builtin::Trim | Builtin::TrimEnd) {
                    units[start..]
                        .iter()
                        .rposition(|&u| !is_ecma_ws(u))
                        .map_or(start, |p| start + p + 1)
                } else {
                    units.len()
                };
                self.region
                    .slice_string(&mut self.meter, recv, start, end - start)
            }
            Builtin::ToLowerCase | Builtin::ToUpperCase => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                let max_alloc = self.meter.largest();
                let items = {
                    let units = self.region.units(recv);
                    *fuel -= units.len() as i64 / 8;
                    decode_items(units)
                };
                let mut out = Vec::with_capacity(items.len());
                let mut buf = [0u16; 2];
                for (idx, item) in items.iter().enumerate() {
                    match *item {
                        CodeItem::Surrogate(u) => {
                            check_str_capacity(out.len() + 1, max_alloc)?;
                            out.push(u);
                        }
                        CodeItem::Char(ch) if builtin == Builtin::ToUpperCase => {
                            for c in ch.to_uppercase() {
                                let enc = c.encode_utf16(&mut buf);
                                check_str_capacity(out.len() + enc.len(), max_alloc)?;
                                out.extend_from_slice(enc);
                            }
                        }
                        CodeItem::Char('\u{03A3}') => {
                            let prev_cased = items[..idx]
                                .iter()
                                .rev()
                                .find(
                                    |it| !matches!(it, CodeItem::Char(c) if is_case_ignorable(*c)),
                                )
                                .is_some_and(|it| matches!(it, CodeItem::Char(c) if is_cased(*c)));
                            let next_cased = items[idx + 1..]
                                .iter()
                                .find(
                                    |it| !matches!(it, CodeItem::Char(c) if is_case_ignorable(*c)),
                                )
                                .is_some_and(|it| matches!(it, CodeItem::Char(c) if is_cased(*c)));
                            let mapped = if prev_cased && !next_cased {
                                '\u{03C2}'
                            } else {
                                '\u{03C3}'
                            };
                            check_str_capacity(out.len() + 1, max_alloc)?;
                            out.push(mapped as u16);
                        }
                        CodeItem::Char(ch) => {
                            for c in ch.to_lowercase() {
                                let enc = c.encode_utf16(&mut buf);
                                check_str_capacity(out.len() + enc.len(), max_alloc)?;
                                out.extend_from_slice(enc);
                            }
                        }
                    }
                }
                self.region.new_string(&mut self.meter, &out)
            }
            Builtin::Split => self.builtin_split(program, recv, args[0], arg(1), fuel),
            Builtin::Replace | Builtin::ReplaceAll => self.builtin_replace(
                program,
                recv,
                args[0],
                args[1],
                builtin == Builtin::ReplaceAll,
                fuel,
            ),
            Builtin::PadStart | Builtin::PadEnd => self.builtin_pad(
                program,
                recv,
                args[0],
                arg(1),
                builtin == Builtin::PadStart,
                fuel,
            ),
            Builtin::Repeat => self.builtin_repeat(program, recv, args[0], fuel),
            Builtin::ArrJoin => self.builtin_join(program, recv, arg(0), fuel),
            Builtin::ArrFlat => self.builtin_arr_flat(program, recv, arg(0), fuel),
            Builtin::ArrToReversed => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let len = self.region.array_len(recv);
                *fuel -= len as i64;
                let out = self.region.new_array(&mut self.meter, len)?;
                for i in 0..len {
                    let item = self.region.item(recv, len - 1 - i);
                    self.region.set_item(out, i, item);
                }
                Ok(out)
            }
            Builtin::ArrConcat => {
                if recv.tag() == Tag::Str {
                    return Err(self.unsupported(program, 9));
                }
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Arr {
                    return Err(self.unsupported(program, 9));
                }
                let len1 = self.region.array_len(recv);
                let len2 = self.region.array_len(args[0]);
                let total = len1
                    .checked_add(len2)
                    .filter(|&n| n <= u32::MAX as usize)
                    .ok_or(End::Memory)?;
                *fuel -= total as i64;
                let out = self.region.new_array(&mut self.meter, total)?;
                for i in 0..len1 {
                    let v = self.region.item(recv, i);
                    self.region.set_item(out, i, v);
                }
                for i in 0..len2 {
                    let v = self.region.item(args[0], i);
                    self.region.set_item(out, len1 + i, v);
                }
                Ok(out)
            }
            Builtin::ArrSpread => {
                let xs = args[0];
                match xs.tag() {
                    Tag::Null | Tag::Undefined => Err(End::Error),
                    Tag::Arr => {
                        let len = self.region.array_len(xs);
                        for i in 0..len {
                            *fuel -= 1;
                            let v = self.region.item(xs, i);
                            self.region.push(&mut self.meter, recv, v, fuel)?;
                        }
                        Ok(recv)
                    }
                    _ => Err(self.unsupported(program, 9)),
                }
            }
            Builtin::HasKey => self.builtin_has_key(program, names, recv, args[0], fuel),
            Builtin::ArrIsArray => Ok(Self::builtin_arr_is_array(args[0])),
            Builtin::ObjHasOwn => self.builtin_obj_has_own(program, names, args[0], args[1], fuel),
            Builtin::StrFromCharCode => self.builtin_str_from_char_code(program, args[0]),
            Builtin::Pow
            | Builtin::BitAnd
            | Builtin::BitOr
            | Builtin::BitXor
            | Builtin::BitNot
            | Builtin::Shl
            | Builtin::Shr
            | Builtin::Ushr
            | Builtin::ArrReverse
            | Builtin::ArrShift
            | Builtin::ArrUnshift
            | Builtin::ArrToSorted
            | Builtin::ArrSort => self.builtin_s15(program, builtin, recv, args[0], fuel),
            Builtin::ObjKeys => self.builtin_obj_keys(program, names, args[0], fuel),
            Builtin::ObjValues => self.builtin_obj_values(program, args[0], fuel),
            Builtin::ObjEntries => self.builtin_obj_entries(program, names, args[0], fuel),
            Builtin::ObjFromEntries => self.builtin_obj_from_entries(program, names, args[0], fuel),
            Builtin::ObjAssign => self.builtin_obj_assign(program, names, recv, args[0], fuel),
            Builtin::Typeof => {
                let (slot, ascii): (usize, &[u8]) = match recv.tag() {
                    Tag::Undefined => (0, b"undefined"),
                    Tag::True | Tag::False => (1, b"boolean"),
                    Tag::Number => (2, b"number"),
                    Tag::Str => (3, b"string"),
                    Tag::Null | Tag::Obj | Tag::Arr | Tag::Map => (4, b"object"),
                };
                if let Some(cached) = self.typeof_strs[slot] {
                    return Ok(cached);
                }
                let units: Vec<u16> = ascii.iter().map(|&b| u16::from(b)).collect();
                let s = self.region.new_string(&mut self.meter, &units)?;
                self.typeof_strs[slot] = Some(s);
                Ok(s)
            }
            Builtin::MathFloor
            | Builtin::MathCeil
            | Builtin::MathRound
            | Builtin::MathTrunc
            | Builtin::MathAbs => {
                let Some(x) = args[0].as_number() else {
                    return Err(self.unsupported(program, 10));
                };
                let out = match builtin {
                    Builtin::MathFloor => x.floor(),
                    Builtin::MathCeil => preserve_neg_zero(x.ceil(), x),
                    Builtin::MathRound => js_math_round(x),
                    Builtin::MathTrunc => preserve_neg_zero(x.trunc(), x),
                    Builtin::MathAbs => x.abs(),
                    _ => unreachable!(),
                };
                Ok(Value::number(out))
            }
            Builtin::MathMin | Builtin::MathMax => {
                let (Some(a), Some(b)) = (args[0].as_number(), args[1].as_number()) else {
                    return Err(self.unsupported(program, 10));
                };
                let out = if a.is_nan() || b.is_nan() {
                    f64::NAN
                } else if builtin == Builtin::MathMin {
                    if a == 0.0 && b == 0.0 {
                        if a.is_sign_negative() || b.is_sign_negative() {
                            -0.0
                        } else {
                            0.0
                        }
                    } else if a < b {
                        a
                    } else {
                        b
                    }
                } else if a == 0.0 && b == 0.0 {
                    if a.is_sign_positive() || b.is_sign_positive() {
                        0.0
                    } else {
                        -0.0
                    }
                } else if a > b {
                    a
                } else {
                    b
                };
                Ok(Value::number(out))
            }
            Builtin::NumIsFinite => Ok(Value::boolean(
                args[0].as_number().is_some_and(f64::is_finite),
            )),
            Builtin::NumIsNaN => Ok(Value::boolean(args[0].as_number().is_some_and(f64::is_nan))),
            Builtin::NumIsInteger => Ok(Value::boolean(
                args[0]
                    .as_number()
                    .is_some_and(|n| n.is_finite() && n.trunc() == n),
            )),
            Builtin::NumIsSafeInteger => Ok(Value::boolean(args[0].as_number().is_some_and(|n| {
                n.is_finite() && n.trunc() == n && n.abs() <= 9_007_199_254_740_991.0
            }))),
            Builtin::ParseInt => self.builtin_parse_int(program, args[0], arg(1), fuel),
            Builtin::ParseFloat => self.builtin_parse_float(program, args[0], fuel),
            Builtin::JsonStringify => self.builtin_json_stringify(program, names, args[0], fuel),
            Builtin::JsonParse => self.builtin_json_parse(names, args[0], fuel),
            Builtin::MapGet => {
                if recv.tag() != Tag::Map {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                Ok(self.region.map_get(recv, args[0], fuel))
            }
            Builtin::MapSet => {
                if recv.tag() != Tag::Map {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                self.region
                    .map_set(&mut self.meter, recv, args[0], args[1], fuel)
            }
            Builtin::MapHas => {
                if recv.tag() != Tag::Map {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                Ok(Value::boolean(self.region.map_has(recv, args[0], fuel)))
            }
            Builtin::MapDelete => {
                if recv.tag() != Tag::Map {
                    return Err(End::Error);
                }
                if args[0].tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                Ok(Value::boolean(self.region.map_delete(recv, args[0], fuel)))
            }
            Builtin::MapEntries => match recv.tag() {
                Tag::Arr => Ok(recv),
                Tag::Map => self.region.map_entries_array(&mut self.meter, recv, fuel),
                Tag::Undefined | Tag::Null => Err(End::Error),
                _ => Err(self.unsupported(program, 8)),
            },
        }
    }
}
