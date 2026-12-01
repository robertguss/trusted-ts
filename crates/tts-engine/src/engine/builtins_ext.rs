//! Extended ECMA-262 string, object-spread, number-parsing, and JSON builtins (`contract.md` §3.3, §3.6).

use std::fmt::Write;

use super::alloc::{
    check_str_capacity, collect_obj_entries, dedup_sort_obj_entries, ecma_to_int32, ecma_to_uint32,
    entry_key_units, find_u16_subslice, push_ascii_to_u16, push_byte_checked, push_u16_checked,
    require_tag, trim_leading_ws_and_sign, write_obj_slice,
};
use super::machine::Machine;
use super::number::units_of;
use tts_kernel::End;
use tts_kernel::bytecode::Program;
use tts_kernel::names::{Names, key_index};
use tts_kernel::object::{OBJ, header, high, object_words, pair, write_object};
use tts_kernel::value::{Tag, Value};

fn append_substitution(
    repl: &[u16],
    matched: &[u16],
    full: &[u16],
    pos: usize,
    out: &mut Vec<u16>,
    max_alloc: usize,
) -> Result<(), End> {
    let mut i = 0;
    while i < repl.len() {
        if repl[i] == u16::from(b'$') && i + 1 < repl.len() {
            let sub: Option<&[u16]> = match repl[i + 1] {
                c if c == u16::from(b'$') => Some(&repl[i..=i]),
                c if c == u16::from(b'&') => Some(matched),
                c if c == u16::from(b'`') => Some(&full[..pos]),
                c if c == u16::from(b'\'') => Some(&full[pos + matched.len()..]),
                _ => None,
            };
            if let Some(seg) = sub {
                push_u16_checked(out, seg, max_alloc)?;
                i += 2;
                continue;
            }
        }
        push_u16_checked(out, &repl[i..=i], max_alloc)?;
        i += 1;
    }
    Ok(())
}

fn quote_json_units(units: &[u16], out: &mut Vec<u16>, max_alloc: usize) -> Result<(), End> {
    check_str_capacity(out.len() + 2 + units.len(), max_alloc)?;
    out.push(u16::from(b'"'));
    if units
        .iter()
        .all(|&u| u >= 0x20 && u != 0x22 && u != 0x5C && !(0xD800..=0xDFFF).contains(&u))
    {
        out.extend_from_slice(units);
        out.push(u16::from(b'"'));
        return Ok(());
    }
    let mut hex_buf = String::with_capacity(6);
    for decoded in char::decode_utf16(units.iter().copied()) {
        let esc = match decoded {
            Ok('"') => Some("\\\""),
            Ok('\\') => Some("\\\\"),
            Ok('\u{08}') => Some("\\b"),
            Ok('\u{0c}') => Some("\\f"),
            Ok('\n') => Some("\\n"),
            Ok('\r') => Some("\\r"),
            Ok('\t') => Some("\\t"),
            _ => None,
        };
        if let Some(s) = esc {
            push_ascii_to_u16(s, out, max_alloc)?;
        } else if let Ok(ch) = decoded
            && (ch as u32) >= 0x20
        {
            push_u16_checked(out, ch.encode_utf16(&mut [0u16; 2]), max_alloc)?;
        } else {
            let code = match decoded {
                Ok(c) => c as u32,
                Err(lone) => u32::from(lone.unpaired_surrogate()),
            };
            hex_buf.clear();
            let _ = write!(hex_buf, "\\u{code:04x}");
            push_ascii_to_u16(&hex_buf, out, max_alloc)?;
        }
    }
    push_byte_checked(out, b'"', max_alloc)
}

fn skip_u16_digits(s: &[u16], mut idx: usize) -> usize {
    while idx < s.len() && (0x30..=0x39).contains(&s[idx]) {
        idx += 1;
    }
    idx
}

impl Machine {
    pub(super) fn builtin_split(
        &mut self,
        program: &Program,
        recv: Value,
        sep: Value,
        limit_arg: Option<Value>,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        require_tag(recv, Tag::Str)?;
        self.require_str_arg(program, sep, 8)?;
        let lim = match limit_arg.filter(|&v| v != Value::UNDEFINED) {
            None => u32::MAX as usize,
            Some(v) => ecma_to_uint32(self.require_num(program, v, 8)?) as usize,
        };
        let out = self.region.new_array(&mut self.meter, 0)?;
        if lim == 0 {
            return Ok(out);
        }
        let hay_len = self.region.units(recv).len();
        let sep_len = self.region.units(sep).len();
        if sep_len == 0 {
            for i in 0..hay_len.min(lim) {
                *fuel -= 1;
                let ch = self.region.slice_string(&mut self.meter, recv, i, 1)?;
                self.region.push(&mut self.meter, out, ch, fuel)?;
            }
            return Ok(out);
        }
        if hay_len == 0 {
            self.region.push(&mut self.meter, out, recv, fuel)?;
            return Ok(out);
        }
        let (mut p, mut pushed) = (0usize, 0usize);
        loop {
            let found = if p + sep_len > hay_len {
                None
            } else {
                find_u16_subslice(
                    self.region.units(recv),
                    self.region.units(sep),
                    p,
                    hay_len - sep_len,
                    false,
                    fuel,
                )
            };
            let seg =
                self.region
                    .slice_string(&mut self.meter, recv, p, found.unwrap_or(hay_len) - p)?;
            self.region.push(&mut self.meter, out, seg, fuel)?;
            let Some(pos) = found else {
                return Ok(out);
            };
            pushed += 1;
            if pushed == lim {
                return Ok(out);
            }
            p = pos + sep_len;
        }
    }

    pub(super) fn builtin_replace(
        &mut self,
        program: &Program,
        recv: Value,
        search_val: Value,
        repl_val: Value,
        all: bool,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        require_tag(recv, Tag::Str)?;
        self.require_str_arg(program, search_val, 8)?;
        self.require_str_arg(program, repl_val, 8)?;
        let max_alloc = self.meter.largest();
        let out = {
            let hay = self.region.units(recv);
            let search = self.region.units(search_val);
            let repl = self.region.units(repl_val);
            *fuel -= hay.len() as i64 / 8;
            let mut acc = Vec::new();
            if search.is_empty() {
                if !all {
                    append_substitution(repl, search, hay, 0, &mut acc, max_alloc)?;
                    push_u16_checked(&mut acc, hay, max_alloc)?;
                } else {
                    for i in 0..hay.len() {
                        *fuel -= 1 + (repl.len() as i64 / 16);
                        append_substitution(repl, search, hay, i, &mut acc, max_alloc)?;
                        push_u16_checked(&mut acc, &hay[i..=i], max_alloc)?;
                    }
                    *fuel -= 1 + (repl.len() as i64 / 16);
                    append_substitution(repl, search, hay, hay.len(), &mut acc, max_alloc)?;
                }
            } else if search.len() > hay.len() {
                return Ok(recv);
            } else {
                let (mut p, mut any_match) = (0usize, false);
                while p + search.len() <= hay.len() {
                    *fuel -= 1 + (search.len() as i64 / 32);
                    if &hay[p..p + search.len()] == search {
                        any_match = true;
                        *fuel -= repl.len() as i64 / 8;
                        append_substitution(repl, search, hay, p, &mut acc, max_alloc)?;
                        p += search.len();
                        if !all {
                            break;
                        }
                    } else {
                        push_u16_checked(&mut acc, &hay[p..=p], max_alloc)?;
                        p += 1;
                    }
                }
                if !any_match {
                    return Ok(recv);
                }
                if p < hay.len() {
                    push_u16_checked(&mut acc, &hay[p..], max_alloc)?;
                }
            }
            *fuel -= acc.len() as i64 / 8;
            acc
        };
        self.region.new_string(&mut self.meter, &out)
    }

    pub(super) fn builtin_pad(
        &mut self,
        program: &Program,
        recv: Value,
        max_len_val: Value,
        fill_arg: Option<Value>,
        at_start: bool,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        require_tag(recv, Tag::Str)?;
        let max_n = self.require_num(program, max_len_val, 8)?;
        let custom_fill = self.opt_str_arg(program, fill_arg, 8)?;
        let str_len = self.region.units(recv).len();
        if max_n.is_nan() || max_n <= str_len as f64 {
            return Ok(recv);
        }
        if max_n == f64::INFINITY || max_n.trunc() > u32::MAX as f64 {
            return Err(End::Memory);
        }
        let target_len = max_n.trunc() as usize;
        let max_alloc = self.meter.largest();
        let default_space = [u16::from(b' ')];
        let out = {
            let s = self.region.units(recv);
            let fill = custom_fill.map_or(&default_space[..], |fv| self.region.units(fv));
            if fill.is_empty() {
                return Ok(recv);
            }
            check_str_capacity(target_len, max_alloc)?;
            let pad_len = target_len - str_len;
            *fuel -= target_len as i64 / 8;
            let mut acc = Vec::with_capacity(target_len);
            if !at_start {
                acc.extend_from_slice(s);
            }
            for _ in 0..(pad_len / fill.len()) {
                acc.extend_from_slice(fill);
            }
            acc.extend_from_slice(&fill[..pad_len % fill.len()]);
            if at_start {
                acc.extend_from_slice(s);
            }
            acc
        };
        self.region.new_string(&mut self.meter, &out)
    }

    pub(super) fn builtin_repeat(
        &mut self,
        program: &Program,
        recv: Value,
        count_val: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        require_tag(recv, Tag::Str)?;
        let n = self.require_num(program, count_val, 8)?;
        if n < 0.0 || n == f64::INFINITY {
            return Err(self.unsupported(program, 8));
        }
        let times = if n.is_nan() || n == 0.0 {
            0usize
        } else if n.trunc() > usize::MAX as f64 {
            return Err(End::Memory);
        } else {
            n.trunc() as usize
        };
        let str_len = self.region.units(recv).len();
        if times == 0 || str_len == 0 {
            return self.region.new_string(&mut self.meter, &[]);
        }
        let total = str_len.checked_mul(times).ok_or(End::Memory)?;
        check_str_capacity(total, self.meter.largest())?;
        *fuel -= total as i64 / 8;
        let out = self.region.units(recv).repeat(times);
        self.region.new_string(&mut self.meter, &out)
    }

    pub(super) fn builtin_join(
        &mut self,
        program: &Program,
        recv: Value,
        sep_arg: Option<Value>,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        require_tag(recv, Tag::Arr)?;
        let custom_sep = self.opt_str_arg(program, sep_arg, 9)?;
        let len = self.region.array_len(recv);
        if len == 0 {
            return self.region.new_string(&mut self.meter, &[]);
        }
        let max_alloc = self.meter.largest();
        let default_comma = [u16::from(b',')];
        let mut digits = [0u16; 32];
        let out = {
            let sep = custom_sep.map_or(&default_comma[..], |sv| self.region.units(sv));
            let mut acc = Vec::new();
            for i in 0..len {
                *fuel -= 1;
                if i > 0 && !sep.is_empty() {
                    push_u16_checked(&mut acc, sep, max_alloc)?;
                }
                let el = self.region.item(recv, i);
                match el.tag() {
                    Tag::Undefined | Tag::Null => {}
                    Tag::True => push_ascii_to_u16("true", &mut acc, max_alloc)?,
                    Tag::False => push_ascii_to_u16("false", &mut acc, max_alloc)?,
                    Tag::Number => push_u16_checked(
                        &mut acc,
                        units_of(el.as_number().unwrap_or(0.0), &mut digits),
                        max_alloc,
                    )?,
                    Tag::Str => push_u16_checked(&mut acc, self.region.units(el), max_alloc)?,
                    Tag::Obj | Tag::Arr | Tag::Map | Tag::Set => {
                        return Err(self.unsupported(program, 9));
                    }
                }
            }
            *fuel -= acc.len() as i64 / 8;
            acc
        };
        self.region.new_string(&mut self.meter, &out)
    }

    pub(super) fn builtin_obj_assign(
        &mut self,
        program: &Program,
        names: &Names,
        target: Value,
        src: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        match target.tag() {
            Tag::Null | Tag::Undefined => return Err(End::Error),
            Tag::Obj => {}
            _ => return Err(self.unsupported(program, 10)),
        }
        match src.tag() {
            Tag::Null | Tag::Undefined => Ok(target),
            Tag::Obj => {
                let src_entries = collect_obj_entries(&self.region, src, fuel);
                if src_entries.is_empty() {
                    return Ok(target);
                }
                let simple = src_entries
                    .iter()
                    .all(|&(ek, _)| u32::try_from(ek).is_ok_and(|id| names.index(id).is_none()));
                if simple {
                    let mut at = target.index();
                    let dst_simple = loop {
                        let (used, next) = self.region.chunk(at);
                        if (0..used).any(|i| u32::try_from(self.region.entry(at, i).0).is_err()) {
                            break false;
                        }
                        if next == 0 {
                            break true;
                        }
                        at = next;
                    };
                    if dst_simple {
                        for (ek, ev) in src_entries {
                            self.region
                                .put(&mut self.meter, target, ek as u32, ev, fuel)?;
                        }
                        return Ok(target);
                    }
                }
                let dst_entries = collect_obj_entries(&self.region, target, fuel);
                let raw: Vec<_> = dst_entries
                    .into_iter()
                    .chain(src_entries)
                    .map(|(ek, ev)| {
                        let u = entry_key_units(&self.region, names, ek).to_vec();
                        let idx =
                            u32::try_from(ek).map_or_else(|_| key_index(&u), |i| names.index(i));
                        (u, ek, idx, ev)
                    })
                    .collect();
                let merged = dedup_sort_obj_entries(raw);
                let n = merged.len();
                *fuel -= n as i64;
                let root = target.index();
                let room0 = high(self.region.get(root + 1));
                if n <= room0 {
                    write_obj_slice(&mut self.region, root, merged);
                    self.region.set(root, header(OBJ, n));
                    self.region.set(root + 1, pair(0, room0));
                } else {
                    let rem = n - room0;
                    let tail = self.region.alloc(&mut self.meter, object_words(rem))?;
                    write_object(self.region.words_mut(tail, 2), rem);
                    write_obj_slice(&mut self.region, tail, merged[room0..].iter().copied());
                    write_obj_slice(&mut self.region, root, merged[..room0].iter().copied());
                    self.region.set(root, header(OBJ, room0));
                    self.region.set(root + 1, pair(tail, room0));
                }
                Ok(target)
            }
            _ => Err(self.unsupported(program, 10)),
        }
    }

    pub(super) fn builtin_parse_int(
        &self,
        program: &Program,
        str_val: Value,
        radix_arg: Option<Value>,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        self.require_str_arg(program, str_val, 10)?;
        let raw_r = match radix_arg.filter(|&v| v != Value::UNDEFINED) {
            None => 0i32,
            Some(v) => ecma_to_int32(self.require_num(program, v, 10)?),
        };
        let units = self.region.units(str_val);
        *fuel -= units.len() as i64 / 16;
        let (mut s, neg) = trim_leading_ws_and_sign(units);
        let mut radix = if raw_r == 0 {
            10u32
        } else if (2..=36).contains(&raw_r) {
            raw_r as u32
        } else {
            return Ok(Value::number(f64::NAN));
        };
        if (raw_r == 0 || raw_r == 16)
            && s.len() >= 2
            && s[0] == u16::from(b'0')
            && matches!(s[1], 0x78 | 0x58)
        {
            s = &s[2..];
            radix = 16;
        }
        let digit_of = |u: u16| -> Option<u32> {
            let d = match u {
                0x30..=0x39 => u32::from(u - 0x30),
                0x41..=0x5A => u32::from(u - 0x41) + 10,
                0x61..=0x7A => u32::from(u - 0x61) + 10,
                _ => return None,
            };
            (d < radix).then_some(d)
        };
        let valid_len = s
            .iter()
            .position(|&u| digit_of(u).is_none())
            .unwrap_or(s.len());
        if valid_len == 0 {
            return Ok(Value::number(f64::NAN));
        }
        let digits = &s[..valid_len];
        let trimmed = digits
            .iter()
            .position(|&u| u != 0x30)
            .unwrap_or(digits.len());
        let significant = &digits[trimmed..];
        if significant.is_empty() {
            return Ok(Value::number(if neg { -0.0 } else { 0.0 }));
        }
        let mag = if radix == 10 {
            let ascii: String = significant.iter().map(|&u| u as u8 as char).collect();
            ascii.parse::<f64>().unwrap_or(f64::INFINITY)
        } else {
            significant
                .iter()
                .try_fold(0u128, |acc, &u| {
                    acc.checked_mul(u128::from(radix))?
                        .checked_add(u128::from(digit_of(u).unwrap()))
                })
                .map_or_else(
                    || {
                        significant.iter().fold(0.0f64, |f, &u| {
                            f * f64::from(radix) + f64::from(digit_of(u).unwrap())
                        })
                    },
                    |val128| val128 as f64,
                )
        };
        Ok(Value::number(if neg { -mag } else { mag }))
    }

    pub(super) fn builtin_parse_float(
        &self,
        program: &Program,
        str_val: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        self.require_str_arg(program, str_val, 10)?;
        let units = self.region.units(str_val);
        *fuel -= units.len() as i64 / 16;
        let (s, neg) = trim_leading_ws_and_sign(units);
        if s.starts_with(&(*b"Infinity").map(u16::from)) {
            return Ok(Value::number(if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }));
        }
        let mut idx = skip_u16_digits(s, 0);
        let mut has_digits = idx > 0;
        if s.get(idx) == Some(&u16::from(b'.'))
            && (has_digits || s.get(idx + 1).is_some_and(|u| (0x30..=0x39).contains(u)))
        {
            let frac_start = idx + 1;
            idx = skip_u16_digits(s, frac_start);
            has_digits |= idx > frac_start;
        }
        if !has_digits {
            return Ok(Value::number(f64::NAN));
        }
        if matches!(s.get(idx), Some(0x65 | 0x45)) {
            let mut exp_idx = idx + 1;
            if matches!(s.get(exp_idx), Some(0x2B | 0x2D)) {
                exp_idx += 1;
            }
            let exp_end = skip_u16_digits(s, exp_idx);
            if exp_end > exp_idx {
                idx = exp_end;
            }
        }
        let ascii: String = s[..idx].iter().map(|&u| u as u8 as char).collect();
        let mag = ascii.parse::<f64>().unwrap_or(f64::NAN);
        Ok(Value::number(if neg { -mag } else { mag }))
    }

    pub(super) fn builtin_json_stringify(
        &mut self,
        program: &Program,
        names: &Names,
        root: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        if root == Value::UNDEFINED {
            return Ok(Value::UNDEFINED);
        }
        struct JsonFrame {
            head: usize,
            chunk: usize,
            next: usize,
            array: bool,
            any: bool,
        }
        let max_alloc = self.meter.largest();
        let out = {
            let (mut acc, mut stack) = (Vec::new(), Vec::new());
            let mut digits = ryu_js::Buffer::new();
            let reg = &self.region;
            let mut push_val = |val: Value,
                                acc: &mut Vec<u16>,
                                stack: &mut Vec<JsonFrame>,
                                fuel: &mut i64|
             -> Result<(), End> {
                match val.tag() {
                    Tag::Number => push_ascii_to_u16(
                        match val.as_number() {
                            Some(n) if n.is_finite() => digits.format_finite(n),
                            _ => "null",
                        },
                        acc,
                        max_alloc,
                    )?,
                    Tag::Undefined | Tag::Null | Tag::False | Tag::True => push_ascii_to_u16(
                        match val.tag() {
                            Tag::False => "false",
                            Tag::True => "true",
                            _ => "null",
                        },
                        acc,
                        max_alloc,
                    )?,
                    Tag::Str => {
                        let u = reg.units(val);
                        *fuel -= u.len() as i64 / 8;
                        quote_json_units(u, acc, max_alloc)?;
                    }
                    Tag::Map | Tag::Set => return Err(self.unsupported(program, 10)),
                    Tag::Arr | Tag::Obj => {
                        let head = val.index();
                        *fuel -= stack.len() as i64 / 8;
                        if stack.iter().any(|f| f.head == head) {
                            return Err(End::Error);
                        }
                        let array = val.tag() == Tag::Arr;
                        push_byte_checked(acc, if array { b'[' } else { b'{' }, max_alloc)?;
                        stack.push(JsonFrame {
                            head,
                            chunk: head,
                            next: 0,
                            array,
                            any: false,
                        });
                    }
                }
                Ok(())
            };

            push_val(root, &mut acc, &mut stack, fuel)?;

            while let Some(frame) = stack.last_mut() {
                *fuel -= 1;
                let container = Value::reference(Tag::Arr, frame.head);
                let child = if frame.array {
                    if frame.next == reg.array_len(container) {
                        push_byte_checked(&mut acc, b']', max_alloc)?;
                        stack.pop();
                        continue;
                    }
                    if frame.next > 0 {
                        push_byte_checked(&mut acc, b',', max_alloc)?;
                    }
                    let idx = frame.next;
                    frame.next += 1;
                    reg.item(container, idx)
                } else {
                    let (used, following) = reg.chunk(frame.chunk);
                    if frame.next == used {
                        if following == 0 {
                            push_byte_checked(&mut acc, b'}', max_alloc)?;
                            stack.pop();
                        } else {
                            (frame.chunk, frame.next) = (following, 0);
                        }
                        continue;
                    }
                    let idx = frame.next;
                    frame.next += 1;
                    let (key, value) = reg.entry(frame.chunk, idx);
                    if value == Value::UNDEFINED {
                        continue;
                    }
                    if frame.any {
                        push_byte_checked(&mut acc, b',', max_alloc)?;
                    }
                    frame.any = true;
                    let ku = entry_key_units(reg, names, key);
                    *fuel -= ku.len() as i64 / 8;
                    quote_json_units(ku, &mut acc, max_alloc)?;
                    push_byte_checked(&mut acc, b':', max_alloc)?;
                    value
                };
                push_val(child, &mut acc, &mut stack, fuel)?;
            }
            acc
        };
        self.region.new_string(&mut self.meter, &out)
    }
}
