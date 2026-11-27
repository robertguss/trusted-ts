//! Extended ECMA-262 string, object-spread, number-parsing, and JSON builtins (`contract.md` §3.3, §3.6).

use std::fmt::Write;

use super::alloc::{
    check_str_capacity, collect_obj_entries, dedup_sort_obj_entries, ecma_to_int32, ecma_to_uint32,
    entry_key_units, push_ascii_to_u16, push_byte_checked, push_u16_checked, require_tag,
    trim_leading_ws_and_sign,
};
use super::machine::Machine;
use super::number::units_of;
use tts_kernel::End;
use tts_kernel::bytecode::Program;
use tts_kernel::names::{Names, key_index};
use tts_kernel::object::{OBJ, header, high, object_words, pair, write_object};
use tts_kernel::region::Region;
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
    let mut hex_buf = String::with_capacity(6);
    for decoded in char::decode_utf16(units.iter().copied()) {
        match decoded {
            Ok('"') => push_ascii_to_u16("\\\"", out, max_alloc)?,
            Ok('\\') => push_ascii_to_u16("\\\\", out, max_alloc)?,
            Ok('\u{08}') => push_ascii_to_u16("\\b", out, max_alloc)?,
            Ok('\u{0c}') => push_ascii_to_u16("\\f", out, max_alloc)?,
            Ok('\n') => push_ascii_to_u16("\\n", out, max_alloc)?,
            Ok('\r') => push_ascii_to_u16("\\r", out, max_alloc)?,
            Ok('\t') => push_ascii_to_u16("\\t", out, max_alloc)?,
            Ok(ctrl) if (ctrl as u32) < 0x20 => {
                hex_buf.clear();
                let _ = write!(hex_buf, "\\u{:04x}", ctrl as u32);
                push_ascii_to_u16(&hex_buf, out, max_alloc)?;
            }
            Ok(ch) => {
                let mut buf = [0u16; 2];
                push_u16_checked(out, ch.encode_utf16(&mut buf), max_alloc)?;
            }
            Err(lone) => {
                hex_buf.clear();
                let _ = write!(hex_buf, "\\u{:04x}", lone.unpaired_surrogate());
                push_ascii_to_u16(&hex_buf, out, max_alloc)?;
            }
        }
    }
    push_byte_checked(out, b'"', max_alloc)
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
            let found = {
                let (hay, needle) = (self.region.units(recv), self.region.units(sep));
                if p + sep_len > hay_len {
                    None
                } else {
                    (p..=hay_len - sep_len).find(|&pos| {
                        *fuel -= 1 + (sep_len as i64 / 32);
                        &hay[pos..pos + sep_len] == needle
                    })
                }
            };
            let seg_end = found.unwrap_or(hay_len);
            let seg = self
                .region
                .slice_string(&mut self.meter, recv, p, seg_end - p)?;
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
        let out = {
            let s = self.region.units(recv);
            let mut acc = Vec::with_capacity(total);
            for _ in 0..times {
                acc.extend_from_slice(s);
            }
            acc
        };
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
                let simple_non_index = |ek: u64| -> Option<u32> {
                    let id = u32::try_from(ek).ok()?;
                    names.index(id).is_none().then_some(id)
                };
                if src_entries
                    .iter()
                    .all(|&(ek, _)| simple_non_index(ek).is_some())
                {
                    let mut dst_simple = true;
                    let mut at = target.index();
                    loop {
                        let (used, next) = self.region.chunk(at);
                        if (0..used).any(|idx| u32::try_from(self.region.entry(at, idx).0).is_err())
                        {
                            dst_simple = false;
                            break;
                        }
                        if next == 0 {
                            break;
                        }
                        at = next;
                    }
                    if dst_simple {
                        for (ek, ev) in src_entries {
                            self.region
                                .put(&mut self.meter, target, ek as u32, ev, fuel)?;
                        }
                        return Ok(target);
                    }
                }
                let dst_entries = collect_obj_entries(&self.region, target, fuel);
                let mut raw = Vec::with_capacity(dst_entries.len() + src_entries.len());
                for (ek, ev) in dst_entries.into_iter().chain(src_entries) {
                    let (units, idx) = match u32::try_from(ek) {
                        Ok(id) => (names.units(id).to_vec(), names.index(id)),
                        Err(_) => {
                            let u = self.region.units(Value::from_bits(ek)).to_vec();
                            let ki = key_index(&u);
                            (u, ki)
                        }
                    };
                    raw.push((units, ek, idx, ev));
                }
                let merged = dedup_sort_obj_entries(raw);
                let n = merged.len();
                *fuel -= n as i64;
                let root = target.index();
                let room0 = high(self.region.get(root + 1));
                let write_slice = |reg: &mut Region, base: usize, items: &[(u64, Value)]| {
                    for (i, &(k, v)) in items.iter().enumerate() {
                        reg.set(base + 2 + 2 * i, k);
                        reg.set(base + 3 + 2 * i, v.bits());
                    }
                };
                if n <= room0 {
                    write_slice(&mut self.region, root, &merged);
                    self.region.set(root, header(OBJ, n));
                    self.region.set(root + 1, pair(0, room0));
                } else {
                    let rem = n - room0;
                    let tail = self.region.alloc(&mut self.meter, object_words(rem))?;
                    write_object(self.region.words_mut(tail, 2), rem);
                    write_slice(&mut self.region, tail, &merged[room0..]);
                    write_slice(&mut self.region, root, &merged[..room0]);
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
        let mut strip_prefix = true;
        let mut radix = if raw_r != 0 {
            if !(2..=36).contains(&raw_r) {
                return Ok(Value::number(f64::NAN));
            }
            if raw_r != 16 {
                strip_prefix = false;
            }
            raw_r as u32
        } else {
            10
        };
        if strip_prefix
            && s.len() >= 2
            && s[0] == u16::from(b'0')
            && (s[1] == u16::from(b'x') || s[1] == u16::from(b'X'))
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
        let trimmed_start = digits
            .iter()
            .position(|&u| u != u16::from(b'0'))
            .unwrap_or(digits.len());
        let significant = &digits[trimmed_start..];
        if significant.is_empty() {
            return Ok(Value::number(if neg { -0.0 } else { 0.0 }));
        }
        let mag = if radix == 10 {
            let ascii: String = significant.iter().map(|&u| u as u8 as char).collect();
            ascii.parse::<f64>().unwrap_or(f64::INFINITY)
        } else {
            let mut exact: Option<u128> = Some(0);
            for &u in significant {
                let d = u128::from(digit_of(u).unwrap());
                exact = exact
                    .and_then(|acc| acc.checked_mul(u128::from(radix)))
                    .and_then(|acc| acc.checked_add(d));
                if exact.is_none() {
                    break;
                }
            }
            exact.map_or_else(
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
        let inf = (*b"Infinity").map(u16::from);
        if s.starts_with(&inf) {
            return Ok(Value::number(if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }));
        }
        let is_digit = |u: u16| (0x30..=0x39).contains(&u);
        let mut idx = 0usize;
        while idx < s.len() && is_digit(s[idx]) {
            idx += 1;
        }
        let mut has_digits = idx > 0;
        if idx < s.len()
            && s[idx] == u16::from(b'.')
            && (has_digits || (idx + 1 < s.len() && is_digit(s[idx + 1])))
        {
            idx += 1;
            let frac_start = idx;
            while idx < s.len() && is_digit(s[idx]) {
                idx += 1;
            }
            has_digits |= idx > frac_start;
        }
        if !has_digits {
            return Ok(Value::number(f64::NAN));
        }
        if idx < s.len() && (s[idx] == u16::from(b'e') || s[idx] == u16::from(b'E')) {
            let mut exp_idx = idx + 1;
            if exp_idx < s.len() && (s[exp_idx] == u16::from(b'+') || s[exp_idx] == u16::from(b'-'))
            {
                exp_idx += 1;
            }
            let exp_digits_start = exp_idx;
            while exp_idx < s.len() && is_digit(s[exp_idx]) {
                exp_idx += 1;
            }
            if exp_idx > exp_digits_start {
                idx = exp_idx;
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
            let mut acc: Vec<u16> = Vec::new();
            let mut stack: Vec<JsonFrame> = Vec::new();
            let mut digits = ryu_js::Buffer::new();

            let push_scalar_or_open = |val: Value,
                                       reg: &Region,
                                       acc: &mut Vec<u16>,
                                       stack: &mut Vec<JsonFrame>,
                                       digits: &mut ryu_js::Buffer,
                                       fuel: &mut i64|
             -> Result<(), End> {
                match val.tag() {
                    Tag::Number => {
                        let s = match val.as_number() {
                            Some(n) if n.is_finite() => digits.format_finite(n),
                            _ => "null",
                        };
                        push_ascii_to_u16(s, acc, max_alloc)?;
                    }
                    Tag::Undefined | Tag::Null => push_ascii_to_u16("null", acc, max_alloc)?,
                    Tag::False => push_ascii_to_u16("false", acc, max_alloc)?,
                    Tag::True => push_ascii_to_u16("true", acc, max_alloc)?,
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
                        let is_arr = val.tag() == Tag::Arr;
                        push_byte_checked(acc, if is_arr { b'[' } else { b'{' }, max_alloc)?;
                        stack.push(JsonFrame {
                            head,
                            chunk: head,
                            next: 0,
                            array: is_arr,
                            any: false,
                        });
                    }
                }
                Ok(())
            };

            push_scalar_or_open(root, &self.region, &mut acc, &mut stack, &mut digits, fuel)?;

            while let Some(frame) = stack.last_mut() {
                *fuel -= 1;
                let container = Value::reference(Tag::Arr, frame.head);
                let child = if frame.array {
                    if frame.next == self.region.array_len(container) {
                        push_byte_checked(&mut acc, b']', max_alloc)?;
                        stack.pop();
                        continue;
                    }
                    if frame.next > 0 {
                        push_byte_checked(&mut acc, b',', max_alloc)?;
                    }
                    let idx = frame.next;
                    frame.next += 1;
                    self.region.item(container, idx)
                } else {
                    let (used, following) = self.region.chunk(frame.chunk);
                    if frame.next == used {
                        if following == 0 {
                            push_byte_checked(&mut acc, b'}', max_alloc)?;
                            stack.pop();
                        } else {
                            frame.chunk = following;
                            frame.next = 0;
                        }
                        continue;
                    }
                    let idx = frame.next;
                    frame.next += 1;
                    let (key, value) = self.region.entry(frame.chunk, idx);
                    if value == Value::UNDEFINED {
                        continue;
                    }
                    if frame.any {
                        push_byte_checked(&mut acc, b',', max_alloc)?;
                    }
                    frame.any = true;
                    let ku = entry_key_units(&self.region, names, key);
                    *fuel -= ku.len() as i64 / 8;
                    quote_json_units(ku, &mut acc, max_alloc)?;
                    push_byte_checked(&mut acc, b':', max_alloc)?;
                    value
                };
                push_scalar_or_open(child, &self.region, &mut acc, &mut stack, &mut digits, fuel)?;
            }
            acc
        };
        self.region.new_string(&mut self.meter, &out)
    }
}
