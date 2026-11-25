//! Extended ECMA-262 string, object, number-parsing, and JSON builtins (`contract.md` §3.3, §3.6).

use std::collections::HashMap;
use std::fmt::Write;

use super::builtins::{check_str_capacity, is_ecma_ws};
use super::interp::Machine;
use super::number::units_of;
use tts_kernel::End;
use tts_kernel::bytecode::Program;
use tts_kernel::names::{Names, key_index};
use tts_kernel::object::{array_words, object_words, write_object};
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};

fn ecma_to_uint32(n: f64) -> u32 {
    if !n.is_finite() || n == 0.0 {
        0
    } else {
        n.trunc().rem_euclid(4_294_967_296.0) as u32
    }
}

fn ecma_to_int32(n: f64) -> i32 {
    ecma_to_uint32(n) as i32
}

fn entry_key_units<'a>(region: &'a Region, names: &'a Names, key: u64) -> &'a [u16] {
    match u32::try_from(key) {
        Ok(id) => names.units(id),
        Err(_) => region.units(Value::from_bits(key)),
    }
}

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
            match repl[i + 1] {
                c if c == u16::from(b'$') => {
                    check_str_capacity(out.len() + 1, max_alloc)?;
                    out.push(u16::from(b'$'));
                    i += 2;
                    continue;
                }
                c if c == u16::from(b'&') => {
                    check_str_capacity(out.len() + matched.len(), max_alloc)?;
                    out.extend_from_slice(matched);
                    i += 2;
                    continue;
                }
                c if c == u16::from(b'`') => {
                    let prefix = &full[..pos];
                    check_str_capacity(out.len() + prefix.len(), max_alloc)?;
                    out.extend_from_slice(prefix);
                    i += 2;
                    continue;
                }
                c if c == u16::from(b'\'') => {
                    let suffix = &full[pos + matched.len()..];
                    check_str_capacity(out.len() + suffix.len(), max_alloc)?;
                    out.extend_from_slice(suffix);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        check_str_capacity(out.len() + 1, max_alloc)?;
        out.push(repl[i]);
        i += 1;
    }
    Ok(())
}

fn push_ascii_to_u16(s: &str, out: &mut Vec<u16>, max_alloc: usize) -> Result<(), End> {
    check_str_capacity(out.len() + s.len(), max_alloc)?;
    out.extend(s.bytes().map(u16::from));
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
                let enc = ch.encode_utf16(&mut buf);
                check_str_capacity(out.len() + enc.len(), max_alloc)?;
                out.extend_from_slice(enc);
            }
            Err(lone) => {
                hex_buf.clear();
                let _ = write!(hex_buf, "\\u{:04x}", lone.unpaired_surrogate());
                push_ascii_to_u16(&hex_buf, out, max_alloc)?;
            }
        }
    }
    check_str_capacity(out.len() + 1, max_alloc)?;
    out.push(u16::from(b'"'));
    Ok(())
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
        if recv.tag() != Tag::Str {
            return Err(End::Error);
        }
        if sep.tag() != Tag::Str {
            return Err(self.unsupported(program, 8));
        }
        let lim = match limit_arg.filter(|&v| v != Value::UNDEFINED) {
            None => u32::MAX as usize,
            Some(v) => {
                let Some(n) = v.as_number() else {
                    return Err(self.unsupported(program, 8));
                };
                ecma_to_uint32(n) as usize
            }
        };
        let out = self.region.new_array(&mut self.meter, 0)?;
        if lim == 0 {
            return Ok(out);
        }
        let hay_len = self.region.units(recv).len();
        let sep_len = self.region.units(sep).len();
        if sep_len == 0 {
            let count = hay_len.min(lim);
            for i in 0..count {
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
        let mut p = 0usize;
        let mut pushed = 0usize;
        loop {
            let found = {
                let hay = self.region.units(recv);
                let needle = self.region.units(sep);
                if p + sep_len > hay_len {
                    None
                } else {
                    let last = hay_len - sep_len;
                    let mut m = None;
                    for pos in p..=last {
                        *fuel -= 1 + (sep_len as i64 / 32);
                        if &hay[pos..pos + sep_len] == needle {
                            m = Some(pos);
                            break;
                        }
                    }
                    m
                }
            };
            match found {
                Some(pos) => {
                    let seg = self
                        .region
                        .slice_string(&mut self.meter, recv, p, pos - p)?;
                    self.region.push(&mut self.meter, out, seg, fuel)?;
                    pushed += 1;
                    if pushed == lim {
                        return Ok(out);
                    }
                    p = pos + sep_len;
                }
                None => {
                    let seg = self
                        .region
                        .slice_string(&mut self.meter, recv, p, hay_len - p)?;
                    self.region.push(&mut self.meter, out, seg, fuel)?;
                    return Ok(out);
                }
            }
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
        if recv.tag() != Tag::Str {
            return Err(End::Error);
        }
        if search_val.tag() != Tag::Str || repl_val.tag() != Tag::Str {
            return Err(self.unsupported(program, 8));
        }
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
                    check_str_capacity(acc.len() + hay.len(), max_alloc)?;
                    acc.extend_from_slice(hay);
                } else {
                    for i in 0..hay.len() {
                        *fuel -= 1 + (repl.len() as i64 / 16);
                        append_substitution(repl, search, hay, i, &mut acc, max_alloc)?;
                        check_str_capacity(acc.len() + 1, max_alloc)?;
                        acc.push(hay[i]);
                    }
                    *fuel -= 1 + (repl.len() as i64 / 16);
                    append_substitution(repl, search, hay, hay.len(), &mut acc, max_alloc)?;
                }
            } else if search.len() > hay.len() {
                return Ok(recv);
            } else {
                let mut p = 0usize;
                let mut any_match = false;
                while p + search.len() <= hay.len() {
                    *fuel -= 1 + (search.len() as i64 / 32);
                    if &hay[p..p + search.len()] == search {
                        any_match = true;
                        *fuel -= repl.len() as i64 / 8;
                        append_substitution(repl, search, hay, p, &mut acc, max_alloc)?;
                        p += search.len();
                        if !all {
                            check_str_capacity(acc.len() + (hay.len() - p), max_alloc)?;
                            acc.extend_from_slice(&hay[p..]);
                            p = hay.len();
                            break;
                        }
                    } else {
                        check_str_capacity(acc.len() + 1, max_alloc)?;
                        acc.push(hay[p]);
                        p += 1;
                    }
                }
                if !any_match {
                    return Ok(recv);
                }
                if p < hay.len() {
                    check_str_capacity(acc.len() + (hay.len() - p), max_alloc)?;
                    acc.extend_from_slice(&hay[p..]);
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
        if recv.tag() != Tag::Str {
            return Err(End::Error);
        }
        let Some(max_n) = max_len_val.as_number() else {
            return Err(self.unsupported(program, 8));
        };
        let custom_fill = match fill_arg.filter(|&v| v != Value::UNDEFINED) {
            None => None,
            Some(v) if v.tag() == Tag::Str => Some(v),
            Some(_) => return Err(self.unsupported(program, 8)),
        };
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
            let fill = match custom_fill {
                Some(fv) => self.region.units(fv),
                None => &default_space,
            };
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
            let full_reps = pad_len / fill.len();
            let rem = pad_len % fill.len();
            for _ in 0..full_reps {
                acc.extend_from_slice(fill);
            }
            acc.extend_from_slice(&fill[..rem]);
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
        if recv.tag() != Tag::Str {
            return Err(End::Error);
        }
        let Some(n) = count_val.as_number() else {
            return Err(self.unsupported(program, 8));
        };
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
        if recv.tag() != Tag::Arr {
            return Err(End::Error);
        }
        let custom_sep = match sep_arg.filter(|&v| v != Value::UNDEFINED) {
            None => None,
            Some(v) if v.tag() == Tag::Str => Some(v),
            Some(_) => return Err(self.unsupported(program, 9)),
        };
        let len = self.region.array_len(recv);
        if len == 0 {
            return self.region.new_string(&mut self.meter, &[]);
        }
        let max_alloc = self.meter.largest();
        let default_comma = [u16::from(b',')];
        let mut digits = [0u16; 32];
        let out = {
            let sep = match custom_sep {
                Some(sv) => self.region.units(sv),
                None => &default_comma,
            };
            let mut acc = Vec::new();
            for i in 0..len {
                *fuel -= 1;
                if i > 0 && !sep.is_empty() {
                    check_str_capacity(acc.len() + sep.len(), max_alloc)?;
                    acc.extend_from_slice(sep);
                }
                let el = self.region.item(recv, i);
                match el.tag() {
                    Tag::Undefined | Tag::Null => {}
                    Tag::True => push_ascii_to_u16("true", &mut acc, max_alloc)?,
                    Tag::False => push_ascii_to_u16("false", &mut acc, max_alloc)?,
                    Tag::Number => {
                        let d = units_of(el.as_number().unwrap_or(0.0), &mut digits);
                        check_str_capacity(acc.len() + d.len(), max_alloc)?;
                        acc.extend_from_slice(d);
                    }
                    Tag::Str => {
                        let u = self.region.units(el);
                        check_str_capacity(acc.len() + u.len(), max_alloc)?;
                        acc.extend_from_slice(u);
                    }
                    Tag::Obj | Tag::Arr | Tag::Map => return Err(self.unsupported(program, 9)),
                }
            }
            *fuel -= acc.len() as i64 / 8;
            acc
        };
        self.region.new_string(&mut self.meter, &out)
    }

    pub(super) fn builtin_has_key(
        &self,
        program: &Program,
        names: &Names,
        k: Value,
        obj: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        match obj.tag() {
            Tag::Undefined | Tag::Null | Tag::Number | Tag::Str | Tag::True | Tag::False => {
                Err(End::Error)
            }
            Tag::Arr | Tag::Map => Err(self.unsupported(program, 9)),
            Tag::Obj => {
                if k.tag() != Tag::Str {
                    return Err(self.unsupported(program, 9));
                }
                let needle = self.region.units(k);
                let interned_opt = names.find(needle).map(u64::from);
                let mut at = obj.index();
                loop {
                    let (used, next) = self.region.chunk(at);
                    *fuel -= (used.div_ceil(8) as i64).max(1);
                    for idx in 0..used {
                        let (ek, _) = self.region.entry(at, idx);
                        if Some(ek) == interned_opt {
                            return Ok(Value::TRUE);
                        }
                        let eu = entry_key_units(&self.region, names, ek);
                        *fuel -= needle.len().min(eu.len()) as i64 / 32;
                        if eu == needle {
                            return Ok(Value::TRUE);
                        }
                    }
                    if next == 0 {
                        return Ok(Value::FALSE);
                    }
                    at = next;
                }
            }
        }
    }

    pub(super) fn builtin_obj_keys(
        &mut self,
        program: &Program,
        names: &Names,
        obj: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        match obj.tag() {
            Tag::Null | Tag::Undefined => Err(End::Error),
            Tag::Obj => {
                let mut raw_keys = Vec::new();
                let mut at = obj.index();
                loop {
                    let (used, next) = self.region.chunk(at);
                    *fuel -= used as i64;
                    for idx in 0..used {
                        raw_keys.push(self.region.entry(at, idx).0);
                    }
                    if next == 0 {
                        break;
                    }
                    at = next;
                }
                let out = self.region.new_array(&mut self.meter, raw_keys.len())?;
                for (i, ek) in raw_keys.into_iter().enumerate() {
                    let s = match u32::try_from(ek) {
                        Ok(id) => self.region.new_string(&mut self.meter, names.units(id))?,
                        Err(_) => Value::from_bits(ek),
                    };
                    self.region.set_item(out, i, s);
                }
                Ok(out)
            }
            _ => Err(self.unsupported(program, 10)),
        }
    }

    pub(super) fn builtin_obj_values(
        &mut self,
        program: &Program,
        obj: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        match obj.tag() {
            Tag::Null | Tag::Undefined => Err(End::Error),
            Tag::Obj => {
                let mut vals = Vec::new();
                let mut at = obj.index();
                loop {
                    let (used, next) = self.region.chunk(at);
                    *fuel -= used as i64;
                    for idx in 0..used {
                        vals.push(self.region.entry(at, idx).1);
                    }
                    if next == 0 {
                        break;
                    }
                    at = next;
                }
                let out = self.region.new_array(&mut self.meter, vals.len())?;
                for (i, v) in vals.into_iter().enumerate() {
                    self.region.set_item(out, i, v);
                }
                Ok(out)
            }
            _ => Err(self.unsupported(program, 10)),
        }
    }

    pub(super) fn builtin_arr_flat(
        &mut self,
        program: &Program,
        recv: Value,
        depth_arg: Option<Value>,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        if recv.tag() != Tag::Arr {
            return Err(End::Error);
        }
        let max_depth: u64 = match depth_arg.filter(|&v| v != Value::UNDEFINED) {
            None => 1,
            Some(v) => {
                let Some(n) = v.as_number() else {
                    return Err(self.unsupported(program, 9));
                };
                if n.is_nan() || n <= 0.0 {
                    0
                } else if n == f64::INFINITY || n.trunc() >= u64::MAX as f64 {
                    u64::MAX
                } else {
                    n.trunc() as u64
                }
            }
        };
        let root_len = self.region.array_len(recv);
        if max_depth == 0 {
            *fuel -= root_len as i64;
            let out = self.region.new_array(&mut self.meter, root_len)?;
            for i in 0..root_len {
                let item = self.region.item(recv, i);
                self.region.set_item(out, i, item);
            }
            return Ok(out);
        }
        let max_alloc = self.meter.largest();
        let depth_lim = self.depth_limit.max(1) as usize;
        let mut items: Vec<Value> = Vec::new();
        let mut stack: Vec<(Value, usize, usize, u64)> = vec![(recv, 0, root_len, max_depth)];
        while let Some((arr, idx, len, rem)) = stack.last_mut() {
            if *idx >= *len {
                stack.pop();
                continue;
            }
            *fuel -= 1;
            let cur_arr = *arr;
            let cur_idx = *idx;
            let cur_rem = *rem;
            *idx += 1;
            let el = self.region.item(cur_arr, cur_idx);
            if cur_rem > 0 && el.tag() == Tag::Arr {
                if stack.len() >= depth_lim {
                    return Err(End::Stack);
                }
                let child_len = self.region.array_len(el);
                stack.push((el, 0, child_len, cur_rem - 1));
            } else {
                let next_len = items.len() + 1;
                if next_len > u32::MAX as usize
                    || array_words(next_len).saturating_mul(8) > max_alloc
                {
                    return Err(End::Memory);
                }
                items.push(el);
            }
        }
        *fuel -= items.len() as i64;
        let out = self.region.new_array(&mut self.meter, items.len())?;
        for (i, item) in items.into_iter().enumerate() {
            self.region.set_item(out, i, item);
        }
        Ok(out)
    }

    pub(super) fn builtin_obj_from_entries(
        &mut self,
        program: &Program,
        names: &Names,
        entries_val: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        match entries_val.tag() {
            Tag::Null | Tag::Undefined => Err(End::Error),
            Tag::Arr => {
                struct FromEntry {
                    key: u64,
                    idx: Option<u32>,
                    pos: usize,
                    val: Value,
                }
                let len = self.region.array_len(entries_val);
                let mut seen: HashMap<Vec<u16>, usize> = HashMap::new();
                let mut merged: Vec<FromEntry> = Vec::new();
                for i in 0..len {
                    *fuel -= 1;
                    let pair = self.region.item(entries_val, i);
                    if pair.tag() != Tag::Arr {
                        return Err(self.unsupported(program, 10));
                    }
                    let plen = self.region.array_len(pair);
                    if plen == 0 {
                        return Err(self.unsupported(program, 10));
                    }
                    let k_val = self.region.item(pair, 0);
                    if k_val.tag() != Tag::Str {
                        return Err(self.unsupported(program, 10));
                    }
                    let v_val = if plen >= 2 {
                        self.region.item(pair, 1)
                    } else {
                        Value::UNDEFINED
                    };
                    let units = self.region.units(k_val).to_vec();
                    *fuel -= units.len() as i64 / 16;
                    if let Some(&slot) = seen.get(&units) {
                        merged[slot].val = v_val;
                    } else {
                        let (key, idx) = match names.find(&units) {
                            Some(id) => (u64::from(id), names.index(id)),
                            None => (k_val.bits(), key_index(&units)),
                        };
                        let pos = merged.len();
                        seen.insert(units, pos);
                        merged.push(FromEntry {
                            key,
                            idx,
                            pos,
                            val: v_val,
                        });
                    }
                }
                merged.sort_unstable_by_key(|it| match it.idx {
                    Some(i) => (0usize, i as usize),
                    None => (1usize, it.pos),
                });
                let n = merged.len();
                *fuel -= n as i64;
                let at = self.region.alloc(&mut self.meter, object_words(n))?;
                write_object(self.region.words_mut(at, 2), n);
                for (i, it) in merged.into_iter().enumerate() {
                    self.region.set(at + 2 + 2 * i, it.key);
                    self.region.set(at + 3 + 2 * i, it.val.bits());
                }
                Ok(Value::reference(Tag::Obj, at))
            }
            _ => Err(self.unsupported(program, 10)),
        }
    }

    pub(super) fn builtin_obj_entries(
        &mut self,
        program: &Program,
        names: &Names,
        obj: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        match obj.tag() {
            Tag::Null | Tag::Undefined => Err(End::Error),
            Tag::Obj => {
                let mut raw = Vec::new();
                let mut at = obj.index();
                loop {
                    let (used, next) = self.region.chunk(at);
                    *fuel -= used as i64;
                    for idx in 0..used {
                        raw.push(self.region.entry(at, idx));
                    }
                    if next == 0 {
                        break;
                    }
                    at = next;
                }
                let out = self.region.new_array(&mut self.meter, raw.len())?;
                for (i, (ek, ev)) in raw.into_iter().enumerate() {
                    *fuel -= 1;
                    let k_str = match u32::try_from(ek) {
                        Ok(id) => self.region.new_string(&mut self.meter, names.units(id))?,
                        Err(_) => Value::from_bits(ek),
                    };
                    let pair = self.region.new_array(&mut self.meter, 2)?;
                    self.region.set_item(pair, 0, k_str);
                    self.region.set_item(pair, 1, ev);
                    self.region.set_item(out, i, pair);
                }
                Ok(out)
            }
            _ => Err(self.unsupported(program, 10)),
        }
    }

    pub(super) fn builtin_obj_assign(
        &mut self,
        program: &Program,
        names: &Names,
        target: Value,
        src: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        match src.tag() {
            Tag::Null | Tag::Undefined => Ok(target),
            Tag::Obj => {
                let collect_entries = |reg: &Region, obj: Value| -> Vec<(u64, Value)> {
                    let mut out = Vec::new();
                    let mut at = obj.index();
                    loop {
                        let (used, next) = reg.chunk(at);
                        for idx in 0..used {
                            out.push(reg.entry(at, idx));
                        }
                        if next == 0 {
                            break;
                        }
                        at = next;
                    }
                    out
                };
                let src_entries = collect_entries(&self.region, src);
                *fuel -= src_entries.len() as i64;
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
                    let dst_simple = {
                        let mut ok = true;
                        let mut at = target.index();
                        loop {
                            let (used, next) = self.region.chunk(at);
                            for idx in 0..used {
                                if u32::try_from(self.region.entry(at, idx).0).is_err() {
                                    ok = false;
                                    break;
                                }
                            }
                            if !ok || next == 0 {
                                break;
                            }
                            at = next;
                        }
                        ok
                    };
                    if dst_simple {
                        for (ek, ev) in src_entries {
                            self.region
                                .put(&mut self.meter, target, ek as u32, ev, fuel)?;
                        }
                        return Ok(target);
                    }
                }
                let dst_entries = collect_entries(&self.region, target);
                *fuel -= dst_entries.len() as i64;
                struct PropItem {
                    key: u64,
                    units: Vec<u16>,
                    idx: Option<u32>,
                    pos: usize,
                    val: Value,
                }
                let mut merged: Vec<PropItem> =
                    Vec::with_capacity(dst_entries.len() + src_entries.len());
                for (ek, ev) in dst_entries.into_iter().chain(src_entries) {
                    let (units, idx) = match u32::try_from(ek) {
                        Ok(id) => (names.units(id).to_vec(), names.index(id)),
                        Err(_) => {
                            let u = self.region.units(Value::from_bits(ek)).to_vec();
                            let ki = key_index(&u);
                            (u, ki)
                        }
                    };
                    if let Some(existing) = merged.iter_mut().find(|it| it.units == units) {
                        existing.val = ev;
                    } else {
                        let pos = merged.len();
                        merged.push(PropItem {
                            key: ek,
                            units,
                            idx,
                            pos,
                            val: ev,
                        });
                    }
                }
                merged.sort_unstable_by_key(|it| match it.idx {
                    Some(i) => (0usize, i as usize),
                    None => (1usize, it.pos),
                });
                let n = merged.len();
                let at = self.region.alloc(&mut self.meter, object_words(n))?;
                write_object(self.region.words_mut(at, 2), n);
                for (i, it) in merged.into_iter().enumerate() {
                    self.region.set(at + 2 + 2 * i, it.key);
                    self.region.set(at + 3 + 2 * i, it.val.bits());
                }
                Ok(Value::reference(Tag::Obj, at))
            }
            _ => Err(self.unsupported(program, 9)),
        }
    }

    pub(super) fn builtin_parse_int(
        &self,
        program: &Program,
        str_val: Value,
        radix_arg: Option<Value>,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        if str_val.tag() != Tag::Str {
            return Err(self.unsupported(program, 10));
        }
        let raw_r = match radix_arg.filter(|&v| v != Value::UNDEFINED) {
            None => 0i32,
            Some(v) => {
                let Some(n) = v.as_number() else {
                    return Err(self.unsupported(program, 10));
                };
                ecma_to_int32(n)
            }
        };
        let units = self.region.units(str_val);
        *fuel -= units.len() as i64 / 16;
        let start = units
            .iter()
            .position(|&u| !is_ecma_ws(u))
            .unwrap_or(units.len());
        let mut s = &units[start..];
        let mut neg = false;
        if let Some(&first) = s.first() {
            if first == u16::from(b'-') {
                neg = true;
                s = &s[1..];
            } else if first == u16::from(b'+') {
                s = &s[1..];
            }
        }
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
            if let Some(val128) = exact {
                val128 as f64
            } else {
                let mut f = 0.0f64;
                for &u in significant {
                    f = f * f64::from(radix) + f64::from(digit_of(u).unwrap());
                }
                f
            }
        };
        Ok(Value::number(if neg { -mag } else { mag }))
    }

    pub(super) fn builtin_parse_float(
        &self,
        program: &Program,
        str_val: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        if str_val.tag() != Tag::Str {
            return Err(self.unsupported(program, 10));
        }
        let units = self.region.units(str_val);
        *fuel -= units.len() as i64 / 16;
        let start = units
            .iter()
            .position(|&u| !is_ecma_ws(u))
            .unwrap_or(units.len());
        let s = &units[start..];
        let mut idx = 0usize;
        let mut neg = false;
        if let Some(&first) = s.first() {
            if first == u16::from(b'-') {
                neg = true;
                idx = 1;
            } else if first == u16::from(b'+') {
                idx = 1;
            }
        }
        let inf = (*b"Infinity").map(u16::from);
        if s[idx..].starts_with(&inf) {
            return Ok(Value::number(if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }));
        }
        let is_digit = |u: u16| (0x30..=0x39).contains(&u);
        let num_start = idx;
        let mut has_digits = false;
        while idx < s.len() && is_digit(s[idx]) {
            idx += 1;
            has_digits = true;
        }
        if idx < s.len() && s[idx] == u16::from(b'.') {
            if has_digits {
                idx += 1;
                while idx < s.len() && is_digit(s[idx]) {
                    idx += 1;
                }
            } else if idx + 1 < s.len() && is_digit(s[idx + 1]) {
                idx += 1;
                has_digits = true;
                while idx < s.len() && is_digit(s[idx]) {
                    idx += 1;
                }
            }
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
        let ascii: String = s[num_start..idx].iter().map(|&u| u as u8 as char).collect();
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
                    Tag::Map => return Err(self.unsupported(program, 10)),
                    Tag::Arr | Tag::Obj => {
                        let head = val.index();
                        *fuel -= stack.len() as i64 / 8;
                        if stack.iter().any(|f| f.head == head) {
                            return Err(End::Error);
                        }
                        let is_arr = val.tag() == Tag::Arr;
                        check_str_capacity(acc.len() + 1, max_alloc)?;
                        acc.push(u16::from(if is_arr { b'[' } else { b'{' }));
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
                        check_str_capacity(acc.len() + 1, max_alloc)?;
                        acc.push(u16::from(b']'));
                        stack.pop();
                        continue;
                    }
                    if frame.next > 0 {
                        check_str_capacity(acc.len() + 1, max_alloc)?;
                        acc.push(u16::from(b','));
                    }
                    let idx = frame.next;
                    frame.next += 1;
                    self.region.item(container, idx)
                } else {
                    let (used, following) = self.region.chunk(frame.chunk);
                    if frame.next == used {
                        if following == 0 {
                            check_str_capacity(acc.len() + 1, max_alloc)?;
                            acc.push(u16::from(b'}'));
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
                        check_str_capacity(acc.len() + 1, max_alloc)?;
                        acc.push(u16::from(b','));
                    }
                    frame.any = true;
                    let ku = entry_key_units(&self.region, names, key);
                    *fuel -= ku.len() as i64 / 8;
                    quote_json_units(ku, &mut acc, max_alloc)?;
                    check_str_capacity(acc.len() + 1, max_alloc)?;
                    acc.push(u16::from(b':'));
                    value
                };
                push_scalar_or_open(child, &self.region, &mut acc, &mut stack, &mut digits, fuel)?;
            }
            acc
        };
        self.region.new_string(&mut self.meter, &out)
    }
}
