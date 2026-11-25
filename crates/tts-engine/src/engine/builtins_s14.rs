//! Pure ECMA-262 / Node 24 object, array, and UTF-16 code-unit builtins (`contract.md` §3.3, §3.6).

use std::collections::HashMap;

use super::builtins::check_str_capacity;
use super::builtins_ext::entry_key_units;
use super::interp::Machine;
use tts_kernel::End;
use tts_kernel::bytecode::Program;
use tts_kernel::names::{Names, key_index};
use tts_kernel::object::{array_words, object_words, write_object};
use tts_kernel::value::{Tag, Value};

fn ecma_to_uint16(n: f64) -> u16 {
    if !n.is_finite() || n == 0.0 {
        0
    } else {
        n.trunc().rem_euclid(65_536.0) as u16
    }
}

impl Machine {
    pub(super) fn builtin_arr_is_array(val: Value) -> Value {
        Value::boolean(val.tag() == Tag::Arr)
    }

    pub(super) fn builtin_obj_has_own(
        &self,
        program: &Program,
        names: &Names,
        obj: Value,
        key: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        if obj.is_nullish() {
            return Err(End::Error);
        }
        if obj.tag() != Tag::Obj || key.tag() != Tag::Str {
            return Err(self.unsupported(program, 10));
        }
        Ok(Value::boolean(self.obj_has_own_key(names, obj, key, fuel)))
    }

    pub(super) fn builtin_str_from_char_code(
        &mut self,
        program: &Program,
        code: Value,
    ) -> Result<Value, End> {
        let Some(n) = code.as_number() else {
            return Err(self.unsupported(program, 10));
        };
        check_str_capacity(1, self.meter.largest())?;
        let unit = ecma_to_uint16(n);
        self.region.new_string(&mut self.meter, &[unit])
    }

    fn obj_has_own_key(&self, names: &Names, obj: Value, key: Value, fuel: &mut i64) -> bool {
        let needle = self.region.units(key);
        let interned_opt = names.find(needle).map(u64::from);
        let mut at = obj.index();
        loop {
            let (used, next) = self.region.chunk(at);
            *fuel -= (used.div_ceil(8) as i64).max(1);
            for idx in 0..used {
                let (ek, _) = self.region.entry(at, idx);
                if Some(ek) == interned_opt {
                    return true;
                }
                let eu = entry_key_units(&self.region, names, ek);
                *fuel -= needle.len().min(eu.len()) as i64 / 32;
                if eu == needle {
                    return true;
                }
            }
            if next == 0 {
                return false;
            }
            at = next;
        }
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
                Ok(Value::boolean(self.obj_has_own_key(names, obj, k, fuel)))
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
}
