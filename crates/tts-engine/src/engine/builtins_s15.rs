//! Slice 15 & 16 ECMA-262 / Node 24 builtins: `**`, bitwise/shift, `reverse`/`shift`/`unshift`, `toSorted`/`sort`, `ObjOmit`, `MapClear`, `ArrWith`, `MathSqrt`, `MathSign`.

use super::builtins::check_str_capacity;
use super::builtins_ext::{collect_obj_entries, ecma_to_int32, ecma_to_uint32, entry_key_units};
use super::interp::Machine;
use super::number::{js_pow, units_of};
use tts_kernel::End;
use tts_kernel::bytecode::{Builtin, Program};
use tts_kernel::names::Names;
use tts_kernel::value::{Tag, Value};

impl Machine {
    pub(super) fn set_elements_array(&mut self, mv: Value, fuel: &mut i64) -> Result<Value, End> {
        let size = self.region.map_size(mv);
        let used = self.region.map_used(mv);
        let out = self.region.new_array(&mut self.meter, size)?;
        let mut wi = 0usize;
        for i in 0..used {
            let (k, _) = self.region.map_entry(mv, i);
            if k != Value::UNDEFINED {
                *fuel -= 1;
                self.region.set_item(out, wi, k);
                wi += 1;
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn builtin_s15(
        &mut self,
        program: &Program,
        names: &Names,
        builtin: Builtin,
        recv: Value,
        args: [Value; 2],
        argc: u8,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        let arg0 = args[0];
        match builtin {
            Builtin::BitNot => {
                let Some(x) = recv.as_number() else {
                    return Err(self.unsupported(program, 2));
                };
                Ok(Value::number(f64::from(!ecma_to_int32(x))))
            }
            Builtin::Pow
            | Builtin::MathImul
            | Builtin::BitAnd
            | Builtin::BitOr
            | Builtin::BitXor
            | Builtin::Shl
            | Builtin::Shr
            | Builtin::Ushr => {
                let (Some(a), Some(b)) = (recv.as_number(), arg0.as_number()) else {
                    return Err(self.unsupported(program, 2));
                };
                let out = match builtin {
                    Builtin::Pow => js_pow(a, b),
                    Builtin::MathImul => f64::from(ecma_to_int32(a).wrapping_mul(ecma_to_int32(b))),
                    Builtin::BitAnd => f64::from(ecma_to_int32(a) & ecma_to_int32(b)),
                    Builtin::BitOr => f64::from(ecma_to_int32(a) | ecma_to_int32(b)),
                    Builtin::BitXor => f64::from(ecma_to_int32(a) ^ ecma_to_int32(b)),
                    Builtin::Shl => {
                        let cnt = ecma_to_uint32(b) & 0x1F;
                        f64::from(ecma_to_int32(a).wrapping_shl(cnt))
                    }
                    Builtin::Shr => {
                        let cnt = ecma_to_uint32(b) & 0x1F;
                        f64::from(ecma_to_int32(a).wrapping_shr(cnt))
                    }
                    Builtin::Ushr => {
                        let cnt = ecma_to_uint32(b) & 0x1F;
                        f64::from(ecma_to_uint32(a).wrapping_shr(cnt))
                    }
                    _ => unreachable!(),
                };
                Ok(Value::number(out))
            }
            Builtin::ArrReverse => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let len = self.region.array_len(recv);
                *fuel -= (len / 2) as i64;
                let half = len / 2;
                for i in 0..half {
                    let left = self.region.item(recv, i);
                    let right = self.region.item(recv, len - 1 - i);
                    self.region.set_item(recv, i, right);
                    self.region.set_item(recv, len - 1 - i, left);
                }
                Ok(recv)
            }
            Builtin::ArrShift => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let len = self.region.array_len(recv);
                if len == 0 {
                    return Ok(Value::UNDEFINED);
                }
                *fuel -= len as i64;
                let first = self.region.item(recv, 0);
                for i in 1..len {
                    let v = self.region.item(recv, i);
                    self.region.set_item(recv, i - 1, v);
                }
                let _ = self.region.pop_array(recv);
                Ok(first)
            }
            Builtin::ArrUnshift => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let old_len = self.region.array_len(recv);
                *fuel -= (old_len + 1) as i64;
                self.region
                    .push(&mut self.meter, recv, Value::UNDEFINED, fuel)?;
                for i in (0..old_len).rev() {
                    let v = self.region.item(recv, i);
                    self.region.set_item(recv, i + 1, v);
                }
                self.region.set_item(recv, 0, arg0);
                Ok(Value::number((old_len + 1) as f64))
            }
            Builtin::ArrToSorted | Builtin::ArrSort => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let len = self.region.array_len(recv);
                let log_n = (usize::BITS - len.leading_zeros()).max(1) as i64;
                *fuel -= (len as i64).saturating_mul(log_n);
                let mut keyed: Vec<(Option<Vec<u16>>, Value)> = Vec::with_capacity(len);
                let mut digits = [0u16; 32];
                for i in 0..len {
                    let el = self.region.item(recv, i);
                    let key = match el.tag() {
                        Tag::Undefined => None,
                        Tag::Null => Some(b"null".map(u16::from).to_vec()),
                        Tag::True => Some(b"true".map(u16::from).to_vec()),
                        Tag::False => Some(b"false".map(u16::from).to_vec()),
                        Tag::Number => {
                            Some(units_of(el.as_number().unwrap_or(0.0), &mut digits).to_vec())
                        }
                        Tag::Str => Some(self.region.units(el).to_vec()),
                        Tag::Obj | Tag::Arr | Tag::Map | Tag::Set => {
                            return Err(self.unsupported(program, 9));
                        }
                    };
                    keyed.push((key, el));
                }
                keyed.sort_by(|(ka, _), (kb, _)| (ka.is_none(), ka).cmp(&(kb.is_none(), kb)));
                let target = if builtin == Builtin::ArrSort {
                    recv
                } else {
                    self.region.new_array(&mut self.meter, len)?
                };
                for (i, (_, val)) in keyed.into_iter().enumerate() {
                    self.region.set_item(target, i, val);
                }
                Ok(target)
            }
            Builtin::ObjOmit => {
                if recv.is_nullish() {
                    return Err(End::Error);
                }
                if recv.tag() != Tag::Obj || arg0.tag() != Tag::Arr {
                    return Err(self.unsupported(program, 9));
                }
                let omit_len = self.region.array_len(arg0);
                let mut omit_keys: Vec<Box<[u16]>> = Vec::with_capacity(omit_len);
                for i in 0..omit_len {
                    let kv = self.region.item(arg0, i);
                    if kv.tag() != Tag::Str {
                        return Err(self.unsupported(program, 9));
                    }
                    omit_keys.push(self.region.units(kv).into());
                }
                let kept: Vec<(u64, Value)> = collect_obj_entries(&self.region, recv, fuel)
                    .into_iter()
                    .filter(|&(ek, _)| {
                        let eu = entry_key_units(&self.region, names, ek);
                        !omit_keys.iter().any(|ok| ok.as_ref() == eu)
                    })
                    .collect();
                *fuel -= kept.len().max(1) as i64;
                let n = kept.len();
                self.alloc_obj_entries(kept, n)
            }
            Builtin::MapClear => {
                if !matches!(recv.tag(), Tag::Map | Tag::Set) {
                    return Err(End::Error);
                }
                let mv = recv.as_map_view();
                let used = self.region.map_used(mv);
                if used > 0 {
                    let cap = self.region.map_cap(mv);
                    *fuel -= (used + cap / 4) as i64;
                    for i in 0..used {
                        self.region
                            .set_map_entry(mv, i, Value::UNDEFINED, Value::UNDEFINED);
                    }
                    for b in 0..cap {
                        self.region.set_map_bucket(mv, b, 0);
                    }
                    self.region.set_map_counts(mv, 0, 0);
                }
                Ok(Value::UNDEFINED)
            }
            Builtin::ArrWith => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let len = self.region.array_len(recv);
                let raw_n = if arg0 == Value::UNDEFINED {
                    0.0
                } else if let Some(n) = arg0.as_number() {
                    n
                } else {
                    return Err(self.unsupported(program, 8));
                };
                if raw_n.is_infinite() {
                    return Err(End::Error);
                }
                let t = if raw_n.is_nan() { 0.0 } else { raw_n.trunc() };
                let k = if t >= 0.0 {
                    if t >= len as f64 {
                        return Err(End::Error);
                    }
                    t as usize
                } else {
                    if -t > len as f64 {
                        return Err(End::Error);
                    }
                    len - (-t as usize)
                };
                *fuel -= (len as i64).max(1);
                self.alloc_array_from(
                    len,
                    |reg, i| if i == k { args[1] } else { reg.item(recv, i) },
                )
            }
            Builtin::ArrFill => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let bounds = args[1];
                if bounds.tag() != Tag::Arr || self.region.array_len(bounds) < 2 {
                    return Err(self.unsupported(program, 8));
                }
                let len = self.region.array_len(recv);
                let s_arg = self.region.item(bounds, 0);
                let e_arg = self.region.item(bounds, 1);
                let k = self.relative_index(program, Some(s_arg), 0, len)?;
                let end = self.relative_index(program, Some(e_arg), len, len)?;
                *fuel -= end.saturating_sub(k) as i64;
                for i in k..end {
                    self.region.set_item(recv, i, arg0);
                }
                Ok(recv)
            }
            Builtin::MathSqrt | Builtin::MathSign => {
                let Some(x) = recv.as_number() else {
                    return Err(self.unsupported(program, 10));
                };
                let out = if builtin == Builtin::MathSqrt {
                    if x == 0.0 {
                        x
                    } else if x < 0.0 {
                        f64::NAN
                    } else {
                        x.sqrt()
                    }
                } else if x.is_nan() || x == 0.0 {
                    x
                } else if x > 0.0 {
                    1.0
                } else {
                    -1.0
                };
                Ok(Value::number(out))
            }
            Builtin::ObjIs => {
                let same = match (recv.as_number(), arg0.as_number()) {
                    (Some(x), Some(y)) => (x.is_nan() && y.is_nan()) || x.to_bits() == y.to_bits(),
                    _ => self.equal(recv, arg0, fuel),
                };
                Ok(Value::boolean(same))
            }
            Builtin::StrCodePointAt => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                let len = self.region.units(recv).len();
                let Some(i) = self.indexed_pos(program, arg0, len, false)? else {
                    return Ok(Value::UNDEFINED);
                };
                let units = self.region.units(recv);
                let first = u32::from(units[i]);
                let cp = if (0xD800..=0xDBFF).contains(&first)
                    && let Some(&second) = units.get(i + 1)
                    && (0xDC00..=0xDFFF).contains(&second)
                {
                    ((first - 0xD800) << 10) + (u32::from(second) - 0xDC00) + 0x10_000
                } else {
                    first
                };
                Ok(Value::number(f64::from(cp)))
            }
            Builtin::StrFromCodePoint => {
                let Some(cp) = recv.as_number() else {
                    return Err(self.unsupported(program, 10));
                };
                if !cp.is_finite() || cp.trunc() != cp || cp < 0.0 || cp > f64::from(0x10_FFFFu32) {
                    return Err(End::Error);
                }
                let u = cp as u32;
                if u <= 0xFFFF {
                    check_str_capacity(1, self.meter.largest())?;
                    self.region.new_string(&mut self.meter, &[u as u16])
                } else {
                    check_str_capacity(2, self.meter.largest())?;
                    let off = u - 0x10_000;
                    let pair = [
                        (0xD800 + (off >> 10)) as u16,
                        (0xDC00 + (off & 0x3FF)) as u16,
                    ];
                    self.region.new_string(&mut self.meter, &pair)
                }
            }
            Builtin::MathClz32 => {
                let Some(x) = recv.as_number() else {
                    return Err(self.unsupported(program, 10));
                };
                Ok(Value::number(f64::from(ecma_to_uint32(x).leading_zeros())))
            }
            Builtin::MathFround => {
                let Some(x) = recv.as_number() else {
                    return Err(self.unsupported(program, 10));
                };
                Ok(Value::number(f64::from(x as f32)))
            }
            Builtin::SetNew => {
                let raw_map = self.region.new_map(&mut self.meter)?;
                let set = Value::reference(Tag::Set, raw_map.index());
                if argc == 0 || arg0 == Value::UNDEFINED {
                    return Ok(set);
                }
                if arg0 == Value::NULL {
                    return Err(End::Error);
                }
                match arg0.tag() {
                    Tag::Arr => {
                        let len = self.region.array_len(arg0);
                        for i in 0..len {
                            *fuel -= 1;
                            let item = self.region.item(arg0, i);
                            if item.tag() != Tag::Str {
                                return Err(self.unsupported(program, 8));
                            }
                            self.region.map_set(
                                &mut self.meter,
                                raw_map,
                                item,
                                Value::UNDEFINED,
                                fuel,
                            )?;
                        }
                        Ok(set)
                    }
                    Tag::Set => {
                        let src_mv = arg0.as_map_view();
                        let used = self.region.map_used(src_mv);
                        for i in 0..used {
                            let (k, _) = self.region.map_entry(src_mv, i);
                            if k != Value::UNDEFINED {
                                *fuel -= 1;
                                self.region.map_set(
                                    &mut self.meter,
                                    raw_map,
                                    k,
                                    Value::UNDEFINED,
                                    fuel,
                                )?;
                            }
                        }
                        Ok(set)
                    }
                    _ => Err(self.unsupported(program, 8)),
                }
            }
            Builtin::SetAdd => {
                if recv.tag() != Tag::Set {
                    return Err(End::Error);
                }
                if arg0.tag() != Tag::Str {
                    return Err(self.unsupported(program, 8));
                }
                self.region.map_set(
                    &mut self.meter,
                    recv.as_map_view(),
                    arg0,
                    Value::UNDEFINED,
                    fuel,
                )?;
                Ok(recv)
            }
            Builtin::SetValues => {
                let mode = arg0.as_number().unwrap_or(0.0) as u8;
                match recv.tag() {
                    Tag::Map if mode >= 2 => {
                        self.region.map_entries_array(&mut self.meter, recv, fuel)
                    }
                    Tag::Set if mode < 2 => self.set_elements_array(recv.as_map_view(), fuel),
                    Tag::Map | Tag::Set => {
                        let is_set = recv.tag() == Tag::Set;
                        let mv = recv.as_map_view();
                        let (size, used) = (self.region.map_size(mv), self.region.map_used(mv));
                        let out = self.region.new_array(&mut self.meter, size)?;
                        let mut wi = 0usize;
                        for i in 0..used {
                            let (k, v) = self.region.map_entry(mv, i);
                            if k == Value::UNDEFINED {
                                continue;
                            }
                            *fuel -= 1;
                            let item = if is_set {
                                let pair = self.region.new_array(&mut self.meter, 2)?;
                                self.region.set_item(pair, 0, k);
                                self.region.set_item(pair, 1, k);
                                pair
                            } else if mode == 0 {
                                k
                            } else {
                                v
                            };
                            self.region.set_item(out, wi, item);
                            wi += 1;
                        }
                        Ok(out)
                    }
                    _ => Err(End::Error),
                }
            }
            Builtin::ArrToSpliced | Builtin::ArrSplice => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let rest = args[1];
                if rest.tag() != Tag::Arr {
                    return Err(self.unsupported(program, 8));
                }
                let len = self.region.array_len(recv);
                let actual_start = self.relative_index(program, Some(arg0), 0, len)?;
                let rest_len = self.region.array_len(rest);
                let max_del = len - actual_start;
                let (actual_del, ins_opt) = if rest_len == 0 {
                    (max_del, None)
                } else {
                    let d =
                        self.clamped_pos(program, Some(self.region.item(rest, 0)), 0, max_del)?;
                    (d, (rest_len >= 2).then(|| self.region.item(rest, 1)))
                };
                let ins_count = usize::from(ins_opt.is_some());
                let new_len = (len - actual_del)
                    .checked_add(ins_count)
                    .filter(|&n| n <= u32::MAX as usize)
                    .ok_or(End::Memory)?;
                *fuel -= (len.max(new_len) as i64).max(1);
                if builtin == Builtin::ArrToSpliced {
                    return self.alloc_array_from(new_len, |reg, i| {
                        if i < actual_start {
                            reg.item(recv, i)
                        } else if i < actual_start + ins_count {
                            ins_opt.unwrap()
                        } else {
                            reg.item(recv, i - ins_count + actual_del)
                        }
                    });
                }
                let removed =
                    self.alloc_array_from(actual_del, |reg, i| reg.item(recv, actual_start + i))?;
                if ins_count > actual_del {
                    self.region
                        .push(&mut self.meter, recv, Value::UNDEFINED, fuel)?;
                    for i in (actual_start..len).rev() {
                        self.region.set_item(recv, i + 1, self.region.item(recv, i));
                    }
                    self.region.set_item(recv, actual_start, ins_opt.unwrap());
                } else {
                    let shrink = actual_del - ins_count;
                    if let Some(iv) = ins_opt {
                        self.region.set_item(recv, actual_start, iv);
                    }
                    for i in (actual_start + actual_del)..len {
                        self.region
                            .set_item(recv, i - shrink, self.region.item(recv, i));
                    }
                    for _ in 0..shrink {
                        let _ = self.region.pop_array(recv);
                    }
                }
                Ok(removed)
            }
            Builtin::StrIsWellFormed => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                let units = self.region.units(recv);
                *fuel -= (units.len() as i64 / 16).max(1);
                let ok = char::decode_utf16(units.iter().copied()).all(|r| r.is_ok());
                Ok(Value::boolean(ok))
            }
            Builtin::StrToWellFormed => {
                if recv.tag() != Tag::Str {
                    return Err(End::Error);
                }
                let max_alloc = self.meter.largest();
                let out: Vec<u16> = {
                    let units = self.region.units(recv);
                    *fuel -= (units.len() as i64 / 8).max(1);
                    check_str_capacity(units.len(), max_alloc)?;
                    let mut buf = Vec::with_capacity(units.len());
                    let mut ch_buf = [0u16; 2];
                    for item in char::decode_utf16(units.iter().copied()) {
                        match item {
                            Ok(ch) => buf.extend_from_slice(ch.encode_utf16(&mut ch_buf)),
                            Err(_) => buf.push(0xFFFD),
                        }
                    }
                    buf
                };
                self.region.new_string(&mut self.meter, &out)
            }
            _ => unreachable!(),
        }
    }
}
