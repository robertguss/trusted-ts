//! Shared region allocation, argument coercion, index clamping, and object-entry helpers for builtins.

use std::collections::HashMap;

use super::machine::Machine;
use tts_kernel::End;
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;
use tts_kernel::object::{object_words, str_words, write_object};
use tts_kernel::region::Region;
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

pub(super) fn check_str_capacity(units_len: usize, max_alloc_bytes: usize) -> Result<(), End> {
    if units_len > u32::MAX as usize || str_words(units_len).saturating_mul(8) > max_alloc_bytes {
        Err(End::Memory)
    } else {
        Ok(())
    }
}

pub(super) fn push_u16_checked(
    out: &mut Vec<u16>,
    slice: &[u16],
    max_alloc: usize,
) -> Result<(), End> {
    check_str_capacity(out.len() + slice.len(), max_alloc)?;
    out.extend_from_slice(slice);
    Ok(())
}

pub(super) fn push_byte_checked(out: &mut Vec<u16>, b: u8, max_alloc: usize) -> Result<(), End> {
    check_str_capacity(out.len() + 1, max_alloc)?;
    out.push(u16::from(b));
    Ok(())
}

pub(super) fn push_ascii_to_u16(s: &str, out: &mut Vec<u16>, max_alloc: usize) -> Result<(), End> {
    check_str_capacity(out.len() + s.len(), max_alloc)?;
    out.extend(s.bytes().map(u16::from));
    Ok(())
}

pub(super) fn ecma_to_uint32(n: f64) -> u32 {
    if !n.is_finite() || n == 0.0 {
        0
    } else {
        n.trunc().rem_euclid(4_294_967_296.0) as u32
    }
}

pub(super) fn ecma_to_int32(n: f64) -> i32 {
    ecma_to_uint32(n) as i32
}

pub(super) fn ecma_to_uint16(n: f64) -> u16 {
    ecma_to_uint32(n) as u16
}

pub(super) fn require_tag(val: Value, tag: Tag) -> Result<(), End> {
    (val.tag() == tag).then_some(()).ok_or(End::Error)
}

pub(super) fn entry_key_units<'a>(region: &'a Region, names: &'a Names, key: u64) -> &'a [u16] {
    match u32::try_from(key) {
        Ok(id) => names.units(id),
        Err(_) => region.units(Value::from_bits(key)),
    }
}

pub(super) fn collect_obj_entries(
    region: &Region,
    obj: Value,
    fuel: &mut i64,
) -> Vec<(u64, Value)> {
    let mut out = Vec::new();
    let mut at = obj.index();
    loop {
        let (used, next) = region.chunk(at);
        *fuel -= used as i64;
        for idx in 0..used {
            out.push(region.entry(at, idx));
        }
        if next == 0 {
            return out;
        }
        at = next;
    }
}

pub(super) fn dedup_sort_obj_entries(
    raw: Vec<(Vec<u16>, u64, Option<u32>, Value)>,
) -> Vec<(u64, Value)> {
    let mut seen: HashMap<Vec<u16>, usize> = HashMap::with_capacity(raw.len());
    let mut merged: Vec<(u64, Option<u32>, usize, Value)> = Vec::with_capacity(raw.len());
    for (units, key, idx, val) in raw {
        if let Some(&slot) = seen.get(&units) {
            merged[slot].3 = val;
        } else {
            let pos = merged.len();
            seen.insert(units, pos);
            merged.push((key, idx, pos, val));
        }
    }
    merged.sort_unstable_by_key(|it| match it.1 {
        Some(i) => (0usize, i as usize),
        None => (1usize, it.2),
    });
    merged.into_iter().map(|it| (it.0, it.3)).collect()
}

pub(super) fn trim_leading_ws_and_sign(units: &[u16]) -> (&[u16], bool) {
    let start = units
        .iter()
        .position(|&u| !is_ecma_ws(u))
        .unwrap_or(units.len());
    let s = &units[start..];
    match s.first().copied() {
        Some(c) if c == u16::from(b'-') => (&s[1..], true),
        Some(c) if c == u16::from(b'+') => (&s[1..], false),
        _ => (s, false),
    }
}

pub(super) fn find_u16_subslice(
    hay: &[u16],
    needle: &[u16],
    start: usize,
    end_incl: usize,
    rev: bool,
    fuel: &mut i64,
) -> Option<usize> {
    let mut hit = |pos: usize| {
        *fuel -= 1 + (needle.len() as i64 / 32);
        &hay[pos..pos + needle.len()] == needle
    };
    if rev {
        (start..=end_incl).rev().find(|&p| hit(p))
    } else {
        (start..=end_incl).find(|&p| hit(p))
    }
}

pub(super) fn write_obj_slice(
    region: &mut Region,
    base: usize,
    items: impl IntoIterator<Item = (u64, Value)>,
) {
    for (i, (k, v)) in items.into_iter().enumerate() {
        region.set(base + 2 + 2 * i, k);
        region.set(base + 3 + 2 * i, v.bits());
    }
}

impl Machine {
    pub(super) fn require_num(&self, program: &Program, val: Value, code: u8) -> Result<f64, End> {
        val.as_number()
            .ok_or_else(|| self.unsupported(program, code))
    }

    pub(super) fn require_str_arg(
        &self,
        program: &Program,
        val: Value,
        code: u8,
    ) -> Result<(), End> {
        if val.tag() == Tag::Str {
            Ok(())
        } else {
            Err(self.unsupported(program, code))
        }
    }

    pub(super) fn opt_str_arg(
        &self,
        program: &Program,
        arg: Option<Value>,
        code: u8,
    ) -> Result<Option<Value>, End> {
        match arg.filter(|&v| v != Value::UNDEFINED) {
            None => Ok(None),
            Some(v) if v.tag() == Tag::Str => Ok(Some(v)),
            Some(_) => Err(self.unsupported(program, code)),
        }
    }

    pub(super) fn alloc_array_from(
        &mut self,
        len: usize,
        mut item_at: impl FnMut(&Region, usize) -> Value,
    ) -> Result<Value, End> {
        let out = self.region.new_array(&mut self.meter, len)?;
        for i in 0..len {
            let item = item_at(&self.region, i);
            self.region.set_item(out, i, item);
        }
        Ok(out)
    }

    pub(super) fn alloc_obj_entries(
        &mut self,
        items: impl IntoIterator<Item = (u64, Value)>,
        n: usize,
    ) -> Result<Value, End> {
        let at = self.region.alloc(&mut self.meter, object_words(n))?;
        write_object(self.region.words_mut(at, 2), n);
        write_obj_slice(&mut self.region, at, items);
        Ok(Value::reference(Tag::Obj, at))
    }

    pub(super) fn collect_map_entries(
        &mut self,
        mv: Value,
        fuel: &mut i64,
        mut map_entry: impl FnMut(&mut Self, Value, Value) -> Result<Value, End>,
    ) -> Result<Value, End> {
        let (size, used) = (self.region.map_size(mv), self.region.map_used(mv));
        let out = self.region.new_array(&mut self.meter, size)?;
        let mut wi = 0usize;
        for i in 0..used {
            let (k, v) = self.region.map_entry(mv, i);
            if k == Value::UNDEFINED {
                continue;
            }
            *fuel -= 1;
            let item = map_entry(self, k, v)?;
            self.region.set_item(out, wi, item);
            wi += 1;
        }
        Ok(out)
    }

    pub(super) fn set_elements_array(&mut self, mv: Value, fuel: &mut i64) -> Result<Value, End> {
        self.collect_map_entries(mv, fuel, |_, k, _| Ok(k))
    }

    pub(super) fn relative_index(
        &self,
        program: &Program,
        arg: Option<Value>,
        default: usize,
        len: usize,
    ) -> Result<usize, End> {
        let Some(val) = arg.filter(|&v| v != Value::UNDEFINED) else {
            return Ok(default);
        };
        let n = self.require_num(program, val, 8)?;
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

    pub(super) fn clamped_pos(
        &self,
        program: &Program,
        arg: Option<Value>,
        default: usize,
        len: usize,
    ) -> Result<usize, End> {
        let Some(val) = arg.filter(|&v| v != Value::UNDEFINED) else {
            return Ok(default);
        };
        let n = self.require_num(program, val, 8)?;
        if n.is_nan() || n <= 0.0 {
            Ok(0)
        } else if n >= len as f64 {
            Ok(len)
        } else {
            Ok(n.trunc() as usize)
        }
    }

    pub(super) fn indexed_pos(
        &self,
        program: &Program,
        arg: Value,
        len: usize,
        allow_negative: bool,
    ) -> Result<Option<usize>, End> {
        if arg == Value::UNDEFINED {
            return Ok((len > 0).then_some(0));
        }
        let n = self.require_num(program, arg, 8)?;
        if n.is_nan() || n == 0.0 {
            Ok((len > 0).then_some(0))
        } else if !n.is_finite() {
            Ok(None)
        } else {
            let t = n.trunc();
            if t >= 0.0 {
                Ok((t < len as f64).then_some(t as usize))
            } else if allow_negative && -t <= len as f64 {
                Ok(Some((len as i64 + (t as i64)) as usize))
            } else {
                Ok(None)
            }
        }
    }
}
