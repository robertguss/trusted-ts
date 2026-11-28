use std::collections::HashMap;
use std::iter::successors;

use tts_kernel::object::{
    FWD, array_words, header, high, kind, low, object_words, str_words, write_object,
};
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

#[derive(Default)]
pub struct Copier {
    scan: usize,
    done: usize,
}

fn copy(old: &Region, from: usize, new: &mut Region, to: usize, words: usize) {
    new.words_mut(to, words)
        .copy_from_slice(old.words(from, words));
}

fn chunks(old: &Region, first: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
    successors(Some(first), |&at| {
        Some(old.chunk(at).1).filter(|&next| next != 0)
    })
    .map(|at| (at, old.chunk(at).0))
}

pub fn forward(
    old: &mut Region,
    new: &mut Region,
    meter: &mut Meter,
    fuel: &mut i64,
    value: Value,
) -> Result<Value, End> {
    forward_saving(old, new, meter, fuel, value, None)
}

fn forward_saving(
    old: &mut Region,
    new: &mut Region,
    meter: &mut Meter,
    fuel: &mut i64,
    value: Value,
    saved: Option<&mut Vec<(usize, u64)>>,
) -> Result<Value, End> {
    if !value.is_ref() {
        return Ok(value);
    }
    let at = value.index();
    let head = old.get(at);
    if kind(head) == FWD {
        return Ok(value.with_index(high(head)));
    }
    let len = high(head);
    let (to, words) = match value.tag() {
        Tag::Str => {
            let words = str_words(len);
            let to = new.alloc(meter, words)?;
            copy(old, at, new, to, words);
            (to, words)
        }
        Tag::Arr => {
            let made = new.new_array(meter, len)?.index();
            if len > 0 {
                copy(old, low(old.get(at + 1)) + 1, new, made + 3, len);
            }
            (made, array_words(len))
        }
        Tag::Map | Tag::Set => new.copy_map_from(meter, old, at)?,
        _ => {
            let keys = chunks(old, at).map(|(_, used)| used).sum();
            let to = new.alloc(meter, object_words(keys))?;
            write_object(new.words_mut(to, 2), keys);
            let mut next = to + 2;
            for (chunk, used) in chunks(old, at) {
                copy(old, chunk + 2, new, next, 2 * used);
                next += 2 * used;
            }
            (to, object_words(keys))
        }
    };
    if let Some(log) = saved {
        log.push((at, head));
    }
    old.set(at, header(FWD, to));
    *fuel -= words as i64 / 2;
    Ok(value.with_index(to))
}

impl Copier {
    pub fn scan(
        &mut self,
        old: &mut Region,
        new: &mut Region,
        meter: &mut Meter,
        fuel: &mut i64,
    ) -> Result<bool, End> {
        self.scan_saving(old, new, meter, fuel, None)
    }

    fn scan_saving(
        &mut self,
        old: &mut Region,
        new: &mut Region,
        meter: &mut Meter,
        fuel: &mut i64,
        mut saved: Option<&mut Vec<(usize, u64)>>,
    ) -> Result<bool, End> {
        while self.scan < new.heap_words() {
            let layout = new.layout(self.scan);
            while self.done < layout.count {
                if *fuel <= 0 {
                    return Ok(false);
                }
                *fuel -= 1;
                let slot = self.scan + layout.first + layout.step * self.done;
                let moved = forward_saving(
                    old,
                    new,
                    meter,
                    fuel,
                    Value::from_bits(new.get(slot)),
                    saved.as_deref_mut(),
                )?;
                new.set(slot, moved.bits());
                self.done += 1;
            }
            self.scan += layout.words;
            self.done = 0;
        }
        Ok(true)
    }
}

/// Non-destructive graph copier that restores every `FWD` header written into `old`
/// once scanning completes or aborts, keeping `old` bit-for-bit intact for rollback.
pub struct PreservingCopier {
    copier: Copier,
    saved: Vec<(usize, u64)>,
    pub root: Value,
}

fn restore_saved(saved: &mut Vec<(usize, u64)>, old: &mut Region) {
    for (at, head) in saved.drain(..) {
        old.set(at, head);
    }
}

impl PreservingCopier {
    pub fn begin(
        old: &mut Region,
        new: &mut Region,
        meter: &mut Meter,
        fuel: &mut i64,
        value: Value,
    ) -> Result<PreservingCopier, End> {
        let mut saved = Vec::new();
        match forward_saving(old, new, meter, fuel, value, Some(&mut saved)) {
            Ok(root) => Ok(PreservingCopier {
                copier: Copier::default(),
                saved,
                root,
            }),
            Err(end) => {
                restore_saved(&mut saved, old);
                Err(end)
            }
        }
    }

    pub fn step(
        &mut self,
        old: &mut Region,
        new: &mut Region,
        meter: &mut Meter,
        fuel: &mut i64,
    ) -> Result<bool, End> {
        let res = self
            .copier
            .scan_saving(old, new, meter, fuel, Some(&mut self.saved));
        if !matches!(res, Ok(false)) {
            self.restore(old);
        }
        res
    }

    pub fn restore(&mut self, old: &mut Region) {
        restore_saved(&mut self.saved, old);
    }
}

struct Cloner<'a> {
    region: &'a mut Region,
    meter: &'a mut Meter,
    fuel: &'a mut i64,
    seen: HashMap<usize, Value>,
    work: Vec<(Value, Value)>,
}

impl Cloner<'_> {
    fn shallow(&mut self, val: Value) -> Result<Value, End> {
        if !val.is_ref() {
            return Ok(val);
        }
        let at = val.index();
        if let Some(&existing) = self.seen.get(&at) {
            return Ok(existing);
        }
        let (cloned, push) = match val.tag() {
            Tag::Str => {
                let len = self.region.units(val).len();
                *self.fuel -= str_words(len) as i64 / 2;
                (self.region.slice_string(self.meter, val, 0, len)?, false)
            }
            Tag::Arr => {
                let len = self.region.array_len(val);
                *self.fuel -= array_words(len) as i64 / 2;
                (self.region.new_array(self.meter, len)?, len > 0)
            }
            Tag::Map | Tag::Set => {
                let size = self.region.map_size(val.as_map_view());
                *self.fuel -= (3 + 2 * size) as i64 / 2;
                let m = self.region.new_map(self.meter)?;
                let c = if val.tag() == Tag::Set {
                    Value::reference(Tag::Set, m.index())
                } else {
                    m
                };
                (c, size > 0)
            }
            _ => {
                let n: usize = chunks(self.region, at).map(|(_, used)| used).sum();
                *self.fuel -= object_words(n) as i64 / 2;
                let dst_at = self.region.alloc(self.meter, object_words(n))?;
                write_object(self.region.words_mut(dst_at, 2), n);
                (Value::reference(Tag::Obj, dst_at), n > 0)
            }
        };
        if push {
            self.work.push((val, cloned));
        }
        self.seen.insert(at, cloned);
        Ok(cloned)
    }
}

pub(crate) fn clone_in_region(
    region: &mut Region,
    meter: &mut Meter,
    fuel: &mut i64,
    root: Value,
) -> Result<Value, End> {
    let mut c = Cloner {
        region,
        meter,
        fuel,
        seen: HashMap::new(),
        work: Vec::new(),
    };
    let out = c.shallow(root)?;
    while let Some((src, dst)) = c.work.pop() {
        match src.tag() {
            Tag::Arr => {
                for i in 0..c.region.array_len(src) {
                    *c.fuel -= 1;
                    let ci = c.shallow(c.region.item(src, i))?;
                    c.region.set_item(dst, i, ci);
                }
            }
            Tag::Map | Tag::Set => {
                let (src_m, dst_m) = (src.as_map_view(), dst.as_map_view());
                for idx in 0..c.region.map_used(src_m) {
                    let (k, v) = c.region.map_entry(src_m, idx);
                    if k == Value::UNDEFINED {
                        continue;
                    }
                    *c.fuel -= 1;
                    let (ck, cv) = (c.shallow(k)?, c.shallow(v)?);
                    c.region.map_set(c.meter, dst_m, ck, cv, c.fuel)?;
                }
            }
            _ => {
                let entries: Vec<_> = {
                    let r: &Region = c.region;
                    chunks(r, src.index())
                        .flat_map(|(ch, used)| (0..used).map(move |i| r.entry(ch, i)))
                        .collect()
                };
                let dst_at = dst.index();
                for (idx, (ek, ev)) in entries.into_iter().enumerate() {
                    *c.fuel -= 1;
                    let ck = if u32::try_from(ek).is_ok() {
                        ek
                    } else {
                        c.shallow(Value::from_bits(ek))?.bits()
                    };
                    let cv = c.shallow(ev)?;
                    c.region.set(dst_at + 2 + 2 * idx, ck);
                    c.region.set(dst_at + 3 + 2 * idx, cv.bits());
                }
            }
        }
    }
    Ok(out)
}
