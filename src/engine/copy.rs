use std::ptr;

use super::object::{
    FWD, array_words, header, high, kind, low, object_words, str_words, write_object,
};
use super::region::Region;
use super::value::{Tag, Value};
use super::{End, Meter};

#[derive(Default)]
pub struct Copier {
    scan: usize,
    done: usize,
}

fn copy(old: &Region, from: usize, new: &mut Region, to: usize, words: usize) {
    unsafe { ptr::copy_nonoverlapping(old.pointer(from), new.pointer(to), words) };
}

fn chunks(old: &Region, mut chunk: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
    std::iter::from_fn(move || {
        let (used, next) = (chunk != usize::MAX).then(|| old.chunk(chunk))?;
        let this = chunk;
        chunk = if next == 0 { usize::MAX } else { next };
        Some((this, used))
    })
}

pub fn forward(
    old: &mut Region,
    new: &mut Region,
    meter: &mut Meter,
    fuel: &mut i64,
    value: Value,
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
        while self.scan < new.heap_words() {
            let layout = new.layout(self.scan);
            while self.done < layout.count {
                if *fuel <= 0 {
                    return Ok(false);
                }
                *fuel -= 1;
                let slot = self.scan + layout.first + layout.step * self.done;
                let moved = forward(old, new, meter, fuel, Value::from_bits(new.get(slot)))?;
                new.set(slot, moved.bits());
                self.done += 1;
            }
            self.scan += layout.words;
            self.done = 0;
        }
        Ok(true)
    }
}
