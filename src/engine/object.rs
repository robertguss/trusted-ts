use std::ptr;
use std::slice;

use super::region::Region;
use super::value::{Tag, Value};
use super::{End, Meter};

pub const STR: u64 = 1;
pub const ARR: u64 = 2;
pub const BUF: u64 = 3;
pub const OBJ: u64 = 4;
pub const FWD: u64 = 5;
const CHUNK: usize = 3;
const FIRST_BUF: usize = 4;

pub fn header(kind: u64, len: usize) -> u64 {
    kind | (len as u64) << 32
}

pub fn kind(word: u64) -> u64 {
    word & 0xFF
}

pub fn low(word: u64) -> usize {
    word as u32 as usize
}

pub fn high(word: u64) -> usize {
    (word >> 32) as usize
}

pub fn pair(low: usize, high: usize) -> u64 {
    low as u64 | (high as u64) << 32
}

pub fn str_words(units: usize) -> usize {
    1 + units.div_ceil(4)
}

pub fn array_words(len: usize) -> usize {
    if len == 0 { 2 } else { 3 + len }
}

pub fn object_words(keys: usize) -> usize {
    2 + 2 * keys
}

pub fn write_str(to: &mut [u64], units: &[u16]) {
    to[0] = header(STR, units.len());
    unsafe {
        ptr::copy_nonoverlapping(
            units.as_ptr(),
            to[1..].as_mut_ptr().cast::<u16>(),
            units.len(),
        )
    };
}

pub fn write_array(to: &mut [u64], at: usize, len: usize) {
    to[0] = header(ARR, len);
    to[1] = 0;
    if len > 0 {
        to[1] = pair(at + 2, len);
        to[2] = header(BUF, len);
    }
}

pub fn write_object(to: &mut [u64], keys: usize) {
    to[0] = header(OBJ, keys);
    to[1] = pair(0, keys);
}

pub struct Layout {
    pub words: usize,
    pub first: usize,
    pub step: usize,
    pub count: usize,
}

pub enum Part<'a> {
    Held(Value),
    Units(&'a [u16]),
}

impl Region {
    pub fn alloc(&mut self, meter: &mut Meter, words: usize) -> Result<usize, End> {
        meter.allocate(words * 8)?;
        self.bump(words)
    }

    pub fn words(&self, at: usize, words: usize) -> &[u64] {
        debug_assert!(at + words <= self.heap_words());
        unsafe { slice::from_raw_parts(self.pointer(at), words) }
    }

    pub fn words_mut(&mut self, at: usize, words: usize) -> &mut [u64] {
        debug_assert!(at + words <= self.heap_words());
        unsafe { slice::from_raw_parts_mut(self.pointer(at), words) }
    }

    pub fn layout(&self, at: usize) -> Layout {
        let head = self.get(at);
        let len = high(head);
        match kind(head) {
            STR => Layout {
                words: str_words(len),
                first: 0,
                step: 0,
                count: 0,
            },
            ARR => Layout {
                words: 2,
                first: 0,
                step: 0,
                count: 0,
            },
            BUF => Layout {
                words: 1 + len,
                first: 1,
                step: 1,
                count: len,
            },
            _ => Layout {
                words: object_words(high(self.get(at + 1))),
                first: 2,
                step: 1,
                count: 2 * len,
            },
        }
    }

    pub fn units(&self, text: Value) -> &[u16] {
        let at = text.index();
        unsafe { slice::from_raw_parts(self.pointer(at + 1).cast::<u16>(), high(self.get(at))) }
    }

    pub fn join(&mut self, meter: &mut Meter, parts: [Part; 2]) -> Result<Value, End> {
        let raw = parts.map(|part| match part {
            Part::Held(text) => self.units(text).as_ptr_range(),
            Part::Units(units) => units.as_ptr_range(),
        });
        let lens = raw
            .clone()
            .map(|range| unsafe { range.end.offset_from_unsigned(range.start) });
        let at = self.alloc(meter, str_words(lens[0] + lens[1]))?;
        self.set(at, header(STR, lens[0] + lens[1]));
        let to = self.pointer(at + 1).cast::<u16>();
        unsafe {
            ptr::copy_nonoverlapping(raw[0].start, to, lens[0]);
            ptr::copy_nonoverlapping(raw[1].start, to.add(lens[0]), lens[1]);
        }
        Ok(Value::reference(Tag::Str, at))
    }

    pub fn new_string(&mut self, meter: &mut Meter, units: &[u16]) -> Result<Value, End> {
        self.join(meter, [Part::Units(units), Part::Units(&[])])
    }

    pub fn new_array(&mut self, meter: &mut Meter, len: usize) -> Result<Value, End> {
        let words = array_words(len);
        meter.allocate((words - 2) * 8)?;
        meter.charge(16)?;
        let at = self.bump(words)?;
        write_array(self.words_mut(at, words), at, len);
        Ok(Value::reference(Tag::Arr, at))
    }

    pub fn array_len(&self, array: Value) -> usize {
        high(self.get(array.index()))
    }

    fn buffer(&self, array: Value) -> usize {
        low(self.get(array.index() + 1))
    }

    pub fn item(&self, array: Value, at: usize) -> Value {
        Value::from_bits(self.get(self.buffer(array) + 1 + at))
    }

    pub fn set_item(&mut self, array: Value, at: usize, item: Value) {
        self.set(self.buffer(array) + 1 + at, item.bits());
    }

    pub fn push(
        &mut self,
        meter: &mut Meter,
        array: Value,
        item: Value,
        fuel: &mut i64,
    ) -> Result<usize, End> {
        let at = array.index();
        let len = self.array_len(array);
        let room = high(self.get(at + 1));
        if len == room {
            let most = (meter.largest() / 8).saturating_sub(1);
            let grown = (room * 2).max(FIRST_BUF).min(most);
            if grown <= room {
                return Err(End::Memory);
            }
            let to = self.alloc(meter, 1 + grown)?;
            self.set(to, header(BUF, grown));
            let from = self.buffer(array) + 1;
            self.words_mut(0, to + 1 + grown)
                .copy_within(from..from + len, to + 1);
            self.set(at + 1, pair(to, grown));
            *fuel -= len as i64 / 2;
        }
        self.set(at, header(ARR, len + 1));
        self.set_item(array, len, item);
        Ok(len + 1)
    }

    pub fn new_object(&mut self, meter: &mut Meter, keys: &[u32]) -> Result<Value, End> {
        let at = self.alloc(meter, object_words(keys.len()))?;
        write_object(self.words_mut(at, 2), keys.len());
        for (entry, &key) in keys.iter().enumerate() {
            self.set(at + 2 + 2 * entry, u64::from(key));
        }
        Ok(Value::reference(Tag::Obj, at))
    }

    pub fn set_field(&mut self, object: Value, entry: usize, value: Value) {
        self.set(object.index() + 3 + 2 * entry, value.bits());
    }

    pub fn chunk(&self, at: usize) -> (usize, usize) {
        (high(self.get(at)), low(self.get(at + 1)))
    }

    pub fn entry(&self, chunk: usize, entry: usize) -> (u64, Value) {
        (
            self.get(chunk + 2 + 2 * entry),
            Value::from_bits(self.get(chunk + 3 + 2 * entry)),
        )
    }

    fn find(&self, object: Value, key: u32, fuel: &mut i64) -> Result<usize, usize> {
        let mut at = object.index();
        loop {
            let (used, next) = self.chunk(at);
            *fuel -= used.div_ceil(8) as i64;
            let found = (0..used).find(|&entry| self.entry(at, entry).0 == u64::from(key));
            if let Some(entry) = found {
                return Ok(at + 3 + 2 * entry);
            }
            if next == 0 {
                return Err(at);
            }
            at = next;
        }
    }

    pub fn field(&self, object: Value, key: u32, fuel: &mut i64) -> Value {
        self.find(object, key, fuel)
            .map_or(Value::UNDEFINED, |slot| Value::from_bits(self.get(slot)))
    }

    pub fn put(
        &mut self,
        meter: &mut Meter,
        object: Value,
        key: u32,
        value: Value,
        fuel: &mut i64,
    ) -> Result<(), End> {
        let mut last = match self.find(object, key, fuel) {
            Ok(slot) => {
                self.set(slot, value.bits());
                return Ok(());
            }
            Err(last) => last,
        };
        let used = high(self.get(last));
        let room = high(self.get(last + 1));
        let mut entry = used;
        if used == room {
            let to = self.alloc(meter, object_words(CHUNK))?;
            self.set(to + 1, pair(0, CHUNK));
            self.set(last + 1, pair(to, room));
            (last, entry) = (to, 0);
        }
        self.set(last, header(OBJ, entry + 1));
        self.set(last + 2 + 2 * entry, u64::from(key));
        self.set(last + 3 + 2 * entry, value.bits());
        Ok(())
    }
}
