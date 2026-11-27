use super::map::{MAP, MAP_WORDS, hash_units, write_empty_map};
use super::object::{
    ARR, BUF, STR, array_words, header, high, kind, low, object_words, pair, str_words,
    write_array, write_object, write_str,
};
use super::region::Region;
use super::value::{Tag, Value};
use super::{End, Meter};

#[derive(Clone)]
pub struct Image {
    words: Vec<u64>,
    root: Value,
    largest: usize,
}

impl Default for Image {
    fn default() -> Image {
        Image {
            words: Vec::new(),
            root: Value::UNDEFINED,
            largest: 0,
        }
    }
}

impl Image {
    pub fn bytes(&self) -> usize {
        self.words.len() * 8
    }

    fn grow(&mut self, words: usize, largest: usize) -> (usize, &mut [u64]) {
        let at = self.words.len();
        self.words.resize(at + words, 0);
        self.largest = self.largest.max(largest * 8);
        (at, &mut self.words[at..])
    }

    pub fn string(&mut self, units: &[u16]) -> Value {
        let words = str_words(units.len());
        let (at, to) = self.grow(words, words);
        write_str(to, units);
        Value::reference(Tag::Str, at)
    }

    pub fn array(&mut self, items: &[Value]) -> Value {
        let words = array_words(items.len());
        let (at, to) = self.grow(words, words - 2);
        write_array(to, at, items.len());
        for (slot, item) in to.iter_mut().skip(3).zip(items) {
            *slot = item.bits();
        }
        Value::reference(Tag::Arr, at)
    }

    pub fn object(&mut self, entries: impl ExactSizeIterator<Item = (u64, Value)>) -> Value {
        let words = object_words(entries.len());
        let (at, to) = self.grow(words, words);
        write_object(to, entries.len());
        for (slot, (key, value)) in to[2..].as_chunks_mut::<2>().0.iter_mut().zip(entries) {
            slot[0] = key;
            slot[1] = value.bits();
        }
        Value::reference(Tag::Obj, at)
    }

    pub fn map(&mut self, entries: &[(Value, Value)]) -> Value {
        if entries.is_empty() {
            let (at, to) = self.grow(MAP_WORDS, 0);
            write_empty_map(to);
            return Value::reference(Tag::Map, at);
        }
        let hashes: Vec<u32> = entries
            .iter()
            .map(|&(k, _)| hash_units(self.units(k)))
            .collect();
        let size = entries.len();
        let room = size.max(4);
        let cap = (room * 2).next_power_of_two().max(8);
        let storage_words = (1 + 2 * room) + (1 + cap);
        let (at, to) = self.grow(MAP_WORDS + storage_words, storage_words);
        let entries_buf = at + MAP_WORDS;
        let buckets_raw = entries_buf + 1 + 2 * room;
        to[0] = header(MAP, size);
        to[1] = pair(entries_buf, room);
        to[2] = pair(buckets_raw, size);
        to[MAP_WORDS] = header(BUF, 2 * room);
        for i in 0..2 * room {
            to[MAP_WORDS + 1 + i] = Value::UNDEFINED.bits();
        }
        let b_off = MAP_WORDS + 1 + 2 * room;
        to[b_off] = header(STR, 4 * cap);
        let mask = cap - 1;
        for (idx, (&(k, v), &h)) in entries.iter().zip(&hashes).enumerate() {
            to[MAP_WORDS + 1 + 2 * idx] = k.bits();
            to[MAP_WORDS + 2 + 2 * idx] = v.bits();
            let mut slot = (h as usize) & mask;
            while low(to[b_off + 1 + slot]) != 0 {
                slot = (slot + 1) & mask;
            }
            to[b_off + 1 + slot] = pair(idx + 1, h as usize);
        }
        Value::reference(Tag::Map, at)
    }

    pub fn set(&mut self, keys: &[Value]) -> Value {
        let entries: Vec<(Value, Value)> = keys.iter().map(|&k| (k, Value::UNDEFINED)).collect();
        let m = self.map(&entries);
        Value::reference(Tag::Set, m.index())
    }

    pub fn seal(&mut self, root: Value) {
        self.root = root;
        self.words.shrink_to_fit();
    }

    pub fn root(&self) -> Value {
        self.root
    }

    pub fn units(&self, text: Value) -> &[u16] {
        let at = text.index();
        let len = high(self.words[at]);
        // SAFETY: `Image::string` allocated `str_words(len)` initialized `u64` words starting at
        // `at` (which is 8-byte >= 2-byte aligned), so `len` `u16` code units are valid from `at + 1`.
        unsafe { std::slice::from_raw_parts(self.words[at + 1..].as_ptr().cast::<u16>(), len) }
    }

    pub fn array_len(&self, array: Value) -> usize {
        high(self.words[array.index()])
    }

    pub fn array_item(&self, array: Value, index: usize) -> Value {
        Value::from_bits(self.words[array.index() + 3 + index])
    }

    pub fn object_len(&self, object: Value) -> usize {
        high(self.words[object.index()])
    }

    pub fn object_entry(&self, object: Value, index: usize) -> (u64, Value) {
        let at = object.index() + 2 + 2 * index;
        (self.words[at], Value::from_bits(self.words[at + 1]))
    }

    pub fn map_entries(&self, map: Value) -> Vec<(Value, Value)> {
        let at = map.index();
        let size = high(self.words[at]);
        if size == 0 {
            return Vec::new();
        }
        let entries_buf = low(self.words[at + 1]);
        let mut out = Vec::with_capacity(size);
        for idx in 0..size {
            let k = Value::from_bits(self.words[entries_buf + 1 + 2 * idx]);
            let v = Value::from_bits(self.words[entries_buf + 2 + 2 * idx]);
            out.push((k, v));
        }
        out
    }
}

impl Region {
    pub fn load(&mut self, meter: &mut Meter, image: &Image) -> Result<Value, End> {
        if image.largest > meter.largest() {
            return Err(End::Memory);
        }
        meter.charge(image.bytes())?;
        let base = self.bump(image.words.len())?;
        self.words_mut(base, image.words.len())
            .copy_from_slice(&image.words);
        let mut at = base;
        while at < self.heap_words() {
            let layout = self.layout(at);
            let head = self.get(at);
            if kind(head) == ARR && high(head) > 0 {
                self.set(at + 1, self.get(at + 1) + base as u64);
            } else if kind(head) == MAP && low(self.get(at + 1)) != 0 {
                self.set(at + 1, self.get(at + 1) + base as u64);
                self.set(at + 2, self.get(at + 2) + base as u64);
            }
            for entry in 0..layout.count {
                let slot = at + layout.first + layout.step * entry;
                self.set(slot, Value::from_bits(self.get(slot)).rebase(base).bits());
            }
            at += layout.words;
        }
        Ok(image.root.rebase(base))
    }
}
