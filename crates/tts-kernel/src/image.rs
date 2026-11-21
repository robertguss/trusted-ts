use super::object::{
    ARR, array_words, high, kind, object_words, str_words, write_array, write_object, write_str,
};
use super::region::Region;
use super::value::{Tag, Value};
use super::{End, Meter};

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
        for (slot, (key, value)) in to[2..].chunks_exact_mut(2).zip(entries) {
            slot[0] = key;
            slot[1] = value.bits();
        }
        Value::reference(Tag::Obj, at)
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
