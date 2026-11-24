#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

use super::object::{BUF, STR, header, high, low, pair};
#[cfg(verus_keep_ghost)]
use super::object::{high_spec, kind_spec, low_spec};
use super::region::Region;
use super::value::{Tag, Value};
use super::{End, Meter};
use crate::verus_kernel;

const FIRST_ROOM: usize = 4;
const TOMBSTONE_LOW: usize = u32::MAX as usize;
#[cfg_attr(verus_keep_ghost, verifier::external)]
fn units_eq(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
pub fn hash_units(units: &[u16]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < units.len() {
        h ^= u32::from(units[i]);
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

verus_kernel! {
pub const MAP: u64 = 6;
pub const MAP_WORDS: usize = 3;

#[verifier::bit_vector]
proof fn lemma_zero_pair()
    ensures
        (0u64 as u32 as usize) == 0usize,
        ((0u64 >> 32) as usize) == 0usize,
{
}

pub fn write_empty_map(to: &mut [u64])
    requires
        old(to)@.len() >= MAP_WORDS as int,
    ensures
        final(to)@.len() == old(to)@.len(),
        kind_spec(final(to)@[0]) == MAP,
        high_spec(final(to)@[0]) == 0usize,
        final(to)@[1] == 0u64,
        low_spec(final(to)@[1]) == 0usize,
        high_spec(final(to)@[1]) == 0usize,
        final(to)@[2] == 0u64,
        low_spec(final(to)@[2]) == 0usize,
        high_spec(final(to)@[2]) == 0usize,
{
    proof {
        lemma_zero_pair();
    }
    to[0] = header(MAP, 0);
    to[1] = 0;
    to[2] = 0;
}

impl Region {
    pub open spec fn valid_map(&self, map: Value) -> bool {
        let at = map.index_spec();
        let head = self.word_at(at);
        let link1 = self.word_at((at + 1) as usize);
        let link2 = self.word_at((at + 2) as usize);
        let size = high_spec(head);
        let entries_buf = low_spec(link1);
        let room = high_spec(link1);
        let buckets_raw = low_spec(link2);
        let used = high_spec(link2);
        &&& self.addressable()
        &&& map.is_ref_spec()
        &&& map.tag_spec() == Tag::Map
        &&& at + MAP_WORDS <= self.heap_spec()
        &&& kind_spec(head) == MAP
        &&& size <= used
        &&& used <= room
        &&& (room == 0 ==> size == 0 && used == 0 && link1 == 0u64 && link2 == 0u64)
        &&& (room > 0 ==> {
            &&& room <= (u32::MAX as usize) / 4
            &&& at + MAP_WORDS <= entries_buf
            &&& entries_buf + 1 + 2 * room <= buckets_raw
            &&& buckets_raw + 1 <= self.heap_spec()
            &&& kind_spec(self.word_at(entries_buf)) == BUF
            &&& high_spec(self.word_at(entries_buf)) == 2 * room
            &&& kind_spec(self.word_at(buckets_raw)) == STR
            &&& high_spec(self.word_at(buckets_raw)) >= 8
            &&& high_spec(self.word_at(buckets_raw)) % 4 == 0
            &&& buckets_raw + 1 + (high_spec(self.word_at(buckets_raw)) / 4) <= self.heap_spec()
        })
    }

    pub fn new_map(&mut self, meter: &mut Meter) -> (res: Result<Value, End>)
        requires
            old(self).addressable(),
            old(meter).wf(),
        ensures
            final(self).addressable(),
            final(meter).wf(),
            match res {
                Ok(v) => {
                    &&& final(self).valid_map(v)
                    &&& high_spec(final(self).word_at(v.index_spec())) == 0usize
                    &&& forall|i: usize| i < old(self).heap_spec()
                        ==> final(self).word_at(i) == old(self).word_at(i)
                }
                Err(_) => {
                    &&& final(self).heap_spec() == old(self).heap_spec()
                    &&& forall|i: usize| i < old(self).heap_spec()
                        ==> final(self).word_at(i) == old(self).word_at(i)
                }
            },
    {
        meter.charge(MAP_WORDS * 8)?;
        let at = self.bump(MAP_WORDS)?;
        write_empty_map(self.words_mut(at, MAP_WORDS));
        Ok(Value::reference(Tag::Map, at))
    }

    pub fn map_size(&self, map: Value) -> (s: usize)
        requires
            self.wf(),
            map.index_spec() < self.heap_spec(),
        ensures
            s == high_spec(self.word_at(map.index_spec())),
            s <= u32::MAX as usize,
    {
        high(self.get(map.index()))
    }

    pub fn map_room(&self, map: Value) -> (r: usize)
        requires
            self.wf(),
            map.index_spec() + 1 < self.heap_spec(),
        ensures
            r == high_spec(self.word_at((map.index_spec() + 1) as usize)),
            r <= u32::MAX as usize,
    {
        high(self.get(map.index() + 1))
    }

    pub fn map_used(&self, map: Value) -> (u: usize)
        requires
            self.wf(),
            map.index_spec() + 2 < self.heap_spec(),
        ensures
            u == high_spec(self.word_at((map.index_spec() + 2) as usize)),
            u <= u32::MAX as usize,
    {
        high(self.get(map.index() + 2))
    }

    pub fn map_cap(&self, map: Value) -> (c: usize)
        requires
            self.valid_map(map),
            high_spec(self.word_at((map.index_spec() + 1) as usize)) > 0,
        ensures
            c == high_spec(self.word_at(low_spec(self.word_at((map.index_spec() + 2) as usize)))) / 4,
            c >= 2,
    {
        let buckets = low(self.get(map.index() + 2));
        high(self.get(buckets)) / 4
    }

    pub fn map_entry(&self, map: Value, idx: usize) -> (kv: (Value, Value))
        requires
            self.valid_map(map),
            idx < high_spec(self.word_at((map.index_spec() + 1) as usize)),
        ensures
            kv.0.bits_spec() == self.word_at((low_spec(self.word_at((map.index_spec() + 1) as usize)) + 1 + 2 * idx) as usize),
            kv.1.bits_spec() == self.word_at((low_spec(self.word_at((map.index_spec() + 1) as usize)) + 2 + 2 * idx) as usize),
    {
        let entries = low(self.get(map.index() + 1));
        (
            Value::from_bits(self.get(entries + 1 + 2 * idx)),
            Value::from_bits(self.get(entries + 2 + 2 * idx)),
        )
    }

    pub fn set_map_entry(&mut self, map: Value, idx: usize, key: Value, val: Value)
        requires
            old(self).valid_map(map),
            idx < high_spec(old(self).word_at((map.index_spec() + 1) as usize)),
        ensures
            final(self).valid_map(map),
            final(self).heap_spec() == old(self).heap_spec(),
    {
        let entries = low(self.get(map.index() + 1));
        self.set(entries + 1 + 2 * idx, key.bits());
        self.set(entries + 2 + 2 * idx, val.bits());
    }

    pub fn map_bucket(&self, map: Value, slot: usize) -> (b: u64)
        requires
            self.valid_map(map),
            high_spec(self.word_at((map.index_spec() + 1) as usize)) > 0,
            slot < high_spec(self.word_at(low_spec(self.word_at((map.index_spec() + 2) as usize)))) / 4,
        ensures
            b == self.word_at((low_spec(self.word_at((map.index_spec() + 2) as usize)) + 1 + slot) as usize),
    {
        let buckets = low(self.get(map.index() + 2));
        self.get(buckets + 1 + slot)
    }

    pub fn set_map_bucket(&mut self, map: Value, slot: usize, word: u64)
        requires
            old(self).valid_map(map),
            high_spec(old(self).word_at((map.index_spec() + 1) as usize)) > 0,
            slot < high_spec(old(self).word_at(low_spec(old(self).word_at((map.index_spec() + 2) as usize)))) / 4,
        ensures
            final(self).valid_map(map),
            final(self).heap_spec() == old(self).heap_spec(),
    {
        let buckets = low(self.get(map.index() + 2));
        self.set(buckets + 1 + slot, word);
    }

    pub fn set_map_counts(&mut self, map: Value, size: usize, used: usize)
        requires
            old(self).valid_map(map),
            size <= used,
            used <= high_spec(old(self).word_at((map.index_spec() + 1) as usize)),
            high_spec(old(self).word_at((map.index_spec() + 1) as usize)) == 0 ==> size == 0 && used == 0,
        ensures
            final(self).valid_map(map),
            high_spec(final(self).word_at(map.index_spec())) == size,
            high_spec(final(self).word_at((map.index_spec() + 2) as usize)) == used,
    {
        let at = map.index();
        let room = high(self.get(at + 1));
        if room > 0 {
            let buckets = low(self.get(at + 2));
            self.set(at, header(MAP, size));
            self.set(at + 2, pair(buckets, used));
        } else {
            self.set(at, header(MAP, 0));
        }
    }

    pub fn alloc_map_storage(
        &mut self,
        meter: &mut Meter,
        room: usize,
        cap: usize,
    ) -> (res: Result<(usize, usize), End>)
        requires
            old(self).addressable(),
            old(meter).wf(),
            room > 0,
            room <= (u32::MAX as usize) / 4,
            cap >= 2,
            cap <= (u32::MAX as usize) / 4,
        ensures
            final(self).addressable(),
            final(meter).wf(),
            match res {
                Ok((entries_buf, buckets_raw)) => {
                    &&& entries_buf == old(self).heap_spec()
                    &&& entries_buf + 1 + 2 * room == buckets_raw
                    &&& buckets_raw + 1 + cap == final(self).heap_spec()
                    &&& kind_spec(final(self).word_at(entries_buf)) == BUF
                    &&& high_spec(final(self).word_at(entries_buf)) == 2 * room
                    &&& kind_spec(final(self).word_at(buckets_raw)) == STR
                    &&& high_spec(final(self).word_at(buckets_raw)) == 4 * cap
                    &&& forall|i: usize| i < old(self).heap_spec()
                        ==> final(self).word_at(i) == old(self).word_at(i)
                }
                Err(_) => {
                    &&& final(self).heap_spec() == old(self).heap_spec()
                }
            },
    {
        let entry_words = 1 + 2 * room;
        let bucket_words = 1 + cap;
        let total = entry_words + bucket_words;
        meter.allocate(total * 8)?;
        let entries_buf = self.bump(total)?;
        let buckets_raw = entries_buf + entry_words;
        self.set(entries_buf, header(BUF, 2 * room));
        let mut i: usize = 0;
        while i < 2 * room
            invariant
                0 <= i <= 2 * room,
                room <= (u32::MAX as usize) / 4,
                cap <= (u32::MAX as usize) / 4,
                self.addressable(),
                entries_buf == old(self).heap_spec(),
                buckets_raw == entries_buf + 1 + 2 * room,
                buckets_raw + 1 + cap == self.heap_spec(),
                kind_spec(self.word_at(entries_buf)) == BUF,
                high_spec(self.word_at(entries_buf)) == 2 * room,
                forall|k: usize| k < old(self).heap_spec()
                    ==> self.word_at(k) == old(self).word_at(k),
            decreases 2 * room - i,
        {
            self.set(entries_buf + 1 + i, Value::UNDEFINED.bits());
            i += 1;
        }
        self.set(buckets_raw, header(STR, 4 * cap));
        let mut j: usize = 0;
        while j < cap
            invariant
                0 <= j <= cap,
                room <= (u32::MAX as usize) / 4,
                cap <= (u32::MAX as usize) / 4,
                self.addressable(),
                entries_buf == old(self).heap_spec(),
                buckets_raw == entries_buf + 1 + 2 * room,
                buckets_raw + 1 + cap == self.heap_spec(),
                kind_spec(self.word_at(entries_buf)) == BUF,
                high_spec(self.word_at(entries_buf)) == 2 * room,
                kind_spec(self.word_at(buckets_raw)) == STR,
                high_spec(self.word_at(buckets_raw)) == 4 * cap,
                forall|k: usize| k < old(self).heap_spec()
                    ==> self.word_at(k) == old(self).word_at(k),
            decreases cap - j,
        {
            self.set(buckets_raw + 1 + j, 0);
            j += 1;
        }
        Ok((entries_buf, buckets_raw))
    }
}
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl Region {
    fn cap_for_room(room: usize) -> usize {
        (room.saturating_mul(2)).next_power_of_two().max(8)
    }

    fn probe_find(&self, map: Value, key: Value, h: u32, fuel: &mut i64) -> Option<(usize, usize)> {
        if self.map_size(map) == 0 {
            return None;
        }
        let cap = self.map_cap(map);
        let mask = cap - 1;
        let target = self.units(key);
        let mut slot = (h as usize) & mask;
        let mut step = 0;
        while step < cap {
            *fuel -= 1;
            let b = self.map_bucket(map, slot);
            let lo = low(b);
            if lo == 0 {
                return None;
            }
            if lo != TOMBSTONE_LOW && high(b) == h as usize {
                let entry_idx = lo - 1;
                let (cand_key, _) = self.map_entry(map, entry_idx);
                if cand_key.tag() == Tag::Str {
                    let cand = self.units(cand_key);
                    *fuel -= cand.len().min(target.len()) as i64 / 16;
                    if units_eq(cand, target) {
                        return Some((slot, entry_idx));
                    }
                }
            }
            slot = (slot + 1) & mask;
            step += 1;
        }
        None
    }

    fn insert_bucket(&mut self, map: Value, h: u32, entry_idx: usize) {
        let cap = self.map_cap(map);
        let mask = cap - 1;
        let mut slot = (h as usize) & mask;
        let mut step = 0;
        while step < cap {
            let lo = low(self.map_bucket(map, slot));
            if lo == 0 || lo == TOMBSTONE_LOW {
                self.set_map_bucket(map, slot, pair(entry_idx + 1, h as usize));
                return;
            }
            slot = (slot + 1) & mask;
            step += 1;
        }
        unreachable!("map bucket table always maintains < 50% load factor");
    }

    fn grow_or_compact_map(
        &mut self,
        meter: &mut Meter,
        map: Value,
        fuel: &mut i64,
    ) -> Result<(), End> {
        let at = map.index();
        let size = self.map_size(map);
        let old_room = self.map_room(map);
        let old_used = self.map_used(map);
        let old_entries = low(self.get(at + 1));

        let next_room = if old_room == 0 {
            FIRST_ROOM
        } else if size * 2 < old_room {
            old_room
        } else {
            let largest_words = meter.largest() / 8;
            // Must fit `(1 + 2 * r) + (1 + cap_for_room(r))` <= largest_words
            let doubled = old_room.saturating_mul(2).max(FIRST_ROOM);
            let mut r = doubled;
            while r > old_room && (2 + 2 * r + Self::cap_for_room(r)) > largest_words {
                r /= 2;
            }
            if r <= old_room {
                // Try minimal +1 growth if power-of-two jump exceeded single-alloc limit
                let min_r = old_room + 1;
                if 2 + 2 * min_r + Self::cap_for_room(min_r) <= largest_words {
                    min_r
                } else {
                    return Err(End::Memory);
                }
            } else {
                r
            }
        };
        let next_cap = Self::cap_for_room(next_room);
        let (new_entries, new_buckets) = self.alloc_map_storage(meter, next_room, next_cap)?;
        self.set(at + 1, pair(new_entries, next_room));
        self.set(at + 2, pair(new_buckets, size));
        self.set(at, header(MAP, size));

        let mut dst = 0usize;
        if old_room > 0 {
            let mut idx = 0usize;
            while idx < old_used {
                let k = Value::from_bits(self.get(old_entries + 1 + 2 * idx));
                if k != Value::UNDEFINED {
                    let v = Value::from_bits(self.get(old_entries + 2 + 2 * idx));
                    let h = hash_units(self.units(k));
                    self.set_map_entry(map, dst, k, v);
                    self.insert_bucket(map, h, dst);
                    dst += 1;
                }
                idx += 1;
            }
            *fuel -= old_used as i64 / 2;
        }
        debug_assert_eq!(dst, size);
        Ok(())
    }

    pub fn map_get(&self, map: Value, key: Value, fuel: &mut i64) -> Value {
        let h = hash_units(self.units(key));
        match self.probe_find(map, key, h, fuel) {
            Some((_, idx)) => self.map_entry(map, idx).1,
            None => Value::UNDEFINED,
        }
    }

    pub fn map_has(&self, map: Value, key: Value, fuel: &mut i64) -> bool {
        let h = hash_units(self.units(key));
        self.probe_find(map, key, h, fuel).is_some()
    }

    pub fn map_set(
        &mut self,
        meter: &mut Meter,
        map: Value,
        key: Value,
        val: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        let h = hash_units(self.units(key));
        if let Some((_, idx)) = self.probe_find(map, key, h, fuel) {
            self.set_map_entry(map, idx, key, val);
            return Ok(map);
        }
        if self.map_used(map) == self.map_room(map) {
            self.grow_or_compact_map(meter, map, fuel)?;
        }
        let size = self.map_size(map);
        let used = self.map_used(map);
        self.set_map_entry(map, used, key, val);
        self.insert_bucket(map, h, used);
        self.set_map_counts(map, size + 1, used + 1);
        Ok(map)
    }

    pub fn map_delete(&mut self, map: Value, key: Value, fuel: &mut i64) -> bool {
        let h = hash_units(self.units(key));
        let Some((slot, idx)) = self.probe_find(map, key, h, fuel) else {
            return false;
        };
        let size = self.map_size(map);
        let used = self.map_used(map);
        self.set_map_entry(map, idx, Value::UNDEFINED, Value::UNDEFINED);
        self.set_map_bucket(map, slot, pair(TOMBSTONE_LOW, 0));
        self.set_map_counts(map, size - 1, used);
        true
    }

    pub fn map_entries_array(
        &mut self,
        meter: &mut Meter,
        map: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        let size = self.map_size(map);
        let used = self.map_used(map);
        let out = self.new_array(meter, size)?;
        let mut dst = 0usize;
        for idx in 0..used {
            let (k, v) = self.map_entry(map, idx);
            if k == Value::UNDEFINED {
                continue;
            }
            *fuel -= 1;
            let pair_arr = self.new_array(meter, 2)?;
            self.set_item(pair_arr, 0, k);
            self.set_item(pair_arr, 1, v);
            self.set_item(out, dst, pair_arr);
            dst += 1;
        }
        debug_assert_eq!(dst, size);
        Ok(out)
    }

    pub fn copy_map_from(
        &mut self,
        meter: &mut Meter,
        old: &Region,
        old_at: usize,
    ) -> Result<(usize, usize), End> {
        let size = high(old.get(old_at));
        let made = self.new_map(meter)?;
        let to = made.index();
        if size == 0 {
            return Ok((to, MAP_WORDS));
        }
        let room = size.max(FIRST_ROOM);
        let cap = Self::cap_for_room(room);
        let (new_entries, new_buckets) = self.alloc_map_storage(meter, room, cap)?;
        self.set(to, header(MAP, size));
        self.set(to + 1, pair(new_entries, room));
        self.set(to + 2, pair(new_buckets, size));

        let old_entries = low(old.get(old_at + 1));
        let old_used = high(old.get(old_at + 2));
        let mut dst = 0usize;
        for idx in 0..old_used {
            let k = Value::from_bits(old.get(old_entries + 1 + 2 * idx));
            if k == Value::UNDEFINED {
                continue;
            }
            let v = Value::from_bits(old.get(old_entries + 2 + 2 * idx));
            let k_head = old.get(k.index());
            let units = if super::object::kind(k_head) == super::object::FWD {
                self.units(k.with_index(high(k_head)))
            } else {
                old.units(k)
            };
            let h = hash_units(units);
            self.set_map_entry(made, dst, k, v);
            self.insert_bucket(made, h, dst);
            dst += 1;
        }
        debug_assert_eq!(dst, size);
        Ok((to, MAP_WORDS + (1 + 2 * room) + (1 + cap)))
    }
}
