#[cfg(not(kani))]
use std::ptr::copy_nonoverlapping;
use std::slice;

#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

use super::region::Region;
#[cfg(verus_keep_ghost)]
use super::value::lemma_u32_word_is_never_ref;
use super::value::{Tag, Value};
use super::{End, Meter};
#[cfg(kani)]
use crate::kani_proofs::copy_nonoverlapping;
use crate::verus_kernel;

pub enum Part<'a> {
    Held(Value),
    Units(&'a [u16]),
}

verus_kernel! {
pub const STR: u64 = 1;
pub const ARR: u64 = 2;
pub const BUF: u64 = 3;
pub const OBJ: u64 = 4;
pub const FWD: u64 = 5;
pub const MAP: u64 = 6;
pub const MAP_WORDS: usize = 3;
const CHUNK: usize = 3;
const FIRST_BUF: usize = 4;

pub open spec fn header_spec(kind: u64, len: usize) -> u64 {
    kind | ((len as u64) << 32)
}

pub open spec fn kind_spec(word: u64) -> u64 {
    word & 0xFFu64
}

pub open spec fn low_spec(word: u64) -> usize {
    (word as u32) as usize
}

pub open spec fn high_spec(word: u64) -> usize {
    (word >> 32) as usize
}

pub open spec fn pair_spec(low: usize, high: usize) -> u64 {
    (low as u64) | ((high as u64) << 32)
}

pub open spec fn str_words_spec(units: usize) -> usize {
    (1 + (units as int + 3) / 4) as usize
}

pub open spec fn array_words_spec(len: usize) -> usize {
    if len == 0 { 2usize } else { (3 + len) as usize }
}

pub open spec fn object_words_spec(keys: usize) -> usize {
    (2 + 2 * keys) as usize
}

#[verifier::bit_vector]
proof fn lemma_header_bits(k: u64, len: usize)
    requires
        k <= 0xFFu64,
        len <= 0xFFFF_FFFFusize,
    ensures
        ((k | ((len as u64) << 32)) & 0xFFu64) == k,
        (((k | ((len as u64) << 32)) >> 32) as usize) == len,
{
}

#[verifier::bit_vector]
proof fn lemma_pair_bits(l: usize, h: usize)
    requires
        l <= 0xFFFF_FFFFusize,
        h <= 0xFFFF_FFFFusize,
    ensures
        (((l as u64) | ((h as u64) << 32)) as u32 as usize) == l,
        ((((l as u64) | ((h as u64) << 32)) >> 32) as usize) == h,
        (0u64 as u32 as usize) == 0usize,
        ((0u64 >> 32) as usize) == 0usize,
{
}

#[verifier::bit_vector]
proof fn lemma_low_high_bounds(word: u64)
    ensures
        ((word as u32) as usize) <= 0xFFFF_FFFFusize,
        ((word >> 32) as usize) <= 0xFFFF_FFFFusize,
{
}

pub fn header(kind: u64, len: usize) -> (w: u64)
    requires
        kind <= 0xFFu64,
        len <= u32::MAX as usize,
    ensures
        w == header_spec(kind, len),
        kind_spec(w) == kind,
        high_spec(w) == len,
{
    proof {
        lemma_header_bits(kind, len);
    }
    kind | (len as u64) << 32
}

pub fn kind(word: u64) -> (k: u64)
    ensures
        k == kind_spec(word),
        k <= 0xFFu64,
{
    proof {
        assert((word & 0xFFu64) <= 0xFFu64) by (bit_vector);
    }
    word & 0xFF
}

pub fn low(word: u64) -> (l: usize)
    ensures
        l == low_spec(word),
        l <= u32::MAX as usize,
{
    proof {
        lemma_low_high_bounds(word);
    }
    word as u32 as usize
}

pub fn high(word: u64) -> (h: usize)
    ensures
        h == high_spec(word),
        h <= u32::MAX as usize,
{
    proof {
        lemma_low_high_bounds(word);
    }
    (word >> 32) as usize
}

pub fn pair(low: usize, high: usize) -> (w: u64)
    requires
        low <= u32::MAX as usize,
        high <= u32::MAX as usize,
    ensures
        w == pair_spec(low, high),
        low_spec(w) == low,
        high_spec(w) == high,
{
    proof {
        lemma_pair_bits(low, high);
    }
    low as u64 | (high as u64) << 32
}

pub fn str_words(units: usize) -> (w: usize)
    requires
        units <= usize::MAX - 8,
    ensures
        w == str_words_spec(units),
        w >= 1,
{
    proof {
        assert(((units & 3usize) != 0usize) == (units % 4usize != 0usize)) by (bit_vector);
    }
    let rem = if (units & 3) != 0 { 1 } else { 0 };
    1 + (units / 4) + rem
}

pub fn array_words(len: usize) -> (w: usize)
    requires
        len <= usize::MAX - 3,
    ensures
        w == array_words_spec(len),
        len == 0 ==> w == 2,
        len > 0 ==> w == 3 + len,
{
    if len == 0 { 2 } else { 3 + len }
}

pub fn object_words(keys: usize) -> (w: usize)
    requires
        keys <= (usize::MAX - 2) / 2,
    ensures
        w == object_words_spec(keys),
        w == 2 + 2 * keys,
{
    2 + 2 * keys
}

pub open spec fn unit_or_zero(units: Seq<u16>, idx: int) -> u64 {
    if 0 <= idx && idx < units.len() {
        units[idx] as u64
    } else {
        0u64
    }
}

pub open spec fn packed_str_word(units: Seq<u16>, word_idx: int) -> u64 {
    let base = (word_idx - 1) * 4;
    unit_or_zero(units, base)
        | (unit_or_zero(units, base + 1) << 16)
        | (unit_or_zero(units, base + 2) << 32)
        | (unit_or_zero(units, base + 3) << 48)
}

pub fn write_str(to: &mut [u64], units: &[u16])
    requires
        units@.len() <= u32::MAX as int,
        old(to)@.len() >= str_words_spec(units@.len() as usize) as int,
    ensures
        final(to)@.len() == old(to)@.len(),
        kind_spec(final(to)@[0]) == STR,
        high_spec(final(to)@[0]) == units@.len() as usize,
        forall|w: int| 1 <= w < str_words_spec(units@.len() as usize) as int
            ==> (#[trigger] final(to)@[w]) == packed_str_word(units@, w),
{
    let n = units.len();
    let words = str_words(n);
    to[0] = header(STR, n);
    let mut w: usize = 1;
    while w < words
        invariant
            1 <= w <= words,
            n == units@.len(),
            n <= u32::MAX as usize,
            words == str_words_spec(n),
            to@.len() == old(to)@.len(),
            to@.len() >= words as int,
            kind_spec(to@[0]) == STR,
            high_spec(to@[0]) == n,
            forall|k: int| 1 <= k < w as int ==> (#[trigger] to@[k]) == packed_str_word(units@, k),
        decreases words - w,
    {
        let base = (w - 1) * 4;
        let u0 = if base < n { units[base] as u64 } else { 0 };
        let u1 = if base + 1 < n { units[base + 1] as u64 } else { 0 };
        let u2 = if base + 2 < n { units[base + 2] as u64 } else { 0 };
        let u3 = if base + 3 < n { units[base + 3] as u64 } else { 0 };
        to[w] = u0 | (u1 << 16) | (u2 << 32) | (u3 << 48);
        w += 1;
    }
}

pub fn write_array(to: &mut [u64], at: usize, len: usize)
    requires
        len <= u32::MAX as usize,
        len > 0 ==> at <= (u32::MAX as usize) - 2,
        old(to)@.len() >= array_words_spec(len) as int,
    ensures
        final(to)@.len() == old(to)@.len(),
        kind_spec(final(to)@[0]) == ARR,
        high_spec(final(to)@[0]) == len,
        len == 0 ==> final(to)@[1] == 0u64
            && low_spec(final(to)@[1]) == 0usize
            && high_spec(final(to)@[1]) == 0usize,
        len > 0 ==> {
            &&& low_spec(final(to)@[1]) == at + 2
            &&& high_spec(final(to)@[1]) == len
            &&& kind_spec(final(to)@[2]) == BUF
            &&& high_spec(final(to)@[2]) == len
        },
{
    to[0] = header(ARR, len);
    to[1] = 0;
    proof {
        lemma_pair_bits(0, 0);
    }
    if len > 0 {
        to[1] = pair(at + 2, len);
        to[2] = header(BUF, len);
    }
}

pub fn write_object(to: &mut [u64], keys: usize)
    requires
        keys <= u32::MAX as usize,
        old(to)@.len() >= 2,
    ensures
        final(to)@.len() == old(to)@.len(),
        kind_spec(final(to)@[0]) == OBJ,
        high_spec(final(to)@[0]) == keys,
        low_spec(final(to)@[1]) == 0usize,
        high_spec(final(to)@[1]) == keys,
{
    to[0] = header(OBJ, keys);
    to[1] = pair(0, keys);
}

pub struct Layout {
    pub words: usize,
    pub first: usize,
    pub step: usize,
    pub count: usize,
}
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
pub(crate) fn joined_len([left, right]: [usize; 2]) -> Option<usize> {
    left.checked_add(right).filter(|&n| n <= u32::MAX as usize)
}

impl Region {
    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn units(&self, text: Value) -> &[u16] {
        let at = text.index();
        // SAFETY: `text` is a valid `STR` in `self` with `str_words(len)` initialized 8-byte-aligned words from `at`.
        unsafe { slice::from_raw_parts(self.pointer(at + 1).cast::<u16>(), high(self.get(at))) }
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn join(&mut self, meter: &mut Meter, parts: [Part; 2]) -> Result<Value, End> {
        let raw = parts.map(|part| match part {
            Part::Held(text) => self.units(text).as_ptr_range(),
            Part::Units(units) => units.as_ptr_range(),
        });
        let lens = raw.clone().map(|range| {
            // SAFETY: Each `range` was constructed by `slice::as_ptr_range()` over a valid `[u16]`.
            unsafe { range.end.offset_from_unsigned(range.start) }
        });
        let Some(total) = joined_len(lens) else {
            return Err(End::Memory);
        };
        let words = str_words(total);
        let at = self.alloc(meter, words)?;
        self.set(at, header(STR, total));
        if words > 1 {
            self.set(at + words - 1, 0);
        }
        let to = self.pointer(at + 1).cast::<u16>();
        // SAFETY: `self.base` is pinned (bump never moves existing words), so `raw[0]` and `raw[1]`
        // remain valid and disjoint from the freshly bumped `[to, to + total)` destination.
        unsafe {
            copy_nonoverlapping(raw[0].start, to, lens[0]);
            copy_nonoverlapping(raw[1].start, to.add(lens[0]), lens[1]);
        }
        Ok(Value::reference(Tag::Str, at))
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn new_string(&mut self, meter: &mut Meter, units: &[u16]) -> Result<Value, End> {
        self.join(meter, [Part::Units(units), Part::Units(&[])])
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn slice_string(
        &mut self,
        meter: &mut Meter,
        text: Value,
        from: usize,
        count: usize,
    ) -> Result<Value, End> {
        let words = str_words(count);
        let at = self.alloc(meter, words)?;
        self.set(at, header(STR, count));
        if words > 1 {
            self.set(at + words - 1, 0);
        }
        let dst = self.pointer(at + 1).cast::<u16>();
        // SAFETY: `text` holds at least `from + count` `u16` units before `at`, and `[src, src + count)`
        // is disjoint from the newly bumped `[dst, dst + count)` slice.
        unsafe {
            let src = self.pointer(text.index() + 1).cast::<u16>().add(from);
            copy_nonoverlapping(src, dst, count);
        }
        Ok(Value::reference(Tag::Str, at))
    }
}

verus_kernel! {
impl Region {
    pub open spec fn addressable(&self) -> bool {
        self.wf() && self.words_spec() <= (u32::MAX as usize) + 1
    }

    pub open spec fn valid_array(&self, array: Value) -> bool {
        let at = array.index_spec();
        let head = self.word_at(at);
        let link = self.word_at((at + 1) as usize);
        let len = high_spec(head);
        let buf = low_spec(link);
        let room = high_spec(link);
        &&& self.addressable()
        &&& array.is_ref_spec()
        &&& array.tag_spec() == Tag::Arr
        &&& at + 2 <= self.heap_spec()
        &&& kind_spec(head) == ARR
        &&& len <= room
        &&& (room == 0 ==> len == 0 && link == 0u64)
        &&& (room > 0 ==> {
            &&& buf + 1 + room <= self.heap_spec()
            &&& at + 2 <= buf
            &&& kind_spec(self.word_at(buf)) == BUF
            &&& high_spec(self.word_at(buf)) >= room
        })
    }

    pub open spec fn array_items(&self, array: Value) -> Seq<u64> {
        let at = array.index_spec();
        let len = high_spec(self.word_at(at));
        let buf = low_spec(self.word_at((at + 1) as usize));
        Seq::new(len as nat, |i: int| self.word_at((buf + 1 + i) as usize))
    }

    pub open spec fn valid_chunk_at(&self, c: usize) -> bool {
        &&& c + 2 <= self.heap_spec()
        &&& {
            let head = self.word_at(c);
            let link = self.word_at((c + 1) as usize);
            let used = high_spec(head);
            let next = low_spec(link);
            let room = high_spec(link);
            &&& c + 2 + 2 * room <= self.heap_spec()
            &&& kind_spec(head) == OBJ
            &&& used <= room
            &&& (forall|e: usize| e < used
                ==> (#[trigger] self.word_at((c + 2 + 2 * e) as usize)) < super::value::FIRST_REF)
            &&& (next != 0 ==> c + 2 + 2 * room <= next && next + 2 <= self.heap_spec())
        }
    }

    pub open spec fn valid_chunk_chain(&self, start: usize) -> bool
        decreases self.heap_spec() - start,
    {
        if !self.valid_chunk_at(start) {
            false
        } else {
            let link = self.word_at((start + 1) as usize);
            let next = low_spec(link);
            next == 0 || self.valid_chunk_chain(next)
        }
    }

    pub open spec fn is_chunk_value_slot(start: usize, used: usize, slot: usize) -> bool {
        &&& slot >= start + 3
        &&& (slot - start - 3) % 2 == 0
        &&& (slot - start - 3) / 2 < used as int
    }

    pub open spec fn is_chain_value_slot(&self, start: usize, slot: usize) -> bool
        decreases self.heap_spec() - start,
    {
        if !self.valid_chunk_chain(start) {
            false
        } else {
            let head = self.word_at(start);
            let link = self.word_at((start + 1) as usize);
            let used = high_spec(head);
            let next = low_spec(link);
            Self::is_chunk_value_slot(start, used, slot)
                || (next != 0 && self.is_chain_value_slot(next, slot))
        }
    }

    pub open spec fn is_chain_tail(&self, start: usize, last: usize) -> bool
        decreases self.heap_spec() - start,
    {
        if !self.valid_chunk_chain(start) {
            false
        } else {
            let link = self.word_at((start + 1) as usize);
            let next = low_spec(link);
            if next == 0 {
                last == start
            } else {
                self.is_chain_tail(next, last)
            }
        }
    }

    pub open spec fn valid_object(&self, object: Value) -> bool {
        &&& self.addressable()
        &&& object.is_ref_spec()
        &&& object.tag_spec() == Tag::Obj
        &&& self.valid_chunk_chain(object.index_spec())
    }

    proof fn lemma_value_slot_in_bounds(&self, start: usize, slot: usize)
        requires
            self.valid_chunk_chain(start),
            self.is_chain_value_slot(start, slot),
        ensures
            start + 3 <= slot,
            slot < self.heap_spec(),
        decreases self.heap_spec() - start,
    {
        let head = self.word_at(start);
        let link = self.word_at((start + 1) as usize);
        let used = high_spec(head);
        let next = low_spec(link);
        if Self::is_chunk_value_slot(start, used, slot) {
            assert(slot < start + 2 + 2 * high_spec(link));
        } else {
            self.lemma_value_slot_in_bounds(next, slot);
        }
    }

    proof fn lemma_tail_valid(&self, start: usize, last: usize)
        requires
            self.valid_chunk_chain(start),
            self.is_chain_tail(start, last),
        ensures
            start <= last,
            self.valid_chunk_at(last),
            low_spec(self.word_at((last + 1) as usize)) == 0,
        decreases self.heap_spec() - start,
    {
        let link = self.word_at((start + 1) as usize);
        let next = low_spec(link);
        if next != 0 {
            self.lemma_tail_valid(next, last);
        }
    }

    proof fn lemma_chain_update_value(pre: &Self, post: &Self, start: usize, slot: usize)
        requires
            pre.valid_chunk_chain(start),
            pre.is_chain_value_slot(start, slot),
            post.heap_spec() == pre.heap_spec(),
            forall|i: usize| i < pre.heap_spec() && i != slot ==> post.word_at(i) == pre.word_at(i),
        ensures
            post.valid_chunk_chain(start),
        decreases pre.heap_spec() - start,
    {
        let head = pre.word_at(start);
        let link = pre.word_at((start + 1) as usize);
        let used = high_spec(head);
        let next = low_spec(link);
        let room = high_spec(link);
        if Self::is_chunk_value_slot(start, used, slot) {
            assert(slot != start && slot != start + 1);
            assert forall|e: usize| e < used
                implies (#[trigger] post.word_at((start + 2 + 2 * e) as usize)) < super::value::FIRST_REF by {
                assert((start + 2 + 2 * e) != slot);
                assert(post.word_at((start + 2 + 2 * e) as usize) == pre.word_at((start + 2 + 2 * e) as usize));
            };
            if next != 0 {
                Self::lemma_chain_unchanged(pre, post, next);
            }
        } else {
            pre.lemma_value_slot_in_bounds(next, slot);
            assert(slot >= next >= start + 2 + 2 * room);
            assert forall|e: usize| e < used
                implies (#[trigger] post.word_at((start + 2 + 2 * e) as usize)) < super::value::FIRST_REF by {
                assert(post.word_at((start + 2 + 2 * e) as usize) == pre.word_at((start + 2 + 2 * e) as usize));
            };
            Self::lemma_chain_update_value(pre, post, next, slot);
        }
    }

    proof fn lemma_chain_unchanged(pre: &Self, post: &Self, start: usize)
        requires
            pre.valid_chunk_chain(start),
            post.heap_spec() >= pre.heap_spec(),
            forall|i: usize| start <= i && i < pre.heap_spec() ==> post.word_at(i) == pre.word_at(i),
        ensures
            post.valid_chunk_chain(start),
        decreases pre.heap_spec() - start,
    {
        let head = pre.word_at(start);
        let link = pre.word_at((start + 1) as usize);
        let used = high_spec(head);
        let next = low_spec(link);
        assert forall|e: usize| e < used
            implies (#[trigger] post.word_at((start + 2 + 2 * e) as usize)) < super::value::FIRST_REF by {
            assert(post.word_at((start + 2 + 2 * e) as usize) == pre.word_at((start + 2 + 2 * e) as usize));
        };
        if next != 0 {
            Self::lemma_chain_unchanged(pre, post, next);
        }
    }

    proof fn lemma_chain_append_at_tail(pre: &Self, post: &Self, start: usize, last: usize)
        requires
            pre.valid_chunk_chain(start),
            pre.is_chain_tail(start, last),
            post.heap_spec() >= pre.heap_spec(),
            forall|i: usize| i < last ==> post.word_at(i) == pre.word_at(i),
            post.valid_chunk_chain(last),
        ensures
            post.valid_chunk_chain(start),
        decreases pre.heap_spec() - start,
    {
        let head = pre.word_at(start);
        let link = pre.word_at((start + 1) as usize);
        let used = high_spec(head);
        let next = low_spec(link);
        let room = high_spec(link);
        if next == 0 {
            assert(start == last);
        } else {
            pre.lemma_tail_valid(next, last);
            assert(start + 2 + 2 * room <= next <= last);
            assert forall|e: usize| e < used
                implies (#[trigger] post.word_at((start + 2 + 2 * e) as usize)) < super::value::FIRST_REF by {
                assert(post.word_at((start + 2 + 2 * e) as usize) == pre.word_at((start + 2 + 2 * e) as usize));
            };
            Self::lemma_chain_append_at_tail(pre, post, next, last);
        }
    }

    pub fn alloc(&mut self, meter: &mut Meter, words: usize) -> (res: Result<usize, End>)
        requires
            old(self).wf(),
            old(meter).wf(),
            words <= usize::MAX / 8,
        ensures
            final(self).wf(),
            final(meter).wf(),
            final(self).words_spec() == old(self).words_spec(),
            final(self).stack_spec() == old(self).stack_spec(),
            final(self).deepest_spec() == old(self).deepest_spec(),
            final(meter).cap_spec() == old(meter).cap_spec(),
            final(meter).alloc_spec() == old(meter).alloc_spec(),
            match res {
                Ok(at) => {
                    &&& at == old(self).heap_spec()
                    &&& final(self).heap_spec() == old(self).heap_spec() + words
                    &&& words * 8 <= old(meter).alloc_spec()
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
        meter.allocate(words * 8)?;
        self.bump(words)
    }

    #[cfg_attr(verus_keep_ghost, verifier::external_body)]
    pub fn words(&self, at: usize, words: usize) -> (s: &[u64])
        requires
            self.wf(),
            at + words <= self.heap_spec(),
        ensures
            s@.len() == words as int,
            forall|i: int| 0 <= i < words as int ==> s@[i] == self.word_at((at + i) as usize),
    {
        debug_assert!(at + words <= self.heap_words());
        // SAFETY: `at + words <= self.heap <= self.words` over 8-byte-aligned initialized region memory.
        unsafe { slice::from_raw_parts(self.pointer(at), words) }
    }

    #[cfg_attr(verus_keep_ghost, verifier::external_body)]
    pub fn words_mut(&mut self, at: usize, words: usize) -> (s: &mut [u64])
        requires
            old(self).wf(),
            at + words <= old(self).heap_spec(),
        ensures
            s@.len() == words as int,
            forall|i: int| 0 <= i < words as int ==> s@[i] == old(self).word_at((at + i) as usize),
            final(s)@.len() == words as int ==> {
                &&& final(self).wf()
                &&& final(self).words_spec() == old(self).words_spec()
                &&& final(self).heap_spec() == old(self).heap_spec()
                &&& final(self).stack_spec() == old(self).stack_spec()
                &&& final(self).deepest_spec() == old(self).deepest_spec()
                &&& forall|i: usize| i < at ==> final(self).word_at(i) == old(self).word_at(i)
                &&& forall|i: usize| at <= i && i < at + words
                    ==> final(self).word_at(i) == final(s)@[(i - at) as int]
                &&& forall|i: usize| at + words <= i && i < old(self).heap_spec()
                    ==> final(self).word_at(i) == old(self).word_at(i)
                &&& forall|st: usize| st < old(self).stack_spec()
                    ==> final(self).stack_word_at(st) == old(self).stack_word_at(st)
            },
    {
        debug_assert!(at + words <= self.heap_words());
        // SAFETY: `&mut self` grants exclusive access to `words` initialized `u64`s at `at`.
        unsafe { slice::from_raw_parts_mut(self.pointer(at), words) }
    }

    pub fn layout(&self, at: usize) -> (lay: Layout)
        requires
            self.wf(),
            at < self.heap_spec(),
            kind_spec(self.word_at(at)) != STR
                && kind_spec(self.word_at(at)) != ARR
                && kind_spec(self.word_at(at)) != BUF
                && kind_spec(self.word_at(at)) != MAP
                ==> at + 1 < self.heap_spec(),
        ensures
            ({
                let head = self.word_at(at);
                let len = high_spec(head);
                let k = kind_spec(head);
                if k == STR {
                    lay.words == str_words_spec(len) && lay.first == 0 && lay.step == 0 && lay.count == 0
                } else if k == ARR {
                    lay.words == 2 && lay.first == 0 && lay.step == 0 && lay.count == 0
                } else if k == MAP {
                    lay.words == MAP_WORDS && lay.first == 0 && lay.step == 0 && lay.count == 0
                } else if k == BUF {
                    lay.words == 1 + len && lay.first == 1 && lay.step == 1 && lay.count == len
                } else {
                    lay.words == object_words_spec(high_spec(self.word_at((at + 1) as usize)))
                        && lay.first == 2
                        && lay.step == 1
                        && lay.count == 2 * len
                }
            }),
    {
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
            MAP => Layout {
                words: MAP_WORDS,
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

    pub fn new_array(&mut self, meter: &mut Meter, len: usize) -> (res: Result<Value, End>)
        requires
            old(self).addressable(),
            old(meter).wf(),
            len <= u32::MAX as usize,
        ensures
            final(self).addressable(),
            final(meter).wf(),
            match res {
                Ok(v) => {
                    &&& final(self).valid_array(v)
                    &&& high_spec(final(self).word_at(v.index_spec())) == len
                    &&& (len == 0 ==> final(self).word_at((v.index_spec() + 1) as usize) == 0u64)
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
        let words = array_words(len);
        meter.allocate((words - 2) * 8)?;
        meter.charge(16)?;
        let at = self.bump(words)?;
        write_array(self.words_mut(at, words), at, len);
        Ok(Value::reference(Tag::Arr, at))
    }

    pub fn array_len(&self, array: Value) -> (len: usize)
        requires
            self.wf(),
            array.index_spec() < self.heap_spec(),
        ensures
            len == high_spec(self.word_at(array.index_spec())),
            len <= u32::MAX as usize,
    {
        high(self.get(array.index()))
    }

    fn buffer(&self, array: Value) -> (buf: usize)
        requires
            self.wf(),
            array.index_spec() + 1 < self.heap_spec(),
        ensures
            buf == low_spec(self.word_at((array.index_spec() + 1) as usize)),
            buf <= u32::MAX as usize,
    {
        low(self.get(array.index() + 1))
    }

    pub fn item(&self, array: Value, at: usize) -> (v: Value)
        requires
            self.valid_array(array),
            at < high_spec(self.word_at(array.index_spec())),
        ensures
            v.bits_spec() == self.array_items(array)[at as int],
    {
        Value::from_bits(self.get(self.buffer(array) + 1 + at))
    }

    pub fn set_item(&mut self, array: Value, at: usize, item: Value)
        requires
            old(self).valid_array(array),
            at < high_spec(old(self).word_at(array.index_spec())),
        ensures
            final(self).valid_array(array),
            final(self).heap_spec() == old(self).heap_spec(),
            final(self).array_items(array) =~= old(self).array_items(array).update(at as int, item.bits_spec()),
    {
        let buf = self.buffer(array);
        self.set(buf + 1 + at, item.bits());
    }

    pub fn pop_array(&mut self, array: Value) -> (v: Value)
        requires
            old(self).valid_array(array),
        ensures
            final(self).valid_array(array),
            final(self).heap_spec() == old(self).heap_spec(),
            old(self).array_items(array).len() == 0 ==> v == Value::UNDEFINED,
            old(self).array_items(array).len() > 0 ==> {
                let last = (old(self).array_items(array).len() - 1) as int;
                v.bits_spec() == old(self).array_items(array)[last]
                    && final(self).array_items(array) =~= old(self).array_items(array).subrange(0, last)
            },
    {
        let ghost pre = *self;
        let at = array.index();
        let len = self.array_len(array);
        if len == 0 {
            return Value::UNDEFINED;
        }
        let last = self.item(array, len - 1);
        let buf = self.buffer(array);
        self.set(buf + len, Value::UNDEFINED.bits());
        self.set(at, header(ARR, len - 1));
        proof {
            assert forall|i: int| 0 <= i < (len - 1) as int
                implies self.array_items(array)[i] == pre.array_items(array)[i] by {
                assert(self.word_at((buf + 1 + i) as usize) == pre.word_at((buf + 1 + i) as usize));
            };
        }
        last
    }

    pub fn push(
        &mut self,
        meter: &mut Meter,
        array: Value,
        item: Value,
        fuel: &mut i64,
    ) -> (res: Result<usize, End>)
        requires
            old(self).valid_array(array),
            old(meter).wf(),
        ensures
            final(meter).wf(),
            match res {
                Ok(new_len) => {
                    &&& final(self).valid_array(array)
                    &&& new_len == old(self).array_items(array).len() + 1
                    &&& final(self).array_items(array) =~= old(self).array_items(array).push(item.bits_spec())
                }
                Err(_) => {
                    &&& final(self).valid_array(array)
                    &&& final(self).array_items(array) =~= old(self).array_items(array)
                }
            },
    {
        let at = array.index();
        let len = self.array_len(array);
        let room = high(self.get(at + 1));
        if len == room {
            let largest_words = meter.largest() / 8;
            let most = if largest_words > 0 { largest_words - 1 } else { 0 };
            let doubled = room * 2;
            let target = if doubled > FIRST_BUF { doubled } else { FIRST_BUF };
            let grown = if target < most { target } else { most };
            if grown <= room {
                return Err(End::Memory);
            }
            let to = self.alloc(meter, 1 + grown)?;
            self.set(to, header(BUF, grown));
            let old_buf = self.buffer(array);
            let mut i: usize = 0;
            while i < len
                invariant
                    0 <= i <= len,
                    len == room,
                    len < grown,
                    grown <= u32::MAX as usize,
                    to <= u32::MAX as usize,
                    self.addressable(),
                    at == array.index_spec(),
                    array.is_ref_spec() && array.tag_spec() == Tag::Arr,
                    at + 2 <= to,
                    to + 1 + grown == self.heap_spec(),
                    kind_spec(self.word_at(at)) == ARR,
                    high_spec(self.word_at(at)) == len,
                    low_spec(self.word_at((at + 1) as usize)) == old_buf,
                    high_spec(self.word_at((at + 1) as usize)) == room,
                    room > 0 ==> old_buf + 1 + len <= to,
                    kind_spec(self.word_at(to)) == BUF,
                    high_spec(self.word_at(to)) == grown,
                    forall|k: int| 0 <= k < len as int
                        ==> self.word_at((old_buf + 1 + k) as usize) == old(self).array_items(array)[k],
                    forall|k: int| 0 <= k < i as int
                        ==> self.word_at((to + 1 + k) as usize) == old(self).array_items(array)[k],
                decreases len - i,
            {
                let w = self.get(old_buf + 1 + i);
                self.set(to + 1 + i, w);
                i += 1;
            }
            self.set(at + 1, pair(to, grown));
            let cost = len as i64 / 2;
            *fuel = if *fuel >= i64::MIN + cost { *fuel - cost } else { i64::MIN };
        }
        let ghost mid_buf = low_spec(self.word_at((at + 1) as usize));
        let ghost mid_room = high_spec(self.word_at((at + 1) as usize));
        proof {
            assert(len < mid_room);
            assert(mid_room <= u32::MAX as usize);
        }
        self.set(at, header(ARR, len + 1));
        self.set_item(array, len, item);
        Ok(len + 1)
    }

    pub fn new_object(&mut self, meter: &mut Meter, keys: &[u32]) -> (res: Result<Value, End>)
        requires
            old(self).addressable(),
            old(meter).wf(),
            keys@.len() <= u32::MAX as int,
        ensures
            final(self).addressable(),
            final(meter).wf(),
            match res {
                Ok(v) => {
                    &&& final(self).valid_object(v)
                    &&& high_spec(final(self).word_at(v.index_spec())) == keys@.len() as usize
                    &&& high_spec(final(self).word_at((v.index_spec() + 1) as usize)) == keys@.len() as usize
                    &&& low_spec(final(self).word_at((v.index_spec() + 1) as usize)) == 0usize
                }
                Err(_) => {
                    &&& final(self).heap_spec() == old(self).heap_spec()
                }
            },
    {
        let n = keys.len();
        let at = self.alloc(meter, object_words(n))?;
        write_object(self.words_mut(at, 2), n);
        let mut entry: usize = 0;
        while entry < n
            invariant
                0 <= entry <= n,
                n == keys@.len(),
                self.addressable(),
                at + 2 + 2 * n == self.heap_spec(),
                kind_spec(self.word_at(at)) == OBJ,
                high_spec(self.word_at(at)) == n,
                low_spec(self.word_at((at + 1) as usize)) == 0usize,
                high_spec(self.word_at((at + 1) as usize)) == n,
                forall|e: usize| e < entry
                    ==> (#[trigger] self.word_at((at + 2 + 2 * e) as usize)) < super::value::FIRST_REF,
            decreases n - entry,
        {
            let key = keys[entry];
            proof {
                lemma_u32_word_is_never_ref(key);
            }
            self.set(at + 2 + 2 * entry, u64::from(key));
            entry += 1;
        }
        Ok(Value::reference(Tag::Obj, at))
    }

    pub fn set_field(&mut self, object: Value, entry: usize, value: Value)
        requires
            old(self).valid_object(object),
            entry < high_spec(old(self).word_at(object.index_spec())),
        ensures
            final(self).valid_object(object),
            final(self).word_at((object.index_spec() + 3 + 2 * entry) as usize) == value.bits_spec(),
    {
        let at = object.index();
        let slot = at + 3 + 2 * entry;
        let ghost pre = *self;
        self.set(slot, value.bits());
        proof {
            assert(pre.is_chain_value_slot(at, slot));
            Self::lemma_chain_update_value(&pre, self, at, slot);
        }
    }

    pub fn chunk(&self, at: usize) -> (pair_out: (usize, usize))
        requires
            self.wf(),
            at + 1 < self.heap_spec(),
        ensures
            pair_out.0 == high_spec(self.word_at(at)),
            pair_out.1 == low_spec(self.word_at((at + 1) as usize)),
            pair_out.0 <= u32::MAX as usize,
            pair_out.1 <= u32::MAX as usize,
    {
        (high(self.get(at)), low(self.get(at + 1)))
    }

    pub fn entry(&self, chunk: usize, entry: usize) -> (kv: (u64, Value))
        requires
            self.wf(),
            chunk + 3 + 2 * entry < self.heap_spec(),
        ensures
            kv.0 == self.word_at((chunk + 2 + 2 * entry) as usize),
            kv.1.bits_spec() == self.word_at((chunk + 3 + 2 * entry) as usize),
    {
        (
            self.get(chunk + 2 + 2 * entry),
            Value::from_bits(self.get(chunk + 3 + 2 * entry)),
        )
    }

    fn find(&self, object: Value, key: u32, fuel: &mut i64) -> (res: Result<usize, usize>)
        requires
            self.valid_object(object),
        ensures
            match res {
                Ok(slot) => self.is_chain_value_slot(object.index_spec(), slot)
                    && slot < self.heap_spec(),
                Err(last) => self.is_chain_tail(object.index_spec(), last)
                    && self.valid_chunk_at(last)
                    && low_spec(self.word_at((last + 1) as usize)) == 0usize,
            },
    {
        let root = object.index();
        let mut at = root;
        loop
            invariant
                self.addressable(),
                root == object.index_spec(),
                self.valid_chunk_chain(root),
                self.valid_chunk_chain(at),
                forall|s: usize| (#[trigger] self.is_chain_value_slot(at, s))
                    ==> self.is_chain_value_slot(root, s),
                forall|last: usize| (#[trigger] self.is_chain_tail(at, last))
                    ==> self.is_chain_tail(root, last),
            decreases self.heap_spec() - at,
        {
            let (used, next) = self.chunk(at);
            let rem = if (used & 7) != 0 { 1 } else { 0 };
            let cost = ((used / 8) + rem) as i64;
            *fuel = if *fuel >= i64::MIN + cost { *fuel - cost } else { i64::MIN };
            let mut idx: usize = 0;
            while idx < used
                invariant
                    0 <= idx <= used,
                    root == object.index_spec(),
                    self.addressable(),
                    self.valid_chunk_chain(root),
                    self.valid_chunk_chain(at),
                    used == high_spec(self.word_at(at)),
                    forall|s: usize| (#[trigger] self.is_chain_value_slot(at, s))
                        ==> self.is_chain_value_slot(root, s),
                decreases used - idx,
            {
                if self.entry(at, idx).0 == u64::from(key) {
                    let slot = at + 3 + 2 * idx;
                    proof {
                        assert(Self::is_chunk_value_slot(at, used, slot));
                        assert(self.is_chain_value_slot(at, slot));
                        assert(self.is_chain_value_slot(root, slot));
                        self.lemma_value_slot_in_bounds(root, slot);
                    }
                    return Ok(slot);
                }
                idx += 1;
            }
            if next == 0 {
                proof {
                    assert(self.is_chain_tail(at, at));
                    assert(self.is_chain_tail(root, at));
                }
                return Err(at);
            }
            let ghost prev_at = at;
            at = next;
            proof {
                assert forall|s: usize| (#[trigger] self.is_chain_value_slot(at, s))
                    implies self.is_chain_value_slot(root, s) by {
                    assert(self.is_chain_value_slot(prev_at, s));
                };
                assert forall|last: usize| (#[trigger] self.is_chain_tail(at, last))
                    implies self.is_chain_tail(root, last) by {
                    assert(self.is_chain_tail(prev_at, last));
                };
            }
        }
    }

    pub fn field(&self, object: Value, key: u32, fuel: &mut i64) -> (v: Value)
        requires
            self.valid_object(object),
    {
        match self.find(object, key, fuel) {
            Ok(slot) => Value::from_bits(self.get(slot)),
            Err(_) => Value::UNDEFINED,
        }
    }

    pub fn put(
        &mut self,
        meter: &mut Meter,
        object: Value,
        key: u32,
        value: Value,
        fuel: &mut i64,
    ) -> (res: Result<(), End>)
        requires
            old(self).valid_object(object),
            old(meter).wf(),
        ensures
            final(self).valid_object(object),
            final(meter).wf(),
    {
        let found = self.find(object, key, fuel);
        if let Ok(slot) = found {
            let ghost pre = *self;
            self.set(slot, value.bits());
            proof {
                Self::lemma_chain_update_value(&pre, self, object.index_spec(), slot);
            }
            return Ok(());
        }
        let Err(last) = found else {
            return Ok(());
        };
        let ghost orig_last = last;
        let ghost pre = *self;
        proof {
            pre.lemma_tail_valid(object.index_spec(), orig_last);
        }
        let used = high(self.get(last));
        let room = high(self.get(last + 1));
        let entry = used;
        proof {
            lemma_u32_word_is_never_ref(key);
        }
        if used == room {
            let alloc_res = self.alloc(meter, object_words(CHUNK));
            proof {
                if alloc_res.is_err() {
                    Self::lemma_chain_unchanged(&pre, self, object.index_spec());
                }
            }
            let to = alloc_res?;
            self.set(to + 1, pair(0, CHUNK));
            self.set(last + 1, pair(to, room));
            self.set(to, header(OBJ, 1));
            self.set(to + 2, u64::from(key));
            self.set(to + 3, value.bits());
            proof {
                assert(self.valid_chunk_at(to));
                assert(self.valid_chunk_chain(to));
                assert forall|e: usize| e < used
                    implies (#[trigger] self.word_at((orig_last + 2 + 2 * e) as usize)) < super::value::FIRST_REF by {
                    assert(self.word_at((orig_last + 2 + 2 * e) as usize) == pre.word_at((orig_last + 2 + 2 * e) as usize));
                };
                assert(self.valid_chunk_at(orig_last));
                assert(self.valid_chunk_chain(orig_last));
                Self::lemma_chain_append_at_tail(&pre, self, object.index_spec(), orig_last);
            }
            return Ok(());
        }
        self.set(last, header(OBJ, entry + 1));
        self.set(last + 2 + 2 * entry, u64::from(key));
        self.set(last + 3 + 2 * entry, value.bits());
        proof {
            assert forall|e: usize| e < entry + 1
                implies (#[trigger] self.word_at((orig_last + 2 + 2 * e) as usize)) < super::value::FIRST_REF by {
                if e < entry {
                    assert(self.word_at((orig_last + 2 + 2 * e) as usize) == pre.word_at((orig_last + 2 + 2 * e) as usize));
                }
            };
            assert(self.valid_chunk_at(orig_last));
            assert(self.valid_chunk_chain(orig_last));
            Self::lemma_chain_append_at_tail(&pre, self, object.index_spec(), orig_last);
        }
        Ok(())
    }
}
}
