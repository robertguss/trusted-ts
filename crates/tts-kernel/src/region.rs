use std::collections::VecDeque;
use std::mem::ManuallyDrop;
use std::ptr;
use std::sync::{LazyLock, Mutex, Once, OnceLock};

#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::raw_ptr::{PointsTo, ptr_mut_read, ptr_mut_write, ptr_ref};

use super::End;
use super::arena::{Buddy, PAGE};
use crate::verus_kernel;

#[cfg(verus_keep_ghost)]
vstd::prelude::verus! {
broadcast use vstd::raw_ptr::group_raw_ptr_axioms;
}

verus_kernel! {
pub const MAX_OS_PAGE: usize = 65_536;
pub const MAX_BYTES: usize = 1 << 35;
pub const SPARE: usize = 8 << 20;
pub const RESERVE: usize = 1 << 40;
pub const PIECE: usize = 256 * 1024;
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
pub fn page_bytes() -> usize {
    static PAGE_BYTES: OnceLock<usize> = OnceLock::new();
    *PAGE_BYTES.get_or_init(|| {
        // SAFETY: _SC_PAGESIZE queries a process-wide constant and requires no pointer arguments.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(page)
            .unwrap_or(PAGE)
            .clamp(PAGE, MAX_OS_PAGE)
            .next_power_of_two()
    })
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
#[derive(Default)]
struct Arena {
    base: usize,
    bytes: usize,
    blocks: Buddy,
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
static ARENA: LazyLock<Mutex<Arena>> = LazyLock::new(|| {
    let reserved = map_aligned(RESERVE, MAX_OS_PAGE).map(|base| Arena {
        base,
        bytes: RESERVE,
        blocks: Buddy::new(RESERVE),
    });
    Mutex::new(reserved.unwrap_or_default())
});
#[cfg_attr(verus_keep_ghost, verifier::external)]
static USED_UP: Once = Once::new();

#[cfg_attr(verus_keep_ghost, verifier::external)]
fn map(bytes: usize) -> Option<usize> {
    #[cfg(target_os = "linux")]
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::MAP_PRIVATE | libc::MAP_ANON;
    // SAFETY: Anonymous private mapping (`fd = -1`, `addr = null`) touches no existing Rust
    // memory; `MAP_FAILED` is checked before exposing the returned address.
    let base = unsafe {
        libc::mmap(
            ptr::null_mut(),
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            flags,
            -1,
            0,
        )
    };
    (base != libc::MAP_FAILED).then_some(base as usize)
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
fn map_aligned(bytes: usize, alignment: usize) -> Option<usize> {
    let start = map(bytes + alignment)?;
    let base = start.next_multiple_of(alignment);
    unmap(start, base - start);
    unmap(base + bytes, start + alignment - base);
    Some(base)
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
fn unmap(address: usize, bytes: usize) {
    if bytes > 0 {
        // SAFETY: The caller owns this page-aligned mapping or trim slice and releases it once.
        unsafe { libc::munmap(address as *mut libc::c_void, bytes) };
    }
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
fn lock_arena() -> std::sync::MutexGuard<'static, Arena> {
    ARENA
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
pub fn reserved() -> bool {
    lock_arena().bytes > 0
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
fn take(bytes: usize, page: usize) -> Option<usize> {
    let mut a = lock_arena();
    a.blocks.take(bytes).map(|at| a.base + at).or_else(|| {
        USED_UP.call_once(|| eprintln!("tts: the reserved address range is used up, so further regions are mapped one by one, which can stall every process"));
        map_aligned(bytes, page)
    })
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
fn give(address: usize, bytes: usize) {
    let mut a = lock_arena();
    if (a.base..a.base + a.bytes).contains(&address) {
        let at = address - a.base;
        a.blocks.give(at, bytes);
    } else {
        unmap(address, bytes);
    }
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
fn clear(address: usize, bytes: usize, page: usize) {
    if bytes == 0 {
        return;
    }
    assert!(
        page >= page_bytes()
            && page.is_power_of_two()
            && address.is_multiple_of(page)
            && bytes.is_multiple_of(page)
    );
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `address` and `bytes` designate a page-aligned subrange of an owned `Region`
        // being retired; on Linux `MADV_DONTNEED` preserves the virtual mapping as zero-fill RW.
        let failed =
            unsafe { libc::madvise(address as *mut libc::c_void, bytes, libc::MADV_DONTNEED) };
        assert_eq!(failed, 0);
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: `address` and `bytes` designate a host-page-aligned subrange of an owned
        // `Region` being retired; `MAP_FIXED` atomically replaces those pages in-place with
        // fresh zero-fill anonymous RW pages without unmapping the surrounding reservation.
        let mapped = unsafe {
            libc::mmap(
                address as *mut libc::c_void,
                bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        assert_eq!(mapped, address as *mut libc::c_void);
    }
}

#[cfg(not(verus_keep_ghost))]
pub struct Region {
    base: *mut u64,
    words: usize,
    heap: usize,
    stack: usize,
    deepest: usize,
    page: usize,
}

#[cfg(verus_keep_ghost)]
vstd::prelude::verus! {
pub struct Region {
    pub base: *mut u64,
    pub words: usize,
    pub heap: usize,
    pub stack: usize,
    pub deepest: usize,
    pub page: usize,
    pub heap_perms: Tracked<Map<usize, PointsTo<u64>>>,
    pub spare_perms: Tracked<Map<usize, PointsTo<u64>>>,
    pub stack_perms: Tracked<Map<usize, PointsTo<u64>>>,
}

pub open spec fn valid_word_perm(base: *mut u64, idx: usize, pt: PointsTo<u64>) -> bool {
    &&& pt.ptr()@.addr == base@.addr + 8 * idx
    &&& pt.ptr()@.provenance == base@.provenance
    &&& pt.is_init()
}
}

impl Region {
    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn map(cap: usize, spare: usize) -> Option<Region> {
        Self::map_with_page(cap, spare, page_bytes())
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    #[doc(hidden)]
    pub fn map_with_page(cap: usize, spare: usize, page: usize) -> Option<Region> {
        if !page.is_power_of_two() || !(page_bytes()..=MAX_OS_PAGE).contains(&page) {
            return None;
        }
        let bytes = cap.clamp(1, MAX_BYTES).saturating_add(spare).min(MAX_BYTES);
        Self::sized(bytes.next_multiple_of(page), page)
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn twin(&self) -> Option<Region> {
        Self::sized(self.words * 8, self.page)
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    fn sized(bytes: usize, page: usize) -> Option<Region> {
        take(bytes, page).map(|base| Region {
            base: base as *mut u64,
            words: bytes / 8,
            heap: 0,
            stack: 0,
            deepest: 0,
            page,
            #[cfg(verus_keep_ghost)]
            heap_perms: Tracked::assume_new(),
            #[cfg(verus_keep_ghost)]
            spare_perms: Tracked::assume_new(),
            #[cfg(verus_keep_ghost)]
            stack_perms: Tracked::assume_new(),
        })
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn wipe(&mut self) -> bool {
        let (base, bytes) = (self.base as usize, self.words * 8);
        let (low, high) = (self.heap * 8, self.deepest * 8);
        if low + high > PIECE.min(bytes) {
            return false;
        }
        // SAFETY: `low + high <= bytes`, so both ranges lie inside this owned mapping and do not
        // overlap, and `&mut self` holds exclusive access to it.
        unsafe {
            ptr::write_bytes(base as *mut u8, 0, low);
            ptr::write_bytes((base + bytes - high) as *mut u8, 0, high);
        }
        (self.heap, self.stack) = (0, 0);
        true
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn cool(&mut self) {
        if self.stack != 0 || self.deepest == 0 {
            return;
        }
        let (base, bytes) = (self.base as usize, self.words * 8);
        let [_, (discard, high)] = self.dirty_parts();
        clear(discard, high, self.page);
        let tail_start = (self.heap * 8).max(bytes - self.deepest * 8);
        let tail_end = bytes - high;
        if tail_start < tail_end {
            // SAFETY: The tail lies between the heap and discarded stack pages in this owned mapping.
            unsafe { ptr::write_bytes((base + tail_start) as *mut u8, 0, tail_end - tail_start) };
        }
        self.deepest = 0;
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    fn dirty_parts(&self) -> [(usize, usize); 2] {
        let (base, bytes) = (self.base as usize, self.words * 8);
        let low = (self.heap * 8).next_multiple_of(self.page).min(bytes);
        let high = (self.deepest * 8)
            .next_multiple_of(self.page)
            .min(bytes - low);
        [(base, low), (base + bytes - high, high)]
    }

    #[cfg(not(verus_keep_ghost))]
    pub fn get(&self, at: usize) -> u64 {
        debug_assert!(at < self.heap);
        // SAFETY: Callers uphold `at < self.heap <= self.words` on an 8-byte-aligned mapped region.
        unsafe { *self.base.add(at) }
    }

    #[cfg(not(verus_keep_ghost))]
    pub fn set(&mut self, at: usize, word: u64) {
        debug_assert!(at < self.heap);
        // SAFETY: `&mut self` holds exclusive access and `at < self.heap <= self.words`.
        unsafe { *self.base.add(at) = word }
    }

    #[cfg(not(verus_keep_ghost))]
    pub fn slot(&self, at: usize) -> u64 {
        debug_assert!(at < self.stack);
        // SAFETY: `at < self.stack` and `self.heap + self.stack <= self.words`, so `words - 1 - at` is in bounds.
        unsafe { *self.base.add(self.words - 1 - at) }
    }

    #[cfg(not(verus_keep_ghost))]
    pub fn set_slot(&mut self, at: usize, word: u64) {
        debug_assert!(at < self.stack);
        // SAFETY: `&mut self` holds exclusive access and `words - 1 - at < self.words` is in bounds.
        unsafe { *self.base.add(self.words - 1 - at) = word }
    }
}

#[cfg(verus_keep_ghost)]
vstd::prelude::verus! {
impl Region {
    #[verifier::external_body]
    fn word_ptr(&self, idx: usize) -> (p: *mut u64)
        requires
            self.base@.addr + 8 * idx <= usize::MAX,
        ensures
            p@.addr == (self.base@.addr + 8 * idx) as usize,
            p@.provenance == self.base@.provenance,
    {
        // SAFETY: Verus precondition bounds `idx` within the mapped `Region` allocation.
        unsafe { self.base.add(idx) }
    }

    pub proof fn lemma_heap_and_stack_never_alias(tracked &mut self, h: usize, s: usize)
        requires
            old(self).wf(),
            h < old(self).heap_spec(),
            s < old(self).stack_spec(),
        ensures
            *final(self) == *old(self),
            h < old(self).words_spec() - 1 - s,
            old(self).heap_perms@[h].ptr() != old(self).stack_perms@[(old(self).words_spec() - 1 - s) as usize].ptr(),
    {
        let s_idx = (self.words - 1 - s) as usize;
        assert(self.heap_perms@.dom().contains(h));
        assert(self.stack_perms@.dom().contains(s_idx));
        let tracked mut hp = self.heap_perms.borrow_mut().tracked_remove(h);
        let tracked mut sp = self.stack_perms.borrow_mut().tracked_remove(s_idx);
        hp.is_disjoint(&mut sp);
        let ghost hp_ptr = hp.ptr();
        let ghost sp_ptr = sp.ptr();
        assert(hp_ptr != sp_ptr);
        self.heap_perms.borrow_mut().tracked_insert(h, hp);
        self.stack_perms.borrow_mut().tracked_insert(s_idx, sp);
        assert(self.heap_perms@ =~= old(self).heap_perms@);
        assert(self.stack_perms@ =~= old(self).stack_perms@);
    }

    pub fn get(&self, at: usize) -> (w: u64)
        requires
            self.wf(),
            at < self.heap_spec(),
        ensures
            w == self.word_at(at),
    {
        let p = self.word_ptr(at);
        proof {
            assert(self.heap_perms@.dom().contains(at));
            assert(valid_word_perm(self.base, at, self.heap_perms@[at]));
            assert(p@ == self.heap_perms@[at].ptr()@);
        }
        *ptr_ref(p as *const u64, Tracked(self.heap_perms.borrow().tracked_borrow(at)))
    }

    pub fn set(&mut self, at: usize, word: u64)
        requires
            old(self).wf(),
            at < old(self).heap_spec(),
        ensures
            final(self).wf(),
            final(self).words_spec() == old(self).words_spec(),
            final(self).heap_spec() == old(self).heap_spec(),
            final(self).stack_spec() == old(self).stack_spec(),
            final(self).deepest_spec() == old(self).deepest_spec(),
            final(self).word_at(at) == word,
            forall|i: usize| i < old(self).heap_spec() && i != at
                ==> final(self).word_at(i) == old(self).word_at(i),
            forall|s: usize| s < old(self).stack_spec()
                ==> final(self).stack_word_at(s) == old(self).stack_word_at(s),
    {
        let p = self.word_ptr(at);
        let tracked mut perm = self.heap_perms.borrow_mut().tracked_remove(at);
        proof {
            assert(old(self).heap_perms@.dom().contains(at));
            assert(valid_word_perm(self.base, at, perm));
            assert(p@ == perm.ptr()@);
        }
        let _ = ptr_mut_read(p, Tracked(&mut perm));
        ptr_mut_write(p, Tracked(&mut perm), word);
        proof {
            self.heap_perms.borrow_mut().tracked_insert(at, perm);
        }
    }

    pub fn slot(&self, at: usize) -> (w: u64)
        requires
            self.wf(),
            at < self.stack_spec(),
        ensures
            w == self.stack_word_at(at),
    {
        let idx = self.words - 1 - at;
        let p = self.word_ptr(idx);
        proof {
            assert(self.stack_perms@.dom().contains(idx));
            assert(valid_word_perm(self.base, idx, self.stack_perms@[idx]));
            assert(p@ == self.stack_perms@[idx].ptr()@);
        }
        *ptr_ref(p as *const u64, Tracked(self.stack_perms.borrow().tracked_borrow(idx)))
    }

    pub fn set_slot(&mut self, at: usize, word: u64)
        requires
            old(self).wf(),
            at < old(self).stack_spec(),
        ensures
            final(self).wf(),
            final(self).words_spec() == old(self).words_spec(),
            final(self).heap_spec() == old(self).heap_spec(),
            final(self).stack_spec() == old(self).stack_spec(),
            final(self).deepest_spec() == old(self).deepest_spec(),
            final(self).stack_word_at(at) == word,
            forall|s: usize| s < old(self).stack_spec() && s != at
                ==> final(self).stack_word_at(s) == old(self).stack_word_at(s),
            forall|i: usize| i < old(self).heap_spec()
                ==> final(self).word_at(i) == old(self).word_at(i),
    {
        let idx = self.words - 1 - at;
        let p = self.word_ptr(idx);
        let tracked mut perm = self.stack_perms.borrow_mut().tracked_remove(idx);
        proof {
            assert(old(self).stack_perms@.dom().contains(idx));
            assert(valid_word_perm(self.base, idx, perm));
            assert(p@ == perm.ptr()@);
        }
        let _ = ptr_mut_read(p, Tracked(&mut perm));
        ptr_mut_write(p, Tracked(&mut perm), word);
        proof {
            self.stack_perms.borrow_mut().tracked_insert(idx, perm);
        }
    }
}
}

verus_kernel! {
impl Region {
    pub closed spec fn words_spec(&self) -> usize {
        self.words
    }

    pub closed spec fn heap_spec(&self) -> usize {
        self.heap
    }

    pub closed spec fn stack_spec(&self) -> usize {
        self.stack
    }

    pub closed spec fn deepest_spec(&self) -> usize {
        self.deepest
    }

    pub closed spec fn word_at(&self, idx: usize) -> u64 {
        self.heap_perms@[idx].value()
    }

    pub closed spec fn spare_word_at(&self, idx: usize) -> u64 {
        self.spare_perms@[idx].value()
    }

    pub closed spec fn stack_word_at(&self, slot: usize) -> u64 {
        self.stack_perms@[(self.words - 1 - slot) as usize].value()
    }

    pub open spec fn wf(&self) -> bool {
        &&& self.words_spec() <= MAX_BYTES / 8
        &&& self.heap_spec() + self.stack_spec() <= self.words_spec()
        &&& self.stack_spec() <= self.deepest_spec()
        &&& self.deepest_spec() <= self.words_spec()
        &&& self.base@.addr + 8 * self.words_spec() <= usize::MAX
        &&& forall|i: usize| (#[trigger] self.heap_perms@.dom().contains(i)) <==> i < self.heap
        &&& forall|i: usize| (#[trigger] self.spare_perms@.dom().contains(i))
            <==> (self.heap <= i && i < self.words - self.stack)
        &&& forall|i: usize| (#[trigger] self.stack_perms@.dom().contains(i))
            <==> (self.words - self.stack <= i && i < self.words)
        &&& forall|i: usize| i < self.heap
            ==> valid_word_perm(self.base, i, #[trigger] self.heap_perms@[i])
        &&& forall|i: usize| self.heap <= i && i < self.words - self.stack
            ==> valid_word_perm(self.base, i, #[trigger] self.spare_perms@[i])
        &&& forall|i: usize| self.words - self.stack <= i && i < self.words
            ==> valid_word_perm(self.base, i, #[trigger] self.stack_perms@[i])
    }

    pub fn heap_words(&self) -> (w: usize)
        ensures w == self.heap_spec(),
    {
        self.heap
    }

    pub fn heap_bytes(&self) -> (b: usize)
        requires
            self.wf(),
        ensures
            b == self.heap_spec() * 8,
    {
        self.heap * 8
    }

    pub fn bump(&mut self, words: usize) -> (res: Result<usize, End>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).words_spec() == old(self).words_spec(),
            final(self).stack_spec() == old(self).stack_spec(),
            final(self).deepest_spec() == old(self).deepest_spec(),
            forall|s: usize| s < old(self).stack_spec()
                ==> final(self).stack_word_at(s) == old(self).stack_word_at(s),
            match res {
                Ok(at) => {
                    &&& at == old(self).heap_spec()
                    &&& old(self).heap_spec() + words + old(self).stack_spec() <= old(self).words_spec()
                    &&& final(self).heap_spec() == old(self).heap_spec() + words
                    &&& forall|i: usize| i < old(self).heap_spec()
                        ==> final(self).word_at(i) == old(self).word_at(i)
                    &&& forall|i: usize| old(self).heap_spec() <= i && i < final(self).heap_spec()
                        ==> final(self).word_at(i) == old(self).spare_word_at(i)
                }
                Err(e) => {
                    &&& e == End::Memory
                    &&& old(self).heap_spec() + words + old(self).stack_spec() > old(self).words_spec()
                    &&& final(self).heap_spec() == old(self).heap_spec()
                    &&& forall|i: usize| i < old(self).heap_spec()
                        ==> final(self).word_at(i) == old(self).word_at(i)
                }
            },
    {
        if words > self.words - self.stack - self.heap {
            return Err(End::Memory);
        }
        let at = self.heap;
        proof {
            let keys = self.spare_perms@.dom().filter(|i: usize| at <= i && i < at + words);
            let tracked taken = self.spare_perms.borrow_mut().tracked_remove_keys(keys);
            self.heap_perms.borrow_mut().tracked_union_prefer_right(taken);
        }
        self.heap += words;
        Ok(at)
    }

    #[cfg_attr(verus_keep_ghost, verifier::external_body)]
    pub fn pointer(&self, at: usize) -> (p: *mut u64)
        requires
            self.wf(),
            at <= self.heap_spec(),
        ensures
            p@.addr == (self.base@.addr + 8 * at) as usize,
            p@.provenance == self.base@.provenance,
    {
        debug_assert!(at <= self.heap);
        // SAFETY: `at <= self.heap <= self.words`, so `self.base.add(at)` is within or one-past the allocation.
        unsafe { self.base.add(at) }
    }

    pub fn reserve_stack(&mut self, slots: usize) -> (res: Result<(), End>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).words_spec() == old(self).words_spec(),
            final(self).heap_spec() == old(self).heap_spec(),
            forall|i: usize| i < old(self).heap_spec()
                ==> final(self).word_at(i) == old(self).word_at(i),
            match res {
                Ok(()) => {
                    &&& old(self).heap_spec() + slots <= old(self).words_spec()
                    &&& final(self).stack_spec() == slots
                    &&& final(self).deepest_spec() == if slots > old(self).deepest_spec() {
                        slots
                    } else {
                        old(self).deepest_spec()
                    }
                    &&& forall|s: usize| s < slots && s < old(self).stack_spec()
                        ==> final(self).stack_word_at(s) == old(self).stack_word_at(s)
                }
                Err(e) => {
                    &&& e == End::Memory
                    &&& old(self).heap_spec() + slots > old(self).words_spec()
                    &&& final(self).stack_spec() == old(self).stack_spec()
                    &&& final(self).deepest_spec() == old(self).deepest_spec()
                    &&& forall|s: usize| s < old(self).stack_spec()
                        ==> final(self).stack_word_at(s) == old(self).stack_word_at(s)
                }
            },
    {
        if slots > self.words - self.heap {
            return Err(End::Memory);
        }
        proof {
            if slots > self.stack {
                let keys = self.spare_perms@.dom().filter(|i: usize| self.words - slots <= i && i < self.words - self.stack);
                let tracked taken = self.spare_perms.borrow_mut().tracked_remove_keys(keys);
                self.stack_perms.borrow_mut().tracked_union_prefer_right(taken);
            } else if slots < self.stack {
                let keys = self.stack_perms@.dom().filter(|i: usize| self.words - self.stack <= i && i < self.words - slots);
                let tracked released = self.stack_perms.borrow_mut().tracked_remove_keys(keys);
                self.spare_perms.borrow_mut().tracked_union_prefer_right(released);
            }
        }
        self.stack = slots;
        if slots > self.deepest {
            self.deepest = slots;
        }
        Ok(())
    }

    pub fn release_stack(&mut self, slots: usize)
        requires
            old(self).wf(),
            slots <= old(self).stack_spec(),
        ensures
            final(self).wf(),
            final(self).words_spec() == old(self).words_spec(),
            final(self).heap_spec() == old(self).heap_spec(),
            final(self).stack_spec() == slots,
            final(self).deepest_spec() == old(self).deepest_spec(),
            forall|i: usize| i < old(self).heap_spec()
                ==> final(self).word_at(i) == old(self).word_at(i),
            forall|s: usize| s < slots
                ==> final(self).stack_word_at(s) == old(self).stack_word_at(s),
            forall|s: usize| slots <= s && s < old(self).stack_spec()
                ==> final(self).spare_word_at((old(self).words_spec() - 1 - s) as usize) == old(self).stack_word_at(s),
    {
        #[cfg(not(verus_keep_ghost))]
        debug_assert!(slots <= self.stack);
        proof {
            let keys = self.stack_perms@.dom().filter(|i: usize| self.words - self.stack <= i && i < self.words - slots);
            let tracked released = self.stack_perms.borrow_mut().tracked_remove_keys(keys);
            self.spare_perms.borrow_mut().tracked_union_prefer_right(released);
        }
        self.stack = slots;
    }
}
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl Drop for Region {
    fn drop(&mut self) {
        let (base, bytes) = (self.base as usize, self.words * 8);
        for (address, len) in self.dirty_parts() {
            clear(address, len, self.page);
        }
        give(base, bytes);
    }
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
pub struct Release {
    block: (usize, usize),
    parts: [(usize, usize); 2],
    page: usize,
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl Release {
    pub fn of(region: Region) -> Option<Release> {
        let parts = region.dirty_parts();
        if parts[0].1 + parts[1].1 <= PIECE {
            return None;
        }
        let region = ManuallyDrop::new(region);
        Some(Release {
            block: (region.base as usize, region.words * 8),
            parts,
            page: region.page,
        })
    }

    pub fn bytes(&self) -> usize {
        self.parts[0].1 + self.parts[1].1
    }

    pub fn step(&mut self, budget: usize) -> usize {
        let budget = if budget == 0 {
            0
        } else {
            budget.max(self.page) & !(self.page - 1)
        };
        let mut cleared = 0;
        for (at, bytes) in &mut self.parts {
            let now = (*bytes).min(budget - cleared);
            if now > 0 {
                clear(*at, now, self.page);
            }
            (*at, *bytes) = (*at + now, *bytes - now);
            cleared += now;
        }
        cleared
    }
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl Drop for Release {
    fn drop(&mut self) {
        self.step(usize::MAX);
        give(self.block.0, self.block.1);
    }
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
#[derive(Default)]
pub struct Releases {
    queue: VecDeque<Release>,
    bytes: usize,
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl Releases {
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    pub fn push(&mut self, region: Region) {
        if let Some(release) = Release::of(region) {
            self.push_release(release);
        }
    }
    pub fn push_release(&mut self, release: Release) {
        self.bytes += release.bytes();
        self.queue.push_back(release);
    }
    pub fn step(&mut self) {
        let mut budget = PIECE;
        while let Some(front) = self.queue.front_mut() {
            budget = budget.saturating_sub(front.step(budget));
            if front.bytes() > 0 {
                break;
            }
            self.queue.pop_front();
        }
        self.bytes -= PIECE - budget;
    }
}

#[cfg(kani)]
impl Region {
    pub(crate) fn kani_from_slice(backing: &mut [u64]) -> ManuallyDrop<Region> {
        ManuallyDrop::new(Region {
            base: backing.as_mut_ptr(),
            words: backing.len(),
            heap: 0,
            stack: 0,
            deepest: 0,
            page: PAGE,
        })
    }
}

#[cfg(kani)]
mod proofs {
    use std::mem::ManuallyDrop;

    use super::{MAX_BYTES, PAGE, Region};

    #[kani::proof]
    fn heap_and_stack_never_alias() {
        let (mut backing, words): ([u64; 16], usize) = ([0; 16], kani::any());
        kani::assume((1..=MAX_BYTES / 8).contains(&words));
        let mut r = ManuallyDrop::new(Region {
            base: backing.as_mut_ptr(),
            words,
            heap: 0,
            stack: 0,
            deepest: 0,
            page: PAGE,
        });
        for _ in 0..2 {
            let _ = r.bump(kani::any());
            assert!(r.heap + r.stack <= r.words);
            let _ = r.reserve_stack(kani::any());
            assert!(r.heap + r.stack <= r.words);
        }
        assert!(r.heap == 0 || r.stack == 0 || r.heap - 1 < r.words - r.stack);
    }
}
