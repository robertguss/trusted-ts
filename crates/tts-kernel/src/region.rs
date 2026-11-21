use std::collections::VecDeque;
use std::mem::ManuallyDrop;
use std::ptr;
use std::sync::{LazyLock, Mutex, Once};

use super::End;
use super::arena::{Buddy, PAGE};

pub const MAX_BYTES: usize = 1 << 35;
pub const SPARE: usize = 8 << 20;
pub const RESERVE: usize = 1 << 40;
pub const PIECE: usize = 256 * 1024;

#[derive(Default)]
struct Arena {
    base: usize,
    bytes: usize,
    blocks: Buddy,
}

static ARENA: LazyLock<Mutex<Arena>> = LazyLock::new(|| {
    let reserved = map(RESERVE).map(|base| Arena {
        base,
        bytes: RESERVE,
        blocks: Buddy::new(RESERVE),
    });
    Mutex::new(reserved.unwrap_or_default())
});
static USED_UP: Once = Once::new();

fn map(bytes: usize) -> Option<usize> {
    let base = unsafe {
        libc::mmap(
            ptr::null_mut(),
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    (base != libc::MAP_FAILED).then_some(base as usize)
}

pub fn reserved() -> bool {
    ARENA.lock().unwrap().bytes > 0
}

fn take(bytes: usize) -> Option<usize> {
    let mut arena = ARENA.lock().unwrap();
    let at = arena.blocks.take(bytes);
    at.map(|at| arena.base + at).or_else(|| {
        USED_UP.call_once(|| {
            eprintln!(
                "tts: the reserved address range is used up, so further regions are mapped one by one, which can stall every process"
            );
        });
        map(bytes)
    })
}

fn give(address: usize, bytes: usize) {
    let mut arena = ARENA.lock().unwrap();
    if (arena.base..arena.base + arena.bytes).contains(&address) {
        let at = address - arena.base;
        arena.blocks.give(at, bytes);
    } else {
        unsafe { libc::munmap(address as *mut libc::c_void, bytes) };
    }
}

fn clear(address: usize, bytes: usize) {
    let failed = unsafe { libc::madvise(address as *mut libc::c_void, bytes, libc::MADV_DONTNEED) };
    assert_eq!(failed, 0);
}

pub struct Region {
    base: *mut u64,
    words: usize,
    heap: usize,
    stack: usize,
    deepest: usize,
}

impl Region {
    pub fn map(cap: usize, spare: usize) -> Option<Region> {
        Region::sized(pages(cap.clamp(1, MAX_BYTES) + spare))
    }

    pub fn twin(&self) -> Option<Region> {
        Region::sized(self.words * 8)
    }

    fn sized(bytes: usize) -> Option<Region> {
        take(bytes).map(|base| Region {
            base: base as *mut u64,
            words: bytes / 8,
            heap: 0,
            stack: 0,
            deepest: 0,
        })
    }

    pub fn heap_words(&self) -> usize {
        self.heap
    }

    pub fn heap_bytes(&self) -> usize {
        self.heap * 8
    }

    pub fn bump(&mut self, words: usize) -> Result<usize, End> {
        if words > self.words - self.stack - self.heap {
            return Err(End::Memory);
        }
        let at = self.heap;
        self.heap += words;
        Ok(at)
    }

    pub fn get(&self, at: usize) -> u64 {
        debug_assert!(at < self.heap);
        unsafe { *self.base.add(at) }
    }

    pub fn set(&mut self, at: usize, word: u64) {
        debug_assert!(at < self.heap);
        unsafe { *self.base.add(at) = word }
    }

    pub fn pointer(&self, at: usize) -> *mut u64 {
        debug_assert!(at <= self.heap);
        unsafe { self.base.add(at) }
    }

    pub fn reserve_stack(&mut self, slots: usize) -> Result<(), End> {
        if slots > self.words - self.heap {
            return Err(End::Memory);
        }
        self.stack = slots;
        self.deepest = self.deepest.max(slots);
        Ok(())
    }

    pub fn release_stack(&mut self, slots: usize) {
        debug_assert!(slots <= self.stack);
        self.stack = slots;
    }

    pub fn slot(&self, at: usize) -> u64 {
        debug_assert!(at < self.stack);
        unsafe { *self.base.add(self.words - 1 - at) }
    }

    pub fn set_slot(&mut self, at: usize, word: u64) {
        debug_assert!(at < self.stack);
        unsafe { *self.base.add(self.words - 1 - at) = word }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        let (base, bytes) = (self.base as usize, self.words * 8);
        clear(base, bytes);
        give(base, bytes);
    }
}

fn pages(bytes: usize) -> usize {
    bytes.div_ceil(PAGE) * PAGE
}

pub struct Release {
    block: (usize, usize),
    parts: [(usize, usize); 2],
}

impl Release {
    pub fn of(region: Region) -> Option<Release> {
        let (low, high) = (pages(region.heap * 8), pages(region.deepest * 8));
        if low + high <= PIECE {
            return None;
        }
        let region = ManuallyDrop::new(region);
        let (base, total) = (region.base as usize, region.words * 8);
        let parts = if low + high >= total {
            [(base, total), (base, 0)]
        } else {
            [(base, low), (base + total - high, high)]
        };
        Some(Release {
            block: (base, total),
            parts,
        })
    }

    pub fn bytes(&self) -> usize {
        self.parts[0].1 + self.parts[1].1
    }

    pub fn step(&mut self, budget: usize) -> usize {
        let mut cleared = 0;
        for (at, bytes) in &mut self.parts {
            let now = (*bytes).min(budget - cleared);
            if now > 0 {
                clear(*at, now);
            }
            (*at, *bytes) = (*at + now, *bytes - now);
            cleared += now;
        }
        cleared
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        self.step(usize::MAX);
        give(self.block.0, self.block.1);
    }
}

#[derive(Default)]
pub struct Releases {
    queue: VecDeque<Release>,
    bytes: usize,
}

impl Releases {
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn push(&mut self, region: Region) {
        if let Some(release) = Release::of(region) {
            self.bytes += release.bytes();
            self.queue.push_back(release);
        }
    }

    pub fn step(&mut self) {
        let mut budget = PIECE;
        while let Some(front) = self.queue.front_mut() {
            budget -= front.step(budget);
            if front.bytes() > 0 {
                break;
            }
            self.queue.pop_front();
        }
        self.bytes -= PIECE - budget;
    }
}

#[cfg(kani)]
mod proofs {
    use std::mem::ManuallyDrop;

    use super::{MAX_BYTES, Region};

    #[kani::proof]
    fn heap_and_stack_never_alias() {
        let mut backing = [0u64; 16];
        let words: usize = kani::any();
        kani::assume((1..=MAX_BYTES / 8).contains(&words));

        let mut region = ManuallyDrop::new(Region {
            base: backing.as_mut_ptr(),
            words,
            heap: 0,
            stack: 0,
            deepest: 0,
        });

        let h1: usize = kani::any();
        let s1: usize = kani::any();
        let h2: usize = kani::any();
        let s2: usize = kani::any();

        let _ = region.bump(h1);
        assert!(region.heap + region.stack <= region.words);
        let _ = region.reserve_stack(s1);
        assert!(region.heap + region.stack <= region.words);
        let _ = region.bump(h2);
        assert!(region.heap + region.stack <= region.words);
        let _ = region.reserve_stack(s2);
        assert!(region.heap + region.stack <= region.words);

        if region.heap > 0 && region.stack > 0 {
            let highest_heap = region.heap - 1;
            let lowest_stack = region.words - region.stack;
            assert!(highest_heap < lowest_stack);
        }
    }
}
