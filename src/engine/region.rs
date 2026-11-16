use std::collections::VecDeque;
use std::mem::ManuallyDrop;
use std::ptr;

pub const MAX_BYTES: usize = 1 << 35;
pub const SPARE: usize = 8 << 20;
const PAGE: usize = 4096;
const PIECE: usize = 256 * 1024;

pub struct Region {
    base: *mut u64,
    words: usize,
    heap: usize,
    stack: usize,
    deepest: usize,
}

impl Region {
    pub fn map(cap: usize) -> Option<Region> {
        let bytes = pages(cap.clamp(1, MAX_BYTES) + SPARE);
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
        (base != libc::MAP_FAILED).then(|| Region {
            base: base.cast(),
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

    pub fn bump(&mut self, words: usize) -> usize {
        let at = self.heap;
        self.heap += words;
        debug_assert!(self.heap + self.stack <= self.words);
        at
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

    pub fn reserve_stack(&mut self, slots: usize) {
        self.stack = slots;
        self.deepest = self.deepest.max(slots);
        debug_assert!(self.heap + self.stack <= self.words);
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
        unmap(self.base as usize, self.words * 8);
    }
}

fn pages(bytes: usize) -> usize {
    bytes.div_ceil(PAGE) * PAGE
}

fn unmap(address: usize, bytes: usize) {
    unsafe { libc::munmap(address as *mut libc::c_void, bytes) };
}

#[derive(Default)]
pub struct Releases {
    queue: VecDeque<(usize, usize)>,
}

impl Releases {
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn push(&mut self, region: Region) {
        let region = ManuallyDrop::new(region);
        let (base, total) = (region.base as usize, region.words * 8);
        let low = pages(region.heap * 8);
        let high = pages(region.deepest * 8);
        if low + high <= PIECE {
            unmap(base, total);
        } else if low + high >= total {
            self.queue.push_back((base, total));
        } else {
            unmap(base + low, total - low - high);
            self.queue.extend(
                [(base, low), (base + total - high, high)]
                    .into_iter()
                    .filter(|range| range.1 > 0),
            );
        }
    }

    pub fn step(&mut self) {
        let mut budget = PIECE;
        while let Some(front) = self.queue.front_mut() {
            let bytes = front.1.min(budget);
            unmap(front.0, bytes);
            *front = (front.0 + bytes, front.1 - bytes);
            budget -= bytes;
            if front.1 > 0 {
                return;
            }
            self.queue.pop_front();
        }
    }
}
