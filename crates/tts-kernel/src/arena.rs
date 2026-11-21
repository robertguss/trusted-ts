use std::collections::BTreeSet;

pub const PAGE: usize = 4096;
pub const MAX_ORDERS: usize = 52;

pub trait OrderSet: Default {
    fn is_empty(&self) -> bool;
    fn pop_first(&mut self) -> Option<usize>;
    fn insert(&mut self, at: usize);
    fn remove(&mut self, at: usize) -> bool;
}

impl OrderSet for BTreeSet<usize> {
    fn is_empty(&self) -> bool {
        BTreeSet::is_empty(self)
    }

    fn pop_first(&mut self) -> Option<usize> {
        BTreeSet::pop_first(self)
    }

    fn insert(&mut self, at: usize) {
        BTreeSet::insert(self, at);
    }

    fn remove(&mut self, at: usize) -> bool {
        BTreeSet::remove(self, &at)
    }
}

pub struct Buddy<S = BTreeSet<usize>, const ORDERS: usize = MAX_ORDERS> {
    len: usize,
    free: [S; ORDERS],
}

impl<S: Default, const ORDERS: usize> Default for Buddy<S, ORDERS> {
    fn default() -> Self {
        Buddy {
            len: 0,
            free: std::array::from_fn(|_| S::default()),
        }
    }
}

fn order(bytes: usize) -> usize {
    bytes.div_ceil(PAGE).next_power_of_two().trailing_zeros() as usize
}

impl Buddy {
    pub fn new(bytes: usize) -> Buddy {
        Self::with_orders(bytes)
    }
}

impl<S: OrderSet, const ORDERS: usize> Buddy<S, ORDERS> {
    pub fn with_orders(bytes: usize) -> Self {
        let top = order(bytes);
        assert!(top < ORDERS);
        let mut free: [S; ORDERS] = std::array::from_fn(|_| S::default());
        free[top].insert(0);
        Buddy { len: top + 1, free }
    }

    pub fn take(&mut self, bytes: usize) -> Option<usize> {
        let want = order(bytes);
        let from = (want..self.len).find(|&size| !self.free[size].is_empty())?;
        let at = self.free[from].pop_first()?;
        for size in want..from {
            self.free[size].insert(at + (PAGE << size));
        }
        Some(at)
    }

    pub fn give(&mut self, mut at: usize, bytes: usize) {
        let mut size = order(bytes);
        while size + 1 < self.len && self.free[size].remove(at ^ (PAGE << size)) {
            at &= !(PAGE << size);
            size += 1;
        }
        self.free[size].insert(at);
    }
}

#[cfg(kani)]
mod proofs {
    use super::{Buddy, OrderSet, PAGE, order};

    #[derive(Clone, Copy, Default)]
    struct PageBits(u64);

    impl OrderSet for PageBits {
        fn is_empty(&self) -> bool {
            self.0 == 0
        }

        fn pop_first(&mut self) -> Option<usize> {
            if self.0 == 0 {
                return None;
            }
            let bit = self.0.trailing_zeros() as usize;
            self.0 &= self.0 - 1;
            Some(bit * PAGE)
        }

        fn insert(&mut self, at: usize) {
            let bit = at / PAGE;
            assert!(bit < 64);
            self.0 |= 1u64 << bit;
        }

        fn remove(&mut self, at: usize) -> bool {
            let bit = at / PAGE;
            assert!(bit < 64);
            let mask = 1u64 << bit;
            let present = (self.0 & mask) != 0;
            self.0 &= !mask;
            present
        }
    }

    #[kani::proof]
    fn page_bits_refines_ordered_set() {
        let p1: usize = kani::any();
        let p2: usize = kani::any();
        kani::assume(p1 < 64 && p2 < 64 && p1 != p2);
        let a1 = p1 * PAGE;
        let a2 = p2 * PAGE;

        let mut set = PageBits::default();
        assert!(set.is_empty());
        set.insert(a1);
        set.insert(a2);
        assert!(!set.is_empty());

        let low = a1.min(a2);
        let high = a1.max(a2);
        assert_eq!(set.pop_first(), Some(low));
        assert!(!set.remove(low));
        assert!(set.remove(high));
        assert!(set.is_empty());
        assert_eq!(set.pop_first(), None);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn bounded_buddy_never_overlaps_and_coalesces() {
        let total = 16 * PAGE;
        let s1: usize = kani::any();
        let s2: usize = kani::any();
        let reverse: bool = kani::any();
        kani::assume((1..=8 * PAGE).contains(&s1));
        kani::assume((1..=8 * PAGE).contains(&s2));

        let mut buddy: Buddy<PageBits, 5> = Buddy::with_orders(total);
        let a1 = buddy.take(s1).expect("first block fits");
        let a2 = buddy.take(s2).expect("second block fits");
        let b1 = PAGE << order(s1);
        let b2 = PAGE << order(s2);

        assert_eq!(a1 % b1, 0);
        assert_eq!(a2 % b2, 0);
        assert!(a1 + b1 <= total);
        assert!(a2 + b2 <= total);
        assert!(a1 + b1 <= a2 || a2 + b2 <= a1);

        if reverse {
            buddy.give(a2, s2);
            buddy.give(a1, s1);
        } else {
            buddy.give(a1, s1);
            buddy.give(a2, s2);
        }
        assert_eq!(buddy.take(total), Some(0));
    }
}
