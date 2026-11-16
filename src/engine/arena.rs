use std::collections::BTreeSet;

pub const PAGE: usize = 4096;

#[derive(Default)]
pub struct Buddy {
    free: Vec<BTreeSet<usize>>,
}

fn order(bytes: usize) -> usize {
    bytes.div_ceil(PAGE).next_power_of_two().trailing_zeros() as usize
}

impl Buddy {
    pub fn new(bytes: usize) -> Buddy {
        let mut free = vec![BTreeSet::new(); order(bytes) + 1];
        free[order(bytes)].insert(0);
        Buddy { free }
    }

    pub fn take(&mut self, bytes: usize) -> Option<usize> {
        let want = order(bytes);
        let from = (want..self.free.len()).find(|&size| !self.free[size].is_empty())?;
        let at = self.free[from].pop_first()?;
        for size in want..from {
            self.free[size].insert(at + (PAGE << size));
        }
        Some(at)
    }

    pub fn give(&mut self, mut at: usize, bytes: usize) {
        let mut size = order(bytes);
        while size + 1 < self.free.len() && self.free[size].remove(&(at ^ (PAGE << size))) {
            at &= !(PAGE << size);
            size += 1;
        }
        self.free[size].insert(at);
    }
}
