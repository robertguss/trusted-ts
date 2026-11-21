pub mod arena;
pub mod bytecode;
pub mod image;
pub mod message;
pub mod names;
pub mod object;
pub mod region;
pub mod seccomp;
pub mod value;

pub const MAX_ID: f64 = 9_007_199_254_740_992.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Error,
    Stack,
    Memory,
    Unsupported,
}

impl End {
    pub fn as_str(self) -> &'static str {
        match self {
            End::Error => "error",
            End::Stack => "stack",
            End::Memory => "memory",
            End::Unsupported => "unsupported",
        }
    }
}

pub struct Meter {
    cap: usize,
    used: usize,
    alloc: usize,
}

impl Meter {
    pub fn new(cap: usize, alloc: usize) -> Meter {
        Meter {
            cap: cap.min(region::MAX_BYTES),
            used: 0,
            alloc,
        }
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn largest(&self) -> usize {
        self.alloc
    }

    pub fn charge(&mut self, bytes: usize) -> Result<(), End> {
        let total = self.used.saturating_add(bytes);
        if total > self.cap {
            return Err(End::Memory);
        }
        self.used = total;
        Ok(())
    }

    pub fn allocate(&mut self, bytes: usize) -> Result<(), End> {
        if bytes > self.alloc {
            return Err(End::Memory);
        }
        self.charge(bytes)
    }

    pub fn refund(&mut self, bytes: usize) {
        self.used -= bytes;
    }
}
