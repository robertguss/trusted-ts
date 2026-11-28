#![recursion_limit = "4096"]

#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
global layout usize is size == 8;
}

#[cfg(not(verus_keep_ghost))]
mod verus_macro;

#[cfg(not(verus_keep_ghost))]
pub(crate) use verus_macro::verus_kernel;

#[cfg(verus_keep_ghost)]
pub(crate) use vstd::prelude::verus as verus_kernel;

pub mod arena;
pub mod bytecode;
pub mod image;
pub mod map;
pub mod message;
pub mod names;
pub mod object;
#[cfg(not(verus_keep_ghost))]
pub mod regex_nfa;
pub mod region;
#[cfg(target_os = "linux")]
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod seccomp_arch;
pub mod value;

#[cfg(all(kani, not(verus_keep_ghost)))]
mod kani_proofs;

pub const MAX_ID: f64 = 9_007_199_254_740_992.0;

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Error,
    Stack,
    Memory,
    Unsupported,
    Stopped,
}

#[cfg(not(verus_keep_ghost))]
pub struct Meter {
    cap: usize,
    used: usize,
    alloc: usize,
}

#[cfg(verus_keep_ghost)]
verus! {
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Error,
    Stack,
    Memory,
    Unsupported,
    Stopped,
}

pub struct Meter {
    pub cap: usize,
    pub used: usize,
    pub alloc: usize,
}
}

impl End {
    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn as_str(self) -> &'static str {
        match self {
            End::Error => "error",
            End::Stack => "stack",
            End::Memory => "memory",
            End::Unsupported => "unsupported",
            End::Stopped => "stopped",
        }
    }
}

verus_kernel! {
impl Meter {
    pub open spec fn wf(&self) -> bool {
        self.used_spec() <= self.cap_spec() && self.cap_spec() <= region::MAX_BYTES
    }

    pub closed spec fn cap_spec(&self) -> usize {
        self.cap
    }

    pub closed spec fn used_spec(&self) -> usize {
        self.used
    }

    pub closed spec fn alloc_spec(&self) -> usize {
        self.alloc
    }

    pub fn new(cap: usize, alloc: usize) -> (m: Meter)
        ensures
            m.wf(),
            m.used_spec() == 0,
            m.alloc_spec() == alloc,
            m.cap_spec() == if cap <= region::MAX_BYTES { cap } else { region::MAX_BYTES },
    {
        let capped = if cap <= region::MAX_BYTES {
            cap
        } else {
            region::MAX_BYTES
        };
        Meter {
            cap: capped,
            used: 0,
            alloc,
        }
    }

    pub fn used(&self) -> (u: usize)
        ensures u == self.used_spec(),
    {
        self.used
    }

    pub fn largest(&self) -> (a: usize)
        ensures a == self.alloc_spec(),
    {
        self.alloc
    }

    pub fn charge(&mut self, bytes: usize) -> (res: Result<(), End>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_spec() == old(self).cap_spec(),
            final(self).alloc_spec() == old(self).alloc_spec(),
            match res {
                Ok(()) => old(self).used_spec() + bytes <= old(self).cap_spec()
                    && final(self).used_spec() == old(self).used_spec() + bytes,
                Err(e) => e == End::Memory
                    && old(self).used_spec() + bytes > old(self).cap_spec()
                    && final(self).used_spec() == old(self).used_spec(),
            },
    {
        if bytes > self.cap - self.used {
            return Err(End::Memory);
        }
        self.used += bytes;
        Ok(())
    }

    pub fn allocate(&mut self, bytes: usize) -> (res: Result<(), End>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_spec() == old(self).cap_spec(),
            final(self).alloc_spec() == old(self).alloc_spec(),
            match res {
                Ok(()) => bytes <= old(self).alloc_spec()
                    && old(self).used_spec() + bytes <= old(self).cap_spec()
                    && final(self).used_spec() == old(self).used_spec() + bytes,
                Err(e) => e == End::Memory
                    && (bytes > old(self).alloc_spec()
                        || old(self).used_spec() + bytes > old(self).cap_spec())
                    && final(self).used_spec() == old(self).used_spec(),
            },
    {
        if bytes > self.alloc {
            return Err(End::Memory);
        }
        self.charge(bytes)
    }

    pub fn refund(&mut self, bytes: usize)
        requires
            old(self).wf(),
            bytes <= old(self).used_spec(),
        ensures
            final(self).wf(),
            final(self).cap_spec() == old(self).cap_spec(),
            final(self).alloc_spec() == old(self).alloc_spec(),
            final(self).used_spec() == old(self).used_spec() - bytes,
    {
        self.used -= bytes;
    }
}
}
