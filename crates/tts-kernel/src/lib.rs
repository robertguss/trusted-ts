#![recursion_limit = "4096"]

#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
global layout usize is size == 8;
}

#[cfg(not(verus_keep_ghost))]
macro_rules! verus_kernel {
    () => {};
    ($(#[$m:meta])* $(pub)? open spec $($rest:tt)*) => { verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* $(pub)? closed spec $($rest:tt)*) => { verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* $(pub)? uninterp spec $($rest:tt)*) => { verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* $(pub)? spec $($rest:tt)*) => { verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* $(pub)? proof $($rest:tt)*) => { verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* broadcast $($rest:tt)*) => { verus_kernel!(@skip_item $($rest)*); };
    (@skip_item { $($body:tt)* } $($rest:tt)*) => { verus_kernel!($($rest)*); };
    (@skip_item ; $($rest:tt)*) => { verus_kernel!($($rest)*); };
    (@skip_item $t:tt $($rest:tt)*) => { verus_kernel!(@skip_item $($rest)*); };

    ($(#[$m:meta])* pub struct $name:ident $($rest:tt)*) => { verus_kernel!(@type_item [$(#[$m])* pub struct $name] $($rest)*); };
    ($(#[$m:meta])* struct $name:ident $($rest:tt)*) => { verus_kernel!(@type_item [$(#[$m])* struct $name] $($rest)*); };
    ($(#[$m:meta])* pub enum $name:ident $($rest:tt)*) => { verus_kernel!(@type_item [$(#[$m])* pub enum $name] $($rest)*); };
    (@type_item [$($h:tt)*] { $($fields:tt)* } $($rest:tt)*) => { $($h)* { $($fields)* } verus_kernel!($($rest)*); };
    (@type_item [$($h:tt)*] ; $($rest:tt)*) => { $($h)* ; verus_kernel!($($rest)*); };
    (@type_item [$($h:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@type_item [$($h)* $t] $($rest)*); };

    ($(#[$m:meta])* pub trait $($rest:tt)*) => { verus_kernel!(@trait_head [$(#[$m])* pub trait] $($rest)*); };
    (@trait_head [$($h:tt)*] { $($items:tt)* } $($rest:tt)*) => { $($h)* { verus_kernel!(@trait_items $($items)*); } verus_kernel!($($rest)*); };
    (@trait_head [$($h:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@trait_head [$($h)* $t] $($rest)*); };
    (@trait_items) => {};
    (@trait_items spec $($rest:tt)*) => { verus_kernel!(@trait_skip $($rest)*); };
    (@trait_items fn $name:ident $($rest:tt)*) => { verus_kernel!(@trait_fn [fn $name] $($rest)*); };
    (@trait_skip ; $($rest:tt)*) => { verus_kernel!(@trait_items $($rest)*); };
    (@trait_skip { $($b:tt)* } $($rest:tt)*) => { verus_kernel!(@trait_items $($rest)*); };
    (@trait_skip $t:tt $($rest:tt)*) => { verus_kernel!(@trait_skip $($rest)*); };
    (@trait_fn [$($h:tt)*] -> ( $pat:ident : $($ret:tt)+ ) $($rest:tt)*) => { verus_kernel!(@trait_fn [$($h)* -> $($ret)+] $($rest)*); };
    (@trait_fn [$($h:tt)*] requires $($rest:tt)*) => { verus_kernel!(@trait_fn_drop [$($h)*] $($rest)*); };
    (@trait_fn [$($h:tt)*] ensures $($rest:tt)*) => { verus_kernel!(@trait_fn_drop [$($h)*] $($rest)*); };
    (@trait_fn [$($h:tt)*] ; $($rest:tt)*) => { $($h)* ; verus_kernel!(@trait_items $($rest)*); };
    (@trait_fn [$($h:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@trait_fn [$($h)* $t] $($rest)*); };
    (@trait_fn_drop [$($h:tt)*] ; $($rest:tt)*) => { $($h)* ; verus_kernel!(@trait_items $($rest)*); };
    (@trait_fn_drop [$($h:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@trait_fn_drop [$($h)*] $($rest)*); };

    ($(#[$m:meta])* impl $($rest:tt)*) => { verus_kernel!(@impl_head [$(#[$m])* impl] $($rest)*); };
    (@impl_head [$($h:tt)*] { $($items:tt)* } $($rest:tt)*) => { $($h)* { verus_kernel!($($items)*); } verus_kernel!($($rest)*); };
    (@impl_head [$($h:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@impl_head [$($h)* $t] $($rest)*); };

    ($(#[$m:meta])* pub const $name:ident : $ty:ty = $val:expr ; $($rest:tt)*) => { $(#[$m])* pub const $name : $ty = $val ; verus_kernel!($($rest)*); };
    ($(#[$m:meta])* const $name:ident : $ty:ty = $val:expr ; $($rest:tt)*) => { $(#[$m])* const $name : $ty = $val ; verus_kernel!($($rest)*); };

    ($(#[$m:meta])* pub fn $name:ident $($rest:tt)*) => { verus_kernel!(@fn_sig [$(#[$m])* pub fn $name] $($rest)*); };
    ($(#[$m:meta])* fn $name:ident $($rest:tt)*) => { verus_kernel!(@fn_sig [$(#[$m])* fn $name] $($rest)*); };
    (@fn_sig [$($h:tt)*] -> ( $pat:ident : $($ret:tt)+ ) $($rest:tt)*) => { verus_kernel!(@fn_sig [$($h)* -> $($ret)+] $($rest)*); };
    (@fn_sig [$($h:tt)*] requires $($rest:tt)*) => { verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_sig [$($h:tt)*] ensures $($rest:tt)*) => { verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_sig [$($h:tt)*] recommends $($rest:tt)*) => { verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_sig [$($h:tt)*] decreases $($rest:tt)*) => { verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_sig [$($h:tt)*] { $($body:tt)* } $($rest:tt)*) => { $($h)* { verus_kernel!(@block [] $($body)*) } verus_kernel!($($rest)*); };
    (@fn_sig [$($h:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@fn_sig [$($h)* $t] $($rest)*); };
    (@fn_drop [$($h:tt)*] { $($b1:tt)* } else { $($b2:tt)* } $($rest:tt)*) => { verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_drop [$($h:tt)*] { $($b:tt)* } , $($rest:tt)*) => { verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_drop [$($h:tt)*] { $($body:tt)* } $($rest:tt)*) => { $($h)* { verus_kernel!(@block [] $($body)*) } verus_kernel!($($rest)*); };
    (@fn_drop [$($h:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@fn_drop [$($h)*] $($rest)*); };

    (@block [$($out:tt)*]) => { { $($out)* } };
    (@block [$($out:tt)*] proof { $($p:tt)* } $($rest:tt)*) => { verus_kernel!(@block [$($out)*] $($rest)*) };
    (@block [$($out:tt)*] let ghost $g:ident = $ge:expr ; $($rest:tt)*) => { verus_kernel!(@block [$($out)*] $($rest)*) };
    (@block [$($out:tt)*] match $($rest:tt)*) => { verus_kernel!(@bmatch [$($out)*] [match] $($rest)*) };
    (@block [$($out:tt)*] while $($rest:tt)*) => { verus_kernel!(@bwhile_head [$($out)*] [while] $($rest)*) };
    (@block [$($out:tt)*] loop $($rest:tt)*) => { verus_kernel!(@bwhile_drop [$($out)*] [loop] $($rest)*) };
    (@block [$($out:tt)*] else { $($ebody:tt)* } $($rest:tt)*) => { verus_kernel!(@block [$($out)* else { verus_kernel!(@block [] $($ebody)*) }] $($rest)*) };
    (@block [$($out:tt)*] $id:ident { $f:ident : $($inner:tt)* } $($rest:tt)*) => { verus_kernel!(@block [$($out)* $id { $f : $($inner)* }] $($rest)*) };
    (@block [$($out:tt)*] { $($inner:tt)* } $($rest:tt)*) => { verus_kernel!(@block [$($out)* { verus_kernel!(@block [] $($inner)*) }] $($rest)*) };
    (@block [$($out:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@block [$($out)* $t] $($rest)*) };
    (@bmatch [$($out:tt)*] [$($mh:tt)*] { $($arms:tt)* } $($rest:tt)*) => { verus_kernel!(@block [$($out)* $($mh)* { $($arms)* }] $($rest)*) };
    (@bmatch [$($out:tt)*] [$($mh:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@bmatch [$($out)*] [$($mh)* $t] $($rest)*) };
    (@bwhile_head [$($out:tt)*] [$($wh:tt)*] invariant $($rest:tt)*) => { verus_kernel!(@bwhile_drop [$($out)*] [$($wh)*] $($rest)*) };
    (@bwhile_head [$($out:tt)*] [$($wh:tt)*] decreases $($rest:tt)*) => { verus_kernel!(@bwhile_drop [$($out)*] [$($wh)*] $($rest)*) };
    (@bwhile_head [$($out:tt)*] [$($wh:tt)*] { $($lbody:tt)* } $($rest:tt)*) => { verus_kernel!(@block [$($out)* $($wh)* { verus_kernel!(@block [] $($lbody)*) }] $($rest)*) };
    (@bwhile_head [$($out:tt)*] [$($wh:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@bwhile_head [$($out)*] [$($wh)* $t] $($rest)*) };
    (@bwhile_drop [$($out:tt)*] [$($wh:tt)*] { $($b:tt)* } , $($rest:tt)*) => { verus_kernel!(@bwhile_drop [$($out)*] [$($wh)*] $($rest)*) };
    (@bwhile_drop [$($out:tt)*] [$($wh:tt)*] { $($lbody:tt)* } $($rest:tt)*) => { verus_kernel!(@block [$($out)* $($wh)* { verus_kernel!(@block [] $($lbody)*) }] $($rest)*) };
    (@bwhile_drop [$($out:tt)*] [$($wh:tt)*] $t:tt $($rest:tt)*) => { verus_kernel!(@bwhile_drop [$($out)*] [$($wh)*] $($rest)*) };
}

#[cfg(verus_keep_ghost)]
macro_rules! verus_kernel {
    ($($tokens:tt)*) => {
        vstd::prelude::verus! { $($tokens)* }
    };
}

pub mod arena;
mod arena_geometry;
pub mod bytecode;
#[cfg(not(verus_keep_ghost))]
pub mod crypto;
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
pub struct Meter {
    cap: usize,
    used: usize,
    peak: usize,
    alloc: usize,
}

#[cfg(verus_keep_ghost)]
verus! {
pub struct Meter {
    pub cap: usize,
    pub used: usize,
    pub peak: usize,
    pub alloc: usize,
}
}

verus_kernel! {
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Error,
    Stack,
    Memory,
    Unsupported,
    Stopped,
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
        self.used_spec() <= self.peak_spec()
            && self.peak_spec() <= self.cap_spec()
            && self.cap_spec() <= region::MAX_BYTES
    }

    pub closed spec fn cap_spec(&self) -> usize {
        self.cap
    }

    pub closed spec fn used_spec(&self) -> usize {
        self.used
    }

    pub closed spec fn peak_spec(&self) -> usize {
        self.peak
    }

    pub closed spec fn alloc_spec(&self) -> usize {
        self.alloc
    }

    pub fn new(cap: usize, alloc: usize) -> (m: Meter)
        ensures
            m.wf(),
            m.used_spec() == 0,
            m.peak_spec() == 0,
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
            peak: 0,
            alloc,
        }
    }

    pub fn used(&self) -> (u: usize)
        ensures u == self.used_spec(),
    {
        self.used
    }

    pub fn peak(&self) -> (p: usize)
        ensures p == self.peak_spec(),
    {
        self.peak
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
                    && final(self).used_spec() == old(self).used_spec() + bytes
                    && final(self).peak_spec()
                        == if old(self).used_spec() + bytes > old(self).peak_spec() {
                            old(self).used_spec() + bytes
                        } else {
                            old(self).peak_spec() as int
                        },
                Err(e) => e == End::Memory
                    && old(self).used_spec() + bytes > old(self).cap_spec()
                    && final(self).used_spec() == old(self).used_spec()
                    && final(self).peak_spec() == old(self).peak_spec(),
            },
    {
        if bytes > self.cap - self.used {
            return Err(End::Memory);
        }
        self.used += bytes;
        if self.used > self.peak {
            self.peak = self.used;
        }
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
                    && final(self).used_spec() == old(self).used_spec() + bytes
                    && final(self).peak_spec()
                        == if old(self).used_spec() + bytes > old(self).peak_spec() {
                            old(self).used_spec() + bytes
                        } else {
                            old(self).peak_spec() as int
                        },
                Err(e) => e == End::Memory
                    && (bytes > old(self).alloc_spec()
                        || old(self).used_spec() + bytes > old(self).cap_spec())
                    && final(self).used_spec() == old(self).used_spec()
                    && final(self).peak_spec() == old(self).peak_spec(),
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
            final(self).peak_spec() == old(self).peak_spec(),
    {
        self.used -= bytes;
    }
}
}
