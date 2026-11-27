#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

use crate::verus_kernel;

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    Number,
    Undefined,
    Null,
    False,
    True,
    Str,
    Arr,
    Obj,
    Map,
    Set,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Value(u64);

#[cfg(verus_keep_ghost)]
vstd::prelude::verus! {
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    Number,
    Undefined,
    Null,
    False,
    True,
    Str,
    Arr,
    Obj,
    Map,
    Set,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Value(pub u64);
}

impl Value {
    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn number(n: f64) -> Value {
        if n.is_nan() {
            Value(NAN)
        } else {
            Value(n.to_bits())
        }
    }

    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub fn as_number(self) -> Option<f64> {
        (self.0 & TAGGED != TAGGED).then(|| f64::from_bits(self.0))
    }
}

verus_kernel! {
pub const TAGGED: u64 = 0xFFF8_0000_0000_0000;
pub const NAN: u64 = 0x7FF8_0000_0000_0000;
pub const FIRST_REF: u64 = 0xFFFD_0000_0000_0000;
pub const SET_BIT: u64 = 0x0000_4000_0000_0000;
pub const MAP_BIT: u64 = 0x0000_8000_0000_0000;

pub open spec fn is_ref_tag(tag: Tag) -> bool {
    matches!(tag, Tag::Str | Tag::Arr | Tag::Obj | Tag::Map | Tag::Set)
}

pub open spec fn ref_prefix_spec(tag: Tag) -> u64 {
    match tag {
        Tag::Str => 0xFFFD_0000_0000_0000u64,
        Tag::Arr => 0xFFFE_0000_0000_0000u64,
        Tag::Obj => 0xFFFF_0000_0000_0000u64,
        Tag::Set => 0xFFFF_4000_0000_0000u64,
        Tag::Map => 0xFFFF_8000_0000_0000u64,
        _ => 0u64,
    }
}

fn ref_prefix(tag: Tag) -> (p: u64)
    requires is_ref_tag(tag),
    ensures p == ref_prefix_spec(tag),
{
    match tag {
        Tag::Str => 0xFFFD_0000_0000_0000,
        Tag::Arr => 0xFFFE_0000_0000_0000,
        Tag::Obj => 0xFFFF_0000_0000_0000,
        Tag::Set => 0xFFFF_4000_0000_0000,
        Tag::Map => 0xFFFF_8000_0000_0000,
        _ => 0,
    }
}

#[verifier::bit_vector]
proof fn lemma_ref_bits(prefix: u64, idx: u64)
    requires
        prefix == 0xFFFD_0000_0000_0000u64
            || prefix == 0xFFFE_0000_0000_0000u64
            || prefix == 0xFFFF_0000_0000_0000u64
            || prefix == 0xFFFF_4000_0000_0000u64
            || prefix == 0xFFFF_8000_0000_0000u64,
        idx <= 0xFFFF_FFFFu64,
    ensures
        (prefix | idx) >= 0xFFFD_0000_0000_0000u64,
        ((prefix | idx) & 0xFFF8_0000_0000_0000u64) == 0xFFF8_0000_0000_0000u64,
        prefix == 0xFFFD_0000_0000_0000u64 ==> (((prefix | idx) >> 48) & 7u64) == 5u64,
        prefix == 0xFFFE_0000_0000_0000u64 ==> (((prefix | idx) >> 48) & 7u64) == 6u64,
        prefix == 0xFFFF_0000_0000_0000u64
            ==> (((prefix | idx) >> 48) & 7u64) == 7u64
                && ((prefix | idx) & 0x0000_8000_0000_0000u64) == 0u64
                && ((prefix | idx) & 0x0000_4000_0000_0000u64) == 0u64,
        prefix == 0xFFFF_4000_0000_0000u64
            ==> (((prefix | idx) >> 48) & 7u64) == 7u64
                && ((prefix | idx) & 0x0000_8000_0000_0000u64) == 0u64
                && ((prefix | idx) & 0x0000_4000_0000_0000u64) != 0u64,
        prefix == 0xFFFF_8000_0000_0000u64
            ==> (((prefix | idx) >> 48) & 7u64) == 7u64
                && ((prefix | idx) & 0x0000_8000_0000_0000u64) != 0u64,
        ((prefix | idx) as u32 as u64) == idx,
        (prefix | idx) != 0xFFF9_0000_0000_0000u64,
        (prefix | idx) != 0xFFFA_0000_0000_0000u64,
        (prefix | idx) != 0xFFFB_0000_0000_0000u64,
        (prefix | idx) != 0xFFFC_0000_0000_0000u64,
{
}

#[verifier::bit_vector]
proof fn lemma_with_index_bits(bits: u64, next: u64)
    requires
        bits >= 0xFFFD_0000_0000_0000u64,
        next <= 0xFFFF_FFFFu64,
    ensures
        ((bits & !0xFFFF_FFFFu64) | next) >= 0xFFFD_0000_0000_0000u64,
        (((bits & !0xFFFF_FFFFu64) | next) & 0xFFF8_0000_0000_0000u64)
            == (bits & 0xFFF8_0000_0000_0000u64),
        ((((bits & !0xFFFF_FFFFu64) | next) >> 48) & 7u64) == ((bits >> 48) & 7u64),
        (((bits & !0xFFFF_FFFFu64) | next) & 0x0000_8000_0000_0000u64)
            == (bits & 0x0000_8000_0000_0000u64),
        (((bits & !0xFFFF_FFFFu64) | next) & 0x0000_4000_0000_0000u64)
            == (bits & 0x0000_4000_0000_0000u64),
        (((bits & !0xFFFF_FFFFu64) | next) as u32 as u64) == next,
{
}

#[verifier::bit_vector]
pub proof fn lemma_u32_word_is_never_ref(key: u32)
    ensures
        (key as u64) < 0xFFFD_0000_0000_0000u64,
        ((key as u64) & 0xFFF8_0000_0000_0000u64) != 0xFFF8_0000_0000_0000u64,
{
}

impl Value {
    pub const UNDEFINED: Value = Value(0xFFF9_0000_0000_0000);
    pub const NULL: Value = Value(0xFFFA_0000_0000_0000);
    pub const FALSE: Value = Value(0xFFFB_0000_0000_0000);
    pub const TRUE: Value = Value(0xFFFC_0000_0000_0000);

    pub closed spec fn bits_spec(self) -> u64 {
        self.0
    }

    pub open spec fn is_ref_spec(self) -> bool {
        self.bits_spec() >= FIRST_REF
    }

    pub open spec fn index_spec(self) -> usize {
        (self.bits_spec() as u32) as usize
    }

    pub open spec fn tag_spec(self) -> Tag {
        if (self.bits_spec() & TAGGED) != TAGGED {
            Tag::Number
        } else {
            let k = (self.bits_spec() >> 48) & 7;
            if k == 1 {
                Tag::Undefined
            } else if k == 2 {
                Tag::Null
            } else if k == 3 {
                Tag::False
            } else if k == 4 {
                Tag::True
            } else if k == 5 {
                Tag::Str
            } else if k == 6 {
                Tag::Arr
            } else if k == 7 {
                if (self.bits_spec() & MAP_BIT) != 0 {
                    Tag::Map
                } else if (self.bits_spec() & SET_BIT) != 0 {
                    Tag::Set
                } else {
                    Tag::Obj
                }
            } else {
                Tag::Number
            }
        }
    }

    pub fn boolean(b: bool) -> (v: Value)
        ensures
            b ==> v == Value::TRUE,
            !b ==> v == Value::FALSE,
            !v.is_ref_spec(),
    {
        if b {
            Value::TRUE
        } else {
            Value::FALSE
        }
    }

    pub fn reference(tag: Tag, index: usize) -> (v: Value)
        requires
            is_ref_tag(tag),
            index <= u32::MAX as usize,
        ensures
            v.is_ref_spec(),
            v.tag_spec() == tag,
            v.index_spec() == index,
            v != Value::UNDEFINED,
            v != Value::NULL,
            v != Value::FALSE,
            v != Value::TRUE,
    {
        let prefix = ref_prefix(tag);
        let idx = index as u64;
        proof {
            lemma_ref_bits(prefix, idx);
        }
        Value(prefix | idx)
    }

    pub fn from_bits(bits: u64) -> (v: Value)
        ensures v.bits_spec() == bits,
    {
        Value(bits)
    }

    pub fn bits(self) -> (b: u64)
        ensures b == self.bits_spec(),
    {
        self.0
    }

    pub fn tag(self) -> (t: Tag)
        ensures t == self.tag_spec(),
    {
        if (self.0 & TAGGED) != TAGGED {
            return Tag::Number;
        }
        match (self.0 >> 48) & 7 {
            1 => Tag::Undefined,
            2 => Tag::Null,
            3 => Tag::False,
            4 => Tag::True,
            5 => Tag::Str,
            6 => Tag::Arr,
            7 => {
                if (self.0 & MAP_BIT) != 0 {
                    Tag::Map
                } else if (self.0 & SET_BIT) != 0 {
                    Tag::Set
                } else {
                    Tag::Obj
                }
            }
            _ => Tag::Number,
        }
    }

    pub fn as_map_view(self) -> (v: Value)
        ensures
            v.is_ref_spec(),
            v.tag_spec() == Tag::Map,
            v.index_spec() == self.index_spec(),
    {
        Value::reference(Tag::Map, self.index())
    }

    pub fn is_ref(self) -> (r: bool)
        ensures r == self.is_ref_spec(),
    {
        self.0 >= FIRST_REF
    }

    pub fn is_nullish(self) -> (n: bool)
        ensures n == (self.bits_spec() == 0xFFF9_0000_0000_0000u64 || self.bits_spec() == 0xFFFA_0000_0000_0000u64),
    {
        self.0 == 0xFFF9_0000_0000_0000 || self.0 == 0xFFFA_0000_0000_0000
    }

    pub fn index(self) -> (idx: usize)
        ensures idx == self.index_spec(),
    {
        self.0 as u32 as usize
    }

    pub fn with_index(self, index: usize) -> (v: Value)
        requires
            self.is_ref_spec(),
            index <= u32::MAX as usize,
        ensures
            v.is_ref_spec(),
            v.tag_spec() == self.tag_spec(),
            v.index_spec() == index,
    {
        let next = index as u64;
        proof {
            lemma_with_index_bits(self.0, next);
        }
        Value((self.0 & !0xFFFF_FFFF) | next)
    }

    pub fn rebase(self, by: usize) -> (v: Value)
        requires
            !self.is_ref_spec() || (self.index_spec() + by <= u32::MAX as usize),
        ensures
            !self.is_ref_spec() ==> v == self,
            self.is_ref_spec() ==> v.bits_spec() == self.bits_spec() + (by as u64),
    {
        if self.is_ref() {
            let b = self.0;
            let add = by as u64;
            proof {
                assert(((b as u32 as u64) <= 0xFFFF_FFFFu64 - add) ==> b <= 0xFFFF_FFFF_FFFF_FFFFu64 - add) by (bit_vector);
            }
            Value(b + add)
        } else {
            self
        }
    }
}
}

#[cfg(kani)]
mod proofs {
    use super::{NAN, Tag, Value};

    #[kani::proof]
    fn number_roundtrip_and_canonical_nan() {
        let bits: u64 = kani::any();
        let by: u32 = kani::any();
        let n = f64::from_bits(bits);
        let v = Value::number(n);
        assert_eq!(v.tag(), Tag::Number);
        assert!(!v.is_ref());
        assert!(!v.is_nullish());
        assert_eq!(v.rebase(by as usize), v);
        let recovered = v.as_number().expect("every number decodes");
        if n.is_nan() {
            assert_eq!(v.bits(), NAN);
            assert!(recovered.is_nan());
        } else {
            assert_eq!(recovered.to_bits(), bits);
        }
    }

    #[kani::proof]
    fn reference_and_singleton_disjointness() {
        let tag = match kani::any::<u8>() % 5 {
            0 => Tag::Str,
            1 => Tag::Arr,
            2 => Tag::Obj,
            3 => Tag::Map,
            _ => Tag::Set,
        };
        let index: u32 = kani::any();
        let next: u32 = kani::any();
        let by: u32 = kani::any();
        kani::assume((index as u64) + (by as u64) <= u32::MAX as u64);

        let v = Value::reference(tag, index as usize);
        assert_eq!(v.tag(), tag);
        assert!(v.is_ref());
        assert!(!v.is_nullish());
        assert!(v.as_number().is_none());
        assert_eq!(v.index(), index as usize);
        assert_ne!(v, Value::UNDEFINED);
        assert_ne!(v, Value::NULL);
        assert_ne!(v, Value::FALSE);
        assert_ne!(v, Value::TRUE);

        let mv = v.as_map_view();
        assert_eq!(mv.tag(), Tag::Map);
        assert!(mv.is_ref());
        assert_eq!(mv.index(), index as usize);

        let moved = v.with_index(next as usize);
        assert_eq!(moved.tag(), tag);
        assert!(moved.is_ref());
        assert_eq!(moved.index(), next as usize);

        let rebased = v.rebase(by as usize);
        assert_eq!(rebased.tag(), tag);
        assert!(rebased.is_ref());
        assert_eq!(rebased.index(), (index + by) as usize);
    }
}
