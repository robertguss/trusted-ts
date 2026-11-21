const TAGGED: u64 = 0xFFF8_0000_0000_0000;
const NAN: u64 = 0x7FF8_0000_0000_0000;
const FIRST_REF: u64 = TAGGED | 5 << 48;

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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Value(u64);

impl Value {
    pub const UNDEFINED: Value = Value(TAGGED | 1 << 48);
    pub const NULL: Value = Value(TAGGED | 2 << 48);
    pub const FALSE: Value = Value(TAGGED | 3 << 48);
    pub const TRUE: Value = Value(TAGGED | 4 << 48);

    pub fn number(n: f64) -> Value {
        if n.is_nan() {
            Value(NAN)
        } else {
            Value(n.to_bits())
        }
    }

    pub fn boolean(b: bool) -> Value {
        if b { Value::TRUE } else { Value::FALSE }
    }

    pub fn reference(tag: Tag, index: usize) -> Value {
        Value(TAGGED | (tag as u64) << 48 | index as u64)
    }

    pub fn from_bits(bits: u64) -> Value {
        Value(bits)
    }

    pub fn bits(self) -> u64 {
        self.0
    }

    pub fn tag(self) -> Tag {
        if self.0 & TAGGED != TAGGED {
            return Tag::Number;
        }
        match (self.0 >> 48) & 7 {
            1 => Tag::Undefined,
            2 => Tag::Null,
            3 => Tag::False,
            4 => Tag::True,
            5 => Tag::Str,
            6 => Tag::Arr,
            7 => Tag::Obj,
            _ => Tag::Number,
        }
    }

    pub fn as_number(self) -> Option<f64> {
        (self.0 & TAGGED != TAGGED).then(|| f64::from_bits(self.0))
    }

    pub fn is_ref(self) -> bool {
        self.0 >= FIRST_REF
    }

    pub fn is_nullish(self) -> bool {
        self == Value::UNDEFINED || self == Value::NULL
    }

    pub fn index(self) -> usize {
        self.0 as u32 as usize
    }

    pub fn with_index(self, index: usize) -> Value {
        Value(self.0 & !0xFFFF_FFFF | index as u64)
    }

    pub fn rebase(self, by: usize) -> Value {
        if self.is_ref() {
            Value(self.0 + by as u64)
        } else {
            self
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
        let tag = match kani::any::<u8>() % 3 {
            0 => Tag::Str,
            1 => Tag::Arr,
            _ => Tag::Obj,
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
