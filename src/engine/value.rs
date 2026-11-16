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
