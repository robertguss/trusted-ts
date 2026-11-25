//! Slice 15 ECMA-262 / Node 24 builtins: `**`, 32-bit bitwise/shift, `reverse`/`shift`/`unshift`, and 0-arg `toSorted`/`sort`.

use std::cmp::Ordering;

use super::builtins_ext::{ecma_to_int32, ecma_to_uint32};
use super::interp::Machine;
use super::number::units_of;
use tts_kernel::End;
use tts_kernel::bytecode::{Builtin, Program};
use tts_kernel::value::{Tag, Value};

pub(crate) fn js_pow(base: f64, exp: f64) -> f64 {
    if exp.is_nan() {
        return f64::NAN;
    }
    if exp == 0.0 {
        return 1.0;
    }
    if base.is_nan() {
        return f64::NAN;
    }
    let is_odd_int = exp.is_finite() && exp.trunc() == exp && (exp % 2.0).abs() == 1.0;
    if base == f64::INFINITY {
        return if exp > 0.0 { f64::INFINITY } else { 0.0 };
    }
    if base == f64::NEG_INFINITY {
        return if exp > 0.0 {
            if is_odd_int {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        } else if is_odd_int {
            -0.0
        } else {
            0.0
        };
    }
    if base == 0.0 {
        return if base.is_sign_positive() {
            if exp > 0.0 { 0.0 } else { f64::INFINITY }
        } else if exp > 0.0 {
            if is_odd_int { -0.0 } else { 0.0 }
        } else if is_odd_int {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    if exp.is_infinite() {
        let ab = base.abs();
        return if ab > 1.0 {
            if exp > 0.0 { f64::INFINITY } else { 0.0 }
        } else if ab == 1.0 {
            f64::NAN
        } else if exp > 0.0 {
            0.0
        } else {
            f64::INFINITY
        };
    }
    if base < 0.0 && exp.trunc() != exp {
        return f64::NAN;
    }
    base.powf(exp)
}

impl Machine {
    pub(super) fn builtin_s15(
        &mut self,
        program: &Program,
        builtin: Builtin,
        recv: Value,
        arg0: Value,
        fuel: &mut i64,
    ) -> Result<Value, End> {
        match builtin {
            Builtin::BitNot => {
                let Some(x) = recv.as_number() else {
                    return Err(self.unsupported(program, 2));
                };
                Ok(Value::number(f64::from(!ecma_to_int32(x))))
            }
            Builtin::Pow
            | Builtin::BitAnd
            | Builtin::BitOr
            | Builtin::BitXor
            | Builtin::Shl
            | Builtin::Shr
            | Builtin::Ushr => {
                let (Some(a), Some(b)) = (recv.as_number(), arg0.as_number()) else {
                    return Err(self.unsupported(program, 2));
                };
                let out = match builtin {
                    Builtin::Pow => js_pow(a, b),
                    Builtin::BitAnd => f64::from(ecma_to_int32(a) & ecma_to_int32(b)),
                    Builtin::BitOr => f64::from(ecma_to_int32(a) | ecma_to_int32(b)),
                    Builtin::BitXor => f64::from(ecma_to_int32(a) ^ ecma_to_int32(b)),
                    Builtin::Shl => {
                        let cnt = ecma_to_uint32(b) & 0x1F;
                        f64::from(ecma_to_int32(a).wrapping_shl(cnt))
                    }
                    Builtin::Shr => {
                        let cnt = ecma_to_uint32(b) & 0x1F;
                        f64::from(ecma_to_int32(a).wrapping_shr(cnt))
                    }
                    Builtin::Ushr => {
                        let cnt = ecma_to_uint32(b) & 0x1F;
                        f64::from(ecma_to_uint32(a).wrapping_shr(cnt))
                    }
                    _ => unreachable!(),
                };
                Ok(Value::number(out))
            }
            Builtin::ArrReverse => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let len = self.region.array_len(recv);
                *fuel -= (len / 2) as i64;
                let half = len / 2;
                for i in 0..half {
                    let left = self.region.item(recv, i);
                    let right = self.region.item(recv, len - 1 - i);
                    self.region.set_item(recv, i, right);
                    self.region.set_item(recv, len - 1 - i, left);
                }
                Ok(recv)
            }
            Builtin::ArrShift => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let len = self.region.array_len(recv);
                if len == 0 {
                    return Ok(Value::UNDEFINED);
                }
                *fuel -= len as i64;
                let first = self.region.item(recv, 0);
                for i in 1..len {
                    let v = self.region.item(recv, i);
                    self.region.set_item(recv, i - 1, v);
                }
                let _ = self.region.pop_array(recv);
                Ok(first)
            }
            Builtin::ArrUnshift => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let old_len = self.region.array_len(recv);
                *fuel -= (old_len + 1) as i64;
                self.region
                    .push(&mut self.meter, recv, Value::UNDEFINED, fuel)?;
                for i in (0..old_len).rev() {
                    let v = self.region.item(recv, i);
                    self.region.set_item(recv, i + 1, v);
                }
                self.region.set_item(recv, 0, arg0);
                Ok(Value::number((old_len + 1) as f64))
            }
            Builtin::ArrToSorted | Builtin::ArrSort => {
                if recv.tag() != Tag::Arr {
                    return Err(End::Error);
                }
                let len = self.region.array_len(recv);
                let log_n = (usize::BITS - len.leading_zeros()).max(1) as i64;
                *fuel -= (len as i64).saturating_mul(log_n);
                let mut keyed: Vec<(Option<Vec<u16>>, Value)> = Vec::with_capacity(len);
                let mut digits = [0u16; 32];
                for i in 0..len {
                    let el = self.region.item(recv, i);
                    let key = match el.tag() {
                        Tag::Undefined => None,
                        Tag::Null => Some(b"null".map(u16::from).to_vec()),
                        Tag::True => Some(b"true".map(u16::from).to_vec()),
                        Tag::False => Some(b"false".map(u16::from).to_vec()),
                        Tag::Number => {
                            Some(units_of(el.as_number().unwrap_or(0.0), &mut digits).to_vec())
                        }
                        Tag::Str => Some(self.region.units(el).to_vec()),
                        Tag::Obj | Tag::Arr | Tag::Map => {
                            return Err(self.unsupported(program, 9));
                        }
                    };
                    keyed.push((key, el));
                }
                keyed.sort_by(|(ka, _), (kb, _)| match (ka, kb) {
                    (Some(a), Some(b)) => a.cmp(b),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => Ordering::Equal,
                });
                if builtin == Builtin::ArrSort {
                    for (i, (_, val)) in keyed.into_iter().enumerate() {
                        self.region.set_item(recv, i, val);
                    }
                    Ok(recv)
                } else {
                    let out = self.region.new_array(&mut self.meter, len)?;
                    for (i, (_, val)) in keyed.into_iter().enumerate() {
                        self.region.set_item(out, i, val);
                    }
                    Ok(out)
                }
            }
            _ => unreachable!(),
        }
    }
}
