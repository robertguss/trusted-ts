use std::fmt::Write;

pub fn quote_utf16(units: &[u16]) -> String {
    let mut out = String::with_capacity(units.len() + 2);
    out.push('"');
    for ch in char::decode_utf16(units.iter().copied()) {
        match ch {
            Ok('"') => out.push_str("\\\""),
            Ok('\\') => out.push_str("\\\\"),
            Ok('\u{8}') => out.push_str("\\b"),
            Ok('\u{c}') => out.push_str("\\f"),
            Ok('\n') => out.push_str("\\n"),
            Ok('\r') => out.push_str("\\r"),
            Ok('\t') => out.push_str("\\t"),
            Ok(c) if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            Ok(c) => out.push(c),
            Err(surr) => {
                let _ = write!(out, "\\u{:04x}", surr.unpaired_surrogate());
            }
        }
    }
    out.push('"');
    out
}

pub fn format_f64(n: f64) -> String {
    let mut buffer = ryu_js::Buffer::new();
    buffer.format(n).to_string()
}

pub fn units_of(n: f64, out: &mut [u16; 32]) -> &[u16] {
    let mut buffer = ryu_js::Buffer::new();
    let text = buffer.format(n).as_bytes();
    for (unit, byte) in out.iter_mut().zip(text) {
        *unit = u16::from(*byte);
    }
    &out[..text.len()]
}

pub fn js_pow(base: f64, exp: f64) -> f64 {
    if exp.is_nan() {
        return f64::NAN;
    }
    if exp == 0.0 {
        return 1.0;
    }
    if base.is_nan() {
        return f64::NAN;
    }
    let odd = exp.is_finite() && exp.trunc() == exp && (exp % 2.0).abs() == 1.0;
    if base == f64::INFINITY {
        return if exp > 0.0 { f64::INFINITY } else { 0.0 };
    }
    if base == f64::NEG_INFINITY {
        return if exp > 0.0 {
            if odd {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        } else if odd {
            -0.0
        } else {
            0.0
        };
    }
    if base == 0.0 {
        return if base.is_sign_positive() {
            if exp > 0.0 { 0.0 } else { f64::INFINITY }
        } else if exp > 0.0 {
            if odd { -0.0 } else { 0.0 }
        } else if odd {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    if exp.is_infinite() {
        let ab = base.abs();
        return if ab == 1.0 {
            f64::NAN
        } else if (ab > 1.0) == (exp > 0.0) {
            f64::INFINITY
        } else {
            0.0
        };
    }
    if base < 0.0 && exp.trunc() != exp {
        f64::NAN
    } else {
        base.powf(exp)
    }
}
