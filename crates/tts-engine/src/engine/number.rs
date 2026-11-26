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
