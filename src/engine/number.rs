const MAX_INDEX: u32 = 4294967294;

pub fn as_index(n: f64) -> Option<u32> {
    let whole = n as u32;
    (f64::from(whole) == n && whole <= MAX_INDEX).then_some(whole)
}

pub fn key_index(units: &[u16]) -> Option<u32> {
    let digit = |unit: u16| char::from_u32(u32::from(unit)).and_then(|unit| unit.to_digit(10));
    if units.is_empty() || units.len() > 10 || (units[0] == u16::from(b'0') && units.len() > 1) {
        return None;
    }
    let mut value: u64 = 0;
    for &unit in units {
        value = value * 10 + u64::from(digit(unit)?);
    }
    u32::try_from(value)
        .ok()
        .filter(|&index| index <= MAX_INDEX)
}

pub fn units_of(n: f64, out: &mut [u16; 32]) -> &[u16] {
    let mut buffer = ryu_js::Buffer::new();
    let text = buffer.format(n).as_bytes();
    for (unit, byte) in out.iter_mut().zip(text) {
        *unit = u16::from(*byte);
    }
    &out[..text.len()]
}
