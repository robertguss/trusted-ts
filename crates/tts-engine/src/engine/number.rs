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
