//! Pure-Rust SHA-256, HMAC-SHA256, constant-time compare, hex, and strict RFC 4648 base64 (`contract/boxes.md` §5, §6.7, §7.2).

use std::hint::black_box;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, c) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*c);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
        (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
    }
    for (s, x) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(x);
    }
}

pub(crate) fn sha256_pair_with(
    first: &[u8],
    second: &[u8],
    mut step: impl FnMut(&mut [u32; 8], &[u8; 64]),
) -> [u8; 32] {
    let mut st: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let (mut buf, mut filled) = ([0u8; 64], 0usize);
    let total = (first.len() as u64).wrapping_add(second.len() as u64);
    let mut feed = |mut rest: &[u8]| {
        if filled > 0 && filled + rest.len() >= 64 {
            let take = 64 - filled;
            buf[filled..64].copy_from_slice(&rest[..take]);
            step(&mut st, &buf);
            (filled, rest) = (0, &rest[take..]);
        }
        let (blocks, tail) = rest.as_chunks::<64>();
        for blk in blocks {
            step(&mut st, blk);
        }
        if !tail.is_empty() {
            buf[filled..filled + tail.len()].copy_from_slice(tail);
            filled += tail.len();
        }
    };
    feed(first);
    feed(second);
    buf[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        buf[filled..64].fill(0);
        step(&mut st, &buf);
        filled = 0;
    }
    buf[filled..56].fill(0);
    buf[56..64].copy_from_slice(&total.wrapping_mul(8).to_be_bytes());
    step(&mut st, &buf);
    let mut out = [0u8; 32];
    for o in 0..2 {
        for k in 0..4 {
            let i = o * 4 + k;
            out[i * 4..i * 4 + 4].copy_from_slice(&st[i].to_be_bytes());
        }
    }
    out
}

pub fn sha256_pair(first: &[u8], second: &[u8]) -> [u8; 32] {
    sha256_pair_with(first, second, compress)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in sha256_pair(bytes, &[]) {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub(crate) fn hmac_sha256_with(
    key: &[u8],
    msg: &[u8],
    step: impl FnMut(&mut [u32; 8], &[u8; 64]) + Copy,
) -> [u8; 32] {
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        kb[..32].copy_from_slice(&sha256_pair_with(key, &[], step));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for o in 0..4 {
        for m in 0..4 {
            for k in 0..4 {
                let i = o * 16 + m * 4 + k;
                (ipad[i], opad[i]) = (ipad[i] ^ kb[i], opad[i] ^ kb[i]);
            }
        }
    }
    sha256_pair_with(&opad, &sha256_pair_with(&ipad, msg, step), step)
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac_sha256_with(key, msg, compress)
}

pub fn ct_eq(candidate: &[u8], secret: &[u8]) -> bool {
    let len_diff = candidate.len() ^ secret.len();
    let lhs = if len_diff == 0 { candidate } else { secret };
    let byte_diff = lhs.iter().zip(secret).fold(0u8, |acc, (&a, &b)| {
        black_box(acc | (black_box(a) ^ black_box(b)))
    });
    black_box(len_diff | usize::from(byte_diff)) == 0
}

pub fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let nib = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nib(pair[0])? << 4) | nib(pair[1])?;
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn encode_base64(input: &[u8]) -> String {
    const LUT: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (chunks, rem) = input.as_chunks::<3>();
    let (mut out, mut j) = (vec![b'='; input.len().div_ceil(3) * 4], 0usize);
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        for s in 0..4 {
            out[j + s] = LUT[((n >> (18 - 6 * s)) & 0x3f) as usize];
        }
        j += 4;
    }
    if let [b0, rest @ ..] = rem {
        let b1 = rest.first().copied().unwrap_or(0);
        out[j] = LUT[(b0 >> 2) as usize];
        out[j + 1] = LUT[(((b0 & 3) << 4) | (b1 >> 4)) as usize];
        if !rest.is_empty() {
            out[j + 2] = LUT[((b1 & 0x0f) << 2) as usize];
        }
    }
    // SAFETY: Every byte in `out` is either `b'='` or drawn from the 64-byte ASCII `LUT`.
    unsafe { String::from_utf8_unchecked(out) }
}

pub fn decode_base64_strict(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return None;
    }
    if b.is_empty() {
        return Some(Vec::new());
    }
    let pad = usize::from(b[b.len() - 1] == b'=') + usize::from(b[b.len() - 2] == b'=');
    let chunks = b.as_chunks::<4>().0;
    let (mut out, mut j) = (vec![0u8; chunks.len() * 3 - pad], 0usize);
    for (idx, c) in chunks.iter().enumerate() {
        let last = idx + 1 == chunks.len();
        let (v0, v1) = (b64_val(c[0])?, b64_val(c[1])?);
        out[j] = (v0 << 2) | (v1 >> 4);
        j += 1;
        if c[2] == b'=' {
            return (last && c[3] == b'=' && (v1 & 0x0f) == 0).then_some(out);
        }
        let v2 = b64_val(c[2])?;
        out[j] = (v1 << 4) | (v2 >> 2);
        j += 1;
        if c[3] == b'=' {
            return (last && (v2 & 3) == 0).then_some(out);
        }
        out[j] = (v2 << 6) | b64_val(c[3])?;
        j += 1;
    }
    Some(out)
}

pub fn decode_base64_32(s: &str) -> Option<[u8; 32]> {
    decode_base64_strict(s)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::{
        ct_eq, decode_base64_32, decode_base64_strict, decode_hex_32, encode_base64, hmac_sha256,
        sha256_hex, sha256_pair,
    };

    #[test]
    fn sha256_hmac_ct_eq_hex_and_base64_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let long = [b'a'; 70];
        assert_eq!(
            sha256_pair(&long[..55], &long[55..]),
            sha256_pair(&long, &[])
        );
        assert_eq!(
            sha256_pair(&long[..56], &long[56..]),
            sha256_pair(&long, &[])
        );
        assert_eq!(
            sha256_pair(&long[..64], &long[64..]),
            sha256_pair(&long, &[])
        );

        let mac_short = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            decode_hex_32("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            Some(mac_short)
        );
        let mac_long = hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            decode_hex_32("60E431591EE0B67F0D8A26AACBF5B77F8E0BC6213728C5140546040F0EE37F54"),
            Some(mac_long)
        );
        assert!(decode_hex_32("short").is_none());
        assert!(decode_hex_32(&"g".repeat(64)).is_none());

        assert!(ct_eq(&mac_short, &mac_short));
        assert!(!ct_eq(&mac_short, &mac_long));
        assert!(!ct_eq(&mac_short[..31], &mac_short));

        let b64 = encode_base64(&mac_short);
        assert_eq!(decode_base64_32(&b64), Some(mac_short));
        assert_eq!(decode_base64_32(&b64[..40]), None);
        for raw in [&b""[..], b"f", b"fo", b"foo", &[0u8, 0xff, 0x80, 0x7f, 1]] {
            assert_eq!(
                decode_base64_strict(&encode_base64(raw)).as_deref(),
                Some(raw)
            );
        }
        for bad in ["abc", "AA=A", "AA==AAAA", "AB==", "AAB=", "AA\n=", "!!!="] {
            assert_eq!(decode_base64_strict(bad), None);
        }
    }
}
