//! Host-edge inbound authentication (`bearer` and `hmac-sha256`, `contract/boxes.md` §5, §6.7, §7.2).

use std::env;
use std::hint::black_box;

use super::super::http::is_header_token;
use super::super::json::{Json, Kind};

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
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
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
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (st, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *st = st.wrapping_add(add);
    }
}

pub(crate) fn sha256_pair(first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut buf = [0u8; 64];
    let mut filled = 0usize;
    let total_bytes = (first.len() as u64) + (second.len() as u64);
    for slice in [first, second] {
        let mut rest = slice;
        while !rest.is_empty() {
            let take = (64 - filled).min(rest.len());
            buf[filled..filled + take].copy_from_slice(&rest[..take]);
            filled += take;
            rest = &rest[take..];
            if filled == 64 {
                compress(&mut state, &buf);
                filled = 0;
            }
        }
    }
    buf[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        buf[filled..64].fill(0);
        compress(&mut state, &buf);
        filled = 0;
    }
    buf[filled..56].fill(0);
    buf[56..64].copy_from_slice(&(total_bytes * 8).to_be_bytes());
    compress(&mut state, &buf);
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..32].copy_from_slice(&sha256_pair(key, &[]));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let inner = sha256_pair(&ipad, msg);
    sha256_pair(&opad, &inner)
}

pub(crate) fn ct_eq(candidate: &[u8], secret: &[u8]) -> bool {
    let mut diff = candidate.len() ^ secret.len();
    for (i, &expected) in secret.iter().enumerate() {
        let got = candidate.get(i).copied().unwrap_or(0);
        diff |= usize::from(black_box(got ^ expected));
    }
    black_box(diff) == 0
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        out[i] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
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

pub(crate) fn decode_base64_32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return None;
    }
    let mut out = [0u8; 32];
    for group in 0..10 {
        let base = group * 4;
        let (v0, v1, v2, v3) = (
            b64_val(bytes[base])?,
            b64_val(bytes[base + 1])?,
            b64_val(bytes[base + 2])?,
            b64_val(bytes[base + 3])?,
        );
        let dst = group * 3;
        out[dst] = (v0 << 2) | (v1 >> 4);
        out[dst + 1] = (v1 << 4) | (v2 >> 2);
        out[dst + 2] = (v2 << 6) | v3;
    }
    let (v0, v1, v2) = (
        b64_val(bytes[40])?,
        b64_val(bytes[41])?,
        b64_val(bytes[42])?,
    );
    if (v2 & 0x03) != 0 {
        return None;
    }
    out[30] = (v0 << 2) | (v1 >> 4);
    out[31] = (v1 << 4) | (v2 >> 2);
    Some(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AuthEncoding {
    Hex,
    Base64,
}

#[derive(Clone)]
pub(crate) enum InboundAuth {
    Bearer {
        header: String,
        prefix: String,
        secret: String,
        env_name: String,
        prev_secret: Option<String>,
        prev_env_name: Option<String>,
        strip_header: bool,
    },
    HmacSha256 {
        header: String,
        prefix: String,
        encoding: AuthEncoding,
        secret: String,
        env_name: String,
        prev_secret: Option<String>,
        prev_env_name: Option<String>,
        strip_header: bool,
    },
}

impl InboundAuth {
    pub(crate) fn env_name(&self) -> &str {
        match self {
            InboundAuth::Bearer { env_name, .. } | InboundAuth::HmacSha256 { env_name, .. } => {
                env_name
            }
        }
    }

    pub(crate) fn prev_env_name(&self) -> Option<&str> {
        match self {
            InboundAuth::Bearer { prev_env_name, .. }
            | InboundAuth::HmacSha256 { prev_env_name, .. } => prev_env_name.as_deref(),
        }
    }

    pub(crate) fn www_authenticate(&self) -> Option<(&'static str, &'static str)> {
        match self {
            InboundAuth::Bearer { header, .. } if header.eq_ignore_ascii_case("authorization") => {
                Some(("WWW-Authenticate", "Bearer"))
            }
            _ => None,
        }
    }

    pub(crate) fn verify_request(&self, headers: &[(String, String)], raw_body: &[u8]) -> bool {
        let header_name = match self {
            InboundAuth::Bearer { header, .. } | InboundAuth::HmacSha256 { header, .. } => header,
        };
        let mut matched: Option<&str> = None;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case(header_name) {
                if matched.is_some() {
                    return false;
                }
                matched = Some(v.as_str());
            }
        }
        let Some(raw_val) = matched else {
            return false;
        };
        match self {
            InboundAuth::Bearer {
                prefix,
                secret,
                prev_secret,
                ..
            } => {
                let Some(token) = raw_val.strip_prefix(prefix.as_str()) else {
                    return false;
                };
                let ok_cur = ct_eq(token.as_bytes(), secret.as_bytes());
                let ok_prev = match prev_secret {
                    Some(prev) => ct_eq(token.as_bytes(), prev.as_bytes()),
                    None => false,
                };
                black_box(ok_cur) | black_box(ok_prev)
            }
            InboundAuth::HmacSha256 {
                prefix,
                encoding,
                secret,
                prev_secret,
                ..
            } => {
                let Some(digest_str) = raw_val.strip_prefix(prefix.as_str()) else {
                    return false;
                };
                let Some(provided) = (match encoding {
                    AuthEncoding::Hex => decode_hex_32(digest_str),
                    AuthEncoding::Base64 => decode_base64_32(digest_str),
                }) else {
                    return false;
                };
                let expected_cur = hmac_sha256(secret.as_bytes(), raw_body);
                let ok_cur = ct_eq(&provided, &expected_cur);
                let ok_prev = match prev_secret {
                    Some(prev) => {
                        let expected_prev = hmac_sha256(prev.as_bytes(), raw_body);
                        ct_eq(&provided, &expected_prev)
                    }
                    None => false,
                };
                black_box(ok_cur) | black_box(ok_prev)
            }
        }
    }

    pub(crate) fn strip_auth_headers(&self, headers: &mut Vec<(String, String)>) {
        let (header, strip) = match self {
            InboundAuth::Bearer {
                header,
                strip_header,
                ..
            }
            | InboundAuth::HmacSha256 {
                header,
                strip_header,
                ..
            } => (header.as_str(), *strip_header),
        };
        if strip {
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case(header));
        }
    }
}

fn check_auth_keys(json: &Json, listener: &str, allowed: &[&str]) -> Result<(), String> {
    if let Some((bad, _)) = json
        .entries()
        .iter()
        .find(|(k, _)| !allowed.contains(&k.as_str()))
    {
        return Err(format!("listen {listener} auth has unknown key {bad}"));
    }
    Ok(())
}

fn read_secret_env(env_name: &str, listener: &str) -> Result<String, String> {
    if env_name.is_empty() {
        return Err(format!("listen {listener}: auth env must not be empty"));
    }
    let val = env::var(env_name)
        .ok()
        .filter(|v| !v.is_empty() && !v.bytes().any(|b| b <= 0x1f || b == 0x7f));
    val.ok_or_else(|| {
        format!(
            "listen {listener}: auth secret environment variable {env_name} is unset, empty or holds control characters"
        )
    })
}

fn read_prefix(val: Option<&Json>, default: &str, listener: &str) -> Result<String, String> {
    let s = match val {
        None => default.to_string(),
        Some(v) => v
            .text()
            .map(str::to_string)
            .ok_or_else(|| format!("listen {listener}: auth prefix must be a string"))?,
    };
    if s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(format!("listen {listener}: invalid auth prefix"));
    }
    Ok(s)
}

fn read_strip_header(val: Option<&Json>, listener: &str) -> Result<bool, String> {
    match val.map(|v| &v.kind) {
        None => Ok(true),
        Some(Kind::Bool(b)) => Ok(*b),
        Some(_) => Err(format!(
            "listen {listener}: auth stripHeader must be a boolean"
        )),
    }
}

fn read_prev_secret_env(
    val: Option<&Json>,
    env_name: &str,
    listener: &str,
) -> Result<(Option<String>, Option<String>), String> {
    let Some(val) = val else {
        return Ok((None, None));
    };
    let prev_name = val
        .text()
        .ok_or_else(|| format!("listen {listener}: auth prevEnv must be a string"))?
        .to_string();
    if prev_name.is_empty() {
        return Err(format!("listen {listener}: auth prevEnv must not be empty"));
    }
    if prev_name == env_name {
        return Err(format!(
            "listen {listener}: auth prevEnv {prev_name} must differ from env"
        ));
    }
    let prev_secret = read_secret_env(&prev_name, listener)?;
    Ok((Some(prev_secret), Some(prev_name)))
}

pub(crate) fn parse_listen_auth(
    json: Option<&Json>,
    listener: &str,
) -> Result<Option<InboundAuth>, String> {
    let Some(json) = json else {
        return Ok(None);
    };
    if !matches!(json.kind, Kind::Object(_)) {
        return Err(format!("listen {listener}: auth must be an object"));
    }
    let kind = json
        .get("type")
        .and_then(Json::text)
        .ok_or_else(|| format!("listen {listener}: auth requires string type"))?;
    let env_name = json
        .get("env")
        .and_then(Json::text)
        .ok_or_else(|| format!("listen {listener}: auth requires string env"))?
        .to_string();
    let strip_header = read_strip_header(json.get("stripHeader"), listener)?;

    match kind {
        "bearer" => {
            check_auth_keys(
                json,
                listener,
                &["type", "env", "prevEnv", "header", "prefix", "stripHeader"],
            )?;
            let header = match json.get("header") {
                None => "authorization".to_string(),
                Some(v) => v
                    .text()
                    .map(str::to_string)
                    .ok_or_else(|| format!("listen {listener}: auth header must be a string"))?,
            };
            if !is_header_token(&header) {
                return Err(format!("listen {listener}: invalid auth header {header}"));
            }
            let prefix = read_prefix(json.get("prefix"), "Bearer ", listener)?;
            let secret = read_secret_env(&env_name, listener)?;
            let (prev_secret, prev_env_name) =
                read_prev_secret_env(json.get("prevEnv"), &env_name, listener)?;
            Ok(Some(InboundAuth::Bearer {
                header,
                prefix,
                secret,
                env_name,
                prev_secret,
                prev_env_name,
                strip_header,
            }))
        }
        "hmac-sha256" => {
            check_auth_keys(
                json,
                listener,
                &[
                    "type",
                    "header",
                    "env",
                    "prevEnv",
                    "prefix",
                    "encoding",
                    "stripHeader",
                ],
            )?;
            let header = json
                .get("header")
                .and_then(Json::text)
                .ok_or_else(|| format!("listen {listener}: hmac-sha256 auth requires header"))?
                .to_string();
            if !is_header_token(&header) {
                return Err(format!("listen {listener}: invalid auth header {header}"));
            }
            let prefix = read_prefix(json.get("prefix"), "", listener)?;
            let encoding = match json.get("encoding") {
                None => AuthEncoding::Hex,
                Some(v) => match v.text() {
                    Some("hex") => AuthEncoding::Hex,
                    Some("base64") => AuthEncoding::Base64,
                    _ => {
                        return Err(format!(
                            "listen {listener}: auth encoding must be \"hex\" or \"base64\""
                        ));
                    }
                },
            };
            let secret = read_secret_env(&env_name, listener)?;
            let (prev_secret, prev_env_name) =
                read_prev_secret_env(json.get("prevEnv"), &env_name, listener)?;
            Ok(Some(InboundAuth::HmacSha256 {
                header,
                prefix,
                encoding,
                secret,
                env_name,
                prev_secret,
                prev_env_name,
                strip_header,
            }))
        }
        _ => Err(format!(
            "listen {listener}: auth type must be \"bearer\" or \"hmac-sha256\""
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{AuthEncoding, InboundAuth, ct_eq, decode_base64_32, decode_hex_32, hmac_sha256};

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn to_base64_32(bytes: &[u8; 32]) -> String {
        const LUT: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(44);
        for chunk in bytes[..30].chunks_exact(3) {
            out.push(LUT[(chunk[0] >> 2) as usize] as char);
            out.push(LUT[(((chunk[0] & 0x03) << 4) | (chunk[1] >> 4)) as usize] as char);
            out.push(LUT[(((chunk[1] & 0x0f) << 2) | (chunk[2] >> 6)) as usize] as char);
            out.push(LUT[(chunk[2] & 0x3f) as usize] as char);
        }
        out.push(LUT[(bytes[30] >> 2) as usize] as char);
        out.push(LUT[(((bytes[30] & 0x03) << 4) | (bytes[31] >> 4)) as usize] as char);
        out.push(LUT[((bytes[31] & 0x0f) << 2) as usize] as char);
        out.push('=');
        out
    }

    #[test]
    fn rfc4231_hmac_sha256_vectors_and_constant_time_decoders() {
        // RFC 4231 Test Case 1
        assert_eq!(
            to_hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 Test Case 2
        assert_eq!(
            to_hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 Test Case 6 (131-byte key > 64-byte block)
        assert_eq!(
            to_hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        assert!(ct_eq(b"secret-123", b"secret-123"));
        assert!(!ct_eq(b"secret-12", b"secret-123"));
        assert!(!ct_eq(b"secret-1234", b"secret-123"));
        assert!(!ct_eq(b"secret-124", b"secret-123"));

        // Raw pretty-printed JSON vs compacted JSON signing, hex upper/lower, base64, prefix & strip
        let raw_pretty = b"{\n  \"event\": \"push\",\n  \"n\": 42\n}";
        let compacted = br#"{"event":"push","n":42}"#;
        let mac = hmac_sha256(b"whsec_test", raw_pretty);
        let upper_hex = to_hex(&mac).to_ascii_uppercase();
        let b64 = to_base64_32(&mac);
        assert_eq!(decode_hex_32(&upper_hex), Some(mac));
        assert_eq!(decode_base64_32(&b64), Some(mac));
        assert!(decode_hex_32(&upper_hex[..62]).is_none());
        assert!(decode_base64_32(&b64[..43]).is_none());

        let hex_auth = InboundAuth::HmacSha256 {
            header: "X-Hub-Signature-256".to_string(),
            prefix: "sha256=".to_string(),
            encoding: AuthEncoding::Hex,
            secret: "whsec_test".to_string(),
            env_name: "WHSEC".to_string(),
            prev_secret: Some("whsec_prev".to_string()),
            prev_env_name: Some("WHSEC_PREV".to_string()),
            strip_header: true,
        };
        let prev_mac_hex = to_hex(&hmac_sha256(b"whsec_prev", raw_pretty));
        let mut hdrs = vec![
            (
                "x-hub-signature-256".to_string(),
                format!("sha256={upper_hex}"),
            ),
            ("x-keep".to_string(), "1".to_string()),
        ];
        assert!(hex_auth.verify_request(&hdrs, raw_pretty));
        assert!(hex_auth.verify_request(
            &[(
                "x-hub-signature-256".to_string(),
                format!("sha256={prev_mac_hex}"),
            )],
            raw_pretty
        ));
        assert!(!hex_auth.verify_request(&hdrs, compacted));
        // Wrong prefix & duplicate header rejected
        assert!(!hex_auth.verify_request(
            &[("x-hub-signature-256".to_string(), upper_hex.clone())],
            raw_pretty
        ));
        assert!(!hex_auth.verify_request(&[hdrs[0].clone(), hdrs[0].clone()], raw_pretty));
        hex_auth.strip_auth_headers(&mut hdrs);
        assert_eq!(hdrs, vec![("x-keep".to_string(), "1".to_string())]);

        let b64_auth = InboundAuth::HmacSha256 {
            header: "X-Sig".to_string(),
            prefix: "v1,".to_string(),
            encoding: AuthEncoding::Base64,
            secret: "whsec_test".to_string(),
            env_name: "WHSEC".to_string(),
            prev_secret: None,
            prev_env_name: None,
            strip_header: false,
        };
        let mut b64_hdrs = vec![("x-sig".to_string(), format!("v1,{b64}"))];
        assert!(b64_auth.verify_request(&b64_hdrs, raw_pretty));
        b64_auth.strip_auth_headers(&mut b64_hdrs);
        assert_eq!(b64_hdrs.len(), 1);
    }
}
