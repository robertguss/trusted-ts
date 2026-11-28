//! Host-edge inbound authentication (`bearer` and `hmac-sha256`, `contract/boxes.md` §5, §6.7, §7.2).

use std::env;
use std::hint::black_box;

use tts_kernel::crypto::{ct_eq, decode_base64_32, decode_hex_32, hmac_sha256};

use super::super::json::{Json, Kind, bool_opt, text};
use super::super::net::http_util::{is_header_token, single_header_ci};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AuthEncoding {
    Hex,
    Base64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthKind {
    Bearer,
    HmacSha256(AuthEncoding),
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct InboundAuth {
    kind: AuthKind,
    header: String,
    prefix: String,
    secret: String,
    env_name: String,
    prev_secret: Option<String>,
    prev_env_name: Option<String>,
    strip_header: bool,
}

impl std::fmt::Debug for InboundAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InboundAuth(..)")
    }
}

impl InboundAuth {
    pub(crate) fn env_name(&self) -> &str {
        &self.env_name
    }

    pub(crate) fn prev_env_name(&self) -> Option<&str> {
        self.prev_env_name.as_deref()
    }

    pub(crate) fn www_authenticate(&self) -> Option<(&'static str, &'static str)> {
        (matches!(self.kind, AuthKind::Bearer) && self.header.eq_ignore_ascii_case("authorization"))
            .then_some(("WWW-Authenticate", "Bearer"))
    }

    pub(crate) fn verify_request(&self, headers: &[(String, String)], raw_body: &[u8]) -> bool {
        let Some(token) = single_header_ci(headers, &self.header)
            .and_then(|raw_val| raw_val.strip_prefix(self.prefix.as_str()))
        else {
            return false;
        };
        let check = |expected: &str| match self.kind {
            AuthKind::Bearer => Some(ct_eq(token.as_bytes(), expected.as_bytes())),
            AuthKind::HmacSha256(enc) => {
                let provided = match enc {
                    AuthEncoding::Hex => decode_hex_32(token),
                    AuthEncoding::Base64 => decode_base64_32(token),
                }?;
                Some(ct_eq(
                    &provided,
                    &hmac_sha256(expected.as_bytes(), raw_body),
                ))
            }
        };
        let Some(ok_cur) = check(&self.secret) else {
            return false;
        };
        let ok_prev = self.prev_secret.as_deref().and_then(check).unwrap_or(false);
        black_box(ok_cur) | black_box(ok_prev)
    }

    pub(crate) fn strip_auth_headers(&self, headers: &mut Vec<(String, String)>) {
        if self.strip_header {
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&self.header));
        }
    }
}

fn read_secret_env(env_name: &str, listener: &str) -> Result<String, String> {
    if env_name.is_empty() {
        return Err(format!("listen {listener}: auth env must not be empty"));
    }
    env::var(env_name)
        .ok()
        .filter(|v| !v.is_empty() && !v.bytes().any(|b| b <= 0x1f || b == 0x7f))
        .ok_or_else(|| format!("listen {listener}: auth secret environment variable {env_name} is unset, empty or holds control characters"))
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
    let strip_header = bool_opt(
        json.get("stripHeader"),
        &format!("listen {listener}: auth stripHeader"),
        true,
    )?;
    let (allowed, def_hdr, def_pfx): (&[&str], Option<&str>, &str) = match kind {
        "bearer" => (
            &["type", "env", "prevEnv", "header", "prefix", "stripHeader"],
            Some("authorization"),
            "Bearer ",
        ),
        "hmac-sha256" => (
            &[
                "type",
                "header",
                "env",
                "prevEnv",
                "prefix",
                "encoding",
                "stripHeader",
            ],
            None,
            "",
        ),
        _ => {
            return Err(format!(
                "listen {listener}: auth type must be \"bearer\" or \"hmac-sha256\""
            ));
        }
    };
    if let Some((bad, _)) = json
        .entries()
        .iter()
        .find(|(k, _)| !allowed.contains(&k.as_str()))
    {
        return Err(format!("listen {listener} auth has unknown key {bad}"));
    }
    let header = match (json.get("header"), def_hdr) {
        (Some(v), _) => text(v, &format!("listen {listener}: auth header"))?,
        (None, Some(d)) => d.to_string(),
        (None, None) => {
            return Err(format!(
                "listen {listener}: hmac-sha256 auth requires header"
            ));
        }
    };
    if !is_header_token(&header) {
        return Err(format!("listen {listener}: invalid auth header {header}"));
    }
    let prefix = match json.get("prefix") {
        None => def_pfx.to_string(),
        Some(v) => text(v, &format!("listen {listener}: auth prefix"))?,
    };
    if prefix.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(format!("listen {listener}: invalid auth prefix"));
    }
    let secret = read_secret_env(&env_name, listener)?;
    let (prev_secret, prev_env_name) = match json.get("prevEnv") {
        None => (None, None),
        Some(v) => {
            let prev = text(v, &format!("listen {listener}: auth prevEnv"))?;
            if prev.is_empty() {
                return Err(format!("listen {listener}: auth prevEnv must not be empty"));
            }
            if prev == env_name {
                return Err(format!(
                    "listen {listener}: auth prevEnv {prev} must differ from env"
                ));
            }
            (Some(read_secret_env(&prev, listener)?), Some(prev))
        }
    };
    let auth_kind = if kind == "bearer" {
        AuthKind::Bearer
    } else {
        AuthKind::HmacSha256(match json.get("encoding").map(Json::text) {
            None | Some(Some("hex")) => AuthEncoding::Hex,
            Some(Some("base64")) => AuthEncoding::Base64,
            _ => {
                return Err(format!(
                    "listen {listener}: auth encoding must be \"hex\" or \"base64\""
                ));
            }
        })
    };
    Ok(Some(InboundAuth {
        kind: auth_kind,
        header,
        prefix,
        secret,
        env_name,
        prev_secret,
        prev_env_name,
        strip_header,
    }))
}

#[cfg(test)]
mod tests {
    use tts_kernel::crypto::{
        ct_eq, decode_base64_32, decode_base64_strict, decode_hex_32, encode_base64, hmac_sha256,
    };

    use super::{AuthEncoding, AuthKind, InboundAuth};

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn to_base64_32(bytes: &[u8; 32]) -> String {
        const LUT: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(44);
        for chunk in bytes[..30].as_chunks::<3>().0 {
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

        let hex_auth = InboundAuth {
            kind: AuthKind::HmacSha256(AuthEncoding::Hex),
            header: "X-Hub-Signature-256".to_string(),
            prefix: "sha256=".to_string(),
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

        let b64_auth = InboundAuth {
            kind: AuthKind::HmacSha256(AuthEncoding::Base64),
            header: "X-Sig".to_string(),
            prefix: "v1,".to_string(),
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
        assert_eq!(format!("{b64_auth:?}"), "InboundAuth(..)");

        // Strict RFC 4648 base64 round-trips & invalid inputs
        for raw in [
            &b""[..],
            &b"f"[..],
            &b"fo"[..],
            &b"foo"[..],
            &[
                0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe,
            ],
        ] {
            let enc = encode_base64(raw);
            assert_eq!(decode_base64_strict(&enc).as_deref(), Some(raw));
        }
        for bad in ["abc", "AA=A", "AA==AAAA", "AB==", "AAB=", "AA\n=", "!!!="] {
            assert_eq!(decode_base64_strict(bad), None, "expected {bad:?} rejected");
        }
    }
}
