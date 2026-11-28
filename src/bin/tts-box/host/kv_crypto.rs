//! Host-mediated durable KV (`kv[]`) and edge-isolated cryptography (`crypto[]`) (`contract/boxes.md` §6.3, §6.8).

use std::hint::black_box;
use std::ops::Bound;

use tts_kernel::crypto::{
    ct_eq, decode_base64_32, decode_hex_32, encode_base64, hmac_sha256, sha256_pair,
};

use super::super::json::{Json, Kind, quoted};
use super::super::router::FrameId;
use super::super::wal::prefix_upper_bound;
use super::calls::valid_tag;
use super::core::Host;

const MAX_KV_KEY_BYTES: usize = 512;
const MAX_KV_LIST_LIMIT: u64 = 1000;
const DEFAULT_KV_LIST_LIMIT: usize = 100;
const MAX_CRYPTO_INPUT_BYTES: usize = 1_048_576;

fn format_digest(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(64);
    for &b in bytes {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    let b64 = encode_base64(bytes);
    format!(r#""ok":{{"hex":"{hex}","base64":"{b64}"}}"#)
}

fn no_extra_fields(call: &Json, allowed: &[&str]) -> Result<(), &'static str> {
    if call
        .entries()
        .iter()
        .any(|(k, _)| k != "op" && k != "tag" && k != "store" && !allowed.contains(&k.as_str()))
    {
        return Err("bad_request");
    }
    Ok(())
}

fn kv_key<'a>(call: &'a Json<'a>) -> Result<&'a str, &'static str> {
    let key = call.get("key").and_then(Json::text).ok_or("bad_request")?;
    if key.is_empty() {
        return Err("bad_request");
    }
    if key.len() > MAX_KV_KEY_BYTES {
        return Err("key_too_long");
    }
    Ok(key)
}

fn crypto_str<'a>(call: &'a Json<'a>, field: &str) -> Result<&'a str, &'static str> {
    call.get(field)
        .and_then(Json::text)
        .filter(|s| s.len() <= MAX_CRYPTO_INPUT_BYTES)
        .ok_or("bad_request")
}

impl Host {
    fn execute_kv(
        &mut self,
        store_idx: usize,
        op: &str,
        call: &Json,
    ) -> Result<String, &'static str> {
        let store_name = self.manifest.kv[store_idx].name.clone();
        let max_keys = self.manifest.kv[store_idx].max_keys;
        let max_value_bytes = self.manifest.kv[store_idx].max_value_bytes;
        let max_total_bytes = self.manifest.kv[store_idx].max_total_bytes;

        match op {
            "get" => {
                no_extra_fields(call, &["key"])?;
                let key = kv_key(call)?;
                let val = if let Some(wal) = self.wal.as_ref() {
                    match wal.kv_get(&store_name, key) {
                        Ok(v) => v,
                        Err(err) => {
                            eprintln!("tts-box: {err}");
                            self.finish(1);
                        }
                    }
                } else {
                    self.mem_kv
                        .get(&store_name)
                        .and_then(|m| m.get(key))
                        .cloned()
                };
                Ok(match val {
                    Some(v) => format!(r#""ok":{{"value":{}}}"#, quoted(&v)),
                    None => r#""ok":{"value":null}"#.to_string(),
                })
            }
            "put" => {
                no_extra_fields(call, &["key", "value"])?;
                let key = kv_key(call)?;
                let val = call
                    .get("value")
                    .and_then(Json::text)
                    .ok_or("bad_request")?;
                if val.len() > max_value_bytes {
                    return Err("value_too_large");
                }
                let (existed, old_bytes, new_bytes) = if let Some(wal) = self.wal.as_mut() {
                    match wal.kv_put(&store_name, key, val, max_keys, max_total_bytes) {
                        Ok(Ok(res)) => res,
                        Ok(Err(code)) => return Err(code),
                        Err(err) => {
                            eprintln!("tts-box: {err}");
                            self.finish(1);
                        }
                    }
                } else {
                    let map = self.mem_kv.entry(store_name).or_default();
                    let old_v = map.get(key).map(String::len);
                    let existed = old_v.is_some();
                    if !existed && (map.len() as u64) >= max_keys {
                        return Err("quota_exceeded");
                    }
                    let store_bytes: u64 =
                        map.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum();
                    let old_entry = old_v.map_or(0, |vl| (key.len() + vl) as u64);
                    let new_entry = (key.len() + val.len()) as u64;
                    if store_bytes
                        .saturating_sub(old_entry)
                        .saturating_add(new_entry)
                        > max_total_bytes
                    {
                        return Err("quota_exceeded");
                    }
                    map.insert(key.to_string(), val.to_string());
                    (existed, old_entry, new_entry)
                };
                self.kv_bytes = self
                    .kv_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(new_bytes);
                Ok(format!(r#""ok":{{"existed":{existed}}}"#))
            }
            "delete" => {
                no_extra_fields(call, &["key"])?;
                let key = kv_key(call)?;
                let freed = if let Some(wal) = self.wal.as_mut() {
                    match wal.kv_delete(&store_name, key) {
                        Ok(v) => v,
                        Err(err) => {
                            eprintln!("tts-box: {err}");
                            self.finish(1);
                        }
                    }
                } else {
                    self.mem_kv
                        .get_mut(&store_name)
                        .and_then(|m| m.remove(key))
                        .map(|v| (key.len() + v.len()) as u64)
                };
                let existed = if let Some(bytes) = freed {
                    self.kv_bytes = self.kv_bytes.saturating_sub(bytes);
                    true
                } else {
                    false
                };
                Ok(format!(r#""ok":{{"existed":{existed}}}"#))
            }
            "list" => {
                no_extra_fields(call, &["prefix", "limit"])?;
                let prefix = match call.get("prefix") {
                    None => "",
                    Some(v) => v.text().ok_or("bad_request")?,
                };
                if prefix.len() > MAX_KV_KEY_BYTES {
                    return Err("key_too_long");
                }
                let limit = match call.get("limit") {
                    None => DEFAULT_KV_LIST_LIMIT,
                    Some(v) => v
                        .whole()
                        .filter(|&n| (1..=MAX_KV_LIST_LIMIT).contains(&n))
                        .ok_or("bad_request")? as usize,
                };
                let keys = if let Some(wal) = self.wal.as_ref() {
                    match wal.kv_list(&store_name, prefix, limit) {
                        Ok(ks) => ks,
                        Err(err) => {
                            eprintln!("tts-box: {err}");
                            self.finish(1);
                        }
                    }
                } else if let Some(map) = self.mem_kv.get(&store_name) {
                    let start = if prefix.is_empty() {
                        Bound::Unbounded
                    } else {
                        Bound::Included(prefix)
                    };
                    let upper = (!prefix.is_empty())
                        .then(|| prefix_upper_bound(prefix))
                        .flatten();
                    let end = match upper.as_deref() {
                        Some(u) => Bound::Excluded(u),
                        None => Bound::Unbounded,
                    };
                    map.range::<str, _>((start, end))
                        .take(limit)
                        .map(|(k, _)| k.clone())
                        .collect()
                } else {
                    Vec::new()
                };
                let items = keys.iter().map(|k| quoted(k)).collect::<Vec<_>>().join(",");
                Ok(format!(r#""ok":{{"keys":[{items}]}}"#))
            }
            _ => Err("bad_request"),
        }
    }

    pub(super) fn kv_call(&mut self, frame: FrameId, call: &Json) {
        const ALLOWED: [&str; 7] = ["store", "op", "key", "value", "prefix", "limit", "tag"];
        let Some(actor_id) = self.router.frame(frame).map(|f| f.actor) else {
            return;
        };
        let parsed = (matches!(call.kind, Kind::Object(_))
            && call
                .entries()
                .iter()
                .all(|(k, _)| ALLOWED.contains(&k.as_str())))
        .then(|| {
            let store = call.get("store")?.text()?;
            let op = call.get("op")?.text()?;
            let tag = call.get("tag").filter(|t| valid_tag(t))?;
            Some((store, op, tag.raw))
        })
        .flatten();
        let Some((store_name, op, tag_raw)) = parsed else {
            return self.fail_frame(frame, "bad_return");
        };
        self.kv_ops_total += 1;
        let granted = self.router.actor_kv(&self.manifest, actor_id);
        let Some(&store_idx) = granted
            .iter()
            .find(|&&idx| self.manifest.kv[idx].name == store_name)
        else {
            return self.crossing_answer("kv", frame, tag_raw, r#""error":"denied""#, false);
        };
        match self.execute_kv(store_idx, op, call) {
            Ok(body) => self.crossing_answer("kv", frame, tag_raw, &body, true),
            Err(code) => {
                self.crossing_answer("kv", frame, tag_raw, &format!(r#""error":"{code}""#), false)
            }
        }
    }

    fn execute_crypto(
        &self,
        actor_id: usize,
        op: &str,
        call: &Json,
    ) -> Result<String, &'static str> {
        let find_grant = |key_name: &str| {
            let granted = self.router.actor_crypto(&self.manifest, actor_id);
            granted
                .iter()
                .find(|&&idx| self.manifest.crypto[idx].name == key_name)
                .map(|&idx| &self.manifest.crypto[idx])
                .ok_or("denied")
        };
        match op {
            "sha256" => {
                no_extra_fields(call, &["data"])?;
                let data = crypto_str(call, "data")?;
                let digest = sha256_pair(data.as_bytes(), &[]);
                Ok(format_digest(&digest))
            }
            "ctEqual" => {
                no_extra_fields(call, &["a", "b"])?;
                let a = crypto_str(call, "a")?;
                let b = crypto_str(call, "b")?;
                let valid = ct_eq(a.as_bytes(), b.as_bytes());
                Ok(format!(r#""ok":{{"valid":{valid}}}"#))
            }
            "hmacSign" => {
                no_extra_fields(call, &["key", "data"])?;
                let key_name = crypto_str(call, "key")?;
                let data = crypto_str(call, "data")?;
                let grant = find_grant(key_name)?;
                let mac = hmac_sha256(grant.secret.as_bytes(), data.as_bytes());
                Ok(format_digest(&mac))
            }
            "hmacVerify" => {
                no_extra_fields(call, &["key", "data", "signature", "encoding"])?;
                let key_name = crypto_str(call, "key")?;
                let data = crypto_str(call, "data")?;
                let sig = crypto_str(call, "signature")?;
                let is_b64 = match call.get("encoding") {
                    None => false,
                    Some(v) => match v.text() {
                        Some("hex") => false,
                        Some("base64") => true,
                        _ => return Err("bad_request"),
                    },
                };
                let grant = find_grant(key_name)?;
                let decoded = if is_b64 {
                    decode_base64_32(sig)
                } else {
                    decode_hex_32(sig)
                };
                let valid = match decoded {
                    None => false,
                    Some(provided) => {
                        let ok_cur = ct_eq(
                            &provided,
                            &hmac_sha256(grant.secret.as_bytes(), data.as_bytes()),
                        );
                        let ok_prev = grant.prev_secret.as_deref().is_some_and(|prev| {
                            ct_eq(&provided, &hmac_sha256(prev.as_bytes(), data.as_bytes()))
                        });
                        black_box(ok_cur) | black_box(ok_prev)
                    }
                };
                Ok(format!(r#""ok":{{"valid":{valid}}}"#))
            }
            _ => Err("bad_request"),
        }
    }

    pub(super) fn crypto_call(&mut self, frame: FrameId, call: &Json) {
        const ALLOWED: [&str; 8] = [
            "op",
            "data",
            "a",
            "b",
            "key",
            "signature",
            "encoding",
            "tag",
        ];
        let Some(actor_id) = self.router.frame(frame).map(|f| f.actor) else {
            return;
        };
        let parsed = (matches!(call.kind, Kind::Object(_))
            && call
                .entries()
                .iter()
                .all(|(k, _)| ALLOWED.contains(&k.as_str())))
        .then(|| {
            let op = call.get("op")?.text()?;
            let tag = call.get("tag").filter(|t| valid_tag(t))?;
            Some((op, tag.raw))
        })
        .flatten();
        let Some((op, tag_raw)) = parsed else {
            return self.fail_frame(frame, "bad_return");
        };
        self.crypto_ops_total += 1;
        match self.execute_crypto(actor_id, op, call) {
            Ok(body) => self.crossing_answer("crypto", frame, tag_raw, &body, true),
            Err(code) => self.crossing_answer(
                "crypto",
                frame,
                tag_raw,
                &format!(r#""error":"{code}""#),
                false,
            ),
        }
    }
}
