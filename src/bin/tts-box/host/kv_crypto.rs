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
    format!(
        r#""ok":{{"hex":"{hex}","base64":"{}"}}"#,
        encode_base64(bytes)
    )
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
        Err("bad_request")
    } else if key.len() > MAX_KV_KEY_BYTES {
        Err("key_too_long")
    } else {
        Ok(key)
    }
}

fn crypto_str<'a>(call: &'a Json<'a>, field: &str) -> Result<&'a str, &'static str> {
    call.get(field)
        .and_then(Json::text)
        .filter(|s| s.len() <= MAX_CRYPTO_INPUT_BYTES)
        .ok_or("bad_request")
}

fn parse_call<'a>(call: &'a Json<'a>, allowed: &[&str]) -> Option<(&'a str, &'a str)> {
    if !matches!(call.kind, Kind::Object(_))
        || call
            .entries()
            .iter()
            .any(|(k, _)| !allowed.contains(&k.as_str()))
    {
        return None;
    }
    Some((
        call.get("op")?.text()?,
        call.get("tag").filter(|t| valid_tag(t))?.raw,
    ))
}

impl Host {
    fn wal_or_exit<T>(&mut self, res: Result<T, String>) -> T {
        match res {
            Ok(v) => v,
            Err(err) => {
                eprintln!("tts-box: {err}");
                self.finish(1);
            }
        }
    }

    fn crossing_res(
        &mut self,
        kind: &'static str,
        frame: FrameId,
        tag: &str,
        res: Result<String, &'static str>,
    ) {
        match res {
            Ok(body) => self.crossing_answer(kind, frame, tag, &body, true),
            Err(c) => self.crossing_answer(kind, frame, tag, &format!(r#""error":"{c}""#), false),
        }
    }

    fn execute_kv(
        &mut self,
        store_idx: usize,
        op: &str,
        call: &Json,
    ) -> Result<String, &'static str> {
        let spec = self.manifest.kv[store_idx].clone();
        let store = &spec.name;
        match op {
            "get" => {
                no_extra_fields(call, &["key"])?;
                let key = kv_key(call)?;
                let val = match self.wal.as_ref() {
                    Some(wal) => {
                        let r = wal.kv_get(store, key);
                        self.wal_or_exit(r)
                    }
                    None => self.mem_kv.get(store).and_then(|m| m.get(key)).cloned(),
                };
                Ok(val.map_or_else(
                    || r#""ok":{"value":null}"#.into(),
                    |v| format!(r#""ok":{{"value":{}}}"#, quoted(&v)),
                ))
            }
            "put" => {
                no_extra_fields(call, &["key", "value"])?;
                let key = kv_key(call)?;
                let val = call
                    .get("value")
                    .and_then(Json::text)
                    .ok_or("bad_request")?;
                if val.len() > spec.max_value_bytes {
                    return Err("value_too_large");
                }
                let (existed, old_b, new_b) = match self.wal.as_mut() {
                    Some(wal) => {
                        let r = wal.kv_put(store, key, val, spec.max_keys, spec.max_total_bytes);
                        self.wal_or_exit(r)?
                    }
                    None => {
                        let map = self.mem_kv.entry(store.clone()).or_default();
                        let old_v = map.get(key).map(String::len);
                        let existed = old_v.is_some();
                        let cur_b: u64 = map.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum();
                        let old_e = old_v.map_or(0, |vl| (key.len() + vl) as u64);
                        let new_e = (key.len() + val.len()) as u64;
                        if (!existed && map.len() as u64 >= spec.max_keys)
                            || cur_b.saturating_sub(old_e).saturating_add(new_e)
                                > spec.max_total_bytes
                        {
                            return Err("quota_exceeded");
                        }
                        map.insert(key.into(), val.into());
                        (existed, old_e, new_e)
                    }
                };
                self.kv_bytes = self.kv_bytes.saturating_sub(old_b).saturating_add(new_b);
                Ok(format!(r#""ok":{{"existed":{existed}}}"#))
            }
            "delete" => {
                no_extra_fields(call, &["key"])?;
                let key = kv_key(call)?;
                let freed = match self.wal.as_mut() {
                    Some(wal) => {
                        let r = wal.kv_delete(store, key);
                        self.wal_or_exit(r)
                    }
                    None => self
                        .mem_kv
                        .get_mut(store)
                        .and_then(|m| m.remove(key))
                        .map(|v| (key.len() + v.len()) as u64),
                };
                let existed = freed.is_some();
                if let Some(bytes) = freed {
                    self.kv_bytes = self.kv_bytes.saturating_sub(bytes);
                }
                Ok(format!(r#""ok":{{"existed":{existed}}}"#))
            }
            "list" => {
                no_extra_fields(call, &["prefix", "limit"])?;
                let prefix = call
                    .get("prefix")
                    .map_or(Ok(""), |v| v.text().ok_or("bad_request"))?;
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
                let keys = match self.wal.as_ref() {
                    Some(wal) => {
                        let r = wal.kv_list(store, prefix, limit);
                        self.wal_or_exit(r)
                    }
                    None => self.mem_kv.get(store).map_or_else(Vec::new, |map| {
                        let start = if prefix.is_empty() {
                            Bound::Unbounded
                        } else {
                            Bound::Included(prefix)
                        };
                        let upper = (!prefix.is_empty())
                            .then(|| prefix_upper_bound(prefix))
                            .flatten();
                        let end = upper.as_deref().map_or(Bound::Unbounded, Bound::Excluded);
                        map.range::<str, _>((start, end))
                            .take(limit)
                            .map(|(k, _)| k.clone())
                            .collect()
                    }),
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
        let Some(((op, tag), store)) =
            parse_call(call, &ALLOWED).and_then(|p| Some((p, call.get("store")?.text()?)))
        else {
            return self.fail_frame(frame, "bad_return");
        };
        self.kv_ops_total += 1;
        let res = match self
            .router
            .actor_kv(&self.manifest, actor_id)
            .iter()
            .find(|&&i| self.manifest.kv[i].name == store)
        {
            Some(&idx) => self.execute_kv(idx, op, call),
            None => Err("denied"),
        };
        self.crossing_res("kv", frame, tag, res);
    }

    fn execute_crypto(
        &self,
        actor_id: usize,
        op: &str,
        call: &Json,
    ) -> Result<String, &'static str> {
        let find_grant = |key_name: &str| {
            self.router
                .actor_crypto(&self.manifest, actor_id)
                .iter()
                .find(|&&i| self.manifest.crypto[i].name == key_name)
                .map(|&i| &self.manifest.crypto[i])
                .ok_or("denied")
        };
        match op {
            "sha256" => {
                no_extra_fields(call, &["data"])?;
                Ok(format_digest(&sha256_pair(
                    crypto_str(call, "data")?.as_bytes(),
                    &[],
                )))
            }
            "ctEqual" => {
                no_extra_fields(call, &["a", "b"])?;
                let valid = ct_eq(
                    crypto_str(call, "a")?.as_bytes(),
                    crypto_str(call, "b")?.as_bytes(),
                );
                Ok(format!(r#""ok":{{"valid":{valid}}}"#))
            }
            "hmacSign" => {
                no_extra_fields(call, &["key", "data"])?;
                let (key_name, data) = (crypto_str(call, "key")?, crypto_str(call, "data")?);
                let grant = find_grant(key_name)?;
                Ok(format_digest(&hmac_sha256(
                    grant.secret.as_bytes(),
                    data.as_bytes(),
                )))
            }
            "hmacVerify" => {
                no_extra_fields(call, &["key", "data", "signature", "encoding"])?;
                let (key_name, data, sig) = (
                    crypto_str(call, "key")?,
                    crypto_str(call, "data")?,
                    crypto_str(call, "signature")?,
                );
                let is_b64 = match call.get("encoding").map(Json::text) {
                    None | Some(Some("hex")) => false,
                    Some(Some("base64")) => true,
                    _ => return Err("bad_request"),
                };
                let grant = find_grant(key_name)?;
                let decoded = if is_b64 {
                    decode_base64_32(sig)
                } else {
                    decode_hex_32(sig)
                };
                let valid = decoded.is_some_and(|provided| {
                    let ok_cur = ct_eq(
                        &provided,
                        &hmac_sha256(grant.secret.as_bytes(), data.as_bytes()),
                    );
                    let ok_prev = grant.prev_secret.as_deref().is_some_and(|p| {
                        ct_eq(&provided, &hmac_sha256(p.as_bytes(), data.as_bytes()))
                    });
                    black_box(ok_cur) | black_box(ok_prev)
                });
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
        let Some((op, tag)) = parse_call(call, &ALLOWED) else {
            return self.fail_frame(frame, "bad_return");
        };
        self.crypto_ops_total += 1;
        let res = self.execute_crypto(actor_id, op, call);
        self.crossing_res("crypto", frame, tag, res);
    }
}
