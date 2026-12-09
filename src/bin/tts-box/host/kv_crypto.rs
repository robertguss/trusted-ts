//! Host-mediated durable KV (`kv[]`) and edge-isolated cryptography (`crypto[]`) (`contract/boxes.md` §6.3, §6.8).

use std::hint::black_box;

use tts_kernel::crypto::{
    ct_eq, decode_base64_32, decode_hex_32, encode_base64, hmac_sha256, sha256_pair,
};

use super::super::json::{Json, Kind};
use super::super::router::{ActorId, FrameId};
use super::calls::valid_tag;
use super::core::{Host, PreparedKv};
use tts_wal::{
    KvCondition, KvOperation, KvRequest, KvWrite, PendingKvOp, PendingKvOutcome, kv_now_ms,
};

use super::kv_seal::StoreCodec;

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

fn parse_call<'a>(
    call: &'a Json<'a>,
    allowed: &[&str],
    require_tag: bool,
) -> Option<(&'a str, &'a str)> {
    if !matches!(call.kind, Kind::Object(_))
        || call
            .entries()
            .iter()
            .any(|(k, _)| !allowed.contains(&k.as_str()) || (!require_tag && k == "tag"))
    {
        return None;
    }
    let tag = if require_tag {
        call.get("tag").filter(|t| valid_tag(t))?.raw
    } else {
        r#""cm""#
    };
    Some((call.get("op")?.text()?, tag))
}

impl Host {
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

    pub(super) fn prepare_kv_call(&self, actor_id: ActorId, call: &Json) -> PreparedKv {
        let grants = self.router.actor_kv(&self.manifest, actor_id);
        self.prepare_kv_for_grants(grants, call, true)
    }

    pub(super) fn prepare_kv_for_grants(
        &self,
        grants: &[usize],
        call: &Json,
        require_tag: bool,
    ) -> PreparedKv {
        const ALLOWED: [&str; 10] = [
            "store",
            "op",
            "key",
            "value",
            "expected",
            "ttlMs",
            "prefix",
            "limit",
            "includeValues",
            "tag",
        ];
        let Some(((op, tag), store_name)) = parse_call(call, &ALLOWED, require_tag)
            .and_then(|p| Some((p, call.get("store")?.text()?)))
        else {
            return PreparedKv::BadReturn;
        };
        let tag = tag.to_string();
        let Some(&store_idx) = grants
            .iter()
            .find(|&&i| self.manifest.kv[i].name == store_name)
        else {
            return PreparedKv::Denied { tag };
        };
        let spec = &self.manifest.kv[store_idx];
        let parsed: Result<KvOperation, &'static str> = (|| match op {
            "get" => {
                no_extra_fields(call, &["key"])?;
                Ok(KvOperation::Get(kv_key(call)?.into()))
            }
            "put" | "putIfAbsent" | "cas" => {
                let fields = if op == "cas" {
                    &["key", "value", "ttlMs", "expected"][..]
                } else {
                    &["key", "value", "ttlMs"][..]
                };
                no_extra_fields(call, fields)?;
                let value = call
                    .get("value")
                    .and_then(Json::text)
                    .ok_or("bad_request")?;
                if value.len() > spec.max_value_bytes {
                    return Err("value_too_large");
                }
                let condition = match op {
                    "put" => KvCondition::Always,
                    "putIfAbsent" => KvCondition::Absent,
                    _ => {
                        let expected = match call.get("expected").map(|v| &v.kind) {
                            Some(Kind::Null) => None,
                            Some(Kind::String(expected)) => Some(expected.clone()),
                            _ => return Err("invalid_request"),
                        };
                        KvCondition::Matches(expected)
                    }
                };
                let ttl_ms = call
                    .get("ttlMs")
                    .map(|ttl| match ttl.kind {
                        Kind::Number(n) if n.is_finite() && n >= 1.0 && n.fract() == 0.0 => {
                            Ok(n as i64)
                        }
                        _ => Err("invalid_request"),
                    })
                    .transpose()?;
                Ok(KvOperation::Write(KvWrite {
                    key: kv_key(call)?.into(),
                    value: value.into(),
                    condition,
                    ttl_ms,
                    max_keys: spec.max_keys,
                    max_total_bytes: spec.max_total_bytes,
                }))
            }
            "delete" => {
                no_extra_fields(call, &["key"])?;
                Ok(KvOperation::Delete(kv_key(call)?.into()))
            }
            "list" => {
                no_extra_fields(call, &["prefix", "limit", "includeValues"])?;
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
                let value_budget = match call.get("includeValues").map(|v| &v.kind) {
                    None | Some(Kind::Bool(false)) => None,
                    Some(Kind::Bool(true)) => Some(spec.max_read_bytes),
                    _ => return Err("invalid_request"),
                };
                Ok(KvOperation::List {
                    prefix: prefix.into(),
                    limit,
                    value_budget,
                })
            }
            _ => Err("bad_request"),
        })();
        match parsed {
            Ok(op) => PreparedKv::Op(KvRequest {
                store: spec.name.clone(),
                tag,
                op,
            }),
            Err(code) => PreparedKv::Error { tag, code },
        }
    }

    pub(super) fn deliver_kv_answer(&mut self, frame: FrameId, answer: &str) {
        let Some(json) = Json::parse(answer, self.manifest.depth) else {
            return self.fail_frame(frame, "too_large");
        };
        let Some(tag) = json.get("tag") else {
            return self.fail_frame(frame, "bad_return");
        };
        if let Some(ok) = json.get("ok") {
            self.crossing_answer("kv", frame, tag.raw, &format!(r#""ok":{}"#, ok.raw), true);
        } else if let Some(error) = json.get("error") {
            self.crossing_answer(
                "kv",
                frame,
                tag.raw,
                &format!(r#""error":{}"#, error.raw),
                false,
            );
        }
    }

    pub(super) fn refresh_kv_bytes(&mut self) {
        if self.wal.is_none() {
            self.kv_bytes = self.mem_kv.live_bytes(kv_now_ms());
        }
    }

    pub(super) fn kv_call(
        &mut self,
        frame: FrameId,
        call: &Json,
        durable: Option<(&mut tts_wal::WalStore, u64)>,
    ) {
        let Some((actor_id, workflow)) = self.router.frame(frame).map(|f| (f.actor, f.workflow_id))
        else {
            return;
        };
        let prepared = self.prepare_kv_call(actor_id, call);
        if !matches!(prepared, PreparedKv::BadReturn) {
            self.kv_ops_total += 1;
        }
        match prepared {
            PreparedKv::BadReturn => self.fail_frame(frame, "bad_return"),
            PreparedKv::Denied { tag } => self.crossing_res("kv", frame, &tag, Err("denied")),
            PreparedKv::Error { tag, code } => self.crossing_res("kv", frame, &tag, Err(code)),
            PreparedKv::Op(req) => {
                let codec = StoreCodec(self.manifest.kv.as_slice());
                let result = if let Some((wal, seq)) = durable {
                    wal.execute_kv_tail(workflow, seq, &req, &codec)
                } else {
                    match self
                        .mem_kv
                        .execute(&PendingKvOp::Request(req), kv_now_ms(), &codec)
                    {
                        Ok(PendingKvOutcome::Answer(a)) => Ok(a),
                        Ok(_) => Err("unexpected KV outcome".into()),
                        Err(e) => Err(e),
                    }
                };
                let answer = self.wal_or_exit(result);
                self.refresh_kv_bytes();
                self.deliver_kv_answer(frame, &answer);
            }
        }
    }

    fn execute_crypto_for_grants(
        &self,
        grants: &[usize],
        op: &str,
        call: &Json,
    ) -> Result<String, &'static str> {
        let find_grant = |key_name: &str| {
            grants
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
        let Some((op, tag)) = parse_call(call, &ALLOWED, true) else {
            return self.fail_frame(frame, "bad_return");
        };
        self.crypto_ops_total += 1;
        let grants = self.router.actor_crypto(&self.manifest, actor_id);
        let res = self.execute_crypto_for_grants(grants, op, call);
        self.crossing_res("crypto", frame, tag, res);
    }

    pub(super) fn crypto_call_codemode(&mut self, grants: &[usize], call: &Json) -> String {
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
        let Some((op, _)) = parse_call(call, &ALLOWED, false) else {
            return r#"{"error":"bad_request"}"#.to_string();
        };
        self.crypto_ops_total += 1;
        match self.execute_crypto_for_grants(grants, op, call) {
            Ok(body) => format!("{{{body}}}"),
            Err(code) => format!(r#"{{"error":"{code}"}}"#),
        }
    }
}
