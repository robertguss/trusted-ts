use rustls::crypto::cipher::{InboundOpaqueMessage, OutboundPlainMessage, Tls13AeadAlgorithm};
use rustls::crypto::ring::{cipher_suite::TLS13_AES_256_GCM_SHA384, default_provider};
use rustls::{ContentType, ProtocolVersion};
use tts_kernel::crypto::{decode_base64_strict, encode_base64, hmac_sha256};
use tts_wal::KvCodec;

use super::super::config::network_config::KvStoreSpec;

const CHUNK: usize = 16_384;
const OVERHEAD: usize = 17;
const SALT_LEN: usize = 32;
const HEADER_LEN: usize = SALT_LEN + 8;
const VERSION: ProtocolVersion = ProtocolVersion::TLSv1_2;

pub(super) struct StoreCodec<T>(pub T);

fn cipher() -> &'static dyn Tls13AeadAlgorithm {
    TLS13_AES_256_GCM_SHA384
        .tls13()
        .expect("the AES-256-GCM cipher suite uses TLS 1.3")
        .aead_alg
}

fn record_key(store: &str, key: &[u8; 32], header: &[u8]) -> [u8; 32] {
    let mut context = Vec::with_capacity(16 + store.len() + header.len());
    context.extend_from_slice(b"tts-box kv v29\0");
    context.extend_from_slice(store.as_bytes());
    context.extend_from_slice(header);
    hmac_sha256(key, &context)
}

fn seal(store: &str, key: &[u8; 32], value: &str) -> Result<String, String> {
    let mut bytes = vec![0; HEADER_LEN];
    default_provider()
        .secure_random
        .fill(&mut bytes[..SALT_LEN])
        .map_err(|_| "kv encryption: random source failed".to_string())?;
    bytes[SALT_LEN..].copy_from_slice(&(value.len() as u64).to_be_bytes());
    let mut encrypter = cipher().encrypter(record_key(store, key, &bytes).into(), [0; 12].into());
    let value = value.as_bytes();
    for (seq, chunk) in value
        .chunks(CHUNK)
        .chain(value.is_empty().then_some(value))
        .enumerate()
    {
        let msg = OutboundPlainMessage {
            typ: ContentType::ApplicationData,
            version: VERSION,
            payload: chunk.into(),
        };
        let record = encrypter
            .encrypt(msg, seq as u64)
            .map_err(|e| format!("kv encryption: {e}"))?;
        bytes.extend_from_slice(record.payload.as_ref());
    }
    Ok(encode_base64(&bytes))
}

fn unseal(store: &str, key: &[u8; 32], value: &str) -> Result<String, String> {
    let invalid = || "kv encryption: invalid stored ciphertext".to_string();
    let mut bytes = decode_base64_strict(value).ok_or_else(invalid)?;
    let (header, payload) = bytes.split_at_mut_checked(HEADER_LEN).ok_or_else(invalid)?;
    let len = u64::from_be_bytes(header[SALT_LEN..].try_into().map_err(|_| invalid())?);
    let len = usize::try_from(len).map_err(|_| invalid())?;
    if len.checked_add(len.div_ceil(CHUNK).max(1).saturating_mul(OVERHEAD)) != Some(payload.len()) {
        return Err(invalid());
    }
    let mut decrypter = cipher().decrypter(record_key(store, key, header).into(), [0; 12].into());
    let mut plain = Vec::with_capacity(len);
    for (seq, chunk) in payload.chunks_mut(CHUNK + OVERHEAD).enumerate() {
        let msg = InboundOpaqueMessage::new(ContentType::ApplicationData, VERSION, chunk);
        let record = decrypter.decrypt(msg, seq as u64).map_err(|_| invalid())?;
        plain.extend_from_slice(record.payload);
    }
    String::from_utf8(plain).map_err(|_| invalid())
}

impl<T: AsRef<[KvStoreSpec]>> StoreCodec<T> {
    fn key(&self, store: &str) -> Option<&[u8; 32]> {
        self.0
            .as_ref()
            .iter()
            .find(|s| s.name == store)?
            .key
            .as_ref()
            .map(|key| &key.0)
    }
}

impl<T: AsRef<[KvStoreSpec]>> KvCodec for StoreCodec<T> {
    fn encode(&self, store: &str, value: &str) -> Result<String, String> {
        self.key(store)
            .map_or_else(|| Ok(value.into()), |key| seal(store, key, value))
    }

    fn decode(&self, store: &str, value: &str) -> Result<String, String> {
        self.key(store)
            .map_or_else(|| Ok(value.into()), |key| unseal(store, key, value))
    }
}
