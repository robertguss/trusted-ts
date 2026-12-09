//! Ed25519 keygen, signing, and verification primitives for `tts-box attest` (`contract/boxes.md` §3.12).

use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::crypto::ring::{default_provider, sign::any_eddsa_type};
use rustls::sign::SigningKey;
use rustls_pki_types::PrivatePkcs8KeyDer;
use tts_kernel::crypto::{decode_base64_strict, encode_base64};

use super::super::json::quoted;

const SIGN_DOMAIN: &[u8] = b"tts-proof-attestation-v1\0";
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub(super) fn signing_key_from_seed(seed: &[u8; 32]) -> Result<Arc<dyn SigningKey>, String> {
    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
    pkcs8.extend_from_slice(seed);
    let der = PrivatePkcs8KeyDer::from(pkcs8);
    any_eddsa_type(&der).map_err(|e| format!("attest: invalid Ed25519 signing key: {e}"))
}

pub(super) fn pubkey_from_signing_key(sk: &dyn SigningKey) -> Result<[u8; 32], String> {
    let spki = sk
        .public_key()
        .ok_or_else(|| "attest: Ed25519 key did not expose public key".to_string())?;
    let raw = spki
        .as_ref()
        .strip_prefix(&ED25519_SPKI_PREFIX)
        .filter(|b| b.len() == 32)
        .ok_or_else(|| "attest: unexpected Ed25519 SPKI encoding".to_string())?;
    let mut out = [0u8; 32];
    out.copy_from_slice(raw);
    Ok(out)
}

pub(super) fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> Result<[u8; 64], String> {
    let sk = signing_key_from_seed(seed)?;
    let signer = sk
        .choose_scheme(&[SignatureScheme::ED25519])
        .ok_or_else(|| "attest: Ed25519 signing scheme unavailable".to_string())?;
    let sig = signer
        .sign(message)
        .map_err(|e| format!("attest: Ed25519 sign failed: {e}"))?;
    let sig_arr: [u8; 64] = sig
        .try_into()
        .map_err(|_| "attest: unexpected Ed25519 signature length".to_string())?;
    Ok(sig_arr)
}

pub(super) fn ed25519_verify(pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let provider = default_provider();
    let Some((_, algs)) = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ED25519)
    else {
        return false;
    };
    algs.iter()
        .any(|alg| alg.verify_signature(pubkey, message, signature).is_ok())
}

pub(super) fn verify_any_ed25519(
    pubkeys: &[[u8; 32]],
    message: &[u8],
    signature: &[u8; 64],
) -> bool {
    pubkeys
        .iter()
        .any(|pk| ed25519_verify(pk, message, signature))
}

pub(super) fn decode_32b_key(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = decode_base64_strict(raw)
        .ok_or_else(|| format!("attest: {label} is not valid strict base64"))?;
    bytes
        .try_into()
        .map_err(|_| format!("attest: {label} must decode to exactly 32 bytes"))
}

pub(super) fn signing_input(canonical_payload: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGN_DOMAIN.len() + canonical_payload.len());
    msg.extend_from_slice(SIGN_DOMAIN);
    msg.extend_from_slice(canonical_payload.as_bytes());
    msg
}

pub(super) fn run_keygen() -> Result<String, String> {
    let mut seed = [0u8; 32];
    default_provider()
        .secure_random
        .fill(&mut seed)
        .map_err(|_| "attest: secure random source failed".to_string())?;
    let sk = signing_key_from_seed(&seed)?;
    let pk = pubkey_from_signing_key(sk.as_ref())?;
    let out = format!(
        r#"{{"signingKey":{},"publicKey":{}}}"#,
        quoted(&encode_base64(&seed)),
        quoted(&encode_base64(&pk)),
    );
    seed.fill(0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_roundtrip_and_tamper_rejection() {
        let mut seed = [7u8; 32];
        let sk = signing_key_from_seed(&seed).unwrap();
        let pk = pubkey_from_signing_key(sk.as_ref()).unwrap();
        let msg = signing_input(r#"{"format":"tts-proof-attestation-v1"}"#);
        let sig = ed25519_sign(&seed, &msg).unwrap();
        assert!(ed25519_verify(&pk, &msg, &sig));

        let mut bad_msg = msg.clone();
        bad_msg[0] ^= 1;
        assert!(!ed25519_verify(&pk, &bad_msg, &sig));

        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(!ed25519_verify(&pk, &msg, &bad_sig));

        let mut bad_pk = pk;
        bad_pk[0] ^= 1;
        assert!(!ed25519_verify(&bad_pk, &msg, &sig));
        assert!(decode_32b_key("not!!base64", "k").is_err());
        assert!(decode_32b_key("AAAA", "k").is_err());
        seed.fill(0);
    }
}
