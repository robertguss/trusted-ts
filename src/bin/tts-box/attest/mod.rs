//! Cryptographic Ed25519 proof attestations (`tts-box attest` and `--require-attest`, `contract/boxes.md` §3.12).

mod ed25519;
mod generate;
mod verify;

pub(crate) use self::generate::cli;
pub(crate) use self::verify::{
    AttestConfig, VerifiedAttestation, canonical_module_key, parse_host_args,
    verify_boot_attestation,
};
