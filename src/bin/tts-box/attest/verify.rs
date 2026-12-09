//! Fail-closed boot attestation verifier and canonical payload codec (`contract/boxes.md` §3.12).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};
use tts_kernel::crypto::{decode_base64_strict, sha256_hex};

use super::super::config::Manifest;
use super::super::json::quoted;
use super::super::listen::log::LogFormat;
use super::super::pkg::lockfile::{Failed, optional_app, optional_entry, read_regular};
use super::super::sandbox::path::beside;
use super::ed25519::{decode_32b_key, signing_input, verify_any_ed25519};

pub(super) const ATTEST_FORMAT: &str = "tts-proof-attestation-v1";
pub(super) const DEFAULT_SIGN_KEY_ENV: &str = "TTS_ATTEST_SIGNING_KEY";
pub(super) const DEFAULT_PUBKEY_ENV: &str = "TTS_ATTEST_PUBKEY";
pub(super) const DEFAULT_PREV_PUBKEY_ENV: &str = "TTS_ATTEST_PREV_PUBKEY";

#[derive(Clone, Debug)]
pub(crate) struct AttestConfig {
    pub(crate) file: PathBuf,
    pub(crate) pubkey_env: String,
    pub(crate) pubkey_file: Option<PathBuf>,
    pub(crate) prev_pubkey_env: String,
    pub(crate) prev_pubkey_explicit: bool,
}

impl AttestConfig {
    pub(crate) fn guarded_paths(&self) -> Vec<PathBuf> {
        let mut out = vec![self.file.clone()];
        if let Some(pk) = &self.pubkey_file {
            out.push(pk.clone());
        }
        out
    }
}

pub(crate) struct HostCliArgs {
    pub(crate) manifest: PathBuf,
    pub(crate) db: Option<PathBuf>,
    pub(crate) log_fmt: LogFormat,
    pub(crate) attest: Option<AttestConfig>,
}

pub(crate) fn parse_host_args(
    args: &[OsString],
    usage: &'static str,
) -> Result<HostCliArgs, &'static str> {
    let mut db = None;
    let mut log_fmt = None;
    let mut manifest = None;
    let mut require_attest: Option<PathBuf> = None;
    let mut pubkey_env: Option<String> = None;
    let mut pubkey_file: Option<PathBuf> = None;
    let mut prev_pubkey_env: Option<String> = None;

    for arg in args {
        let s = arg.to_str().ok_or(usage)?;
        if let Some(v) = s.strip_prefix("--db=") {
            if v.is_empty() || db.replace(PathBuf::from(v)).is_some() {
                return Err(usage);
            }
        } else if let Some(v) = s.strip_prefix("--log-format=") {
            if log_fmt
                .replace(LogFormat::from_flag(v).ok_or(usage)?)
                .is_some()
            {
                return Err(usage);
            }
        } else if let Some(v) = s.strip_prefix("--require-attest=") {
            if v.is_empty() || require_attest.replace(PathBuf::from(v)).is_some() {
                return Err(usage);
            }
        } else if let Some(v) = s.strip_prefix("--attest-pubkey-env=") {
            if v.is_empty() || pubkey_env.replace(v.to_string()).is_some() {
                return Err(usage);
            }
        } else if let Some(v) = s.strip_prefix("--attest-pubkey=") {
            if v.is_empty() || pubkey_file.replace(PathBuf::from(v)).is_some() {
                return Err(usage);
            }
        } else if let Some(v) = s.strip_prefix("--attest-prev-pubkey-env=") {
            if v.is_empty() || prev_pubkey_env.replace(v.to_string()).is_some() {
                return Err(usage);
            }
        } else if s.starts_with("--") || manifest.replace(PathBuf::from(s)).is_some() {
            return Err(usage);
        }
    }

    if pubkey_env.is_some() && pubkey_file.is_some() {
        return Err(usage);
    }
    let attest = match require_attest {
        Some(file) => Some(AttestConfig {
            file,
            pubkey_env: pubkey_env.unwrap_or_else(|| DEFAULT_PUBKEY_ENV.to_string()),
            pubkey_file,
            prev_pubkey_explicit: prev_pubkey_env.is_some(),
            prev_pubkey_env: prev_pubkey_env.unwrap_or_else(|| DEFAULT_PREV_PUBKEY_ENV.to_string()),
        }),
        None => {
            if pubkey_env.is_some() || pubkey_file.is_some() || prev_pubkey_env.is_some() {
                return Err(usage);
            }
            None
        }
    };
    Ok(HostCliArgs {
        manifest: manifest.ok_or(usage)?,
        db,
        log_fmt: log_fmt.unwrap_or_else(LogFormat::default_from_env),
        attest,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AttestedBox {
    pub(super) name: String,
    pub(super) lockfile: String,
    pub(super) stamp_sha256: String,
    pub(super) osv_packages: u64,
    pub(super) osv_advisories: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AttestedActor {
    pub(super) name: String,
    pub(super) taint_status: String,
    pub(super) taint_violations: u64,
    pub(super) obligations: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AttestationPayload {
    pub(super) format: String,
    pub(super) engine_commit: String,
    pub(super) z3_version: String,
    pub(super) unwind: u64,
    pub(super) verdict: String,
    pub(super) manifest_path: String,
    pub(super) manifest_sha256: String,
    pub(super) modules: BTreeMap<String, String>,
    pub(super) boxes: Vec<AttestedBox>,
    pub(super) actors: Vec<AttestedActor>,
}

#[derive(Clone, Debug)]
pub(crate) struct VerifiedAttestation {
    pub(crate) manifest_dir: PathBuf,
    pub(crate) manifest_sha256: String,
    pub(crate) manifest_raw: String,
    pub(super) modules: BTreeMap<String, String>,
    boxes: BTreeMap<String, (String, String)>,
    actors: BTreeSet<String>,
}

pub(super) fn render_canonical_payload(p: &AttestationPayload) -> String {
    let mut out = String::with_capacity(512);
    let _ = write!(
        out,
        r#"{{"format":{},"engineCommit":{},"z3Version":{},"unwind":{},"verdict":{},"manifest":{{"path":{},"sha256":{}}},"modules":{{"#,
        quoted(&p.format),
        quoted(&p.engine_commit),
        quoted(&p.z3_version),
        p.unwind,
        quoted(&p.verdict),
        quoted(&p.manifest_path),
        quoted(&p.manifest_sha256),
    );
    for (idx, (k, v)) in p.modules.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:{}", quoted(k), quoted(v));
    }
    out.push_str(r#"},"boxes":["#);
    for (idx, b) in p.boxes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            r#"{{"name":{},"lockfile":{},"stampSha256":{},"osv":{{"packages":{},"advisories":{}}}}}"#,
            quoted(&b.name),
            quoted(&b.lockfile),
            quoted(&b.stamp_sha256),
            b.osv_packages,
            b.osv_advisories,
        );
    }
    out.push_str(r#"],"actors":["#);
    for (idx, a) in p.actors.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            r#"{{"name":{},"taintStatus":{},"taintViolations":{},"obligations":["#,
            quoted(&a.name),
            quoted(&a.taint_status),
            a.taint_violations,
        );
        for (oi, (oname, ostatus)) in a.obligations.iter().enumerate() {
            if oi > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                r#"{{"name":{},"status":{}}}"#,
                quoted(oname),
                quoted(ostatus)
            );
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

pub(super) fn render_signed_attestation(payload: &AttestationPayload, sig_b64: &str) -> String {
    let canonical = render_canonical_payload(payload);
    format!(
        r#"{},"signature":{}}}"#,
        &canonical[..canonical.len() - 1],
        quoted(sig_b64)
    )
}

fn relative_path_from(base_dir: &Path, target: &Path) -> String {
    let base_comps: Vec<_> = base_dir.components().collect();
    let tgt_comps: Vec<_> = target.components().collect();
    let mut common = 0;
    while common < base_comps.len()
        && common < tgt_comps.len()
        && base_comps[common] == tgt_comps[common]
    {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..base_comps.len() {
        rel.push("..");
    }
    for c in &tgt_comps[common..] {
        rel.push(c.as_os_str());
    }
    rel.to_string_lossy().replace('\\', "/")
}

pub(crate) fn canonical_module_key(shown: &str, manifest_dir: &Path) -> String {
    let p = Path::new(shown);
    let abs = fs::canonicalize(p)
        .or_else(|_| std::path::absolute(p))
        .unwrap_or_else(|_| p.to_path_buf());
    relative_path_from(manifest_dir, &abs)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn recompute_installed_box_stamp(folder: &Path) -> Result<String, String> {
    let lock_path = folder.join("package-lock.json");
    let lock = read_regular(&lock_path).map_err(Failed::into_msg)?;
    let entry = optional_entry(folder).map_err(Failed::into_msg)?;
    let app_files = optional_app(folder, entry.allows_app()).map_err(Failed::into_msg)?;
    Ok(super::super::pkg::install::stamp(&lock, &entry, &app_files))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn recompute_installed_box_stamp(_folder: &Path) -> Result<String, String> {
    Err(super::super::pkg::lockfile::unsupported_sandbox("boxes"))
}

fn check_exact_keys(val: &JsonVal, expected: &[&str], place: &str) -> Result<(), String> {
    let JsonVal::Obj(entries) = val else {
        return Err(format!("attest: {place} must be a JSON object"));
    };
    if entries.len() != expected.len() {
        return Err(format!("attest: {place} has unexpected keys"));
    }
    let mut seen = BTreeSet::new();
    for (k, _) in entries {
        if !expected.contains(&k.as_str()) || !seen.insert(k.as_str()) {
            return Err(format!(
                "attest: {place} has unknown or duplicate key {k:?}"
            ));
        }
    }
    Ok(())
}

fn req_str_field<'a>(val: &'a JsonVal, key: &str, place: &str) -> Result<&'a str, String> {
    val.get(key)
        .and_then(JsonVal::as_str)
        .ok_or_else(|| format!("attest: {place} missing string field {key:?}"))
}

fn req_u64_field(val: &JsonVal, key: &str, place: &str) -> Result<u64, String> {
    val.get(key)
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| format!("attest: {place} missing integer field {key:?}"))
}

pub(super) fn parse_attestation_json(raw: &str) -> Result<(AttestationPayload, String), String> {
    let root = parse_json(raw).map_err(|e| format!("attest: malformed JSON: {e}"))?;
    check_exact_keys(
        &root,
        &[
            "format",
            "engineCommit",
            "z3Version",
            "unwind",
            "verdict",
            "manifest",
            "modules",
            "boxes",
            "actors",
            "signature",
        ],
        "root",
    )?;
    let manifest_obj = root.get("manifest").ok_or("attest: missing manifest")?;
    check_exact_keys(manifest_obj, &["path", "sha256"], "manifest")?;
    let modules_val = root.get("modules").ok_or("attest: missing modules")?;
    let JsonVal::Obj(mod_entries) = modules_val else {
        return Err("attest: modules must be an object".to_string());
    };
    let mut modules = BTreeMap::new();
    for (k, v) in mod_entries {
        let digest = v
            .as_str()
            .ok_or_else(|| format!("attest: module {k:?} hash must be a string"))?;
        if modules.insert(k.clone(), digest.to_string()).is_some() {
            return Err(format!("attest: duplicate module key {k:?}"));
        }
    }
    let boxes_arr = root
        .get("boxes")
        .and_then(JsonVal::as_arr)
        .ok_or("attest: boxes must be an array")?;
    let mut boxes = Vec::with_capacity(boxes_arr.len());
    for item in boxes_arr {
        check_exact_keys(item, &["name", "lockfile", "stampSha256", "osv"], "box")?;
        let osv = item.get("osv").ok_or("attest: box missing osv")?;
        check_exact_keys(osv, &["packages", "advisories"], "box.osv")?;
        boxes.push(AttestedBox {
            name: req_str_field(item, "name", "box")?.to_string(),
            lockfile: req_str_field(item, "lockfile", "box")?.to_string(),
            stamp_sha256: req_str_field(item, "stampSha256", "box")?.to_string(),
            osv_packages: req_u64_field(osv, "packages", "box.osv")?,
            osv_advisories: req_u64_field(osv, "advisories", "box.osv")?,
        });
    }
    let actors_arr = root
        .get("actors")
        .and_then(JsonVal::as_arr)
        .ok_or("attest: actors must be an array")?;
    let mut actors = Vec::with_capacity(actors_arr.len());
    for item in actors_arr {
        check_exact_keys(
            item,
            &["name", "taintStatus", "taintViolations", "obligations"],
            "actor",
        )?;
        let obs_arr = item
            .get("obligations")
            .and_then(JsonVal::as_arr)
            .ok_or("attest: actor obligations must be an array")?;
        let mut obligations = Vec::with_capacity(obs_arr.len());
        for ob in obs_arr {
            check_exact_keys(ob, &["name", "status"], "obligation")?;
            obligations.push((
                req_str_field(ob, "name", "obligation")?.to_string(),
                req_str_field(ob, "status", "obligation")?.to_string(),
            ));
        }
        actors.push(AttestedActor {
            name: req_str_field(item, "name", "actor")?.to_string(),
            taint_status: req_str_field(item, "taintStatus", "actor")?.to_string(),
            taint_violations: req_u64_field(item, "taintViolations", "actor")?,
            obligations,
        });
    }
    let payload = AttestationPayload {
        format: req_str_field(&root, "format", "root")?.to_string(),
        engine_commit: req_str_field(&root, "engineCommit", "root")?.to_string(),
        z3_version: req_str_field(&root, "z3Version", "root")?.to_string(),
        unwind: req_u64_field(&root, "unwind", "root")?,
        verdict: req_str_field(&root, "verdict", "root")?.to_string(),
        manifest_path: req_str_field(manifest_obj, "path", "manifest")?.to_string(),
        manifest_sha256: req_str_field(manifest_obj, "sha256", "manifest")?.to_string(),
        modules,
        boxes,
        actors,
    };
    let sig_b64 = req_str_field(&root, "signature", "root")?.to_string();
    Ok((payload, sig_b64))
}

fn load_verify_pubkeys(cfg: &AttestConfig) -> Result<Vec<[u8; 32]>, String> {
    let primary_raw = if let Some(path) = &cfg.pubkey_file {
        let bytes = read_regular(path).map_err(Failed::into_msg)?;
        std::str::from_utf8(&bytes)
            .map_err(|_| format!("attest: {}: not valid UTF-8", path.display()))?
            .trim()
            .to_string()
    } else {
        env::var(&cfg.pubkey_env).map_err(|_| {
            format!(
                "attest: verification public key env {} is not set",
                cfg.pubkey_env
            )
        })?
    };
    if primary_raw.is_empty() {
        return Err("attest: verification public key is empty".to_string());
    }
    let mut keys = vec![decode_32b_key(&primary_raw, "public key")?];
    match env::var(&cfg.prev_pubkey_env) {
        Ok(prev_raw) if !prev_raw.is_empty() => {
            keys.push(decode_32b_key(&prev_raw, &cfg.prev_pubkey_env)?);
        }
        _ if cfg.prev_pubkey_explicit => {
            return Err(format!(
                "attest: rotation public key env {} is not set or empty",
                cfg.prev_pubkey_env
            ));
        }
        _ => {}
    }
    Ok(keys)
}

pub(crate) fn verify_boot_attestation(
    cfg: &AttestConfig,
    manifest_path: &Path,
) -> Result<VerifiedAttestation, String> {
    let pubkeys = load_verify_pubkeys(cfg)?;
    let att_bytes = read_regular(&cfg.file).map_err(Failed::into_msg)?;
    let att_raw = std::str::from_utf8(&att_bytes)
        .map_err(|_| format!("attest: {}: not valid UTF-8", cfg.file.display()))?;
    let (payload, sig_b64) = parse_attestation_json(att_raw)?;
    let sig_vec = decode_base64_strict(&sig_b64)
        .ok_or_else(|| "attest: signature is not valid strict base64".to_string())?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "attest: signature must decode to exactly 64 bytes".to_string())?;

    let expected_full = render_signed_attestation(&payload, &sig_b64);
    let trimmed = att_raw.strip_suffix('\n').unwrap_or(att_raw);
    if trimmed != expected_full {
        return Err("attest: proof.att.json is not in canonical format".to_string());
    }
    let canonical_payload = render_canonical_payload(&payload);
    let msg = signing_input(&canonical_payload);
    if !verify_any_ed25519(&pubkeys, &msg, &sig_bytes) {
        return Err("attest: Ed25519 signature verification failed".to_string());
    }
    if payload.format != ATTEST_FORMAT {
        return Err(format!("attest: unsupported format {:?}", payload.format));
    }
    if payload.engine_commit != env!("TTS_COMMIT") {
        return Err(format!(
            "attest: engineCommit {} does not match binary {}",
            payload.engine_commit,
            env!("TTS_COMMIT")
        ));
    }
    if payload.verdict != "VERIFIED" {
        return Err(format!(
            "attest: verdict {:?} is not VERIFIED",
            payload.verdict
        ));
    }
    let mut actors = BTreeSet::new();
    for actor in &payload.actors {
        if actor.taint_status != "PASS" || actor.taint_violations != 0 {
            return Err(format!(
                "attest: actor {} does not have clean taint audit",
                actor.name
            ));
        }
        if actor.obligations.is_empty() || !actor.obligations.iter().all(|(_, st)| st == "VERIFIED")
        {
            return Err(format!(
                "attest: actor {} has unverified proof obligations",
                actor.name
            ));
        }
        if !actors.insert(actor.name.clone()) {
            return Err(format!("attest: duplicate actor {:?}", actor.name));
        }
    }
    let mut boxes = BTreeMap::new();
    for b in &payload.boxes {
        if b.osv_advisories != 0 {
            return Err(format!(
                "attest: box {} has {} OSV advisories",
                b.name, b.osv_advisories
            ));
        }
        if b.lockfile.is_empty() || b.lockfile != b.stamp_sha256 {
            return Err(format!(
                "attest: box {} lockfile and stampSha256 mismatch",
                b.name
            ));
        }
        if boxes
            .insert(b.name.clone(), (b.lockfile.clone(), b.stamp_sha256.clone()))
            .is_some()
        {
            return Err(format!("attest: duplicate box {:?}", b.name));
        }
    }
    let canon_manifest =
        fs::canonicalize(manifest_path).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let manifest_bytes =
        fs::read(&canon_manifest).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let actual_manifest_sha = sha256_hex(&manifest_bytes);
    if actual_manifest_sha != payload.manifest_sha256 {
        return Err(format!(
            "attest: manifest {} sha256 {actual_manifest_sha} != attested {}",
            manifest_path.display(),
            payload.manifest_sha256
        ));
    }
    let manifest_raw = String::from_utf8(manifest_bytes)
        .map_err(|_| format!("attest: {}: not valid UTF-8", manifest_path.display()))?;
    let manifest_dir = canon_manifest
        .parent()
        .ok_or_else(|| format!("{}: missing parent directory", manifest_path.display()))?
        .to_path_buf();
    Ok(VerifiedAttestation {
        manifest_dir,
        manifest_sha256: payload.manifest_sha256,
        manifest_raw,
        modules: payload.modules,
        boxes,
        actors,
    })
}

impl VerifiedAttestation {
    pub(crate) fn verify_manifest_boxes_and_actors(
        &self,
        manifest: &Manifest,
    ) -> Result<(), String> {
        let actual_actors: BTreeSet<String> = manifest
            .processes
            .iter()
            .map(|p| p.name.clone())
            .chain(manifest.pools.iter().map(|p| p.name.clone()))
            .collect();
        if actual_actors != self.actors {
            return Err("attest: manifest actors do not match attested actors".to_string());
        }
        if manifest.boxes.len() != self.boxes.len() {
            return Err("attest: manifest boxes count does not match attestation".to_string());
        }
        for bx in &manifest.boxes {
            let Some((att_lock, att_stamp)) = self.boxes.get(&bx.name) else {
                return Err(format!("attest: box {:?} is not attested", bx.name));
            };
            let recomputed = recompute_installed_box_stamp(&bx.folder)?;
            let stamp_path = beside(&bx.folder, ".stamp");
            let stamp_raw = fs::read_to_string(&stamp_path)
                .map_err(|e| format!("attest: {}: {e}", stamp_path.display()))?;
            if stamp_raw.strip_suffix('\n') != Some(recomputed.as_str()) {
                return Err(format!(
                    "attest: box {:?} installed folder contents do not match .stamp",
                    bx.name
                ));
            }
            if recomputed != bx.lockfile || recomputed != *att_lock || recomputed != *att_stamp {
                return Err(format!(
                    "attest: box {:?} recomputed stamp {recomputed} does not match attestation",
                    bx.name
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn verify_compiled_modules(
        &self,
        compiled_modules: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        if compiled_modules != &self.modules {
            return Err(
                "attest: compiled module sources do not match attested module SHA-256 digests"
                    .to_string(),
            );
        }
        Ok(())
    }
}
