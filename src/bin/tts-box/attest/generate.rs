//! Cryptographic attestation generator (`tts-box attest`, `contract/boxes.md` §3.12).

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use tts_engine::compiler::{compile_file_with_meta, typecheck_files};
use tts_engine::sim::manifest_spec::load_manifest_spec;
use tts_kernel::crypto::{encode_base64, sha256_hex};
use tts_kernel::names::Names;
use tts_kernel::region::{self, RESERVE};
use tts_prove::smt::find_z3;
use tts_prove::symexec::{ObligationStatus, verify_actor_program_with_session};
use tts_prove::taint::check_manifest_actor_taint;
use tts_prove::z3_session::Z3Session;

use super::super::pkg::audit::{OsvQueryMode, audit_installed_box};
use super::super::sandbox::path::beside;
use super::ed25519::{
    decode_32b_key, ed25519_sign, run_keygen, signing_input, signing_key_from_seed,
};
use super::verify::{
    ATTEST_FORMAT, AttestationPayload, AttestedActor, AttestedBox, DEFAULT_SIGN_KEY_ENV,
    canonical_module_key, recompute_installed_box_stamp, render_canonical_payload,
    render_signed_attestation,
};

const ATTEST_USAGE: &str = "usage: tts-box attest --keygen | tts-box attest <manifest> --out=<file> [--osv-file=<path> | --osv-url=<url>] [--offline] [--attest-key-env=<ENV>] [--unwind=<k>] [--timeout=<ms>]";

enum AttestCliAction {
    Keygen,
    Generate {
        manifest: PathBuf,
        out_path: PathBuf,
        osv_file: Option<PathBuf>,
        osv_url: Option<String>,
        offline: bool,
        key_env: String,
        unwind: usize,
        timeout_ms: u64,
    },
}

fn parse_attest_cli(arguments: &[OsString]) -> Result<AttestCliAction, String> {
    if arguments.len() == 1 && arguments[0].to_str() == Some("--keygen") {
        return Ok(AttestCliAction::Keygen);
    }
    let mut manifest = None;
    let mut out_path = None;
    let mut osv_file = None;
    let mut osv_url = None;
    let mut offline = false;
    let mut key_env = None;
    let mut unwind = 16usize;
    let mut timeout_ms = 10_000u64;

    for arg in arguments {
        let s = arg.to_str().ok_or("argument is not valid UTF-8")?;
        if s == "--keygen" {
            return Err(ATTEST_USAGE.to_string());
        } else if s == "--offline" {
            if std::mem::replace(&mut offline, true) {
                return Err("--offline given twice".to_string());
            }
        } else if let Some(v) = s.strip_prefix("--out=") {
            if v.is_empty() || out_path.replace(PathBuf::from(v)).is_some() {
                return Err(ATTEST_USAGE.to_string());
            }
        } else if let Some(v) = s.strip_prefix("--osv-file=") {
            if v.is_empty() || osv_file.replace(PathBuf::from(v)).is_some() {
                return Err("--osv-file requires a single non-empty path".to_string());
            }
        } else if let Some(v) = s.strip_prefix("--osv-url=") {
            if v.is_empty() || osv_url.replace(v.to_string()).is_some() {
                return Err("--osv-url requires a single non-empty URL".to_string());
            }
        } else if let Some(v) = s.strip_prefix("--attest-key-env=") {
            if v.is_empty() || key_env.replace(v.to_string()).is_some() {
                return Err("--attest-key-env requires a single non-empty env name".to_string());
            }
        } else if let Some(v) = s.strip_prefix("--unwind=") {
            unwind = v
                .parse::<usize>()
                .ok()
                .filter(|k| (1..=256).contains(k))
                .ok_or_else(|| format!("{s}: --unwind must be from 1 to 256"))?;
        } else if let Some(v) = s.strip_prefix("--timeout=") {
            timeout_ms = v
                .parse::<u64>()
                .ok()
                .filter(|&ms| ms >= 100)
                .ok_or_else(|| format!("{s}: --timeout must be >= 100 ms"))?;
        } else if s.starts_with('-') {
            return Err(format!("unknown attest flag {s}"));
        } else if manifest.replace(PathBuf::from(s)).is_some() {
            return Err(ATTEST_USAGE.to_string());
        }
    }
    if offline && (osv_file.is_some() || osv_url.is_some()) {
        return Err("--offline cannot be combined with --osv-file or --osv-url".to_string());
    }
    if osv_file.is_some() && osv_url.is_some() {
        return Err("--osv-file and --osv-url cannot both be given".to_string());
    }
    let manifest = manifest.ok_or_else(|| ATTEST_USAGE.to_string())?;
    let out_path = out_path.ok_or_else(|| ATTEST_USAGE.to_string())?;
    Ok(AttestCliAction::Generate {
        manifest,
        out_path,
        osv_file,
        osv_url,
        offline,
        key_env: key_env.unwrap_or_else(|| DEFAULT_SIGN_KEY_ENV.to_string()),
        unwind,
        timeout_ms,
    })
}

fn write_atomic(out_path: &Path, content: &str) -> Result<(), String> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{}: invalid output file name", out_path.display()))?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    fs::write(&tmp, content.as_bytes()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, out_path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {e}", out_path.display()));
    }
    Ok(())
}

enum GenerateError {
    Refused(String),
    Unverified(String),
}

#[allow(clippy::too_many_arguments)]
fn run_generate(
    manifest_path: &Path,
    out_path: &Path,
    osv_file: Option<&Path>,
    osv_url: Option<&str>,
    offline: bool,
    key_env: &str,
    unwind: usize,
    timeout_ms: u64,
) -> Result<String, GenerateError> {
    let key_raw = env::var(key_env).map_err(|_| {
        GenerateError::Refused(format!("attest: signing key env {key_env} is not set"))
    })?;
    let mut seed = decode_32b_key(&key_raw, key_env).map_err(GenerateError::Refused)?;
    let _ = signing_key_from_seed(&seed).map_err(GenerateError::Refused)?;

    let spec = load_manifest_spec(manifest_path).map_err(GenerateError::Refused)?;
    if offline && !spec.boxes.is_empty() {
        seed.fill(0);
        return Err(GenerateError::Refused(
            "attest: --offline is refused when manifest.boxes is non-empty".to_string(),
        ));
    }
    if !region::reserved() {
        seed.fill(0);
        return Err(GenerateError::Refused(format!(
            "cannot reserve {RESERVE} bytes of address space for process memory"
        )));
    }
    let (z3_bin, z3_version) = find_z3().map_err(GenerateError::Refused)?;

    let canon_manifest = fs::canonicalize(manifest_path)
        .map_err(|e| GenerateError::Refused(format!("{}: {e}", manifest_path.display())))?;
    let manifest_dir = canon_manifest
        .parent()
        .ok_or_else(|| {
            GenerateError::Refused(format!("{}: missing parent dir", manifest_path.display()))
        })?
        .to_path_buf();
    let manifest_name = canon_manifest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "manifest.json".to_string());
    let manifest_sha256 = sha256_hex(&spec.raw_bytes);

    let mut unique_files = Vec::new();
    for actor in &spec.actors {
        if !unique_files.contains(&actor.program) {
            unique_files.push(actor.program.clone());
        }
    }
    if !unique_files.is_empty() && !typecheck_files(&unique_files) {
        seed.fill(0);
        return Err(GenerateError::Refused("type-checking failed".to_string()));
    }

    let mut modules = BTreeMap::new();
    let mut actors = Vec::with_capacity(spec.actors.len());
    let mut session = Z3Session::new(z3_bin);
    for actor in &spec.actors {
        let mut names = Names::default();
        let (program, meta) =
            compile_file_with_meta(&actor.program, &mut names).map_err(GenerateError::Refused)?;
        for (shown, bytes) in &meta.module_sources {
            let key = canonical_module_key(shown, &manifest_dir);
            let digest = sha256_hex(bytes);
            if let Some(prev) = modules.insert(key.clone(), digest.clone())
                && prev != digest
            {
                seed.fill(0);
                return Err(GenerateError::Refused(format!(
                    "attest: module {key} changed during attestation"
                )));
            }
        }
        let taint = check_manifest_actor_taint(actor, &spec, &meta);
        if !taint.violations.is_empty() {
            seed.fill(0);
            return Err(GenerateError::Unverified(format!(
                "actor {} has {} taint violation(s)",
                actor.name,
                taint.violations.len()
            )));
        }
        let report = verify_actor_program_with_session(
            &actor.name,
            &actor.kind,
            &program,
            &names,
            &meta,
            &mut session,
            unwind,
            timeout_ms,
        )
        .map_err(GenerateError::Refused)?;
        let mut obs = Vec::with_capacity(report.obligations.len());
        for ob in &report.obligations {
            if ob.status != ObligationStatus::Proved {
                seed.fill(0);
                return Err(GenerateError::Unverified(format!(
                    "actor {} obligation {} is {}: {}",
                    actor.name,
                    ob.name,
                    ob.status.label(),
                    ob.detail
                )));
            }
            obs.push((ob.name.to_string(), "VERIFIED".to_string()));
        }
        actors.push(AttestedActor {
            name: actor.name.clone(),
            taint_status: "PASS".to_string(),
            taint_violations: 0,
            obligations: obs,
        });
    }
    if let Some(prelude) = spec.codemode.as_ref().and_then(|c| c.prelude.as_deref()) {
        let bytes = fs::read(prelude)
            .map_err(|e| GenerateError::Refused(format!("{}: {e}", prelude.display())))?;
        let key = canonical_module_key(&prelude.to_string_lossy(), &manifest_dir);
        let digest = sha256_hex(&bytes);
        if let Some(prev) = modules.insert(key.clone(), digest.clone())
            && prev != digest
        {
            seed.fill(0);
            return Err(GenerateError::Refused(format!(
                "attest: module {key} changed during attestation"
            )));
        }
    }

    let mut boxes = Vec::with_capacity(spec.boxes.len());
    for (box_name, bx) in &spec.boxes {
        if bx.folder.as_os_str().is_empty() || !bx.folder.is_dir() {
            seed.fill(0);
            return Err(GenerateError::Refused(format!(
                "attest: box {box_name:?} folder {} does not exist",
                bx.folder.display()
            )));
        }
        let folder_canon = fs::canonicalize(&bx.folder)
            .map_err(|e| GenerateError::Refused(format!("{}: {e}", bx.folder.display())))?;
        let recomputed =
            recompute_installed_box_stamp(&folder_canon).map_err(GenerateError::Refused)?;
        let stamp_path = beside(&folder_canon, ".stamp");
        let stamp_raw = fs::read_to_string(&stamp_path)
            .map_err(|e| GenerateError::Refused(format!("{}: {e}", stamp_path.display())))?;
        if stamp_raw.strip_suffix('\n') != Some(recomputed.as_str()) {
            seed.fill(0);
            return Err(GenerateError::Refused(format!(
                "attest: box {box_name:?} installed folder differs from {}",
                stamp_path.display()
            )));
        }
        if recomputed != bx.lockfile {
            seed.fill(0);
            return Err(GenerateError::Refused(format!(
                "attest: box {box_name:?} stamp {recomputed} differs from manifest lockfile {}",
                bx.lockfile
            )));
        }
        let osv_mode = match osv_file {
            Some(path) => OsvQueryMode::File(path),
            None => OsvQueryMode::Url(osv_url),
        };
        let (packages, advisories) =
            audit_installed_box(&folder_canon, osv_mode).map_err(GenerateError::Refused)?;
        if !advisories.is_empty() {
            for (pkg, ver, id, summary) in &advisories {
                let tail = if summary.is_empty() { "" } else { " " };
                eprintln!("tts-box attest: box {box_name}: {pkg}@{ver}: {id}{tail}{summary}");
            }
            seed.fill(0);
            return Err(GenerateError::Unverified(format!(
                "box {box_name:?} has {} OSV advisories",
                advisories.len()
            )));
        }
        boxes.push(AttestedBox {
            name: box_name.clone(),
            lockfile: bx.lockfile.clone(),
            stamp_sha256: recomputed,
            osv_packages: packages as u64,
            osv_advisories: 0,
        });
    }

    let payload = AttestationPayload {
        format: ATTEST_FORMAT.to_string(),
        engine_commit: env!("TTS_COMMIT").to_string(),
        z3_version,
        unwind: unwind as u64,
        verdict: "VERIFIED".to_string(),
        manifest_path: manifest_name,
        manifest_sha256,
        modules,
        boxes,
        actors,
    };
    let canonical = render_canonical_payload(&payload);
    let sig = ed25519_sign(&seed, &signing_input(&canonical)).map_err(GenerateError::Refused)?;
    seed.fill(0);
    let sig_b64 = encode_base64(&sig);
    let full = format!("{}\n", render_signed_attestation(&payload, &sig_b64));
    write_atomic(out_path, &full).map_err(GenerateError::Refused)?;
    Ok(format!(
        "tts-box attest: VERIFIED ({} actors, {} boxes) -> {}",
        payload.actors.len(),
        payload.boxes.len(),
        out_path.display()
    ))
}

pub(crate) fn cli(arguments: &[OsString]) -> i32 {
    match parse_attest_cli(arguments) {
        Err(msg) => {
            eprintln!("tts-box: {msg}");
            2
        }
        Ok(AttestCliAction::Keygen) => match run_keygen() {
            Ok(json) => {
                println!("{json}");
                0
            }
            Err(msg) => {
                eprintln!("tts-box: {msg}");
                2
            }
        },
        Ok(AttestCliAction::Generate {
            manifest,
            out_path,
            osv_file,
            osv_url,
            offline,
            key_env,
            unwind,
            timeout_ms,
        }) => match run_generate(
            &manifest,
            &out_path,
            osv_file.as_deref(),
            osv_url.as_deref(),
            offline,
            &key_env,
            unwind,
            timeout_ms,
        ) {
            Ok(summary) => {
                println!("{summary}");
                0
            }
            Err(GenerateError::Unverified(msg)) => {
                eprintln!("tts-box attest: REFUSED: {msg}");
                1
            }
            Err(GenerateError::Refused(msg)) => {
                eprintln!("tts-box: {msg}");
                2
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::ed25519::pubkey_from_signing_key;
    use super::super::verify::{
        AttestConfig, DEFAULT_PREV_PUBKEY_ENV, DEFAULT_PUBKEY_ENV, parse_attestation_json,
        parse_host_args, verify_boot_attestation,
    };
    use super::*;
    use tts_kernel::crypto::decode_base64_strict;

    #[test]
    fn cli_parsers_and_validation_reject_malformed_inputs() {
        let os = |xs: &[&str]| xs.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(matches!(
            parse_attest_cli(&os(&["--keygen"])),
            Ok(AttestCliAction::Keygen)
        ));
        for bad in [
            &["--keygen", "m.json"][..],
            &["--offline", "--offline", "m.json", "--out=a"][..],
            &["--out=", "m.json"][..],
            &["--osv-file=", "m.json", "--out=a"][..],
            &["--osv-url=", "m.json", "--out=a"][..],
            &["--attest-key-env=", "m.json", "--out=a"][..],
            &["--unwind=0", "m.json", "--out=a"][..],
            &["--timeout=50", "m.json", "--out=a"][..],
            &["--bogus", "m.json", "--out=a"][..],
            &["a.json", "b.json", "--out=a"][..],
            &["--offline", "--osv-file=x", "m.json", "--out=a"][..],
            &[
                "--osv-file=x",
                "--osv-url=http://127.0.0.1",
                "m.json",
                "--out=a",
            ][..],
        ] {
            assert!(parse_attest_cli(&os(bad)).is_err());
        }
        assert!(
            parse_attest_cli(&os(&[
                "m.json",
                "--out=a",
                "--osv-url=http://127.0.0.1:9",
                "--attest-key-env=K",
                "--unwind=8",
                "--timeout=500"
            ]))
            .is_ok()
        );
        for bad in [
            &["--require-attest=", "m.json"][..],
            &["--require-attest=a", "--require-attest=b", "m.json"][..],
            &["--attest-pubkey=", "m.json"][..],
            &["--attest-pubkey-env=", "m.json"][..],
            &["--attest-prev-pubkey-env=", "m.json"][..],
            &[
                "--require-attest=a",
                "--attest-pubkey=f",
                "--attest-pubkey-env=E",
                "m.json",
            ][..],
            &["--attest-pubkey=f", "m.json"][..],
        ] {
            assert!(parse_host_args(&os(bad), "u").is_err());
        }
        let parsed = parse_host_args(
            &os(&[
                "--require-attest=p.att",
                "--attest-pubkey-env=PUB",
                "--attest-prev-pubkey-env=PREV",
                "m.json",
            ]),
            "u",
        )
        .unwrap();
        assert_eq!(parsed.manifest, PathBuf::from("m.json"));
        let att_cfg = parsed.attest.unwrap();
        assert_eq!(att_cfg.prev_pubkey_env, "PREV");
        assert!(att_cfg.prev_pubkey_explicit);

        let mut seed = [9u8; 32];
        let sk = signing_key_from_seed(&seed).unwrap();
        let pk_b64 = encode_base64(&pubkey_from_signing_key(sk.as_ref()).unwrap());
        let dir = std::env::temp_dir().join(format!("tts-att-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mpath = dir.join("m.json");
        fs::write(&mpath, "{}").unwrap();
        let msha = sha256_hex(b"{}");
        let pkfile = dir.join("pk.txt");
        fs::write(&pkfile, &pk_b64).unwrap();
        let mk_actor = |tv: u64, st: &str| AttestedActor {
            name: "a".into(),
            taint_status: if tv == 0 { "PASS" } else { "FAIL" }.into(),
            taint_violations: tv,
            obligations: vec![("handle_no_panic".into(), st.into())],
        };
        let mk_box = |lk: &str, st: &str, adv: u64| AttestedBox {
            name: "b".into(),
            lockfile: lk.into(),
            stamp_sha256: st.into(),
            osv_packages: 1,
            osv_advisories: adv,
        };
        let base = || AttestationPayload {
            format: ATTEST_FORMAT.into(),
            engine_commit: env!("TTS_COMMIT").into(),
            z3_version: "4.15".into(),
            unwind: 16,
            verdict: "VERIFIED".into(),
            manifest_path: "m.json".into(),
            manifest_sha256: msha.clone(),
            modules: BTreeMap::new(),
            boxes: Vec::new(),
            actors: vec![mk_actor(0, "VERIFIED")],
        };
        let check_reject = |p: AttestationPayload, tag: &str| {
            let sig = ed25519_sign(&seed, &signing_input(&render_canonical_payload(&p))).unwrap();
            let att = dir.join(format!("{tag}.att"));
            fs::write(&att, render_signed_attestation(&p, &encode_base64(&sig))).unwrap();
            let cfg = AttestConfig {
                file: att,
                pubkey_file: Some(pkfile.clone()),
                pubkey_env: DEFAULT_PUBKEY_ENV.into(),
                prev_pubkey_env: DEFAULT_PREV_PUBKEY_ENV.into(),
                prev_pubkey_explicit: false,
            };
            assert!(verify_boot_attestation(&cfg, &mpath).is_err(), "{tag}");
        };
        let mut p = base();
        p.format = "bad".into();
        check_reject(p, "fmt");
        let mut p = base();
        p.engine_commit = "dead".into();
        check_reject(p, "commit");
        let mut p = base();
        p.verdict = "FAIL".into();
        check_reject(p, "verdict");
        let mut p = base();
        p.actors = vec![mk_actor(1, "VERIFIED")];
        check_reject(p, "taint");
        let mut p = base();
        p.actors = vec![mk_actor(0, "FALSIFIED")];
        check_reject(p, "ob");
        let mut p = base();
        p.actors = vec![mk_actor(0, "VERIFIED"), mk_actor(0, "VERIFIED")];
        check_reject(p, "da");
        let mut p = base();
        p.boxes = vec![mk_box("x", "x", 1)];
        check_reject(p, "osv");
        let mut p = base();
        p.boxes = vec![mk_box("x", "y", 0)];
        check_reject(p, "st");
        let mut p = base();
        p.boxes = vec![mk_box("x", "x", 0), mk_box("x", "x", 0)];
        check_reject(p, "db");
        seed.fill(0);
        assert!(parse_attestation_json("{}").is_err());
        assert!(decode_base64_strict("abc").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
