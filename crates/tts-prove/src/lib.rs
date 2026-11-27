//! Push-button `tts prove` formal verifier, crossing taint checker, and certificate CLI (`contract.md` §1, §10.2).

mod builtins_sym;
mod builtins_sym_ext;
mod builtins_sym_s12;
mod builtins_sym_s15;
mod builtins_sym_s20;
mod cache;
pub mod cert;
mod domain;
mod interp_sym;
mod loop_inv;
pub mod sarif;
pub mod smt;
pub mod symexec;
pub mod taint;
mod unwind_sym;
pub mod z3_session;

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use tts_kernel::region::{self, RESERVE};

use self::cache::{
    JsonActorEntry, emit_human_report, format_prove_json, prove_manifest_actors, prove_one_actor,
};
use self::cert::render_certificate;
use self::sarif::render_sarif;
use self::smt::find_z3;
use self::symexec::{ActorProofReport, ObligationStatus};
use self::taint::ActorTaintAudit;
use self::z3_session::Z3Session;
use tts_engine::compiler::bundle::display_path_from;
use tts_engine::compiler::typecheck_files;
use tts_engine::sim::manifest_spec::load_manifest_spec;
use tts_engine::sim::{SimOptions, run_simulation};

#[derive(Clone, Debug)]
pub struct ProveOptions {
    pub unwind: usize,
    pub timeout_ms: u64,
    pub jobs: usize,
    pub cert_path: Option<PathBuf>,
    pub sarif_path: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub json: bool,
}

impl Default for ProveOptions {
    fn default() -> Self {
        ProveOptions {
            unwind: 16,
            timeout_ms: 10_000,
            jobs: 1,
            cert_path: None,
            sarif_path: None,
            cache_dir: None,
            json: false,
        }
    }
}

fn parse_args(arguments: &[OsString]) -> Result<(ProveOptions, &Path), String> {
    let mut opts = ProveOptions::default();
    let mut target: Option<&Path> = None;

    for arg in arguments {
        let s = arg
            .to_str()
            .ok_or_else(|| "invalid non-UTF-8 argument to tts prove".to_string())?;
        if let Some(u) = s.strip_prefix("--unwind=") {
            opts.unwind = u
                .parse::<usize>()
                .ok()
                .filter(|&k| (1..=256).contains(&k))
                .ok_or_else(|| format!("{s}: --unwind must be from 1 to 256"))?;
        } else if let Some(t) = s.strip_prefix("--timeout=") {
            opts.timeout_ms = t
                .parse::<u64>()
                .ok()
                .filter(|&ms| ms >= 100)
                .ok_or_else(|| format!("{s}: --timeout must be >= 100 ms"))?;
        } else if let Some(j) = s.strip_prefix("--jobs=") {
            opts.jobs = j
                .parse::<usize>()
                .ok()
                .filter(|&n| (1..=64).contains(&n))
                .ok_or_else(|| format!("{s}: --jobs must be an integer from 1 to 64"))?;
        } else if let Some(c) = s.strip_prefix("--cert=") {
            if c.is_empty() {
                return Err("--cert=<file.md> requires a non-empty path".to_string());
            }
            opts.cert_path = Some(PathBuf::from(c));
        } else if let Some(sr) = s.strip_prefix("--sarif=") {
            if sr.is_empty() {
                return Err("--sarif=<file.sarif> requires a non-empty path".to_string());
            }
            opts.sarif_path = Some(PathBuf::from(sr));
        } else if let Some(c) = s.strip_prefix("--cache=") {
            if c.is_empty() {
                return Err("--cache=<dir> requires a non-empty path".to_string());
            }
            opts.cache_dir = Some(PathBuf::from(c));
        } else if s == "--json" {
            opts.json = true;
        } else if s.starts_with("--") {
            return Err(format!("{s}: not a flag of tts prove"));
        } else if target.is_some() {
            return Err("tts prove takes exactly one <file.ts | manifest.json> target".to_string());
        } else {
            target = Some(Path::new(arg));
        }
    }

    if opts.cache_dir.is_none()
        && let Some(env_dir) = env::var_os("TTS_PROVE_CACHE").filter(|v| !v.is_empty())
    {
        opts.cache_dir = Some(PathBuf::from(env_dir));
    }

    let Some(target) = target else {
        return Err(
            "usage: tts prove [--unwind=<k>] [--timeout=<ms>] [--jobs=<n>] [--cert=<file.md>] [--sarif=<file.sarif>] [--cache=<dir>] [--json] <file.ts | manifest.json>"
                .to_string(),
        );
    };
    Ok((opts, target))
}

pub fn cli(arguments: &[OsString]) -> i32 {
    let (opts, target) = match parse_args(arguments) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    match run_prove(target, &opts) {
        Err(refusal) => {
            eprintln!("{refusal}");
            2
        }
        Ok(passed) => i32::from(!passed),
    }
}

pub fn run_prove(target: &Path, opts: &ProveOptions) -> Result<bool, String> {
    if !region::reserved() {
        return Err(format!(
            "cannot reserve {RESERVE} bytes of address space for process memory"
        ));
    }
    let (z3_bin, z3_version) = find_z3()?;

    let is_json_target = target
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));

    let mut module_digests_map: BTreeMap<String, String> = BTreeMap::new();
    let mut taint_audits: Vec<ActorTaintAudit> = Vec::new();
    let mut proof_reports: Vec<ActorProofReport> = Vec::new();
    let mut actor_files: Vec<(String, bool)> = Vec::new();

    let manifest_opt = if is_json_target {
        let spec = load_manifest_spec(target)?;
        let mut unique_files = Vec::new();
        for actor in &spec.actors {
            if !unique_files.contains(&actor.program) {
                unique_files.push(actor.program.clone());
            }
        }
        if !typecheck_files(&unique_files) {
            return Err("type-checking failed".to_string());
        }
        let out = prove_manifest_actors(&spec, &z3_bin, &z3_version, opts)?;
        module_digests_map = out.module_digests;
        actor_files = out.actor_files;
        taint_audits = out.taint_audits;
        proof_reports = out.proof_reports;
        Some(spec)
    } else {
        if !typecheck_files(&[target.to_path_buf()]) {
            return Err("type-checking failed".to_string());
        }
        let stem = target
            .file_name()
            .ok_or_else(|| format!("{}: invalid file name", target.display()))?
            .to_string_lossy();
        let kind_name = stem.strip_suffix(".ts").unwrap_or(&stem).to_string();
        let mut session = Z3Session::new(z3_bin);
        let (ta, pr, hit) = prove_one_actor(
            &kind_name,
            &kind_name,
            target,
            None,
            &z3_version,
            opts,
            &mut session,
            &mut module_digests_map,
        )?;
        actor_files.push((display_path_from(target, target.parent()), hit));
        taint_audits.push(ta);
        proof_reports.push(pr);
        None
    };

    let taint_ok = taint_audits.iter().all(|a| a.violations.is_empty());
    let proofs_ok = proof_reports.iter().all(|r| {
        r.obligations
            .iter()
            .all(|o| o.status == ObligationStatus::Proved)
    });
    let all_passed = taint_ok && proofs_ok;

    if let Some(sarif_file) = &opts.sarif_path {
        let anchor_dir = manifest_opt
            .as_ref()
            .and_then(|m| m.path.parent())
            .or_else(|| target.parent());
        let sarif_json = render_sarif(anchor_dir, &actor_files, &taint_audits, &proof_reports);
        fs::write(sarif_file, sarif_json)
            .map_err(|e| format!("failed writing SARIF {}: {e}", sarif_file.display()))?;
    }

    if let Some(cert_file) = &opts.cert_path {
        let sim_summary = if all_passed {
            let sim_opts = SimOptions {
                seed_start: 1,
                seed_end: 50,
                steps: 20,
            };
            run_simulation(target, &sim_opts, false)
                .ok()
                .and_then(Result::ok)
        } else {
            None
        };
        let digests: Vec<(String, String)> = module_digests_map.into_iter().collect();
        let md = render_certificate(
            target,
            &z3_version,
            opts.unwind,
            all_passed,
            manifest_opt.as_ref(),
            &digests,
            &taint_audits,
            &proof_reports,
            sim_summary.as_ref(),
        );
        fs::write(cert_file, md)
            .map_err(|e| format!("failed writing certificate {}: {e}", cert_file.display()))?;
    }

    if opts.json {
        let entries: Vec<JsonActorEntry<'_>> = proof_reports
            .iter()
            .zip(&taint_audits)
            .zip(&actor_files)
            .map(|((rep, audit), (file, cached))| JsonActorEntry {
                name: &rep.actor,
                file: file.clone(),
                taint_ok: audit.violations.is_empty(),
                cached: *cached,
                report: rep,
            })
            .collect();
        println!("{}", format_prove_json(&z3_version, opts.unwind, &entries));
        return Ok(all_passed);
    }

    emit_human_report(&taint_audits, &proof_reports, &z3_version, all_passed);
    Ok(all_passed)
}
