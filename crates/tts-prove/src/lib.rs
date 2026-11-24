//! Push-button `tts prove` formal verifier, crossing taint checker, and certificate CLI (`contract.md` §1, §10.2).

mod builtins_sym;
mod builtins_sym_ext;
pub mod cert;
mod domain;
mod interp_sym;
mod loop_inv;
pub mod smt;
pub mod symexec;
pub mod taint;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use tts_kernel::names::Names;
use tts_kernel::region::{self, RESERVE};

use self::cert::{render_certificate, sha256_hex};
use self::smt::find_z3;
use self::symexec::{ActorProofReport, ObligationStatus, verify_actor_program};
use self::taint::{ActorTaintAudit, check_manifest_actor_taint, check_standalone_taint};
use tts_engine::compiler::{compile_file_with_meta, typecheck_files};
use tts_engine::sim::manifest_spec::load_manifest_spec;
use tts_engine::sim::{SimOptions, run_simulation};

#[derive(Clone, Debug)]
pub struct ProveOptions {
    pub unwind: usize,
    pub timeout_ms: u64,
    pub cert_path: Option<PathBuf>,
}

impl Default for ProveOptions {
    fn default() -> Self {
        ProveOptions {
            unwind: 16,
            timeout_ms: 10_000,
            cert_path: None,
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
        } else if let Some(c) = s.strip_prefix("--cert=") {
            if c.is_empty() {
                return Err("--cert=<file.md> requires a non-empty path".to_string());
            }
            opts.cert_path = Some(PathBuf::from(c));
        } else if s.starts_with("--") {
            return Err(format!("{s}: not a flag of tts prove"));
        } else if target.is_some() {
            return Err("tts prove takes exactly one <file.ts | manifest.json> target".to_string());
        } else {
            target = Some(Path::new(arg));
        }
    }

    let Some(target) = target else {
        return Err(
            "usage: tts prove [--unwind=<k>] [--timeout=<ms>] [--cert=<file.md>] <file.ts | manifest.json>"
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

    let is_json = target
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));

    let mut module_digests_map: BTreeMap<String, String> = BTreeMap::new();
    let mut taint_audits: Vec<ActorTaintAudit> = Vec::new();
    let mut proof_reports: Vec<ActorProofReport> = Vec::new();

    let manifest_opt = if is_json {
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
        for actor in &spec.actors {
            let mut names = Names::default();
            let (program, meta) = compile_file_with_meta(&actor.program, &mut names)?;
            for (shown, bytes) in &meta.module_sources {
                module_digests_map
                    .entry(shown.clone())
                    .or_insert_with(|| sha256_hex(bytes));
            }
            let taint_audit = check_manifest_actor_taint(actor, &spec, &meta);
            let proof_rep = verify_actor_program(
                &actor.name,
                &actor.kind,
                &program,
                &names,
                &meta,
                &z3_bin,
                opts.unwind,
                opts.timeout_ms,
            )?;
            taint_audits.push(taint_audit);
            proof_reports.push(proof_rep);
        }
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
        let mut names = Names::default();
        let (program, meta) = compile_file_with_meta(target, &mut names)?;
        for (shown, bytes) in &meta.module_sources {
            module_digests_map
                .entry(shown.clone())
                .or_insert_with(|| sha256_hex(bytes));
        }
        let taint_audit = check_standalone_taint(&kind_name, &meta);
        let proof_rep = verify_actor_program(
            &kind_name,
            &kind_name,
            &program,
            &names,
            &meta,
            &z3_bin,
            opts.unwind,
            opts.timeout_ms,
        )?;
        taint_audits.push(taint_audit);
        proof_reports.push(proof_rep);
        None
    };

    let taint_ok = taint_audits.iter().all(|a| a.violations.is_empty());
    let proofs_ok = proof_reports.iter().all(|r| {
        r.obligations
            .iter()
            .all(|o| o.status == ObligationStatus::Proved)
    });
    let all_passed = taint_ok && proofs_ok;

    let sim_summary = if all_passed {
        let sim_opts = SimOptions {
            seed_start: 1,
            seed_end: 50,
            steps: 20,
        };
        match run_simulation(target, &sim_opts, false) {
            Ok(Ok(s)) => Some(s),
            _ => None,
        }
    } else {
        None
    };

    if let Some(cert_file) = &opts.cert_path {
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

    if !taint_ok {
        for audit in &taint_audits {
            for v in &audit.violations {
                eprintln!(
                    "tts prove: TAINT VIOLATION on {} at {}:{}:{}: label {:?} reaches unapproved crossing sink {}",
                    v.actor, v.file, v.line, v.col, v.label, v.sink
                );
            }
        }
    }

    for rep in &proof_reports {
        for ob in &rep.obligations {
            if ob.status != ObligationStatus::Proved {
                eprintln!(
                    "tts prove: {} obligation {} on {}: {}",
                    ob.status.label(),
                    ob.name,
                    rep.actor,
                    ob.detail
                );
                if let Some(cex) = &ob.counterexample {
                    eprintln!("  location:   {}", cex.location);
                    if let Some(st) = &cex.state_json {
                        eprintln!("  state:      {st}");
                    }
                    if let Some(m) = &cex.msg_json {
                        eprintln!("  msg:        {m}");
                    }
                    if let Some(conf) = &cex.vm_confirmation {
                        eprintln!("  vm confirm: {conf}");
                    }
                }
            }
        }
    }

    if all_passed {
        let ob_count: usize = proof_reports.iter().map(|r| r.obligations.len()).sum();
        println!(
            "tts prove: VERIFIED ({} actors, {} obligations proved via {}, 0 taint violations)",
            proof_reports.len(),
            ob_count,
            z3_version
        );
    }

    Ok(all_passed)
}
