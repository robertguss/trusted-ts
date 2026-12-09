//! Content-addressed `VERIFIED` proof cache (`--cache=<dir>`, `TTS_PROVE_CACHE`) and `--json` encoder (`contract/contract.md` §10.2).

use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tts_engine::compiler::bundle::display_path_from;
use tts_engine::compiler::compile_file_with_meta;
use tts_engine::sim::manifest_spec::{ActorSpec, JsonVal, ManifestSpec, parse_json};
use tts_kernel::names::Names;

use super::emit_test::{EmitActorInput, PreparedEmit, prepare_actor_tests};
use crate::cert::sha256_hex;
use crate::symexec::{
    ActorProofReport, ObligationReport, ObligationStatus, verify_actor_program_with_session,
};
use crate::taint::{ActorTaintAudit, check_manifest_actor_taint, check_standalone_taint};
use crate::types::LoopCertEntry;
use crate::z3_session::Z3Session;

#[derive(Clone, Debug)]
pub struct ProveOptions {
    pub unwind: usize,
    pub timeout_ms: u64,
    pub jobs: usize,
    pub cert_path: Option<PathBuf>,
    pub sarif_path: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub emit_test_dir: Option<PathBuf>,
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
            emit_test_dir: None,
            json: false,
        }
    }
}

pub(crate) const CACHE_SCHEMA_VERSION: u32 = 13;
const CACHE_FORMAT_TAG: &str = "tts-prove-cache-v13";

pub(crate) fn emit_human_report(
    taint_audits: &[ActorTaintAudit],
    proof_reports: &[ActorProofReport],
    z3_version: &str,
    all_passed: bool,
) {
    for audit in taint_audits {
        for v in &audit.violations {
            eprintln!(
                "tts prove: TAINT VIOLATION on {} at {}:{}:{}: label {:?} reaches unapproved crossing sink {}",
                v.actor, v.file, v.line, v.col, v.label, v.sink
            );
        }
    }
    for rep in proof_reports {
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
                    for (label, val) in [
                        ("state:", &cex.state_json),
                        ("msg:", &cex.msg_json),
                        ("vm confirm:", &cex.vm_confirmation),
                    ] {
                        if let Some(v) = val {
                            eprintln!("  {label:<11} {v}");
                        }
                    }
                }
                for hint in &ob.candidate_invariants {
                    eprintln!("  candidate:  {hint}");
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
}

pub(crate) struct JsonActorEntry<'a> {
    pub name: &'a str,
    pub file: String,
    pub taint_ok: bool,
    pub cached: bool,
    pub report: &'a ActorProofReport,
}

pub(crate) fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json_obligation_status(status: ObligationStatus) -> &'static str {
    match status {
        ObligationStatus::Proved => "VERIFIED",
        ObligationStatus::Falsified => "FALSIFIED",
        ObligationStatus::Unproved => "UNKNOWN",
    }
}

fn json_actor_status(taint_ok: bool, report: &ActorProofReport) -> &'static str {
    if !taint_ok {
        "TAINT_REFUSED"
    } else if report
        .obligations
        .iter()
        .any(|o| o.status == ObligationStatus::Falsified)
    {
        "FALSIFIED"
    } else if report
        .obligations
        .iter()
        .any(|o| o.status != ObligationStatus::Proved)
    {
        "UNKNOWN"
    } else {
        "VERIFIED"
    }
}

fn push_json_array<T>(out: &mut String, items: &[T], mut f: impl FnMut(&mut String, &T)) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        f(out, item);
    }
    out.push(']');
}

pub(crate) fn format_prove_json(
    z3_version: &str,
    unwind: usize,
    entries: &[JsonActorEntry<'_>],
) -> String {
    let ok = entries
        .iter()
        .all(|e| json_actor_status(e.taint_ok, e.report) == "VERIFIED");
    let cached_total = entries.iter().filter(|e| e.cached).count();
    let mut out = String::with_capacity(256 + entries.len() * 192);
    let _ = write!(out, "{{\"ok\":{ok},\"z3Version\":");
    push_json_str(&mut out, z3_version);
    let _ = write!(
        out,
        ",\"unwind\":{unwind},\"cached\":{cached_total},\"actors\":"
    );
    push_json_array(&mut out, entries, |out, entry| {
        out_kv_str(out, "{", "name", entry.name);
        out_kv_str(out, ",", "file", &entry.file);
        out_kv_str(
            out,
            ",",
            "status",
            json_actor_status(entry.taint_ok, entry.report),
        );
        let _ = write!(out, ",\"cached\":{},\"obligations\":", entry.cached);
        push_json_array(out, &entry.report.obligations, |out, ob| {
            out_kv_str(out, "{", "name", ob.name);
            out_kv_str(out, ",", "status", json_obligation_status(ob.status));
            if !ob.candidate_invariants.is_empty() {
                out.push_str(",\"candidateInvariants\":");
                push_json_array(out, &ob.candidate_invariants, |out, s| {
                    push_json_str(out, s)
                });
            }
            out.push('}');
        });
        out.push('}');
    });
    out.push('}');
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_actor_cache_key(
    z3_version: &str,
    unwind: usize,
    timeout_ms: u64,
    actor_name: &str,
    kind_name: &str,
    entry_path: &Path,
    module_sources: &[(String, Vec<u8>)],
    manifest_ctx: Option<(&ActorSpec, &ManifestSpec)>,
) -> String {
    let entry_dir = entry_path.parent();
    let sorted_mods: BTreeMap<String, String> = module_sources
        .iter()
        .map(|(shown, bytes)| {
            (
                display_path_from(Path::new(shown), entry_dir),
                sha256_hex(bytes),
            )
        })
        .collect();

    let mut material = String::with_capacity(1024);
    let _ = write!(
        material,
        "format:{CACHE_FORMAT_TAG}:v{CACHE_SCHEMA_VERSION}\ncommit:{}\nz3:{z3_version}\n\
         unwind:{unwind}\ntimeout:{timeout_ms}\nactor:{actor_name}:{kind_name}\n",
        env!("TTS_COMMIT")
    );
    for (path_key, digest) in &sorted_mods {
        let _ = writeln!(material, "mod:{path_key}:{digest}");
    }
    match manifest_ctx {
        None => {
            let _ = writeln!(material, "mode:standalone");
        }
        Some((actor, manifest)) => {
            let _ = write!(
                material,
                "mode:manifest:pool={}:cap={:?}:timer={}\nactor_boxes:{}\nactor_http:{}\n\
                 actor_peers:{}\nactor_kv:{}\nactor_crypto:{}\nactor_allow:{}\nactor_reply:{}\n",
                actor.is_pool,
                actor.cap,
                actor.timer,
                actor.boxes.join(","),
                actor.http.join(","),
                actor.peers.join(","),
                actor.kv.join(","),
                actor.crypto.join(","),
                actor.allow_labels.join(","),
                actor.reply_labels.join(",")
            );
            for (n, bx) in &manifest.boxes {
                let _ = writeln!(
                    material,
                    "box:{n}:{}:{}",
                    bx.lockfile,
                    bx.allow_labels.join(",")
                );
            }
            for (n, ht) in &manifest.http {
                let _ = writeln!(
                    material,
                    "http:{n}:{}:{}",
                    ht.origin,
                    ht.allow_labels.join(",")
                );
            }
            for (n, kv) in &manifest.kv {
                let _ = writeln!(
                    material,
                    "kv:{n}:{}:{}:{}:{}:{}",
                    kv.max_keys,
                    kv.max_value_bytes,
                    kv.max_total_bytes,
                    kv.allow_labels.join(","),
                    kv.encrypted
                );
            }
            for (n, cr) in &manifest.crypto {
                let _ = writeln!(
                    material,
                    "crypto:{n}:{}:{}:{}:{}",
                    cr.alg,
                    cr.env,
                    cr.prev_env.as_deref().unwrap_or(""),
                    cr.allow_labels.join(",")
                );
            }
            for p in &manifest.actors {
                let _ = writeln!(
                    material,
                    "peer_policy:{}:{}:{}",
                    p.name,
                    p.allow_labels.join(","),
                    p.reply_labels.join(",")
                );
            }
        }
    }
    sha256_hex(material.as_bytes())
}

fn intern_static(val: &str, allowed: &[&'static str]) -> Option<&'static str> {
    allowed.iter().copied().find(|&s| s == val)
}

const OBLIGATION_NAMES: [&str; 6] = [
    "init_invariant",
    "loop_invariant",
    "handle_no_panic",
    "inductive_invariant",
    "migrate_no_panic",
    "migrate_preserves_invariant",
];
const LOOP_KINDS: [&str; 3] = [
    "explicit (@invariant)",
    "automatic (bounded counter)",
    "automatic (merge sort)",
];

pub(crate) fn load_cached_report(
    cache_dir: &Path,
    key: &str,
    actor_name: &str,
) -> Option<ActorProofReport> {
    let path = cache_dir.join(format!("{key}.json"));
    let raw = fs::read_to_string(path).ok()?;
    let root = parse_json(&raw).ok()?;
    fn str_field<'a>(v: &'a JsonVal, k: &str) -> Option<&'a str> {
        v.get(k).and_then(JsonVal::as_str)
    }
    if str_field(&root, "format") != Some(CACHE_FORMAT_TAG)
        || str_field(&root, "key") != Some(key)
        || str_field(&root, "actor") != Some(actor_name)
    {
        return None;
    }
    let obs_arr = root.get("obligations").and_then(JsonVal::as_arr)?;
    if obs_arr.is_empty() {
        return None;
    }
    let obligations = obs_arr
        .iter()
        .map(|item| {
            Some(ObligationReport {
                name: intern_static(str_field(item, "name")?, &OBLIGATION_NAMES)?,
                paths_checked: item.get("pathsChecked").and_then(JsonVal::as_u64)? as usize,
                status: ObligationStatus::Proved,
                detail: str_field(item, "detail")?.to_string(),
                counterexample: None,
                candidate_invariants: Vec::new(),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let loop_invariants = root
        .get("loopInvariants")
        .and_then(JsonVal::as_arr)?
        .iter()
        .map(|item| {
            Some(LoopCertEntry {
                location: str_field(item, "location")?.to_string(),
                kind: intern_static(str_field(item, "kind")?, &LOOP_KINDS)?,
                formula: str_field(item, "formula")?.to_string(),
                status: ObligationStatus::Proved,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(ActorProofReport {
        actor: actor_name.to_string(),
        obligations,
        loop_invariants,
    })
}

pub(crate) fn store_verified_report(cache_dir: &Path, key: &str, report: &ActorProofReport) {
    if report.obligations.is_empty()
        || !report
            .obligations
            .iter()
            .all(|o| o.status == ObligationStatus::Proved)
    {
        return;
    }
    if fs::create_dir_all(cache_dir).is_err() {
        return;
    }
    let mut json = String::with_capacity(512);
    out_kv_str(&mut json, "{", "format", CACHE_FORMAT_TAG);
    out_kv_str(&mut json, ",", "key", key);
    out_kv_str(&mut json, ",", "actor", &report.actor);
    json.push_str(",\"obligations\":");
    push_json_array(&mut json, &report.obligations, |json, ob| {
        out_kv_str(json, "{", "name", ob.name);
        let _ = write!(json, ",\"pathsChecked\":{}", ob.paths_checked);
        out_kv_str(json, ",", "detail", &ob.detail);
        json.push('}');
    });
    json.push_str(",\"loopInvariants\":");
    push_json_array(&mut json, &report.loop_invariants, |json, li| {
        out_kv_str(json, "{", "location", &li.location);
        out_kv_str(json, ",", "kind", li.kind);
        out_kv_str(json, ",", "formula", &li.formula);
        json.push('}');
    });
    json.push_str("}\n");

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = cache_dir.join(format!(".tmp-{key}-{}-{seq}.json", std::process::id()));
    let final_path = cache_dir.join(format!("{key}.json"));
    if fs::write(&tmp_path, json.as_bytes()).is_ok() && fs::rename(&tmp_path, &final_path).is_err()
    {
        let _ = fs::remove_file(&tmp_path);
    }
}

pub(crate) fn out_kv_str(out: &mut String, prefix: &str, k: &str, v: &str) {
    out.push_str(prefix);
    push_json_str(out, k);
    out.push(':');
    push_json_str(out, v);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prove_one_actor(
    actor_name: &str,
    kind_name: &str,
    entry_path: &Path,
    manifest_ctx: Option<(&ActorSpec, &ManifestSpec)>,
    z3_version: &str,
    opts: &ProveOptions,
    session: &mut Z3Session,
    module_digests_map: &mut BTreeMap<String, String>,
) -> Result<(ActorTaintAudit, ActorProofReport, bool, PreparedEmit), String> {
    let mut names = Names::default();
    let (program, meta) = compile_file_with_meta(entry_path, &mut names)?;
    for (shown, bytes) in &meta.module_sources {
        module_digests_map
            .entry(shown.clone())
            .or_insert_with(|| sha256_hex(bytes));
    }
    let taint_audit = match manifest_ctx {
        Some((actor, spec)) => check_manifest_actor_taint(actor, spec, &meta),
        None => check_standalone_taint(actor_name, &meta),
    };
    let taint_clean = taint_audit.violations.is_empty();
    let cache_key = opts.cache_dir.as_ref().map(|_| {
        compute_actor_cache_key(
            z3_version,
            opts.unwind,
            opts.timeout_ms,
            actor_name,
            kind_name,
            entry_path,
            &meta.module_sources,
            manifest_ctx,
        )
    });
    if taint_clean
        && let (Some(dir), Some(key)) = (&opts.cache_dir, &cache_key)
        && let Some(cached_rep) = load_cached_report(dir, key, actor_name)
    {
        return Ok((taint_audit, cached_rep, true, PreparedEmit::default()));
    }
    let proof_rep = verify_actor_program_with_session(
        actor_name,
        kind_name,
        &program,
        &names,
        &meta,
        session,
        opts.unwind,
        opts.timeout_ms,
    )?;
    if taint_clean && let (Some(dir), Some(key)) = (&opts.cache_dir, &cache_key) {
        store_verified_report(dir, key, &proof_rep);
    }
    let prepared = opts
        .emit_test_dir
        .as_deref()
        .map_or_else(PreparedEmit::default, |dir| {
            prepare_actor_tests(
                dir,
                &EmitActorInput {
                    actor: actor_name,
                    kind_name,
                    source_path: entry_path,
                    program: &program,
                    names: &names,
                    report: &proof_rep,
                },
            )
        });
    Ok((taint_audit, proof_rep, false, prepared))
}

type ActorOutcome = (
    ActorTaintAudit,
    ActorProofReport,
    bool,
    BTreeMap<String, String>,
    PreparedEmit,
);
type WorkerItem = (usize, Result<ActorOutcome, String>);

pub(crate) struct ManifestProveOut {
    pub module_digests: BTreeMap<String, String>,
    pub actor_files: Vec<(String, bool)>,
    pub taint_audits: Vec<ActorTaintAudit>,
    pub proof_reports: Vec<ActorProofReport>,
    pub prepared_emits: Vec<PreparedEmit>,
}

fn prove_manifest_actor(
    actor: &ActorSpec,
    spec: &ManifestSpec,
    z3_version: &str,
    opts: &ProveOptions,
    session: &mut Z3Session,
) -> Result<ActorOutcome, String> {
    let mut digests = BTreeMap::new();
    let (ta, pr, hit, prepared) = prove_one_actor(
        &actor.name,
        &actor.kind,
        &actor.program,
        Some((actor, spec)),
        z3_version,
        opts,
        session,
        &mut digests,
    )?;
    Ok((ta, pr, hit, digests, prepared))
}

pub(crate) fn prove_manifest_actors(
    spec: &ManifestSpec,
    z3_bin: &Path,
    z3_version: &str,
    opts: &ProveOptions,
) -> Result<ManifestProveOut, String> {
    let actor_count = spec.actors.len();
    let workers = opts.jobs.clamp(1, 64).min(actor_count);
    let outcomes: Vec<ActorOutcome> = if workers <= 1 {
        let mut session = Z3Session::new(z3_bin.to_path_buf());
        spec.actors
            .iter()
            .map(|a| prove_manifest_actor(a, spec, z3_version, opts, &mut session))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        let next_idx = AtomicUsize::new(0);
        let batches: Vec<Vec<WorkerItem>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    let (z3_path, next_ref) = (z3_bin.to_path_buf(), &next_idx);
                    scope.spawn(move || {
                        let (mut sess, mut local) = (Z3Session::new(z3_path), Vec::new());
                        loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= actor_count {
                                break;
                            }
                            let res = prove_manifest_actor(
                                &spec.actors[idx],
                                spec,
                                z3_version,
                                opts,
                                &mut sess,
                            );
                            local.push((idx, res));
                        }
                        local
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| "tts prove worker thread panicked".to_string())
                })
                .collect::<Result<Vec<_>, _>>()
        })?;
        let mut flat: Vec<WorkerItem> = batches.into_iter().flatten().collect();
        flat.sort_by_key(|(idx, _)| *idx);
        flat.into_iter()
            .map(|(_, r)| r)
            .collect::<Result<Vec<_>, _>>()?
    };

    let anchor = spec.path.parent();
    let mut out = ManifestProveOut {
        module_digests: BTreeMap::new(),
        actor_files: Vec::with_capacity(actor_count),
        taint_audits: Vec::with_capacity(actor_count),
        proof_reports: Vec::with_capacity(actor_count),
        prepared_emits: Vec::with_capacity(actor_count),
    };
    for (actor, (ta, pr, hit, digests, prepared)) in spec.actors.iter().zip(outcomes) {
        out.module_digests.extend(digests);
        out.actor_files
            .push((display_path_from(&actor.program, anchor), hit));
        out.taint_audits.push(ta);
        out.proof_reports.push(pr);
        out.prepared_emits.push(prepared);
    }
    Ok(out)
}
