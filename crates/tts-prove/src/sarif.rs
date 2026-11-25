//! Deterministic SARIF 2.1.0 writer for `tts prove --sarif=<file>` (`contract/contract.md` §10.2).

use std::fmt::Write;
use std::path::Path;

use tts_engine::compiler::bundle::display_path_from;

use super::cache::push_json_str;
use super::symexec::{ActorProofReport, ObligationReport, ObligationStatus};
use super::taint::ActorTaintAudit;

const RULES: [(&str, &str, &str); 5] = [
    (
        "TTS001",
        "handle_no_panic",
        "Actor handle must not end with error or unsupported",
    ),
    (
        "TTS002",
        "inductive_invariant",
        "Actor transitions must preserve exported invariant",
    ),
    (
        "TTS003",
        "init_invariant",
        "Initial actor start state must satisfy exported invariant",
    ),
    (
        "TTS004",
        "loop_invariant",
        "Loop @invariant must hold on initiation and consecution",
    ),
    (
        "TTS005",
        "crossing_taint",
        "Labeled values must not cross unapproved capability or reply sinks",
    ),
];

fn rule_id_for_obligation(name: &str) -> &'static str {
    match name {
        "handle_no_panic" => "TTS001",
        "inductive_invariant" => "TTS002",
        "init_invariant" => "TTS003",
        "loop_invariant" => "TTS004",
        _ => "TTS001",
    }
}

fn normalize_uri(path: &Path, anchor_dir: Option<&Path>) -> String {
    display_path_from(path, anchor_dir).replace('\\', "/")
}

fn parse_location_triple(loc: &str) -> Option<(&str, u32, u32)> {
    let mut parts = loc.rsplitn(3, ':');
    let col = parts.next()?.parse::<u32>().ok()?;
    let line = parts.next()?.parse::<u32>().ok()?;
    let raw_file = parts.next()?;
    if raw_file.is_empty() {
        return None;
    }
    Some((raw_file, line, col))
}

fn format_obligation_message(actor: &str, ob: &ObligationReport) -> String {
    let mut msg = format!("{} on {}: {}", ob.name, actor, ob.detail);
    if let Some(cex) = &ob.counterexample {
        if let Some(st) = &cex.state_json {
            let _ = write!(msg, "; state={st}");
        }
        if let Some(m) = &cex.msg_json {
            let _ = write!(msg, "; msg={m}");
        }
        if let Some(vc) = &cex.vm_confirmation {
            let _ = write!(msg, "; vm={vc}");
        }
    }
    msg
}

fn push_sarif_result(
    out: &mut String,
    first: &mut bool,
    rule_id: &str,
    level: &str,
    message: &str,
    uri: &str,
    region: Option<(u32, u32)>,
) {
    if !*first {
        out.push(',');
    }
    *first = false;
    out.push_str("{\"ruleId\":");
    push_json_str(out, rule_id);
    out.push_str(",\"level\":");
    push_json_str(out, level);
    out.push_str(",\"message\":{\"text\":");
    push_json_str(out, message);
    out.push_str("},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":");
    push_json_str(out, uri);
    out.push('}');
    if let Some((line, col)) = region.filter(|&(l, c)| l >= 1 && c >= 1) {
        let _ = write!(
            out,
            ",\"region\":{{\"startLine\":{line},\"startColumn\":{col}}}"
        );
    }
    out.push_str("}}]}");
}

pub fn render_sarif(
    anchor_dir: Option<&Path>,
    actor_files: &[(String, bool)],
    taint_audits: &[ActorTaintAudit],
    proof_reports: &[ActorProofReport],
) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"tts prove\",\"version\":");
    push_json_str(&mut out, env!("CARGO_PKG_VERSION"));
    out.push_str(",\"rules\":[");
    for (idx, (id, name, desc)) in RULES.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        push_json_str(&mut out, id);
        out.push_str(",\"name\":");
        push_json_str(&mut out, name);
        out.push_str(",\"shortDescription\":{\"text\":");
        push_json_str(&mut out, desc);
        out.push_str("}}");
    }
    out.push_str("]}},\"results\":[");

    let mut first = true;
    for (idx, (rep, audit)) in proof_reports.iter().zip(taint_audits).enumerate() {
        let default_uri = actor_files
            .get(idx)
            .map_or_else(String::new, |(f, _)| f.replace('\\', "/"));

        for v in &audit.violations {
            let uri = normalize_uri(Path::new(&v.file), anchor_dir);
            let msg = format!(
                "taint violation on {}: label {:?} reaches unapproved crossing sink {}",
                v.actor, v.label, v.sink
            );
            push_sarif_result(
                &mut out,
                &mut first,
                "TTS005",
                "error",
                &msg,
                &uri,
                Some((v.line, v.col)),
            );
        }

        for ob in &rep.obligations {
            let level = match ob.status {
                ObligationStatus::Proved => continue,
                ObligationStatus::Falsified => "error",
                ObligationStatus::Unproved => "warning",
            };
            let rule_id = rule_id_for_obligation(ob.name);
            let msg = format_obligation_message(&rep.actor, ob);
            let (uri, region) = match ob
                .counterexample
                .as_ref()
                .and_then(|c| parse_location_triple(&c.location))
            {
                Some((raw_file, line, col)) => (
                    normalize_uri(Path::new(raw_file), anchor_dir),
                    Some((line, col)),
                ),
                None => (default_uri.clone(), None),
            };
            push_sarif_result(&mut out, &mut first, rule_id, level, &msg, &uri, region);
        }
    }

    out.push_str("]}]}\n");
    out
}
