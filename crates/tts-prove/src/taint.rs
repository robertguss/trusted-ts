//! Capability-crossing taint & tenant policy checker (`contract.md` §10.2, `boxes.md` §5).

use std::collections::{BTreeSet, HashSet};

use tts_engine::compiler::meta::{
    CrossingEffect, ProgramMeta, SanitizerCallSite, SanitizerInfo, ShapeKind, ShapeSchema, TaintVal,
};
use tts_engine::sim::manifest_spec::{ActorSpec, ManifestSpec};

#[derive(Clone, Debug)]
pub struct TaintViolation {
    pub actor: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub sink: String,
    pub label: String,
}

#[derive(Clone, Debug)]
pub struct ActorTaintAudit {
    pub actor: String,
    pub declared_labels: Vec<String>,
    pub sanitizers: Vec<SanitizerInfo>,
    pub sanitizer_calls: Vec<SanitizerCallSite>,
    pub sinks_checked: usize,
    pub violations: Vec<TaintViolation>,
}

fn check_state_persistence(
    actor_name: &str,
    file: &str,
    line: u32,
    col: u32,
    state_schema: &ShapeSchema,
    state_taint: &TaintVal,
    violations: &mut Vec<TaintViolation>,
) {
    let mut allowed_in_state = BTreeSet::new();
    state_schema.reachable_labels(
        state_schema.root,
        &mut HashSet::new(),
        &mut allowed_in_state,
    );
    // Also check field-level state labels when `State` is an object type:
    if let Some(root_node) = state_schema.nodes.get(state_schema.root as usize)
        && let ShapeKind::Object(fields) = &root_node.kind
    {
        for (fname, ftaint) in &state_taint.fields {
            let mut field_allowed = root_node.labels.clone();
            if let Some(decl_field) = fields.iter().find(|f| &f.name == fname) {
                state_schema.reachable_labels(
                    decl_field.ty,
                    &mut HashSet::new(),
                    &mut field_allowed,
                );
            }
            for lbl in ftaint.all_labels() {
                if !field_allowed.contains(&lbl) {
                    violations.push(TaintViolation {
                        actor: actor_name.to_string(),
                        file: file.to_string(),
                        line,
                        col,
                        sink: format!("state.{fname}"),
                        label: lbl,
                    });
                }
            }
        }
        for lbl in &state_taint.direct {
            if !allowed_in_state.contains(lbl) {
                violations.push(TaintViolation {
                    actor: actor_name.to_string(),
                    file: file.to_string(),
                    line,
                    col,
                    sink: "state".to_string(),
                    label: lbl.clone(),
                });
            }
        }
        return;
    }

    for lbl in state_taint.all_labels() {
        if !allowed_in_state.contains(&lbl) {
            violations.push(TaintViolation {
                actor: actor_name.to_string(),
                file: file.to_string(),
                line,
                col,
                sink: "state".to_string(),
                label: lbl,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_allowed(
    actor_name: &str,
    file: &str,
    line: u32,
    col: u32,
    sink: &str,
    carried: BTreeSet<String>,
    allowed: &BTreeSet<String>,
    violations: &mut Vec<TaintViolation>,
) {
    for lbl in carried {
        if !allowed.contains(&lbl) {
            violations.push(TaintViolation {
                actor: actor_name.to_string(),
                file: file.to_string(),
                line,
                col,
                sink: sink.to_string(),
                label: lbl,
            });
        }
    }
}

pub fn check_standalone_taint(actor_name: &str, meta: &ProgramMeta) -> ActorTaintAudit {
    let mut violations = Vec::new();
    let empty_allowed = BTreeSet::new();
    for site in &meta.handle_returns {
        check_state_persistence(
            actor_name,
            &site.file,
            site.line,
            site.col,
            &meta.state_schema,
            &site.next_state_taint,
            &mut violations,
        );
        let carried = match &site.effect {
            CrossingEffect::StandaloneReply(tv) => tv.all_labels(),
            CrossingEffect::HostReply { taint, .. } => taint.all_labels(),
            CrossingEffect::HostAsk { taint, .. }
            | CrossingEffect::HostHttp { taint, .. }
            | CrossingEffect::HostPeer { taint, .. } => taint.all_labels(),
            CrossingEffect::HostTimer => BTreeSet::new(),
        };
        check_allowed(
            actor_name,
            &site.file,
            site.line,
            site.col,
            "reply",
            carried,
            &empty_allowed,
            &mut violations,
        );
    }

    ActorTaintAudit {
        actor: actor_name.to_string(),
        declared_labels: meta.declared_labels.iter().cloned().collect(),
        sanitizers: meta.sanitizers.clone(),
        sanitizer_calls: meta.sanitizer_calls.clone(),
        sinks_checked: meta.handle_returns.len(),
        violations,
    }
}

pub fn check_manifest_actor_taint(
    actor: &ActorSpec,
    manifest: &ManifestSpec,
    meta: &ProgramMeta,
) -> ActorTaintAudit {
    let mut violations = Vec::new();
    let reply_allowed: BTreeSet<String> = actor.reply_labels.iter().cloned().collect();

    for site in &meta.handle_returns {
        check_state_persistence(
            &actor.name,
            &site.file,
            site.line,
            site.col,
            &meta.state_schema,
            &site.next_state_taint,
            &mut violations,
        );
        match &site.effect {
            CrossingEffect::StandaloneReply(tv) => {
                check_allowed(
                    &actor.name,
                    &site.file,
                    site.line,
                    site.col,
                    "reply",
                    tv.all_labels(),
                    &reply_allowed,
                    &mut violations,
                );
            }
            CrossingEffect::HostReply { is_stop, taint } => {
                let sink = if *is_stop { "stop" } else { "reply" };
                check_allowed(
                    &actor.name,
                    &site.file,
                    site.line,
                    site.col,
                    sink,
                    taint.all_labels(),
                    &reply_allowed,
                    &mut violations,
                );
            }
            CrossingEffect::HostAsk { box_name, taint } => {
                let allowed =
                    match box_name {
                        Some(bname) => manifest
                            .boxes
                            .get(bname)
                            .map(|b| b.allow_labels.iter().cloned().collect())
                            .unwrap_or_default(),
                        None => intersect_labels(actor.boxes.iter().filter_map(|b| {
                            manifest.boxes.get(b).map(|s| s.allow_labels.as_slice())
                        })),
                    };
                let sink = match box_name {
                    Some(b) => format!("box:{b}"),
                    None => "box:*".to_string(),
                };
                check_allowed(
                    &actor.name,
                    &site.file,
                    site.line,
                    site.col,
                    &sink,
                    taint.all_labels(),
                    &allowed,
                    &mut violations,
                );
            }
            CrossingEffect::HostHttp { origin_name, taint } => {
                let allowed =
                    match origin_name {
                        Some(oname) => manifest
                            .http
                            .get(oname)
                            .map(|h| h.allow_labels.iter().cloned().collect())
                            .unwrap_or_default(),
                        None => intersect_labels(actor.http.iter().filter_map(|h| {
                            manifest.http.get(h).map(|s| s.allow_labels.as_slice())
                        })),
                    };
                let sink = match origin_name {
                    Some(o) => format!("http:{o}"),
                    None => "http:*".to_string(),
                };
                check_allowed(
                    &actor.name,
                    &site.file,
                    site.line,
                    site.col,
                    &sink,
                    taint.all_labels(),
                    &allowed,
                    &mut violations,
                );
            }
            CrossingEffect::HostPeer { to_name, taint } => {
                let allowed = match to_name {
                    Some(target) => {
                        let base = target.split_once(':').map_or(target.as_str(), |(p, _)| p);
                        manifest
                            .actors
                            .iter()
                            .find(|a| a.name == base)
                            .map(|a| a.allow_labels.iter().cloned().collect())
                            .unwrap_or_default()
                    }
                    None => intersect_labels(actor.peers.iter().filter_map(|p| {
                        let base = p.strip_suffix(":*").unwrap_or(p.as_str());
                        manifest
                            .actors
                            .iter()
                            .find(|a| a.name == base)
                            .map(|a| a.allow_labels.as_slice())
                    })),
                };
                let sink = match to_name {
                    Some(t) => format!("peer:{t}"),
                    None => "peer:*".to_string(),
                };
                check_allowed(
                    &actor.name,
                    &site.file,
                    site.line,
                    site.col,
                    &sink,
                    taint.all_labels(),
                    &allowed,
                    &mut violations,
                );
            }
            CrossingEffect::HostTimer => {}
        }
    }

    ActorTaintAudit {
        actor: actor.name.clone(),
        declared_labels: meta.declared_labels.iter().cloned().collect(),
        sanitizers: meta.sanitizers.clone(),
        sanitizer_calls: meta.sanitizer_calls.clone(),
        sinks_checked: meta.handle_returns.len(),
        violations,
    }
}

fn intersect_labels<'a>(mut iter: impl Iterator<Item = &'a [String]>) -> BTreeSet<String> {
    let Some(first) = iter.next() else {
        return BTreeSet::new();
    };
    let mut acc: BTreeSet<String> = first.iter().cloned().collect();
    for next in iter {
        let next_set: BTreeSet<&str> = next.iter().map(String::as_str).collect();
        acc.retain(|item| next_set.contains(item.as_str()));
    }
    acc
}
