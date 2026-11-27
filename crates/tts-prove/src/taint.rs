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

struct SiteRef<'a> {
    actor: &'a str,
    file: &'a str,
    line: u32,
    col: u32,
}

impl SiteRef<'_> {
    fn check(
        &self,
        sink: &str,
        carried: BTreeSet<String>,
        allowed: &BTreeSet<String>,
        violations: &mut Vec<TaintViolation>,
    ) {
        for lbl in carried {
            if !allowed.contains(&lbl) {
                violations.push(TaintViolation {
                    actor: self.actor.to_string(),
                    file: self.file.to_string(),
                    line: self.line,
                    col: self.col,
                    sink: sink.to_string(),
                    label: lbl,
                });
            }
        }
    }

    fn check_state(
        &self,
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
                self.check(
                    &format!("state.{fname}"),
                    ftaint.all_labels(),
                    &field_allowed,
                    violations,
                );
            }
            self.check(
                "state",
                state_taint.direct.clone(),
                &allowed_in_state,
                violations,
            );
            return;
        }
        self.check(
            "state",
            state_taint.all_labels(),
            &allowed_in_state,
            violations,
        );
    }
}

fn build_audit(
    actor: &str,
    meta: &ProgramMeta,
    violations: Vec<TaintViolation>,
) -> ActorTaintAudit {
    ActorTaintAudit {
        actor: actor.to_string(),
        declared_labels: meta.declared_labels.iter().cloned().collect(),
        sanitizers: meta.sanitizers.clone(),
        sanitizer_calls: meta.sanitizer_calls.clone(),
        sinks_checked: meta.handle_returns.len(),
        violations,
    }
}

pub fn check_standalone_taint(actor_name: &str, meta: &ProgramMeta) -> ActorTaintAudit {
    let mut violations = Vec::new();
    let empty_allowed = BTreeSet::new();
    for site in &meta.handle_returns {
        let sr = SiteRef {
            actor: actor_name,
            file: &site.file,
            line: site.line,
            col: site.col,
        };
        sr.check_state(&meta.state_schema, &site.next_state_taint, &mut violations);
        let carried = match &site.effect {
            CrossingEffect::StandaloneReply(tv) => tv.all_labels(),
            CrossingEffect::HostReply { taint, .. }
            | CrossingEffect::HostAsk { taint, .. }
            | CrossingEffect::HostHttp { taint, .. }
            | CrossingEffect::HostPeer { taint, .. } => taint.all_labels(),
            CrossingEffect::HostTimer => BTreeSet::new(),
        };
        sr.check("reply", carried, &empty_allowed, &mut violations);
    }
    build_audit(actor_name, meta, violations)
}

fn allowed_labels_for<'a, T: 'a>(
    target: &Option<String>,
    actor_targets: &[String],
    lookup: impl Fn(&str) -> Option<&'a T>,
    labels_of: impl Fn(&'a T) -> &'a [String],
) -> BTreeSet<String> {
    match target {
        Some(name) => {
            lookup(name).map_or_else(BTreeSet::new, |s| labels_of(s).iter().cloned().collect())
        }
        None => intersect_labels(
            actor_targets
                .iter()
                .filter_map(|name| lookup(name).map(&labels_of)),
        ),
    }
}

pub fn check_manifest_actor_taint(
    actor: &ActorSpec,
    manifest: &ManifestSpec,
    meta: &ProgramMeta,
) -> ActorTaintAudit {
    let mut violations = Vec::new();
    let reply_allowed: BTreeSet<String> = actor.reply_labels.iter().cloned().collect();
    let sink_name = |prefix: &str, target: &Option<String>| {
        format!("{prefix}:{}", target.as_deref().unwrap_or("*"))
    };

    for site in &meta.handle_returns {
        let sr = SiteRef {
            actor: &actor.name,
            file: &site.file,
            line: site.line,
            col: site.col,
        };
        sr.check_state(&meta.state_schema, &site.next_state_taint, &mut violations);
        match &site.effect {
            CrossingEffect::StandaloneReply(tv) => {
                sr.check("reply", tv.all_labels(), &reply_allowed, &mut violations);
            }
            CrossingEffect::HostReply { is_stop, taint } => {
                sr.check(
                    if *is_stop { "stop" } else { "reply" },
                    taint.all_labels(),
                    &reply_allowed,
                    &mut violations,
                );
            }
            CrossingEffect::HostAsk { box_name, taint } => {
                let allowed = allowed_labels_for(
                    box_name,
                    &actor.boxes,
                    |b| manifest.boxes.get(b),
                    |s| s.allow_labels.as_slice(),
                );
                sr.check(
                    &sink_name("box", box_name),
                    taint.all_labels(),
                    &allowed,
                    &mut violations,
                );
            }
            CrossingEffect::HostHttp { origin_name, taint } => {
                let allowed = allowed_labels_for(
                    origin_name,
                    &actor.http,
                    |h| manifest.http.get(h),
                    |s| s.allow_labels.as_slice(),
                );
                sr.check(
                    &sink_name("http", origin_name),
                    taint.all_labels(),
                    &allowed,
                    &mut violations,
                );
            }
            CrossingEffect::HostPeer { to_name, taint } => {
                let find_peer = |base: &str| {
                    let base = base
                        .strip_suffix(":*")
                        .unwrap_or_else(|| base.split_once(':').map_or(base, |(p, _)| p));
                    manifest.actors.iter().find(|a| a.name == base)
                };
                let allowed = allowed_labels_for(to_name, &actor.peers, find_peer, |a| {
                    a.allow_labels.as_slice()
                });
                sr.check(
                    &sink_name("peer", to_name),
                    taint.all_labels(),
                    &allowed,
                    &mut violations,
                );
            }
            CrossingEffect::HostTimer => {}
        }
    }

    build_audit(&actor.name, meta, violations)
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
