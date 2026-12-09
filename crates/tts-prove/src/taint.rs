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
        let carried = if let Some(root_node) = state_schema.nodes.get(state_schema.root as usize)
            && let ShapeKind::Object { fields, rest } = &root_node.kind
        {
            let mut extra_allowed = root_node.labels.clone();
            if let Some(rest) = rest {
                state_schema.reachable_labels(*rest, &mut HashSet::new(), &mut extra_allowed);
            }
            for (fname, ftaint) in &state_taint.fields {
                let field_allowed = if let Some(decl_field) =
                    fields.iter().find(|f| &f.name == fname)
                {
                    let mut allowed = root_node.labels.clone();
                    state_schema.reachable_labels(decl_field.ty, &mut HashSet::new(), &mut allowed);
                    allowed
                } else {
                    extra_allowed.clone()
                };
                self.check(
                    &format!("state.{fname}"),
                    ftaint.all_labels(),
                    &field_allowed,
                    violations,
                );
            }
            if let Some(elem) = &state_taint.elem {
                self.check("state[*]", elem.all_labels(), &extra_allowed, violations);
            }
            state_taint.direct.clone()
        } else {
            state_taint.all_labels()
        };
        self.check("state", carried, &allowed_in_state, violations);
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
    let (mut violations, empty) = (Vec::new(), BTreeSet::new());
    for site in &meta.handle_returns {
        let sr = SiteRef {
            actor: actor_name,
            file: &site.file,
            line: site.line,
            col: site.col,
        };
        sr.check_state(&meta.state_schema, &site.next_state_taint, &mut violations);
        let carried = match &site.effect {
            CrossingEffect::StandaloneReply(t)
            | CrossingEffect::Unclassified(t)
            | CrossingEffect::HostReply { taint: t, .. }
            | CrossingEffect::HostAsk { taint: t, .. }
            | CrossingEffect::HostHttp { taint: t, .. }
            | CrossingEffect::HostPeer { taint: t, .. }
            | CrossingEffect::HostKv { taint: t, .. }
            | CrossingEffect::HostCrypto { taint: t, .. }
            | CrossingEffect::ToolCall { taint: t, .. } => t.all_labels(),
            CrossingEffect::HostTimer => BTreeSet::new(),
        };
        sr.check("reply", carried, &empty, &mut violations);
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
        None => {
            let mut iter = actor_targets
                .iter()
                .filter_map(|n| lookup(n).map(&labels_of));
            let Some(first) = iter.next() else {
                return BTreeSet::new();
            };
            let mut acc: BTreeSet<String> = first.iter().cloned().collect();
            for next in iter {
                acc.retain(|item| next.iter().any(|s| s == item));
            }
            acc
        }
    }
}

fn resolve_kv_labels(taint: &mut TaintVal, actor: &ActorSpec, manifest: &ManifestSpec) {
    let mut labels = BTreeSet::new();
    for label in &taint.direct {
        if let Some(target) = label.strip_prefix("\0kv:") {
            for store in &actor.kv {
                if (target == "*" || store == target)
                    && let Some(spec) = manifest.kv.get(store)
                {
                    labels.extend(spec.allow_labels.iter().cloned());
                }
            }
        } else {
            labels.insert(label.clone());
        }
    }
    taint.direct = labels;
    for field in taint.fields.values_mut() {
        resolve_kv_labels(field, actor, manifest);
    }
    if let Some(elem) = &mut taint.elem {
        resolve_kv_labels(elem, actor, manifest);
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
        let mut state = site.next_state_taint.clone();
        resolve_kv_labels(&mut state, actor, manifest);
        sr.check_state(&meta.state_schema, &state, &mut violations);
        let (sink, taint, allowed) = match &site.effect {
            CrossingEffect::StandaloneReply(t) => ("reply".to_string(), t, reply_allowed.clone()),
            CrossingEffect::Unclassified(t) => {
                ("unclassified crossing".to_string(), t, BTreeSet::new())
            }
            CrossingEffect::HostReply { is_stop, taint } => (
                if *is_stop { "stop" } else { "reply" }.to_string(),
                taint,
                reply_allowed.clone(),
            ),
            CrossingEffect::HostAsk { box_name, taint } => (
                sink_name("box", box_name),
                taint,
                allowed_labels_for(
                    box_name,
                    &actor.boxes,
                    |b| manifest.boxes.get(b),
                    |s| &s.allow_labels,
                ),
            ),
            CrossingEffect::HostHttp { origin_name, taint } => (
                sink_name("http", origin_name),
                taint,
                allowed_labels_for(
                    origin_name,
                    &actor.http,
                    |h| manifest.http.get(h),
                    |s| &s.allow_labels,
                ),
            ),
            CrossingEffect::HostPeer { to_name, taint } => {
                let find_peer = |base: &str| {
                    let base = base
                        .strip_suffix(":*")
                        .unwrap_or_else(|| base.split_once(':').map_or(base, |(p, _)| p));
                    manifest.actors.iter().find(|a| a.name == base)
                };
                (
                    sink_name("peer", to_name),
                    taint,
                    allowed_labels_for(to_name, &actor.peers, find_peer, |a| &a.allow_labels),
                )
            }
            CrossingEffect::HostKv { store_name, taint } => (
                sink_name("kv", store_name),
                taint,
                allowed_labels_for(
                    store_name,
                    &actor.kv,
                    |k| manifest.kv.get(k),
                    |s| &s.allow_labels,
                ),
            ),
            CrossingEffect::HostCrypto { key_name, taint } => (
                sink_name("crypto", key_name),
                taint,
                allowed_labels_for(
                    key_name,
                    &actor.crypto,
                    |k| manifest.crypto.get(k),
                    |s| &s.allow_labels,
                ),
            ),
            CrossingEffect::ToolCall { tool_name, taint } => {
                (format!("tool:{tool_name}"), taint, BTreeSet::new())
            }
            CrossingEffect::HostTimer => continue,
        };
        let mut taint = taint.clone();
        resolve_kv_labels(&mut taint, actor, manifest);
        sr.check(&sink, taint.all_labels(), &allowed, &mut violations);
    }

    build_audit(&actor.name, meta, violations)
}
