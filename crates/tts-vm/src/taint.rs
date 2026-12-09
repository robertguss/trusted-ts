use std::collections::BTreeSet;

use tts_engine::compiler::meta::{CrossingEffect, ProgramMeta, TaintVal};

use crate::types::{TaintPolicy, TaintViolation};

fn resolve_labels(taint: &TaintVal, policy: &TaintPolicy) -> BTreeSet<String> {
    let mut resolved = BTreeSet::new();
    for raw in taint.all_labels() {
        if let Some(store) = raw.strip_prefix("\0kv:") {
            if store == "*" {
                for (sink, labels) in &policy.sink_allow_labels {
                    if sink.starts_with("kv:") {
                        resolved.extend(labels.iter().cloned());
                    }
                }
            } else if let Some(labels) = policy.sink_allow_labels.get(&format!("kv:{store}")) {
                resolved.extend(labels.iter().cloned());
            }
        } else {
            resolved.insert(raw);
        }
    }
    resolved
}

fn named_sink(
    prefix: &str,
    target: &Option<String>,
    policy: &TaintPolicy,
) -> (String, BTreeSet<String>) {
    let sink = format!("{prefix}:{}", target.as_deref().unwrap_or("*"));
    let allowed = target
        .as_deref()
        .and_then(|name| policy.sink_allow_labels.get(&format!("{prefix}:{name}")))
        .cloned()
        .unwrap_or_default();
    (sink, allowed)
}

pub fn check_taint(meta: &ProgramMeta, policy: &TaintPolicy) -> Vec<TaintViolation> {
    let mut violations = Vec::new();
    let empty = BTreeSet::new();
    for site in &meta.handle_returns {
        let (sink, taint, allowed): (String, &TaintVal, &BTreeSet<String>) = match &site.effect {
            CrossingEffect::StandaloneReply(t) | CrossingEffect::HostReply { taint: t, .. } => {
                ("reply".to_string(), t, &policy.allow_reply_labels)
            }
            CrossingEffect::Unclassified(t) => ("unclassified".to_string(), t, &empty),
            CrossingEffect::ToolCall { tool_name, taint } => {
                let sink_key = format!("tool:{tool_name}");
                let allowed = policy
                    .sink_allow_labels
                    .get(&sink_key)
                    .or_else(|| policy.sink_allow_labels.get(tool_name))
                    .unwrap_or(&empty);
                (sink_key, taint, allowed)
            }
            CrossingEffect::HostHttp { origin_name, taint } => {
                let (sink, allowed) = named_sink("http", origin_name, policy);
                record_violations(
                    &mut violations,
                    site,
                    &sink,
                    resolve_labels(taint, policy),
                    &allowed,
                );
                continue;
            }
            CrossingEffect::HostAsk { box_name, taint } => {
                let (sink, allowed) = named_sink("box", box_name, policy);
                record_violations(
                    &mut violations,
                    site,
                    &sink,
                    resolve_labels(taint, policy),
                    &allowed,
                );
                continue;
            }
            CrossingEffect::HostPeer { to_name, taint } => {
                let (sink, allowed) = named_sink("peer", to_name, policy);
                record_violations(
                    &mut violations,
                    site,
                    &sink,
                    resolve_labels(taint, policy),
                    &allowed,
                );
                continue;
            }
            CrossingEffect::HostKv { store_name, taint } => {
                let (sink, allowed) = named_sink("kv", store_name, policy);
                record_violations(
                    &mut violations,
                    site,
                    &sink,
                    resolve_labels(taint, policy),
                    &allowed,
                );
                continue;
            }
            CrossingEffect::HostCrypto { key_name, taint } => {
                let (sink, allowed) = named_sink("crypto", key_name, policy);
                record_violations(
                    &mut violations,
                    site,
                    &sink,
                    resolve_labels(taint, policy),
                    &allowed,
                );
                continue;
            }
            CrossingEffect::HostTimer => continue,
        };
        record_violations(
            &mut violations,
            site,
            &sink,
            resolve_labels(taint, policy),
            allowed,
        );
    }
    violations
}

fn record_violations(
    violations: &mut Vec<TaintViolation>,
    site: &tts_engine::compiler::meta::HandleReturnSite,
    sink: &str,
    carried: BTreeSet<String>,
    allowed: &BTreeSet<String>,
) {
    for label in carried {
        if !allowed.contains(&label) {
            violations.push(TaintViolation {
                file: site.file.clone(),
                line: site.line,
                col: site.col,
                sink: sink.to_string(),
                label,
            });
        }
    }
}
