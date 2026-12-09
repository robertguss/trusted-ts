//! Synchronous in-memory analysis, diagnostics, code actions, and hover rendering for `tts lsp`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use tts_engine::compiler::check_diag::{CheckDiagnostic, check_and_compile_in_memory};
use tts_engine::compiler::meta::{CrossingEffect, ProgramMeta};
use tts_engine::sim::manifest_spec::{JsonVal, load_manifest_spec};
use tts_kernel::names::Names;
use tts_prove::symexec::{ActorProofReport, ObligationStatus};
use tts_prove::taint::{ActorTaintAudit, check_manifest_actor_taint, check_standalone_taint};

use super::rpc::{json_quote, paths_refer_same, push_json_str, rpc_notification};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LspRange {
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

impl LspRange {
    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        let before = self.end_line < other.start_line
            || (self.end_line == other.start_line && self.end_col < other.start_col);
        let after = other.end_line < self.start_line
            || (other.end_line == self.start_line && other.end_col < self.start_col);
        !before && !after
    }
}

#[derive(Clone, Debug)]
pub(crate) struct LspDiag {
    pub range: LspRange,
    pub severity: u8,
    pub code: String,
    pub source: &'static str,
    pub message: String,
    pub hint: Option<String>,
    pub candidate_invariants: Vec<String>,
}

pub(crate) struct DocState {
    pub uri: String,
    pub path: PathBuf,
    pub version: i64,
    pub text: String,
    pub fast_diags: Vec<LspDiag>,
    pub taint_audit: Option<ActorTaintAudit>,
    pub meta: Option<ProgramMeta>,
    pub proof_report: Option<(i64, ActorProofReport)>,
}

pub(crate) struct FastAnalysis {
    pub fast_diags: Vec<LspDiag>,
    pub taint_audit: Option<ActorTaintAudit>,
    pub meta: Option<ProgramMeta>,
    pub provable_actor: bool,
}

fn line_at(text: &str, line_idx: u32) -> &str {
    text.split('\n')
        .nth(line_idx as usize)
        .map_or("", |l| l.trim_end_matches('\r'))
}

fn utf16_col_to_byte(line: &str, utf16_col: u32) -> usize {
    let mut units = 0u32;
    for (byte_idx, ch) in line.char_indices() {
        if units >= utf16_col {
            return byte_idx;
        }
        units += ch.len_utf16() as u32;
    }
    line.len()
}

fn utf16_pos_to_byte(text: &str, line_idx: u32, utf16_col: u32) -> usize {
    let mut offset = 0usize;
    for (idx, chunk) in text.split_inclusive('\n').enumerate() {
        if idx as u32 == line_idx {
            let body = chunk.trim_end_matches(['\r', '\n']);
            return offset + utf16_col_to_byte(body, utf16_col);
        }
        offset += chunk.len();
    }
    text.len()
}

pub(crate) fn apply_content_changes(text: &mut String, changes: &[JsonVal]) {
    for change in changes {
        let Some(new_text) = change.get("text").and_then(JsonVal::as_str) else {
            continue;
        };
        if let Some(range) = change.get("range")
            && let (Some(start), Some(end)) = (range.get("start"), range.get("end"))
            && let (Some(sl), Some(sc), Some(el), Some(ec)) = (
                start.get("line").and_then(JsonVal::as_u64),
                start.get("character").and_then(JsonVal::as_u64),
                end.get("line").and_then(JsonVal::as_u64),
                end.get("character").and_then(JsonVal::as_u64),
            )
        {
            let start_b = utf16_pos_to_byte(text, sl as u32, sc as u32);
            let end_b = utf16_pos_to_byte(text, el as u32, ec as u32).max(start_b);
            text.replace_range(start_b..end_b, new_text);
        } else {
            text.clear();
            text.push_str(new_text);
        }
    }
}

fn token_end_col(text: &str, line0: u32, col0: u32) -> u32 {
    let line = line_at(text, line0);
    let start_b = utf16_col_to_byte(line, col0);
    let rest = &line[start_b..];
    if rest.is_empty() {
        return col0;
    }
    let mut units = 0u32;
    let first = rest.chars().next().unwrap_or(' ');
    if first.is_ascii_alphanumeric() || first == '_' || first == '$' {
        for ch in rest.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
                units += ch.len_utf16() as u32;
            } else {
                break;
            }
        }
    } else if rest.starts_with("==") || rest.starts_with("!=") {
        units = 2;
    } else {
        units = first.len_utf16() as u32;
    }
    col0 + units.max(1)
}

fn diag_from_check(text: &str, doc_path: &Path, d: CheckDiagnostic) -> LspDiag {
    let same_file = d.file.is_empty() || paths_refer_same(Path::new(&d.file), doc_path);
    let (line0, col0, message) = if same_file {
        (d.line.saturating_sub(1), d.col.saturating_sub(1), d.message)
    } else {
        (
            0,
            0,
            format!("{}:{}:{}: {}", d.file, d.line, d.col, d.message),
        )
    };
    let end_col = token_end_col(text, line0, col0);
    LspDiag {
        range: LspRange {
            start_line: line0,
            start_col: col0,
            end_line: line0,
            end_col,
        },
        severity: 1,
        code: d.code,
        source: d.source,
        message,
        hint: d.hint,
        candidate_invariants: Vec::new(),
    }
}

fn actor_name_for_path(path: &Path) -> String {
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    stem.strip_suffix(".ts").unwrap_or(&stem).to_string()
}

fn run_taint_check(path: &Path, meta: &ProgramMeta) -> ActorTaintAudit {
    if let Some(parent) = path.parent() {
        let manifest_path = parent.join("manifest.json");
        if manifest_path.is_file()
            && let Ok(spec) = load_manifest_spec(&manifest_path)
            && let Some(actor) = spec
                .actors
                .iter()
                .find(|a| paths_refer_same(&a.program, path))
        {
            return check_manifest_actor_taint(actor, &spec, meta);
        }
    }
    let actor_name = actor_name_for_path(path);
    check_standalone_taint(&actor_name, meta)
}

pub(crate) fn analyze_document(path: &Path, text: &str) -> FastAnalysis {
    let mut names = Names::default();
    let (check_diags, compiled) = check_and_compile_in_memory(path, Some(text), &mut names);
    let mut fast_diags: Vec<LspDiag> = check_diags
        .into_iter()
        .map(|d| diag_from_check(text, path, d))
        .collect();
    let is_test = path
        .file_name()
        .is_some_and(|n| n.to_string_lossy().ends_with(".test.ts"));
    let (taint_audit, meta, provable_actor) = match compiled {
        Ok((_program, meta)) if !is_test => {
            let audit = run_taint_check(path, &meta);
            for v in &audit.violations {
                let same_file = v.file.is_empty() || paths_refer_same(Path::new(&v.file), path);
                let line0 = if same_file {
                    v.line.saturating_sub(1)
                } else {
                    0
                };
                let col0 = if same_file {
                    v.col.saturating_sub(1)
                } else {
                    0
                };
                let end_col = token_end_col(text, line0, col0);
                fast_diags.push(LspDiag {
                    range: LspRange {
                        start_line: line0,
                        start_col: col0,
                        end_line: line0,
                        end_col,
                    },
                    severity: 1,
                    code: "TTS005".to_string(),
                    source: "tts-taint",
                    message: format!(
                        "taint violation: label {:?} reaches unapproved crossing sink {}",
                        v.label, v.sink
                    ),
                    hint: None,
                    candidate_invariants: Vec::new(),
                });
            }
            let provable = fast_diags
                .iter()
                .all(|d| d.source != "tsc" && d.source != "tts");
            (Some(audit), Some(meta), provable)
        }
        _ => (None, None, false),
    };
    FastAnalysis {
        fast_diags,
        taint_audit,
        meta,
        provable_actor,
    }
}

fn parse_loc_triple(loc: &str) -> Option<(&str, u32, u32)> {
    let mut parts = loc.rsplitn(3, ':');
    let col = parts.next()?.parse::<u32>().ok()?;
    let line = parts.next()?.parse::<u32>().ok()?;
    let file = parts.next()?;
    (!file.is_empty()).then_some((file, line, col))
}

fn obligation_rule_code(name: &str) -> &'static str {
    match name {
        "handle_no_panic" => "TTS001",
        "inductive_invariant" => "TTS002",
        "init_invariant" => "TTS003",
        "loop_invariant" => "TTS004",
        "migrate_no_panic" | "migrate_preserves_invariant" => "TTS006",
        _ => "TTS001",
    }
}

pub(crate) fn proof_diagnostics(
    path: &Path,
    text: &str,
    meta: Option<&ProgramMeta>,
    report: &ActorProofReport,
) -> Vec<LspDiag> {
    let mut out = Vec::new();
    for ob in &report.obligations {
        let severity = match ob.status {
            ObligationStatus::Proved => continue,
            ObligationStatus::Falsified => 1,
            ObligationStatus::Unproved => 2,
        };
        let (mut line0, mut col0) = ob
            .counterexample
            .as_ref()
            .and_then(|c| parse_loc_triple(&c.location))
            .filter(|(f, _, _)| paths_refer_same(Path::new(f), path))
            .map_or((0, 0), |(_, l, c)| {
                (l.saturating_sub(1), c.saturating_sub(1))
            });
        if ob.status == ObligationStatus::Unproved
            && !ob.candidate_invariants.is_empty()
            && let Some(m) = meta
            && let Some((loop_line, loop_col)) = find_loop_header_line(path, m, line0)
        {
            line0 = loop_line;
            col0 = loop_col;
        }
        let end_col = token_end_col(text, line0, col0);
        let mut msg = format!("{}: {}", ob.name, ob.detail);
        if let Some(cex) = &ob.counterexample
            && let Some(st) = &cex.state_json
        {
            let _ = write!(msg, " (state={st}");
            if let Some(m) = &cex.msg_json {
                let _ = write!(msg, ", msg={m}");
            }
            msg.push(')');
        }
        if let Some(first_cand) = ob.candidate_invariants.first() {
            let _ = write!(msg, " [hint: {first_cand}]");
        }
        out.push(LspDiag {
            range: LspRange {
                start_line: line0,
                start_col: col0,
                end_line: line0,
                end_col,
            },
            severity,
            code: obligation_rule_code(ob.name).to_string(),
            source: "tts-prove",
            message: msg,
            hint: ob.candidate_invariants.first().cloned(),
            candidate_invariants: ob.candidate_invariants.clone(),
        });
    }
    out
}

fn find_loop_header_line(path: &Path, meta: &ProgramMeta, near_line0: u32) -> Option<(u32, u32)> {
    let mut best: Option<(u32, u32, u32)> = None;
    for lm in &meta.loops {
        if let Some((f, l, c)) = parse_loc_triple(&lm.location)
            && paths_refer_same(Path::new(f), path)
        {
            let l0 = l.saturating_sub(1);
            let c0 = c.saturating_sub(1);
            if l0 <= near_line0 {
                let dist = near_line0 - l0;
                if best.is_none_or(|(bd, _, _)| dist < bd) {
                    best = Some((dist, l0, c0));
                }
            }
        }
    }
    best.map(|(_, l, c)| (l, c)).or_else(|| {
        meta.loops
            .iter()
            .filter_map(|lm| parse_loc_triple(&lm.location))
            .find(|(f, _, _)| paths_refer_same(Path::new(f), path))
            .map(|(_, l, c)| (l.saturating_sub(1), c.saturating_sub(1)))
    })
}

pub(crate) fn merged_diagnostics(doc: &DocState) -> Vec<LspDiag> {
    let mut all = doc.fast_diags.clone();
    if let Some((ver, report)) = &doc.proof_report
        && *ver == doc.version
    {
        all.extend(proof_diagnostics(
            &doc.path,
            &doc.text,
            doc.meta.as_ref(),
            report,
        ));
    }
    all
}

fn push_range_json(out: &mut String, r: LspRange) {
    let _ = write!(
        out,
        r#"{{"start":{{"line":{},"character":{}}},"end":{{"line":{},"character":{}}}}}"#,
        r.start_line, r.start_col, r.end_line, r.end_col
    );
}

fn push_diag_json(out: &mut String, d: &LspDiag) {
    out.push_str(r#"{"range":"#);
    push_range_json(out, d.range);
    let _ = write!(out, r#","severity":{},"code":"#, d.severity);
    push_json_str(out, &d.code);
    out.push_str(r#","source":"#);
    push_json_str(out, d.source);
    out.push_str(r#","message":"#);
    push_json_str(out, &d.message);
    out.push('}');
}

pub(crate) fn publish_diagnostics_notification(uri: &str, diags: &[LspDiag]) -> String {
    let mut params = String::with_capacity(64 + diags.len() * 160);
    params.push_str(r#"{"uri":"#);
    push_json_str(&mut params, uri);
    params.push_str(r#","diagnostics":["#);
    for (idx, d) in diags.iter().enumerate() {
        if idx > 0 {
            params.push(',');
        }
        push_diag_json(&mut params, d);
    }
    params.push_str("]}");
    rpc_notification("textDocument/publishDiagnostics", &params)
}

fn line_indent(text: &str, line0: u32) -> String {
    line_at(text, line0)
        .chars()
        .take_while(|c| matches!(c, ' ' | '\t'))
        .collect()
}

fn find_operator_on_line(line: &str, col0: u32, needle: &str) -> Option<(u32, u32)> {
    let start_b = utf16_col_to_byte(line, col0);
    if line[start_b..].starts_with(needle) {
        return Some((col0, col0 + needle.len() as u32));
    }
    let idx = line.find(needle)?;
    let prefix_u16: u32 = line[..idx].chars().map(|c| c.len_utf16() as u32).sum();
    Some((prefix_u16, prefix_u16 + needle.len() as u32))
}

fn refusal_quickfix_edit(text: &str, d: &LspDiag) -> Option<(String, LspRange, String)> {
    let hint = d.hint.as_deref()?;
    let line = line_at(text, d.range.start_line);
    if d.message == "the operator == is not allowed"
        && let Some((sc, ec)) = find_operator_on_line(line, d.range.start_col, "==")
    {
        return Some((
            "Replace '==' with '==='".to_string(),
            LspRange {
                start_line: d.range.start_line,
                start_col: sc,
                end_line: d.range.start_line,
                end_col: ec,
            },
            "===".to_string(),
        ));
    }
    if d.message == "the operator != is not allowed"
        && let Some((sc, ec)) = find_operator_on_line(line, d.range.start_col, "!=")
    {
        return Some((
            "Replace '!=' with '!=='".to_string(),
            LspRange {
                start_line: d.range.start_line,
                start_col: sc,
                end_line: d.range.start_line,
                end_col: ec,
            },
            "!==".to_string(),
        ));
    }
    if d.message == "var is not allowed"
        && let Some((sc, ec)) = find_operator_on_line(line, d.range.start_col, "var")
    {
        return Some((
            "Replace 'var' with 'let'".to_string(),
            LspRange {
                start_line: d.range.start_line,
                start_col: sc,
                end_line: d.range.start_line,
                end_col: ec,
            },
            "let".to_string(),
        ));
    }
    if d.message.starts_with("TSNonNullExpression")
        && let Some((sc, ec)) = find_operator_on_line(line, d.range.start_col, "!")
    {
        return Some((
            "Remove non-null assertion '!'".to_string(),
            LspRange {
                start_line: d.range.start_line,
                start_col: sc,
                end_line: d.range.start_line,
                end_col: ec,
            },
            String::new(),
        ));
    }
    let indent = line_indent(text, d.range.start_line);
    Some((
        format!("tts fix hint: {hint}"),
        LspRange {
            start_line: d.range.start_line,
            start_col: 0,
            end_line: d.range.start_line,
            end_col: 0,
        },
        format!("{indent}/* tts: {hint} */\n"),
    ))
}

fn push_code_action_json(
    out: &mut String,
    first: &mut bool,
    title: &str,
    uri: &str,
    edit_range: LspRange,
    new_text: &str,
    preferred: bool,
) {
    if !*first {
        out.push(',');
    }
    *first = false;
    out.push_str(r#"{"title":"#);
    push_json_str(out, title);
    out.push_str(r#","kind":"quickfix""#);
    if preferred {
        out.push_str(r#","isPreferred":true"#);
    }
    out.push_str(r#","edit":{"changes":{"#);
    push_json_str(out, uri);
    out.push_str(r#":[{"range":"#);
    push_range_json(out, edit_range);
    out.push_str(r#","newText":"#);
    push_json_str(out, new_text);
    out.push_str("}]}}}");
}

pub(crate) fn build_code_actions_json(doc: &DocState, req_range: LspRange) -> String {
    let mut out = String::from("[");
    let mut first = true;
    for d in &doc.fast_diags {
        if d.source == "tts"
            && d.range.overlaps(&req_range)
            && let Some((title, edit_range, new_text)) = refusal_quickfix_edit(&doc.text, d)
        {
            push_code_action_json(
                &mut out, &mut first, &title, &doc.uri, edit_range, &new_text, true,
            );
        }
    }
    if let Some((ver, report)) = &doc.proof_report
        && *ver == doc.version
    {
        let mut emitted = Vec::new();
        for d in proof_diagnostics(&doc.path, &doc.text, doc.meta.as_ref(), report) {
            if d.candidate_invariants.is_empty() {
                continue;
            }
            if !d.range.overlaps(&req_range)
                && !(req_range.start_line <= d.range.start_line
                    && req_range.end_line >= d.range.start_line)
            {
                continue;
            }
            let target_line = d.range.start_line;
            let indent = line_indent(&doc.text, target_line);
            for cand in &d.candidate_invariants {
                if emitted.contains(&(target_line, cand.clone())) {
                    continue;
                }
                emitted.push((target_line, cand.clone()));
                push_code_action_json(
                    &mut out,
                    &mut first,
                    &format!("Insert {cand}"),
                    &doc.uri,
                    LspRange {
                        start_line: target_line,
                        start_col: 0,
                        end_line: target_line,
                        end_col: 0,
                    },
                    &format!("{indent}{cand}\n"),
                    true,
                );
            }
        }
    }
    out.push(']');
    out
}

fn describe_effect(effect: &CrossingEffect) -> (String, Vec<String>) {
    match effect {
        CrossingEffect::StandaloneReply(t) => {
            ("reply".to_string(), t.all_labels().into_iter().collect())
        }
        CrossingEffect::Unclassified(t) => (
            "unclassified".to_string(),
            t.all_labels().into_iter().collect(),
        ),
        CrossingEffect::HostReply { is_stop, taint } => (
            if *is_stop { "stop" } else { "reply" }.to_string(),
            taint.all_labels().into_iter().collect(),
        ),
        CrossingEffect::HostAsk { box_name, taint } => (
            format!("box:{}", box_name.as_deref().unwrap_or("*")),
            taint.all_labels().into_iter().collect(),
        ),
        CrossingEffect::HostHttp { origin_name, taint } => (
            format!("http:{}", origin_name.as_deref().unwrap_or("*")),
            taint.all_labels().into_iter().collect(),
        ),
        CrossingEffect::HostPeer { to_name, taint } => (
            format!("peer:{}", to_name.as_deref().unwrap_or("*")),
            taint.all_labels().into_iter().collect(),
        ),
        CrossingEffect::HostKv { store_name, taint } => (
            format!("kv:{}", store_name.as_deref().unwrap_or("*")),
            taint.all_labels().into_iter().collect(),
        ),
        CrossingEffect::HostCrypto { key_name, taint } => (
            format!("crypto:{}", key_name.as_deref().unwrap_or("*")),
            taint.all_labels().into_iter().collect(),
        ),
        CrossingEffect::ToolCall { tool_name, taint } => (
            format!("tool:{tool_name}"),
            taint.all_labels().into_iter().collect(),
        ),
        CrossingEffect::HostTimer => ("timer".to_string(), Vec::new()),
    }
}

pub(crate) fn build_hover_json(doc: &DocState, line0: u32, _col0: u32) -> String {
    let mut sections: Vec<String> = Vec::new();
    let line1 = line0 + 1;

    if let Some(meta) = &doc.meta {
        if !meta.declared_labels.is_empty() {
            let labels: Vec<&str> = meta.declared_labels.iter().map(String::as_str).collect();
            sections.push(format!(
                "**Declared `__label` brands:** `{}`",
                labels.join("`, `")
            ));
        }
        let mut sink_lines = Vec::new();
        for site in &meta.handle_returns {
            let on_line = site.line == line1 && paths_refer_same(Path::new(&site.file), &doc.path);
            let (sink, labels) = describe_effect(&site.effect);
            if on_line || !labels.is_empty() {
                let lbls = if labels.is_empty() {
                    "clean".to_string()
                } else {
                    labels.join(", ")
                };
                sink_lines.push(format!("- `{sink}` (line {}): `{lbls}`", site.line));
            }
        }
        if !sink_lines.is_empty() {
            sections.push(format!("**Crossing sinks:**\n{}", sink_lines.join("\n")));
        }
        if !meta.sanitizers.is_empty() || !meta.sanitizer_calls.is_empty() {
            let mut san_lines = Vec::new();
            for s in &meta.sanitizers {
                san_lines.push(format!(
                    "- `@sanitizer` `{}` (line {}): strips `{}`",
                    s.function,
                    s.line,
                    s.stripped_labels.join(", ")
                ));
            }
            for c in &meta.sanitizer_calls {
                san_lines.push(format!(
                    "- call `{}` (line {}): strips `{}`",
                    c.function,
                    c.line,
                    c.stripped_labels.join(", ")
                ));
            }
            sections.push(format!("**Sanitizers:**\n{}", san_lines.join("\n")));
        }
    }

    if let Some(audit) = &doc.taint_audit
        && !audit.violations.is_empty()
    {
        let viols: Vec<String> = audit
            .violations
            .iter()
            .map(|v| format!("- line {}: label `{}` -> `{}`", v.line, v.label, v.sink))
            .collect();
        sections.push(format!("**Taint violations:**\n{}", viols.join("\n")));
    }

    if let Some((ver, report)) = &doc.proof_report
        && *ver == doc.version
    {
        let mut lines = Vec::new();
        for ob in &report.obligations {
            lines.push(format!(
                "- `{}`: **{}** — {}",
                ob.name,
                ob.status.label(),
                ob.detail
            ));
            if let Some(cex) = &ob.counterexample {
                if let Some(st) = &cex.state_json {
                    lines.push(format!("  - counterexample state: `{st}`"));
                }
                if let Some(m) = &cex.msg_json {
                    lines.push(format!("  - counterexample msg: `{m}`"));
                }
                if let Some(vm) = &cex.vm_confirmation {
                    lines.push(format!("  - VM confirm: `{vm}`"));
                }
            }
            for cand in &ob.candidate_invariants {
                lines.push(format!("  - candidate: `{cand}`"));
            }
        }
        sections.push(format!(
            "**Z3 Proof (`{}`):**\n{}",
            report.actor,
            lines.join("\n")
        ));
    }

    if sections.is_empty() {
        return "null".to_string();
    }
    let markdown = sections.join("\n\n");
    format!(
        r#"{{"contents":{{"kind":"markdown","value":{}}}}}"#,
        json_quote(&markdown)
    )
}
