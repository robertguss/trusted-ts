//! One-command incident test synthesis (`tts-box repro --seq=<n>`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};

use crate::wal_read::{
    CompiledManifest, HeadlessHost, TurnRow, WalReader, format_json_val, json_quote,
};

fn is_literal_key(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && !tts_kernel::message::refused_property(s.encode_utf16())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn format_snapshot_literal(value: &JsonVal, uses_entries: &mut bool) -> String {
    match value {
        JsonVal::Obj(entries) => {
            if let [(key, JsonVal::Arr(items))] = entries.as_slice() {
                if key == "__tts_set" {
                    return format!(
                        "new Set({})",
                        format_ts_literal(&JsonVal::Arr(items.clone()))
                    );
                }
                if key == "__tts_map" {
                    let pairs = items
                        .iter()
                        .map(|item| match item {
                            JsonVal::Arr(parts) if parts.len() == 1 => {
                                format!("[{}, undefined]", format_ts_literal(&parts[0]))
                            }
                            JsonVal::Arr(parts) if parts.len() == 2 => format!(
                                "[{}, {}]",
                                format_ts_literal(&parts[0]),
                                format_snapshot_literal(&parts[1], uses_entries)
                            ),
                            other => format_ts_literal(other),
                        })
                        .collect::<Vec<_>>();
                    return format!("new Map([{}])", pairs.join(", "));
                }
            }
            let literal = entries.iter().all(|(key, _)| is_literal_key(key));
            let fields = entries
                .iter()
                .map(|(key, value)| {
                    let child = format_snapshot_literal(value, uses_entries);
                    if literal {
                        format!("{key}: {child}")
                    } else {
                        format!("[{}, {child}]", json_quote(key))
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            if literal {
                format!("{{ {fields} }}")
            } else {
                *uses_entries = true;
                format!("reproObject([{fields}])")
            }
        }
        JsonVal::Arr(items) => {
            let parts = items
                .iter()
                .map(|child| format_snapshot_literal(child, uses_entries))
                .collect::<Vec<_>>();
            format!("[{}]", parts.join(", "))
        }
        other => format_ts_literal(other),
    }
}

fn format_ts_literal(v: &JsonVal) -> String {
    match v {
        JsonVal::Null => "null".to_string(),
        JsonVal::Bool(b) => b.to_string(),
        JsonVal::Num(_) => format_json_val(v),
        JsonVal::Str(s) => json_quote(s),
        JsonVal::Arr(items) => {
            let parts: Vec<String> = items.iter().map(format_ts_literal).collect();
            format!("[{}]", parts.join(", "))
        }
        JsonVal::Obj(entries) => {
            if entries.iter().all(|(k, _)| is_literal_key(k)) {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, val)| format!("{k}: {}", format_ts_literal(val)))
                    .collect();
                format!("{{ {} }}", parts.join(", "))
            } else {
                format!("JSON.parse({})", json_quote(&format_json_val(v)))
            }
        }
    }
}

const USAGE: &str =
    "usage: tts-box repro --seq=<n> [--workflow] [--out=<file.test.ts>] <manifest> <db>";

struct ReproArgs {
    seq: u64,
    workflow: bool,
    out: Option<PathBuf>,
    manifest: PathBuf,
    db: PathBuf,
}

fn parse_args(args: &[OsString]) -> Result<ReproArgs, String> {
    let mut seq = None;
    let mut workflow = false;
    let mut out = None;
    let mut pos = Vec::new();
    for a in args {
        let s = a.to_str().ok_or("invalid UTF-8 argument")?;
        if let Some(n) = s.strip_prefix("--seq=") {
            let parsed = n
                .parse::<u64>()
                .ok()
                .filter(|&v| v >= 1)
                .ok_or_else(|| format!("invalid --seq value {n:?}"))?;
            seq = Some(parsed);
        } else if s == "--workflow" {
            workflow = true;
        } else if let Some(p) = s.strip_prefix("--out=") {
            if p.is_empty() {
                return Err("--out requires a path".to_string());
            }
            out = Some(PathBuf::from(p));
        } else if s.starts_with('-') {
            return Err(format!("unknown repro flag {s:?}"));
        } else {
            pos.push(PathBuf::from(s));
        }
    }
    let Some(seq) = seq else {
        return Err(USAGE.to_string());
    };
    if pos.len() != 2 {
        return Err(USAGE.to_string());
    }
    let db = pos.pop().expect("two args");
    let manifest = pos.pop().expect("two args");
    Ok(ReproArgs {
        seq,
        workflow,
        out,
        manifest,
        db,
    })
}

fn relative_import_path(from_file: Option<&Path>, target: &Path) -> String {
    let target_abs = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let base_dir = from_file.map_or_else(
        || {
            target_abs
                .parent()
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        },
        |file| {
            let dir = file
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            fs::canonicalize(dir)
                .or_else(|_| std::path::absolute(dir))
                .unwrap_or_else(|_| dir.to_path_buf())
        },
    );
    let base_comps: Vec<_> = base_dir.components().collect();
    let tgt_comps: Vec<_> = target_abs.components().collect();
    let mut common = 0;
    while common < base_comps.len()
        && common < tgt_comps.len()
        && base_comps[common] == tgt_comps[common]
    {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..base_comps.len() {
        rel.push("..");
    }
    for c in &tgt_comps[common..] {
        rel.push(c.as_os_str());
    }
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.starts_with("./") || s.starts_with("../") {
        s
    } else {
        format!("./{s}")
    }
}

pub fn generate_repro_source(
    manifest_path: &Path,
    db_path: &Path,
    seq: u64,
    workflow: bool,
    out_file: Option<&Path>,
) -> Result<String, String> {
    let compiled = CompiledManifest::compile(manifest_path)?;
    generate_compiled_repro(&compiled, db_path, seq, workflow, out_file)
}

fn answer_source(envelope: &JsonVal) -> Option<&str> {
    if envelope.get("tag").is_none() || envelope.get("peer").is_some() {
        return None;
    }
    let source = envelope.get("from")?.as_str()?;
    match source {
        "box" => Some("ask"),
        "peer" | "http" | "timer" | "kv" | "crypto" => Some(source),
        _ => None,
    }
}

fn incident(value: &JsonVal) -> bool {
    value
        .get("error")
        .is_some_and(|err| !matches!(err, JsonVal::Null))
        || value.get("ok").and_then(JsonVal::as_bool) == Some(false)
        || value
            .get("status")
            .and_then(JsonVal::as_u64)
            .is_some_and(|status| status >= 500)
        || value.get("json").is_some_and(incident)
}

fn capability(effect: &str) -> Option<&str> {
    match effect {
        "call" => Some("peer"),
        "ask" | "peer" | "http" | "kv" | "timer" | "crypto" => Some(effect),
        _ => None,
    }
}

fn peer_request(raw: &str) -> Result<String, String> {
    let payload = parse_json(raw)?;
    let to = payload
        .get("to")
        .ok_or_else(|| "peer request missing target".to_string())?;
    let msg = payload
        .get("msg")
        .ok_or_else(|| "peer request missing message".to_string())?;
    Ok(json_quote(&format!(
        r#"{{"to":{},"msg":{}}}"#,
        format_json_val(to),
        format_json_val(msg)
    )))
}

// A workflow runs one effect at a time. A completed peer turn immediately precedes
// its caller's continuation in workflow order (not necessarily in database order).
fn peer_links(turns: &[TurnRow]) -> Result<BTreeMap<u64, u64>, String> {
    let mut links = BTreeMap::new();
    let mut requests = BTreeMap::new();
    let mut previous: Option<&TurnRow> = None;
    for turn in turns {
        let env = parse_json(&turn.envelope_json)?;
        if let Some(request) = requests.remove(turn.process.as_str())
            && answer_source(&env) == Some("peer")
            && let Some(producer) = previous
            && request == producer.process
            && (env.get("ok").is_some()
                || matches!(producer.effect_kind.as_str(), "abort" | "ended"))
            && matches!(
                producer.effect_kind.as_str(),
                "reply" | "stop" | "abort" | "ended"
            )
        {
            links.insert(turn.seq, producer.seq);
        }
        if capability(&turn.effect_kind) == Some("peer")
            && let Some(to) = parse_json(&turn.effect_json)?
                .get("to")
                .and_then(JsonVal::as_str)
        {
            requests.insert(turn.process.as_str(), to.to_owned());
        }
        previous = Some(turn);
    }
    Ok(links)
}

fn recorded_fault(turn: &TurnRow) -> bool {
    matches!(
        turn.effect_kind.as_str(),
        "ended" | "abort" | "invariant_violated" | "error"
    ) || parse_json(&turn.effect_json).is_ok_and(|effect| incident(&effect))
}

fn scripted_mock(
    src: &mut String,
    turns: &[&TurnRow],
    links: &BTreeMap<u64, u64>,
) -> Result<bool, String> {
    let mut rows = Vec::new();
    let mut kinds = BTreeSet::new();
    for pair in turns.windows(2) {
        let request = pair[0];
        let mut env = parse_json(&pair[1].envelope_json)?;
        if pair[1].effect_kind == "abort" && matches!(env, JsonVal::Null) {
            let reason = parse_json(&pair[1].effect_json)?;
            if request.effect_kind != "timer" || reason.as_str() != Some("invariant_violated") {
                return Err(format!(
                    "turn seq {} records a host workflow abort without a capability answer",
                    pair[1].seq
                ));
            }
            let effect = parse_json(&request.effect_json)?;
            let tag = effect
                .get("tag")
                .ok_or_else(|| format!("timer at seq {} has no tag", request.seq))?;
            env = JsonVal::Obj(vec![
                ("from".into(), JsonVal::Str("timer".into())),
                ("tag".into(), tag.clone()),
            ]);
        }
        let kind = capability(&request.effect_kind)
            .filter(|kind| Some(*kind) == answer_source(&env))
            .ok_or_else(|| format!("invalid continuation at seq {}", pair[1].seq))?;
        let tag = parse_json(&request.effect_json)?
            .get("tag")
            .map(format_json_val);
        if tag != env.get("tag").map(format_json_val) {
            return Err(format!("continuation tag mismatch at seq {}", pair[1].seq));
        }
        let JsonVal::Obj(mut fields) = env else {
            return Err(format!("invalid continuation at seq {}", pair[1].seq));
        };
        fields.retain(|(key, _)| matches!(key.as_str(), "ok" | "error" | "code" | "text"));
        if kind == "timer" && fields.is_empty() {
            fields.push(("ok".into(), JsonVal::Bool(true)));
        }
        let answer = links.get(&pair[1].seq).map_or_else(
            || json_quote(&format_json_val(&JsonVal::Obj(fields))),
            |producer| format!("peerAnswer{producer}"),
        );
        let expected = if kind == "peer" {
            peer_request(&request.effect_json)?
        } else {
            "null".to_string()
        };
        rows.push(format!("[{}, {answer}, {expected}]", json_quote(kind)));
        kinds.insert(kind);
    }
    let pending = turns.last().and_then(|row| capability(&row.effect_kind));
    if let Some(kind) = pending {
        kinds.insert(kind);
        let expected = match turns.last() {
            Some(row) if kind == "peer" => peer_request(&row.effect_json)?,
            _ => "null".to_string(),
        };
        rows.push(format!(
            "[{}, \"repro_pending\", {expected}]",
            json_quote(kind)
        ));
    }
    let _ = writeln!(
        src,
        "    const script: [string, string, string | null][] = [{}];",
        rows.join(", ")
    );
    if pending.is_some() {
        src.push_str("    let reached = false;\n");
    }
    src.push_str("    let step = 0;\n    const mockCaps = {\n");
    for kind in ["ask", "peer", "http", "timer", "kv", "crypto"] {
        if kinds.contains(kind) {
            let (params, actual) = if kind == "peer" {
                ("to: string, msg: unknown", ", JSON.stringify({ to, msg })")
            } else {
                ("", "")
            };
            let stop = if pending == Some(kind) {
                r#"if (answer === "repro_pending") { reached = true; throw answer; } "#
            } else {
                ""
            };
            let _ = writeln!(
                src,
                r#"      {kind}({params}) {{ const answer = reproAnswer(script, step, "{kind}"{actual}); if (answer === "") {{ step = -1; throw "unexpected capability: {kind}"; }} step += 1; {stop}return Promise.resolve(JSON.parse(answer)); }},"#
            );
        } else {
            let _ = writeln!(
                src,
                r#"      {kind}(): Promise<never> {{ step = -1; throw "unexpected capability: {kind}"; }},"#
            );
        }
    }
    src.push_str("    };\n");
    Ok(pending.is_some())
}

fn has_collections(value: &JsonVal) -> bool {
    match value {
        JsonVal::Obj(entries) => entries.iter().any(|(key, child)| {
            matches!(key.as_str(), "__tts_set" | "__tts_map") || has_collections(child)
        }),
        JsonVal::Arr(items) => items.iter().any(has_collections),
        _ => false,
    }
}

fn collection_assertions(value: &JsonVal, expr: &str, out: &mut String) {
    let mut equals = |expected: &JsonVal, actual: &str| {
        let expected = json_quote(&format_json_val(expected));
        let _ = writeln!(
            out,
            "    if (JSON.stringify({actual}) !== {expected}) return false;"
        );
    };
    match value {
        JsonVal::Obj(fields) => {
            if let [(key, JsonVal::Arr(items))] = fields.as_slice() {
                if key == "__tts_set" {
                    equals(
                        &JsonVal::Arr(items.clone()),
                        &format!("Array.from({expr}.values())"),
                    );
                    return;
                }
                if key == "__tts_map" {
                    let entries: Vec<_> = items
                        .iter()
                        .filter_map(|item| {
                            if let JsonVal::Arr(parts) = item {
                                Some(parts)
                            } else {
                                None
                            }
                        })
                        .collect();
                    let keys = entries
                        .iter()
                        .filter_map(|parts| parts.first().cloned())
                        .collect();
                    equals(&JsonVal::Arr(keys), &format!("Array.from({expr}.keys())"));
                    for parts in entries {
                        if let Some(key) = parts.first() {
                            let access = format!("{expr}.get({})", format_ts_literal(key));
                            if let Some(value) = parts.get(1) {
                                collection_assertions(value, &access, out);
                            } else {
                                let _ =
                                    writeln!(out, "    if ({access} !== undefined) return false;");
                            }
                        }
                    }
                    return;
                }
            }
            let keys = fields
                .iter()
                .map(|(key, _)| JsonVal::Str(key.clone()))
                .collect();
            equals(
                &JsonVal::Arr(keys),
                &format!(
                    "Object.keys({expr}).filter((key: string): boolean => reproField({expr}, key) !== undefined)"
                ),
            );
            for (key, val) in fields {
                collection_assertions(
                    val,
                    &format!("reproField({expr}, {})", json_quote(key)),
                    out,
                );
            }
        }
        JsonVal::Arr(items) => {
            let _ = writeln!(
                out,
                "    if ({expr}.length !== {}) return false;",
                items.len()
            );
            for (idx, value) in items.iter().enumerate() {
                collection_assertions(value, &format!("{expr}[{idx}]"), out);
            }
        }
        value => equals(value, expr),
    }
}

pub fn generate_compiled_repro(
    compiled: &CompiledManifest,
    db_path: &Path,
    seq: u64,
    workflow: bool,
    out_file: Option<&Path>,
) -> Result<String, String> {
    let wal = WalReader::open_fast_readonly(db_path)?;
    let mut host = HeadlessHost::from_compiled(compiled);
    let target = wal
        .turn_by_seq(seq)?
        .ok_or_else(|| format!("turn seq {seq} not found in {}", db_path.display()))?;
    let info = host
        .actor_info(&target.kind)
        .ok_or_else(|| format!("unknown actor kind {:?}", target.kind))?;
    let turns = if workflow || info.async_handle {
        wal.workflow_turns(target.workflow_id)?
    } else {
        vec![target.clone()]
    };
    let turns = &turns[..turns.partition_point(|turn| turn.seq <= seq)];
    let links = if workflow {
        peer_links(turns)?
    } else {
        BTreeMap::new()
    };
    let producers: BTreeSet<_> = links.values().copied().collect();
    let incident_workflow = workflow && recorded_fault(&target);
    let mut groups: Vec<Vec<&TurnRow>> = Vec::new();
    let mut active = BTreeMap::new();
    for turn in turns
        .iter()
        .filter(|turn| workflow || turn.process == target.process)
    {
        let env = parse_json(&turn.envelope_json)?;
        let info = host
            .actor_info(&turn.kind)
            .ok_or_else(|| format!("unknown actor kind {:?}", turn.kind))?;
        if info.async_handle && (answer_source(&env).is_some() || turn.effect_kind == "abort") {
            let idx: usize = *active
                .get(&turn.process)
                .ok_or_else(|| format!("workflow trigger missing before seq {}", turn.seq))?;
            groups[idx].push(turn);
        } else {
            active.insert(turn.process.clone(), groups.len());
            groups.push(vec![turn]);
        }
    }

    // Finish producers before constructing the consuming mock's answer script.
    groups.sort_by_key(|group| group.last().expect("nonempty turn group").seq);
    let mut imports = String::new();
    let mut body = String::new();
    let mut imported = BTreeMap::new();
    let (mut uses_entries, mut uses_async, mut uses_script, mut uses_health) =
        (false, false, false, false);
    let mut uses_collection_check = false;
    let mut uses_inferred_state = false;
    for group in groups {
        let root = group[0];
        let last = group.last().copied().unwrap_or(root);
        let actor = host
            .actor_info(&root.kind)
            .ok_or_else(|| format!("unknown actor kind {:?}", root.kind))?;
        let (path, is_async, invariant) = (
            actor.program_path.clone(),
            actor.async_handle,
            actor.has_invariant,
        );
        let suffix = imported.len();
        let id = *imported.entry(path.clone()).or_insert_with(|| {
            let inv = if invariant {
                format!(", invariant as invariant{suffix}")
            } else {
                String::new()
            };
            let _ = writeln!(
                imports,
                "import {{ handle as handle{suffix}{inv} }} from {};",
                json_quote(&relative_import_path(out_file, &path))
            );
            suffix
        });
        let scripted = actor.has_caps;
        let typed_out = actor.typed_out;
        let pre_state = host.rewind(&wal, root)?;
        let pre = format_snapshot_literal(&parse_json(&pre_state)?, &mut uses_entries);
        let envelope = parse_json(&root.envelope_json)?;
        let trigger = if let Some(producer) = links.get(&root.seq) {
            let tag = envelope.get("tag").ok_or("peer answer missing tag")?;
            format!(
                "Object.assign({{ from: \"peer\", tag: {} }}, JSON.parse(peerAnswer{producer}))",
                format_ts_literal(tag)
            )
        } else {
            format_ts_literal(&envelope)
        };
        let final_turn = last;
        let replay = group.as_slice();
        uses_async |= is_async;
        uses_script |= scripted;
        let producer = producers.contains(&last.seq);
        if producer {
            let _ = writeln!(body, "  let peerAnswer{} = \"\";", last.seq);
        }
        body.push_str("  {\n");
        let pending = scripted && scripted_mock(&mut body, replay, &links)?;
        if pending {
            let _ = writeln!(
                body,
                "    try {{ await handle{id}({pre}, {trigger}, mockCaps); }} catch {{ /* The recorded prefix ends inside the mock. */ }}\n    if (!reached) return false;"
            );
        } else {
            let prefix = if is_async { "await " } else { "" };
            let caps = if scripted { ", mockCaps" } else { "" };
            let _ = writeln!(
                body,
                "    const [nextState, out] = {prefix}handle{id}({pre}, {trigger}{caps});"
            );
            if scripted {
                body.push_str(
                    "    if (step !== script.length) throw \"capability script mismatch\";\n",
                );
            }
            if invariant {
                let state = if typed_out {
                    "nextState"
                } else {
                    uses_inferred_state = true;
                    "reproValue(nextState)"
                };
                let _ = writeln!(
                    body,
                    "    if (!invariant{id}({state})) throw \"invariant_violated\";"
                );
            }
            if producer {
                let _ = writeln!(body, "    peerAnswer{} = reproPeerAnswer(out);", last.seq);
                // On an incident path the caller decides whether a changed
                // intermediate reply fixed the bug. Do not pin it to the WAL.
                if incident_workflow {
                    body.push_str("  }\n");
                    host.stop(&root.process);
                    continue;
                }
            }
            let mut fault = recorded_fault(final_turn);
            for turn in replay {
                let resp = parse_json(&host.replay_turn(turn)?)?;
                fault |= resp.get("error").is_some();
            }
            let effect = parse_json(&final_turn.effect_json).unwrap_or(JsonVal::Null);
            if fault {
                uses_health = true;
                body.push_str("    if (!reproHealthy(out)) return false;\n");
            } else {
                let expected = JsonVal::Obj(vec![(final_turn.effect_kind.clone(), effect)]);
                let _ = writeln!(
                    body,
                    "    if (JSON.stringify(out) !== {}) return false;",
                    json_quote(&format_json_val(&expected))
                );
                if let Some(state) = host.snapshot(&root.process)? {
                    let snapshot = parse_json(&state)?;
                    if has_collections(&snapshot) {
                        uses_collection_check = true;
                        let state = if typed_out {
                            "nextState"
                        } else {
                            uses_inferred_state = true;
                            "reproValue(nextState)"
                        };
                        collection_assertions(&snapshot, state, &mut body);
                    } else {
                        let _ = writeln!(
                            body,
                            "    if (JSON.stringify(nextState) !== {}) return false;",
                            json_quote(&state)
                        );
                    }
                }
            }
        }
        body.push_str("  }\n");
        host.stop(&root.process);
    }
    if !producers.is_empty() {
        imports.push_str("function reproPeerAnswer(out: unknown): string {\n  const effect = JSON.parse(JSON.stringify(out));\n  if (effect.reply !== undefined) return JSON.stringify({ ok: effect.reply });\n  if (effect.stop !== undefined) return JSON.stringify({ ok: effect.stop });\n  throw \"peer did not return a reply\";\n}\n");
    }
    if uses_inferred_state || uses_collection_check {
        // Widen the entries array so the dynamic fromEntries overload preserves
        // the original collection (JSON round-tripping a Map or Set loses it).
        imports.push_str("function reproValue(value: unknown) {\n  const entries: unknown[][] = [[\"state\", value]];\n  return Object.fromEntries(entries).state;\n}\n");
    }
    if uses_collection_check {
        imports.push_str("function reproField(value: unknown, key: string) {\n  if (value === null || value === undefined) return undefined;\n  for (const entry of Object.entries(reproValue(value))) { if (entry[0] === key) return reproValue(entry[1]); }\n  return undefined;\n}\n");
    }
    if uses_entries {
        imports.push_str(
            "function reproObject(entries: unknown[][]) { return Object.fromEntries(entries); }\n",
        );
    }
    if uses_script {
        imports.push_str("function reproAnswer(script: [string, string, string | null][], index: number, kind: string, request: string | undefined = undefined): string {\n  if (index < 0 || index >= script.length) return \"\";\n  const entry = script[index];\n  if (entry === undefined || entry[0] !== kind || (entry[2] !== null && entry[2] !== request)) return \"\";\n  return entry[1];\n}\n");
    }
    if uses_health {
        imports.push_str(r#"function reproHealthy(out: unknown): boolean {
  if (out === undefined || out === null) return false;
  const effect = JSON.parse(JSON.stringify(out));
  if (!("reply" in effect) && !("stop" in effect)) return false;
  let value = "reply" in effect ? effect.reply : effect.stop;
  while (value !== null && typeof value === "object" && !Array.isArray(value)) {
    if ((typeof value.status === "number" && value.status >= 500) || value.ok === false || (value.error !== undefined && value.error !== null)) return false;
    value = value.json;
  }
  return true;
}
"#);
    }
    let signature = if uses_async { "async " } else { "" };
    let result = if uses_async {
        "Promise<boolean>"
    } else {
        "boolean"
    };
    Ok(format!(
        "{imports}\nexport {signature}function test_repro_seq_{seq}(): {result} {{\n{body}  return true;\n}}\n"
    ))
}

pub fn cli(arguments: &[OsString]) -> i32 {
    let args = match parse_args(arguments) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("tts-box: {msg}");
            return 2;
        }
    };
    let src = match generate_repro_source(
        &args.manifest,
        &args.db,
        args.seq,
        args.workflow,
        args.out.as_deref(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tts-box: {e}");
            return 2;
        }
    };
    if let Some(out_path) = &args.out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = fs::create_dir_all(parent)
        {
            eprintln!("tts-box: {}: {e}", parent.display());
            return 2;
        }
        let tmp = out_path.with_extension("ts.tmp");
        if let Err(e) = fs::write(&tmp, &src).and_then(|()| fs::rename(&tmp, out_path)) {
            eprintln!("tts-box: {}: {e}", out_path.display());
            return 2;
        }
        println!("wrote {}", out_path.display());
    } else {
        print!("{src}");
    }
    0
}
