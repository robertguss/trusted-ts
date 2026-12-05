//! Read-only and counterfactual JSON API over one recorded WAL.

use std::path::Path;
use std::sync::Mutex;

use tts_dx::repro::generate_compiled_repro;
use tts_dx::wal_read::{
    ActorCompileInfo, CompiledManifest, HeadlessHost, format_json_val, json_eq, json_quote,
};
use tts_engine::sim::manifest_spec::{JsonVal, parse_json};
use tts_wal::{ActorSummary, TurnRow, WalReader};

const INDEX_HTML: &str = include_str!("ui/index.html");
const JSON: &str = "application/json";
const MAX_PAGE: usize = 1000;

pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) content_type: &'static str,
    pub(crate) body: String,
}

type Failure = (u16, String);

fn bad(message: impl Into<String>) -> Failure {
    (400, message.into())
}

fn failed(message: String) -> Failure {
    (500, message)
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param(query: &str, key: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(name, _)| *name == key)
        .map(|(_, value)| percent_decode(value))
}

fn number(query: &str, key: &str, default: Option<u64>) -> Result<u64, Failure> {
    match param(query, key) {
        Some(text) => text
            .parse()
            .map_err(|_| bad(format!("{key} must be a whole number"))),
        None => default.ok_or_else(|| bad(format!("{key} is required"))),
    }
}

fn raw_json(text: &str) -> String {
    if parse_json(text).is_ok() {
        text.to_string()
    } else {
        json_quote(text)
    }
}

fn turn_json(turn: &TurnRow) -> String {
    format!(
        r#"{{"seq":{},"workflowId":{},"process":{},"kind":{},"effectKind":{},"envelope":{},"effect":{}}}"#,
        turn.seq,
        turn.workflow_id,
        json_quote(&turn.process),
        json_quote(&turn.kind),
        json_quote(&turn.effect_kind),
        raw_json(&turn.envelope_json),
        raw_json(&turn.effect_json),
    )
}

fn labels(info: &ActorCompileInfo) -> String {
    let array = |labels: &std::collections::BTreeSet<String>| {
        labels
            .iter()
            .map(|label| json_quote(label))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        r#"{{"state":[{}],"message":[{}],"output":[{}]}}"#,
        array(&info.state_labels),
        array(&info.message_labels),
        array(&info.output_labels),
    )
}

pub(crate) struct Summaries {
    wal: WalReader,
    version: i64,
    actors: Vec<ActorSummary>,
}

impl Summaries {
    pub(crate) fn open(db: &Path) -> Result<Self, String> {
        let wal = WalReader::open_fast_readonly(db)?;
        Ok(Self {
            version: wal.data_version()?,
            actors: wal.actor_summaries()?,
            wal,
        })
    }
}

fn meta(
    manifest: &Path,
    compiled: &CompiledManifest,
    summaries: &Mutex<Summaries>,
    db: &Path,
) -> Result<String, Failure> {
    let mut cache = summaries
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let version = cache.wal.data_version().map_err(failed)?;
    if version != cache.version {
        cache.actors = cache.wal.actor_summaries().map_err(failed)?;
        cache.version = version;
    }
    let summaries = &cache.actors;
    let count: u64 = summaries.iter().map(|summary| summary.count).sum();
    let actors: Vec<String> = compiled
        .actor_kinds()
        .into_iter()
        .filter_map(|kind| Some((kind, compiled.actor_info(kind)?)))
        .map(|(kind, info)| {
            format!(
                r#"{{"kind":{},"program":{},"hasInvariant":{},"hasMigrate":{},"asyncHandle":{},"labels":{}}}"#,
                json_quote(kind),
                json_quote(&info.program_path.display().to_string()),
                info.has_invariant,
                info.has_migrate,
                info.async_handle,
                labels(info),
            )
        })
        .collect();
    let processes = summaries
        .iter()
        .map(|summary| {
            let kind = cache
                .wal
                .turn_by_seq(summary.first_seq)?
                .map_or_else(String::new, |turn| turn.kind);
            Ok(format!(
                r#"{{"name":{},"kind":{},"turns":{},"firstSeq":{},"lastSeq":{}}}"#,
                json_quote(&summary.process),
                json_quote(&kind),
                summary.count,
                summary.first_seq,
                summary.last_seq,
            ))
        })
        .collect::<Result<Vec<_>, String>>()
        .map_err(failed)?;
    Ok(format!(
        r#"{{"commit":{},"manifest":{},"db":{},"turns":{},"actors":[{}],"processes":[{}]}}"#,
        json_quote(env!("TTS_COMMIT")),
        json_quote(&manifest.display().to_string()),
        json_quote(&db.display().to_string()),
        count,
        actors.join(","),
        processes.join(","),
    ))
}

fn turns(db: &Path, query: &str) -> Result<String, Failure> {
    let offset = number(query, "offset", Some(0))? as usize;
    let limit = (number(query, "limit", Some(100))? as usize).min(MAX_PAGE);
    let process = param(query, "process").filter(|name| !name.is_empty());
    let after_seq = param(query, "after_seq")
        .map(|_| number(query, "after_seq", None))
        .transpose()?;
    let wal = WalReader::open_fast_readonly(db).map_err(failed)?;
    let (total, page) = wal
        .turns_page(process.as_deref(), after_seq, offset, limit)
        .map_err(failed)?;
    let page: Vec<_> = page.iter().map(|turn| format!(
        r#"{{"seq":{},"workflowId":{},"process":{},"kind":{},"effectKind":{},"envelope":{},"effect":{}}}"#,
        turn.seq, turn.workflow_id, json_quote(&turn.process), json_quote(&turn.kind),
        json_quote(&turn.effect_kind), raw_json(&turn.envelope_json), raw_json(&turn.effect_json),
    )).collect();
    Ok(format!(
        r#"{{"total":{total},"offset":{offset},"turns":[{}]}}"#,
        page.join(",")
    ))
}

fn workflow(db: &Path, query: &str) -> Result<String, Failure> {
    let wal = WalReader::open_fast_readonly(db).map_err(failed)?;
    let id = if param(query, "workflow_id").is_some() {
        number(query, "workflow_id", None)?
    } else {
        let seq = number(query, "seq", None)?;
        wal.turn_by_seq(seq)
            .map_err(failed)?
            .ok_or_else(|| (404, format!("turn seq {seq} not found")))?
            .workflow_id
    };
    let after = number(query, "after_seq", Some(0))?;
    let limit = number(query, "limit", Some(60))?.clamp(1, MAX_PAGE as u64) as usize;
    let mut rows = wal.workflow_page(id, after, limit + 1).map_err(failed)?;
    if rows.is_empty() && after == 0 {
        return Err((404, format!("workflow {id} not found")));
    }
    let more = rows.len() > limit;
    rows.truncate(limit);
    let steps: Vec<_> = rows.iter().map(turn_json).collect();
    Ok(format!(
        r#"{{"workflowId":{id},"hasMore":{more},"steps":[{}]}}"#,
        steps.join(",")
    ))
}

fn frame(host: &HeadlessHost, target: &TurnRow, effect: Option<&JsonVal>) -> Option<JsonVal> {
    let raw = host.inspect_cps_state(&target.process)?;
    let state = raw.get("state")?;
    let JsonVal::Arr(frames) = state.get("__tts_frames")? else {
        return None;
    };
    let frame = frames.last()?;
    let step = frame.get("k")?.as_u64()?;
    let pending = effect
        .cloned()
        .or_else(|| {
            let site = host
                .actor_info(&target.kind)?
                .await_sites
                .get(step.checked_sub(1)? as usize)?;
            Some(JsonVal::Str(site.op_name.to_string()))
        })
        .unwrap_or(JsonVal::Null);
    Some(JsonVal::Obj(vec![
        ("suspended".into(), JsonVal::Bool(true)),
        ("step".into(), JsonVal::Num(step as f64)),
        ("pendingEffect".into(), pending),
        ("savedState".into(), state.get("__tts_state")?.clone()),
        ("locals".into(), frame.get("locals")?.clone()),
    ]))
}

fn diff(path: &str, before: Option<&JsonVal>, after: Option<&JsonVal>, out: &mut Vec<String>) {
    let join = |key: &str| {
        if path.is_empty() {
            key.to_string()
        } else {
            format!("{path}.{key}")
        }
    };
    match (before, after) {
        (Some(JsonVal::Obj(old)), Some(JsonVal::Obj(new))) => {
            for (key, value) in old {
                let other = new.iter().find(|(name, _)| name == key).map(|(_, v)| v);
                diff(&join(key), Some(value), other, out);
            }
            for (key, value) in new {
                if !old.iter().any(|(name, _)| name == key) {
                    diff(&join(key), None, Some(value), out);
                }
            }
        }
        (Some(JsonVal::Arr(old)), Some(JsonVal::Arr(new))) => {
            for index in 0..old.len().max(new.len()) {
                diff(
                    &join(&index.to_string()),
                    old.get(index),
                    new.get(index),
                    out,
                );
            }
        }
        (Some(old), Some(new)) if json_eq(old, new) => {}
        (None, None) => {}
        (old, new) => {
            let side = |name: &str, value: Option<&JsonVal>| {
                value.map_or_else(String::new, |v| {
                    format!(r#","{name}":{}"#, format_json_val(v))
                })
            };
            out.push(format!(
                r#"{{"path":{}{}{}}}"#,
                json_quote(path),
                side("before", old),
                side("after", new),
            ));
        }
    }
}

fn run_turn(
    compiled: &CompiledManifest,
    db: &Path,
    seq: u64,
    message: Option<&str>,
) -> Result<String, Failure> {
    let wal = WalReader::open_fast_readonly(db).map_err(failed)?;
    let target = wal
        .turn_by_seq(seq)
        .map_err(failed)?
        .ok_or_else(|| (404, format!("turn seq {seq} not found")))?;
    if target.effect_kind == "abort" && message.is_some() {
        return Err(bad(format!("turn seq {seq} records a host workflow abort")));
    }
    let mut host = HeadlessHost::from_compiled(compiled);
    let pre_state = host.rewind(&wal, &target).map_err(failed)?;
    let previous_effect = if host.inspect_cps_state(&target.process).is_some() {
        wal.last_turn_before(&target.process, target.seq.saturating_sub(1))
            .map_err(failed)?
            .and_then(|turn| {
                Some(JsonVal::Obj(vec![(
                    turn.effect_kind,
                    parse_json(&turn.effect_json).ok()?,
                )]))
            })
    } else {
        None
    };
    let pre_frame = frame(&host, &target, previous_effect.as_ref());
    let envelope = message.unwrap_or(&target.envelope_json);
    let reply = match message {
        Some(msg) => host.send(&target.process, msg),
        None => host.replay_turn(&target),
    }
    .map_err(failed)?;
    let post_state = host.snapshot(&target.process).map_err(failed)?;
    let memory = host.stats(&target.process).map_or(0, |(used, _)| used);
    let parsed = parse_json(&reply).map_err(failed)?;
    let post_frame = frame(&host, &target, parsed.get("reply"));
    host.stop(&target.process);
    let mut frame_changes = Vec::new();
    diff(
        "",
        pre_frame.as_ref(),
        post_frame.as_ref(),
        &mut frame_changes,
    );
    let error = parsed.get("error").and_then(JsonVal::as_str);
    let mut changes = Vec::new();
    diff(
        "",
        parse_json(&pre_state).ok().as_ref(),
        post_state
            .as_deref()
            .and_then(|s| parse_json(s).ok())
            .as_ref(),
        &mut changes,
    );
    Ok(format!(
        r#"{{"ok":{},"invariantOk":{},"turn":{},"envelope":{},"preState":{},"postState":{},"stateDiff":[{}],"preFrame":{},"postFrame":{},"frameDiff":[{}],"labels":{},"reply":{},"memoryUsed":{memory}}}"#,
        error.is_none(),
        error != Some("invariant_violated"),
        turn_json(&target),
        raw_json(envelope),
        pre_state,
        post_state.as_deref().unwrap_or("null"),
        changes.join(","),
        pre_frame
            .as_ref()
            .map_or_else(|| "null".into(), format_json_val),
        post_frame
            .as_ref()
            .map_or_else(|| "null".into(), format_json_val),
        frame_changes.join(","),
        host.actor_info(&target.kind)
            .map_or_else(|| "null".into(), labels),
        reply,
    ))
}

fn fork(compiled: &CompiledManifest, db: &Path, body: &[u8]) -> Result<String, Failure> {
    let text = std::str::from_utf8(body).map_err(|_| bad("body must be UTF-8 JSON"))?;
    let request = parse_json(text).map_err(|e| bad(format!("body must be JSON: {e}")))?;
    let seq = request
        .get("seq")
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| bad("seq must be a whole number"))?;
    let message = request.get("msg").ok_or_else(|| bad("msg is required"))?;
    run_turn(compiled, db, seq, Some(&format_json_val(message)))
}

pub(crate) fn route(
    manifest: &Path,
    compiled: &CompiledManifest,
    summaries: &Mutex<Summaries>,
    db: &Path,
    method: &str,
    target: &str,
    body: &[u8],
) -> Reply {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let wanted = match path {
        "/api/fork" => "POST",
        "/" | "/api/meta" | "/api/turns" | "/api/state" | "/api/repro" | "/api/workflow" => "GET",
        _ => return error(404, "not found"),
    };
    if method != wanted {
        return error(405, "method not allowed");
    }
    let (content_type, result) = match path {
        "/" => ("text/html; charset=utf-8", Ok(INDEX_HTML.to_string())),
        "/api/meta" => (JSON, meta(manifest, compiled, summaries, db)),
        "/api/workflow" => (JSON, workflow(db, query)),
        "/api/turns" => (JSON, turns(db, query)),
        "/api/state" => (
            JSON,
            number(query, "seq", None).and_then(|seq| run_turn(compiled, db, seq, None)),
        ),
        "/api/fork" => (JSON, fork(compiled, db, body)),
        _ => (
            "text/plain; charset=utf-8",
            number(query, "seq", None).and_then(|seq| {
                generate_compiled_repro(compiled, db, seq, false, None).map_err(|e| (404, e))
            }),
        ),
    };
    match result {
        Ok(body) => Reply {
            status: 200,
            content_type,
            body,
        },
        Err((status, message)) => error(status, &message),
    }
}

pub(crate) fn error(status: u16, message: &str) -> Reply {
    Reply {
        status,
        content_type: JSON,
        body: format!(r#"{{"error":{}}}"#, json_quote(message)),
    }
}

#[cfg(test)]
mod tests {
    use super::{diff, param, parse_json};

    #[test]
    fn diff_reports_changed_added_removed_and_nested_array_paths() {
        let before = parse_json(r#"{"a":1,"gone":true,"list":[1,2],"same":{"x":"y"}}"#).unwrap();
        let after = parse_json(r#"{"a":2,"list":[1,3,4],"same":{"x":"y"},"new":null}"#).unwrap();
        let mut out = Vec::new();
        diff("", Some(&before), Some(&after), &mut out);
        assert_eq!(
            out,
            [
                r#"{"path":"a","before":1,"after":2}"#,
                r#"{"path":"gone","before":true}"#,
                r#"{"path":"list.1","before":2,"after":3}"#,
                r#"{"path":"list.2","after":4}"#,
                r#"{"path":"new","after":null}"#,
            ]
        );
    }

    #[test]
    fn param_decodes_percent_escapes_and_keeps_stray_percent_signs() {
        assert_eq!(
            param("process=tenant%3Aacme&limit=5", "process").unwrap(),
            "tenant:acme"
        );
        assert_eq!(param("process=50%&x=1", "process").unwrap(), "50%");
        assert_eq!(param("limit=5", "process"), None);
    }
}
