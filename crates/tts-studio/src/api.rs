//! Read-only and counterfactual JSON API over one recorded WAL.

use std::collections::BTreeMap;
use std::path::Path;

use tts_dx::repro::generate_repro_source;
use tts_dx::wal_read::{HeadlessHost, format_json_val, json_eq, json_quote};
use tts_engine::sim::manifest_spec::{JsonVal, parse_json};
use tts_wal::{TurnRow, WalReader};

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

fn meta(manifest: &Path, db: &Path) -> Result<String, Failure> {
    let host = HeadlessHost::from_manifest(manifest).map_err(failed)?;
    let turns = WalReader::open(db)
        .and_then(|wal| wal.load_turns(None, None))
        .map_err(failed)?;
    let mut processes: BTreeMap<&str, (&str, u64, u64, u64)> = BTreeMap::new();
    for turn in &turns {
        let entry = processes
            .entry(&turn.process)
            .or_insert((&turn.kind, 0, turn.seq, turn.seq));
        entry.1 += 1;
        entry.3 = turn.seq;
    }
    let actors: Vec<String> = host
        .actor_kinds()
        .into_iter()
        .filter_map(|kind| Some((kind, host.actor_info(kind)?)))
        .map(|(kind, info)| {
            format!(
                r#"{{"kind":{},"program":{},"hasInvariant":{},"hasMigrate":{},"asyncHandle":{}}}"#,
                json_quote(kind),
                json_quote(&info.program_path.display().to_string()),
                info.has_invariant,
                info.has_migrate,
                info.async_handle,
            )
        })
        .collect();
    let processes: Vec<String> = processes
        .iter()
        .map(|(name, (kind, count, first, last))| {
            format!(
                r#"{{"name":{},"kind":{},"turns":{count},"firstSeq":{first},"lastSeq":{last}}}"#,
                json_quote(name),
                json_quote(kind),
            )
        })
        .collect();
    Ok(format!(
        r#"{{"commit":{},"manifest":{},"db":{},"turns":{},"actors":[{}],"processes":[{}]}}"#,
        json_quote(env!("TTS_COMMIT")),
        json_quote(&manifest.display().to_string()),
        json_quote(&db.display().to_string()),
        turns.len(),
        actors.join(","),
        processes.join(","),
    ))
}

fn turns(db: &Path, query: &str) -> Result<String, Failure> {
    let offset = number(query, "offset", Some(0))? as usize;
    let limit = (number(query, "limit", Some(100))? as usize).min(MAX_PAGE);
    let process = param(query, "process").filter(|name| !name.is_empty());
    let all = WalReader::open(db)
        .and_then(|wal| wal.load_turns(process.as_deref(), None))
        .map_err(failed)?;
    let page: Vec<String> = all.iter().skip(offset).take(limit).map(turn_json).collect();
    Ok(format!(
        r#"{{"total":{},"offset":{offset},"turns":[{}]}}"#,
        all.len(),
        page.join(","),
    ))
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
    manifest: &Path,
    db: &Path,
    seq: u64,
    message: Option<&str>,
) -> Result<String, Failure> {
    let wal = WalReader::open(db).map_err(failed)?;
    let target = wal
        .turn_by_seq(seq)
        .map_err(failed)?
        .ok_or_else(|| (404, format!("turn seq {seq} not found")))?;
    if target.effect_kind == "abort" && message.is_some() {
        return Err(bad(format!("turn seq {seq} records a host workflow abort")));
    }
    let mut host = HeadlessHost::from_manifest(manifest).map_err(failed)?;
    let (_, pre_state) = host.rewind(&wal, &target).map_err(failed)?;
    let envelope = message.unwrap_or(&target.envelope_json);
    let reply = match message {
        Some(msg) => host.send(&target.process, msg),
        None => host.replay_turn(&target),
    }
    .map_err(failed)?;
    let post_state = host.snapshot(&target.process).map_err(failed)?;
    let memory = host.stats(&target.process).map_or(0, |(used, _)| used);
    host.stop(&target.process);

    let parsed = parse_json(&reply).map_err(failed)?;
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
        r#"{{"ok":{},"invariantOk":{},"turn":{},"envelope":{},"preState":{},"postState":{},"stateDiff":[{}],"reply":{},"memoryUsed":{memory}}}"#,
        error.is_none(),
        error != Some("invariant_violated"),
        turn_json(&target),
        raw_json(envelope),
        pre_state,
        post_state.as_deref().unwrap_or("null"),
        changes.join(","),
        reply,
    ))
}

fn fork(manifest: &Path, db: &Path, body: &[u8]) -> Result<String, Failure> {
    let text = std::str::from_utf8(body).map_err(|_| bad("body must be UTF-8 JSON"))?;
    let request = parse_json(text).map_err(|e| bad(format!("body must be JSON: {e}")))?;
    let seq = request
        .get("seq")
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| bad("seq must be a whole number"))?;
    let message = request.get("msg").ok_or_else(|| bad("msg is required"))?;
    run_turn(manifest, db, seq, Some(&format_json_val(message)))
}

pub(crate) fn route(manifest: &Path, db: &Path, method: &str, target: &str, body: &[u8]) -> Reply {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let wanted = match path {
        "/api/fork" => "POST",
        "/" | "/api/meta" | "/api/turns" | "/api/state" | "/api/repro" => "GET",
        _ => return error(404, "not found"),
    };
    if method != wanted {
        return error(405, "method not allowed");
    }
    let (content_type, result) = match path {
        "/" => ("text/html; charset=utf-8", Ok(INDEX_HTML.to_string())),
        "/api/meta" => (JSON, meta(manifest, db)),
        "/api/turns" => (JSON, turns(db, query)),
        "/api/state" => (
            JSON,
            number(query, "seq", None).and_then(|seq| run_turn(manifest, db, seq, None)),
        ),
        "/api/fork" => (JSON, fork(manifest, db, body)),
        _ => (
            "text/plain; charset=utf-8",
            number(query, "seq", None).and_then(|seq| {
                generate_repro_source(manifest, db, seq, false, None).map_err(|e| (404, e))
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
