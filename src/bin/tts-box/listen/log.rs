//! Structured JSON-lines and plain operational logging (`contract/boxes.md` §6, §6.7, §7.3).

use std::env;
use std::io::{Write, stderr};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::json::quoted;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LogFormat {
    Plain,
    Json,
}

impl LogFormat {
    pub(crate) fn from_flag(val: &str) -> Option<Self> {
        match val {
            "plain" => Some(Self::Plain),
            "json" => Some(Self::Json),
            _ => None,
        }
    }

    pub(crate) fn from_env_str(val: Option<&str>) -> Self {
        match val {
            Some(v) if !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false") => Self::Json,
            _ => Self::Plain,
        }
    }

    pub(crate) fn default_from_env() -> Self {
        let raw = env::var_os("TTS_BOX_LOG_JSON");
        Self::from_env_str(raw.as_deref().and_then(|v| v.to_str()))
    }
}

pub(crate) fn format_utc_iso8601(epoch_ms: u64) -> String {
    let secs = epoch_ms / 1000;
    let millis = epoch_ms % 1000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{millis:03}Z")
}

fn now_iso8601() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    format_utc_iso8601(ms)
}

fn emit_stderr_line(line: &str) {
    let mut err = stderr().lock();
    let _ = writeln!(err, "{line}");
}

fn traceparent_field(traceparent: Option<&str>) -> String {
    match traceparent {
        Some(tp) => format!(r#","traceparent":{}"#, quoted(tp)),
        None => String::new(),
    }
}

fn emit_json(format: LogFormat, build: impl FnOnce(&str) -> String) {
    if format == LogFormat::Json {
        emit_stderr_line(&build(&now_iso8601()));
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "structured JSON HTTP event formatter formats scalar telemetry fields without intermediary heap struct"
)]
fn format_http_event_json(
    ts: &str,
    level: &str,
    event: &str,
    listener: &str,
    method: &str,
    path: &str,
    status: u16,
    duration_ms: u64,
    req_id: &str,
    traceparent: Option<&str>,
) -> String {
    let tp = traceparent_field(traceparent);
    format!(
        r#"{{"ts":{},"level":"{level}","event":"{event}","listener":{},"method":{},"path":{},"status":{status},"durationMs":{duration_ms},"requestId":{}{tp}}}"#,
        quoted(ts),
        quoted(listener),
        quoted(method),
        quoted(path),
        quoted(req_id),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "structured JSON HTTP request formatter formats scalar telemetry fields without intermediary heap struct"
)]
pub(crate) fn format_http_request_json(
    ts: &str,
    listener: &str,
    method: &str,
    path: &str,
    status: u16,
    duration_ms: u64,
    req_id: &str,
    traceparent: Option<&str>,
) -> String {
    let level = if status >= 500 {
        "error"
    } else if status >= 400 {
        "warn"
    } else {
        "info"
    };
    format_http_event_json(
        ts,
        level,
        "http_request",
        listener,
        method,
        path,
        status,
        duration_ms,
        req_id,
        traceparent,
    )
}

pub(crate) fn format_rate_limited_json(
    ts: &str,
    listener: &str,
    method: &str,
    path: &str,
    duration_ms: u64,
    req_id: &str,
    traceparent: Option<&str>,
) -> String {
    format_http_event_json(
        ts,
        "warn",
        "rate_limited",
        listener,
        method,
        path,
        429,
        duration_ms,
        req_id,
        traceparent,
    )
}

pub(crate) fn format_ip_denied_json(
    ts: &str,
    listener: &str,
    method: &str,
    path: &str,
    duration_ms: u64,
    req_id: &str,
    traceparent: Option<&str>,
) -> String {
    format_http_event_json(
        ts,
        "warn",
        "ip_denied",
        listener,
        method,
        path,
        403,
        duration_ms,
        req_id,
        traceparent,
    )
}

pub(crate) struct Logger {
    format: LogFormat,
    log_http_plain: bool,
    next_req: u64,
}

impl Logger {
    pub(crate) fn new(format: LogFormat) -> Self {
        Self {
            format,
            log_http_plain: env::var_os("TTS_BOX_LOG_HTTP").is_some_and(|v| !v.is_empty()),
            next_req: 1,
        }
    }

    pub(crate) fn fresh_request_id(&mut self) -> String {
        let id = self.next_req;
        self.next_req += 1;
        format!("req-{id}")
    }

    fn emit_http(
        &self,
        listener: &str,
        method: &str,
        path: &str,
        status: u16,
        duration_ms: u64,
        json_fn: impl FnOnce(&str) -> String,
    ) {
        match self.format {
            LogFormat::Json => emit_stderr_line(&json_fn(&now_iso8601())),
            LogFormat::Plain if self.log_http_plain => emit_stderr_line(&format!(
                "listen {listener} {method} {path} -> {status} {duration_ms}ms"
            )),
            LogFormat::Plain => {}
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "HTTP access logger emits borrowed telemetry fields directly without allocating an event wrapper"
    )]
    pub(crate) fn log_http_request(
        &self,
        listener: &str,
        method: &str,
        path: &str,
        status: u16,
        duration_ms: u64,
        req_id: &str,
        traceparent: Option<&str>,
    ) {
        self.emit_http(listener, method, path, status, duration_ms, |ts| {
            format_http_request_json(
                ts,
                listener,
                method,
                path,
                status,
                duration_ms,
                req_id,
                traceparent,
            )
        });
    }

    pub(crate) fn log_rate_limited(
        &self,
        listener: &str,
        method: &str,
        path: &str,
        duration_ms: u64,
        req_id: &str,
        traceparent: Option<&str>,
    ) {
        self.emit_http(listener, method, path, 429, duration_ms, |ts| {
            format_rate_limited_json(ts, listener, method, path, duration_ms, req_id, traceparent)
        });
    }

    pub(crate) fn log_ip_denied(
        &self,
        listener: &str,
        method: &str,
        path: &str,
        duration_ms: u64,
        req_id: &str,
        traceparent: Option<&str>,
    ) {
        self.emit_http(listener, method, path, 403, duration_ms, |ts| {
            format_ip_denied_json(ts, listener, method, path, duration_ms, req_id, traceparent)
        });
    }
}

pub(crate) fn format_circuit_event_json(
    ts: &str,
    level: &str,
    event: &str,
    origin: &str,
) -> String {
    format!(
        r#"{{"ts":{},"level":"{level}","event":"{event}","origin":{}}}"#,
        quoted(ts),
        quoted(origin),
    )
}

pub(crate) fn log_circuit_open(format: LogFormat, origin: &str) {
    emit_json(format, |ts| {
        format_circuit_event_json(ts, "warn", "circuit_open", origin)
    });
}

pub(crate) fn log_circuit_closed(format: LogFormat, origin: &str) {
    emit_json(format, |ts| {
        format_circuit_event_json(ts, "info", "circuit_closed", origin)
    });
}

pub(crate) fn log_mcp_call(format: LogFormat, tool: &str, req_id: &str, traceparent: Option<&str>) {
    emit_json(format, |ts| {
        let tp = traceparent_field(traceparent);
        format!(
            r#"{{"ts":{},"level":"info","event":"mcp_call","tool":{},"requestId":{}{tp}}}"#,
            quoted(ts),
            quoted(tool),
            quoted(req_id),
        )
    });
}

pub(crate) fn format_schedule_tick_json(ts: &str, schedule: &str, to: &str, tick: u64) -> String {
    format!(
        r#"{{"ts":{},"level":"info","event":"schedule_tick","schedule":{},"to":{},"tick":{tick}}}"#,
        quoted(ts),
        quoted(schedule),
        quoted(to),
    )
}

pub(crate) fn log_schedule_tick(format: LogFormat, schedule: &str, to: &str, tick: u64) {
    emit_json(format, |ts| {
        format_schedule_tick_json(ts, schedule, to, tick)
    });
}

pub(crate) fn log_reload(format: LogFormat, listeners: usize) {
    emit_json(format, |ts| {
        format!(
            r#"{{"ts":{},"level":"info","event":"reload","listeners":{listeners}}}"#,
            quoted(ts),
        )
    });
}

pub(crate) fn log_reload_error(format: LogFormat, detail: &str) {
    match format {
        LogFormat::Json => emit_json(format, |ts| {
            format!(
                r#"{{"ts":{},"level":"error","event":"reload_error","detail":{}}}"#,
                quoted(ts),
                quoted(detail),
            )
        }),
        LogFormat::Plain => emit_stderr_line(&format!("tts-box: reload error: {detail}")),
    }
}

pub(crate) fn log_box_restart(format: LogFormat, box_name: &str) {
    emit_json(format, |ts| {
        format!(
            r#"{{"ts":{},"level":"warn","event":"box_restart","box":{}}}"#,
            quoted(ts),
            quoted(box_name),
        )
    });
}

pub(crate) fn format_wal_compact_json(
    ts: &str,
    compacted_turns: u64,
    compacted_snapshots: u64,
    retained_turns: u64,
    retained_snapshots: u64,
) -> String {
    format!(
        r#"{{"ts":{},"level":"info","event":"wal_compact","compactedTurns":{compacted_turns},"compactedSnapshots":{compacted_snapshots},"retainedTurns":{retained_turns},"retainedSnapshots":{retained_snapshots}}}"#,
        quoted(ts),
    )
}

pub(crate) fn log_wal_compact(
    format: LogFormat,
    compacted_turns: u64,
    compacted_snapshots: u64,
    retained_turns: u64,
    retained_snapshots: u64,
) {
    emit_json(format, |ts| {
        format_wal_compact_json(
            ts,
            compacted_turns,
            compacted_snapshots,
            retained_turns,
            retained_snapshots,
        )
    });
}

pub(crate) fn log_drain(format: LogFormat) {
    emit_json(format, |ts| {
        format!(r#"{{"ts":{},"level":"info","event":"drain"}}"#, quoted(ts))
    });
}

pub(crate) fn log_shutdown(format: LogFormat, status: i32) {
    emit_json(format, |ts| {
        format!(
            r#"{{"ts":{},"level":"info","event":"shutdown","status":{status}}}"#,
            quoted(ts),
        )
    });
}

#[cfg(test)]
mod tests {
    use super::{
        LogFormat, format_circuit_event_json, format_http_request_json, format_ip_denied_json,
        format_rate_limited_json, format_schedule_tick_json, format_utc_iso8601,
        format_wal_compact_json,
    };
    use crate::json::{DEPTH, Json};

    #[test]
    fn formats_iso8601_log_flags_and_json_records() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_utc_iso8601(1_795_572_370_123),
            "2026-11-25T02:06:10.123Z"
        );
        assert_eq!(LogFormat::from_flag("plain"), Some(LogFormat::Plain));
        assert_eq!(LogFormat::from_flag("json"), Some(LogFormat::Json));
        assert_eq!(LogFormat::from_flag("xml"), None);
        assert_eq!(LogFormat::from_env_str(None), LogFormat::Plain);
        assert_eq!(LogFormat::from_env_str(Some("")), LogFormat::Plain);
        assert_eq!(LogFormat::from_env_str(Some("0")), LogFormat::Plain);
        assert_eq!(LogFormat::from_env_str(Some("false")), LogFormat::Plain);
        assert_eq!(LogFormat::from_env_str(Some("FALSE")), LogFormat::Plain);
        assert_eq!(LogFormat::from_env_str(Some("1")), LogFormat::Json);
        assert_eq!(LogFormat::from_env_str(Some("true")), LogFormat::Json);

        let line = format_http_request_json(
            "2026-11-25T02:06:10.123Z",
            "hook",
            "POST",
            "/hook",
            200,
            7,
            "req-42",
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let parsed = Json::parse(&line, DEPTH).unwrap();
        assert_eq!(parsed.get("level").and_then(Json::text), Some("info"));
        assert_eq!(
            parsed.get("event").and_then(Json::text),
            Some("http_request")
        );
        assert_eq!(parsed.get("requestId").and_then(Json::text), Some("req-42"));
        assert_eq!(
            parsed.get("traceparent").and_then(Json::text),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        );

        let rl = format_rate_limited_json(
            "2026-11-25T02:06:10.123Z",
            "hook",
            "POST",
            "/hook",
            1,
            "trace-1",
            None,
        );
        let rl_parsed = Json::parse(&rl, DEPTH).unwrap();
        assert_eq!(rl_parsed.get("level").and_then(Json::text), Some("warn"));
        assert_eq!(
            rl_parsed.get("event").and_then(Json::text),
            Some("rate_limited")
        );
        assert_eq!(rl_parsed.get("status").and_then(Json::whole), Some(429));
        assert_eq!(
            rl_parsed.get("requestId").and_then(Json::text),
            Some("trace-1")
        );

        let wc = format_wal_compact_json("2026-11-26T00:00:00.000Z", 10, 1, 0, 1);
        let wc_parsed = Json::parse(&wc, DEPTH).unwrap();
        assert_eq!(wc_parsed.get("level").and_then(Json::text), Some("info"));
        assert_eq!(
            wc_parsed.get("event").and_then(Json::text),
            Some("wal_compact")
        );
        assert_eq!(
            wc_parsed.get("compactedTurns").and_then(Json::whole),
            Some(10)
        );
        assert_eq!(
            wc_parsed.get("retainedSnapshots").and_then(Json::whole),
            Some(1)
        );

        let ipd = format_ip_denied_json(
            "2026-11-26T00:00:00.000Z",
            "edge",
            "GET",
            "/secret",
            0,
            "req-9",
            None,
        );
        let ipd_parsed = Json::parse(&ipd, DEPTH).unwrap();
        assert_eq!(
            ipd_parsed.get("event").and_then(Json::text),
            Some("ip_denied")
        );
        assert_eq!(ipd_parsed.get("status").and_then(Json::whole), Some(403));

        let cbo =
            format_circuit_event_json("2026-11-26T00:00:00.000Z", "warn", "circuit_open", "svc");
        let cbo_parsed = Json::parse(&cbo, DEPTH).unwrap();
        assert_eq!(
            cbo_parsed.get("event").and_then(Json::text),
            Some("circuit_open")
        );
        assert_eq!(cbo_parsed.get("origin").and_then(Json::text), Some("svc"));

        let st = format_schedule_tick_json("2026-11-27T00:00:00.000Z", "heartbeat", "worker", 7);
        let st_parsed = Json::parse(&st, DEPTH).unwrap();
        assert_eq!(st_parsed.get("level").and_then(Json::text), Some("info"));
        assert_eq!(
            st_parsed.get("event").and_then(Json::text),
            Some("schedule_tick")
        );
        assert_eq!(
            st_parsed.get("schedule").and_then(Json::text),
            Some("heartbeat")
        );
        assert_eq!(st_parsed.get("to").and_then(Json::text), Some("worker"));
        assert_eq!(st_parsed.get("tick").and_then(Json::whole), Some(7));
    }
}
