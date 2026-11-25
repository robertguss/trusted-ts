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

pub(crate) fn format_http_request_json(
    ts: &str,
    listener: &str,
    method: &str,
    path: &str,
    status: u16,
    duration_ms: u64,
    req_id: u64,
) -> String {
    let level = if status >= 500 {
        "error"
    } else if status >= 400 {
        "warn"
    } else {
        "info"
    };
    format!(
        r#"{{"ts":{},"level":"{level}","event":"http_request","listener":{},"method":{},"path":{},"status":{status},"durationMs":{duration_ms},"requestId":"req-{req_id}"}}"#,
        quoted(ts),
        quoted(listener),
        quoted(method),
        quoted(path),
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

    pub(crate) fn fresh_request_id(&mut self) -> u64 {
        let id = self.next_req;
        self.next_req += 1;
        id
    }

    pub(crate) fn log_http_request(
        &self,
        listener: &str,
        method: &str,
        path: &str,
        status: u16,
        duration_ms: u64,
        req_id: u64,
    ) {
        match self.format {
            LogFormat::Json => {
                let ts = now_iso8601();
                emit_stderr_line(&format_http_request_json(
                    &ts,
                    listener,
                    method,
                    path,
                    status,
                    duration_ms,
                    req_id,
                ));
            }
            LogFormat::Plain if self.log_http_plain => {
                emit_stderr_line(&format!(
                    "listen {listener} {method} {path} -> {status} {duration_ms}ms"
                ));
            }
            LogFormat::Plain => {}
        }
    }
}

pub(crate) fn log_mcp_call(format: LogFormat, tool: &str) {
    if format == LogFormat::Json {
        let ts = now_iso8601();
        emit_stderr_line(&format!(
            r#"{{"ts":{},"level":"info","event":"mcp_call","tool":{}}}"#,
            quoted(&ts),
            quoted(tool),
        ));
    }
}

pub(crate) fn log_reload(format: LogFormat, listeners: usize) {
    if format == LogFormat::Json {
        let ts = now_iso8601();
        emit_stderr_line(&format!(
            r#"{{"ts":{},"level":"info","event":"reload","listeners":{listeners}}}"#,
            quoted(&ts),
        ));
    }
}

pub(crate) fn log_reload_error(format: LogFormat, detail: &str) {
    match format {
        LogFormat::Json => {
            let ts = now_iso8601();
            emit_stderr_line(&format!(
                r#"{{"ts":{},"level":"error","event":"reload_error","detail":{}}}"#,
                quoted(&ts),
                quoted(detail),
            ));
        }
        LogFormat::Plain => {
            emit_stderr_line(&format!("tts-box: reload error: {detail}"));
        }
    }
}

pub(crate) fn log_box_restart(format: LogFormat, box_name: &str) {
    if format == LogFormat::Json {
        let ts = now_iso8601();
        emit_stderr_line(&format!(
            r#"{{"ts":{},"level":"warn","event":"box_restart","box":{}}}"#,
            quoted(&ts),
            quoted(box_name),
        ));
    }
}

pub(crate) fn log_drain(format: LogFormat) {
    if format == LogFormat::Json {
        let ts = now_iso8601();
        emit_stderr_line(&format!(
            r#"{{"ts":{},"level":"info","event":"drain"}}"#,
            quoted(&ts),
        ));
    }
}

pub(crate) fn log_shutdown(format: LogFormat, status: i32) {
    if format == LogFormat::Json {
        let ts = now_iso8601();
        emit_stderr_line(&format!(
            r#"{{"ts":{},"level":"info","event":"shutdown","status":{status}}}"#,
            quoted(&ts),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::{LogFormat, format_http_request_json, format_utc_iso8601};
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
            42,
        );
        let parsed = Json::parse(&line, DEPTH).unwrap();
        assert_eq!(parsed.get("level").and_then(Json::text), Some("info"));
        assert_eq!(
            parsed.get("event").and_then(Json::text),
            Some("http_request")
        );
        assert_eq!(parsed.get("requestId").and_then(Json::text), Some("req-42"));
    }
}
