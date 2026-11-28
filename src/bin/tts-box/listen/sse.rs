//! WHATWG Server-Sent Events parsing, chunked HTTP/1.1 framing, and streaming socket state (`contract/boxes.md` §4, §6.7).

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::os::fd::OwnedFd;
use std::time::Instant;

use tts_kernel::crypto::decode_base64_strict;

use super::super::json::{Json, Kind};
use super::super::net::http_util::{is_header_token, is_header_value};
use super::super::peer::read;
use super::cors::append_cors_headers;
use super::http_resp::{is_forbidden_response_header, reason_phrase, try_write_bytes};
use super::{ConnPhase, ListenHub, tls};

const MAX_SSE_EVENTS: usize = 1024;
const MAX_SSE_RETRY_MS: u64 = 86_400_000;
pub(crate) const FINAL_CHUNK: &[u8] = b"0\r\n\r\n";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SseEvent {
    pub(crate) event: Option<String>,
    pub(crate) id: Option<String>,
    pub(crate) retry: Option<u64>,
    pub(crate) data: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StreamBoxSpec {
    pub(crate) box_name: String,
    pub(crate) fn_name: String,
    pub(crate) args_raw: String,
}

pub(crate) enum ParsedReply {
    Buffered {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Sse {
        status: u16,
        headers: Vec<(String, String)>,
        events: Vec<SseEvent>,
    },
    StreamBox {
        status: u16,
        headers: Vec<(String, String)>,
        spec: StreamBoxSpec,
    },
}

pub(crate) fn parse_actor_reply(value_raw: &str, depth: usize) -> Option<ParsedReply> {
    let json = Json::parse(value_raw, depth)?;
    const KEYS: [&str; 7] = [
        "status",
        "headers",
        "body",
        "json",
        "bodyBase64",
        "sse",
        "streamBox",
    ];
    if !matches!(json.kind, Kind::Object(_))
        || json
            .entries()
            .iter()
            .any(|(k, _)| !KEYS.contains(&k.as_str()))
    {
        return None;
    }
    let status = json
        .get("status")
        .and_then(Json::whole)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&s| (100..=599).contains(&s))?;
    let mut headers = Vec::new();
    if let Some(hdrs) = json.get("headers") {
        for tuple in hdrs.items()? {
            let [k, v] = tuple.items()? else { return None };
            let (ks, vs) = (k.text()?, v.text()?);
            if !is_header_token(ks) || !is_header_value(vs) || is_forbidden_response_header(ks) {
                return None;
            }
            headers.push((ks.to_string(), vs.to_string()));
        }
    }
    match (
        json.get("body"),
        json.get("json"),
        json.get("bodyBase64"),
        json.get("sse"),
        json.get("streamBox"),
    ) {
        (Some(b), None, None, None, None) => Some(ParsedReply::Buffered {
            status,
            headers,
            body: b.text()?.as_bytes().to_vec(),
        }),
        (None, Some(j), None, None, None) => {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("content-type".to_string(), "application/json".to_string()));
            }
            Some(ParsedReply::Buffered {
                status,
                headers,
                body: j.raw.as_bytes().to_vec(),
            })
        }
        (None, None, Some(b64), None, None) => Some(ParsedReply::Buffered {
            status,
            headers,
            body: decode_base64_strict(b64.text()?)?,
        }),
        (None, None, None, Some(sse), None) => Some(ParsedReply::Sse {
            status,
            headers,
            events: parse_sse_events(sse)?,
        }),
        (None, None, None, None, Some(sb)) => Some(ParsedReply::StreamBox {
            status,
            headers,
            spec: parse_stream_box(sb)?,
        }),
        (None, None, None, None, None) => Some(ParsedReply::Buffered {
            status,
            headers,
            body: Vec::new(),
        }),
        _ => None,
    }
}

fn no_ctrl(s: &str) -> bool {
    !s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

pub(crate) fn parse_sse_event(obj: &Json) -> Option<SseEvent> {
    const KEYS: [&str; 4] = ["event", "id", "retry", "data"];
    if !matches!(obj.kind, Kind::Object(_))
        || obj
            .entries()
            .iter()
            .any(|(k, _)| !KEYS.contains(&k.as_str()))
    {
        return None;
    }
    let data = obj.get("data")?.text()?.to_string();
    let event = match obj.get("event") {
        None => None,
        Some(v) => Some(v.text().filter(|s| no_ctrl(s))?.to_string()),
    };
    let id = match obj.get("id") {
        None => None,
        Some(v) => Some(v.text().filter(|s| no_ctrl(s))?.to_string()),
    };
    let retry = match obj.get("retry") {
        None => None,
        Some(v) => Some(v.whole().filter(|&r| r <= MAX_SSE_RETRY_MS)?),
    };
    Some(SseEvent {
        event,
        id,
        retry,
        data,
    })
}

pub(crate) fn parse_sse_events(arr: &Json) -> Option<Vec<SseEvent>> {
    let items = arr.items()?;
    if items.len() > MAX_SSE_EVENTS {
        return None;
    }
    items.iter().map(parse_sse_event).collect()
}

pub(crate) fn parse_stream_box(obj: &Json) -> Option<StreamBoxSpec> {
    if !matches!(obj.kind, Kind::Object(_)) || obj.entries().len() != 3 {
        return None;
    }
    let box_name = obj.get("box")?.text()?.to_string();
    let fn_name = obj.get("fn")?.text()?.to_string();
    let args = obj.get("args").filter(|v| v.items().is_some())?;
    Some(StreamBoxSpec {
        box_name,
        fn_name,
        args_raw: args.raw.to_string(),
    })
}

pub(crate) fn format_sse_event(ev: &SseEvent) -> String {
    let mut out = String::with_capacity(ev.data.len() + 32);
    if let Some(event) = &ev.event {
        let _ = writeln!(out, "event: {event}");
    }
    if let Some(id) = &ev.id {
        let _ = writeln!(out, "id: {id}");
    }
    if let Some(retry) = ev.retry {
        let _ = writeln!(out, "retry: {retry}");
    }
    let bytes = ev.data.as_bytes();
    let (mut start, mut i) = (0, 0);
    loop {
        if i >= bytes.len() {
            out.push_str("data: ");
            out.push_str(&ev.data[start..]);
            out.push('\n');
            break;
        }
        if bytes[i] == b'\r' || bytes[i] == b'\n' {
            out.push_str("data: ");
            out.push_str(&ev.data[start..i]);
            out.push('\n');
            i += if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                2
            } else {
                1
            };
            start = i;
        } else {
            i += 1;
        }
    }
    out.push('\n');
    out
}

pub(crate) fn encode_chunk(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(bytes.len() + 16);
    let _ = write!(out, "{:x}\r\n", bytes.len());
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

pub(super) fn build_sse_head(
    status: u16,
    request_id: &str,
    headers: &[(String, String)],
    cors_origin: Option<&str>,
    hsts: Option<&str>,
) -> Vec<u8> {
    use std::io::Write as _;
    let mut hdrs = headers.to_vec();
    append_cors_headers(&mut hdrs, cors_origin);
    let has_ct = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    let has_cc = hdrs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"));
    let mut out = Vec::with_capacity(256);
    let _ = write!(out, "HTTP/1.1 {status} {}\r\n", reason_phrase(status));
    for (k, v) in &hdrs {
        if !k.eq_ignore_ascii_case("x-request-id")
            && !(hsts.is_some() && k.eq_ignore_ascii_case("strict-transport-security"))
        {
            let _ = write!(out, "{k}: {v}\r\n");
        }
    }
    if !has_ct {
        out.extend_from_slice(b"Content-Type: text/event-stream; charset=utf-8\r\n");
    }
    if !has_cc {
        out.extend_from_slice(b"Cache-Control: no-cache\r\n");
    }
    if let Some(hsts_val) = hsts {
        let _ = write!(out, "Strict-Transport-Security: {hsts_val}\r\n");
    }
    let _ = write!(
        out,
        "X-Request-Id: {request_id}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    out
}

pub(super) struct StreamState {
    buf: VecDeque<u8>,
    done: bool,
    close_notified: bool,
}

impl StreamState {
    pub(super) fn new(head: Vec<u8>) -> Self {
        Self {
            buf: VecDeque::from(head),
            done: false,
            close_notified: false,
        }
    }

    pub(super) fn push(&mut self, bytes: &[u8], max_buf: usize) -> bool {
        if self.done || self.buf.len().saturating_add(bytes.len()) > max_buf {
            return false;
        }
        self.buf.extend(bytes);
        true
    }

    pub(super) fn finish(&mut self) {
        if !self.done {
            self.done = true;
            self.buf.extend(FINAL_CHUNK);
        }
    }

    pub(super) fn poll_events(&self, tls: Option<&rustls::ServerConnection>) -> i16 {
        let need_out = !self.buf.is_empty() || tls.is_some_and(|t| t.wants_write());
        libc::POLLIN | if need_out { libc::POLLOUT } else { 0 }
    }

    pub(super) fn peer_closed(fd: &OwnedFd, tls: Option<&mut rustls::ServerConnection>) -> bool {
        if let Some(tls_conn) = tls {
            let mut scratch = Vec::new();
            return matches!(
                tls::pump_tls_read(tls_conn, fd, &mut scratch, 64),
                tls::TlsReadStep::Fatal | tls::TlsReadStep::Ok { saw_eof: true }
            );
        }
        let mut scratch = [0u8; 256];
        read(fd, &mut scratch).is_none()
    }

    pub(super) fn step(
        &mut self,
        fd: &OwnedFd,
        tls: Option<&mut rustls::ServerConnection>,
    ) -> Result<bool, ()> {
        if let Some(tls_conn) = tls {
            let slice = self.buf.make_contiguous();
            let mut pos = 0;
            let finished = tls::advance_tls_write(
                tls_conn,
                fd,
                slice,
                &mut pos,
                self.done,
                &mut self.close_notified,
            )?;
            self.buf.drain(..pos);
            return Ok(self.done && self.buf.is_empty() && finished);
        }
        while !self.buf.is_empty() {
            let n = try_write_bytes(fd, self.buf.as_slices().0)?;
            if n == 0 {
                break;
            }
            self.buf.drain(..n);
        }
        Ok(self.done && self.buf.is_empty())
    }
}

impl ListenHub {
    pub(crate) fn sse_metrics(&self) -> (u64, u64) {
        let active = self
            .conns
            .values()
            .filter(|c| matches!(c.phase, ConnPhase::Streaming(_)))
            .count() as u64;
        (active, self.metrics.sse_events)
    }

    pub(crate) fn is_stream_open(&self, conn_id: u64) -> bool {
        self.conns
            .get(&conn_id)
            .is_some_and(|c| matches!(c.phase, ConnPhase::Streaming(ref s) if !s.done))
    }

    pub(super) fn step_stream(&mut self, conn_id: u64, check_read: bool) {
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        let ConnPhase::Streaming(st) = &mut conn.phase else {
            return;
        };
        if check_read && StreamState::peer_closed(&conn.fd, conn.tls.as_mut()) {
            self.close_conn(conn_id);
            return;
        }
        match st.step(&conn.fd, conn.tls.as_mut()) {
            Ok(true) => self.begin_drain(conn_id),
            Ok(false) => {}
            Err(()) => self.close_conn(conn_id),
        }
    }

    pub(crate) fn start_sse_stream(
        &mut self,
        conn_id: u64,
        status: u16,
        headers: &[(String, String)],
    ) -> Option<bool> {
        let (is_head, _, _) = self.take_waiting(conn_id)?;
        let (head, deadline) = {
            let c = self.conns.get_mut(&conn_id)?;
            if !c.req.observed {
                c.req.observed = true;
                self.metrics
                    .duration
                    .observe(c.req_started_at.elapsed().as_secs_f64());
            }
            let hsts = self.listeners[c.listener_idx].hsts.as_deref();
            let head = build_sse_head(
                status,
                &c.request_id,
                headers,
                c.req.cors_origin.as_deref(),
                hsts,
            );
            (head, Instant::now() + self.deadline)
        };
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.deadline = deadline;
            c.phase = ConnPhase::Streaming(StreamState::new(head));
        }
        self.log_conn_http(conn_id, "http_request", status);
        self.step_stream(conn_id, false);
        self.is_stream_open(conn_id).then_some(is_head)
    }

    pub(crate) fn push_sse_event(&mut self, conn_id: u64, ev: &SseEvent) -> bool {
        let chunk = encode_chunk(format_sse_event(ev).as_bytes());
        let max_buf = (self.max_line.saturating_mul(4)).max(262_144);
        let pushed = match self.conns.get_mut(&conn_id) {
            Some(c) => match &mut c.phase {
                ConnPhase::Streaming(st) => st.push(&chunk, max_buf),
                _ => false,
            },
            None => return false,
        };
        if !pushed {
            self.close_conn(conn_id);
            return false;
        }
        self.metrics.sse_events += 1;
        self.step_stream(conn_id, false);
        self.is_stream_open(conn_id)
    }

    pub(crate) fn finish_sse_stream(&mut self, conn_id: u64) {
        if let Some(c) = self.conns.get_mut(&conn_id)
            && let ConnPhase::Streaming(st) = &mut c.phase
        {
            st.finish();
            self.step_stream(conn_id, false);
        }
    }

    pub(crate) fn respond_sse(
        &mut self,
        conn_id: u64,
        status: u16,
        headers: &[(String, String)],
        events: &[SseEvent],
    ) {
        let Some(is_head) = self.start_sse_stream(conn_id, status, headers) else {
            return;
        };
        if !is_head {
            for ev in events {
                if !self.push_sse_event(conn_id, ev) {
                    return;
                }
            }
        }
        self.finish_sse_stream(conn_id);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FINAL_CHUNK, ParsedReply, SseEvent, build_sse_head, encode_chunk, format_sse_event,
        parse_actor_reply, parse_sse_event, parse_sse_events, parse_stream_box,
    };
    use crate::json::Json;
    use crate::listen::http_resp::build_http_response;

    #[test]
    fn parses_and_formats_sse_events_and_chunks() {
        let j = Json::parse(
            r#"{"event":"greeting","id":"1","retry":2500,"data":"hello\nworld"}"#,
            16,
        )
        .unwrap();
        let ev = parse_sse_event(&j).unwrap();
        assert_eq!(
            format_sse_event(&ev),
            "event: greeting\nid: 1\nretry: 2500\ndata: hello\ndata: world\n\n"
        );
        assert_eq!(
            format_sse_event(&SseEvent {
                event: None,
                id: None,
                retry: None,
                data: "a\r\nb\rc\n".to_string(),
            }),
            "data: a\ndata: b\ndata: c\ndata: \n\n"
        );
        assert_eq!(
            format_sse_event(&SseEvent {
                event: None,
                id: None,
                retry: None,
                data: String::new(),
            }),
            "data: \n\n"
        );
        assert_eq!(encode_chunk(b"data: ok\n\n"), b"a\r\ndata: ok\n\n\r\n");
        assert!(encode_chunk(b"").is_empty());
        assert_eq!(FINAL_CHUNK, b"0\r\n\r\n");

        for bad in [
            r#"{"event":"bad\nname","data":"x"}"#,
            r#"{"id":"bad\rid","data":"x"}"#,
            r#"{"retry":86400001,"data":"x"}"#,
            r#"{"retry":-1,"data":"x"}"#,
            r#"{"extra":1,"data":"x"}"#,
            r#"{"event":"only"}"#,
        ] {
            assert!(parse_sse_event(&Json::parse(bad, 16).unwrap()).is_none());
        }

        let arr = Json::parse(r#"[{"data":"a"},{"data":"b"}]"#, 16).unwrap();
        assert_eq!(parse_sse_events(&arr).unwrap().len(), 2);

        let sb = Json::parse(r#"{"box":"b1","fn":"stream","args":[1,"x"]}"#, 16).unwrap();
        let spec = parse_stream_box(&sb).unwrap();
        assert_eq!(spec.box_name, "b1");
        assert_eq!(spec.fn_name, "stream");
        assert_eq!(spec.args_raw, r#"[1,"x"]"#);
        assert!(parse_stream_box(&Json::parse(r#"{"box":"b1","fn":"f"}"#, 16).unwrap()).is_none());

        let head = String::from_utf8(build_sse_head(
            200,
            "req-7",
            &[("x-src".to_string(), "actor".to_string())],
            Some("https://app.example"),
            Some("max-age=60"),
        ))
        .unwrap();
        assert!(head.contains("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains("Content-Type: text/event-stream; charset=utf-8\r\n"));
        assert!(head.contains("Cache-Control: no-cache\r\n"));
        assert!(head.contains("Transfer-Encoding: chunked\r\n"));
        assert!(head.contains("Connection: close\r\n"));
        assert!(head.contains("X-Request-Id: req-7\r\n"));
        assert!(head.contains("Access-Control-Allow-Origin: https://app.example\r\n"));
        assert!(head.contains("Strict-Transport-Security: max-age=60\r\n"));

        let png = [0x89u8, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe];
        let ParsedReply::Buffered {
            status: st,
            headers: hdrs,
            body,
        } = parse_actor_reply(
            r#"{"status":200,"headers":[["set-cookie","a=1"],["set-cookie","b=2"]],"bodyBase64":"iVBORwD//g=="}"#,
            16,
        )
        .unwrap()
        else {
            panic!("expected buffered reply");
        };
        assert_eq!(st, 200);
        assert_eq!(body, png);
        assert_eq!(hdrs.len(), 2);
        let refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let wire = String::from_utf8_lossy(&build_http_response(
            st, "req-1", &refs, &body, true, false, None,
        ))
        .into_owned();
        assert!(wire.contains("set-cookie: a=1\r\nset-cookie: b=2\r\n"));

        assert!(matches!(
            parse_actor_reply(r#"{"status":200,"sse":[{"data":"hi"}]}"#, 16),
            Some(ParsedReply::Sse { status: 200, .. })
        ));
        assert!(matches!(
            parse_actor_reply(
                r#"{"status":200,"streamBox":{"box":"b","fn":"f","args":[]}}"#,
                16
            ),
            Some(ParsedReply::StreamBox { status: 200, .. })
        ));
        for bad_reply in [
            r#"{"status":200,"bodyBase64":"!!!bad!!!"}"#,
            r#"{"status":200,"body":"hi","bodyBase64":"aGk="}"#,
            r#"{"status":200,"json":1,"bodyBase64":"aGk="}"#,
            r#"{"status":200,"bodyBase64":123}"#,
            r#"{"status":200,"body":"hi","sse":[{"data":"x"}]}"#,
            r#"{"status":200,"sse":[{"data":"x"}],"streamBox":{"box":"b","fn":"f","args":[]}}"#,
        ] {
            assert!(
                parse_actor_reply(bad_reply, 16).is_none(),
                "expected refusal for {bad_reply}"
            );
        }
    }
}
