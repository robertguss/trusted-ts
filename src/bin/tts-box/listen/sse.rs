//! WHATWG Server-Sent Events parsing, chunked HTTP/1.1 framing, and streaming socket state (`contract/boxes.md` §4, §6.7).

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::os::fd::OwnedFd;

use tts_kernel::crypto::decode_base64_strict;

use super::super::json::{Json, Kind};
use super::super::net::http_util::{is_header_token, is_header_value};
use super::super::peer::read;
use super::cors::append_cors_headers;
use super::http_resp::{is_forbidden_response_header, try_write_bytes, write_response_head};
use super::tls;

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
    const KEYS: [&str; 7] = [
        "status",
        "headers",
        "body",
        "json",
        "bodyBase64",
        "sse",
        "streamBox",
    ];
    let json = Json::parse(value_raw, depth)?;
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
            headers.push((ks.into(), vs.into()));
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
                headers.push(("content-type".into(), "application/json".into()));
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

fn opt_clean(obj: &Json, k: &str) -> Option<Option<String>> {
    match obj.get(k) {
        None => Some(None),
        Some(v) => v
            .text()
            .filter(|s| !s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')))
            .map(|s| Some(s.to_string())),
    }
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
    let event = opt_clean(obj, "event")?;
    let id = opt_clean(obj, "id")?;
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
    (items.len() <= MAX_SSE_EVENTS).then(|| items.iter().map(parse_sse_event).collect())?
}

pub(crate) fn parse_stream_box(obj: &Json) -> Option<StreamBoxSpec> {
    if !matches!(obj.kind, Kind::Object(_)) || obj.entries().len() != 3 {
        return None;
    }
    Some(StreamBoxSpec {
        box_name: obj.get("box")?.text()?.into(),
        fn_name: obj.get("fn")?.text()?.into(),
        args_raw: obj.get("args").filter(|v| v.items().is_some())?.raw.into(),
    })
}

pub(crate) fn format_sse_event(ev: &SseEvent) -> String {
    let mut out = String::with_capacity(ev.data.len() + 32);
    if let Some(e) = &ev.event {
        let _ = writeln!(out, "event: {e}");
    }
    if let Some(id) = &ev.id {
        let _ = writeln!(out, "id: {id}");
    }
    if let Some(r) = ev.retry {
        let _ = writeln!(out, "retry: {r}");
    }
    let b = ev.data.as_bytes();
    let (mut start, mut i) = (0, 0);
    while i < b.len() {
        if b[i] == b'\r' || b[i] == b'\n' {
            let _ = writeln!(out, "data: {}", &ev.data[start..i]);
            i += usize::from(b[i] == b'\r' && b.get(i + 1) == Some(&b'\n')) + 1;
            start = i;
        } else {
            i += 1;
        }
    }
    let _ = write!(out, "data: {}\n\n", &ev.data[start..]);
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
    req_id: &str,
    headers: &[(String, String)],
    cors_origin: Option<&str>,
    hsts: Option<&str>,
) -> Vec<u8> {
    let mut hdrs = headers.to_vec();
    append_cors_headers(&mut hdrs, cors_origin);
    let has = |n: &str| hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    let refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let mut out = Vec::with_capacity(256);
    write_response_head(&mut out, status, req_id, &refs, hsts);
    if !has("content-type") {
        out.extend_from_slice(b"Content-Type: text/event-stream; charset=utf-8\r\n");
    }
    if !has("cache-control") {
        out.extend_from_slice(b"Cache-Control: no-cache\r\n");
    }
    out.extend_from_slice(b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    out
}

pub(super) struct StreamState {
    buf: VecDeque<u8>,
    pub(super) done: bool,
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
        if !std::mem::replace(&mut self.done, true) {
            self.buf.extend(FINAL_CHUNK);
        }
    }

    pub(super) fn poll_events(&self, tls: Option<&rustls::ServerConnection>) -> i16 {
        let out = !self.buf.is_empty() || tls.is_some_and(|t| t.wants_write());
        libc::POLLIN | if out { libc::POLLOUT } else { 0 }
    }

    pub(super) fn peer_closed(fd: &OwnedFd, tls: Option<&mut rustls::ServerConnection>) -> bool {
        if let Some(t) = tls {
            return matches!(
                tls::pump_tls_read(t, fd, &mut Vec::new(), 64),
                tls::TlsReadStep::Fatal | tls::TlsReadStep::Ok { saw_eof: true }
            );
        }
        read(fd, &mut [0u8; 256]).is_none()
    }

    pub(super) fn step(
        &mut self,
        fd: &OwnedFd,
        tls: Option<&mut rustls::ServerConnection>,
    ) -> Result<bool, ()> {
        if let Some(t) = tls {
            let mut pos = 0;
            let done = tls::advance_tls_write(
                t,
                fd,
                self.buf.make_contiguous(),
                &mut pos,
                self.done,
                &mut self.close_notified,
            )?;
            self.buf.drain(..pos);
            return Ok(self.done && self.buf.is_empty() && done);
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
