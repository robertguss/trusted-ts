//! Stateless HTTP/1.1 request framing (`Content-Length` + `chunked`) and route prefix matching (`contract/boxes.md` §6.7, §7.2, §7.3).

use std::net::IpAddr;
use std::os::fd::OwnedFd;

use super::super::net::http_util::{
    connection_allows_keep_alive, is_header_token, is_header_value,
};
use super::super::peer::read;
use super::cidr::{CidrNet, cidr_list_allows, resolve_client_ip};

pub(super) fn read_plain_socket(fd: &OwnedFd, buf: &mut Vec<u8>, max_line: usize) -> bool {
    let mut scratch = [0u8; 4096];
    loop {
        match read(fd, &mut scratch) {
            Some(0) => return false,
            Some(n) => {
                buf.extend_from_slice(&scratch[..n]);
                if buf.len() > max_line {
                    return false;
                }
            }
            None => return true,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ParsedRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
    pub(super) consumed: usize,
    pub(super) keep_alive: bool,
    pub(super) effective_ip: IpAddr,
    pub(super) ip_denied: bool,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParseOutcome {
    NeedMore,
    BadRequest,
    TooLarge,
    Ready(ParsedRequest),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ParsedHead {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) hdr_end: usize,
    pub(super) content_length: Option<usize>,
    pub(super) chunked: bool,
    pub(super) keep_alive: bool,
    pub(super) effective_ip: IpAddr,
    pub(super) ip_denied: bool,
    pub(super) expect_100: bool,
}

#[derive(Debug)]
pub(super) enum ReadStage {
    Headers {
        searched: usize,
    },
    FixedBody {
        head: ParsedHead,
        want: usize,
        wire_consumed: usize,
    },
    ChunkedBody {
        head: ParsedHead,
        decoded: Vec<u8>,
        in_trailers: bool,
        wire_consumed: usize,
    },
}

impl Default for ReadStage {
    fn default() -> Self {
        Self::Headers { searched: 0 }
    }
}

impl ReadStage {
    pub(super) fn wire_consumed(&self) -> usize {
        match self {
            Self::Headers { .. } => 0,
            Self::FixedBody { wire_consumed, .. } | Self::ChunkedBody { wire_consumed, .. } => {
                *wire_consumed
            }
        }
    }

    pub(super) fn head(&self) -> Option<&ParsedHead> {
        match self {
            Self::Headers { .. } => None,
            Self::FixedBody { head, .. } | Self::ChunkedBody { head, .. } => Some(head),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReadOutcome {
    NeedMore { send_100_continue: bool },
    BadRequest,
    TooLarge,
    Ready(Box<ParsedRequest>),
}

fn parse_head(
    head_bytes: &[u8],
    hdr_end: usize,
    peer: IpAddr,
    proxies: Option<&[CidrNet]>,
    allow: Option<&[CidrNet]>,
) -> Result<ParsedHead, ReadOutcome> {
    let Ok(head) = std::str::from_utf8(head_bytes) else {
        return Err(ReadOutcome::BadRequest);
    };
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Err(ReadOutcome::BadRequest);
    };
    let mut parts = req_line.split(' ');
    let (Some(method), Some(path), Some(ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ReadOutcome::BadRequest);
    };
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) || !matches!(ver, "HTTP/1.1" | "HTTP/1.0")
        || !path.starts_with('/')
        || path.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(ReadOutcome::BadRequest);
    }
    let (mut headers, mut cl, mut chunked, mut expect_100) =
        (Vec::new(), None::<usize>, false, false);
    for line in lines {
        let Some((rk, rv)) = line.split_once(':') else {
            return Err(ReadOutcome::BadRequest);
        };
        let val = rv.trim_matches([' ', '\t']);
        if !is_header_token(rk) || !is_header_value(val) {
            return Err(ReadOutcome::BadRequest);
        }
        let lower = rk.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            if chunked || cl.is_some() || !val.eq_ignore_ascii_case("chunked") {
                return Err(ReadOutcome::BadRequest);
            }
            chunked = true;
        } else if lower == "content-length" {
            let Ok(len) = val.parse::<usize>() else {
                return Err(ReadOutcome::BadRequest);
            };
            if chunked || !val.bytes().all(|b| b.is_ascii_digit()) || cl.is_some_and(|p| p != len) {
                return Err(ReadOutcome::BadRequest);
            }
            cl = Some(len);
        } else if lower == "expect" && val.eq_ignore_ascii_case("100-continue") {
            expect_100 = true;
        }
        headers.push((lower, val.into()));
    }
    let effective_ip = resolve_client_ip(peer, &headers, proxies);
    let ip_denied = allow.is_some_and(|c| !cidr_list_allows(c, effective_ip));
    let keep_alive = !ip_denied && connection_allows_keep_alive(ver, &headers, false);
    Ok(ParsedHead {
        method: method.into(),
        path: path.into(),
        headers,
        hdr_end,
        content_length: cl,
        chunked,
        keep_alive,
        effective_ip,
        ip_denied,
        expect_100: ver == "HTTP/1.1" && expect_100,
    })
}

fn finish_head(head: ParsedHead, body: Vec<u8>, consumed: usize) -> ParsedRequest {
    ParsedRequest {
        method: head.method,
        path: head.path,
        headers: head.headers,
        body,
        consumed,
        keep_alive: head.keep_alive,
        effective_ip: head.effective_ip,
        ip_denied: head.ip_denied,
    }
}

enum ChunkStep {
    NeedMore,
    Done,
}

fn step_chunked_buf(
    buf: &mut Vec<u8>,
    wire_consumed: &mut usize,
    hdr_end: usize,
    max_line: usize,
    max_body: Option<usize>,
    decoded: &mut Vec<u8>,
    in_trailers: &mut bool,
) -> Result<ChunkStep, ReadOutcome> {
    let mut cur = 0usize;
    let res = loop {
        let Some(rel) = buf[cur..].windows(2).position(|w| w == b"\r\n") else {
            if wire_consumed
                .checked_add(buf.len())
                .is_none_or(|n| n > max_line)
            {
                break Err(ReadOutcome::TooLarge);
            }
            break Ok(ChunkStep::NeedMore);
        };
        if wire_consumed
            .checked_add(cur + rel + 2)
            .is_none_or(|n| n > max_line)
        {
            break Err(ReadOutcome::TooLarge);
        }
        if *in_trailers {
            if rel == 0 {
                cur += 2;
                break Ok(ChunkStep::Done);
            }
            let Some((k, v)) = std::str::from_utf8(&buf[cur..cur + rel])
                .ok()
                .and_then(|t| t.split_once(':'))
            else {
                break Err(ReadOutcome::BadRequest);
            };
            if !is_header_token(k) || !is_header_value(v.trim_matches([' ', '\t'])) {
                break Err(ReadOutcome::BadRequest);
            }
            cur += rel + 2;
            continue;
        }
        let Ok(line) = std::str::from_utf8(&buf[cur..cur + rel]) else {
            break Err(ReadOutcome::BadRequest);
        };
        let (sz, ext) = line
            .split_once(';')
            .map_or((line, None), |(s, e)| (s, Some(e)));
        let hex = sz.trim_end_matches([' ', '\t']);
        if ext.is_some_and(|e| !is_header_value(e))
            || hex.is_empty()
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            break Err(ReadOutcome::BadRequest);
        }
        let Ok(size) = usize::from_str_radix(hex, 16) else {
            break Err(ReadOutcome::BadRequest);
        };
        if size == 0 {
            cur += rel + 2;
            *in_trailers = true;
            continue;
        }
        let Some(blen) = decoded.len().checked_add(size) else {
            break Err(ReadOutcome::TooLarge);
        };
        if max_body.is_some_and(|m| blen > m)
            || hdr_end.checked_add(blen).is_none_or(|n| n > max_line)
        {
            break Err(ReadOutcome::TooLarge);
        }
        let Some(end) = cur
            .checked_add(rel + 2)
            .and_then(|n| n.checked_add(size))
            .and_then(|n| n.checked_add(2))
            .filter(|&n| wire_consumed.checked_add(n).is_some_and(|t| t <= max_line))
        else {
            break Err(ReadOutcome::TooLarge);
        };
        if buf.len() < end {
            break Ok(ChunkStep::NeedMore);
        }
        let data_start = cur + rel + 2;
        if &buf[data_start + size..end] != b"\r\n" {
            break Err(ReadOutcome::BadRequest);
        }
        decoded.extend_from_slice(&buf[data_start..data_start + size]);
        cur = end;
    };
    if cur > 0 {
        buf.drain(..cur);
        *wire_consumed += cur;
    }
    res
}

pub(super) fn advance_http_read(
    buf: &mut Vec<u8>,
    stage: &mut ReadStage,
    max_line: usize,
    max_body: Option<usize>,
    peer: IpAddr,
    proxies: Option<&[CidrNet]>,
    allow: Option<&[CidrNet]>,
) -> ReadOutcome {
    if let ReadStage::Headers { searched } = stage {
        let max_hdr = max_line.min(65_536);
        let scan_start = searched.saturating_sub(3);
        let Some(rel_pos) = buf[scan_start..].windows(4).position(|w| w == b"\r\n\r\n") else {
            *searched = buf.len();
            return if buf.len() > max_hdr {
                ReadOutcome::TooLarge
            } else {
                ReadOutcome::NeedMore {
                    send_100_continue: false,
                }
            };
        };
        let hdr_pos = scan_start + rel_pos;
        let hdr_end = hdr_pos + 4;
        if hdr_end > max_hdr {
            return ReadOutcome::TooLarge;
        }
        let head = match parse_head(&buf[..hdr_pos], hdr_end, peer, proxies, allow) {
            Ok(h) => h,
            Err(outcome) => return outcome,
        };
        if head.ip_denied {
            buf.drain(..hdr_end);
            return ReadOutcome::Ready(Box::new(finish_head(head, Vec::new(), hdr_end)));
        }
        if !head.chunked {
            let want = head.content_length.unwrap_or(0);
            if max_body.is_some_and(|m| want > m)
                || hdr_end.checked_add(want).is_none_or(|n| n > max_line)
            {
                return ReadOutcome::TooLarge;
            }
            buf.drain(..hdr_end);
            *stage = ReadStage::FixedBody {
                head,
                want,
                wire_consumed: hdr_end,
            };
        } else {
            buf.drain(..hdr_end);
            *stage = ReadStage::ChunkedBody {
                head,
                decoded: Vec::new(),
                in_trailers: false,
                wire_consumed: hdr_end,
            };
        }
    }

    match stage {
        ReadStage::Headers { .. } => unreachable!(),
        ReadStage::FixedBody {
            head,
            want,
            wire_consumed,
        } => {
            if buf.len() < *want {
                let send_100_continue = std::mem::take(&mut head.expect_100);
                return ReadOutcome::NeedMore { send_100_continue };
            }
            let body: Vec<u8> = buf.drain(..*want).collect();
            let consumed = *wire_consumed + *want;
            let ReadStage::FixedBody { head, .. } = std::mem::take(stage) else {
                unreachable!();
            };
            ReadOutcome::Ready(Box::new(finish_head(head, body, consumed)))
        }
        ReadStage::ChunkedBody {
            head,
            decoded,
            in_trailers,
            wire_consumed,
        } => match step_chunked_buf(
            buf,
            wire_consumed,
            head.hdr_end,
            max_line,
            max_body,
            decoded,
            in_trailers,
        ) {
            Ok(ChunkStep::NeedMore) => {
                let send_100_continue = std::mem::take(&mut head.expect_100);
                ReadOutcome::NeedMore { send_100_continue }
            }
            Ok(ChunkStep::Done) => {
                let consumed = *wire_consumed;
                let ReadStage::ChunkedBody { head, decoded, .. } = std::mem::take(stage) else {
                    unreachable!();
                };
                ReadOutcome::Ready(Box::new(finish_head(head, decoded, consumed)))
            }
            Err(outcome) => outcome,
        },
    }
}

#[cfg(test)]
pub(super) fn parse_http_request_for_peer(
    buf: &[u8],
    max_line: usize,
    max_body: Option<usize>,
    peer: IpAddr,
    proxies: Option<&[CidrNet]>,
    allow: Option<&[CidrNet]>,
) -> ParseOutcome {
    let mut work = buf.to_vec();
    let mut stage = ReadStage::default();
    match advance_http_read(
        &mut work, &mut stage, max_line, max_body, peer, proxies, allow,
    ) {
        ReadOutcome::NeedMore { .. } => ParseOutcome::NeedMore,
        ReadOutcome::BadRequest => ParseOutcome::BadRequest,
        ReadOutcome::TooLarge => ParseOutcome::TooLarge,
        ReadOutcome::Ready(req) => ParseOutcome::Ready(*req),
    }
}

pub(super) fn route_prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        path.starts_with('/')
    } else {
        path == prefix
            || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::super::super::json::Json;
    use super::super::cidr::CidrNet;
    use super::super::http_resp::{compact_validated_json, is_body_bad_message};
    use super::{ParseOutcome, ParsedRequest, parse_http_request_for_peer, route_prefix_matches};

    fn parse_http_request(
        buf: &[u8],
        max_line: usize,
        max_body_bytes: Option<usize>,
    ) -> ParseOutcome {
        parse_http_request_for_peer(
            buf,
            max_line,
            max_body_bytes,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None,
            None,
        )
    }

    #[test]
    fn chunked_keep_alive_and_json_compaction_work_accurately() {
        let wire = b"POST /items HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: Chunked\r\n\r\n5;ext=1\r\nhello\r\n7 ;b=2\r\n\nworld!\r\n0;done\r\nX-Check: ok\r\n\r\nGET /next HTTP/1.0\r\n\r\n";
        let ok = parse_http_request(wire, 4096, None);
        let first_len = wire.len() - b"GET /next HTTP/1.0\r\n\r\n".len();
        assert_eq!(
            ok,
            ParseOutcome::Ready(ParsedRequest {
                method: "POST".to_string(),
                path: "/items".to_string(),
                headers: vec![
                    ("host".to_string(), "localhost".to_string()),
                    ("transfer-encoding".to_string(), "Chunked".to_string()),
                ],
                body: b"hello\nworld!".to_vec(),
                consumed: first_len,
                keep_alive: true,
                effective_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                ip_denied: false,
            })
        );
        assert_eq!(
            parse_http_request(wire, 4096, Some(11)),
            ParseOutcome::TooLarge
        );
        assert_eq!(
            parse_http_request(
                b"POST /cl HTTP/1.1\r\nContent-Length: 12\r\n\r\nhello world!",
                4096,
                Some(11)
            ),
            ParseOutcome::TooLarge
        );
        let second = parse_http_request(&wire[first_len..], 4096, None);
        assert_eq!(
            second,
            ParseOutcome::Ready(ParsedRequest {
                method: "GET".to_string(),
                path: "/next".to_string(),
                headers: vec![],
                body: Vec::new(),
                consumed: b"GET /next HTTP/1.0\r\n\r\n".len(),
                keep_alive: false,
                effective_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                ip_denied: false,
            })
        );

        let close_11 = parse_http_request(
            b"GET /bye HTTP/1.1\r\nConnection: keep-alive, Close\r\n\r\n",
            4096,
            None,
        );
        assert!(matches!(
            close_11,
            ParseOutcome::Ready(ParsedRequest {
                keep_alive: false,
                ..
            })
        ));
        let ka_10 = parse_http_request(
            b"GET /hi HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n",
            4096,
            None,
        );
        assert!(matches!(
            ka_10,
            ParseOutcome::Ready(ParsedRequest {
                keep_alive: true,
                ..
            })
        ));

        for bad in [
            &b"POST /x HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nhi\r\n0\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhiXX0\r\n\r\n"[..],
            &b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nbad-trailer\r\n\r\n"[..],
        ] {
            assert_eq!(parse_http_request(bad, 4096, None), ParseOutcome::BadRequest);
        }
        assert!(matches!(
            parse_http_request(
                b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n\xff\xfe\r\n0\r\n\r\n",
                4096,
                None
            ),
            ParseOutcome::Ready(ParsedRequest { body, .. }) if body == vec![0xff, 0xfe]
        ));

        assert_eq!(
            parse_http_request(
                b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Long: 12345678901234567890\r\n\r\n",
                80,
                None
            ),
            ParseOutcome::TooLarge
        );

        let pretty = "{\n  \"title\": \"Fix  spaces\\nand \\\"quotes\\\" \\\\ ok\",\r\n  \"nums\": [ -0, 1.25e+4, true, false, null ]\n}";
        let parsed = Json::parse(pretty, 16).unwrap();
        assert_eq!(
            compact_validated_json(parsed.raw),
            r#"{"title":"Fix  spaces\nand \"quotes\" \\ ok","nums":[-0,1.25e+4,true,false,null]}"#
        );
        let body_err = Json::parse(r#"{"error":"bad_message","at":["body","title"]}"#, 16).unwrap();
        assert!(is_body_bad_message(&body_err));

        assert!(route_prefix_matches("/", "/"));
        assert!(route_prefix_matches("/", "/anything"));
        assert!(route_prefix_matches("/api", "/api"));
        assert!(route_prefix_matches("/api", "/api/"));
        assert!(route_prefix_matches("/api", "/api/v1"));
        assert!(!route_prefix_matches("/api", "/apiv2"));
        assert!(!route_prefix_matches("/api/v2", "/api"));

        let proxies = [CidrNet::parse("127.0.0.1/32").unwrap()];
        let allow = [CidrNet::parse("203.0.113.0/24").unwrap()];
        let denied_big = b"POST /api HTTP/1.1\r\nX-Forwarded-For: 198.51.100.5\r\nContent-Length: 999\r\n\r\noversized-body";
        match parse_http_request_for_peer(
            denied_big,
            4096,
            Some(4),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some(&proxies),
            Some(&allow),
        ) {
            ParseOutcome::Ready(r) => {
                assert!(r.ip_denied);
                assert_eq!(r.effective_ip, "198.51.100.5".parse::<IpAddr>().unwrap());
                assert!(r.body.is_empty());
            }
            other => panic!("expected header-stage ip_denied Ready, got {other:?}"),
        }
    }
}
