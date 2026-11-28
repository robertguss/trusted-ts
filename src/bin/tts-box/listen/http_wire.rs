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

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ParseOutcome {
    NeedMore,
    BadRequest,
    TooLarge,
    Ready(ParsedRequest),
}

fn decode_chunked_body(
    buf: &[u8],
    hdr_end: usize,
    max_line: usize,
    max_body: Option<usize>,
) -> Result<Option<(Vec<u8>, usize)>, bool> {
    let next_crlf = |at: usize| -> Result<Option<usize>, bool> {
        let Some(rel) = buf[at..].windows(2).position(|w| w == b"\r\n") else {
            return if buf.len() > max_line {
                Err(true)
            } else {
                Ok(None)
            };
        };
        if at + rel + 2 > max_line {
            Err(true)
        } else {
            Ok(Some(rel))
        }
    };
    let (mut cur, mut decoded) = (hdr_end, Vec::new());
    loop {
        let Some(rel) = next_crlf(cur)? else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&buf[cur..cur + rel]).map_err(|_| false)?;
        let (sz, ext) = line
            .split_once(';')
            .map_or((line, None), |(s, e)| (s, Some(e)));
        let hex = sz.trim_end_matches([' ', '\t']);
        if ext.is_some_and(|e| !is_header_value(e))
            || hex.is_empty()
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(false);
        }
        let size = usize::from_str_radix(hex, 16).map_err(|_| false)?;
        cur += rel + 2;
        if size == 0 {
            loop {
                let Some(end) = next_crlf(cur)? else {
                    return Ok(None);
                };
                if end == 0 {
                    return Ok(Some((decoded, cur + 2)));
                }
                let (k, v) = std::str::from_utf8(&buf[cur..cur + end])
                    .ok()
                    .and_then(|t| t.split_once(':'))
                    .ok_or(false)?;
                if !is_header_token(k) || !is_header_value(v.trim_matches([' ', '\t'])) {
                    return Err(false);
                }
                cur += end + 2;
            }
        }
        let blen = decoded.len().checked_add(size).ok_or(true)?;
        if max_body.is_some_and(|m| blen > m)
            || hdr_end.checked_add(blen).is_none_or(|n| n > max_line)
        {
            return Err(true);
        }
        let end = cur
            .checked_add(size)
            .and_then(|n| n.checked_add(2))
            .filter(|&n| n <= max_line)
            .ok_or(true)?;
        if buf.len() < end {
            return Ok(None);
        }
        if &buf[cur + size..end] != b"\r\n" {
            return Err(false);
        }
        decoded.extend_from_slice(&buf[cur..cur + size]);
        cur = end;
    }
}

pub(super) fn parse_http_request_for_peer(
    buf: &[u8],
    max_line: usize,
    max_body: Option<usize>,
    peer: IpAddr,
    proxies: Option<&[CidrNet]>,
    allow: Option<&[CidrNet]>,
) -> ParseOutcome {
    let max_hdr = max_line.min(65_536);
    let Some(hdr_pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() > max_hdr {
            ParseOutcome::TooLarge
        } else {
            ParseOutcome::NeedMore
        };
    };
    let hdr_end = hdr_pos + 4;
    if hdr_end > max_hdr {
        return ParseOutcome::TooLarge;
    }
    let Ok(head) = std::str::from_utf8(&buf[..hdr_pos]) else {
        return ParseOutcome::BadRequest;
    };
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return ParseOutcome::BadRequest;
    };
    let mut parts = req_line.split(' ');
    let (Some(method), Some(path), Some(ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ParseOutcome::BadRequest;
    };
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) || !matches!(ver, "HTTP/1.1" | "HTTP/1.0")
        || !path.starts_with('/')
        || path.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return ParseOutcome::BadRequest;
    }
    let (mut headers, mut cl, mut chunked) = (Vec::new(), None::<usize>, false);
    for line in lines {
        let Some((rk, rv)) = line.split_once(':') else {
            return ParseOutcome::BadRequest;
        };
        let val = rv.trim_matches([' ', '\t']);
        if !is_header_token(rk) || !is_header_value(val) {
            return ParseOutcome::BadRequest;
        }
        let lower = rk.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            if chunked || cl.is_some() || !val.eq_ignore_ascii_case("chunked") {
                return ParseOutcome::BadRequest;
            }
            chunked = true;
        } else if lower == "content-length" {
            let Ok(len) = val.parse::<usize>() else {
                return ParseOutcome::BadRequest;
            };
            if chunked || !val.bytes().all(|b| b.is_ascii_digit()) || cl.is_some_and(|p| p != len) {
                return ParseOutcome::BadRequest;
            }
            cl = Some(len);
        }
        headers.push((lower, val.into()));
    }
    let effective_ip = resolve_client_ip(peer, &headers, proxies);
    let ip_denied = allow.is_some_and(|c| !cidr_list_allows(c, effective_ip));
    let (body, consumed, keep_alive) = if ip_denied {
        (Vec::new(), hdr_end, false)
    } else if chunked {
        match decode_chunked_body(buf, hdr_end, max_line, max_body) {
            Ok(Some((b, c))) => (b, c, connection_allows_keep_alive(ver, &headers, false)),
            Ok(None) => return ParseOutcome::NeedMore,
            Err(true) => return ParseOutcome::TooLarge,
            Err(false) => return ParseOutcome::BadRequest,
        }
    } else {
        let want = cl.unwrap_or(0);
        if max_body.is_some_and(|m| want > m) {
            return ParseOutcome::TooLarge;
        }
        let Some(total) = hdr_end.checked_add(want).filter(|&n| n <= max_line) else {
            return ParseOutcome::TooLarge;
        };
        if buf.len() < total {
            return ParseOutcome::NeedMore;
        }
        (
            buf[hdr_end..total].to_vec(),
            total,
            connection_allows_keep_alive(ver, &headers, false),
        )
    };
    ParseOutcome::Ready(ParsedRequest {
        method: method.into(),
        path: path.into(),
        headers,
        body,
        consumed,
        keep_alive,
        effective_ip,
        ip_denied,
    })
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
