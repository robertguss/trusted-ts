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

enum ChunkErr {
    BadRequest,
    TooLarge,
}

fn decode_chunked_body(
    buf: &[u8],
    headers_end: usize,
    max_line: usize,
    max_body_bytes: Option<usize>,
) -> Result<Option<(Vec<u8>, usize)>, ChunkErr> {
    let next_crlf = |at: usize| -> Result<Option<usize>, ChunkErr> {
        let Some(rel) = buf[at..].windows(2).position(|w| w == b"\r\n") else {
            return if buf.len() > max_line {
                Err(ChunkErr::TooLarge)
            } else {
                Ok(None)
            };
        };
        if at + rel + 2 > max_line {
            return Err(ChunkErr::TooLarge);
        }
        Ok(Some(rel))
    };
    let mut cursor = headers_end;
    let mut decoded: Vec<u8> = Vec::new();
    loop {
        let Some(rel_crlf) = next_crlf(cursor)? else {
            return Ok(None);
        };
        let Ok(line_str) = std::str::from_utf8(&buf[cursor..cursor + rel_crlf]) else {
            return Err(ChunkErr::BadRequest);
        };
        let (size_part, ext_part) = match line_str.split_once(';') {
            Some((s, e)) => (s, Some(e)),
            None => (line_str, None),
        };
        if ext_part.is_some_and(|ext| !is_header_value(ext)) {
            return Err(ChunkErr::BadRequest);
        }
        let size_hex = size_part.trim_end_matches([' ', '\t']);
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ChunkErr::BadRequest);
        }
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            return Err(ChunkErr::BadRequest);
        };
        cursor += rel_crlf + 2;

        if size == 0 {
            loop {
                let Some(line_end) = next_crlf(cursor)? else {
                    return Ok(None);
                };
                if line_end == 0 {
                    cursor += 2;
                    break;
                }
                let Ok(tline) = std::str::from_utf8(&buf[cursor..cursor + line_end]) else {
                    return Err(ChunkErr::BadRequest);
                };
                let Some((tname, tval)) = tline.split_once(':') else {
                    return Err(ChunkErr::BadRequest);
                };
                if !is_header_token(tname) || !is_header_value(tval.trim_matches([' ', '\t'])) {
                    return Err(ChunkErr::BadRequest);
                }
                cursor += line_end + 2;
            }
            break;
        }

        let Some(body_len) = decoded.len().checked_add(size) else {
            return Err(ChunkErr::TooLarge);
        };
        if max_body_bytes.is_some_and(|max_body| body_len > max_body)
            || headers_end
                .checked_add(body_len)
                .is_none_or(|n| n > max_line)
        {
            return Err(ChunkErr::TooLarge);
        }
        let Some(chunk_wire_end) = cursor
            .checked_add(size)
            .and_then(|n| n.checked_add(2))
            .filter(|&n| n <= max_line)
        else {
            return Err(ChunkErr::TooLarge);
        };
        if buf.len() < chunk_wire_end {
            return Ok(None);
        }
        if &buf[cursor + size..chunk_wire_end] != b"\r\n" {
            return Err(ChunkErr::BadRequest);
        }
        decoded.extend_from_slice(&buf[cursor..cursor + size]);
        cursor = chunk_wire_end;
    }

    Ok(Some((decoded, cursor)))
}

pub(super) fn parse_http_request_for_peer(
    buf: &[u8],
    max_line: usize,
    max_body_bytes: Option<usize>,
    socket_peer: IpAddr,
    trusted_proxies: Option<&[CidrNet]>,
    allow_cidrs: Option<&[CidrNet]>,
) -> ParseOutcome {
    let Some(hdr_pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() > max_line {
            ParseOutcome::TooLarge
        } else {
            ParseOutcome::NeedMore
        };
    };
    let headers_end = hdr_pos + 4;
    if headers_end > max_line {
        return ParseOutcome::TooLarge;
    }
    let Ok(head_str) = std::str::from_utf8(&buf[..hdr_pos]) else {
        return ParseOutcome::BadRequest;
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return ParseOutcome::BadRequest;
    };
    let mut parts = req_line.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ParseOutcome::BadRequest;
    };
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || !path.starts_with('/')
        || path.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return ParseOutcome::BadRequest;
    }

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return ParseOutcome::BadRequest;
        };
        let val = raw_val.trim_matches([' ', '\t']);
        if !is_header_token(raw_name) || !is_header_value(val) {
            return ParseOutcome::BadRequest;
        }
        let lower = raw_name.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            if chunked || content_length.is_some() || !val.eq_ignore_ascii_case("chunked") {
                return ParseOutcome::BadRequest;
            }
            chunked = true;
        } else if lower == "content-length" {
            if chunked || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return ParseOutcome::BadRequest;
            }
            let Ok(parsed_len) = val.parse::<usize>() else {
                return ParseOutcome::BadRequest;
            };
            if content_length.is_some_and(|prev| prev != parsed_len) {
                return ParseOutcome::BadRequest;
            }
            content_length = Some(parsed_len);
        }
        headers.push((lower, val.to_string()));
    }

    let effective_ip = resolve_client_ip(socket_peer, &headers, trusted_proxies);
    let ip_denied = allow_cidrs.is_some_and(|cidrs| !cidr_list_allows(cidrs, effective_ip));
    let (body, consumed, keep_alive) = if ip_denied {
        (Vec::new(), headers_end, false)
    } else if chunked {
        match decode_chunked_body(buf, headers_end, max_line, max_body_bytes) {
            Ok(Some((b, c))) => (b, c, connection_allows_keep_alive(version, &headers, false)),
            Ok(None) => return ParseOutcome::NeedMore,
            Err(ChunkErr::BadRequest) => return ParseOutcome::BadRequest,
            Err(ChunkErr::TooLarge) => return ParseOutcome::TooLarge,
        }
    } else {
        let want_body = content_length.unwrap_or(0);
        if max_body_bytes.is_some_and(|max_body| want_body > max_body) {
            return ParseOutcome::TooLarge;
        }
        let Some(total_needed) = headers_end
            .checked_add(want_body)
            .filter(|&n| n <= max_line)
        else {
            return ParseOutcome::TooLarge;
        };
        if buf.len() < total_needed {
            return ParseOutcome::NeedMore;
        }
        (
            buf[headers_end..total_needed].to_vec(),
            total_needed,
            connection_allows_keep_alive(version, &headers, false),
        )
    };
    ParseOutcome::Ready(ParsedRequest {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body,
        consumed,
        keep_alive,
        effective_ip,
        ip_denied,
    })
}

pub(super) fn route_prefix_matches(prefix: &str, path_only: &str) -> bool {
    if prefix == "/" {
        path_only.starts_with('/')
    } else {
        path_only == prefix
            || (path_only.starts_with(prefix)
                && path_only.as_bytes().get(prefix.len()) == Some(&b'/'))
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
