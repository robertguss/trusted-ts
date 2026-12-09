//! Raw stdio `Content-Length` JSON-RPC 2.0 framing and URI helpers for `tts lsp`.

use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use tts_engine::sim::manifest_spec::JsonVal;

const MAX_CONTENT_LENGTH: usize = 64 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_LINES: usize = 64;

fn read_bounded_line<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated LSP header",
            ));
        }
        let nl = available.iter().position(|&b| b == b'\n');
        let take = nl.map_or(available.len(), |idx| idx + 1);
        if buf.len() + take > MAX_HEADER_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "LSP header line exceeds limit",
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if nl.is_some() {
            return String::from_utf8(buf).map(Some).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "LSP header is not valid UTF-8")
            });
        }
    }
}

pub(crate) fn read_message<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    let mut content_length: Option<usize> = None;
    let mut header_count = 0usize;
    loop {
        let Some(line) = read_bounded_line(reader)? else {
            if header_count == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated LSP header",
            ));
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADER_LINES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many LSP headers",
            ));
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("Content-Length")
        {
            let parsed = val.trim().parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length header")
            })?;
            if parsed > MAX_CONTENT_LENGTH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Content-Length exceeds limit",
                ));
            }
            if content_length.replace(parsed).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate Content-Length header",
                ));
            }
        }
    }
    let len = content_length
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Content-Length"))?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    String::from_utf8(body).map(Some).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "LSP message body is not valid UTF-8",
        )
    })
}

pub(crate) fn write_message<W: Write>(writer: &mut W, payload: &str) -> io::Result<()> {
    write!(writer, "Content-Length: {}\r\n\r\n", payload.len())?;
    writer.write_all(payload.as_bytes())?;
    writer.flush()
}

pub(crate) fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(crate) fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    push_json_str(&mut out, s);
    out
}

pub(crate) fn format_rpc_id(id: &JsonVal) -> Option<String> {
    match id {
        JsonVal::Num(n) if n.is_finite() && n.fract() == 0.0 => Some(format!("{}", *n as i64)),
        JsonVal::Str(s) => Some(json_quote(s)),
        JsonVal::Null => Some("null".to_string()),
        _ => None,
    }
}

pub(crate) fn rpc_result(id_json: &str, result_json: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id_json},"result":{result_json}}}"#)
}

pub(crate) fn rpc_error(id_json: &str, code: i32, message: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_json},"error":{{"code":{code},"message":{}}}}}"#,
        json_quote(message)
    )
}

pub(crate) fn rpc_notification(method: &str, params_json: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","method":{},"params":{params_json}}}"#,
        json_quote(method)
    )
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

pub(crate) fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path_part = rest.strip_prefix("localhost").unwrap_or(rest);
    if !path_part.starts_with('/') {
        return None;
    }
    Some(PathBuf::from(percent_decode(path_part)))
}

pub(crate) fn paths_refer_same(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a.file_name().is_some() && a.file_name() == b.file_name(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tts_engine::sim::manifest_spec::parse_json;

    use super::*;

    #[test]
    fn framing_and_error_cases() {
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert_eq!(read_message(&mut empty).unwrap(), None);

        let mut trunc = Cursor::new(b"Content-Length: 5".to_vec());
        assert!(read_message(&mut trunc).is_err());

        let mut bad_len = Cursor::new(b"Content-Length: abc\r\n\r\n".to_vec());
        assert!(read_message(&mut bad_len).is_err());

        let mut huge = Cursor::new(b"Content-Length: 999999999\r\n\r\n".to_vec());
        assert!(read_message(&mut huge).is_err());

        let mut missing = Cursor::new(b"X-Other: 1\r\n\r\n".to_vec());
        assert!(read_message(&mut missing).is_err());

        let mut bad_utf8 = Cursor::new(b"Content-Length: 2\r\n\r\n\xff\xfe".to_vec());
        assert!(read_message(&mut bad_utf8).is_err());

        let mut dup_len = Cursor::new(b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}".to_vec());
        assert!(read_message(&mut dup_len).is_err());

        let mut long_hdr = Cursor::new(vec![b'a'; MAX_HEADER_LINE_BYTES + 1]);
        assert!(read_message(&mut long_hdr).is_err());

        let mut many_hdrs = Cursor::new("X: 1\r\n".repeat(MAX_HEADER_LINES + 2).into_bytes());
        assert!(read_message(&mut many_hdrs).is_err());

        let mut bad_hdr_utf8 = Cursor::new(b"X: \xff\r\n\r\n".to_vec());
        assert!(read_message(&mut bad_hdr_utf8).is_err());

        let mut eof_after_hdr = Cursor::new(b"X: 1\r\n".to_vec());
        assert!(read_message(&mut eof_after_hdr).is_err());

        let mut out = Vec::new();
        write_message(&mut out, r#"{"ok":true}"#).unwrap();
        let mut cur = Cursor::new(out);
        assert_eq!(
            read_message(&mut cur).unwrap().as_deref(),
            Some(r#"{"ok":true}"#)
        );
    }

    #[test]
    fn json_escapes_ids_uris_and_paths() {
        let quoted = json_quote("\"\\\x08\x0c\n\r\t\x01a");
        assert_eq!(quoted, r#""\"\\\b\f\n\r\t\u0001a""#);

        assert_eq!(
            format_rpc_id(&parse_json("7").unwrap()),
            Some("7".to_string())
        );
        assert_eq!(
            format_rpc_id(&parse_json(r#""req-1""#).unwrap()),
            Some(r#""req-1""#.to_string())
        );
        assert_eq!(
            format_rpc_id(&parse_json("null").unwrap()),
            Some("null".to_string())
        );
        assert_eq!(format_rpc_id(&parse_json("true").unwrap()), None);
        assert!(rpc_error("1", -32601, "nope").contains("-32601"));

        assert_eq!(
            uri_to_path("file:///tmp/my%20dir/a%2Fb.ts"),
            Some(PathBuf::from("/tmp/my dir/a/b.ts"))
        );
        assert_eq!(
            uri_to_path("file://localhost/tmp/x.ts"),
            Some(PathBuf::from("/tmp/x.ts"))
        );
        assert_eq!(uri_to_path("http://example.com/a.ts"), None);
        assert_eq!(uri_to_path("file://relative.ts"), None);

        assert!(paths_refer_same(Path::new("/a/x.ts"), Path::new("/b/x.ts")));
        assert!(!paths_refer_same(
            Path::new("/a/x.ts"),
            Path::new("/b/y.ts")
        ));
    }
}
