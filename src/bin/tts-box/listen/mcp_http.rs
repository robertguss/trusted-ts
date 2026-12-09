//! Streamable HTTP MCP (`2025-03-26`) endpoint, `Origin` guard, and bounded sessions (`contract/boxes.md` §7.2).

use std::collections::VecDeque;

use super::super::json::{Json, Kind, quoted};

pub(super) struct McpEndpoint {
    path: String,
    allowed_origins: Vec<String>,
    sessions: VecDeque<String>,
    max_sessions: usize,
}

pub(super) enum McpDispatch {
    Respond {
        status: u16,
        extra: Vec<(&'static str, String)>,
        body: Vec<u8>,
    },
    ToolCall {
        rpc_id: String,
        session_id: Option<String>,
        tool_name: String,
        arguments_raw: String,
    },
}

pub(crate) fn mcp_error_json(rpc_id: &str, code: i32, message: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{rpc_id},"error":{{"code":{code},"message":{}}}}}"#,
        quoted(message)
    )
}

pub(crate) fn mcp_init_json(rpc_id: &str, version: &str) -> String {
    let commit = env!("TTS_COMMIT");
    format!(
        r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{"protocolVersion":"{version}","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"tts-box","version":"{commit}"}}}}}}"#
    )
}

pub(crate) fn parse_mcp_envelope<'a>(
    json: &'a Json<'a>,
) -> Result<(Option<&'a str>, &'a str), (&'a str, i32, &'static str)> {
    if !matches!(json.kind, Kind::Object(_)) {
        return Err(("null", -32600, "Invalid Request"));
    }
    let rpc_id = match json.get("id") {
        None => None,
        Some(v) if matches!(v.kind, Kind::Number(_) | Kind::String(_) | Kind::Null) => Some(v.raw),
        Some(_) => return Err(("null", -32600, "Invalid Request")),
    };
    let valid_rpc = json.get("jsonrpc").and_then(Json::text) == Some("2.0");
    match json
        .get("method")
        .and_then(Json::text)
        .filter(|_| valid_rpc)
    {
        Some(method) => Ok((rpc_id, method)),
        None => Err((rpc_id.unwrap_or("null"), -32600, "Invalid Request")),
    }
}

pub(crate) fn parse_mcp_tool_call<'a>(json: &'a Json<'a>) -> Option<(&'a str, &'a str)> {
    let params = json
        .get("params")
        .filter(|p| matches!(p.kind, Kind::Object(_)))?;
    let name = params.get("name")?.text()?;
    let args_raw = params.get("arguments").map_or("{}", |a| a.raw);
    Some((name, args_raw))
}

pub(crate) fn mcp_tool_result_json(rpc_id: &str, text_payload: &str, is_error: bool) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{"content":[{{"type":"text","text":{}}}],"isError":{is_error}}}}}"#,
        quoted(text_payload)
    )
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn fill_urandom(dest: &mut [u8]) -> Result<(), String> {
    use std::fs::File;
    use std::io::Read;
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(dest))
        .map_err(|e| format!("/dev/urandom: {e}"))
}

pub(crate) fn fill_random_16() -> Result<[u8; 16], String> {
    let mut bytes = [0u8; 16];
    #[cfg(target_os = "linux")]
    {
        let mut filled = 0usize;
        while filled < bytes.len() {
            // SAFETY: `bytes[filled..]` is a valid mutable stack slice.
            let rc = unsafe {
                libc::getrandom(bytes[filled..].as_mut_ptr().cast(), bytes.len() - filled, 0)
            };
            if rc > 0 {
                filled += rc as usize;
            } else if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                fill_urandom(&mut bytes[filled..])?;
                break;
            }
        }
    }
    #[cfg(target_os = "macos")]
    // SAFETY: `bytes` is a valid 16-byte mutable stack buffer; `arc4random_buf` never fails.
    unsafe {
        libc::arc4random_buf(bytes.as_mut_ptr().cast(), bytes.len());
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fill_urandom(&mut bytes)?;
    Ok(bytes)
}

fn random_session_id() -> String {
    let bytes = fill_random_16().unwrap_or_else(|err| {
        eprintln!("tts-box: entropy source unavailable: {err}");
        std::process::exit(1);
    });
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn valid_port_suffix(rest: &str) -> bool {
    rest.is_empty()
        || rest
            .strip_prefix(':')
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u16>().ok())
            .is_some_and(|p| p > 0)
}

pub(super) fn is_loopback_origin(origin: &str) -> bool {
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    if let Some(tail) = rest
        .strip_prefix("127.0.0.1")
        .or_else(|| rest.strip_prefix("[::1]"))
    {
        return valid_port_suffix(tail);
    }
    rest.len() >= 9 && rest[..9].eq_ignore_ascii_case("localhost") && valid_port_suffix(&rest[9..])
}

impl McpDispatch {
    fn empty(status: u16) -> Self {
        McpDispatch::Respond {
            status,
            extra: Vec::new(),
            body: Vec::new(),
        }
    }
}

fn single_exact_hdr<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Result<Option<&'a str>, ()> {
    let mut found = None;
    for (k, v) in headers {
        if k == name {
            if found.is_some() {
                return Err(());
            }
            found = Some(v.as_str());
        }
    }
    Ok(found)
}

pub(super) fn has_json_content_type(headers: &[(String, String)]) -> bool {
    let Ok(Some(ct)) = single_exact_hdr(headers, "content-type") else {
        return false;
    };
    ct.split(';')
        .next()
        .unwrap_or(ct)
        .trim_matches([' ', '\t'])
        .eq_ignore_ascii_case("application/json")
}

fn json_ok(extra_session: Option<&str>, body: String) -> McpDispatch {
    let mut extra = vec![("Content-Type", "application/json".to_string())];
    if let Some(sid) = extra_session {
        extra.push(("Mcp-Session-Id", sid.to_string()));
    }
    McpDispatch::Respond {
        status: 200,
        extra,
        body: body.into_bytes(),
    }
}

impl McpEndpoint {
    pub(super) fn new(path: String, allowed_origins: Vec<String>, max_waiting: usize) -> Self {
        McpEndpoint {
            path,
            allowed_origins,
            sessions: VecDeque::new(),
            max_sessions: max_waiting.saturating_mul(4).max(16),
        }
    }

    fn create_session(&mut self) -> String {
        if self.sessions.len() >= self.max_sessions {
            self.sessions.pop_front();
        }
        let sid = random_session_id();
        self.sessions.push_back(sid.clone());
        sid
    }

    pub(super) fn handle_request(
        &mut self,
        method: &str,
        req_path: &str,
        headers: &[(String, String)],
        body: &[u8],
        tools_json: &str,
        json_depth: usize,
    ) -> McpDispatch {
        match single_exact_hdr(headers, "origin") {
            Ok(None) => {}
            Ok(Some(v)) if is_loopback_origin(v) || self.allowed_origins.iter().any(|a| a == v) => {
            }
            _ => return McpDispatch::empty(403),
        }
        if req_path.split('?').next().unwrap_or(req_path) != self.path {
            return McpDispatch::empty(404);
        }
        let session_hdr = single_exact_hdr(headers, "mcp-session-id");
        if method == "DELETE" {
            let ok = match session_hdr {
                Ok(Some(sid)) => self
                    .sessions
                    .iter()
                    .position(|s| s == sid)
                    .and_then(|p| self.sessions.remove(p))
                    .is_some(),
                _ => false,
            };
            return McpDispatch::empty(if ok { 204 } else { 404 });
        }
        if method != "POST" {
            return McpDispatch::Respond {
                status: 405,
                extra: vec![("Allow", "POST, DELETE".into())],
                body: Vec::new(),
            };
        }
        if !has_json_content_type(headers) {
            return McpDispatch::empty(415);
        }
        let Ok(body) = std::str::from_utf8(body) else {
            return McpDispatch::empty(400);
        };
        let Some(json) = Json::parse(body, json_depth) else {
            return json_ok(None, mcp_error_json("null", -32700, "Parse error"));
        };
        let (rpc_id, rpc_method) = match parse_mcp_envelope(&json) {
            Ok(pair) => pair,
            Err((id, code, msg)) => return json_ok(None, mcp_error_json(id, code, msg)),
        };
        if rpc_method == "initialize"
            && let Some(id_raw) = rpc_id
        {
            let sid = self.create_session();
            let wanted = json
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Json::text);
            let ver = if wanted == Some("2024-11-05") {
                "2024-11-05"
            } else {
                "2025-03-26"
            };
            return json_ok(Some(&sid), mcp_init_json(id_raw, ver));
        }
        let active_sid = match session_hdr {
            Ok(None) => None,
            Ok(Some(sid)) if !sid.is_empty() => {
                let Some(pos) = self.sessions.iter().position(|s| s == sid) else {
                    return McpDispatch::empty(404);
                };
                if let Some(promoted) = self.sessions.remove(pos) {
                    self.sessions.push_back(promoted);
                }
                Some(sid.into())
            }
            _ => return McpDispatch::empty(404),
        };
        let Some(id) = rpc_id else {
            return McpDispatch::empty(202);
        };
        let sid = active_sid.as_deref();
        match rpc_method {
            "ping" => json_ok(
                sid,
                format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{}}}}"#),
            ),
            "tools/list" => json_ok(
                sid,
                format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":{tools_json}}}}}"#),
            ),
            "tools/call" => match parse_mcp_tool_call(&json) {
                Some((n, a)) => McpDispatch::ToolCall {
                    rpc_id: id.into(),
                    session_id: active_sid,
                    tool_name: n.into(),
                    arguments_raw: a.into(),
                },
                None => json_ok(sid, mcp_error_json(id, -32602, "Invalid params")),
            },
            _ => json_ok(sid, mcp_error_json(id, -32601, "Method not found")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{fill_random_16, fill_urandom};

    #[test]
    fn fill_random_16_and_urandom_produce_distinct_non_zero_nonces() {
        let a = fill_random_16().unwrap();
        let b = fill_random_16().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 16]);
        let mut fallback = [0u8; 16];
        fill_urandom(&mut fallback).unwrap();
        assert_ne!(fallback, [0u8; 16]);
    }
}
