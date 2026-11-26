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

pub(crate) fn mcp_tool_result_json(rpc_id: &str, text_payload: &str, is_error: bool) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{"content":[{{"type":"text","text":{}}}],"isError":{is_error}}}}}"#,
        quoted(text_payload)
    )
}

#[cfg_attr(
    any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ),
    allow(dead_code)
)]
fn fill_urandom(dest: &mut [u8]) -> Result<(), String> {
    use std::fs::File;
    use std::io::Read;
    let mut f = File::open("/dev/urandom").map_err(|e| format!("/dev/urandom: {e}"))?;
    f.read_exact(dest).map_err(|e| format!("/dev/urandom: {e}"))
}

pub(crate) fn fill_random_16() -> Result<[u8; 16], String> {
    #[cfg(target_os = "linux")]
    {
        let mut bytes = [0u8; 16];
        let mut filled = 0usize;
        while filled < bytes.len() {
            // SAFETY: `bytes[filled..]` is a valid mutable stack slice of `bytes.len() - filled` bytes.
            let rc = unsafe {
                libc::getrandom(bytes[filled..].as_mut_ptr().cast(), bytes.len() - filled, 0)
            };
            if rc > 0 {
                filled += rc as usize;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                fill_urandom(&mut bytes[filled..])?;
                break;
            }
        }
        Ok(bytes)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let mut bytes = [0u8; 16];
        // SAFETY: `bytes` is a valid 16-byte mutable stack buffer; `arc4random_buf` fills
        // `bytes.len()` cryptographically random bytes in place and never fails.
        unsafe {
            libc::arc4random_buf(bytes.as_mut_ptr().cast(), bytes.len());
        }
        Ok(bytes)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        let mut bytes = [0u8; 16];
        fill_urandom(&mut bytes)?;
        Ok(bytes)
    }
}

fn random_session_id() -> String {
    let bytes = fill_random_16().unwrap_or_else(|err| {
        eprintln!("tts-box: entropy source unavailable: {err}");
        std::process::exit(1);
    });
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn valid_port_suffix(rest: &str) -> bool {
    if rest.is_empty() {
        return true;
    }
    let Some(port_str) = rest.strip_prefix(':') else {
        return false;
    };
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

pub(super) fn is_loopback_origin(origin: &str) -> bool {
    let Some(after_scheme) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    if let Some(rest) = after_scheme.strip_prefix("127.0.0.1") {
        return valid_port_suffix(rest);
    }
    if let Some(rest) = after_scheme.strip_prefix("[::1]") {
        return valid_port_suffix(rest);
    }
    if after_scheme.len() >= 9 && after_scheme[..9].eq_ignore_ascii_case("localhost") {
        return valid_port_suffix(&after_scheme[9..]);
    }
    false
}

enum SessionHdr<'a> {
    Missing,
    One(&'a str),
    Duplicate,
}

fn extract_session_hdr(headers: &[(String, String)]) -> SessionHdr<'_> {
    let mut found: Option<&str> = None;
    for (k, v) in headers {
        if k == "mcp-session-id" {
            if found.is_some() {
                return SessionHdr::Duplicate;
            }
            found = Some(v.as_str());
        }
    }
    match found {
        Some(s) => SessionHdr::One(s),
        None => SessionHdr::Missing,
    }
}

fn has_json_content_type(headers: &[(String, String)]) -> bool {
    let mut found: Option<&str> = None;
    for (k, v) in headers {
        if k == "content-type" {
            if found.is_some() {
                return false;
            }
            found = Some(v.as_str());
        }
    }
    let Some(ct) = found else {
        return false;
    };
    let media = ct.split(';').next().unwrap_or(ct).trim_matches([' ', '\t']);
    media.eq_ignore_ascii_case("application/json")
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

    fn check_origin(&self, headers: &[(String, String)]) -> bool {
        let mut seen = false;
        for (k, v) in headers {
            if k == "origin" {
                if seen {
                    return false;
                }
                seen = true;
                if !is_loopback_origin(v) && !self.allowed_origins.iter().any(|a| a == v) {
                    return false;
                }
            }
        }
        true
    }

    fn create_session(&mut self) -> String {
        if self.sessions.len() >= self.max_sessions {
            self.sessions.pop_front();
        }
        let sid = random_session_id();
        self.sessions.push_back(sid.clone());
        sid
    }

    fn has_session(&self, sid: &str) -> bool {
        !sid.is_empty() && self.sessions.iter().any(|s| s == sid)
    }

    fn remove_session(&mut self, sid: &str) -> bool {
        let Some(pos) = self.sessions.iter().position(|s| s == sid) else {
            return false;
        };
        self.sessions.remove(pos);
        true
    }

    pub(super) fn handle_request(
        &mut self,
        method: &str,
        req_path: &str,
        headers: &[(String, String)],
        body: &str,
        tools_json: &str,
        json_depth: usize,
    ) -> McpDispatch {
        if !self.check_origin(headers) {
            return McpDispatch::Respond {
                status: 403,
                extra: Vec::new(),
                body: Vec::new(),
            };
        }
        let route_path = req_path.split('?').next().unwrap_or(req_path);
        if route_path != self.path {
            return McpDispatch::Respond {
                status: 404,
                extra: Vec::new(),
                body: Vec::new(),
            };
        }

        let session_hdr = extract_session_hdr(headers);
        if method == "DELETE" {
            let deleted = match session_hdr {
                SessionHdr::One(sid) => self.remove_session(sid),
                SessionHdr::Missing | SessionHdr::Duplicate => false,
            };
            return McpDispatch::Respond {
                status: if deleted { 204 } else { 404 },
                extra: Vec::new(),
                body: Vec::new(),
            };
        }
        if method != "POST" {
            return McpDispatch::Respond {
                status: 405,
                extra: vec![("Allow", "POST, DELETE".to_string())],
                body: Vec::new(),
            };
        }
        if !has_json_content_type(headers) {
            return McpDispatch::Respond {
                status: 415,
                extra: Vec::new(),
                body: Vec::new(),
            };
        }

        let Some(json) = Json::parse(body, json_depth) else {
            return json_ok(None, mcp_error_json("null", -32700, "Parse error"));
        };
        if !matches!(json.kind, Kind::Object(_)) {
            return json_ok(None, mcp_error_json("null", -32600, "Invalid Request"));
        }
        let rpc_id = match json.get("id") {
            None => None,
            Some(v) if matches!(v.kind, Kind::Number(_) | Kind::String(_) | Kind::Null) => {
                Some(v.raw)
            }
            Some(_) => return json_ok(None, mcp_error_json("null", -32600, "Invalid Request")),
        };
        let valid_rpc = json.get("jsonrpc").and_then(Json::text) == Some("2.0");
        let Some(rpc_method) = json
            .get("method")
            .and_then(Json::text)
            .filter(|_| valid_rpc)
        else {
            return json_ok(
                None,
                mcp_error_json(rpc_id.unwrap_or("null"), -32600, "Invalid Request"),
            );
        };

        if rpc_method == "initialize"
            && let Some(id_raw) = rpc_id
        {
            let sid = self.create_session();
            let wanted = json
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Json::text);
            let version = match wanted {
                Some("2024-11-05") => "2024-11-05",
                _ => "2025-03-26",
            };
            let commit = env!("TTS_COMMIT");
            let payload = format!(
                r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"protocolVersion":"{version}","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"tts-box","version":"{commit}"}}}}}}"#
            );
            return json_ok(Some(&sid), payload);
        }

        let active_sid = match session_hdr {
            SessionHdr::Missing => None,
            SessionHdr::One(sid) if self.has_session(sid) => Some(sid.to_string()),
            SessionHdr::One(_) | SessionHdr::Duplicate => {
                return McpDispatch::Respond {
                    status: 404,
                    extra: Vec::new(),
                    body: Vec::new(),
                };
            }
        };

        let Some(id_raw) = rpc_id else {
            return McpDispatch::Respond {
                status: 202,
                extra: Vec::new(),
                body: Vec::new(),
            };
        };

        match rpc_method {
            "ping" => json_ok(
                active_sid.as_deref(),
                format!(r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{}}}}"#),
            ),
            "tools/list" => json_ok(
                active_sid.as_deref(),
                format!(r#"{{"jsonrpc":"2.0","id":{id_raw},"result":{{"tools":{tools_json}}}}}"#),
            ),
            "tools/call" => {
                let Some(params) = json
                    .get("params")
                    .filter(|p| matches!(p.kind, Kind::Object(_)))
                else {
                    return json_ok(
                        active_sid.as_deref(),
                        mcp_error_json(id_raw, -32602, "Invalid params"),
                    );
                };
                let Some(name) = params.get("name").and_then(Json::text) else {
                    return json_ok(
                        active_sid.as_deref(),
                        mcp_error_json(id_raw, -32602, "Invalid params"),
                    );
                };
                let arguments_raw = params.get("arguments").map_or("{}", |a| a.raw).to_string();
                McpDispatch::ToolCall {
                    rpc_id: id_raw.to_string(),
                    session_id: active_sid,
                    tool_name: name.to_string(),
                    arguments_raw,
                }
            }
            _ => json_ok(
                active_sid.as_deref(),
                mcp_error_json(id_raw, -32601, "Method not found"),
            ),
        }
    }
}

impl super::ListenHub {
    pub(crate) fn respond_mcp_json(
        &mut self,
        conn_id: u64,
        session_id: Option<&str>,
        json_body: &str,
    ) {
        let Some(w) = self.take_waiting(conn_id) else {
            return;
        };
        let ka = w.keep_alive && !self.draining;
        let mut hdrs = vec![("Content-Type", "application/json")];
        if let Some(sid) = session_id {
            hdrs.push(("Mcp-Session-Id", sid));
        }
        let bytes = super::http_resp::build_http_response(
            200,
            &w.request_id,
            &hdrs,
            json_body.as_bytes(),
            ka,
            false,
            w.hsts.as_deref(),
        );
        self.start_response(
            conn_id,
            200,
            bytes,
            ka,
            w.leftover,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "MCP listener dispatch threads connection, request ID, parsed request, and keep-alive state without extra heap wrapper"
    )]
    pub(super) fn dispatch_mcp_request(
        &mut self,
        conn_id: u64,
        idx: usize,
        req: &super::http_wire::ParsedRequest,
        req_id: &str,
        allow_ka: bool,
        leftover: Vec<u8>,
        now: std::time::Instant,
    ) -> Option<super::InboundEvent> {
        let hsts = self.listeners[idx].hsts.clone();
        let super::ListenerKind::Mcp(endpoint) = &mut self.listeners[idx].kind else {
            return None;
        };
        let outcome = endpoint.handle_request(
            &req.method,
            &req.path,
            &req.headers,
            &req.body,
            &self.tools_json,
            self.json_depth,
        );
        match outcome {
            McpDispatch::Respond {
                status,
                extra,
                body,
            } => {
                let ka = allow_ka && !super::http_resp::status_forces_close(status);
                let refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
                let wire = super::http_resp::build_http_response(
                    status,
                    req_id,
                    &refs,
                    &body,
                    ka,
                    req.method == "HEAD",
                    hsts.as_deref(),
                );
                self.start_response(
                    conn_id,
                    status,
                    wire,
                    ka,
                    leftover,
                    now + std::time::Duration::from_secs(2),
                );
                None
            }
            McpDispatch::ToolCall {
                rpc_id,
                session_id,
                tool_name,
                arguments_raw,
            } => {
                let conn = self.conns.get_mut(&conn_id).unwrap();
                let traceparent = conn.traceparent.clone();
                conn.phase = super::ConnPhase::WaitingActor {
                    is_head: false,
                    keep_alive: allow_ka,
                    leftover,
                };
                Some(super::InboundEvent::McpCall(super::InboundMcpCall {
                    conn_id,
                    request_id: req_id.to_string(),
                    rpc_id,
                    session_id,
                    tool_name,
                    arguments_raw,
                    traceparent,
                }))
            }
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
