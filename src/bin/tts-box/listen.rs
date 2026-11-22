//! Non-blocking host-served HTTP/1.1 inbound listeners (`contract/boxes.md` §5, §6.1, §6.7, §6.10).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::http::{is_header_token, is_header_value};
use super::json::{Json, Kind, quoted};
use super::manifest::Manifest;
use super::peer::{read, unblock};

static STOP_SIGNAL: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop_signal(_sig: libc::c_int) {
    STOP_SIGNAL.store(true, Ordering::SeqCst);
}

pub fn install_signal_handlers() {
    STOP_SIGNAL.store(false, Ordering::SeqCst);
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_stop_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }
}

pub fn stop_requested() -> bool {
    STOP_SIGNAL.load(Ordering::SeqCst)
}

pub struct InboundRequest {
    pub conn_id: u64,
    pub to_process: usize,
    pub envelope: String,
}

enum ConnPhase {
    Reading { buf: Vec<u8> },
    WaitingActor { is_head: bool },
    Writing { buf: Vec<u8>, pos: usize },
    Draining,
}

struct Conn {
    listener_idx: usize,
    fd: OwnedFd,
    deadline: Instant,
    counted: bool,
    phase: ConnPhase,
}

struct BoundListener {
    name: String,
    to_process: usize,
    listener: TcpListener,
    open: usize,
}

pub struct ListenHub {
    listeners: Vec<BoundListener>,
    conns: BTreeMap<u64, Conn>,
    next_conn: u64,
    max_waiting: usize,
    max_line: usize,
    deadline: Duration,
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    }
}

pub fn plain_response(status: u16) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        reason_phrase(status)
    )
    .into_bytes()
}

fn is_forbidden_response_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
}

pub fn encode_actor_reply(value_raw: &str, depth: usize, is_head: bool) -> Vec<u8> {
    let Some(json) = Json::parse(value_raw, depth) else {
        return plain_response(502);
    };
    if !matches!(json.kind, Kind::Object(_)) {
        return plain_response(502);
    }
    let allowed = ["status", "headers", "body", "json"];
    if json
        .entries()
        .iter()
        .any(|(k, _)| !allowed.contains(&k.as_str()))
    {
        return plain_response(502);
    }
    let Some(status) = json
        .get("status")
        .and_then(Json::whole)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&s| (100..=599).contains(&s))
    else {
        return plain_response(502);
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(hdrs) = json.get("headers") {
        let Some(items) = hdrs.items() else {
            return plain_response(502);
        };
        for tuple in items {
            let Some([k, v]) = tuple.items() else {
                return plain_response(502);
            };
            let (Some(k_str), Some(v_str)) = (k.text(), v.text()) else {
                return plain_response(502);
            };
            if !is_header_token(k_str)
                || !is_header_value(v_str)
                || is_forbidden_response_header(k_str)
            {
                return plain_response(502);
            }
            headers.push((k_str.to_string(), v_str.to_string()));
        }
    }

    let (body_bytes, add_json_ct): (&[u8], bool) = match (json.get("body"), json.get("json")) {
        (Some(_), Some(_)) => return plain_response(502),
        (Some(b), None) => {
            let Some(text) = b.text() else {
                return plain_response(502);
            };
            (text.as_bytes(), false)
        }
        (None, Some(j)) => (j.raw.as_bytes(), true),
        (None, None) => (&[], false),
    };

    if add_json_ct
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("content-type".to_string(), "application/json".to_string()));
    }

    let omit_body = is_head || (100..200).contains(&status) || status == 204 || status == 304;
    let content_len = if (100..200).contains(&status) || status == 204 {
        0
    } else {
        body_bytes.len()
    };

    let mut out = Vec::with_capacity(128 + body_bytes.len());
    out.extend_from_slice(format!("HTTP/1.1 {status} {}\r\n", reason_phrase(status)).as_bytes());
    for (k, v) in &headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(
        format!("Content-Length: {content_len}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    if !omit_body {
        out.extend_from_slice(body_bytes);
    }
    out
}

enum ParseOutcome {
    NeedMore,
    BadRequest,
    TooLarge,
    Ready {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: String,
    },
}

fn parse_http_request(buf: &[u8], max_line: usize) -> ParseOutcome {
    if buf.len() > max_line {
        return ParseOutcome::TooLarge;
    }
    let Some(hdr_pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return ParseOutcome::NeedMore;
    };
    let headers_end = hdr_pos + 4;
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
    ) {
        return ParseOutcome::BadRequest;
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return ParseOutcome::BadRequest;
    }
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return ParseOutcome::BadRequest;
    }

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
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
            return ParseOutcome::BadRequest;
        }
        if lower == "content-length" {
            let Ok(parsed_len) = val.parse::<usize>() else {
                return ParseOutcome::BadRequest;
            };
            if let Some(prev) = content_length
                && prev != parsed_len
            {
                return ParseOutcome::BadRequest;
            }
            content_length = Some(parsed_len);
        }
        headers.push((lower, val.to_string()));
    }

    let want_body = content_length.unwrap_or(0);
    let Some(total_needed) = headers_end.checked_add(want_body) else {
        return ParseOutcome::TooLarge;
    };
    if total_needed > max_line {
        return ParseOutcome::TooLarge;
    }
    if buf.len() < total_needed {
        return ParseOutcome::NeedMore;
    }
    let Ok(body) = std::str::from_utf8(&buf[headers_end..total_needed]) else {
        return ParseOutcome::BadRequest;
    };
    ParseOutcome::Ready {
        method: method.to_string(),
        path: path.to_string(),
        headers,
        body: body.to_string(),
    }
}

fn try_write_bytes(fd: &OwnedFd, buf: &[u8]) -> Result<usize, ()> {
    let n = unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
    if n >= 0 {
        return Ok(n as usize);
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
        Ok(0)
    } else {
        Err(())
    }
}

impl ListenHub {
    pub fn bind(manifest: &Manifest) -> Result<Self, String> {
        let mut listeners = Vec::with_capacity(manifest.listen.len());
        let mut bound_json = Vec::with_capacity(manifest.listen.len());
        for spec in &manifest.listen {
            let listener = TcpListener::bind(spec.bind)
                .map_err(|e| format!("listen {}: {}: {e}", spec.name, spec.bind))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("listen {}: {e}", spec.name))?;
            let local = listener
                .local_addr()
                .map_err(|e| format!("listen {}: {e}", spec.name))?;
            bound_json.push(format!(
                "{}:{}",
                quoted(&spec.name),
                quoted(&local.to_string())
            ));
            listeners.push(BoundListener {
                name: spec.name.clone(),
                to_process: spec.to,
                listener,
                open: 0,
            });
        }
        if let Some(path) = env::var_os("TTS_BOX_LISTEN_FILE").filter(|v| !v.is_empty()) {
            let text = format!("{{{}}}\n", bound_json.join(","));
            fs::write(&path, text)
                .map_err(|e| format!("{}: {e}", std::path::Path::new(&path).display()))?;
        }
        Ok(ListenHub {
            listeners,
            conns: BTreeMap::new(),
            next_conn: 1,
            max_waiting: manifest.waiting,
            max_line: manifest.line,
            deadline: manifest.deadline,
        })
    }

    pub fn push_pollfds(&self, fds: &mut Vec<libc::pollfd>) {
        for bound in &self.listeners {
            fds.push(libc::pollfd {
                fd: bound.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        for conn in self.conns.values() {
            let events = match conn.phase {
                ConnPhase::Reading { .. } | ConnPhase::Draining => libc::POLLIN,
                ConnPhase::Writing { .. } => libc::POLLOUT,
                ConnPhase::WaitingActor { .. } => 0,
            };
            fds.push(libc::pollfd {
                fd: if events == 0 { -1 } else { conn.fd.as_raw_fd() },
                events,
                revents: 0,
            });
        }
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.conns.values().map(|c| c.deadline).min()
    }

    pub fn drive(&mut self, pollfds: &[libc::pollfd], now: Instant) -> Vec<InboundRequest> {
        let mut requests = Vec::new();
        let num_listeners = self.listeners.len();
        let conn_ids: Vec<u64> = self.conns.keys().copied().collect();

        // 1. Advance existing connections matching `pollfds[num_listeners..]`.
        for (offset, conn_id) in conn_ids.into_iter().enumerate() {
            let revents = pollfds
                .get(num_listeners + offset)
                .map_or(0, |pfd| pfd.revents);
            if revents != 0
                && let Some(req) = self.advance_conn(conn_id, now)
            {
                requests.push(req);
            }
        }

        // 2. Accept new connections on ready listeners.
        for idx in 0..num_listeners {
            if pollfds.get(idx).is_none_or(|pfd| pfd.revents == 0) {
                continue;
            }
            loop {
                let Ok((stream, _)) = self.listeners[idx].listener.accept() else {
                    break;
                };
                let fd: OwnedFd = stream.into();
                unblock(&fd);
                let conn_id = self.next_conn;
                self.next_conn += 1;
                if self.listeners[idx].open >= self.max_waiting {
                    let resp = plain_response(503);
                    let written = try_write_bytes(&fd, &resp).unwrap_or(resp.len());
                    if written < resp.len() {
                        self.conns.insert(
                            conn_id,
                            Conn {
                                listener_idx: idx,
                                fd,
                                deadline: now + Duration::from_secs(1),
                                counted: false,
                                phase: ConnPhase::Writing {
                                    buf: resp,
                                    pos: written,
                                },
                            },
                        );
                    } else {
                        unsafe {
                            libc::shutdown(fd.as_raw_fd(), libc::SHUT_WR);
                        }
                        self.conns.insert(
                            conn_id,
                            Conn {
                                listener_idx: idx,
                                fd,
                                deadline: now + Duration::from_millis(100),
                                counted: false,
                                phase: ConnPhase::Draining,
                            },
                        );
                    }
                    continue;
                }
                self.listeners[idx].open += 1;
                self.conns.insert(
                    conn_id,
                    Conn {
                        listener_idx: idx,
                        fd,
                        deadline: now + self.deadline,
                        counted: true,
                        phase: ConnPhase::Reading { buf: Vec::new() },
                    },
                );
                if let Some(req) = self.advance_conn(conn_id, now) {
                    requests.push(req);
                }
            }
        }

        // 3. Expire connections past deadline.
        let expired: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&id, conn)| (conn.deadline <= now).then_some(id))
            .collect();
        for conn_id in expired {
            let Some(conn) = self.conns.get(&conn_id) else {
                continue;
            };
            match conn.phase {
                ConnPhase::Reading { .. } | ConnPhase::WaitingActor { .. } => {
                    self.start_response(conn_id, plain_response(504), now + Duration::from_secs(1));
                }
                ConnPhase::Writing { .. } | ConnPhase::Draining => {
                    self.close_conn(conn_id);
                }
            }
        }

        requests
    }

    pub fn respond_actor(&mut self, conn_id: u64, value_raw: &str, depth: usize) {
        let Some(is_head) = self.conns.get(&conn_id).and_then(|c| match c.phase {
            ConnPhase::WaitingActor { is_head } => Some(is_head),
            _ => None,
        }) else {
            return;
        };
        let bytes = encode_actor_reply(value_raw, depth, is_head);
        self.start_response(conn_id, bytes, Instant::now() + Duration::from_secs(2));
    }

    pub fn respond_status(&mut self, conn_id: u64, status: u16) {
        let is_waiting = self
            .conns
            .get(&conn_id)
            .is_some_and(|c| matches!(c.phase, ConnPhase::WaitingActor { .. }));
        if is_waiting {
            self.start_response(
                conn_id,
                plain_response(status),
                Instant::now() + Duration::from_secs(2),
            );
        }
    }

    fn start_response(&mut self, conn_id: u64, bytes: Vec<u8>, write_deadline: Instant) {
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        match try_write_bytes(&conn.fd, &bytes) {
            Ok(written) if written < bytes.len() => {
                conn.deadline = write_deadline;
                conn.phase = ConnPhase::Writing {
                    buf: bytes,
                    pos: written,
                };
            }
            Ok(_) => {
                self.begin_drain(conn_id);
            }
            Err(()) => {
                self.close_conn(conn_id);
            }
        }
    }

    fn begin_drain(&mut self, conn_id: u64) {
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        if conn.counted {
            conn.counted = false;
            if self.listeners[conn.listener_idx].open > 0 {
                self.listeners[conn.listener_idx].open -= 1;
            }
        }
        unsafe {
            libc::shutdown(conn.fd.as_raw_fd(), libc::SHUT_WR);
        }
        let mut scratch = [0u8; 4096];
        loop {
            match read(&conn.fd, &mut scratch) {
                Some(0) => break,
                Some(_) => continue,
                None => {
                    self.close_conn(conn_id);
                    return;
                }
            }
        }
        conn.deadline = Instant::now() + Duration::from_millis(100);
        conn.phase = ConnPhase::Draining;
    }

    fn advance_conn(&mut self, conn_id: u64, now: Instant) -> Option<InboundRequest> {
        enum Action {
            None,
            Close,
            Drain,
            Respond(u16),
            Deliver {
                listener_idx: usize,
                is_head: bool,
                method: String,
                path: String,
                headers: Vec<(String, String)>,
                body: String,
            },
        }
        let max_line = self.max_line;
        let action = {
            let conn = self.conns.get_mut(&conn_id)?;
            let listener_idx = conn.listener_idx;
            match &mut conn.phase {
                ConnPhase::Reading { buf } => {
                    let mut scratch = [0u8; 4096];
                    let mut saw_eof = false;
                    loop {
                        match read(&conn.fd, &mut scratch) {
                            Some(0) => break,
                            Some(n) => {
                                buf.extend_from_slice(&scratch[..n]);
                                if buf.len() > max_line {
                                    break;
                                }
                            }
                            None => {
                                saw_eof = true;
                                break;
                            }
                        }
                    }
                    match parse_http_request(buf, max_line) {
                        ParseOutcome::NeedMore => {
                            if saw_eof {
                                Action::Close
                            } else {
                                Action::None
                            }
                        }
                        ParseOutcome::BadRequest => Action::Respond(400),
                        ParseOutcome::TooLarge => Action::Respond(413),
                        ParseOutcome::Ready {
                            method,
                            path,
                            headers,
                            body,
                        } => {
                            let is_head = method == "HEAD";
                            Action::Deliver {
                                listener_idx,
                                is_head,
                                method,
                                path,
                                headers,
                                body,
                            }
                        }
                    }
                }
                ConnPhase::Writing { buf, pos } => match try_write_bytes(&conn.fd, &buf[*pos..]) {
                    Ok(n) => {
                        *pos += n;
                        if *pos >= buf.len() {
                            Action::Drain
                        } else {
                            Action::None
                        }
                    }
                    Err(()) => Action::Close,
                },
                ConnPhase::Draining => {
                    let mut scratch = [0u8; 4096];
                    loop {
                        match read(&conn.fd, &mut scratch) {
                            Some(0) => return None,
                            Some(_) => continue,
                            None => break Action::Close,
                        }
                    }
                }
                ConnPhase::WaitingActor { .. } => Action::None,
            }
        };

        match action {
            Action::None => None,
            Action::Close => {
                self.close_conn(conn_id);
                None
            }
            Action::Drain => {
                self.begin_drain(conn_id);
                None
            }
            Action::Respond(status) => {
                self.start_response(
                    conn_id,
                    plain_response(status),
                    now + Duration::from_secs(1),
                );
                None
            }
            Action::Deliver {
                listener_idx,
                is_head,
                method,
                path,
                headers,
                body,
            } => {
                if let Some(conn) = self.conns.get_mut(&conn_id) {
                    conn.phase = ConnPhase::WaitingActor { is_head };
                }
                let hdrs_json: Vec<String> = headers
                    .iter()
                    .map(|(k, v)| format!("[{},{}]", quoted(k), quoted(v)))
                    .collect();
                let listener_name = &self.listeners[listener_idx].name;
                let to_process = self.listeners[listener_idx].to_process;
                let envelope = format!(
                    r#"{{"from":"listen","listener":{},"method":{},"path":{},"headers":[{}],"body":{}}}"#,
                    quoted(listener_name),
                    quoted(&method),
                    quoted(&path),
                    hdrs_json.join(","),
                    quoted(&body)
                );
                Some(InboundRequest {
                    conn_id,
                    to_process,
                    envelope,
                })
            }
        }
    }

    fn close_conn(&mut self, conn_id: u64) {
        if let Some(conn) = self.conns.remove(&conn_id)
            && conn.counted
            && self.listeners[conn.listener_idx].open > 0
        {
            self.listeners[conn.listener_idx].open -= 1;
        }
    }
}
