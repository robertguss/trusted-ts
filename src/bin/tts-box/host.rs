use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::env;
use std::io::{self, Write, stdin, stdout};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Child, Command, Stdio, exit, id};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use super::group;
use super::http::{
    self, HttpResult, HttpSpec, is_header_token, is_header_value, is_reserved_header, valid_path,
};
use super::install::node;
use super::json::{Json, Kind, clipped, fits, quoted};
use super::manifest::{self, Bound, Manifest};
use super::mcp;
use super::peer::{Lines, Writer, read, unblock};

const CALLER: usize = 0;
const ENGINE: usize = 1;
const HTTP_WAKE: usize = 3;
const OUTPUT: usize = 4;
const ERROR: usize = 5;
const EACH: usize = 3;
const REAP: i32 = 5;

#[derive(Clone, Copy)]
struct Chain {
    caller: u64,
    process: usize,
}

struct Sent {
    chain: Chain,
    crossing: Option<(&'static str, String)>,
}

struct Ask {
    chain: Chain,
    tag: String,
    deadline: Instant,
}

struct PendingHttp {
    chain: Chain,
    origin: usize,
    tag: String,
    deadline: Instant,
    parse_json: bool,
}

struct Held {
    child: Child,
    input: Option<Writer>,
    output: Option<Lines>,
    error: Option<OwnedFd>,
    open: BTreeMap<u64, Ask>,
    alive: bool,
}

enum Mode {
    Line,
    Mcp {
        tools_json: String,
        calls: HashMap<u64, String>,
        next_caller: u64,
    },
}

struct Host {
    manifest: Manifest,
    mode: Mode,
    engine: Child,
    input: Writer,
    output: Lines,
    boxes: Vec<Held>,
    http_rx: OwnedFd,
    http_tx: Arc<OwnedFd>,
    http_done: Arc<Mutex<VecDeque<(u64, HttpResult)>>>,
    http_open: BTreeMap<u64, PendingHttp>,
    http_counts: Vec<usize>,
    tls: Option<Arc<rustls::ClientConfig>>,
    chains: HashMap<u64, Sent>,
    next: u64,
}

fn say(line: &str) {
    let mut out = stdout().lock();
    if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
        exit(1);
    }
}

fn mcp_error(rpc_id: &str, code: i32, message: &str) {
    say(&format!(
        r#"{{"jsonrpc":"2.0","id":{rpc_id},"error":{{"code":{code},"message":{}}}}}"#,
        quoted(message)
    ));
}

fn watch(fd: Option<&OwnedFd>, events: i16) -> libc::pollfd {
    libc::pollfd {
        fd: fd.map_or(-1, AsRawFd::as_raw_fd),
        events,
        revents: 0,
    }
}

fn body(json: &Json) -> Option<String> {
    let text = |key: &str| json.get(key).map(|part| part.text().map(|_| part.raw));
    match (json.get("reply"), text("error"), text("text")) {
        (Some(reply), None, _) => Some(format!(r#""ok":{}"#, reply.raw)),
        (None, Some(Some(code)), None) => Some(format!(r#""error":"box_error","code":{code}"#)),
        (None, Some(Some(code)), Some(Some(text))) => Some(format!(
            r#""error":"box_error","code":{code},"text":{text}"#
        )),
        _ => None,
    }
}

fn parsed(line: &Option<Vec<u8>>, depth: usize) -> Option<Json<'_>> {
    let text = std::str::from_utf8(line.as_deref()?).ok()?;
    Json::parse(text, depth)
}

fn valid_tag(tag: &Json) -> bool {
    match &tag.kind {
        Kind::Number(_) => true,
        Kind::String(text) => text.encode_utf16().count() <= 64,
        _ => false,
    }
}

impl Host {
    fn emit_reply(&mut self, caller: u64, value_raw: &str) {
        match &mut self.mode {
            Mode::Line => say(&format!(r#"{{"id":{caller},"reply":{value_raw}}}"#)),
            Mode::Mcp { calls, .. } => {
                if let Some(rpc_id) = calls.remove(&caller) {
                    let text = quoted(value_raw);
                    say(&format!(
                        r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{"content":[{{"type":"text","text":{text}}}],"isError":false}}}}"#
                    ));
                }
            }
        }
    }

    fn emit_error_detail(&mut self, caller: u64, error_fields: &str) {
        match &mut self.mode {
            Mode::Line => say(&format!(r#"{{"id":{caller},{error_fields}}}"#)),
            Mode::Mcp { calls, .. } => {
                if let Some(rpc_id) = calls.remove(&caller) {
                    let payload = format!("{{{error_fields}}}");
                    let text = quoted(&payload);
                    say(&format!(
                        r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{"content":[{{"type":"text","text":{text}}}],"isError":true}}}}"#
                    ));
                }
            }
        }
    }

    fn fail(&mut self, caller: u64, code: &str) {
        self.emit_error_detail(caller, &format!(r#""error":"{code}""#));
    }

    fn finish(&mut self, status: i32) -> ! {
        let boxes = self.boxes.iter_mut().map(|held| &mut held.child);
        for child in boxes.chain([&mut self.engine]) {
            let _ = child.kill();
            let _ = child.wait();
        }
        exit(status);
    }

    fn gone(&mut self) -> ! {
        let asks = self.boxes.iter().flat_map(|held| held.open.values());
        let https = self.http_open.values().map(|pending| pending.chain.caller);
        let callers: Vec<u64> = self
            .chains
            .values()
            .map(|sent| sent.chain.caller)
            .chain(asks.map(|ask| ask.chain.caller))
            .chain(https)
            .collect();
        for caller in callers {
            self.fail(caller, "engine_gone");
        }
        self.finish(1);
    }

    fn send(
        &mut self,
        chain: Chain,
        envelope: &str,
        crossing: Option<(&'static str, String)>,
    ) -> Result<(), Chain> {
        let line = format!(
            r#"{{"id":{},"op":"send","to":{},"msg":{envelope}}}"#,
            self.next,
            quoted(&self.manifest.processes[chain.process].name)
        );
        if line.len() > self.manifest.line || !fits(&line, self.manifest.depth) {
            return Err(chain);
        }
        self.chains.insert(self.next, Sent { chain, crossing });
        self.next += 1;
        self.input.push(&line);
        Ok(())
    }

    fn deliver(&mut self, chain: Chain, envelope: &str) {
        if let Err(chain) = self.send(chain, envelope, None) {
            self.fail(chain.caller, "too_large");
        }
    }

    fn crossing_answer(
        &mut self,
        source: &'static str,
        chain: Chain,
        tag: &str,
        body: &str,
        checked: bool,
    ) {
        let envelope = |part: &str| format!(r#"{{"from":"{source}","tag":{tag},{part}}}"#);
        let crossing = checked.then(|| (source, tag.to_string()));
        if let Err(chain) = self.send(chain, &envelope(body), crossing) {
            self.deliver(chain, &envelope(r#""error":"too_large""#));
        }
    }

    fn answer(&mut self, chain: Chain, tag: &str, body: &str, from_box: bool) {
        self.crossing_answer("box", chain, tag, body, from_box);
    }

    fn http_answer(&mut self, chain: Chain, tag: &str, body: &str, from_http: bool) {
        self.crossing_answer("http", chain, tag, body, from_http);
    }

    fn kill(&mut self, index: usize) {
        let held = &mut self.boxes[index];
        held.alive = false;
        let _ = held.child.kill();
        held.input = None;
        held.output = None;
        held.error = None;
        for ask in std::mem::take(&mut held.open).into_values() {
            self.answer(ask.chain, &ask.tag, r#""error":"box_dead""#, false);
        }
    }

    fn expire(&mut self) {
        let now = Instant::now();
        for index in 0..self.boxes.len() {
            let open = &mut self.boxes[index].open;
            let late: Vec<u64> = open
                .iter()
                .filter(|(_, ask)| ask.deadline <= now)
                .map(|(id, _)| *id)
                .collect();
            for id in &late {
                let ask = self.boxes[index].open.remove(id).unwrap();
                self.answer(ask.chain, &ask.tag, r#""error":"timeout""#, false);
            }
            if !late.is_empty() {
                self.kill(index);
            }
        }
        let late_http: Vec<u64> = self
            .http_open
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in late_http {
            let pending = self.http_open.remove(&id).unwrap();
            self.http_counts[pending.origin] -= 1;
            self.http_answer(pending.chain, &pending.tag, r#""error":"timeout""#, false);
        }
    }

    fn ask(&mut self, chain: Chain, ask: &Json) {
        let part = |key: &str| ask.get(key);
        let (Some(name), Some(function), Some(arguments), Some(tag)) =
            (part("box"), part("fn"), part("args"), part("tag"))
        else {
            return self.fail(chain.caller, "bad_return");
        };
        let (Some(name), Some(_), Some(_), true, 4) = (
            name.text(),
            function.text(),
            arguments.items(),
            valid_tag(tag),
            ask.entries().len(),
        ) else {
            return self.fail(chain.caller, "bad_return");
        };
        let handed = &self.manifest.processes[chain.process].boxes;
        let found = handed
            .iter()
            .find(|index| self.manifest.boxes[**index].name == name);
        let Some(&index) = found else {
            return self.answer(chain, tag.raw, r#""error":"no_box""#, false);
        };
        let held = &mut self.boxes[index];
        if !held.alive {
            return self.answer(chain, tag.raw, r#""error":"box_dead""#, false);
        }
        if held.open.len() >= self.manifest.waiting {
            return self.answer(chain, tag.raw, r#""error":"box_busy""#, false);
        }
        let Some(input) = held.input.as_mut() else {
            return self.answer(chain, tag.raw, r#""error":"box_dead""#, false);
        };
        let call = format!(
            r#"{{"id":{},"fn":{},"args":{}}}"#,
            self.next, function.raw, arguments.raw
        );
        input.push(&call);
        let asked = Ask {
            chain,
            tag: tag.raw.to_string(),
            deadline: Instant::now() + self.manifest.deadline,
        };
        held.open.insert(self.next, asked);
        self.next += 1;
    }

    fn http_call(&mut self, chain: Chain, call: &Json) {
        if !matches!(call.kind, Kind::Object(_)) {
            return self.fail(chain.caller, "bad_return");
        }
        let allowed_keys = [
            "origin", "method", "path", "headers", "body", "json", "parse", "tag",
        ];
        if call
            .entries()
            .iter()
            .any(|(key, _)| !allowed_keys.contains(&key.as_str()))
        {
            return self.fail(chain.caller, "bad_return");
        }
        let (Some(origin_val), Some(method_val), Some(path_val), Some(tag)) = (
            call.get("origin"),
            call.get("method"),
            call.get("path"),
            call.get("tag"),
        ) else {
            return self.fail(chain.caller, "bad_return");
        };
        let (Some(origin_name), Some(method), Some(path), true) = (
            origin_val.text(),
            method_val.text(),
            path_val.text(),
            valid_tag(tag),
        ) else {
            return self.fail(chain.caller, "bad_return");
        };
        if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE") {
            return self.fail(chain.caller, "bad_return");
        }
        let parse_json = match call.get("parse") {
            None => false,
            Some(v) => match v.text() {
                Some("text") => false,
                Some("json") => true,
                _ => return self.fail(chain.caller, "bad_return"),
            },
        };
        let mut req_headers = Vec::new();
        if let Some(hdrs) = call.get("headers") {
            let Some(items) = hdrs.items() else {
                return self.fail(chain.caller, "bad_return");
            };
            for tuple in items {
                let Some([k, v]) = tuple.items() else {
                    return self.fail(chain.caller, "bad_return");
                };
                let (Some(k_str), Some(v_str)) = (k.text(), v.text()) else {
                    return self.fail(chain.caller, "bad_return");
                };
                req_headers.push((k_str.to_string(), v_str.to_string()));
            }
        }
        let (payload, default_json_ct) = match (call.get("body"), call.get("json")) {
            (Some(_), Some(_)) => return self.fail(chain.caller, "bad_return"),
            (Some(b), None) => {
                let Some(text) = b.text() else {
                    return self.fail(chain.caller, "bad_return");
                };
                if matches!(method, "GET" | "HEAD") {
                    return self.fail(chain.caller, "bad_return");
                }
                (Some(text.as_bytes().to_vec()), false)
            }
            (None, Some(j)) => {
                if matches!(method, "GET" | "HEAD") {
                    return self.fail(chain.caller, "bad_return");
                }
                (Some(j.raw.as_bytes().to_vec()), true)
            }
            (None, None) => (None, false),
        };

        let granted = &self.manifest.processes[chain.process].http;
        let found = granted
            .iter()
            .find(|&&idx| self.manifest.http[idx].name == origin_name);
        let Some(&origin_idx) = found else {
            return self.http_answer(chain, tag.raw, r#""error":"no_origin""#, false);
        };
        if !valid_path(path) {
            return self.http_answer(chain, tag.raw, r#""error":"bad_path""#, false);
        }
        let origin = &self.manifest.http[origin_idx];
        let bad_hdr = req_headers.iter().any(|(k, v)| {
            !is_header_token(k)
                || !is_header_value(v)
                || is_reserved_header(k)
                || origin
                    .secret_headers
                    .iter()
                    .any(|(sec_k, _)| sec_k.eq_ignore_ascii_case(k))
        });
        if bad_hdr {
            return self.http_answer(chain, tag.raw, r#""error":"forbidden_header""#, false);
        }
        if self.http_counts[origin_idx] >= self.manifest.waiting {
            return self.http_answer(chain, tag.raw, r#""error":"http_busy""#, false);
        }

        let call_id = self.next;
        self.next += 1;
        let deadline = Instant::now() + self.manifest.deadline;
        self.http_counts[origin_idx] += 1;
        self.http_open.insert(
            call_id,
            PendingHttp {
                chain,
                origin: origin_idx,
                tag: tag.raw.to_string(),
                deadline,
                parse_json,
            },
        );

        let spec = HttpSpec {
            https: origin.https,
            host: origin.host.clone(),
            port: origin.port,
            host_header: origin.host_header.clone(),
            allow_private: origin.allow_private,
            method: method.to_string(),
            path: path.to_string(),
            headers: req_headers,
            secret_headers: origin.secret_headers.clone(),
            body: payload,
            default_json_ct,
            deadline,
            max_body: self.manifest.line,
        };
        let tls = self.tls.clone();
        let done = Arc::clone(&self.http_done);
        let wake = Arc::clone(&self.http_tx);
        let spawned = thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let result = http::execute(spec, tls.as_ref());
                done.lock().unwrap().push_back((call_id, result));
                let _ = unsafe { libc::write(wake.as_raw_fd(), b"!".as_ptr().cast(), 1) };
            });
        if spawned.is_err() {
            self.http_open.remove(&call_id);
            self.http_counts[origin_idx] -= 1;
            self.http_answer(chain, tag.raw, r#""error":"network_error""#, false);
        }
    }

    fn http_answered(&mut self, call_id: u64, result: HttpResult) {
        let Some(pending) = self.http_open.remove(&call_id) else {
            return;
        };
        self.http_counts[pending.origin] -= 1;
        match result {
            HttpResult::Err(code) => {
                let err = format!(r#""error":"{code}""#);
                self.http_answer(pending.chain, &pending.tag, &err, false);
            }
            HttpResult::Ok {
                status,
                headers,
                body,
            } => {
                let hdrs: Vec<String> = headers
                    .iter()
                    .map(|(k, v)| format!("[{},{}]", quoted(k), quoted(v)))
                    .collect();
                let body_json = if pending.parse_json {
                    match Json::parse(&body, self.manifest.depth) {
                        Some(parsed_body) => parsed_body.raw.to_string(),
                        None => {
                            let err = if Json::parse(&body, 1024).is_some() {
                                r#""error":"too_large""#
                            } else {
                                r#""error":"bad_json""#
                            };
                            return self.http_answer(pending.chain, &pending.tag, err, false);
                        }
                    }
                } else {
                    quoted(&body)
                };
                let ok_part = format!(
                    r#""ok":{{"status":{status},"headers":[{}],"body":{body_json}}}"#,
                    hdrs.join(",")
                );
                self.http_answer(pending.chain, &pending.tag, &ok_part, true);
            }
        }
    }

    fn replied(&mut self, line: Option<Vec<u8>>) {
        let json = parsed(&line, self.manifest.depth);
        let id = json.as_ref().and_then(|json| json.get("id")?.whole());
        let (Some(json), Some(sent)) = (json, id.and_then(|id| self.chains.remove(&id))) else {
            self.gone();
        };
        let chain = sent.chain;
        if let Some(error) = json.get("error") {
            if error.text() == Some("bad_message")
                && let Some((source, tag)) = sent.crossing
            {
                return self.crossing_answer(source, chain, &tag, r#""error":"bad_answer""#, false);
            }
            let reason = json.get("reason");
            let reason = reason.map_or(String::new(), |reason| {
                format!(r#","reason":{}"#, reason.raw)
            });
            let at = json
                .get("at")
                .map_or(String::new(), |at| format!(r#","at":{}"#, at.raw));
            let detail = format!(r#""error":{}{reason}{at}"#, error.raw);
            return self.emit_error_detail(chain.caller, &detail);
        }
        match json.get("reply").map_or(&[][..], Json::entries) {
            [(key, value)] if key == "reply" => self.emit_reply(chain.caller, value.raw),
            [(key, value)] if key == "ask" => self.ask(chain, value),
            [(key, value)] if key == "http" => self.http_call(chain, value),
            _ => self.fail(chain.caller, "bad_return"),
        }
    }

    fn answered(&mut self, index: usize, line: Option<Vec<u8>>) {
        let depth = self.manifest.depth;
        let shallow = line.as_deref().and_then(|line| clipped(line, depth));
        let deep = shallow.is_some();
        let line = shallow.or(line);
        let json = parsed(&line, depth);
        let large = || r#""error":"too_large""#.to_string();
        let body = json.as_ref().and_then(body);
        let body = body.map(|body| if deep { large() } else { body });
        let asked = json.as_ref().and_then(|json| json.get("id")?.whole());
        let open = &mut self.boxes[index].open;
        match (body, asked.and_then(|id| open.remove(&id))) {
            (Some(body), Some(ask)) => self.answer(ask.chain, &ask.tag, &body, !deep),
            (_, ask) => {
                open.extend(asked.zip(ask));
                self.kill(index);
            }
        }
    }

    fn asked(&mut self, line: Option<Vec<u8>>) {
        if matches!(self.mode, Mode::Mcp { .. }) {
            return self.mcp_asked(line);
        }
        if line.is_none() {
            return say(r#"{"id":null,"error":"too_large"}"#);
        }
        let json = parsed(&line, self.manifest.depth);
        let id = json.as_ref().and_then(|json| json.get("id")?.whole());
        let (Some(json), Some(caller)) = (json, id) else {
            return say(r#"{"id":null,"error":"bad_request"}"#);
        };
        let Some(op) = json.get("op").and_then(Json::text) else {
            return self.fail(caller, "bad_request");
        };
        if op != "send" {
            return self.fail(caller, "unknown_op");
        }
        let (Some(to), Some(message)) = (json.get("to").and_then(Json::text), json.get("msg"))
        else {
            return self.fail(caller, "bad_request");
        };
        let processes = &self.manifest.processes;
        let Some(process) = processes.iter().position(|process| process.name == to) else {
            return self.fail(caller, "unknown_name");
        };
        let envelope = format!(r#"{{"from":"caller","msg":{}}}"#, message.raw);
        self.deliver(Chain { caller, process }, &envelope);
    }

    fn mcp_asked(&mut self, line: Option<Vec<u8>>) {
        let Some(json) = parsed(&line, self.manifest.depth) else {
            return mcp_error("null", -32700, "Parse error");
        };
        if !matches!(json.kind, Kind::Object(_)) {
            return mcp_error("null", -32600, "Invalid Request");
        }
        let rpc_id = match json.get("id") {
            None => None,
            Some(v) if matches!(v.kind, Kind::Number(_) | Kind::String(_) | Kind::Null) => {
                Some(v.raw)
            }
            Some(_) => return mcp_error("null", -32600, "Invalid Request"),
        };
        let valid_rpc = json.get("jsonrpc").and_then(Json::text) == Some("2.0");
        let method = json.get("method").and_then(Json::text);
        let (true, Some(method)) = (valid_rpc, method) else {
            return mcp_error(rpc_id.unwrap_or("null"), -32600, "Invalid Request");
        };
        let Some(rpc_id) = rpc_id else {
            // JSON-RPC 2.0 notification (e.g. `notifications/initialized`) produces no reply.
            return;
        };
        match method {
            "initialize" => {
                let wanted = json
                    .get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Json::text);
                let version = match wanted {
                    Some("2024-11-05") => "2024-11-05",
                    Some("2025-03-26") => "2025-03-26",
                    _ => "2024-11-05",
                };
                let commit = env!("TTS_COMMIT");
                say(&format!(
                    r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{"protocolVersion":"{version}","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"tts-box","version":"{commit}"}}}}}}"#
                ));
            }
            "ping" => say(&format!(
                r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{}}}}"#
            )),
            "tools/list" => {
                let Mode::Mcp { tools_json, .. } = &self.mode else {
                    return;
                };
                say(&format!(
                    r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{"tools":{tools_json}}}}}"#
                ));
            }
            "tools/call" => {
                let Some(params) = json
                    .get("params")
                    .filter(|p| matches!(p.kind, Kind::Object(_)))
                else {
                    return mcp_error(rpc_id, -32602, "Invalid params");
                };
                let Some(name) = params.get("name").and_then(Json::text) else {
                    return mcp_error(rpc_id, -32602, "Invalid params");
                };
                let Some(process) = self
                    .manifest
                    .processes
                    .iter()
                    .position(|proc| proc.name == name)
                else {
                    return mcp_error(rpc_id, -32602, "Unknown tool");
                };
                let args_raw = params.get("arguments").map_or("{}", |args| args.raw);
                let caller = match &mut self.mode {
                    Mode::Mcp {
                        calls, next_caller, ..
                    } => {
                        let id_num = *next_caller;
                        *next_caller += 1;
                        calls.insert(id_num, rpc_id.to_string());
                        id_num
                    }
                    Mode::Line => unreachable!(),
                };
                let envelope = format!(r#"{{"from":"caller","msg":{args_raw}}}"#);
                self.deliver(Chain { caller, process }, &envelope);
            }
            _ => mcp_error(rpc_id, -32601, "Method not found"),
        }
    }

    fn serve(&mut self, mut caller: Lines) -> ! {
        let mut scratch = vec![0; 4096];
        loop {
            if !self.input.flush() {
                self.gone();
            }
            for index in 0..self.boxes.len() {
                if self.boxes[index]
                    .input
                    .as_mut()
                    .is_some_and(|input| !input.flush())
                {
                    self.kill(index);
                }
            }
            let room = self.input.pending() < 4 * self.manifest.line;
            let mut fds = vec![
                watch(room.then_some(&caller.fd), libc::POLLIN),
                watch(Some(&self.output.fd), libc::POLLIN),
                watch(
                    (self.input.pending() > 0).then_some(&self.input.fd),
                    libc::POLLOUT,
                ),
                watch(Some(&self.http_rx), libc::POLLIN),
            ];
            for held in &self.boxes {
                fds.push(watch(
                    held.output.as_ref().map(|output| &output.fd),
                    libc::POLLIN,
                ));
                fds.push(watch(held.error.as_ref(), libc::POLLIN));
                let input = held
                    .input
                    .as_ref()
                    .filter(|input| input.pending() > 0)
                    .map(|input| &input.fd);
                fds.push(watch(input, libc::POLLOUT));
            }
            let box_deadlines = self
                .boxes
                .iter()
                .flat_map(|held| held.open.values().map(|ask| ask.deadline));
            let http_deadlines = self.http_open.values().map(|pending| pending.deadline);
            let wait = box_deadlines
                .chain(http_deadlines)
                .min()
                .map_or(-1, |first| {
                    let left = first.saturating_duration_since(Instant::now());
                    i32::try_from(left.as_millis() + 1).unwrap_or(i32::MAX)
                });
            let ended = self.boxes.iter_mut().filter(|held| !held.alive);
            let dying = ended.fold(false, |dying, held| {
                dying | matches!(held.child.try_wait(), Ok(None))
            });
            let wait = if dying && !(0..REAP).contains(&wait) {
                REAP
            } else {
                wait
            };
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
            let ready = |index: usize| fds[index].revents != 0;
            if ready(HTTP_WAKE) {
                while matches!(read(&self.http_rx, &mut scratch), Some(n) if n > 0) {}
                let completed: Vec<(u64, HttpResult)> =
                    self.http_done.lock().unwrap().drain(..).collect();
                for (call_id, result) in completed {
                    self.http_answered(call_id, result);
                }
            }
            for index in 0..self.boxes.len() {
                let held = &mut self.boxes[index];
                if held.alive && ready(ERROR + EACH * index) {
                    let error = held.error.take();
                    held.error = error.filter(|error| read(error, &mut scratch).is_some());
                }
                if ready(OUTPUT + EACH * index)
                    && let Some(output) = held.output.as_mut()
                {
                    let (lines, open) = output.pull();
                    for line in lines {
                        if self.boxes[index].alive {
                            self.answered(index, line);
                        }
                    }
                    if !open && self.boxes[index].alive {
                        self.kill(index);
                    }
                }
            }
            self.expire();
            if ready(ENGINE) {
                let (lines, open) = self.output.pull();
                for line in lines {
                    self.replied(line);
                }
                if !open {
                    self.gone();
                }
            }
            if ready(CALLER) {
                let (lines, open) = caller.pull();
                for line in lines {
                    self.asked(line);
                }
                if !open {
                    self.finish(0);
                }
            }
        }
    }
}

fn engine(manifest: &Manifest) -> Result<(Child, Writer, Lines), String> {
    let failed = |error: io::Error| error.to_string();
    let mut programs: Vec<&Path> = Vec::new();
    for process in &manifest.processes {
        if !programs.contains(&process.program.as_path()) {
            programs.push(&process.program);
        }
    }
    let mut engine = Command::new(&manifest.tts);
    engine.arg("run").args(&manifest.flags).args(programs);
    for origin in &manifest.http {
        for secret_var in &origin.secret_envs {
            engine.env_remove(secret_var);
        }
    }
    engine.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut engine = engine.spawn().map_err(failed)?;
    let mut input = Writer::new(engine.stdin.take().unwrap().into());
    let mut output = Lines::new(engine.stdout.take().unwrap().into(), manifest.line);
    for process in &manifest.processes {
        let file = process.program.file_name().unwrap().to_string_lossy();
        let kind = quoted(file.strip_suffix(".ts").unwrap_or(&file));
        let name = quoted(&process.name);
        input.push(&format!(
            r#"{{"id":0,"op":"spawn","kind":{kind},"name":{name}}}"#
        ));
        let mut open = input.flush();
        let mut spawned = false;
        while !spawned {
            if !open {
                let _ = engine.wait();
                return Err("the engine did not start".to_string());
            }
            let (lines, more) = output.pull();
            open = more;
            for line in lines {
                let json = parsed(&line, manifest.depth);
                let ok = json.as_ref().and_then(|json| json.get("ok"));
                if !matches!(ok.map(|ok| &ok.kind), Some(Kind::Bool(true))) {
                    let _ = engine.kill();
                    let line = String::from_utf8_lossy(line.as_deref().unwrap_or_default());
                    return Err(format!("the engine did not start a process: {line}"));
                }
                spawned = true;
            }
        }
    }
    unblock(&input.fd);
    unblock(&output.fd);
    Ok((engine, input, output))
}

fn launcher(own: &Path, manifest: &Manifest, index: usize) -> Command {
    let mut command = match manifest.bound {
        Bound::Group {
            memory,
            tasks,
            cpu_weight,
        } => {
            let mut cmd = group::scope(memory, tasks, cpu_weight, own);
            cmd.arg("run")
                .arg(id().to_string())
                .arg(&manifest.boxes[index].folder)
                .arg(format!("--memory={memory}"))
                .arg(format!("--tasks={tasks}"))
                .arg(format!("--cpu-weight={cpu_weight}"));
            cmd
        }
        Bound::Space(space) => {
            let mut cmd = Command::new(own);
            cmd.arg("run")
                .arg(id().to_string())
                .arg(&manifest.boxes[index].folder)
                .arg(format!("--address-space={space}"));
            cmd
        }
    };
    command.arg(format!("--descriptors={}", manifest.descriptors));
    command
}

fn trial(own: &Path, node: &Path, manifest: &Manifest) -> Result<(), String> {
    let mut command = launcher(own, manifest, 0);
    command.arg("--").arg(node).args(["-e", "0"]);
    let tried = command.stdin(Stdio::null()).output();
    let tried = tried.map_err(|error| format!("systemd-run: {error}"))?;
    if tried.status.success() {
        return Ok(());
    }
    let said = group::said(tried.status, &[&tried.stderr]);
    Err(format!("no box starts in a memory group: {said}"))
}

fn boxed(own: &Path, node: &Path, manifest: &Manifest, index: usize) -> io::Result<Held> {
    let held = &manifest.boxes[index];
    let mut command = launcher(own, manifest, index);
    command.args(&held.flags).arg("--").arg(node);
    command.arg(held.folder.join("entry.mjs"));
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let input: OwnedFd = child.stdin.take().unwrap().into();
    let output: OwnedFd = child.stdout.take().unwrap().into();
    let error: OwnedFd = child.stderr.take().unwrap().into();
    for fd in [&input, &output, &error] {
        unblock(fd);
    }
    Ok(Held {
        child,
        input: Some(Writer::new(input)),
        output: Some(Lines::new(output, manifest.line)),
        error: Some(error),
        open: BTreeMap::new(),
        alive: true,
    })
}

fn wake_pipe() -> Result<(OwnedFd, Arc<OwnedFd>), String> {
    let mut ends = [0; 2];
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let (rx, tx) = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    unblock(&rx);
    unblock(&tx);
    Ok((rx, Arc::new(tx)))
}

fn start_with_mode(file: &Path, mcp_mode: bool) -> Result<Infallible, String> {
    let failed = |error: io::Error| error.to_string();
    let manifest = manifest::read(file)?;
    let tls = if manifest.http.iter().any(|origin| origin.https) {
        Some(http::tls_config()?)
    } else {
        None
    };
    let node = node()?;
    let own = env::current_exe().map_err(failed)?;
    if matches!(manifest.bound, Bound::Group { .. }) && !manifest.boxes.is_empty() {
        trial(&own, &node, &manifest)?;
    }
    let mode = if mcp_mode {
        Mode::Mcp {
            tools_json: mcp::build_tools_json(&manifest)?,
            calls: HashMap::new(),
            next_caller: 1,
        }
    } else {
        Mode::Line
    };
    let (engine, input, output) = engine(&manifest)?;
    let mut boxes = Vec::new();
    for index in 0..manifest.boxes.len() {
        boxes.push(boxed(&own, &node, &manifest, index).map_err(failed)?);
    }
    let (http_rx, http_tx) = wake_pipe()?;
    let http_counts = vec![0; manifest.http.len()];
    let caller = stdin().as_fd().try_clone_to_owned().map_err(failed)?;
    let caller = Lines::new(caller, manifest.line);
    let mut host = Host {
        manifest,
        mode,
        engine,
        input,
        output,
        boxes,
        http_rx,
        http_tx,
        http_done: Arc::new(Mutex::new(VecDeque::new())),
        http_open: BTreeMap::new(),
        http_counts,
        tls,
        chains: HashMap::new(),
        next: 1,
    };
    host.serve(caller)
}

pub fn run(file: &Path) -> Result<Infallible, String> {
    start_with_mode(file, false)
}

pub fn run_mcp(file: &Path) -> Result<Infallible, String> {
    start_with_mode(file, true)
}
