use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write, stdin, stdout};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio, exit, id};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::group;
use super::http::{
    self, HttpResult, HttpSpec, is_header_token, is_header_value, is_reserved_header, valid_path,
};
use super::install::node;
use super::json::{Json, Kind, clipped, fits, quoted};
use super::listen::{self, InboundRequest, ListenHub};
use super::manifest::{self, Bound, Manifest};
use super::mcp;
use super::peer::{Lines, Writer, read, unblock};
use super::replay::sync_call;
use super::router::{
    ActorId, ActorKind, ActorState, Frame, FrameId, MAX_PEER_DEPTH, Origin, Router, TargetSpec,
};
use super::supervise::{self, Supervisor};
use super::timer::{MAX_TIMER_MS, TimerWheel};
use super::wal::{PendingWorkflow, WalStore};

const CALLER: usize = 0;
const ENGINE: usize = 1;
const HTTP_WAKE: usize = 3;
const OUTPUT: usize = 4;
const ERROR: usize = 5;
const EACH: usize = 3;
const REAP: i32 = 5;

enum EngineOp {
    Send {
        frame: FrameId,
        envelope: String,
        crossing: Option<(&'static str, String)>,
    },
    SpawnPool {
        actor: ActorId,
    },
    Snapshot {
        process: String,
        kind: String,
        cap: Option<u64>,
        seq: u64,
    },
    StopActor,
}

struct Ask {
    frame: FrameId,
    tag: String,
    conform_tag: Option<String>,
    deadline: Instant,
}

struct PendingHttp {
    frame: FrameId,
    origin: usize,
    tag: String,
    deadline: Instant,
    parse_json: bool,
}

struct Held {
    child: Option<Child>,
    input: Option<Writer>,
    output: Option<Lines>,
    error: Option<OwnedFd>,
    stderr: supervise::StderrRing,
    open: BTreeMap<u64, Ask>,
    alive: bool,
    supervisor: Supervisor,
}

#[derive(Clone, Copy)]
enum StartMode {
    Line,
    Serve,
    Mcp,
}

enum Mode {
    Line,
    Serve,
    Mcp {
        tools_json: String,
        calls: HashMap<u64, String>,
        next_caller: u64,
    },
}

struct ConformLog {
    file: fs::File,
    next_ask: u64,
}

impl ConformLog {
    fn from_env() -> Option<Self> {
        let path = env::var_os("TTS_CONFORM_SUPERVISION_LOG")?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .ok()?;
        Some(ConformLog { file, next_ask: 1 })
    }

    fn fresh_tag(&mut self) -> String {
        let tag = format!("tag-{}", self.next_ask);
        self.next_ask += 1;
        tag
    }

    fn write(&mut self, line: &str) {
        let _ = writeln!(self.file, "{line}");
        let _ = self.file.flush();
    }
}

struct DurabilityConformLog {
    file: fs::File,
    epoch: usize,
}

impl DurabilityConformLog {
    fn from_env() -> Option<Self> {
        let path = env::var_os("TTS_CONFORM_DURABILITY_LOG")?;
        let epoch = fs::read_to_string(&path)
            .map(|text| {
                text.lines()
                    .filter(|l| l.contains(r#""key":"sigkill""#))
                    .count()
            })
            .unwrap_or(0);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()?;
        Some(DurabilityConformLog { file, epoch })
    }

    fn write(&mut self, line: &str) {
        let _ = writeln!(self.file, "{line}");
        let _ = self.file.flush();
    }
}

struct Host {
    manifest: Manifest,
    own: PathBuf,
    node: PathBuf,
    mode: Mode,
    router: Router,
    listen: ListenHub,
    timers: TimerWheel,
    wal: Option<WalStore>,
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
    chains: HashMap<u64, EngineOp>,
    conform: Option<ConformLog>,
    durability_conform: Option<DurabilityConformLog>,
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
        events: if fd.is_some() { events } else { 0 },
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
            Mode::Serve => {}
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
            Mode::Serve => {}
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

    fn fail_frame_detail(&mut self, frame_id: FrameId, caller_detail: &str, peer_code: &str) {
        let Some(frame) = self.router.take_frame(frame_id) else {
            return;
        };
        self.propagate_frame_failure(frame, caller_detail, peer_code);
    }

    fn propagate_frame_failure(&mut self, frame: Frame, caller_detail: &str, peer_code: &str) {
        match frame.origin {
            Origin::Caller(caller) => self.emit_error_detail(caller, caller_detail),
            Origin::Listen { conn_id } => {
                let status = if peer_code == "too_large" { 413 } else { 502 };
                self.listen.respond_status(conn_id, status);
            }
            Origin::Recovered => {}
            Origin::Peer { parent, tag } => {
                let err = format!(r#""error":"{peer_code}""#);
                self.crossing_answer("peer", parent, &tag, &err, false);
            }
        }
    }

    fn fail_frame(&mut self, frame_id: FrameId, code: &str) {
        let detail = format!(r#""error":"{code}""#);
        let peer_code = if code == "too_large" {
            "too_large"
        } else {
            "peer_ended"
        };
        self.fail_frame_detail(frame_id, &detail, peer_code);
    }

    fn complete_frame(&mut self, frame_id: FrameId, value_raw: &str) {
        let Some(frame) = self.router.take_frame(frame_id) else {
            return;
        };
        match frame.origin {
            Origin::Caller(caller) => self.emit_reply(caller, value_raw),
            Origin::Listen { conn_id } => {
                self.listen
                    .respond_actor(conn_id, value_raw, self.manifest.depth);
            }
            Origin::Recovered => {}
            Origin::Peer { parent, tag } => {
                let ok_body = format!(r#""ok":{value_raw}"#);
                self.crossing_answer("peer", parent, &tag, &ok_body, true);
            }
        }
    }

    fn stop_actor(&mut self, actor_id: ActorId) {
        self.timers.cancel_actor(actor_id);
        let actor_name = self.router.actors[actor_id].name.clone();
        let line = format!(
            r#"{{"id":{},"op":"stop","name":{}}}"#,
            self.next,
            quoted(&actor_name)
        );
        self.chains.insert(self.next, EngineOp::StopActor);
        self.next += 1;
        self.input.push(&line);

        match self.router.actors[actor_id].kind {
            ActorKind::Static(_) => {
                self.router.actors[actor_id].state = ActorState::Stopped;
            }
            ActorKind::Pool(_) => {
                self.router.reclaim_pool_actor(actor_id);
            }
        }
        let stranded = self.router.take_frames_of_actor(actor_id);
        for frame in stranded {
            self.propagate_frame_failure(
                frame,
                r#""error":"ended","reason":"stopped""#,
                "peer_ended",
            );
        }
    }

    fn finish(&mut self, status: i32) -> ! {
        let boxes = self.boxes.iter_mut().filter_map(|held| held.child.as_mut());
        for child in boxes.chain([&mut self.engine]) {
            let _ = child.kill();
            let _ = child.wait();
        }
        exit(status);
    }

    fn gone(&mut self) -> ! {
        for caller in self.router.caller_ids() {
            self.fail(caller, "engine_gone");
        }
        for conn_id in self.router.listen_conn_ids() {
            self.listen.respond_status(conn_id, 502);
        }
        self.finish(1);
    }

    fn send(
        &mut self,
        frame: FrameId,
        envelope: &str,
        crossing: Option<(&'static str, String)>,
    ) -> Result<(), FrameId> {
        let Some(info) = self.router.frame(frame) else {
            return Ok(());
        };
        let to_name = &self.router.actors[info.actor].name;
        let line = format!(
            r#"{{"id":{},"op":"send","to":{},"msg":{envelope}}}"#,
            self.next,
            quoted(to_name)
        );
        if line.len() > self.manifest.line || !fits(&line, self.manifest.depth) {
            return Err(frame);
        }
        self.chains.insert(
            self.next,
            EngineOp::Send {
                frame,
                envelope: envelope.to_string(),
                crossing,
            },
        );
        self.next += 1;
        self.input.push(&line);
        Ok(())
    }

    fn deliver(&mut self, frame: FrameId, envelope: &str) {
        if let Err(frame) = self.send(frame, envelope, None) {
            self.fail_frame(frame, "too_large");
        }
    }

    fn crossing_answer(
        &mut self,
        source: &'static str,
        frame: FrameId,
        tag: &str,
        body: &str,
        checked: bool,
    ) {
        if self.router.frame(frame).is_none() {
            return;
        }
        let envelope = |part: &str| format!(r#"{{"from":"{source}","tag":{tag},{part}}}"#);
        let crossing = checked.then(|| (source, tag.to_string()));
        if let Err(frame) = self.send(frame, &envelope(body), crossing) {
            self.deliver(frame, &envelope(r#""error":"too_large""#));
        }
    }

    fn answer(&mut self, frame: FrameId, tag: &str, body: &str, from_box: bool) {
        self.crossing_answer("box", frame, tag, body, from_box);
    }

    fn http_answer(&mut self, frame: FrameId, tag: &str, body: &str, from_http: bool) {
        self.crossing_answer("http", frame, tag, body, from_http);
    }

    fn peer_answer(&mut self, frame: FrameId, tag: &str, body: &str) {
        self.crossing_answer("peer", frame, tag, body, false);
    }

    fn kill(&mut self, index: usize) {
        if !self.boxes[index].alive {
            return;
        }
        let held = &mut self.boxes[index];
        held.alive = false;
        if let Some(child) = held.child.as_mut() {
            let _ = child.kill();
        }
        if let Some(error) = held.error.take() {
            let mut scratch = [0u8; 4096];
            while let Some(n) = read(&error, &mut scratch) {
                if n == 0 {
                    break;
                }
                held.stderr.push(&scratch[..n]);
            }
        }
        let buffered = held.stderr.take_bytes();
        if !buffered.is_empty()
            && env::var_os("TTS_BOX_LOG_STDERR").is_some_and(|val| !val.is_empty())
        {
            let text = String::from_utf8_lossy(&buffered);
            eprintln!(
                "box {}: {}",
                self.manifest.boxes[index].name,
                text.trim_end_matches('\n')
            );
        }
        held.input = None;
        held.output = None;
        let open = std::mem::take(&mut held.open);
        held.supervisor.on_death(Instant::now());
        if let Some(log) = self.conform.as_mut() {
            log.write(r#"{"instance":"Host","key":"crashed","from":"Box","payload":{}}"#);
        }
        for ask in open.into_values() {
            self.answer(ask.frame, &ask.tag, r#""error":"box_dead""#, false);
        }
    }

    fn restart_boxes(&mut self) {
        let now = Instant::now();
        for index in 0..self.boxes.len() {
            if self.boxes[index].alive || !self.boxes[index].supervisor.take_ready(now) {
                continue;
            }
            if let Some(mut old) = self.boxes[index].child.take() {
                let _ = old.wait();
            }
            let spec = &self.manifest.boxes[index];
            if !supervise::stamp_matches(&spec.folder, &spec.lockfile) {
                if let Some(log) = self.conform.as_mut() {
                    log.write(r#"{"instance":"Host","key":"corruptStamp"}"#);
                    log.write(r#"{"instance":"Host","key":"restart"}"#);
                }
                self.boxes[index].supervisor.trip_permanent();
                continue;
            }
            match spawn_box(&self.own, &self.node, &self.manifest, index) {
                Ok((child, input, output, error)) => {
                    let held = &mut self.boxes[index];
                    held.child = Some(child);
                    held.input = Some(input);
                    held.output = Some(output);
                    held.error = Some(error);
                    held.alive = true;
                    if let Some(log) = self.conform.as_mut() {
                        log.write(r#"{"instance":"Host","key":"restart"}"#);
                    }
                }
                Err(_) => self.boxes[index].supervisor.trip_permanent(),
            }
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
                self.answer(ask.frame, &ask.tag, r#""error":"timeout""#, false);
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
            self.http_answer(pending.frame, &pending.tag, r#""error":"timeout""#, false);
        }
        for timer in self.timers.pop_expired(now) {
            let envelope = format!(r#"{{"from":"timer","tag":{}}}"#, timer.tag);
            self.deliver(timer.frame, &envelope);
        }
    }

    fn timer_call(&mut self, frame: FrameId, call: &Json) {
        let Some(actor_id) = self.router.frame(frame).map(|f| f.actor) else {
            return;
        };
        if !matches!(call.kind, Kind::Object(_)) || call.entries().len() != 2 {
            return self.fail_frame(frame, "bad_return");
        }
        let (Some(after_val), Some(tag)) = (call.get("afterMs"), call.get("tag")) else {
            return self.fail_frame(frame, "bad_return");
        };
        let (Some(after_ms), true) = (
            after_val.whole().filter(|&ms| ms <= MAX_TIMER_MS),
            valid_tag(tag),
        ) else {
            return self.fail_frame(frame, "bad_return");
        };
        if !self.router.actor_timer(&self.manifest, actor_id) {
            return self.crossing_answer("timer", frame, tag.raw, r#""error":"no_timer""#, false);
        }
        if self.timers.open_for(actor_id) >= self.manifest.waiting {
            return self.crossing_answer("timer", frame, tag.raw, r#""error":"timer_busy""#, false);
        }
        let due = Instant::now() + Duration::from_millis(after_ms);
        self.timers
            .schedule(frame, actor_id, tag.raw.to_string(), due);
    }

    fn ask(&mut self, frame: FrameId, ask: &Json) {
        let Some(actor_id) = self.router.frame(frame).map(|f| f.actor) else {
            return;
        };
        let part = |key: &str| ask.get(key);
        let (Some(name), Some(function), Some(arguments), Some(tag)) =
            (part("box"), part("fn"), part("args"), part("tag"))
        else {
            return self.fail_frame(frame, "bad_return");
        };
        let (Some(name), Some(_), Some(_), true, 4) = (
            name.text(),
            function.text(),
            arguments.items(),
            valid_tag(tag),
            ask.entries().len(),
        ) else {
            return self.fail_frame(frame, "bad_return");
        };
        let handed = self.router.actor_boxes(&self.manifest, actor_id);
        let found = handed
            .iter()
            .find(|index| self.manifest.boxes[**index].name == name);
        let Some(&index) = found else {
            return self.answer(frame, tag.raw, r#""error":"no_box""#, false);
        };
        let conform_tag = self.conform.as_mut().map(|log| {
            let ct = log.fresh_tag();
            log.write(&format!(
                r#"{{"instance":"Host","key":"ask","from":"Engine","payload":{{"tag":"{ct}"}}}}"#
            ));
            ct
        });
        let held = &mut self.boxes[index];
        if !held.alive {
            return self.answer(frame, tag.raw, r#""error":"box_dead""#, false);
        }
        if held.open.len() >= self.manifest.waiting {
            return self.answer(frame, tag.raw, r#""error":"box_busy""#, false);
        }
        let Some(input) = held.input.as_mut() else {
            return self.answer(frame, tag.raw, r#""error":"box_dead""#, false);
        };
        let call = format!(
            r#"{{"id":{},"fn":{},"args":{}}}"#,
            self.next, function.raw, arguments.raw
        );
        input.push(&call);
        let asked = Ask {
            frame,
            tag: tag.raw.to_string(),
            conform_tag,
            deadline: Instant::now() + self.manifest.deadline,
        };
        held.open.insert(self.next, asked);
        self.next += 1;
    }

    fn peer_call(&mut self, parent_frame: FrameId, call: &Json) {
        let Some((sender_actor, cur_depth, wf_id)) = self
            .router
            .frame(parent_frame)
            .map(|f| (f.actor, f.depth, f.workflow_id))
        else {
            return;
        };
        if !matches!(call.kind, Kind::Object(_)) || call.entries().len() != 3 {
            return self.fail_frame(parent_frame, "bad_return");
        }
        let (Some(to_val), Some(msg_val), Some(tag)) =
            (call.get("to"), call.get("msg"), call.get("tag"))
        else {
            return self.fail_frame(parent_frame, "bad_return");
        };
        let (Some(to), true) = (to_val.text(), valid_tag(tag)) else {
            return self.fail_frame(parent_frame, "bad_return");
        };
        let Some(target_spec) = self
            .router
            .resolve_peer_target(&self.manifest, sender_actor, to)
        else {
            return self.peer_answer(parent_frame, tag.raw, r#""error":"no_peer""#);
        };
        let next_depth = cur_depth + 1;
        if next_depth > MAX_PEER_DEPTH {
            return self.peer_answer(parent_frame, tag.raw, r#""error":"depth_exceeded""#);
        }
        let sender_name = self.router.actors[sender_actor].name.clone();
        let envelope = format!(
            r#"{{"from":"peer","peer":{},"msg":{}}}"#,
            quoted(&sender_name),
            msg_val.raw
        );
        let target_name_ref = match &target_spec {
            TargetSpec::Static(idx) => self.manifest.processes[*idx].name.as_str(),
            TargetSpec::Pool { full_name, .. } => full_name.as_str(),
        };
        let probe_line = format!(
            r#"{{"id":{},"op":"send","to":{},"msg":{envelope}}}"#,
            self.next,
            quoted(target_name_ref)
        );
        if probe_line.len() > self.manifest.line || !fits(&probe_line, self.manifest.depth) {
            return self.peer_answer(parent_frame, tag.raw, r#""error":"too_large""#);
        }

        let target_actor = match target_spec {
            TargetSpec::Static(proc_idx) => proc_idx,
            TargetSpec::Pool { pool, full_name } => {
                if let Some(existing) = self.router.lookup_any(&full_name) {
                    existing
                } else {
                    let actor_id = self.router.allocate_pool_actor(pool, full_name.clone());
                    let child_frame = self.router.open_peer_frame(
                        parent_frame,
                        tag.raw.to_string(),
                        actor_id,
                        next_depth,
                        wf_id,
                    );
                    if let ActorState::Spawning { queued } = &mut self.router.actors[actor_id].state
                    {
                        queued.push((child_frame, envelope));
                    }
                    let pool_def = &self.manifest.pools[pool];
                    let cap_field = pool_def
                        .cap
                        .map_or(String::new(), |c| format!(r#","cap":{c}"#));
                    let spawn_line = format!(
                        r#"{{"id":{},"op":"spawn","kind":{},"name":{}{cap_field}}}"#,
                        self.next,
                        quoted(&pool_def.kind),
                        quoted(&full_name)
                    );
                    self.chains
                        .insert(self.next, EngineOp::SpawnPool { actor: actor_id });
                    self.next += 1;
                    self.input.push(&spawn_line);
                    return;
                }
            }
        };

        if self.router.actors[target_actor].open_peers >= self.manifest.waiting {
            return self.peer_answer(parent_frame, tag.raw, r#""error":"peer_busy""#);
        }
        match &self.router.actors[target_actor].state {
            ActorState::Stopped | ActorState::Ended => {
                return self.peer_answer(parent_frame, tag.raw, r#""error":"peer_ended""#);
            }
            ActorState::Spawning { .. } => {
                let child_frame = self.router.open_peer_frame(
                    parent_frame,
                    tag.raw.to_string(),
                    target_actor,
                    next_depth,
                    wf_id,
                );
                if let ActorState::Spawning { queued } = &mut self.router.actors[target_actor].state
                {
                    queued.push((child_frame, envelope));
                }
                return;
            }
            ActorState::Live => {}
        }

        let child_frame = self.router.open_peer_frame(
            parent_frame,
            tag.raw.to_string(),
            target_actor,
            next_depth,
            wf_id,
        );
        let crossing = Some(("peer_call", tag.raw.to_string()));
        if let Err(child_frame) = self.send(child_frame, &envelope, crossing) {
            let _ = self.router.take_frame(child_frame);
            self.peer_answer(parent_frame, tag.raw, r#""error":"too_large""#);
        }
    }

    fn http_call(&mut self, frame: FrameId, call: &Json) {
        let Some(actor_id) = self.router.frame(frame).map(|f| f.actor) else {
            return;
        };
        if !matches!(call.kind, Kind::Object(_)) {
            return self.fail_frame(frame, "bad_return");
        }
        let allowed_keys = [
            "origin", "method", "path", "headers", "body", "json", "parse", "tag",
        ];
        if call
            .entries()
            .iter()
            .any(|(key, _)| !allowed_keys.contains(&key.as_str()))
        {
            return self.fail_frame(frame, "bad_return");
        }
        let (Some(origin_val), Some(method_val), Some(path_val), Some(tag)) = (
            call.get("origin"),
            call.get("method"),
            call.get("path"),
            call.get("tag"),
        ) else {
            return self.fail_frame(frame, "bad_return");
        };
        let (Some(origin_name), Some(method), Some(path), true) = (
            origin_val.text(),
            method_val.text(),
            path_val.text(),
            valid_tag(tag),
        ) else {
            return self.fail_frame(frame, "bad_return");
        };
        if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE") {
            return self.fail_frame(frame, "bad_return");
        }
        let parse_json = match call.get("parse") {
            None => false,
            Some(v) => match v.text() {
                Some("text") => false,
                Some("json") => true,
                _ => return self.fail_frame(frame, "bad_return"),
            },
        };
        let mut req_headers = Vec::new();
        if let Some(hdrs) = call.get("headers") {
            let Some(items) = hdrs.items() else {
                return self.fail_frame(frame, "bad_return");
            };
            for tuple in items {
                let Some([k, v]) = tuple.items() else {
                    return self.fail_frame(frame, "bad_return");
                };
                let (Some(k_str), Some(v_str)) = (k.text(), v.text()) else {
                    return self.fail_frame(frame, "bad_return");
                };
                req_headers.push((k_str.to_string(), v_str.to_string()));
            }
        }
        let (payload, default_json_ct) = match (call.get("body"), call.get("json")) {
            (Some(_), Some(_)) => return self.fail_frame(frame, "bad_return"),
            (Some(b), None) => {
                let Some(text) = b.text() else {
                    return self.fail_frame(frame, "bad_return");
                };
                if matches!(method, "GET" | "HEAD") {
                    return self.fail_frame(frame, "bad_return");
                }
                (Some(text.as_bytes().to_vec()), false)
            }
            (None, Some(j)) => {
                if matches!(method, "GET" | "HEAD") {
                    return self.fail_frame(frame, "bad_return");
                }
                (Some(j.raw.as_bytes().to_vec()), true)
            }
            (None, None) => (None, false),
        };

        let granted = self.router.actor_http(&self.manifest, actor_id);
        let found = granted
            .iter()
            .find(|&&idx| self.manifest.http[idx].name == origin_name);
        let Some(&origin_idx) = found else {
            return self.http_answer(frame, tag.raw, r#""error":"no_origin""#, false);
        };
        if !valid_path(path) {
            return self.http_answer(frame, tag.raw, r#""error":"bad_path""#, false);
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
            return self.http_answer(frame, tag.raw, r#""error":"forbidden_header""#, false);
        }
        if self.http_counts[origin_idx] >= self.manifest.waiting {
            return self.http_answer(frame, tag.raw, r#""error":"http_busy""#, false);
        }

        let call_id = self.next;
        self.next += 1;
        let deadline = Instant::now() + self.manifest.deadline;
        self.http_counts[origin_idx] += 1;
        self.http_open.insert(
            call_id,
            PendingHttp {
                frame,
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
            self.http_answer(frame, tag.raw, r#""error":"network_error""#, false);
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
                self.http_answer(pending.frame, &pending.tag, &err, false);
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
                            return self.http_answer(pending.frame, &pending.tag, err, false);
                        }
                    }
                } else {
                    quoted(&body)
                };
                let ok_part = format!(
                    r#""ok":{{"status":{status},"headers":[{}],"body":{body_json}}}"#,
                    hdrs.join(",")
                );
                self.http_answer(pending.frame, &pending.tag, &ok_part, true);
            }
        }
    }

    fn spawned_pool(&mut self, actor: ActorId, json: &Json) {
        if !self.router.actors[actor].occupied {
            return;
        }
        let ok = matches!(json.get("ok").map(|v| &v.kind), Some(Kind::Bool(true)));
        if ok {
            let queued =
                match std::mem::replace(&mut self.router.actors[actor].state, ActorState::Live) {
                    ActorState::Spawning { queued } => queued,
                    _ => Vec::new(),
                };
            for (child_frame, envelope) in queued {
                let Some(tag) = self
                    .router
                    .frame(child_frame)
                    .and_then(|f| match &f.origin {
                        Origin::Peer { tag, .. } => Some(tag.clone()),
                        Origin::Caller(_) | Origin::Listen { .. } | Origin::Recovered => None,
                    })
                else {
                    continue;
                };
                if let Err(child_frame) =
                    self.send(child_frame, &envelope, Some(("peer_call", tag)))
                {
                    self.fail_frame_detail(child_frame, r#""error":"too_large""#, "too_large");
                }
            }
        } else {
            let err_code = json
                .get("error")
                .and_then(Json::text)
                .unwrap_or("peer_ended");
            let (caller_detail, peer_err) = match err_code {
                "no_memory" => (r#""error":"no_memory""#, "no_memory"),
                "invariant_violated" => (r#""error":"invariant_violated""#, "invariant_violated"),
                _ => (r#""error":"no_memory""#, "peer_ended"),
            };
            let frames = self.router.take_frames_of_actor(actor);
            self.router.reclaim_pool_actor(actor);
            for frame in frames {
                self.propagate_frame_failure(frame, caller_detail, peer_err);
            }
        }
    }

    fn log_durability_conform(&mut self, envelope_str: &str) {
        let Some(dlog) = self.durability_conform.as_mut() else {
            return;
        };
        let Some(env_json) = Json::parse(envelope_str, self.manifest.depth) else {
            return;
        };
        match env_json.get("from").and_then(Json::text) {
            Some("caller") => {
                if let Some(wf) = env_json
                    .get("msg")
                    .and_then(|m| m.get("wf"))
                    .and_then(Json::text)
                {
                    dlog.write(&format!(
                        r#"{{"instance":"Host","key":"startWorkflow","from":"Caller","payload":{{"wf":{}}}}}"#,
                        quoted(wf)
                    ));
                }
            }
            Some("http") => {
                if let Some(wf) = env_json.get("tag").and_then(Json::text) {
                    let epoch = dlog.epoch;
                    dlog.write(&format!(
                        r#"{{"instance":"Host","key":"stepOutcome","from":"External","payload":{{"wf":{},"step":"http","epoch":{epoch}}}}}"#,
                        quoted(wf)
                    ));
                }
            }
            Some("box") => {
                if let Some(wf) = env_json.get("tag").and_then(Json::text) {
                    let epoch = dlog.epoch;
                    dlog.write(&format!(
                        r#"{{"instance":"Host","key":"stepOutcome","from":"External","payload":{{"wf":{},"step":"box","epoch":{epoch}}}}}"#,
                        quoted(wf)
                    ));
                }
            }
            _ => {}
        }
    }

    fn commit_wal_turn(
        &mut self,
        frame_id: FrameId,
        actor_id: ActorId,
        envelope: &str,
        effect_kind: &str,
        effect_json: &str,
    ) {
        let Some(wf_id) = self.router.frame(frame_id).map(|f| f.workflow_id) else {
            return;
        };
        if self.wal.is_none() {
            return;
        }
        let actor_name = self.router.actors[actor_id].name.clone();
        let (kind_name, cap) = self.router.actor_kind_and_cap(&self.manifest, actor_id);
        let seq = match self.wal.as_mut().unwrap().record_turn(
            wf_id,
            &actor_name,
            &kind_name,
            cap,
            envelope,
            effect_kind,
            effect_json,
        ) {
            Ok(seq) => seq,
            Err(err) => {
                eprintln!("tts-box: {err}");
                self.finish(1);
            }
        };
        let should_snap = matches!(effect_kind, "reply")
            && !self.router.actor_has_other_frames(actor_id, frame_id)
            && self
                .wal
                .as_ref()
                .unwrap()
                .should_snapshot(&actor_name, self.manifest.snapshot_every);
        if should_snap {
            let snap_line = format!(
                r#"{{"id":{},"op":"snapshot","name":{}}}"#,
                self.next,
                quoted(&actor_name)
            );
            self.chains.insert(
                self.next,
                EngineOp::Snapshot {
                    process: actor_name,
                    kind: kind_name,
                    cap,
                    seq,
                },
            );
            self.next += 1;
            self.input.push(&snap_line);
        }
    }

    fn replied(&mut self, line: Option<Vec<u8>>) {
        let json = parsed(&line, self.manifest.depth);
        let id = json.as_ref().and_then(|json| json.get("id")?.whole());
        let (Some(json), Some(op)) = (json, id.and_then(|id| self.chains.remove(&id))) else {
            self.gone();
        };
        let (frame_id, envelope, crossing) = match op {
            EngineOp::StopActor => return,
            EngineOp::SpawnPool { actor } => return self.spawned_pool(actor, &json),
            EngineOp::Snapshot {
                process,
                kind,
                cap,
                seq,
            } => {
                if let (Some(wal), Some(state_val)) = (self.wal.as_mut(), json.get("state"))
                    && let Err(err) = wal.save_snapshot(&process, seq, &kind, cap, state_val.raw)
                {
                    eprintln!("tts-box: {err}");
                    self.finish(1);
                }
                return;
            }
            EngineOp::Send {
                frame,
                envelope,
                crossing,
            } => (frame, envelope, crossing),
        };
        let Some(actor_id) = self.router.frame(frame_id).map(|f| f.actor) else {
            return;
        };
        if let Some(error) = json.get("error") {
            let err_text = error.text();
            if err_text == Some("bad_message") {
                if let Some((source, tag)) = crossing {
                    if source == "peer_call" {
                        if let Some(child) = self.router.take_frame(frame_id)
                            && let Origin::Peer { parent, tag: ptag } = child.origin
                        {
                            self.peer_answer(parent, &ptag, r#""error":"bad_call""#);
                        }
                        return;
                    }
                    return self.crossing_answer(
                        source,
                        frame_id,
                        &tag,
                        r#""error":"bad_answer""#,
                        false,
                    );
                }
                if envelope.starts_with(r#"{"from":"listen","#)
                    && listen::is_body_bad_message(&json)
                    && let Some(Origin::Listen { conn_id }) =
                        self.router.frame(frame_id).map(|f| &f.origin).cloned()
                    && self.listen.is_json_conn(conn_id)
                {
                    let _ = self.router.take_frame(frame_id);
                    self.listen.respond_status(conn_id, 400);
                    return;
                }
            }
            if err_text == Some("ended") {
                let ended_reason = json.get("reason").and_then(Json::text).unwrap_or("error");
                self.commit_wal_turn(frame_id, actor_id, &envelope, "ended", ended_reason);
                self.router.actors[actor_id].state = ActorState::Ended;
                self.timers.cancel_actor(actor_id);
            }
            let reason = json.get("reason");
            let reason = reason.map_or(String::new(), |reason| {
                format!(r#","reason":{}"#, reason.raw)
            });
            let at = json
                .get("at")
                .map_or(String::new(), |at| format!(r#","at":{}"#, at.raw));
            let detail = format!(r#""error":{}{reason}{at}"#, error.raw);
            let peer_err = if err_text == Some("invariant_violated") {
                "invariant_violated"
            } else {
                "peer_ended"
            };
            return self.fail_frame_detail(frame_id, &detail, peer_err);
        }
        match json.get("reply").map_or(&[][..], Json::entries) {
            [(key, value)] if key == "reply" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "reply", value.raw);
                self.log_durability_conform(&envelope);
                self.complete_frame(frame_id, value.raw);
            }
            [(key, value)] if key == "stop" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "stop", value.raw);
                self.log_durability_conform(&envelope);
                self.complete_frame(frame_id, value.raw);
                self.stop_actor(actor_id);
            }
            [(key, value)] if key == "ask" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "ask", value.raw);
                self.log_durability_conform(&envelope);
                self.ask(frame_id, value);
            }
            [(key, value)] if key == "peer" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "peer", value.raw);
                self.log_durability_conform(&envelope);
                self.peer_call(frame_id, value);
            }
            [(key, value)] if key == "http" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "http", value.raw);
                self.log_durability_conform(&envelope);
                self.http_call(frame_id, value);
            }
            [(key, value)] if key == "timer" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "timer", value.raw);
                self.log_durability_conform(&envelope);
                self.timer_call(frame_id, value);
            }
            _ => self.fail_frame(frame_id, "bad_return"),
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
            (Some(body), Some(ask)) => {
                if let (Some(log), Some(ct)) = (self.conform.as_mut(), ask.conform_tag.as_deref()) {
                    log.write(&format!(
                        r#"{{"instance":"Host","key":"boxOk","from":"Box","payload":{{"tag":"{ct}"}}}}"#
                    ));
                }
                self.answer(ask.frame, &ask.tag, &body, !deep);
            }
            (_, ask) => {
                open.extend(asked.zip(ask));
                self.kill(index);
            }
        }
    }

    fn alloc_workflow(&mut self) -> u64 {
        if let Some(wal) = self.wal.as_mut() {
            wal.alloc_workflow()
        } else {
            let id = self.next;
            self.next += 1;
            id
        }
    }

    fn dispatch_listen(&mut self, req: InboundRequest) {
        let actor_id = req.to_process;
        if matches!(
            self.router.actors[actor_id].state,
            ActorState::Stopped | ActorState::Ended
        ) {
            return self.listen.respond_status(req.conn_id, 502);
        }
        let wf_id = self.alloc_workflow();
        let frame = self.router.open_listen_frame(req.conn_id, actor_id, wf_id);
        self.deliver(frame, &req.envelope);
    }

    fn dispatch_caller(&mut self, caller: u64, to: &str, msg_raw: &str) {
        let Some(actor_id) = self.router.lookup_static(to) else {
            return self.fail(caller, "unknown_name");
        };
        if matches!(self.router.actors[actor_id].state, ActorState::Stopped) {
            return self.emit_error_detail(caller, r#""error":"ended","reason":"stopped""#);
        }
        let wf_id = self.alloc_workflow();
        let frame = self.router.open_caller_frame(caller, actor_id, wf_id);
        let envelope = format!(r#"{{"from":"caller","msg":{msg_raw}}}"#);
        self.deliver(frame, &envelope);
    }

    fn redrive_pending(&mut self, pending: Vec<PendingWorkflow>) {
        for wf in pending {
            let mut cur_frame: Option<FrameId> = None;
            for (depth, step) in wf.stack.iter().enumerate() {
                let Some(actor_id) = self.router.lookup_any(&step.process) else {
                    cur_frame = None;
                    break;
                };
                if !matches!(self.router.actors[actor_id].state, ActorState::Live) {
                    cur_frame = None;
                    break;
                }
                let frame_id = match cur_frame {
                    None => self.router.open_recovered_frame(actor_id, wf.workflow_id),
                    Some(parent) => {
                        let tag = step
                            .peer_tag_in_parent
                            .clone()
                            .unwrap_or_else(|| "0".to_string());
                        self.router.open_peer_frame(
                            parent,
                            tag,
                            actor_id,
                            depth as u8,
                            wf.workflow_id,
                        )
                    }
                };
                cur_frame = Some(frame_id);
            }
            let (Some(top_frame), Some(top_step)) = (cur_frame, wf.stack.last()) else {
                continue;
            };
            let Some(effect_json) = Json::parse(&top_step.effect_json, self.manifest.depth) else {
                self.fail_frame(top_frame, "bad_return");
                continue;
            };
            match top_step.effect_kind.as_str() {
                "ask" => self.ask(top_frame, &effect_json),
                "http" => self.http_call(top_frame, &effect_json),
                "timer" => self.timer_call(top_frame, &effect_json),
                "peer" => self.peer_call(top_frame, &effect_json),
                _ => {}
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
        self.dispatch_caller(caller, to, message.raw);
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
                if self.router.lookup_static(name).is_none() {
                    return mcp_error(rpc_id, -32602, "Unknown tool");
                }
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
                    Mode::Line | Mode::Serve => unreachable!(),
                };
                self.dispatch_caller(caller, name, args_raw);
            }
            _ => mcp_error(rpc_id, -32601, "Method not found"),
        }
    }

    fn check_stop(&mut self, drain_until: &mut Option<Instant>) {
        let stops = listen::stop_count();
        if stops == 0 {
            return;
        }
        if stops >= 2 || !matches!(self.mode, Mode::Serve) {
            self.finish(0);
        }
        let now = Instant::now();
        let deadline = *drain_until.get_or_insert_with(|| {
            self.listen.stop_accepting();
            now + self.manifest.deadline
        });
        if (self.listen.active_conns() == 0 && self.router.open_frames() == 0) || now >= deadline {
            self.finish(0);
        }
    }

    fn serve(&mut self, mut caller: Option<Lines>) -> ! {
        listen::install_signal_handlers(self.http_tx.as_raw_fd());
        let mut drain_until: Option<Instant> = None;
        let mut scratch = vec![0; 4096];
        loop {
            self.check_stop(&mut drain_until);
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
            let caller_fd = caller.as_ref().filter(|_| room).map(|c| &c.fd);
            let mut fds = vec![
                watch(caller_fd, libc::POLLIN),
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
            let listen_base = fds.len();
            self.listen.push_pollfds(&mut fds);

            let now = Instant::now();
            let box_deadlines = self
                .boxes
                .iter()
                .flat_map(|held| held.open.values().map(|ask| ask.deadline));
            let restart_deadlines = self
                .boxes
                .iter()
                .filter_map(|held| held.supervisor.next_due());
            let http_deadlines = self.http_open.values().map(|pending| pending.deadline);
            let timer_deadline = self.timers.next_due();
            let listen_deadline = self.listen.next_deadline();
            let wait = box_deadlines
                .chain(restart_deadlines)
                .chain(http_deadlines)
                .chain(timer_deadline)
                .chain(listen_deadline)
                .chain(drain_until)
                .min()
                .map_or(-1, |first| {
                    if first <= now {
                        0
                    } else {
                        let left = first.saturating_duration_since(now);
                        i32::try_from(left.as_millis() + 1).unwrap_or(i32::MAX)
                    }
                });
            let ended = self.boxes.iter_mut().filter(|held| !held.alive);
            let dying = ended.fold(false, |dying, held| {
                dying
                    | held
                        .child
                        .as_mut()
                        .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
            });
            let wait = if dying && !(0..REAP).contains(&wait) {
                REAP
            } else {
                wait
            };
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
            self.check_stop(&mut drain_until);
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
                if held.alive
                    && ready(ERROR + EACH * index)
                    && let Some(error) = held.error.take()
                {
                    let mut keep = true;
                    loop {
                        match read(&error, &mut scratch) {
                            Some(0) => break,
                            Some(n) => held.stderr.push(&scratch[..n]),
                            None => {
                                keep = false;
                                break;
                            }
                        }
                    }
                    if keep {
                        held.error = Some(error);
                    }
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
            self.restart_boxes();
            let inbound = self.listen.drive(&fds[listen_base..], Instant::now());
            for req in inbound {
                self.dispatch_listen(req);
            }
            if ready(ENGINE) {
                let (lines, open) = self.output.pull();
                for line in lines {
                    self.replied(line);
                }
                if !open {
                    self.gone();
                }
            }
            if ready(CALLER)
                && let Some(caller_lines) = caller.as_mut()
            {
                let (lines, open) = caller_lines.pull();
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

fn engine_with_recovery(
    manifest: &Manifest,
    router: &mut Router,
    wal: Option<&mut WalStore>,
) -> Result<(Child, Writer, Lines, Vec<PendingWorkflow>, bool), String> {
    let failed = |error: io::Error| error.to_string();
    let mut programs: Vec<&Path> = Vec::new();
    for process in &manifest.processes {
        if !programs.contains(&process.program.as_path()) {
            programs.push(&process.program);
        }
    }
    for pool in &manifest.pools {
        if !programs.contains(&pool.program.as_path()) {
            programs.push(&pool.program);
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

    let plan = match wal {
        Some(store) => Some(store.load_recovery_plan()?),
        None => None,
    };
    let had_prior_history = plan
        .as_ref()
        .is_some_and(|p| !p.snapshots.is_empty() || !p.replay_turns.is_empty());

    // 1. Spawn static processes (from snapshot if present, else from `start`).
    for process in &manifest.processes {
        let file = process.program.file_name().unwrap().to_string_lossy();
        let kind = quoted(file.strip_suffix(".ts").unwrap_or(&file));
        let name = quoted(&process.name);
        let state_part = plan
            .as_ref()
            .and_then(|p| p.snapshots.get(&process.name))
            .map_or(String::new(), |s| format!(r#","state":{}"#, s.state_json));
        let spawn_line =
            format!(r#"{{"id":0,"op":"spawn","kind":{kind},"name":{name}{state_part}}}"#);
        let resp = sync_call(
            &mut engine,
            &mut input,
            &mut output,
            &spawn_line,
            manifest.depth,
        )?;
        let ok = Json::parse(&resp, manifest.depth)
            .and_then(|j| matches!(j.get("ok")?.kind, Kind::Bool(true)).then_some(()));
        if ok.is_none() {
            let _ = engine.kill();
            return Err(format!("the engine did not start a process: {resp}"));
        }
    }

    // 2. Restore snapshotted pool actors and replay post-snapshot WAL turns without external calls!
    let mut pending = Vec::new();
    if let Some(plan) = plan {
        for (proc_name, snap) in &plan.snapshots {
            if let Some((pool_name, _)) = proc_name.split_once(':')
                && let Some(pool_idx) = manifest.pools.iter().position(|p| p.name == pool_name)
            {
                let actor_id = router.allocate_pool_actor(pool_idx, proc_name.clone());
                router.actors[actor_id].state = ActorState::Live;
                let cap_field = snap.cap.map_or(String::new(), |c| format!(r#","cap":{c}"#));
                let spawn_line = format!(
                    r#"{{"id":0,"op":"spawn","kind":{},"name":{}{cap_field},"state":{}}}"#,
                    quoted(&snap.kind),
                    quoted(proc_name),
                    snap.state_json
                );
                let resp = sync_call(
                    &mut engine,
                    &mut input,
                    &mut output,
                    &spawn_line,
                    manifest.depth,
                )?;
                let ok = Json::parse(&resp, manifest.depth)
                    .and_then(|j| matches!(j.get("ok")?.kind, Kind::Bool(true)).then_some(()));
                if ok.is_none() {
                    let _ = engine.kill();
                    return Err(format!(
                        "the engine failed to restore pool actor {proc_name}: {resp}"
                    ));
                }
            }
        }

        for turn in &plan.replay_turns {
            let actor_id = match router.lookup_any(&turn.process) {
                Some(id) => id,
                None => {
                    let Some((pool_name, _)) = turn.process.split_once(':') else {
                        let _ = engine.kill();
                        return Err(format!("WAL references unknown process {}", turn.process));
                    };
                    let Some(pool_idx) = manifest.pools.iter().position(|p| p.name == pool_name)
                    else {
                        let _ = engine.kill();
                        return Err(format!("WAL references unknown pool {pool_name}"));
                    };
                    let id = router.allocate_pool_actor(pool_idx, turn.process.clone());
                    router.actors[id].state = ActorState::Live;
                    let cap_field = turn.cap.map_or(String::new(), |c| format!(r#","cap":{c}"#));
                    let spawn_line = format!(
                        r#"{{"id":0,"op":"spawn","kind":{},"name":{}{cap_field}}}"#,
                        quoted(&turn.kind),
                        quoted(&turn.process)
                    );
                    let resp = sync_call(
                        &mut engine,
                        &mut input,
                        &mut output,
                        &spawn_line,
                        manifest.depth,
                    )?;
                    let ok = Json::parse(&resp, manifest.depth)
                        .and_then(|j| matches!(j.get("ok")?.kind, Kind::Bool(true)).then_some(()));
                    if ok.is_none() {
                        let _ = engine.kill();
                        return Err(format!(
                            "the engine failed to spawn pool actor {}: {resp}",
                            turn.process
                        ));
                    }
                    id
                }
            };

            let send_line = format!(
                r#"{{"id":0,"op":"send","to":{},"msg":{}}}"#,
                quoted(&turn.process),
                turn.envelope_json
            );
            let resp = sync_call(
                &mut engine,
                &mut input,
                &mut output,
                &send_line,
                manifest.depth,
            )?;
            let parsed_resp = Json::parse(&resp, manifest.depth).unwrap();
            if parsed_resp.get("error").and_then(Json::text) == Some("ended") {
                router.actors[actor_id].state = ActorState::Ended;
                if matches!(router.actors[actor_id].kind, ActorKind::Pool(_)) {
                    let stop_line =
                        format!(r#"{{"id":0,"op":"stop","name":{}}}"#, quoted(&turn.process));
                    let _ = sync_call(
                        &mut engine,
                        &mut input,
                        &mut output,
                        &stop_line,
                        manifest.depth,
                    )?;
                    router.reclaim_pool_actor(actor_id);
                }
                continue;
            }
            if turn.effect_kind == "stop" {
                let stop_line =
                    format!(r#"{{"id":0,"op":"stop","name":{}}}"#, quoted(&turn.process));
                let _ = sync_call(
                    &mut engine,
                    &mut input,
                    &mut output,
                    &stop_line,
                    manifest.depth,
                )?;
                match router.actors[actor_id].kind {
                    ActorKind::Static(_) => router.actors[actor_id].state = ActorState::Stopped,
                    ActorKind::Pool(_) => router.reclaim_pool_actor(actor_id),
                }
            }
        }
        pending = plan.pending_workflows;
    }

    unblock(&input.fd);
    unblock(&output.fd);
    Ok((engine, input, output, pending, had_prior_history))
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

fn spawn_box(
    own: &Path,
    node: &Path,
    manifest: &Manifest,
    index: usize,
) -> io::Result<(Child, Writer, Lines, OwnedFd)> {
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
    Ok((
        child,
        Writer::new(input),
        Lines::new(output, manifest.line),
        error,
    ))
}

fn boxed(own: &Path, node: &Path, manifest: &Manifest, index: usize) -> io::Result<Held> {
    let (child, input, output, error) = spawn_box(own, node, manifest, index)?;
    Ok(Held {
        child: Some(child),
        input: Some(input),
        output: Some(output),
        error: Some(error),
        stderr: supervise::StderrRing::default(),
        open: BTreeMap::new(),
        alive: true,
        supervisor: Supervisor::new(manifest.boxes[index].restart),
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

fn start_with_mode(
    file: &Path,
    db_file: Option<&Path>,
    start_mode: StartMode,
) -> Result<Infallible, String> {
    let failed = |error: io::Error| error.to_string();
    let manifest = manifest::read_with_db(file, db_file)?;
    if matches!(start_mode, StartMode::Serve) && manifest.listen.is_empty() {
        return Err("serve requires at least one listen entry in the manifest".to_string());
    }
    let mut wal = match db_file {
        Some(db) => Some(WalStore::open(db)?),
        None => None,
    };
    let tls = if manifest.http.iter().any(|origin| origin.https) {
        Some(http::tls_config()?)
    } else {
        None
    };
    let node = node()?;
    let own = env::current_exe().map_err(failed)?;
    let listen = ListenHub::bind(&manifest)?;
    if matches!(manifest.bound, Bound::Group { .. }) && !manifest.boxes.is_empty() {
        trial(&own, &node, &manifest)?;
    }
    let mode = match start_mode {
        StartMode::Line => Mode::Line,
        StartMode::Serve => Mode::Serve,
        StartMode::Mcp => Mode::Mcp {
            tools_json: mcp::build_tools_json(&manifest)?,
            calls: HashMap::new(),
            next_caller: 1,
        },
    };
    let mut router = Router::new(&manifest);
    let (engine, input, output, pending, had_prior_history) =
        engine_with_recovery(&manifest, &mut router, wal.as_mut())?;
    let mut boxes = Vec::new();
    for index in 0..manifest.boxes.len() {
        boxes.push(boxed(&own, &node, &manifest, index).map_err(failed)?);
    }
    let (http_rx, http_tx) = wake_pipe()?;
    let http_counts = vec![0; manifest.http.len()];
    let caller = match start_mode {
        StartMode::Serve => None,
        StartMode::Line | StartMode::Mcp => {
            let fd = stdin().as_fd().try_clone_to_owned().map_err(failed)?;
            Some(Lines::new(fd, manifest.line))
        }
    };
    let mut durability_conform = DurabilityConformLog::from_env();
    if had_prior_history && let Some(dlog) = durability_conform.as_mut() {
        dlog.write(r#"{"instance":"Host","key":"recover"}"#);
    }
    let mut host = Host {
        manifest,
        own,
        node,
        mode,
        router,
        listen,
        timers: TimerWheel::default(),
        wal,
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
        conform: ConformLog::from_env(),
        durability_conform,
        next: 1,
    };
    host.redrive_pending(pending);
    host.serve(caller)
}

pub fn run(file: &Path, db_file: Option<&Path>) -> Result<Infallible, String> {
    start_with_mode(file, db_file, StartMode::Line)
}

pub fn run_serve(file: &Path, db_file: Option<&Path>) -> Result<Infallible, String> {
    start_with_mode(file, db_file, StartMode::Serve)
}

pub fn run_mcp(file: &Path, db_file: Option<&Path>) -> Result<Infallible, String> {
    start_with_mode(file, db_file, StartMode::Mcp)
}
