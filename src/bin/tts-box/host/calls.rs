//! Outbound capability calls (`ask`, `peer`, `http`, `timer`), frame routing, and box supervision (`contract/boxes.md` §6).

use std::env;
use std::time::{Duration, Instant};

use super::super::json::{Json, Kind, clipped, fits, quoted, valid_nested};
use super::super::listen;
use super::super::listen::sse::{
    ParsedReply, SseEvent, StreamBoxSpec, parse_actor_reply, parse_sse_event,
};
use super::super::peer::read;
use super::super::router::{
    ActorId, Frame, FrameId, MAX_PEER_DEPTH, Origin, PeerReadiness, TargetSpec,
};
use super::super::supervise;
use super::core::{Ask, EngineOp, Host, LiveStream, PostCommitAction, spawn_box};
use super::framed::{self, Frame as BoxFrame, Kind as Wire, Payload};
use super::timer::MAX_TIMER_MS;

const MAX_ORPHANS: usize = 8;
const MAX_TIMEOUTS: u32 = 3;
const MAX_PONG_WAIT: Duration = Duration::from_millis(400);
const TOO_LARGE: &str = r#""error":"too_large""#;

enum BoxAnswer<'a> {
    Reply(&'a str),
    Error {
        code: &'a str,
        text: Option<&'a str>,
    },
    TooLarge,
    StreamStart,
    StreamChunk(SseEvent),
    StreamDone,
}

impl<'a> BoxAnswer<'a> {
    fn parse(kind: Wire, payload: &'a Payload, depth: usize) -> Option<Self> {
        match kind {
            Wire::StreamDone => return Some(Self::StreamDone),
            Wire::TooLarge => return Some(Self::TooLarge),
            Wire::Call | Wire::Cancel | Wire::Ping | Wire::Pong => return None,
            Wire::Reply | Wire::Error | Wire::StreamStart | Wire::StreamChunk => {}
        }
        let Payload::Bytes(bytes) = payload else {
            return Some(Self::TooLarge);
        };
        let text = std::str::from_utf8(bytes).ok()?;
        let Some(json) = Json::parse(text, depth) else {
            let expected = match kind {
                Wire::Reply => "reply",
                Wire::StreamStart => "streamStart",
                Wire::StreamChunk => "chunk",
                Wire::Error
                | Wire::Call
                | Wire::Cancel
                | Wire::Ping
                | Wire::TooLarge
                | Wire::StreamDone
                | Wire::Pong => return None,
            };
            let shallow = clipped(bytes, depth)?;
            let json = Json::parse(std::str::from_utf8(&shallow).ok()?, depth)?;
            return (json.entries().len() == 1
                && json.get(expected).is_some()
                && valid_nested(text))
            .then_some(Self::TooLarge);
        };
        let count = json.entries().len();
        match kind {
            Wire::Reply if count == 1 => Some(Self::Reply(json.get("reply")?.raw)),
            Wire::Error if (1..=2).contains(&count) => {
                let code = json
                    .get("error")
                    .filter(|value| value.text().is_some())?
                    .raw;
                let text = json
                    .get("text")
                    .map(|value| value.text().map(|_| value.raw));
                match (count, text) {
                    (1, None) => Some(Self::Error { code, text: None }),
                    (2, Some(Some(text))) => Some(Self::Error {
                        code,
                        text: Some(text),
                    }),
                    _ => None,
                }
            }
            Wire::StreamStart
                if count == 1
                    && json
                        .get("streamStart")
                        .is_some_and(|value| matches!(value.kind, Kind::Object(_))) =>
            {
                Some(Self::StreamStart)
            }
            Wire::StreamChunk if count == 1 => {
                Some(Self::StreamChunk(parse_sse_event(json.get("chunk")?)?))
            }
            _ => None,
        }
    }

    fn ask_body(&self) -> Option<String> {
        match self {
            Self::Reply(reply) => Some(format!(r#""ok":{reply}"#)),
            Self::Error { code, text: None } => {
                Some(format!(r#""error":"box_error","code":{code}"#))
            }
            Self::Error {
                code,
                text: Some(text),
            } => Some(format!(
                r#""error":"box_error","code":{code},"text":{text}"#
            )),
            Self::TooLarge => Some(TOO_LARGE.into()),
            Self::StreamStart | Self::StreamChunk(_) | Self::StreamDone => None,
        }
    }
}

fn matches_request(kind: Wire, stream: bool) -> bool {
    match kind {
        Wire::Reply => !stream,
        Wire::StreamStart | Wire::StreamChunk | Wire::StreamDone => stream,
        Wire::Error | Wire::TooLarge => true,
        Wire::Call | Wire::Cancel | Wire::Ping | Wire::Pong => false,
    }
}

pub(super) fn valid_tag(tag: &Json) -> bool {
    match &tag.kind {
        Kind::Number(_) => true,
        Kind::String(text) => text.encode_utf16().count() <= 64,
        _ => false,
    }
}

impl Host {
    pub(super) fn fail_frame_detail(
        &mut self,
        frame_id: FrameId,
        caller_detail: &str,
        peer_code: &'static str,
        failed_envelope: Option<String>,
    ) {
        let Some(actor) = self.router.frame(frame_id).map(|f| f.actor) else {
            return;
        };
        if self.router.is_active_frame(actor, frame_id)
            && self
                .engine
                .abort_suspended_workflow(self.router.actor_name(actor))
            && self.wal.is_some()
            && let Some(effect) = self.make_wal_effect(
                frame_id,
                actor,
                failed_envelope.unwrap_or_else(|| "null".into()),
                &quoted(peer_code),
                PostCommitAction::Abort {
                    detail: caller_detail.into(),
                    peer_err: peer_code,
                },
                None,
            )
        {
            self.enqueue_wal_effect(effect);
            return;
        }
        if !self.router.is_live(actor) {
            for frame in self.router.take_frames_of_actor(actor) {
                self.propagate_frame_failure(frame, caller_detail, peer_code);
            }
        } else if let Some(frame) = self.router.take_frame(frame_id) {
            self.propagate_frame_failure(frame, caller_detail, peer_code);
            self.dispatch_next_actor_frame(actor);
        }
        self.advance_compact_quiesce(Instant::now());
    }

    pub(super) fn dispatch_next_actor_frame(&mut self, actor: ActorId) {
        while let Some((id, envelope)) = self.router.next_actor_frame(actor) {
            if self.dispatch_trigger(id, &envelope).is_ok() {
                return;
            }
            if let Some(frame) = self.router.take_frame(id) {
                self.propagate_frame_failure(frame, r#""error":"too_large""#, "too_large");
            }
        }
    }

    fn propagate_frame_failure(&mut self, frame: Frame, caller_detail: &str, peer_code: &str) {
        match frame.origin {
            Origin::Caller(caller) => self.emit_error_detail(caller, caller_detail),
            Origin::Listen { conn_id } => {
                let status = if peer_code == "too_large" { 413 } else { 502 };
                self.listen.respond_status(conn_id, status);
            }
            Origin::McpHttp {
                conn_id,
                rpc_id,
                session_id,
            } => {
                let payload = format!("{{{caller_detail}}}");
                let body = listen::mcp_tool_result_json(&rpc_id, &payload, true);
                self.listen
                    .respond_mcp_json(conn_id, session_id.as_deref(), &body);
            }
            Origin::Recovered => {}
            Origin::Schedule(idx) => self.schedules[idx].in_flight = false,
            Origin::Peer { parent, tag } => {
                let err = format!(r#""error":"{peer_code}""#);
                self.crossing_answer("peer", parent, &tag, &err, false);
            }
        }
    }

    pub(super) fn fail_frame(&mut self, frame_id: FrameId, code: &str) {
        let detail = format!(r#""error":"{code}""#);
        let peer_code = if code == "too_large" {
            "too_large"
        } else {
            "peer_ended"
        };
        self.fail_frame_detail(frame_id, &detail, peer_code, None);
    }

    fn finish_listen_reply(&mut self, actor: ActorId, conn_id: u64, raw: &str) {
        match parse_actor_reply(raw, self.manifest.depth) {
            None => self.listen.respond_status(conn_id, 502),
            Some(ParsedReply::Buffered {
                status,
                headers,
                body,
            }) => self
                .listen
                .respond_buffered(conn_id, status, headers, &body),
            Some(ParsedReply::Sse {
                status,
                headers,
                events,
            }) => self.listen.respond_sse(conn_id, status, &headers, &events),
            Some(ParsedReply::StreamBox {
                status,
                headers,
                spec,
            }) => self.start_stream_box(actor, conn_id, status, &headers, spec),
        }
    }

    fn start_stream_box(
        &mut self,
        actor: ActorId,
        conn_id: u64,
        status: u16,
        headers: &[(String, String)],
        spec: StreamBoxSpec,
    ) {
        let Some(&index) = self
            .router
            .actor_boxes(&self.manifest, actor)
            .iter()
            .find(|i| self.manifest.boxes[**i].name == spec.box_name)
        else {
            return self.listen.respond_status(conn_id, 502);
        };
        let held = &self.boxes[index];
        let call_id = self.next;
        let call = format!(
            r#"{{"fn":{},"args":{}}}"#,
            quoted(&spec.fn_name),
            spec.args_raw
        );
        if !held.alive
            || held.input.is_none()
            || held.open.len() + held.streams.len() >= self.manifest.waiting
            || call.len() > self.manifest.line
        {
            return self.listen.respond_status(conn_id, 502);
        }
        let Some(is_head) = self.listen.start_sse_stream(conn_id, status, headers) else {
            return;
        };
        if is_head {
            return self.listen.finish_sse_stream(conn_id);
        }
        let held = &mut self.boxes[index];
        if let Some(input) = held.input.as_mut() {
            framed::queue(input, Wire::Call, call_id, call.as_bytes());
            let deadline = Instant::now() + self.manifest.deadline;
            held.streams
                .insert(call_id, LiveStream { conn_id, deadline });
            self.next += 1;
        }
    }

    pub(super) fn answered(&mut self, index: usize, frame: BoxFrame) {
        let BoxFrame { kind, id, payload } = frame;
        if kind == Wire::Pong {
            let held = &mut self.boxes[index];
            if held.ping.is_some_and(|(seq, _)| seq == id) {
                held.ping = None;
                if let Some(log) = self.conform.as_mut() {
                    log.write(&format!(
                        r#"{{"instance":"Host","key":"pong","from":"Box","payload":{{"seq":{id}}}}}"#
                    ));
                }
            }
            return;
        }

        let Some(answer) = BoxAnswer::parse(kind, &payload, self.manifest.depth) else {
            return self.kill(index);
        };
        let held = &mut self.boxes[index];
        if held.cancelled.contains(&id) {
            if matches!(
                kind,
                Wire::Reply | Wire::Error | Wire::TooLarge | Wire::StreamDone
            ) {
                held.cancelled.remove(&id);
            }
            return;
        }
        let stream = held.streams.contains_key(&id);
        if !matches_request(kind, stream) {
            return self.kill(index);
        }
        if stream {
            return self.answer_box_stream(index, id, kind, answer);
        }
        let Some(body) = answer.ask_body() else {
            return self.kill(index);
        };
        let Some(ask) = held.open.remove(&id) else {
            return self.kill(index);
        };
        let healthy = !matches!(answer, BoxAnswer::TooLarge);
        if healthy {
            held.consecutive_timeouts = 0;
        }
        self.log_box_answer(&ask, if healthy { "boxOk" } else { "boxTooLarge" });
        self.answer(ask.frame, &ask.tag, &body, healthy);
    }

    fn log_box_answer(&mut self, ask: &Ask, key: &str) {
        if let (Some(log), Some(tag)) = (self.conform.as_mut(), ask.conform_tag.as_deref()) {
            log.write(&format!(
                r#"{{"instance":"Host","key":"{key}","from":"Box","payload":{{"tag":"{tag}"}}}}"#
            ));
        }
    }

    fn answer_box_stream(&mut self, index: usize, id: u64, kind: Wire, answer: BoxAnswer<'_>) {
        match answer {
            BoxAnswer::StreamStart => {}
            BoxAnswer::StreamChunk(event) => {
                let conn_id = self.boxes[index].streams[&id].conn_id;
                if !self.listen.push_sse_event(conn_id, &event) {
                    self.close_box_stream(index, id, false, Instant::now());
                }
            }
            BoxAnswer::StreamDone | BoxAnswer::Error { .. } => {
                self.boxes[index].consecutive_timeouts = 0;
                self.finish_box_stream(index, id);
            }
            BoxAnswer::TooLarge => {
                if kind == Wire::TooLarge {
                    self.finish_box_stream(index, id);
                } else {
                    self.close_box_stream(index, id, false, Instant::now());
                }
            }
            BoxAnswer::Reply(_) => self.kill(index),
        }
    }

    fn finish_box_stream(&mut self, index: usize, id: u64) {
        if let Some(live) = self.boxes[index].streams.remove(&id) {
            self.listen.finish_sse_stream(live.conn_id);
        }
    }

    fn close_box_stream(&mut self, index: usize, id: u64, timed_out: bool, now: Instant) {
        self.finish_box_stream(index, id);
        self.cancel_box_call(index, id, timed_out, now);
    }

    pub(super) fn close_disconnected_box_streams(&mut self, now: Instant) {
        for index in 0..self.boxes.len() {
            let closed: Vec<_> = self.boxes[index]
                .streams
                .iter()
                .filter(|(_, stream)| !self.listen.is_stream_open(stream.conn_id))
                .map(|(&id, _)| id)
                .collect();
            for id in closed {
                if !self.boxes[index].alive {
                    break;
                }
                self.close_box_stream(index, id, false, now);
            }
        }
    }

    fn expire_box_streams(&mut self, now: Instant) {
        for index in 0..self.boxes.len() {
            let late: Vec<_> = self.boxes[index]
                .streams
                .iter()
                .filter(|(_, stream)| stream.deadline <= now)
                .map(|(&id, _)| id)
                .collect();
            for id in late {
                if !self.boxes[index].alive {
                    break;
                }
                self.close_box_stream(index, id, true, now);
            }
        }
    }

    fn cancel_box_call(&mut self, index: usize, id: u64, timed_out: bool, now: Instant) {
        let held = &mut self.boxes[index];
        let Some(input) = held.input.as_mut() else {
            return self.kill(index);
        };
        held.cancelled.insert(id);
        framed::queue(input, Wire::Cancel, id, &[]);
        held.consecutive_timeouts += u32::from(timed_out);
        if held.consecutive_timeouts >= MAX_TIMEOUTS || held.cancelled.len() > MAX_ORPHANS {
            return self.kill(index);
        }
        if held.ping.is_none() {
            let seq = held.next_ping;
            held.next_ping = seq.wrapping_add(1);
            held.ping = Some((seq, now + (self.manifest.deadline / 2).min(MAX_PONG_WAIT)));
            framed::queue(input, Wire::Ping, seq, &[]);
        }
    }

    pub(super) fn finish_frame_reply(&mut self, frame: Frame, value_raw: &str) {
        match frame.origin {
            Origin::Caller(caller) => self.emit_reply(caller, value_raw),
            Origin::Listen { conn_id } => self.finish_listen_reply(frame.actor, conn_id, value_raw),
            Origin::McpHttp {
                conn_id,
                rpc_id,
                session_id,
            } => {
                let body = listen::mcp_tool_result_json(&rpc_id, value_raw, false);
                self.listen
                    .respond_mcp_json(conn_id, session_id.as_deref(), &body);
            }
            Origin::Recovered => {}
            Origin::Schedule(idx) => self.schedules[idx].in_flight = false,
            Origin::Peer { parent, tag } => {
                let ok_body = format!(r#""ok":{value_raw}"#);
                self.crossing_answer("peer", parent, &tag, &ok_body, true);
            }
        }
    }

    pub(super) fn start_online_compact_if_due(&mut self) -> bool {
        if self.wal.is_none() {
            return false;
        }
        if self.wal.as_ref().is_some_and(|w| w.shutting_down) {
            return false;
        }
        if self.compact_armed {
            return self.compact_quiescing.is_empty();
        }
        let Some(compact_every) = self.manifest.compact_every else {
            return false;
        };
        if self.turns_since_compact < compact_every {
            return false;
        }
        self.turns_since_compact = 0;
        self.compact_armed = true;
        let starved: Vec<ActorId> = self
            .router
            .live_busy_actors()
            .into_iter()
            .filter_map(|(actor_id, name)| {
                (!self.can_checkpoint_timer(actor_id, &name)
                    && self.wal.as_ref().is_some_and(|w| {
                        !w.unprunable.contains(&name)
                            && w.dirty
                                .get(&name)
                                .is_some_and(|&(_, turns)| turns >= compact_every)
                    }))
                .then_some(actor_id)
            })
            .collect();
        if !starved.is_empty() {
            self.compact_quiescing.extend(starved);
            let budget = (self.manifest.deadline / 4)
                .clamp(Duration::from_millis(50), Duration::from_millis(250));
            self.compact_quiesce_deadline = Some(Instant::now() + budget);
            return false;
        }
        self.queue_compact_snapshots_and_finish();
        self.compact_armed
    }

    fn can_checkpoint_timer(&self, actor: ActorId, name: &str) -> bool {
        self.engine.serializes_workflows(name)
            && self.timers.open_for(actor) == 1
            && !self.has_pending_send_for(actor)
    }

    pub(super) fn queue_compact_snapshots_and_finish(&mut self) {
        let mut to_snap: Vec<(String, String, Option<u64>, u64)> = Vec::new();
        let timers = self
            .router
            .live_busy_actors()
            .into_iter()
            .filter(|(actor, name)| self.can_checkpoint_timer(*actor, name));
        for (actor_id, name) in self.router.live_idle_actors().into_iter().chain(timers) {
            if self.has_pending_send_for(actor_id) {
                continue;
            }
            let Some(&(seq, _)) = self.wal.as_ref().and_then(|w| w.dirty.get(&name)) else {
                continue;
            };
            if !self.has_pending_snapshot_for(&name, seq) {
                let (kind, cap) = self.router.actor_kind_and_cap(&self.manifest, actor_id);
                to_snap.push((name, kind, cap, seq));
            }
        }
        for (proc_name, kind, cap, seq) in to_snap {
            self.queue_snapshot(proc_name, kind, cap, seq);
        }
        if !self.has_pending_snapshots() {
            self.finish_online_compact();
        }
    }

    pub(super) fn advance_compact_quiesce(&mut self, now: Instant) {
        if self.compact_quiescing.is_empty() {
            return;
        }
        let actors: Vec<ActorId> = self.compact_quiescing.iter().copied().collect();
        for actor_id in actors {
            if !self.router.is_live(actor_id)
                || self.can_checkpoint_timer(actor_id, self.router.actor_name(actor_id))
                || (!self.router.actor_has_inflight_frames(actor_id)
                    && !self.has_pending_send_for(actor_id))
            {
                self.compact_quiescing.remove(&actor_id);
            }
        }
        if self.compact_quiescing.is_empty()
            || self.compact_quiesce_deadline.is_some_and(|d| now >= d)
        {
            self.compact_quiescing.clear();
            self.compact_quiesce_deadline = None;
            self.queue_compact_snapshots_and_finish();
        }
    }

    pub(super) fn finish_online_compact(&mut self) {
        if !self.compact_submitted {
            self.compact_submitted = true;
            self.submit_wal(tts_wal::WalCommand::Compact);
        }
    }

    pub(super) fn complete_frame(&mut self, frame_id: FrameId, value_raw: &str) {
        let Some(frame) = self.router.take_frame(frame_id) else {
            let _ = self.start_online_compact_if_due();
            return;
        };
        let actor = frame.actor;
        self.advance_compact_quiesce(Instant::now());
        if matches!(frame.origin, Origin::Peer { .. }) || !self.start_online_compact_if_due() {
            self.finish_frame_reply(frame, value_raw);
            let _ = self.start_online_compact_if_due();
        } else {
            self.deferred_frames.push((frame, value_raw.to_string()));
        }
        self.dispatch_next_actor_frame(actor);
    }

    pub(super) fn stop_actor(&mut self, actor_id: ActorId) {
        self.timers.cancel_actor(actor_id);
        let actor_name = self.router.actor_name(actor_id).to_string();
        let line = format!(
            r#"{{"id":{},"op":"stop","name":{}}}"#,
            self.next,
            quoted(&actor_name)
        );
        self.chains.insert(self.next, EngineOp::StopActor);
        self.next += 1;
        self.engine_in.push_back(line);

        self.router.stop_or_reclaim(actor_id);
        let stranded = self.router.take_frames_of_actor(actor_id);
        for frame in stranded {
            self.propagate_frame_failure(
                frame,
                r#""error":"ended","reason":"stopped""#,
                "peer_ended",
            );
        }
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
        let to_name = self.router.actor_name(info.actor);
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
                actor: info.actor,
                frame,
                envelope: envelope.to_string(),
                crossing,
            },
        );
        self.next += 1;
        self.engine_in.push_back(line);
        Ok(())
    }

    pub(super) fn deliver(&mut self, frame: FrameId, envelope: &str) {
        let Some(actor) = self.router.frame(frame).map(|f| f.actor) else {
            return;
        };
        if self
            .engine
            .serializes_workflows(self.router.actor_name(actor))
            && !self.router.activate_frame(actor, frame)
        {
            self.router.queue_actor_frame(actor, frame, envelope);
        } else if self.dispatch_trigger(frame, envelope).is_err() {
            self.fail_frame(frame, "too_large");
        }
    }

    fn dispatch_trigger(&mut self, frame: FrameId, envelope: &str) -> Result<(), FrameId> {
        let crossing = match self.router.frame(frame).map(|f| &f.origin) {
            Some(Origin::Peer { tag, .. }) => Some(("peer_call", tag.clone())),
            _ => None,
        };
        self.send(frame, envelope, crossing)
    }

    pub(super) fn crossing_answer(
        &mut self,
        source: &'static str,
        frame: FrameId,
        tag: &str,
        body: &str,
        checked: bool,
    ) {
        if source == "http" && !checked {
            self.http_outbound_errors_total += 1;
        }
        if let Some(run_id) = super::kv_overlay::run_id_from_frame(frame) {
            self.codemode.push_answer(run_id, body);
            return;
        }
        if self.router.frame(frame).is_none() {
            return;
        }
        let envelope = |part: &str| format!(r#"{{"from":"{source}","tag":{tag},{part}}}"#);
        let crossing = checked.then(|| (source, tag.to_string()));
        if let Err(frame) = self.send(frame, &envelope(body), crossing) {
            if source == "http" && checked {
                self.http_outbound_errors_total += 1;
            }
            if self
                .send(frame, &envelope(r#""error":"too_large""#), None)
                .is_err()
            {
                self.fail_frame(frame, "too_large");
            }
        }
    }

    pub(super) fn answer(&mut self, frame: FrameId, tag: &str, body: &str, from_box: bool) {
        self.crossing_answer("box", frame, tag, body, from_box);
    }

    pub(super) fn peer_answer(&mut self, frame: FrameId, tag: &str, body: &str) {
        self.crossing_answer("peer", frame, tag, body, false);
    }

    pub(super) fn kill(&mut self, index: usize) {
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
            && self.log_format == listen::log::LogFormat::Plain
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
        held.cancelled.clear();
        held.consecutive_timeouts = 0;
        held.ping = None;
        let open = std::mem::take(&mut held.open);
        held.supervisor.on_death(Instant::now());
        if let Some(log) = self.conform.as_mut() {
            log.write(r#"{"instance":"Host","key":"crashed","from":"Box","payload":{}}"#);
        }
        for ask in open.into_values() {
            self.answer(ask.frame, &ask.tag, r#""error":"box_dead""#, false);
        }
        for stream in std::mem::take(&mut self.boxes[index].streams).into_values() {
            self.listen.finish_sse_stream(stream.conn_id);
        }
    }

    pub(super) fn restart_boxes(&mut self) {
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
            let Some(node_path) = self.node.as_deref() else {
                self.boxes[index].supervisor.trip_permanent();
                continue;
            };
            match spawn_box(&self.own, node_path, &self.manifest, index) {
                Ok((child, input, output, error)) => {
                    let held = &mut self.boxes[index];
                    held.child = Some(child);
                    held.input = Some(input);
                    held.output = Some(output);
                    held.error = Some(error);
                    held.alive = true;
                    self.box_restarts_total += 1;
                    listen::log::log_box_restart(self.log_format, &self.manifest.boxes[index].name);
                    if let Some(log) = self.conform.as_mut() {
                        log.write(r#"{"instance":"Host","key":"restart"}"#);
                    }
                }
                Err(_) => self.boxes[index].supervisor.trip_permanent(),
            }
        }
    }

    pub(super) fn expire_boxes(&mut self, now: Instant) {
        for index in 0..self.boxes.len() {
            let late: Vec<_> = self.boxes[index]
                .open
                .iter()
                .filter(|(_, ask)| ask.deadline <= now)
                .map(|(&id, _)| id)
                .collect();
            for id in late {
                let Some(ask) = self.boxes[index].open.remove(&id) else {
                    break;
                };
                if ask.conform_tag.is_some()
                    && let Some(log) = self.conform.as_mut()
                {
                    log.write(r#"{"instance":"Host","key":"expire"}"#);
                }
                self.answer(ask.frame, &ask.tag, r#""error":"timeout""#, false);
                self.cancel_box_call(index, id, true, now);
            }
            if self.boxes[index]
                .ping
                .is_some_and(|(_, deadline)| deadline <= now)
            {
                if let Some(log) = self.conform.as_mut() {
                    log.write(r#"{"instance":"Host","key":"pingExpired"}"#);
                }
                self.kill(index);
            }
        }
    }

    pub(super) fn expire_timers_and_streams(&mut self, now: Instant) {
        for timer in self.timers.pop_expired(now) {
            let envelope = format!(r#"{{"from":"timer","tag":{}}}"#, timer.tag);
            if self.send(timer.frame, &envelope, None).is_err() {
                self.fail_frame(timer.frame, "too_large");
            }
        }
        self.expire_box_streams(now);
        self.advance_compact_quiesce(now);
    }

    pub(super) fn next_schedule_due(&self) -> Option<Instant> {
        self.schedules
            .iter()
            .zip(&self.manifest.schedule)
            .filter(|(_, e)| self.router.is_live(e.to))
            .map(|(s, _)| s.next_due)
            .min()
    }

    pub(super) fn fire_schedules(&mut self, now: Instant) {
        for idx in 0..self.schedules.len() {
            if now < self.schedules[idx].next_due {
                continue;
            }
            if self
                .compact_quiescing
                .contains(&self.manifest.schedule[idx].to)
            {
                continue;
            }
            self.schedules[idx].next_due = now + self.manifest.schedule[idx].every;
            let actor_id = self.manifest.schedule[idx].to;
            if self.schedules[idx].in_flight
                || !self.router.is_live(actor_id)
                || !self.admit_actor_trigger(actor_id)
            {
                continue;
            }
            let tick = self.schedules[idx].next_tick;
            self.schedules[idx].next_tick += 1;
            self.schedules[idx].in_flight = true;
            self.schedule_ticks_total += 1;
            let wf_id = self.alloc_workflow();
            let frame = self.router.open_schedule_frame(idx, actor_id, wf_id);
            let sched_name = self.manifest.schedule[idx].name.clone();
            let proc_name = &self.manifest.processes[actor_id].name;
            listen::log::emit(self.log_format, "info", "schedule_tick", || {
                format!(
                    r#""schedule":{},"to":{},"tick":{tick}"#,
                    quoted(&sched_name),
                    quoted(proc_name)
                )
            });
            let envelope = format!(
                r#"{{"from":"schedule","name":{},"tick":{tick}}}"#,
                quoted(&sched_name)
            );
            self.deliver(frame, &envelope);
        }
    }

    pub(super) fn timer_call(&mut self, frame: FrameId, call: &Json) {
        self.timer_call_at(frame, call, None);
    }

    pub(super) fn timer_call_at(&mut self, frame: FrameId, call: &Json, fire_at_ms: Option<i64>) {
        let Some(actor_id) = self.router.frame(frame).map(|f| f.actor) else {
            return;
        };
        let parsed = (matches!(call.kind, Kind::Object(_)) && call.entries().len() == 2)
            .then(|| {
                let after_ms = call
                    .get("afterMs")?
                    .whole()
                    .filter(|&ms| ms <= MAX_TIMER_MS)?;
                let tag = call.get("tag").filter(|t| valid_tag(t))?;
                Some((after_ms, tag.raw))
            })
            .flatten();
        let Some((after_ms, tag_raw)) = parsed else {
            return self.fail_frame(frame, "bad_return");
        };
        if !self.router.actor_timer(&self.manifest, actor_id) {
            return self.crossing_answer("timer", frame, tag_raw, r#""error":"no_timer""#, false);
        }
        if self.timers.open_for(actor_id) >= self.manifest.waiting {
            return self.crossing_answer("timer", frame, tag_raw, r#""error":"timer_busy""#, false);
        }
        let remaining = fire_at_ms.map_or(after_ms, |at| {
            at.saturating_sub(tts_wal::kv_now_ms()).max(0) as u64
        });
        let Some(due) = Instant::now().checked_add(Duration::from_millis(remaining)) else {
            return self.fail_frame(frame, "bad_return");
        };
        self.timers
            .schedule(frame, actor_id, tag_raw.to_string(), due);
    }

    pub(super) fn ask(&mut self, frame: FrameId, ask: &Json) {
        let Some(actor_id) = self.router.frame(frame).map(|f| f.actor) else {
            return;
        };
        let parsed = (ask.entries().len() == 4)
            .then(|| {
                let name = ask.get("box")?.text()?;
                let function = ask.get("fn").filter(|v| v.text().is_some())?;
                let arguments = ask.get("args").filter(|v| v.items().is_some())?;
                let tag = ask.get("tag").filter(|t| valid_tag(t))?;
                Some((name, function.raw, arguments.raw, tag.raw))
            })
            .flatten();
        let Some((name, fn_raw, args_raw, tag_raw)) = parsed else {
            return self.fail_frame(frame, "bad_return");
        };
        let handed = self.router.actor_boxes(&self.manifest, actor_id);
        let found = handed
            .iter()
            .find(|index| self.manifest.boxes[**index].name == name);
        let Some(&index) = found else {
            return self.answer(frame, tag_raw, r#""error":"no_box""#, false);
        };
        let held = &mut self.boxes[index];
        if !held.alive {
            return self.answer(frame, tag_raw, r#""error":"box_dead""#, false);
        }
        if held.open.len() + held.streams.len() >= self.manifest.waiting {
            return self.answer(frame, tag_raw, r#""error":"box_busy""#, false);
        }
        let call = format!(r#"{{"fn":{fn_raw},"args":{args_raw}}}"#);
        if call.len() > self.manifest.line {
            return self.answer(frame, tag_raw, TOO_LARGE, false);
        }
        let Some(input) = held.input.as_mut() else {
            return self.answer(frame, tag_raw, r#""error":"box_dead""#, false);
        };
        let conform_tag = self.conform.as_mut().map(|log| {
            let ct = log.fresh_tag();
            log.write(&format!(
                r#"{{"instance":"Host","key":"ask","from":"Engine","payload":{{"tag":"{ct}"}}}}"#
            ));
            ct
        });
        framed::queue(input, Wire::Call, self.next, call.as_bytes());
        let asked = Ask {
            frame,
            tag: tag_raw.to_string(),
            conform_tag,
            deadline: Instant::now() + self.manifest.deadline,
        };
        held.open.insert(self.next, asked);
        self.next += 1;
    }

    pub(super) fn peer_call(&mut self, parent_frame: FrameId, call: &Json) {
        let Some((sender_actor, cur_depth, wf_id)) = self
            .router
            .frame(parent_frame)
            .map(|f| (f.actor, f.depth, f.workflow_id))
        else {
            return;
        };
        let parsed = (matches!(call.kind, Kind::Object(_)) && call.entries().len() == 3)
            .then(|| {
                let to = call.get("to")?.text()?;
                let msg_raw = call.get("msg")?.raw;
                let tag_raw = call.get("tag").filter(|t| valid_tag(t))?.raw;
                Some((to, msg_raw, tag_raw))
            })
            .flatten();
        let Some((to, msg_raw, tag_raw)) = parsed else {
            return self.fail_frame(parent_frame, "bad_return");
        };
        let Some(target_spec) = self
            .router
            .resolve_peer_target(&self.manifest, sender_actor, to)
        else {
            return self.peer_answer(parent_frame, tag_raw, r#""error":"no_peer""#);
        };
        let next_depth = cur_depth + 1;
        if next_depth > MAX_PEER_DEPTH {
            return self.peer_answer(parent_frame, tag_raw, r#""error":"depth_exceeded""#);
        }
        let sender_name = self.router.actor_name(sender_actor).to_string();
        let envelope = format!(
            r#"{{"from":"peer","peer":{},"msg":{msg_raw}}}"#,
            quoted(&sender_name),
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
            return self.peer_answer(parent_frame, tag_raw, r#""error":"too_large""#);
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
                        tag_raw.to_string(),
                        actor_id,
                        next_depth,
                        wf_id,
                    );
                    self.router
                        .enqueue_spawning(actor_id, child_frame, envelope);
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
                    self.engine_in.push_back(spawn_line);
                    return;
                }
            }
        };

        if self
            .router
            .has_suspended_ancestor(parent_frame, &target_actor)
        {
            return self.peer_answer(parent_frame, tag_raw, r#""error":"peer_busy""#);
        }
        let readiness = self
            .router
            .peer_readiness(target_actor, self.manifest.waiting);
        match readiness {
            PeerReadiness::Busy => {
                return self.peer_answer(parent_frame, tag_raw, r#""error":"peer_busy""#);
            }
            PeerReadiness::Ended => {
                return self.peer_answer(parent_frame, tag_raw, r#""error":"peer_ended""#);
            }
            PeerReadiness::Spawning | PeerReadiness::Live => {}
        }

        let child_frame = self.router.open_peer_frame(
            parent_frame,
            tag_raw.to_string(),
            target_actor,
            next_depth,
            wf_id,
        );
        if matches!(readiness, PeerReadiness::Spawning) {
            self.router
                .enqueue_spawning(target_actor, child_frame, envelope);
            return;
        }
        self.deliver(child_frame, &envelope);
    }

    pub(super) fn spawned_pool(&mut self, actor: ActorId, json: &Json) {
        if !self.router.is_occupied(actor) {
            return;
        }
        if matches!(json.get("ok").map(|v| &v.kind), Some(Kind::Bool(true))) {
            for (child, env) in self.router.finish_spawning(actor) {
                self.deliver(child, &env);
            }
        } else {
            let (detail, peer_err) = match json
                .get("error")
                .and_then(Json::text)
                .unwrap_or("peer_ended")
            {
                "no_memory" => (r#""error":"no_memory""#, "no_memory"),
                "invariant_violated" => (r#""error":"invariant_violated""#, "invariant_violated"),
                _ => (r#""error":"no_memory""#, "peer_ended"),
            };
            let frames = self.router.take_frames_of_actor(actor);
            self.router.reclaim_pool_actor(actor);
            frames
                .into_iter()
                .for_each(|f| self.propagate_frame_failure(f, detail, peer_err));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_kind_must_match_the_open_request_even_when_oversized() {
        let oversized = Payload::Oversized;
        for kind in [Wire::Reply, Wire::StreamStart, Wire::StreamChunk] {
            assert!(matches!(
                BoxAnswer::parse(kind, &oversized, 2),
                Some(BoxAnswer::TooLarge)
            ));
            assert_eq!(matches_request(kind, true), kind != Wire::Reply);
            assert_eq!(matches_request(kind, false), kind == Wire::Reply);
        }
        assert!(!matches_request(Wire::StreamDone, false));
        assert!(matches_request(Wire::StreamDone, true));
        assert!(matches_request(Wire::TooLarge, false));
        assert!(matches_request(Wire::TooLarge, true));
    }

    #[test]
    fn deep_payloads_must_be_valid_json_with_the_expected_single_key() {
        for (kind, key) in [
            (Wire::Reply, "reply"),
            (Wire::StreamStart, "streamStart"),
            (Wire::StreamChunk, "chunk"),
        ] {
            let valid = Payload::Bytes(format!(r#"{{"{key}":{{"deep":[[]]}}}}"#).into_bytes());
            assert!(matches!(
                BoxAnswer::parse(kind, &valid, 2),
                Some(BoxAnswer::TooLarge)
            ));
            let extra =
                Payload::Bytes(format!(r#"{{"{key}":{{"deep":[[]]}},"extra":0}}"#).into_bytes());
            assert!(BoxAnswer::parse(kind, &extra, 2).is_none());
            let invalid = Payload::Bytes(format!(r#"{{"{key}":{{"deep":[[],]}}}}"#).into_bytes());
            assert!(BoxAnswer::parse(kind, &invalid, 2).is_none());
        }
        let deep_err = Payload::Bytes(br#"{"error":[[[]]]}"#.to_vec());
        assert!(BoxAnswer::parse(Wire::Error, &deep_err, 2).is_none());
    }
}
