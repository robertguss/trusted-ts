//! Outbound capability calls (`ask`, `peer`, `http`, `timer`), frame routing, and box supervision (`contract/boxes.md` §6).

use std::env;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use super::super::json::{Json, Kind, fits, quoted};
use super::super::listen;
use super::super::listen::sse::{ParsedReply, StreamBoxSpec, parse_actor_reply, parse_sse_event};
use super::super::net::http::{self, HttpOutcome, HttpResult, HttpSpec, LiveWorkerPermit};
use super::super::net::http_cb::CircuitTransition;
use super::super::net::http_util::{
    is_header_token, is_header_value, is_reserved_header, valid_path,
};
use super::super::peer::read;
use super::super::router::{
    ActorId, Frame, FrameId, MAX_PEER_DEPTH, Origin, PeerReadiness, TargetSpec,
};
use super::super::supervise;
use super::core::{Ask, EngineOp, Host, LiveStream, PendingHttp, PostCommitAction, spawn_box};
use super::timer::MAX_TIMER_MS;

pub(super) fn valid_tag(tag: &Json) -> bool {
    match &tag.kind {
        Kind::Number(_) => true,
        Kind::String(text) => text.encode_utf16().count() <= 64,
        _ => false,
    }
}

struct ParsedHttpCall<'a> {
    origin_name: &'a str,
    method: &'a str,
    path: &'a str,
    tag_raw: &'a str,
    parse_json: bool,
    req_headers: Vec<(String, String)>,
    payload: Option<Vec<u8>>,
    default_json_ct: bool,
}

fn parse_http_call<'a>(call: &'a Json<'a>) -> Option<ParsedHttpCall<'a>> {
    const ALLOWED: [&str; 8] = [
        "origin", "method", "path", "headers", "body", "json", "parse", "tag",
    ];
    if !matches!(call.kind, Kind::Object(_))
        || call
            .entries()
            .iter()
            .any(|(k, _)| !ALLOWED.contains(&k.as_str()))
    {
        return None;
    }
    let (origin_name, method, path) = (
        call.get("origin")?.text()?,
        call.get("method")?.text()?,
        call.get("path")?.text()?,
    );
    let tag_raw = call.get("tag").filter(|t| valid_tag(t))?.raw;
    if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return None;
    }
    let parse_json = match call.get("parse").map(Json::text) {
        None | Some(Some("text")) => false,
        Some(Some("json")) => true,
        _ => return None,
    };
    let mut req_headers = Vec::new();
    if let Some(hdrs) = call.get("headers") {
        for tuple in hdrs.items()? {
            let [k, v] = tuple.items()? else { return None };
            req_headers.push((k.text()?.into(), v.text()?.into()));
        }
    }
    let has_body = !matches!(method, "GET" | "HEAD");
    let (payload, default_json_ct) = match (call.get("body"), call.get("json")) {
        (Some(b), None) if has_body => (Some(b.text()?.as_bytes().to_vec()), false),
        (None, Some(j)) if has_body => (Some(j.raw.as_bytes().to_vec()), true),
        (None, None) => (None, false),
        _ => return None,
    };
    Some(ParsedHttpCall {
        origin_name,
        method,
        path,
        tag_raw,
        parse_json,
        req_headers,
        payload,
        default_json_ct,
    })
}

impl Host {
    pub(super) fn fail_frame_detail(
        &mut self,
        frame_id: FrameId,
        caller_detail: &str,
        peer_code: &'static str,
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
                "null".into(),
                &quoted(peer_code),
                PostCommitAction::Abort {
                    detail: caller_detail.into(),
                    peer_err: peer_code,
                },
                None,
            )
        {
            self.stage_wal_effect(effect);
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
        self.fail_frame_detail(frame_id, &detail, peer_code);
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
            r#"{{"id":{call_id},"fn":{},"args":{}}}"#,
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
            input.push(&call);
            let deadline = Instant::now() + self.manifest.deadline;
            held.streams.insert(
                call_id,
                LiveStream {
                    conn_id,
                    deadline,
                    closed: false,
                },
            );
            self.next += 1;
        }
    }

    pub(super) fn handle_stream_line(&mut self, index: usize, id: u64, json: &Json) -> bool {
        if !self.boxes[index].streams.contains_key(&id) {
            return false;
        }
        let n = json.entries().len();
        if n == 2
            && json
                .get("streamStart")
                .is_some_and(|v| matches!(v.kind, Kind::Object(_)))
        {
            return true;
        }
        if n == 2
            && let Some(chunk) = json.get("chunk")
        {
            let Some(ev) = parse_sse_event(chunk) else {
                self.kill(index);
                return true;
            };
            if let Some(live) = self.boxes[index].streams.get(&id)
                && !live.closed
                && !self.listen.push_sse_event(live.conn_id, &ev)
                && let Some(live) = self.boxes[index].streams.get_mut(&id)
            {
                live.closed = true;
            }
            return true;
        }
        let done = n == 2 && matches!(json.get("done").map(|v| &v.kind), Some(Kind::Bool(true)));
        let err = json.get("error").and_then(Json::text).is_some()
            && json
                .entries()
                .iter()
                .all(|(k, _)| matches!(k.as_str(), "id" | "error" | "text"))
            && json.get("text").is_none_or(|t| t.text().is_some());
        if done || err {
            if let Some(live) = self.boxes[index].streams.remove(&id)
                && !live.closed
            {
                self.listen.finish_sse_stream(live.conn_id);
            }
            return true;
        }
        self.kill(index);
        true
    }

    fn close_box_streams(&mut self, index: usize) {
        for live in std::mem::take(&mut self.boxes[index].streams).into_values() {
            if !live.closed {
                self.listen.finish_sse_stream(live.conn_id);
            }
        }
    }

    fn expire_box_streams(&mut self, now: Instant) {
        for i in 0..self.boxes.len() {
            let late: Vec<u64> = self.boxes[i]
                .streams
                .iter()
                .filter(|(_, s)| s.deadline <= now)
                .map(|(id, _)| *id)
                .collect();
            for id in &late {
                if let Some(live) = self.boxes[i].streams.remove(id)
                    && !live.closed
                {
                    self.listen.finish_sse_stream(live.conn_id);
                }
            }
            if !late.is_empty() {
                self.kill(i);
            }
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
                self.wal
                    .as_ref()
                    .is_some_and(|w| w.needs_quiesce_snapshot(&name, compact_every))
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

    pub(super) fn queue_compact_snapshots_and_finish(&mut self) {
        let mut to_snap: Vec<(String, String, Option<u64>, u64)> = Vec::new();
        for (actor_id, name) in self.router.live_idle_actors() {
            if self.has_pending_send_for(actor_id) {
                continue;
            }
            let Some(seq) = self.wal.as_ref().and_then(|w| w.unensured_seq(&name)) else {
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
        self.compact_armed = false;
        if let Some(wal) = self.wal.as_mut() {
            match wal.prune_online() {
                Ok((ct, cs, rt, rs)) => {
                    self.wal_compactions_total += 1;
                    listen::log::emit(self.log_format, "info", "wal_compact", || {
                        format!(
                            r#""compactedTurns":{ct},"compactedSnapshots":{cs},"retainedTurns":{rt},"retainedSnapshots":{rs}"#
                        )
                    });
                }
                Err(err) => {
                    eprintln!("tts-box: {err}");
                    self.finish(1);
                }
            }
        }
        let deferred = std::mem::take(&mut self.deferred_frames);
        for (frame, val) in deferred {
            self.finish_frame_reply(frame, &val);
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

    fn http_answer(&mut self, frame: FrameId, tag: &str, body: &str, from_http: bool) {
        self.crossing_answer("http", frame, tag, body, from_http);
    }

    fn apply_breaker_transition(&self, origin_idx: usize, tr: Option<CircuitTransition>) {
        if let Some(tr) = tr {
            let (lvl, ev) = if matches!(tr, CircuitTransition::Opened) {
                ("warn", "circuit_open")
            } else {
                ("info", "circuit_closed")
            };
            let origin = &self.manifest.http[origin_idx].name;
            listen::log::emit(self.log_format, lvl, ev, || {
                format!(r#""origin":{}"#, quoted(origin))
            });
        }
    }

    fn record_http_failure(&mut self, origin_idx: usize, now: Instant) {
        let tr = self.http_breakers[origin_idx]
            .as_mut()
            .and_then(|cb| cb.on_failure(now));
        self.apply_breaker_transition(origin_idx, tr);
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
        let open = std::mem::take(&mut held.open);
        held.supervisor.on_death(Instant::now());
        if let Some(log) = self.conform.as_mut() {
            log.write(r#"{"instance":"Host","key":"crashed","from":"Box","payload":{}}"#);
        }
        for ask in open.into_values() {
            self.answer(ask.frame, &ask.tag, r#""error":"box_dead""#, false);
        }
        self.close_box_streams(index);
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

    pub(super) fn expire(&mut self) {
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
            self.record_http_failure(pending.origin, now);
            self.http_answer(pending.frame, &pending.tag, r#""error":"timeout""#, false);
        }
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
        let due = Instant::now() + Duration::from_millis(after_ms);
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
        let conform_tag = self.conform.as_mut().map(|log| {
            let ct = log.fresh_tag();
            log.write(&format!(
                r#"{{"instance":"Host","key":"ask","from":"Engine","payload":{{"tag":"{ct}"}}}}"#
            ));
            ct
        });
        let held = &mut self.boxes[index];
        if !held.alive {
            return self.answer(frame, tag_raw, r#""error":"box_dead""#, false);
        }
        if held.open.len() + held.streams.len() >= self.manifest.waiting {
            return self.answer(frame, tag_raw, r#""error":"box_busy""#, false);
        }
        let Some(input) = held.input.as_mut() else {
            return self.answer(frame, tag_raw, r#""error":"box_dead""#, false);
        };
        let call = format!(r#"{{"id":{},"fn":{fn_raw},"args":{args_raw}}}"#, self.next);
        input.push(&call);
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

    pub(super) fn http_call(&mut self, frame: FrameId, call: &Json) {
        let Some((actor_id, traceparent)) = self
            .router
            .frame(frame)
            .map(|f| (f.actor, f.traceparent.clone()))
        else {
            return;
        };
        let Some(ParsedHttpCall {
            origin_name,
            method,
            path,
            tag_raw,
            parse_json,
            mut req_headers,
            payload,
            default_json_ct,
        }) = parse_http_call(call)
        else {
            return self.fail_frame(frame, "bad_return");
        };
        self.http_outbound_requests_total += 1;
        let Some(&oid) = self
            .router
            .actor_http(&self.manifest, actor_id)
            .iter()
            .find(|&&i| self.manifest.http[i].name == origin_name)
        else {
            return self.http_answer(frame, tag_raw, r#""error":"no_origin""#, false);
        };
        if !valid_path(path) {
            return self.http_answer(frame, tag_raw, r#""error":"bad_path""#, false);
        }
        let origin = &self.manifest.http[oid];
        if req_headers.iter().any(|(k, v)| {
            !is_header_token(k)
                || !is_header_value(v)
                || is_reserved_header(k)
                || origin
                    .secret_headers
                    .iter()
                    .any(|(sk, _)| sk.eq_ignore_ascii_case(k))
        }) {
            return self.http_answer(frame, tag_raw, r#""error":"forbidden_header""#, false);
        }
        if let Some(tp) = traceparent
            && !req_headers
                .iter()
                .chain(&origin.secret_headers)
                .any(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
        {
            req_headers.push(("traceparent".into(), tp));
        }
        if self.http_counts[oid] >= self.manifest.waiting {
            return self.http_answer(frame, tag_raw, r#""error":"http_busy""#, false);
        }
        let now = Instant::now();
        if let Some(cb) = self.http_breakers[oid].as_mut()
            && !cb.allow(now)
        {
            self.http_outbound_circuit_open_total += 1;
            return self.http_answer(frame, tag_raw, r#""error":"circuit_open""#, false);
        }
        let call_id = self.next;
        self.next += 1;
        let deadline = now + origin.timeout.unwrap_or(self.manifest.deadline);
        self.http_counts[oid] += 1;
        self.http_open.insert(
            call_id,
            PendingHttp {
                frame,
                origin: oid,
                tag: tag_raw.into(),
                deadline,
                parse_json,
            },
        );
        let tls = self
            .http_tls
            .get(&oid)
            .cloned()
            .or_else(|| self.tls.clone());
        let spec = HttpSpec {
            origin_idx: oid,
            tls_gen: self.http_pool.generation(),
            https: origin.https,
            host: origin.host.clone(),
            port: origin.port,
            host_header: origin.host_header.clone(),
            allow_private: origin.allow_private,
            keep_alive: origin.keep_alive,
            retry: origin.retry,
            method: method.into(),
            path: path.into(),
            headers: req_headers,
            secret_headers: origin.secret_headers.clone(),
            body: payload,
            default_json_ct,
            deadline,
            max_body: self.manifest.line,
        };
        let (pool, done, wake) = (
            Arc::clone(&self.http_pool),
            Arc::clone(&self.http_done),
            Arc::clone(&self.http_tx),
        );
        let worker_limit = self
            .manifest
            .waiting
            .saturating_mul(self.manifest.http.len().max(1))
            .saturating_mul(4)
            .max(64);
        let spawned = LiveWorkerPermit::try_acquire(&self.http_live_workers, worker_limit)
            .and_then(|permit| {
                thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        let _permit = permit;
                        let outcome = http::execute(spec, tls.as_ref(), &pool);
                        done.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push_back((call_id, outcome));
                        // SAFETY: `wake` is an `Arc<OwnedFd>` keeping the pipe write end open across this call.
                        let _ = unsafe { libc::write(wake.as_raw_fd(), b"!".as_ptr().cast(), 1) };
                    })
                    .ok()
            });
        if spawned.is_none() {
            self.http_open.remove(&call_id);
            self.http_counts[oid] -= 1;
            self.record_http_failure(oid, Instant::now());
            self.http_answer(frame, tag_raw, r#""error":"network_error""#, false);
        }
    }

    pub(super) fn http_answered(&mut self, call_id: u64, outcome: HttpOutcome) {
        self.http_outbound_pool_reuses_total += outcome.pool_reuses;
        self.http_outbound_retries_total += outcome.retries;
        let Some(p) = self.http_open.remove(&call_id) else {
            return;
        };
        self.http_counts[p.origin] -= 1;
        let tr = self.http_breakers[p.origin]
            .as_mut()
            .and_then(|cb| cb.on_result(outcome.result.circuit_outcome(), Instant::now()));
        self.apply_breaker_transition(p.origin, tr);
        match outcome.result {
            HttpResult::Err(c) => {
                self.http_answer(p.frame, &p.tag, &format!(r#""error":"{c}""#), false)
            }
            HttpResult::Ok {
                status,
                headers,
                body,
            } => {
                let hdrs: Vec<_> = headers
                    .iter()
                    .map(|(k, v)| format!("[{},{}]", quoted(k), quoted(v)))
                    .collect();
                let body_json = if p.parse_json {
                    match Json::parse(&body, self.manifest.depth) {
                        Some(j) => j.raw.to_string(),
                        None => {
                            let err = if Json::parse(&body, 1024).is_some() {
                                r#""error":"too_large""#
                            } else {
                                r#""error":"bad_json""#
                            };
                            return self.http_answer(p.frame, &p.tag, err, false);
                        }
                    }
                } else {
                    quoted(&body)
                };
                let ok = format!(
                    r#""ok":{{"status":{status},"headers":[{}],"body":{body_json}}}"#,
                    hdrs.join(",")
                );
                self.http_answer(p.frame, &p.tag, &ok, true);
            }
        }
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
