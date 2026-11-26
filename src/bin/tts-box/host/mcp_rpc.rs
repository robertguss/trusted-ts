//! Caller line protocol, MCP JSON-RPC 2.0 server, WAL turn commit, and `poll` event loop (`contract/boxes.md` §6, §7).

use std::io::{Write, stdout};
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::exit;
use std::time::Instant;

use super::super::http::HttpOutcome;
use super::super::json::{Json, Kind, clipped, quoted};
use super::super::listen::{
    self, AdminRoute, InboundEvent, InboundMcpCall, InboundRequest, mcp_error_json,
    mcp_tool_result_json,
};
use super::super::peer::{Lines, read};
use super::super::router::{ActorId, ActorState, FrameId, Origin};
use super::{EngineOp, Host, Mode};

const CALLER: usize = 0;
const ENGINE: usize = 1;
const HTTP_WAKE: usize = 3;
const OUTPUT: usize = 4;
const ERROR: usize = 5;
const EACH: usize = 3;
const REAP: i32 = 5;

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

impl Host {
    pub(super) fn emit_reply(&mut self, caller: u64, value_raw: &str) {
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

    pub(super) fn emit_error_detail(&mut self, caller: u64, error_fields: &str) {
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

    fn finish(&mut self, status: i32) -> ! {
        self.listen.close_all();
        listen::log::log_shutdown(self.log_format, status);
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
        for (conn_id, rpc_id, session_id) in self.router.mcp_http_frames() {
            let body = mcp_tool_result_json(&rpc_id, r#"{"error":"engine_gone"}"#, true);
            self.listen
                .respond_mcp_json(conn_id, session_id.as_deref(), &body);
        }
        self.finish(1);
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
        self.turns_since_compact += 1;
        let should_snap = matches!(effect_kind, "reply")
            && !self.router.actor_has_other_frames(actor_id, frame_id)
            && self
                .wal
                .as_ref()
                .unwrap()
                .should_snapshot(&actor_name, self.manifest.snapshot_every);
        if should_snap {
            self.queue_snapshot(actor_name, kind_name, cap, seq);
        }
    }

    fn queue_snapshot(&mut self, process: String, kind: String, cap: Option<u64>, seq: u64) {
        let snap_line = format!(
            r#"{{"id":{},"op":"snapshot","name":{}}}"#,
            self.next,
            quoted(&process)
        );
        self.chains.insert(
            self.next,
            EngineOp::Snapshot {
                process,
                kind,
                cap,
                seq,
            },
        );
        self.next += 1;
        self.input.push(&snap_line);
    }

    fn has_pending_snapshots(&self) -> bool {
        self.chains
            .values()
            .any(|op| matches!(op, EngineOp::Snapshot { .. }))
    }

    fn has_pending_snapshot_for(&self, process: &str, target_seq: u64) -> bool {
        self.chains.values().any(|op| {
            matches!(
                op,
                EngineOp::Snapshot {
                    process: p,
                    seq,
                    ..
                } if p == process && *seq >= target_seq
            )
        })
    }

    pub(super) fn start_online_compact_if_due(&mut self) -> bool {
        let Some(compact_every) = self.manifest.compact_every else {
            return false;
        };
        if self.wal.is_none() || self.compact_armed || self.turns_since_compact < compact_every {
            return self.compact_armed;
        }
        self.turns_since_compact = 0;
        self.compact_armed = true;
        let mut to_snap: Vec<(String, String, Option<u64>, u64)> = Vec::new();
        for actor_id in 0..self.router.actors.len() {
            let actor = &self.router.actors[actor_id];
            if !actor.occupied
                || !matches!(actor.state, ActorState::Live)
                || self.router.actor_has_frames(actor_id)
            {
                continue;
            }
            let Some(seq) = self.wal.as_ref().and_then(|w| w.unensured_seq(&actor.name)) else {
                continue;
            };
            if !self.has_pending_snapshot_for(&actor.name, seq) {
                let (kind, cap) = self.router.actor_kind_and_cap(&self.manifest, actor_id);
                to_snap.push((actor.name.clone(), kind, cap, seq));
            }
        }
        for (proc_name, kind, cap, seq) in to_snap {
            self.queue_snapshot(proc_name, kind, cap, seq);
        }
        if !self.has_pending_snapshots() {
            self.finish_online_compact();
        }
        self.compact_armed
    }

    fn finish_online_compact(&mut self) {
        self.compact_armed = false;
        if let Some(wal) = self.wal.as_mut() {
            match wal.prune_online() {
                Ok((c_turns, c_snaps, r_turns, r_snaps)) => {
                    self.wal_compactions_total += 1;
                    listen::log::log_wal_compact(
                        self.log_format,
                        c_turns,
                        c_snaps,
                        r_turns,
                        r_snaps,
                    );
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
                if let Some(wal) = self.wal.as_mut() {
                    if let Some(state_val) = json.get("state") {
                        if let Err(err) =
                            wal.save_snapshot(&process, seq, &kind, cap, state_val.raw)
                        {
                            eprintln!("tts-box: {err}");
                            self.finish(1);
                        }
                    } else {
                        wal.mark_unprunable(&process);
                    }
                }
                if self.compact_armed && !self.has_pending_snapshots() {
                    self.finish_online_compact();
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
            self.fail_frame_detail(frame_id, &detail, peer_err);
            let _ = self.start_online_compact_if_due();
            return;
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
                let frame = self.router.take_frame(frame_id);
                self.stop_actor(actor_id);
                if let Some(frame) = frame {
                    if matches!(frame.origin, Origin::Peer { .. })
                        || !self.start_online_compact_if_due()
                    {
                        self.finish_frame_reply(frame, value.raw);
                        let _ = self.start_online_compact_if_due();
                    } else {
                        self.deferred_frames.push((frame, value.raw.to_string()));
                    }
                } else {
                    let _ = self.start_online_compact_if_due();
                }
            }
            [(key, value)] if key == "ask" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "ask", value.raw);
                self.log_durability_conform(&envelope);
                self.ask(frame_id, value);
                let _ = self.start_online_compact_if_due();
            }
            [(key, value)] if key == "peer" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "peer", value.raw);
                self.log_durability_conform(&envelope);
                self.peer_call(frame_id, value);
                let _ = self.start_online_compact_if_due();
            }
            [(key, value)] if key == "http" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "http", value.raw);
                self.log_durability_conform(&envelope);
                self.http_call(frame_id, value);
                let _ = self.start_online_compact_if_due();
            }
            [(key, value)] if key == "timer" => {
                self.commit_wal_turn(frame_id, actor_id, &envelope, "timer", value.raw);
                self.log_durability_conform(&envelope);
                self.timer_call(frame_id, value);
                let _ = self.start_online_compact_if_due();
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
        let frame = self
            .router
            .open_listen_frame(req.conn_id, actor_id, wf_id, req.traceparent);
        self.deliver(frame, &req.envelope);
    }

    fn dispatch_mcp_http(&mut self, call: InboundMcpCall) {
        self.mcp_calls_total += 1;
        listen::log::log_mcp_call(
            self.log_format,
            &call.tool_name,
            &call.request_id,
            call.traceparent.as_deref(),
        );
        let Some(actor_id) = self.router.lookup_static(&call.tool_name) else {
            let body = mcp_error_json(&call.rpc_id, -32602, "Unknown tool");
            return self
                .listen
                .respond_mcp_json(call.conn_id, call.session_id.as_deref(), &body);
        };
        if matches!(self.router.actors[actor_id].state, ActorState::Stopped) {
            let body = mcp_tool_result_json(
                &call.rpc_id,
                r#"{"error":"ended","reason":"stopped"}"#,
                true,
            );
            return self
                .listen
                .respond_mcp_json(call.conn_id, call.session_id.as_deref(), &body);
        }
        let wf_id = self.alloc_workflow();
        let frame = self.router.open_mcp_http_frame(
            call.conn_id,
            call.rpc_id,
            call.session_id,
            actor_id,
            wf_id,
            call.traceparent,
        );
        let envelope = format!(r#"{{"from":"caller","msg":{}}}"#, call.arguments_raw);
        self.deliver(frame, &envelope);
    }

    fn dispatch_admin(&mut self, conn_id: u64, route: AdminRoute) {
        let (live_actors, ended_actors) = self.router.actor_counts();
        let pending_workflows = self.router.pending_workflows();
        let (wal_turns, wal_snapshots) = self.wal.as_ref().map_or((0, 0), |w| w.counts());
        match route {
            AdminRoute::Healthz => {
                let live_boxes = self.boxes.iter().filter(|b| b.alive).count();
                let uptime = self.started_at.elapsed().as_secs();
                let body = format!(
                    r#"{{"ok":true,"liveActors":{live_actors},"endedActors":{ended_actors},"boxes":{live_boxes},"pendingWorkflows":{pending_workflows},"walTurns":{wal_turns},"uptimeSeconds":{uptime}}}"#
                );
                self.listen
                    .respond_admin(conn_id, 200, "application/json", body.as_bytes());
            }
            AdminRoute::Readyz => {
                let live_boxes = self.boxes.iter().filter(|b| b.alive).count();
                let expected_boxes = self.manifest.boxes.len();
                let draining = self.listen.is_draining();
                let ready = !draining && live_boxes == expected_boxes;
                let status = if ready { 200 } else { 503 };
                let body = format!(
                    r#"{{"ready":{ready},"draining":{draining},"liveActors":{live_actors},"liveBoxes":{live_boxes},"expectedBoxes":{expected_boxes}}}"#
                );
                self.listen
                    .respond_admin(conn_id, status, "application/json", body.as_bytes());
            }
            AdminRoute::Metrics => {
                let (http_reqs, http_auth_fails, http_ip_denied, http_rate_limited) =
                    self.listen.request_counters();
                let http_circuits_open = self
                    .http_breakers
                    .iter()
                    .filter(|b| b.as_ref().is_some_and(|cb| cb.is_open()))
                    .count();
                let wal_bytes = self.wal.as_ref().map_or(0, |w| w.disk_bytes());
                let body = format!(
                    "# TYPE tts_box_http_requests_total counter\n\
                     tts_box_http_requests_total {http_reqs}\n\
                     # TYPE tts_box_http_auth_failures_total counter\n\
                     tts_box_http_auth_failures_total {http_auth_fails}\n\
                     # TYPE tts_box_http_ip_denied_total counter\n\
                     tts_box_http_ip_denied_total {http_ip_denied}\n\
                     # TYPE tts_box_http_rate_limited_total counter\n\
                     tts_box_http_rate_limited_total {http_rate_limited}\n\
                     # TYPE tts_box_http_outbound_requests_total counter\n\
                     tts_box_http_outbound_requests_total {http_outbound_reqs}\n\
                     # TYPE tts_box_http_outbound_errors_total counter\n\
                     tts_box_http_outbound_errors_total {http_outbound_errs}\n\
                     # TYPE tts_box_http_outbound_pool_reuses_total counter\n\
                     tts_box_http_outbound_pool_reuses_total {http_pool_reuses}\n\
                     # TYPE tts_box_http_outbound_retries_total counter\n\
                     tts_box_http_outbound_retries_total {http_retries}\n\
                     # TYPE tts_box_http_outbound_circuit_open_total counter\n\
                     tts_box_http_outbound_circuit_open_total {http_cb_open_total}\n\
                     # TYPE tts_box_http_outbound_circuits_open gauge\n\
                     tts_box_http_outbound_circuits_open {http_circuits_open}\n\
                     # TYPE tts_box_mcp_calls_total counter\n\
                     tts_box_mcp_calls_total {mcp_calls}\n\
                     # TYPE tts_box_actors_live gauge\n\
                     tts_box_actors_live {live_actors}\n\
                     # TYPE tts_box_actors_ended gauge\n\
                     tts_box_actors_ended {ended_actors}\n\
                     # TYPE tts_box_box_restarts_total counter\n\
                     tts_box_box_restarts_total {box_restarts}\n\
                     # TYPE tts_box_pending_workflows gauge\n\
                     tts_box_pending_workflows {pending_workflows}\n\
                     # TYPE tts_box_wal_turns gauge\n\
                     tts_box_wal_turns {wal_turns}\n\
                     # TYPE tts_box_wal_snapshots gauge\n\
                     tts_box_wal_snapshots {wal_snapshots}\n\
                     # TYPE tts_box_wal_bytes gauge\n\
                     tts_box_wal_bytes {wal_bytes}\n\
                     # TYPE tts_box_wal_compactions_total counter\n\
                     tts_box_wal_compactions_total {wal_compactions}\n\
                     # TYPE tts_box_reloads_total counter\n\
                     tts_box_reloads_total {reloads}\n\
                     # TYPE tts_box_reload_failures_total counter\n\
                     tts_box_reload_failures_total {reload_failures}\n",
                    http_outbound_reqs = self.http_outbound_requests_total,
                    http_outbound_errs = self.http_outbound_errors_total,
                    http_pool_reuses = self.http_outbound_pool_reuses_total,
                    http_retries = self.http_outbound_retries_total,
                    http_cb_open_total = self.http_outbound_circuit_open_total,
                    mcp_calls = self.mcp_calls_total,
                    box_restarts = self.box_restarts_total,
                    wal_compactions = self.wal_compactions_total,
                    reloads = self.reloads_total,
                    reload_failures = self.reload_failures_total,
                );
                self.listen.respond_admin(
                    conn_id,
                    200,
                    "text/plain; version=0.0.4",
                    body.as_bytes(),
                );
            }
        }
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
                self.mcp_calls_total += 1;
                let Some(params) = json
                    .get("params")
                    .filter(|p| matches!(p.kind, Kind::Object(_)))
                else {
                    return mcp_error(rpc_id, -32602, "Invalid params");
                };
                let Some(name) = params.get("name").and_then(Json::text) else {
                    return mcp_error(rpc_id, -32602, "Invalid params");
                };
                let caller = match &mut self.mode {
                    Mode::Mcp { next_caller, .. } => {
                        let id_num = *next_caller;
                        *next_caller += 1;
                        id_num
                    }
                    Mode::Line | Mode::Serve => unreachable!(),
                };
                let req_id = format!("req-{caller}");
                listen::log::log_mcp_call(self.log_format, name, &req_id, None);
                if self.router.lookup_static(name).is_none() {
                    return mcp_error(rpc_id, -32602, "Unknown tool");
                }
                let args_raw = params.get("arguments").map_or("{}", |args| args.raw);
                if let Mode::Mcp { calls, .. } = &mut self.mode {
                    calls.insert(caller, rpc_id.to_string());
                }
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
            listen::log::log_drain(self.log_format);
            now + self.manifest.deadline
        });
        if (self.listen.active_traffic_conns() == 0 && self.router.open_frames() == 0)
            || now >= deadline
        {
            self.finish(0);
        }
    }

    pub(super) fn serve(&mut self, mut caller: Option<Lines>) -> ! {
        listen::install_signal_handlers(self.http_tx.as_raw_fd());
        let mut drain_until: Option<Instant> = None;
        let mut scratch = vec![0; 4096];
        loop {
            self.check_stop(&mut drain_until);
            if caller.is_none() && !matches!(self.mode, Mode::Serve) && !self.compact_armed {
                self.finish(0);
            }
            self.check_reload();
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
            // SAFETY: `fds` is a valid mutable slice of `pollfd` structs for the duration of `poll`.
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
            self.check_stop(&mut drain_until);
            self.check_reload();
            let ready = |index: usize| fds[index].revents != 0;
            if ready(HTTP_WAKE) {
                while matches!(read(&self.http_rx, &mut scratch), Some(n) if n > 0) {}
                let completed: Vec<(u64, HttpOutcome)> = self
                    .http_done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .drain(..)
                    .collect();
                for (call_id, outcome) in completed {
                    self.http_answered(call_id, outcome);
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
            for ev in inbound {
                match ev {
                    InboundEvent::Http(req) => self.dispatch_listen(req),
                    InboundEvent::McpCall(call) => self.dispatch_mcp_http(call),
                    InboundEvent::Admin { conn_id, route } => self.dispatch_admin(conn_id, route),
                }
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
                    caller = None;
                    if !self.compact_armed {
                        self.finish(0);
                    }
                }
            }
        }
    }
}
