//! Caller line protocol, MCP JSON-RPC 2.0 server, WAL turn commit, and `poll` event loop (`contract/boxes.md` §6, §7).

use std::fmt::Write as _;
use std::os::fd::AsRawFd;
use std::time::Instant;

use super::super::json::{Json, clipped, quoted};
use super::super::listen::{
    self, AdminRoute, InboundEvent, InboundMcpCall, InboundRequest, mcp_error_json, mcp_init_json,
    mcp_tool_result_json, parse_mcp_envelope, parse_mcp_tool_call,
};
use super::super::net::http::HttpOutcome;
use super::super::peer::{Lines, Writer, empty_poll_fd, poll_fd_opt, read};
use super::super::router::Origin;
#[cfg(target_os = "macos")]
use super::super::sandbox::seatbelt_darwin::FootprintWake;
use super::core::{
    EngineOp, Host, Mode, PendingWalEffect, PostCommitAction, PostKvAction, PreparedKv,
};

const CALLER: usize = 0;
const HTTP_WAKE: usize = 1;
const OUTPUT: usize = 2;
const ERROR: usize = 3;
const EACH: usize = 3;
const REAP: i32 = 5;
const WAL_BATCH_MAX: usize = 64;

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
    fn mcp_error(&mut self, rpc_id: &str, code: i32, message: &str) {
        self.write_stdout_line(&mcp_error_json(rpc_id, code, message));
    }

    fn fatal_desync(&mut self) -> ! {
        for caller in self.router.caller_ids() {
            self.fail(caller, "internal_error");
        }
        for conn_id in self.router.listen_conn_ids() {
            self.listen.respond_status(conn_id, 502);
        }
        for (conn_id, rpc_id, session_id) in self.router.mcp_http_frames() {
            let body = mcp_tool_result_json(&rpc_id, r#"{"error":"internal_error"}"#, true);
            self.listen
                .respond_mcp_json(conn_id, session_id.as_deref(), &body);
        }
        self.finish(1);
    }

    fn engine_in_bytes(&self) -> usize {
        self.engine_in.iter().map(String::len).sum()
    }

    fn drive_engine_once(&mut self) {
        let max_lines = self.engine.poll_lines();
        for _ in 0..max_lines {
            let Some(line) = self.engine_in.pop_front() else {
                break;
            };
            self.engine.ingest_line(line.as_bytes());
        }
        for reply in self.engine.take_replies() {
            self.replied(Some(reply));
            self.flush_deferred_inbound();
        }
        if self.engine.has_work() {
            self.engine.step_slice();
            for reply in self.engine.take_replies() {
                self.replied(Some(reply));
                self.flush_deferred_inbound();
            }
        }
        self.maybe_flush_wal_batch(Instant::now());
    }

    pub(super) fn log_durability_conform(&mut self, envelope_str: &str) {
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
            Some(step @ ("http" | "box")) => {
                if let Some(wf) = env_json.get("tag").and_then(Json::text) {
                    let epoch = dlog.epoch;
                    dlog.write(&format!(
                        r#"{{"instance":"Host","key":"stepOutcome","from":"External","payload":{{"wf":{},"step":"{step}","epoch":{epoch}}}}}"#,
                        quoted(wf)
                    ));
                }
            }
            _ => {}
        }
    }

    fn replied(&mut self, line: Option<Vec<u8>>) {
        let json = parsed(&line, self.manifest.depth);
        let id = json.as_ref().and_then(|json| json.get("id")?.whole());
        let (Some(json), Some(op)) = (json, id.and_then(|id| self.chains.remove(&id))) else {
            self.fatal_desync();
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
                self.flush_wal_batch();
                if let Some(wal) = self.wal.as_mut() {
                    if let Some(state_val) = json.get("state") {
                        let schema_hash = self.schema_hashes.get(&kind).map_or("", String::as_str);
                        if let Err(err) = wal.save_snapshot_with_schema(
                            &process,
                            seq,
                            &kind,
                            cap,
                            state_val.raw,
                            schema_hash,
                        ) {
                            eprintln!("tts-box: {err}");
                            self.finish(1);
                        }
                    } else if json.get("error").and_then(Json::text) != Some("busy") {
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
                ..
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
                            self.dispatch_next_actor_frame(actor_id);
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
                    self.dispatch_next_actor_frame(actor_id);
                    return;
                }
            }
            let reason = json.get("reason").map_or(String::new(), |reason| {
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
            if err_text == Some("ended") {
                let ended_reason = json.get("reason").and_then(Json::text).unwrap_or("error");
                if self.wal.is_some() {
                    let Some(effect) = self.make_wal_effect(
                        frame_id,
                        actor_id,
                        envelope,
                        ended_reason,
                        PostCommitAction::Ended {
                            detail: detail.clone(),
                            peer_err,
                        },
                        None,
                    ) else {
                        return;
                    };
                    self.enqueue_wal_effect(effect, true);
                    return;
                }
                self.router.mark_ended(actor_id);
                self.timers.cancel_actor(actor_id);
            }
            let failed_envelope = (err_text == Some("invariant_violated")).then_some(envelope);
            self.fail_frame_detail(frame_id, &detail, peer_err, failed_envelope);
            let _ = self.start_online_compact_if_due();
            return;
        }
        let [(key, value)] = json.get("reply").map_or(&[][..], Json::entries) else {
            return self.fail_frame(frame_id, "bad_return");
        };
        if !matches!(
            key.as_str(),
            "reply" | "stop" | "ask" | "peer" | "http" | "timer" | "kv" | "crypto"
        ) {
            return self.fail_frame(frame_id, "bad_return");
        }
        if self.wal.is_some() {
            let key = key.as_str();
            let (action, kv_op) = match key {
                "reply" => (PostCommitAction::Reply, None),
                "stop" => (PostCommitAction::Stop, None),
                "ask" => (PostCommitAction::Ask, None),
                "peer" => (PostCommitAction::Peer, None),
                "http" => (PostCommitAction::Http, None),
                "timer" => (PostCommitAction::Timer, None),
                "kv" => {
                    let (action, op) = match self.prepare_kv_call(actor_id, value) {
                        PreparedKv::BadReturn => (PostKvAction::BadReturn, None),
                        PreparedKv::Denied { tag } => (PostKvAction::Denied { tag }, None),
                        PreparedKv::Error { tag, code } => {
                            (PostKvAction::Error { tag, code }, None)
                        }
                        PreparedKv::Op(req) => (
                            PostKvAction::Apply,
                            Some(tts_wal::PendingKvOp::Request(req)),
                        ),
                    };
                    (PostCommitAction::Kv(action), op)
                }
                "crypto" => (PostCommitAction::Crypto, None),
                _ => unreachable!(),
            };
            let Some(effect) =
                self.make_wal_effect(frame_id, actor_id, envelope, value.raw, action, kv_op)
            else {
                return;
            };
            self.enqueue_wal_effect(effect, key == "stop");
            return;
        }
        self.log_durability_conform(&envelope);
        match key.as_str() {
            "reply" => return self.complete_frame(frame_id, value.raw),
            "stop" => {
                let frame = self.router.take_frame(frame_id);
                self.stop_actor(actor_id);
                self.advance_compact_quiesce(Instant::now());
                if let Some(frame) = frame {
                    if matches!(frame.origin, Origin::Peer { .. })
                        || !self.start_online_compact_if_due()
                    {
                        self.finish_frame_reply(frame, value.raw);
                    } else {
                        self.deferred_frames.push((frame, value.raw.to_string()));
                        return;
                    }
                }
            }
            "ask" => self.ask(frame_id, value),
            "peer" => self.peer_call(frame_id, value),
            "http" => self.http_call(frame_id, value),
            "timer" => self.timer_call(frame_id, value),
            "kv" => self.kv_call(frame_id, value, None),
            "crypto" => self.crypto_call(frame_id, value),
            _ => unreachable!(),
        }
        let _ = self.start_online_compact_if_due();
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
        if let (Some(id), Some(json)) = (asked, json.as_ref())
            && !deep
            && self.handle_stream_line(index, id, json)
        {
            return;
        }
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

    pub(super) fn dispatch_inbound_event(&mut self, ev: InboundEvent) {
        match ev {
            InboundEvent::Http(req) => self.dispatch_listen(req),
            InboundEvent::McpCall(call) => self.dispatch_mcp_http(call),
            InboundEvent::Admin { conn_id, route } => self.dispatch_admin(conn_id, route),
        }
    }

    pub(super) fn flush_deferred_inbound(&mut self) {
        if self.compact_armed {
            return;
        }
        let inbound = std::mem::take(&mut self.deferred_inbound);
        for ev in inbound {
            self.dispatch_inbound_event(ev);
        }
    }

    fn dispatch_listen(&mut self, req: InboundRequest) {
        let actor_id = req.to_process;
        if self.router.is_ended_or_stopped(actor_id) {
            return self.listen.respond_status(req.conn_id, 502);
        }
        if !self.admit_actor_trigger(actor_id) {
            return self.listen.respond_status(req.conn_id, 503);
        }
        let wf_id = self.alloc_workflow();
        let frame = self
            .router
            .open_listen_frame(req.conn_id, actor_id, wf_id, req.traceparent);
        self.deliver(frame, &req.envelope);
    }

    fn dispatch_mcp_http(&mut self, call: InboundMcpCall) {
        self.mcp_calls_total += 1;
        listen::log::emit(self.log_format, "info", "mcp_call", || {
            format!(
                r#""tool":{},"requestId":{}{}"#,
                quoted(&call.tool_name),
                quoted(&call.request_id),
                listen::log::traceparent_field(call.traceparent.as_deref())
            )
        });
        let Some(actor_id) = self.router.lookup_static(&call.tool_name) else {
            let body = mcp_error_json(&call.rpc_id, -32602, "Unknown tool");
            return self
                .listen
                .respond_mcp_json(call.conn_id, call.session_id.as_deref(), &body);
        };
        if self.router.is_stopped(actor_id) {
            let body = mcp_tool_result_json(
                &call.rpc_id,
                r#"{"error":"ended","reason":"stopped"}"#,
                true,
            );
            return self
                .listen
                .respond_mcp_json(call.conn_id, call.session_id.as_deref(), &body);
        }
        if !self.admit_actor_trigger(actor_id) {
            let body = mcp_error_json(&call.rpc_id, -32000, "Too many waiting requests");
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
        self.flush_wal_batch();
        let (live_actors, ended_actors) = self.router.actor_counts();
        let pending_workflows = self.router.pending_workflows();
        let (wal_turns, wal_snapshots) = self.wal.as_ref().map_or((0, 0), |w| w.counts());
        let live_boxes = self.boxes.iter().filter(|b| b.alive).count();
        match route {
            AdminRoute::Healthz => {
                let uptime = self.started_at.elapsed().as_secs();
                let body = format!(
                    r#"{{"ok":true,"liveActors":{live_actors},"endedActors":{ended_actors},"boxes":{live_boxes},"pendingWorkflows":{pending_workflows},"walTurns":{wal_turns},"uptimeSeconds":{uptime}}}"#
                );
                self.listen
                    .respond_admin(conn_id, 200, "application/json", body.as_bytes());
            }
            AdminRoute::Readyz => {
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
                let (reqs, auth_err, ip_den, rate_lim) = self.listen.request_counters();
                let (sse_active, sse_events) = self.listen.sse_metrics();
                let cb_open = self
                    .http_breakers
                    .iter()
                    .filter(|b| b.as_ref().is_some_and(|cb| cb.is_open()))
                    .count() as u64;
                let wal_bytes = self.wal.as_ref().map_or(0, |w| w.disk_bytes());
                let mut body = String::with_capacity(2048);
                let write_metrics = |out: &mut String, rows: &[(&str, u64)]| {
                    for &(suffix, val) in rows {
                        let k = if suffix.ends_with("_total") {
                            "counter"
                        } else {
                            "gauge"
                        };
                        let _ =
                            writeln!(out, "# TYPE tts_box_{suffix} {k}\ntts_box_{suffix} {val}");
                    }
                };
                write_metrics(
                    &mut body,
                    &[
                        ("http_requests_total", reqs),
                        ("http_auth_failures_total", auth_err),
                        ("http_ip_denied_total", ip_den),
                        ("http_rate_limited_total", rate_lim),
                    ],
                );
                self.listen.write_duration_prometheus(&mut body);
                self.refresh_kv_bytes();
                let h = &*self;
                write_metrics(
                    &mut body,
                    &[
                        (
                            "http_outbound_requests_total",
                            h.http_outbound_requests_total,
                        ),
                        ("http_outbound_errors_total", h.http_outbound_errors_total),
                        (
                            "http_outbound_pool_reuses_total",
                            h.http_outbound_pool_reuses_total,
                        ),
                        ("http_outbound_retries_total", h.http_outbound_retries_total),
                        (
                            "http_outbound_circuit_open_total",
                            h.http_outbound_circuit_open_total,
                        ),
                        ("http_outbound_circuits_open", cb_open),
                        ("mcp_calls_total", h.mcp_calls_total),
                        ("schedule_ticks_total", h.schedule_ticks_total),
                        ("kv_ops_total", h.kv_ops_total),
                        ("kv_bytes", h.kv_bytes),
                        ("crypto_ops_total", h.crypto_ops_total),
                        ("sse_streams_active", sse_active),
                        ("sse_events_total", sse_events),
                        ("actors_live", live_actors as u64),
                        ("actors_ended", ended_actors as u64),
                        ("box_restarts_total", h.box_restarts_total),
                        ("pending_workflows", pending_workflows as u64),
                        ("wal_turns", wal_turns),
                        ("wal_snapshots", wal_snapshots),
                        ("wal_bytes", wal_bytes),
                        ("wal_compactions_total", h.wal_compactions_total),
                        ("reloads_total", h.reloads_total),
                        ("reload_failures_total", h.reload_failures_total),
                    ],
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
        if self.router.is_stopped(actor_id) {
            return self.emit_error_detail(caller, r#""error":"ended","reason":"stopped""#);
        }
        if !self.admit_actor_trigger(actor_id) {
            return self.fail(caller, "mailbox_full");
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
            return self.write_stdout_line(r#"{"id":null,"error":"too_large"}"#);
        }
        let json = parsed(&line, self.manifest.depth);
        let id = json.as_ref().and_then(|json| json.get("id")?.whole());
        let (Some(json), Some(caller)) = (json, id) else {
            return self.write_stdout_line(r#"{"id":null,"error":"bad_request"}"#);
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
            return self.mcp_error("null", -32700, "Parse error");
        };
        let (rpc_id, method) = match parse_mcp_envelope(&json) {
            Ok(parts) => parts,
            Err((id, code, msg)) => return self.mcp_error(id, code, msg),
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
                let version = wanted
                    .filter(|&v| matches!(v, "2024-11-05" | "2025-03-26"))
                    .unwrap_or("2024-11-05");
                self.write_stdout_line(&mcp_init_json(rpc_id, version));
            }
            "ping" => self.write_stdout_line(&format!(
                r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{}}}}"#
            )),
            "tools/list" => {
                let Mode::Mcp { tools_json, .. } = &self.mode else {
                    return;
                };
                self.write_stdout_line(&format!(
                    r#"{{"jsonrpc":"2.0","id":{rpc_id},"result":{{"tools":{tools_json}}}}}"#
                ));
            }
            "tools/call" => {
                self.mcp_calls_total += 1;
                let Some((name, args_raw)) = parse_mcp_tool_call(&json) else {
                    return self.mcp_error(rpc_id, -32602, "Invalid params");
                };
                if self
                    .router
                    .lookup_static(name)
                    .is_some_and(|actor| !self.admit_actor_trigger(actor))
                {
                    return self.mcp_error(rpc_id, -32000, "Too many waiting requests");
                }
                let Mode::Mcp {
                    calls, next_caller, ..
                } = &mut self.mode
                else {
                    unreachable!();
                };
                let caller = *next_caller;
                *next_caller += 1;
                let req_id = format!("req-{caller}");
                listen::log::emit(self.log_format, "info", "mcp_call", || {
                    format!(r#""tool":{},"requestId":{}"#, quoted(name), quoted(&req_id))
                });
                if self.router.lookup_static(name).is_none() {
                    return self.mcp_error(rpc_id, -32602, "Unknown tool");
                }
                calls.insert(caller, rpc_id.to_string());
                self.dispatch_caller(caller, name, args_raw);
            }
            _ => self.mcp_error(rpc_id, -32601, "Method not found"),
        }
    }

    fn check_stop(&mut self, drain_until: &mut Option<Instant>) {
        #[cfg(target_os = "macos")]
        if self.footprint_wake.as_ref().is_some_and(FootprintWake::due) {
            self.check_box_footprints();
        }
        let stops = listen::stop_count();
        if stops == 0 {
            return;
        }
        if stops >= 2 || !matches!(self.mode, Mode::Serve) {
            self.flush_wal_batch();
            self.finish(0);
        }
        let now = Instant::now();
        let deadline = *drain_until.get_or_insert_with(|| {
            self.listen.stop_accepting();
            listen::log::emit(self.log_format, "info", "drain", String::new);
            now + self.manifest.deadline
        });
        if (self.listen.active_traffic_conns() == 0
            && self.router.open_frames() == 0
            && self.engine_in.is_empty()
            && !self.engine.has_work()
            && self.wal_batch.is_empty()
            && !self.compact_armed)
            || now >= deadline
        {
            self.flush_wal_batch();
            self.finish(0);
        }
    }

    pub(super) fn serve(&mut self, mut caller: Option<Lines>) -> ! {
        listen::install_signal_handlers(self.http_tx.as_raw_fd());
        let mut drain_until: Option<Instant> = None;
        let mut scratch = vec![0; 4096];
        loop {
            self.maybe_flush_wal_batch(Instant::now());
            self.check_stop(&mut drain_until);
            if caller.is_none() && !matches!(self.mode, Mode::Serve) && !self.compact_armed {
                self.flush_wal_batch();
                self.finish(0);
            }
            self.check_reload();
            if drain_until.is_none() {
                self.fire_schedules(Instant::now());
            }
            self.drive_engine_once();
            for index in 0..self.boxes.len() {
                if self.boxes[index]
                    .input
                    .as_mut()
                    .is_some_and(|input| !input.flush())
                {
                    self.kill(index);
                }
            }
            let room = self.engine_in_bytes() < 4 * self.manifest.line;
            let caller_pfd = caller
                .as_ref()
                .filter(|_| room && self.compact_quiescing.is_empty())
                .map_or_else(empty_poll_fd, |c| c.poll_fd(libc::POLLIN));
            let mut fds = vec![caller_pfd, poll_fd_opt(Some(&self.http_rx), libc::POLLIN)];
            for held in &self.boxes {
                fds.push(
                    held.output
                        .as_ref()
                        .map_or_else(empty_poll_fd, |o| o.poll_fd(libc::POLLIN)),
                );
                fds.push(poll_fd_opt(held.error.as_ref(), libc::POLLIN));
                fds.push(
                    held.input
                        .as_ref()
                        .map_or_else(empty_poll_fd, Writer::poll_fd_if_pending),
                );
            }
            let listen_base = fds.len();
            self.listen.push_pollfds(&mut fds);

            let now = Instant::now();
            let box_deadlines = self.boxes.iter().flat_map(|held| {
                held.open
                    .values()
                    .map(|ask| ask.deadline)
                    .chain(held.streams.values().map(|s| s.deadline))
            });
            let restart_deadlines = self
                .boxes
                .iter()
                .filter_map(|held| held.supervisor.next_due());
            let http_deadlines = self.http_open.values().map(|pending| pending.deadline);
            let timer_deadline = self.timers.next_due();
            let schedule_deadline = drain_until
                .is_none()
                .then(|| self.next_schedule_due())
                .flatten();
            let listen_deadline = self.listen.next_deadline();
            let wait = box_deadlines
                .chain(restart_deadlines)
                .chain(http_deadlines)
                .chain(timer_deadline)
                .chain(schedule_deadline)
                .chain(listen_deadline)
                .chain(self.compact_quiesce_deadline)
                .chain(self.wal_batch_deadline)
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
            let wait = if self.engine.has_work() || !self.engine_in.is_empty() {
                0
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
            let now = Instant::now();
            self.expire_boxes(now);
            self.expire_http(now);
            self.expire_timers_and_streams(now);
            self.restart_boxes();
            self.flush_deferred_inbound();
            let inbound = self.listen.drive(&fds[listen_base..], Instant::now());
            for ev in inbound {
                let defer = match &ev {
                    InboundEvent::Http(req) => self.compact_quiescing.contains(&req.to_process),
                    InboundEvent::McpCall(call) => self
                        .router
                        .lookup_static(&call.tool_name)
                        .is_some_and(|id| self.compact_quiescing.contains(&id)),
                    InboundEvent::Admin { .. } => false,
                };
                if defer {
                    self.deferred_inbound.push(ev);
                } else {
                    self.dispatch_inbound_event(ev);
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
                    self.flush_wal_batch();
                    if !self.compact_armed {
                        self.finish(0);
                    }
                }
            }
            self.flush_deferred_inbound();
        }
    }
}

impl Host {
    pub(super) fn enqueue_wal_effect(&mut self, effect: PendingWalEffect, immediate: bool) {
        self.stage_wal_effect(effect);
        if immediate
            || self.wal_batch.len() >= WAL_BATCH_MAX
            || (!self.has_any_pending_send()
                && self.engine_in.is_empty()
                && !self.engine.has_work())
        {
            self.flush_wal_batch();
        }
    }

    pub(super) fn maybe_flush_wal_batch(&mut self, now: Instant) {
        if !self.wal_batch.is_empty()
            && (self.wal_batch.len() >= WAL_BATCH_MAX
                || self.wal_batch_deadline.is_some_and(|d| now >= d)
                || (!self.has_any_pending_send()
                    && self.engine_in.is_empty()
                    && !self.engine.has_work())
                || self.compact_armed)
        {
            self.flush_wal_batch();
        }
    }

    pub(super) fn flush_wal_batch(&mut self) {
        self.wal_batch_deadline = None;
        if self.wal_batch.is_empty() {
            return;
        }
        let batch = std::mem::take(&mut self.wal_batch);
        let mut items = Vec::with_capacity(batch.len());
        let mut posts = Vec::with_capacity(batch.len());
        for effect in batch {
            items.push(effect.item);
            posts.push((effect.actor_id, effect.frame_id, effect.action));
        }
        let committed = match self
            .wal
            .as_mut()
            .expect("wal_batch requires wal")
            .commit_batch_with(&items, &super::kv_seal::StoreCodec(&self.manifest.kv))
        {
            Ok(committed) => committed,
            Err(err) => {
                eprintln!("tts-box: {err}");
                self.finish(1);
            }
        };
        if items.iter().any(|(_, op)| op.is_some()) {
            self.refresh_kv_bytes();
        }
        self.turns_since_compact += items.len() as u64;
        for (idx, ((actor_id, frame_id, action), (seq, kv_out))) in
            posts.into_iter().zip(committed).enumerate()
        {
            let turn = &items[idx].0;
            let has_later_for_actor = items[idx + 1..]
                .iter()
                .any(|(later, _)| later.process == turn.process);
            if turn.effect_kind != "ended" {
                self.log_durability_conform(&turn.envelope_json);
            }
            if matches!(turn.effect_kind.as_str(), "reply" | "abort") && !has_later_for_actor {
                let should_snap = (self.router.is_active_frame(actor_id, frame_id)
                    || !self.router.actor_has_other_frames(actor_id, frame_id))
                    && !self.has_pending_send_for(actor_id)
                    && !self.has_pending_snapshot_for(&turn.process, seq)
                    && self.wal.as_ref().is_some_and(|w| {
                        w.should_snapshot(&turn.process, self.manifest.snapshot_every)
                    });
                if should_snap {
                    self.queue_snapshot(turn.process.clone(), turn.kind.clone(), turn.cap, seq);
                }
            }
            match action {
                PostCommitAction::Abort { detail, peer_err } => {
                    self.fail_frame_detail(frame_id, &detail, peer_err, None);
                }
                PostCommitAction::Ended { detail, peer_err } => {
                    self.router.mark_ended(actor_id);
                    self.timers.cancel_actor(actor_id);
                    self.fail_frame_detail(frame_id, &detail, peer_err, None);
                    let _ = self.start_online_compact_if_due();
                }
                PostCommitAction::Reply => self.complete_frame(frame_id, &turn.effect_json),
                PostCommitAction::Stop => {
                    if let Some(frame) = self.router.take_frame(frame_id) {
                        self.stop_actor(actor_id);
                        self.advance_compact_quiesce(Instant::now());
                        if matches!(frame.origin, Origin::Peer { .. })
                            || !self.start_online_compact_if_due()
                        {
                            self.finish_frame_reply(frame, &turn.effect_json);
                            let _ = self.start_online_compact_if_due();
                        } else {
                            self.deferred_frames.push((frame, turn.effect_json.clone()));
                        }
                    }
                }
                PostCommitAction::Ask => {
                    if let Some(call) = Json::parse(&turn.effect_json, self.manifest.depth) {
                        self.ask(frame_id, &call);
                    } else {
                        self.fail_frame(frame_id, "bad_return");
                    }
                }
                PostCommitAction::Peer => {
                    if let Some(call) = Json::parse(&turn.effect_json, self.manifest.depth) {
                        self.peer_call(frame_id, &call);
                    } else {
                        self.fail_frame(frame_id, "bad_return");
                    }
                }
                PostCommitAction::Http => {
                    if let Some(call) = Json::parse(&turn.effect_json, self.manifest.depth) {
                        self.http_call(frame_id, &call);
                    } else {
                        self.fail_frame(frame_id, "bad_return");
                    }
                }
                PostCommitAction::Timer => {
                    if let Some(call) = Json::parse(&turn.effect_json, self.manifest.depth) {
                        self.timer_call(frame_id, &call);
                    } else {
                        self.fail_frame(frame_id, "bad_return");
                    }
                }
                PostCommitAction::Kv(prepared) => {
                    if !matches!(prepared, PostKvAction::BadReturn) {
                        self.kv_ops_total += 1;
                    }
                    match prepared {
                        PostKvAction::BadReturn => self.fail_frame(frame_id, "bad_return"),
                        PostKvAction::Denied { tag } => {
                            self.crossing_answer(
                                "kv",
                                frame_id,
                                &tag,
                                r#""error":"denied""#,
                                false,
                            );
                        }
                        PostKvAction::Error { tag, code } => {
                            self.crossing_answer(
                                "kv",
                                frame_id,
                                &tag,
                                &format!(r#""error":"{code}""#),
                                false,
                            );
                        }
                        PostKvAction::Apply => {
                            if let Some(tts_wal::PendingKvOutcome::Answer(answer)) = kv_out {
                                self.deliver_kv_answer(frame_id, &answer);
                            }
                        }
                    }
                }
                PostCommitAction::Crypto => {
                    if let Some(call) = Json::parse(&turn.effect_json, self.manifest.depth) {
                        self.crypto_call(frame_id, &call);
                    } else {
                        self.fail_frame(frame_id, "bad_return");
                    }
                }
            }
        }
        let _ = self.start_online_compact_if_due();
        self.flush_deferred_inbound();
    }
}
