//! Caller line protocol, MCP JSON-RPC 2.0 server, WAL turn commit, and `poll` event loop (`contract/boxes.md` §6, §7).

use std::fmt::Write as _;
use std::os::fd::AsRawFd;
use std::sync::mpsc::TryRecvError;
use std::time::Instant;

use super::super::json::{Json, quoted};
use super::super::listen::{
    self, AdminRoute, InboundEvent, InboundMcpCall, InboundRequest, mcp_error_json, mcp_init_json,
    mcp_tool_result_json, parse_mcp_envelope, parse_mcp_tool_call,
};
use super::super::net::http::HttpOutcome;
use super::super::peer::{Lines, Writer, empty_poll_fd, poll_fd_opt, read};
use super::super::router::Origin;
#[cfg(target_os = "macos")]
use super::super::sandbox::seatbelt_darwin::FootprintWake;
use super::core::{EngineOp, Fence, Host, Mode, PostCommitAction, PostKvAction, PreparedKv};
use tts_wal::{PendingKvOutcome, PendingWalTurn, SnapshotRow, WalAck, WalCommand, WalStats};

const CALLER: usize = 0;
const HTTP_WAKE: usize = 1;
const WAL_WAKE: usize = 2;
const OUTPUT: usize = 3;
const ERROR: usize = 4;
const EACH: usize = 3;
const REAP: i32 = 5;

fn parsed(line: &Option<Vec<u8>>, depth: usize) -> Option<Json<'_>> {
    let text = std::str::from_utf8(line.as_deref()?).ok()?;
    Json::parse(text, depth)
}

impl Host {
    fn mcp_error(&mut self, rpc_id: &str, code: i32, message: &str) {
        self.write_stdout_line(&mcp_error_json(rpc_id, code, message));
    }

    fn fatal_desync(&mut self) -> ! {
        if self.wal.is_some() {
            self.finish(1);
        }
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
        if self.wal_backpressured() {
            return;
        }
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
                self.handle_snapshot_reply(process, kind, cap, seq, &json);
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
                    self.enqueue_wal_effect(effect);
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
            self.enqueue_wal_effect(effect);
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

    pub(super) fn dispatch_inbound_event(&mut self, ev: InboundEvent) {
        match ev {
            InboundEvent::Http(req) => self.dispatch_listen(req),
            InboundEvent::McpCall(call) => self.dispatch_mcp_http(call),
            InboundEvent::CodeMode(req) => self.dispatch_codemode_http(req),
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
        if call.tool_name == "execute_code" && self.manifest.codemode.is_some() {
            return self.dispatch_codemode_mcp_http(call);
        }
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
        if self.wal.as_ref().is_some_and(|wal| wal.fences.len() >= 256) {
            self.listen.respond_status(conn_id, 503);
            return;
        }
        if self.wal.is_some() {
            self.wal_fence(Fence::Admin(conn_id, route));
        } else {
            self.serve_admin(conn_id, route);
        }
    }

    pub(super) fn serve_admin(&mut self, conn_id: u64, route: AdminRoute) {
        let (live_actors, ended_actors) = self.router.actor_counts();
        let pending_workflows = self.router.pending_workflows();
        let (wal_turns, wal_snapshots) = self
            .wal
            .as_ref()
            .map_or((0, 0), |w| (w.stats.wal_turns, w.stats.wal_snapshots));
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
                let wal_bytes = self.wal.as_ref().map_or(0, |w| w.stats.wal_bytes);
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
        if matches!(self.mode, Mode::Code) {
            return self.codemode_asked(line);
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
                if name == "execute_code" && self.manifest.codemode.is_some() {
                    return self.dispatch_codemode_mcp_stdio(rpc_id, args_raw);
                }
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
            self.finish_gracefully();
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
            && self.wal.as_ref().is_none_or(|w| w.effects.is_empty())
            && !self.compact_armed
            && !self.codemode_has_active())
            || now >= deadline
        {
            self.finish_gracefully();
        }
    }

    pub(super) fn serve(&mut self, mut caller: Option<Lines>) -> ! {
        listen::install_signal_handlers(self.http_tx.as_raw_fd());
        let mut drain_until: Option<Instant> = None;
        let mut scratch = vec![0; 4096];
        loop {
            self.drain_wal();
            self.check_stop(&mut drain_until);
            if caller.is_none()
                && !matches!(self.mode, Mode::Serve)
                && !self.compact_armed
                && !self.codemode_has_active()
            {
                self.finish_gracefully();
            }
            self.check_reload();
            if drain_until.is_none() {
                self.fire_schedules(Instant::now());
            }
            self.drive_engine_once();
            self.drain_codemode_answers();
            for index in 0..self.boxes.len() {
                if self.boxes[index]
                    .input
                    .as_mut()
                    .is_some_and(|input| !input.flush())
                {
                    self.kill(index);
                }
            }
            let room = !self.wal_backpressured() && self.engine_in_bytes() < 4 * self.manifest.line;
            let caller_pfd = caller
                .as_ref()
                .filter(|_| room && self.compact_quiescing.is_empty())
                .map_or_else(empty_poll_fd, |c| c.poll_fd(libc::POLLIN));
            let mut fds = vec![
                caller_pfd,
                poll_fd_opt(Some(&self.http_rx), libc::POLLIN),
                poll_fd_opt(self.wal.as_ref().map(|w| &w.wake_rx), libc::POLLIN),
            ];
            for held in &self.boxes {
                fds.push(
                    held.output
                        .as_ref()
                        .map_or_else(empty_poll_fd, |o| o.poll_fd()),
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
                    .chain(held.ping.map(|(_, when)| when))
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
                .chain(self.codemode_next_deadline())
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
            let wait = if !self.wal_backpressured()
                && (self.engine.has_work()
                    || !self.engine_in.is_empty()
                    || self.codemode.has_pending_answers())
            {
                0
            } else {
                wait
            };
            // SAFETY: `fds` is a valid mutable slice of `pollfd` structs for the duration of `poll`.
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
            self.check_stop(&mut drain_until);
            self.check_reload();
            let ready = |index: usize| fds[index].revents != 0;
            if ready(WAL_WAKE) {
                if let Some(wal) = &self.wal {
                    while matches!(read(&wal.wake_rx, &mut scratch), Some(n) if n > 0) {}
                }
                self.drain_wal();
            }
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
                    let (frames, status) = output.pull();
                    for frame in frames {
                        if self.boxes[index].alive {
                            self.answered(index, frame);
                        }
                    }
                    if status.is_err() && self.boxes[index].alive {
                        self.kill(index);
                    }
                }
            }
            let now = Instant::now();
            self.expire_codemode(now);
            self.expire_boxes(now);
            self.expire_http(now);
            self.expire_timers_and_streams(now);
            self.drain_codemode_answers();
            self.restart_boxes();
            self.flush_deferred_inbound();
            let inbound = self.listen.drive(&fds[listen_base..], Instant::now());
            self.close_disconnected_box_streams(Instant::now());
            for ev in inbound {
                let defer = match &ev {
                    InboundEvent::Http(req) => self.compact_quiescing.contains(&req.to_process),
                    InboundEvent::McpCall(call) => self
                        .router
                        .lookup_static(&call.tool_name)
                        .is_some_and(|id| self.compact_quiescing.contains(&id)),
                    InboundEvent::Admin { .. } | InboundEvent::CodeMode(_) => false,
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
                    if !self.compact_armed && !self.codemode_has_active() {
                        self.finish_gracefully();
                    }
                }
            }
            self.flush_deferred_inbound();
        }
    }

    fn check_reload(&mut self) {
        if listen::take_reload_signals() == 0 {
            return;
        }
        if self.wal.is_some() {
            self.wal_fence(Fence::Reload);
            while self
                .wal
                .as_ref()
                .is_some_and(|w| w.fences.values().any(|f| matches!(f, Fence::Reload)))
            {
                let (ack, stats) = self.wait_wal_ack();
                self.accept_wal_ack(ack, stats);
                self.drain_wal();
            }
        } else {
            self.reload();
        }
    }

    fn finish_gracefully(&mut self) -> ! {
        self.shutdown_wal();
        self.finish(0);
    }

    pub(super) fn wal_fence(&mut self, fence: Fence) {
        let id = self.next;
        self.next += 1;
        if let Some(wal) = &mut self.wal {
            wal.fences.insert(id, fence);
            self.submit_wal(WalCommand::Flush(id));
        }
    }

    pub(super) fn drain_wal(&mut self) {
        while let Some(wal) = &mut self.wal {
            match wal.replies.try_recv() {
                Ok(reply) => {
                    let (ack, stats) = self.wal_or_exit(reply);
                    self.accept_wal_ack(ack, stats);
                }
                Err(TryRecvError::Empty) => {
                    let result = wal.submit();
                    self.wal_or_exit(result);
                    break;
                }
                Err(TryRecvError::Disconnected) => {
                    self.wal_or_exit::<()>(Err("WAL writer disconnected".into()));
                    break;
                }
            }
        }
    }

    pub(super) fn shutdown_wal(&mut self) {
        let Some(wal) = &mut self.wal else { return };
        wal.shutting_down = true;
        let send = std::mem::take(&mut wal.queued)
            .into_iter()
            .chain([WalCommand::Shutdown])
            .try_for_each(|command| {
                wal.commands
                    .send(command)
                    .map_err(|_| "WAL writer disconnected during shutdown".to_owned())
            });
        self.wal_or_exit(send);
        while self.wal.is_some() {
            let (ack, stats) = self.wait_wal_ack();
            if matches!(ack, WalAck::Shutdown) {
                if let Some(wal) = self.wal.take() {
                    self.wal_or_exit(
                        wal.thread
                            .join()
                            .map_err(|_| "WAL writer panicked".to_owned()),
                    );
                }
                return;
            }
            self.accept_wal_ack(ack, stats);
        }
    }

    fn wait_wal_ack(&mut self) -> (WalAck, WalStats) {
        let wal = self.wal.as_ref().expect("WAL fence requires a writer");
        let reply = wal
            .replies
            .recv()
            .unwrap_or_else(|_| Err("WAL writer disconnected at a fence".into()));
        self.wal_or_exit(reply)
    }

    fn accept_wal_ack(&mut self, ack: WalAck, stats: WalStats) {
        self.kv_bytes = stats.kv_total_bytes;
        let Some(wal) = &mut self.wal else { return };
        wal.stats = stats;
        match ack {
            WalAck::Committed { batch_ids, results } => {
                self.turns_since_compact += results.len() as u64;
                for (id, (seq, turn, outcome)) in batch_ids.into_iter().zip(results) {
                    self.dispatch_committed(id, seq, turn, outcome);
                }
                let _ = self.start_online_compact_if_due();
                self.flush_deferred_inbound();
            }
            WalAck::Updated | WalAck::Shutdown => {}
            WalAck::Compacted(counts) => self.compacted(counts),
            WalAck::KvQueried(id, res) => self.codemode_kv_queried(id, res),
            WalAck::CodeModeCommitted { id, committed, .. } => {
                self.codemode_committed(id, committed)
            }
            WalAck::Flushed(id) => match wal.fences.remove(&id) {
                Some(Fence::Admin(conn_id, route)) => self.serve_admin(conn_id, route),
                Some(Fence::Reload) => self.reload(),
                None => {}
            },
        }
    }

    pub(super) fn handle_snapshot_reply(
        &mut self,
        process: String,
        kind: String,
        cap: Option<u64>,
        seq: u64,
        json: &Json,
    ) {
        if let Some(state) = json.get("state") {
            let now = Instant::now();
            let wall = tts_wal::kv_now_ms();
            let timers: Vec<_> = self
                .router
                .lookup_any(&process)
                .into_iter()
                .flat_map(|actor| {
                    self.timers.for_actor(actor).filter_map(|timer| {
                        let frame = self.router.frame(timer.frame)?;
                        let remaining = timer.due.saturating_duration_since(now).as_millis() as i64;
                        Some((
                            frame.workflow_id,
                            timer.tag.clone(),
                            wall.saturating_add(remaining),
                        ))
                    })
                })
                .collect();
            let cps = self.engine.inspect_cps_state(&process).and_then(|out| {
                let json = Json::parse(std::str::from_utf8(&out).ok()?, self.manifest.depth)?;
                Some(json.get("state")?.raw.to_owned())
            });
            if (timers.is_empty() && cps.is_none()) || (!timers.is_empty() && cps.is_some()) {
                self.persist_snapshot(process, kind, cap, seq, state.raw.into(), cps, timers);
            }
        } else if json.get("error").and_then(Json::text) != Some("busy") {
            if let Some(wal) = &mut self.wal {
                wal.unprunable.insert(process.clone());
            }
            self.submit_wal(WalCommand::Unprunable(process));
        }
        if self.compact_armed && !self.has_pending_snapshots() {
            self.finish_online_compact();
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "records the engine snapshot and its timer checkpoint together"
    )]
    fn persist_snapshot(
        &mut self,
        process: String,
        kind: String,
        cap: Option<u64>,
        seq: u64,
        state_json: String,
        cps_state_json: Option<String>,
        timers: Vec<(u64, String, i64)>,
    ) {
        let Some(wal) = &mut self.wal else { return };
        if wal
            .dirty
            .get(&process)
            .is_some_and(|&(dirty_seq, _)| dirty_seq == seq)
        {
            wal.dirty.remove(&process);
        }
        wal.unprunable.remove(&process);
        let schema_hash = self.schema_hashes.get(&kind).cloned().unwrap_or_default();
        self.submit_wal(WalCommand::SaveSnapshot(
            SnapshotRow {
                process,
                kind,
                cap,
                snap_seq: seq,
                state_json,
                schema_hash,
                cps_state_json,
                turn_hash: String::new(),
            },
            timers,
        ));
    }

    fn dispatch_committed(
        &mut self,
        id: u64,
        seq: u64,
        turn: PendingWalTurn,
        kv_out: Option<PendingKvOutcome>,
    ) {
        let wal = self
            .wal
            .as_mut()
            .expect("commit acknowledgment requires WAL writer");
        let Some((actor_id, frame_id, action)) = wal.effects.remove(&id) else {
            self.wal_or_exit::<()>(Err(format!("unexpected WAL commit acknowledgment {id}")));
            return;
        };
        if let Some(n) = wal.pending_actors.get_mut(&actor_id) {
            *n -= 1;
            if *n == 0 {
                wal.pending_actors.remove(&actor_id);
            }
        }
        let progress = wal.dirty.entry(turn.process.clone()).or_default();
        progress.0 = seq;
        progress.1 += 1;
        let should_snap = progress.1 >= self.manifest.snapshot_every && !wal.shutting_down;
        if turn.effect_kind != "ended" {
            self.log_durability_conform(&turn.envelope_json);
        }
        if should_snap
            && matches!(turn.effect_kind.as_str(), "reply" | "abort")
            && (self.router.is_active_frame(actor_id, frame_id)
                || !self.router.actor_has_other_frames(actor_id, frame_id))
            && !self.has_pending_send_for(actor_id)
            && !self.has_pending_snapshot_for(&turn.process, seq)
        {
            self.queue_snapshot(turn.process.clone(), turn.kind.clone(), turn.cap, seq);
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
            capability @ (PostCommitAction::Ask
            | PostCommitAction::Peer
            | PostCommitAction::Http
            | PostCommitAction::Timer
            | PostCommitAction::Crypto) => {
                let Some(call) = Json::parse(&turn.effect_json, self.manifest.depth) else {
                    return self.fail_frame(frame_id, "bad_return");
                };
                match capability {
                    PostCommitAction::Ask => self.ask(frame_id, &call),
                    PostCommitAction::Peer => self.peer_call(frame_id, &call),
                    PostCommitAction::Http => self.http_call(frame_id, &call),
                    PostCommitAction::Timer => self.timer_call(frame_id, &call),
                    PostCommitAction::Crypto => self.crypto_call(frame_id, &call),
                    _ => unreachable!(),
                }
            }
            PostCommitAction::Kv(prepared) => {
                if !matches!(prepared, PostKvAction::BadReturn) {
                    self.kv_ops_total += 1;
                }
                match prepared {
                    PostKvAction::BadReturn => self.fail_frame(frame_id, "bad_return"),
                    PostKvAction::Denied { tag } => {
                        self.crossing_answer("kv", frame_id, &tag, r#""error":"denied""#, false);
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
        }
    }

    pub(super) fn compacted(&mut self, (ct, cs, rt, rs): (u64, u64, u64, u64)) {
        self.compact_submitted = false;
        self.compact_armed = false;
        self.wal_compactions_total += 1;
        listen::log::emit(self.log_format, "info", "wal_compact", || {
            format!(
                r#""compactedTurns":{ct},"compactedSnapshots":{cs},"retainedTurns":{rt},"retainedSnapshots":{rs}"#
            )
        });
        let deferred = std::mem::take(&mut self.deferred_frames);
        for (frame, val) in deferred {
            self.finish_frame_reply(frame, &val);
        }
        self.flush_deferred_inbound();
    }
}
