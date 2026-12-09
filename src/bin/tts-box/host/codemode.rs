//! Verified Code Mode execution, capability brokering, and transactional KV commit/rollback (`contract/boxes.md` §7.4).

use std::time::Instant;

use tts_dx::codemode::{format_codemode_audit, format_codemode_err, format_codemode_ok};
use tts_dx::kv_overlay::KvOverlay;
use tts_vm::{EvalErrorCode, EvalResult, Step};
use tts_wal::{PendingKvOp, PendingKvOutcome, PendingWalTurn, WalCommand, kv_now_ms};

use super::super::config::PeerGrant;
use super::super::json::{Json, Kind, quoted};
use super::super::listen::http_resp::InboundCodeMode;
use super::super::listen::{InboundMcpCall, mcp_error_json, mcp_tool_result_json};
use super::super::router::{PeerReadiness, TargetSpec, valid_pool_key};
use super::core::{Ask, EngineOp, Host, PreparedKv};
use super::framed::{self, Kind as Wire};
use super::kv_overlay::{CodeModeOrigin, CodeModeRun, PendingCodeModeReply, codemode_frame};
use super::kv_seal::StoreCodec;

struct ParsedCodeModeReq<'a> {
    code: &'a str,
    input_raw: &'a str,
    fuel: Option<u64>,
    cap: Option<usize>,
}

enum CapDispatch {
    Immediate(String),
    Pending,
}

fn parse_codemode_req<'a>(
    json: &'a Json<'a>,
    allow_id: bool,
) -> Result<ParsedCodeModeReq<'a>, &'static str> {
    const ALLOWED_STDIO: [&str; 5] = ["id", "code", "input", "fuel", "cap"];
    const ALLOWED_BODY: [&str; 4] = ["code", "input", "fuel", "cap"];
    let allowed: &[&str] = if allow_id {
        &ALLOWED_STDIO
    } else {
        &ALLOWED_BODY
    };
    if !matches!(json.kind, Kind::Object(_)) {
        return Err("codemode request must be a JSON object");
    }
    if json
        .entries()
        .iter()
        .any(|(k, _)| !allowed.contains(&k.as_str()))
    {
        return Err("unknown field in codemode request");
    }
    let code = json
        .get("code")
        .and_then(Json::text)
        .ok_or("codemode request requires string field 'code'")?;
    let input_raw = json.get("input").map_or("null", |v| v.raw);
    let fuel = match json.get("fuel") {
        None => None,
        Some(v) => Some(
            v.whole()
                .filter(|&n| n >= 1 && n <= i64::MAX as u64)
                .ok_or("codemode 'fuel' must be a positive integer")?,
        ),
    };
    let cap = match json.get("cap") {
        None => None,
        Some(v) => Some(
            v.whole()
                .filter(|&n| n >= 1 && n <= tts_kernel::region::MAX_BYTES as u64)
                .ok_or("codemode 'cap' must be a positive integer within VM memory bounds")?
                as usize,
        ),
    };
    Ok(ParsedCodeModeReq {
        code,
        input_raw,
        fuel,
        cap,
    })
}

impl Host {
    pub(super) fn codemode_has_active(&self) -> bool {
        self.codemode.has_active()
    }

    fn codemode_admit(&self) -> bool {
        !self.wal_backpressured() && self.codemode.active_count() < self.manifest.waiting
    }

    pub(super) fn codemode_next_deadline(&self) -> Option<Instant> {
        self.codemode.next_deadline()
    }

    pub(super) fn drain_codemode_answers(&mut self) {
        while let Some((run_id, answer)) = self.codemode.take_answer() {
            let Some(mut run) = self.codemode.take_run(run_id) else {
                continue;
            };
            if Instant::now() >= run.deadline {
                let fuel_used = run.session.fuel_used();
                let peak_bytes = run.session.peak_bytes();
                self.finish_codemode_err(
                    run.origin,
                    &run.code,
                    "execution deadline exceeded",
                    "timeout",
                    fuel_used,
                    peak_bytes,
                    true,
                );
                continue;
            }
            let step = run.session.resume(&answer);
            self.drive_codemode_run(run_id, run, step);
        }
    }

    pub(super) fn codemode_asked(&mut self, line: Option<Vec<u8>>) {
        let Some(bytes) = line else {
            let err =
                format_codemode_err(Some("null"), "request line too large", "input", 0, 0, false);
            return self.write_stdout_line(&err);
        };
        let Some(json) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| Json::parse(s, self.manifest.depth))
        else {
            let err =
                format_codemode_err(Some("null"), "malformed JSON request", "input", 0, 0, false);
            return self.write_stdout_line(&err);
        };
        let id_raw = match json.get("id") {
            Some(v) if matches!(v.kind, Kind::Number(_) | Kind::String(_) | Kind::Null) => v.raw,
            _ => "null",
        };
        let parsed = match parse_codemode_req(&json, true) {
            Ok(p) => p,
            Err(msg) => {
                let err = format_codemode_err(Some(id_raw), msg, "input", 0, 0, false);
                return self.write_stdout_line(&err);
            }
        };
        if !self.codemode_admit() {
            let err = format_codemode_err(
                Some(id_raw),
                "too many waiting requests",
                "runtime",
                0,
                0,
                false,
            );
            return self.write_stdout_line(&err);
        }
        self.start_codemode(
            CodeModeOrigin::Stdio {
                id_raw: id_raw.to_string(),
            },
            parsed,
            None,
        );
    }

    pub(super) fn dispatch_codemode_http(&mut self, req: InboundCodeMode) {
        if !self.codemode_admit() {
            return self.listen.respond_status(req.conn_id, 503);
        }
        let origin = CodeModeOrigin::Http {
            conn_id: req.conn_id,
        };
        let Some(json) = std::str::from_utf8(&req.body)
            .ok()
            .and_then(|s| Json::parse(s, self.manifest.depth))
        else {
            let err = format_codemode_err(None, "malformed JSON request", "input", 0, 0, false);
            return self.emit_codemode_reply(origin, &err, true);
        };
        let parsed = match parse_codemode_req(&json, false) {
            Ok(p) => p,
            Err(msg) => {
                let err = format_codemode_err(None, msg, "input", 0, 0, false);
                return self.emit_codemode_reply(origin, &err, true);
            }
        };
        self.start_codemode(origin, parsed, req.traceparent);
    }

    pub(super) fn dispatch_codemode_mcp_stdio(&mut self, rpc_id: &str, args_raw: &str) {
        if !self.codemode_admit() {
            return self.write_stdout_line(&mcp_error_json(
                rpc_id,
                -32000,
                "Too many waiting requests",
            ));
        }
        let Some(json) = Json::parse(args_raw, self.manifest.depth) else {
            return self.write_stdout_line(&mcp_error_json(rpc_id, -32602, "Invalid params"));
        };
        let origin = CodeModeOrigin::McpStdio {
            rpc_id: rpc_id.to_string(),
        };
        let parsed = match parse_codemode_req(&json, false) {
            Ok(p) => p,
            Err(msg) => {
                let err = format_codemode_err(None, msg, "input", 0, 0, false);
                return self.emit_codemode_reply(origin, &err, true);
            }
        };
        self.start_codemode(origin, parsed, None);
    }

    pub(super) fn dispatch_codemode_mcp_http(&mut self, call: InboundMcpCall) {
        if !self.codemode_admit() {
            let body = mcp_error_json(&call.rpc_id, -32000, "Too many waiting requests");
            return self
                .listen
                .respond_mcp_json(call.conn_id, call.session_id.as_deref(), &body);
        }
        let Some(json) = Json::parse(&call.arguments_raw, self.manifest.depth) else {
            let body = mcp_error_json(&call.rpc_id, -32602, "Invalid params");
            return self
                .listen
                .respond_mcp_json(call.conn_id, call.session_id.as_deref(), &body);
        };
        let origin = CodeModeOrigin::McpHttp {
            conn_id: call.conn_id,
            rpc_id: call.rpc_id,
            session_id: call.session_id,
        };
        let parsed = match parse_codemode_req(&json, false) {
            Ok(p) => p,
            Err(msg) => {
                let err = format_codemode_err(None, msg, "input", 0, 0, false);
                return self.emit_codemode_reply(origin, &err, true);
            }
        };
        self.start_codemode(origin, parsed, call.traceparent);
    }

    fn start_codemode(
        &mut self,
        origin: CodeModeOrigin,
        req: ParsedCodeModeReq<'_>,
        traceparent: Option<String>,
    ) {
        let Some(compile_res) = self.codemode.compile(
            req.code,
            req.cap,
            req.fuel,
            self.manifest.depth,
            self.manifest.line,
        ) else {
            let err = format_codemode_err(
                origin.id_raw(),
                "codemode is not enabled",
                "unsupported",
                0,
                0,
                false,
            );
            return self.emit_codemode_reply(origin, &err, true);
        };
        let compiled = match compile_res {
            Ok(c) => c,
            Err(err) => {
                return self.finish_codemode_err(
                    origin,
                    req.code,
                    &err.message,
                    err.code.as_str(),
                    err.fuel_used,
                    err.peak_bytes,
                    false,
                );
            }
        };
        let mut session = compiled.session();
        let step = session.start(req.input_raw);
        let run_id = self.codemode.alloc_run_id();
        let run = CodeModeRun {
            origin,
            code: req.code.to_string(),
            traceparent,
            session,
            overlay: KvOverlay::default(),
            deadline: Instant::now() + self.manifest.deadline,
        };
        self.drive_codemode_run(run_id, run, step);
    }

    fn drive_codemode_run(&mut self, run_id: u64, mut run: CodeModeRun, mut step: Step) {
        loop {
            match step {
                Step::Returned(res) => return self.finish_codemode_ok(run, res),
                Step::Ended(err) => {
                    let rolled_back = !(err.code == EvalErrorCode::Input && err.fuel_used == 0);
                    return self.finish_codemode_err(
                        run.origin,
                        &run.code,
                        &err.message,
                        err.code.as_str(),
                        err.fuel_used,
                        err.peak_bytes,
                        rolled_back,
                    );
                }
                Step::Call { cap, args_json } => {
                    if Instant::now() >= run.deadline {
                        let fuel_used = run.session.fuel_used();
                        let peak_bytes = run.session.peak_bytes();
                        return self.finish_codemode_err(
                            run.origin,
                            &run.code,
                            "execution deadline exceeded",
                            "timeout",
                            fuel_used,
                            peak_bytes,
                            true,
                        );
                    }
                    match self.dispatch_codemode_cap(run_id, &mut run, &cap, &args_json) {
                        CapDispatch::Immediate(answer) => step = run.session.resume(&answer),
                        CapDispatch::Pending => {
                            self.codemode.park_run(run_id, run);
                            return;
                        }
                    }
                }
            }
        }
    }

    fn dispatch_codemode_cap(
        &mut self,
        run_id: u64,
        run: &mut CodeModeRun,
        cap: &str,
        args_json: &str,
    ) -> CapDispatch {
        let Some(parsed) = Json::parse(args_json, self.manifest.depth) else {
            return CapDispatch::Immediate(r#"{"error":"bad_request"}"#.into());
        };
        let Some(items) = parsed.items() else {
            return CapDispatch::Immediate(r#"{"error":"bad_request"}"#.into());
        };
        let Some(cfg) = self.codemode_cfg.clone() else {
            return CapDispatch::Immediate(r#"{"error":"denied"}"#.into());
        };
        match cap {
            "http" => {
                let [req_val] = items else {
                    return CapDispatch::Immediate(r#"{"error":"invalid_request"}"#.into());
                };
                self.http_call_codemode(
                    codemode_frame(run_id),
                    &cfg.http,
                    run.traceparent.clone(),
                    req_val,
                );
                match self.codemode.take_answer_for(run_id) {
                    Some(ans) => CapDispatch::Immediate(ans),
                    None => CapDispatch::Pending,
                }
            }
            "kv" => {
                let [req_val] = items else {
                    return CapDispatch::Immediate(r#"{"error":"bad_request"}"#.into());
                };
                self.kv_call_codemode(run_id, run, &cfg.kv, req_val)
            }
            "crypto" => {
                let [req_val] = items else {
                    return CapDispatch::Immediate(r#"{"error":"bad_request"}"#.into());
                };
                CapDispatch::Immediate(self.crypto_call_codemode(&cfg.crypto, req_val))
            }
            "ask" => {
                let [box_v, fn_v, args_v] = items else {
                    return CapDispatch::Immediate(r#"{"error":"bad_request"}"#.into());
                };
                let (Some(box_name), Some(_), Some(_)) =
                    (box_v.text(), fn_v.text(), args_v.items())
                else {
                    return CapDispatch::Immediate(r#"{"error":"bad_request"}"#.into());
                };
                self.ask_call_codemode(
                    run_id,
                    run.deadline,
                    &cfg.boxes,
                    box_name,
                    fn_v.raw,
                    args_v.raw,
                )
            }
            "peer" => {
                let [to_v, msg_v] = items else {
                    return CapDispatch::Immediate(r#"{"error":"bad_request"}"#.into());
                };
                let Some(to) = to_v.text() else {
                    return CapDispatch::Immediate(r#"{"error":"bad_request"}"#.into());
                };
                self.peer_call_codemode(run_id, &cfg.peers, to, msg_v.raw)
            }
            _ => CapDispatch::Immediate(r#"{"error":"unsupported"}"#.into()),
        }
    }

    fn kv_call_codemode(
        &mut self,
        run_id: u64,
        run: &mut CodeModeRun,
        grants: &[usize],
        req_val: &Json,
    ) -> CapDispatch {
        let prepared = self.prepare_kv_for_grants(grants, req_val, false);
        if !matches!(prepared, PreparedKv::BadReturn) {
            self.kv_ops_total += 1;
        }
        match prepared {
            PreparedKv::BadReturn => CapDispatch::Immediate(r#"{"error":"bad_request"}"#.into()),
            PreparedKv::Denied { .. } => CapDispatch::Immediate(r#"{"error":"denied"}"#.into()),
            PreparedKv::Error { code, .. } => {
                CapDispatch::Immediate(format!(r#"{{"error":"{code}"}}"#))
            }
            PreparedKv::Op(req) => {
                let now_ms = kv_now_ms();
                let Some(query) = run.overlay.needs_query(&req, now_ms) else {
                    return CapDispatch::Immediate(run.overlay.apply(&req, None, now_ms));
                };
                if self.wal.is_some() {
                    let query_id = self.next;
                    self.next += 1;
                    self.codemode.insert_kv_query(query_id, run_id, req);
                    self.submit_wal(WalCommand::QueryKv(query_id, query));
                    CapDispatch::Pending
                } else {
                    let codec = StoreCodec(self.manifest.kv.as_slice());
                    let res = self
                        .mem_kv
                        .execute(&PendingKvOp::Query(query), now_ms, &codec);
                    let fetched = self.wal_or_exit(res);
                    CapDispatch::Immediate(run.overlay.apply(&req, Some(fetched), now_ms))
                }
            }
        }
    }

    fn ask_call_codemode(
        &mut self,
        run_id: u64,
        run_deadline: Instant,
        grants: &[usize],
        box_name: &str,
        fn_raw: &str,
        args_raw: &str,
    ) -> CapDispatch {
        let Some(&index) = grants
            .iter()
            .find(|&&i| self.manifest.boxes[i].name == box_name)
        else {
            return CapDispatch::Immediate(r#"{"error":"no_box"}"#.into());
        };
        let held = &mut self.boxes[index];
        if !held.alive {
            return CapDispatch::Immediate(r#"{"error":"box_dead"}"#.into());
        }
        if held.open.len() + held.streams.len() >= self.manifest.waiting {
            return CapDispatch::Immediate(r#"{"error":"box_busy"}"#.into());
        }
        let call = format!(r#"{{"fn":{fn_raw},"args":{args_raw}}}"#);
        if call.len() > self.manifest.line {
            return CapDispatch::Immediate(r#"{"error":"too_large"}"#.into());
        }
        let Some(input) = held.input.as_mut() else {
            return CapDispatch::Immediate(r#"{"error":"box_dead"}"#.into());
        };
        let call_id = self.next;
        self.next += 1;
        framed::queue(input, Wire::Call, call_id, call.as_bytes());
        held.open.insert(
            call_id,
            Ask {
                frame: codemode_frame(run_id),
                tag: r#""cm""#.into(),
                conform_tag: None,
                deadline: (Instant::now() + self.manifest.deadline).min(run_deadline),
            },
        );
        CapDispatch::Pending
    }

    fn peer_call_codemode(
        &mut self,
        run_id: u64,
        grants: &[PeerGrant],
        to: &str,
        msg_raw: &str,
    ) -> CapDispatch {
        let target_spec = if let Some((pool_name, key)) = to.split_once(':') {
            valid_pool_key(key)
                .then(|| {
                    grants.iter().find_map(|g| match *g {
                        PeerGrant::Pool(pool) if self.manifest.pools[pool].name == pool_name => {
                            Some(TargetSpec::Pool {
                                pool,
                                full_name: to.to_string(),
                            })
                        }
                        _ => None,
                    })
                })
                .flatten()
        } else {
            grants.iter().find_map(|g| match *g {
                PeerGrant::Static(idx) if self.manifest.processes[idx].name == to => {
                    Some(TargetSpec::Static(idx))
                }
                _ => None,
            })
        };
        let Some(target_spec) = target_spec else {
            return CapDispatch::Immediate(r#"{"error":"no_peer"}"#.into());
        };
        let envelope = format!(r#"{{"from":"peer","peer":"__codemode","msg":{msg_raw}}}"#);
        let target_name = match &target_spec {
            TargetSpec::Static(idx) => self.manifest.processes[*idx].name.as_str(),
            TargetSpec::Pool { full_name, .. } => full_name.as_str(),
        };
        let probe_line = format!(
            r#"{{"id":{},"op":"send","to":{},"msg":{envelope}}}"#,
            self.next,
            quoted(target_name)
        );
        if probe_line.len() > self.manifest.line
            || Json::parse(&probe_line, self.manifest.depth).is_none()
        {
            return CapDispatch::Immediate(r#"{"error":"too_large"}"#.into());
        }
        let wf_id = self.alloc_workflow();
        let parent_frame = codemode_frame(run_id);
        let target_actor = match target_spec {
            TargetSpec::Static(idx) => idx,
            TargetSpec::Pool { pool, full_name } => {
                if let Some(existing) = self.router.lookup_any(&full_name) {
                    existing
                } else {
                    let actor_id = self.router.allocate_pool_actor(pool, full_name.clone());
                    let child_frame = self.router.open_peer_frame(
                        parent_frame,
                        r#""cm""#.into(),
                        actor_id,
                        1,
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
                    return CapDispatch::Pending;
                }
            }
        };
        let readiness = self
            .router
            .peer_readiness(target_actor, self.manifest.waiting);
        match readiness {
            PeerReadiness::Busy => {
                return CapDispatch::Immediate(r#"{"error":"peer_busy"}"#.into());
            }
            PeerReadiness::Ended => {
                return CapDispatch::Immediate(r#"{"error":"peer_ended"}"#.into());
            }
            PeerReadiness::Spawning | PeerReadiness::Live => {}
        }
        let child_frame =
            self.router
                .open_peer_frame(parent_frame, r#""cm""#.into(), target_actor, 1, wf_id);
        if matches!(readiness, PeerReadiness::Spawning) {
            self.router
                .enqueue_spawning(target_actor, child_frame, envelope);
            return CapDispatch::Pending;
        }
        self.deliver(child_frame, &envelope);
        match self.codemode.take_answer_for(run_id) {
            Some(ans) => CapDispatch::Immediate(ans),
            None => CapDispatch::Pending,
        }
    }

    pub(super) fn codemode_kv_queried(&mut self, query_id: u64, res: PendingKvOutcome) {
        let Some((run_id, req)) = self.codemode.take_kv_query(query_id) else {
            return;
        };
        let Some(mut run) = self.codemode.take_run(run_id) else {
            return;
        };
        if Instant::now() >= run.deadline {
            let fuel_used = run.session.fuel_used();
            let peak_bytes = run.session.peak_bytes();
            return self.finish_codemode_err(
                run.origin,
                &run.code,
                "execution deadline exceeded",
                "timeout",
                fuel_used,
                peak_bytes,
                true,
            );
        }
        let answer = run.overlay.apply(&req, Some(res), kv_now_ms());
        let step = run.session.resume(&answer);
        self.drive_codemode_run(run_id, run, step);
    }

    pub(super) fn codemode_committed(&mut self, commit_id: u64, committed: bool) {
        self.turns_since_compact += 1;
        let Some(pending) = self.codemode.take_commit(commit_id) else {
            return;
        };
        if committed {
            self.emit_codemode_reply(pending.origin, &pending.ok_reply, pending.ok_is_err);
        } else {
            self.emit_codemode_reply(pending.origin, &pending.fail_reply, true);
        }
        let _ = self.start_online_compact_if_due();
    }

    pub(super) fn expire_codemode(&mut self, now: Instant) {
        for run in self.codemode.take_expired(now) {
            let fuel_used = run.session.fuel_used();
            let peak_bytes = run.session.peak_bytes();
            self.finish_codemode_err(
                run.origin,
                &run.code,
                "execution deadline exceeded",
                "timeout",
                fuel_used,
                peak_bytes,
                true,
            );
        }
    }

    fn finish_codemode_ok(&mut self, run: CodeModeRun, res: EvalResult) {
        let now_ms = kv_now_ms();
        let limits: Vec<(&str, u64, u64)> = self
            .manifest
            .kv
            .iter()
            .map(|s| (s.name.as_str(), s.max_keys, s.max_total_bytes))
            .collect();
        let mutations = run.overlay.into_mutations(&limits, now_ms);
        let ok_reply = format_codemode_ok(
            run.origin.id_raw(),
            &res.result_json,
            res.fuel_used,
            res.peak_bytes,
        );
        let fail_reply = format_codemode_err(
            run.origin.id_raw(),
            "kv quota exceeded on commit",
            "runtime",
            res.fuel_used,
            res.peak_bytes,
            true,
        );
        if self.wal.is_some() {
            let (envelope_json, effect_json) = format_codemode_audit(
                run.origin.transport(),
                &run.code,
                true,
                None,
                res.fuel_used,
                res.peak_bytes,
                false,
            );
            let (_, fail_effect) = format_codemode_audit(
                run.origin.transport(),
                &run.code,
                false,
                Some("runtime"),
                res.fuel_used,
                res.peak_bytes,
                true,
            );
            let turn = PendingWalTurn {
                workflow_id: self.alloc_workflow(),
                process: "__codemode".into(),
                kind: "codemode".into(),
                cap: None,
                envelope_json,
                effect_kind: "codemode".into(),
                effect_json,
            };
            let commit_id = self.next;
            self.next += 1;
            self.codemode.insert_commit(
                commit_id,
                PendingCodeModeReply {
                    origin: run.origin,
                    ok_reply,
                    fail_reply,
                    ok_is_err: false,
                },
            );
            self.submit_wal(WalCommand::CommitCodeMode(
                commit_id,
                turn,
                mutations,
                Some(fail_effect),
            ));
            return;
        }
        if !mutations.is_empty() {
            let applied = self.mem_kv.execute(
                &PendingKvOp::Batch(mutations),
                now_ms,
                &StoreCodec(self.manifest.kv.as_slice()),
            );
            let ok = matches!(
                self.wal_or_exit(applied),
                PendingKvOutcome::BatchCommitted(true)
            );
            self.refresh_kv_bytes();
            if !ok {
                return self.emit_codemode_reply(run.origin, &fail_reply, true);
            }
        }
        self.emit_codemode_reply(run.origin, &ok_reply, false);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "records outcome metrics and audit metadata in a single atomic reply helper"
    )]
    fn finish_codemode_err(
        &mut self,
        origin: CodeModeOrigin,
        script: &str,
        error: &str,
        code_str: &str,
        fuel_used: u64,
        peak_bytes: usize,
        rolled_back: bool,
    ) {
        let reply = format_codemode_err(
            origin.id_raw(),
            error,
            code_str,
            fuel_used,
            peak_bytes,
            rolled_back,
        );
        if self.wal.is_some() {
            let (envelope_json, effect_json) = format_codemode_audit(
                origin.transport(),
                script,
                false,
                Some(code_str),
                fuel_used,
                peak_bytes,
                rolled_back,
            );
            let turn = PendingWalTurn {
                workflow_id: self.alloc_workflow(),
                process: "__codemode".into(),
                kind: "codemode".into(),
                cap: None,
                envelope_json,
                effect_kind: "codemode".into(),
                effect_json,
            };
            let commit_id = self.next;
            self.next += 1;
            self.codemode.insert_commit(
                commit_id,
                PendingCodeModeReply {
                    origin,
                    ok_reply: reply.clone(),
                    fail_reply: reply,
                    ok_is_err: true,
                },
            );
            self.submit_wal(WalCommand::CommitCodeMode(
                commit_id,
                turn,
                Vec::new(),
                None,
            ));
            return;
        }
        self.emit_codemode_reply(origin, &reply, true);
    }

    fn emit_codemode_reply(&mut self, origin: CodeModeOrigin, body: &str, is_err: bool) {
        match origin {
            CodeModeOrigin::Stdio { .. } => self.write_stdout_line(body),
            CodeModeOrigin::Http { conn_id } => {
                self.listen
                    .respond_admin(conn_id, 200, "application/json", body.as_bytes());
            }
            CodeModeOrigin::McpStdio { rpc_id } => {
                self.write_stdout_line(&mcp_tool_result_json(&rpc_id, body, is_err));
            }
            CodeModeOrigin::McpHttp {
                conn_id,
                rpc_id,
                session_id,
            } => {
                let payload = mcp_tool_result_json(&rpc_id, body, is_err);
                self.listen
                    .respond_mcp_json(conn_id, session_id.as_deref(), &payload);
            }
        }
    }
}
