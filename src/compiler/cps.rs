use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, AwaitExpression, CallExpression, Expression,
    ForOfStatement, ForStatement, ForStatementInit, ForStatementLeft, Function, Statement,
    SwitchStatement, VariableDeclaration, VariableDeclarationKind,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::AssignmentOperator;
use tts_kernel::bytecode::{self, Builtin, Op};

use super::allow::{self, Allowed, refuse, refuse_kind};
use super::cps_caps::{CapOp, CapsInfo, stmt_has_await, stmts_terminate_switch_clause};
use super::emit::{Context, Emitter, Flow, FlowKind, Scope, collect_pattern_names, declared_in};

const SLOT_STATE: u32 = 0;
const SLOT_MSG: u32 = 1;
const SLOT_WORK_STATE: u32 = 2;
const SLOT_SEQ: u32 = 3;
const SLOT_FRAMES: u32 = 4;
const SLOT_ANS: u32 = 5;
const SLOT_LOCALS: u32 = 6;
const SLOT_RESUME_K: u32 = 7;
const FIRST_USER_SLOT: u32 = 8;

pub(super) fn emit_invariant_wrapper(
    context: &mut Context<'_, '_>,
    user_inv_idx: u32,
    file_id: u32,
) -> bytecode::Function {
    let mut em = Emitter {
        context,
        code: Vec::new(),
        spans: Vec::new(),
        current_span: Span::default(),
        scopes: vec![Scope::default()],
        flows: Vec::new(),
        caps_name: None,
        slots: 1,
        most_slots: 1,
        depth: 0,
        most_depth: 0,
        nesting: 0,
    };
    let k_frames = em.context.names.intern_str("__tts_frames");
    let k_state = em.context.names.intern_str("__tts_state");

    // rawState !== null && rawState !== undefined && rawState.__tts_frames !== undefined
    em.emit(Op::Load(0));
    em.emit(Op::Null);
    em.emit(Op::Ne);
    let not_null = em.jump(Op::And);
    em.emit(Op::Load(0));
    em.emit(Op::Undefined);
    em.emit(Op::Ne);
    let not_undef = em.jump(Op::And);
    em.emit(Op::Load(0));
    em.emit(Op::Get(k_frames));
    em.emit(Op::Undefined);
    em.emit(Op::Ne);
    em.land(not_undef);
    em.land(not_null);

    let unwrapped = em.jump(Op::JumpIfNot);
    let base_depth = em.depth;
    em.emit(Op::Load(0));
    em.emit(Op::Get(k_state));
    em.emit(Op::Call(user_inv_idx));
    em.emit(Op::Return);

    em.depth = base_depth;
    em.land(unwrapped);
    em.emit(Op::Load(0));
    em.emit(Op::Call(user_inv_idx));
    em.emit(Op::Return);

    bytecode::Function {
        name: "__tts_invariant_wrap".to_string(),
        code: em.code,
        params: 1,
        slots: em.most_slots,
        frame: em.most_slots + 2 + em.most_depth,
        file: file_id,
        spans: em.spans,
    }
}

struct CpsEmitter<'a, 'c, 'n> {
    em: Emitter<'a, 'c, 'n>,
    caps_name: &'a str,
    caps_ops: &'c std::collections::BTreeSet<CapOp>,
    ask_err_keys: &'c [&'a str],
    resume_pcs: Vec<u32>,
}

impl<'a> CpsEmitter<'a, '_, '_> {
    fn emit_text_str(&mut self, s: &str) {
        self.em.emit_text_units(s.encode_utf16().collect());
    }

    fn emit_runtime_error(&mut self) {
        self.em.emit(Op::Null);
        self.em.emit(Op::Length);
        self.em.emit(Op::Return);
    }

    fn emit_unwrap_prologue(&mut self) {
        let k_frames = self.em.context.names.intern_str("__tts_frames");
        let k_state = self.em.context.names.intern_str("__tts_state");
        let k_seq = self.em.context.names.intern_str("__tts_seq");

        self.em.emit(Op::Load(SLOT_STATE));
        self.em.emit(Op::Null);
        self.em.emit(Op::Ne);
        let j1 = self.em.jump(Op::And);
        self.em.emit(Op::Load(SLOT_STATE));
        self.em.emit(Op::Undefined);
        self.em.emit(Op::Ne);
        let j2 = self.em.jump(Op::And);
        self.em.emit(Op::Load(SLOT_STATE));
        self.em.emit(Op::Get(k_frames));
        self.em.emit(Op::Undefined);
        self.em.emit(Op::Ne);
        self.em.land(j2);
        self.em.land(j1);

        let is_plain = self.em.jump(Op::JumpIfNot);
        // Wrapped suspended state: extract __tts_seq, __tts_frames, __tts_state
        self.em.emit(Op::Load(SLOT_STATE));
        self.em.emit(Op::Get(k_seq));
        self.em.emit(Op::Store(SLOT_SEQ));
        self.em.emit(Op::Load(SLOT_STATE));
        self.em.emit(Op::Get(k_frames));
        self.em.emit(Op::Store(SLOT_FRAMES));
        self.em.emit(Op::Load(SLOT_STATE));
        self.em.emit(Op::Get(k_state));
        self.em.emit(Op::Store(SLOT_STATE));
        let done_unwrap = self.em.jump(Op::Jump);

        self.em.land(is_plain);
        self.em.emit_number(0.0);
        self.em.emit(Op::Store(SLOT_SEQ));
        self.em.emit(Op::Array(0));
        self.em.emit(Op::Store(SLOT_FRAMES));

        self.em.land(done_unwrap);
        self.em.emit(Op::Load(SLOT_STATE));
        self.em.emit(Op::Store(SLOT_WORK_STATE));
    }
}

impl<'a> CpsEmitter<'a, '_, '_> {
    fn emit_answer_check_and_resume(&mut self) -> usize {
        let saved = self.em.slots;
        let from_slot = self.em.scratch_slot();
        let tag_slot = self.em.scratch_slot();
        let idx_slot = self.em.scratch_slot();
        let next_frames_slot = self.em.scratch_slot();
        let matched_slot = self.em.scratch_slot();
        let cur_frame_slot = self.em.scratch_slot();
        let out_slot = self.em.scratch_slot();

        let k_from = self.em.context.names.intern_str("from");
        let k_tag = self.em.context.names.intern_str("tag");
        let k_locals = self.em.context.names.intern_str("locals");
        let k_k = self.em.context.names.intern_str("k");
        let k_ok = self.em.context.names.intern_str("ok");
        let k_error = self.em.context.names.intern_str("error");

        self.em.emit(Op::Load(SLOT_MSG));
        self.em.emit(Op::Null);
        self.em.emit(Op::Ne);
        let j_null = self.em.jump(Op::And);
        self.em.emit(Op::Load(SLOT_MSG));
        self.em.emit(Op::Undefined);
        self.em.emit(Op::Ne);
        self.em.land(j_null);
        let not_obj = self.em.jump(Op::JumpIfNot);

        self.em.emit(Op::Load(SLOT_MSG));
        self.em.emit(Op::Get(k_from));
        self.em.emit(Op::Store(from_slot));

        let ops_vec: Vec<CapOp> = self.caps_ops.iter().copied().collect();
        let mut from_ors = Vec::new();
        for (i, op) in ops_vec.iter().enumerate() {
            self.em.emit(Op::Load(from_slot));
            self.emit_text_str(op.envelope_from());
            self.em.emit(Op::Eq);
            if i + 1 < ops_vec.len() {
                from_ors.push(self.em.jump(Op::Or));
            }
        }
        for j in from_ors {
            self.em.land(j);
        }
        let not_from = self.em.jump(Op::JumpIfNot);

        self.emit_text_str("peer");
        self.em.emit(Op::Load(SLOT_MSG));
        self.em.emit(Op::Builtin(Builtin::HasKey, 1));
        self.em.emit(Op::Not);
        let has_peer = self.em.jump(Op::JumpIfNot);

        self.em.emit(Op::Load(SLOT_MSG));
        self.em.emit(Op::Get(k_tag));
        self.em.emit(Op::Store(tag_slot));
        self.em.emit(Op::Load(tag_slot));
        self.em.emit(Op::Undefined);
        self.em.emit(Op::Ne);
        let j_tundef = self.em.jump(Op::And);
        self.em.emit(Op::Undefined);
        self.em.emit(Op::Load(tag_slot));
        self.em.emit(Op::Builtin(Builtin::JsonStringify, 1));
        self.em.emit(Op::Receiver);
        self.emit_text_str("\"");
        self.em.emit(Op::Builtin(Builtin::StartsWith, 1));
        self.em.land(j_tundef);
        let not_str_tag = self.em.jump(Op::JumpIfNot);

        // Find and remove matching frame by tag
        self.em.emit_number(0.0);
        self.em.emit(Op::Store(idx_slot));
        self.em.emit(Op::Array(0));
        self.em.emit(Op::Store(next_frames_slot));
        self.em.emit(Op::Undefined);
        self.em.emit(Op::Store(matched_slot));

        let loop_head = self.em.code.len() as u32;
        self.em.emit(Op::Load(idx_slot));
        self.em.emit(Op::Load(SLOT_FRAMES));
        self.em.emit(Op::Length);
        self.em.emit(Op::Lt);
        let loop_done = self.em.jump(Op::JumpIfNot);

        self.em.emit(Op::Load(SLOT_FRAMES));
        self.em.emit(Op::Load(idx_slot));
        self.em.emit(Op::Index);
        self.em.emit(Op::Store(cur_frame_slot));

        self.em.emit(Op::Load(matched_slot));
        self.em.emit(Op::Undefined);
        self.em.emit(Op::Eq);
        let jm = self.em.jump(Op::And);
        self.em.emit(Op::Load(cur_frame_slot));
        self.em.emit(Op::Get(k_tag));
        self.em.emit(Op::Load(tag_slot));
        self.em.emit(Op::Eq);
        self.em.land(jm);
        let no_match = self.em.jump(Op::JumpIfNot);

        self.em.emit(Op::Load(cur_frame_slot));
        self.em.emit(Op::Store(matched_slot));
        let skip_push = self.em.jump(Op::Jump);

        self.em.land(no_match);
        self.em.emit(Op::Load(next_frames_slot));
        self.em.emit(Op::Receiver);
        self.em.emit(Op::Load(cur_frame_slot));
        self.em.emit(Op::Push);
        self.em.emit(Op::Pop);

        self.em.land(skip_push);
        self.em.emit(Op::Load(idx_slot));
        self.em.emit_number(1.0);
        self.em.emit(Op::Add);
        self.em.emit(Op::Store(idx_slot));
        self.em.emit(Op::Jump(loop_head));

        self.em.land(loop_done);
        self.em.emit(Op::Load(matched_slot));
        self.em.emit(Op::Undefined);
        self.em.emit(Op::Eq);
        let ok_match = self.em.jump(Op::JumpIfNot);
        let d0 = self.em.depth;
        self.emit_runtime_error();
        self.em.depth = d0;
        self.em.land(ok_match);

        self.em.emit(Op::Load(next_frames_slot));
        self.em.emit(Op::Store(SLOT_FRAMES));
        self.em.emit(Op::Load(matched_slot));
        self.em.emit(Op::Get(k_locals));
        self.em.emit(Op::Store(SLOT_LOCALS));
        self.em.emit(Op::Load(matched_slot));
        self.em.emit(Op::Get(k_k));
        self.em.emit(Op::Store(SLOT_RESUME_K));

        // Strip `from` and `tag` into `SLOT_ANS`
        self.em.emit(Op::Load(from_slot));
        self.emit_text_str("timer");
        self.em.emit(Op::Eq);
        let not_timer = self.em.jump(Op::JumpIfNot);

        self.emit_text_str("error");
        self.em.emit(Op::Load(SLOT_MSG));
        self.em.emit(Op::Builtin(Builtin::HasKey, 1));
        let timer_ok = self.em.jump(Op::JumpIfNot);
        self.em.emit(Op::Load(SLOT_MSG));
        self.em.emit(Op::Get(k_error));
        let err_shape = self.em.intern_shape(vec![k_error]);
        self.em.emit(Op::Object(err_shape));
        self.em.emit(Op::Store(SLOT_ANS));
        let timer_done = self.em.jump(Op::Jump);

        self.em.land(timer_ok);
        self.em.emit(Op::True);
        let ok_shape = self.em.intern_shape(vec![k_ok]);
        self.em.emit(Op::Object(ok_shape));
        self.em.emit(Op::Store(SLOT_ANS));
        self.em.land(timer_done);
        let after_strip = self.em.jump(Op::Jump);

        self.em.land(not_timer);
        self.emit_text_str("ok");
        self.em.emit(Op::Load(SLOT_MSG));
        self.em.emit(Op::Builtin(Builtin::HasKey, 1));
        let is_err = self.em.jump(Op::JumpIfNot);
        self.em.emit(Op::Load(SLOT_MSG));
        self.em.emit(Op::Get(k_ok));
        let ok_shape2 = self.em.intern_shape(vec![k_ok]);
        self.em.emit(Op::Object(ok_shape2));
        self.em.emit(Op::Store(SLOT_ANS));
        let ok_done = self.em.jump(Op::Jump);

        self.em.land(is_err);
        let empty_shape = self.em.intern_shape(Vec::new());
        self.em.emit(Op::Object(empty_shape));
        self.em.emit(Op::Store(out_slot));
        let mut err_keys: Vec<&str> = self.ask_err_keys.to_vec();
        if !err_keys.contains(&"error") {
            err_keys.insert(0, "error");
        }
        for ek in err_keys {
            self.emit_text_str(ek);
            self.em.emit(Op::Load(SLOT_MSG));
            self.em.emit(Op::Builtin(Builtin::HasKey, 1));
            let skip_ek = self.em.jump(Op::JumpIfNot);
            let k_id = self.em.context.names.intern_str(ek);
            self.em.emit(Op::Load(out_slot));
            self.em.emit(Op::Load(SLOT_MSG));
            self.em.emit(Op::Get(k_id));
            self.em.emit(Op::Set(k_id));
            self.em.land(skip_ek);
        }
        self.em.emit(Op::Load(out_slot));
        self.em.emit(Op::Store(SLOT_ANS));

        self.em.land(ok_done);
        self.em.land(after_strip);

        self.em.slots = saved;
        let to_dispatch = self.em.jump(Op::Jump);

        self.em.land(not_obj);
        self.em.land(not_from);
        self.em.land(has_peer);
        self.em.land(not_str_tag);
        to_dispatch
    }
}

impl<'a> CpsEmitter<'a, '_, '_> {
    fn parse_await_call(
        &self,
        aw: &'a AwaitExpression<'a>,
    ) -> Allowed<(CapOp, &'a CallExpression<'a>)> {
        let Expression::CallExpression(call) = &aw.argument else {
            return refuse(
                aw.span,
                "await is only allowed on a direct caps.<op>(...) capability call",
            );
        };
        if call.optional || call.type_arguments.is_some() {
            return refuse(
                call.span,
                "optional calls and type arguments on caps are not allowed",
            );
        }
        let Expression::StaticMemberExpression(mem) = &call.callee else {
            return refuse(
                call.callee.span(),
                "await is only allowed on caps.<op>(...)",
            );
        };
        if mem.optional {
            return refuse(mem.span, "optional chaining on caps is not allowed");
        }
        let Expression::Identifier(recv) = &mem.object else {
            return refuse(mem.object.span(), "await is only allowed on caps.<op>(...)");
        };
        if recv.name.as_str() != self.caps_name {
            return refuse(
                recv.span,
                format!("await receiver must be {}", self.caps_name),
            );
        }
        let op_str = mem.property.name.as_str();
        let Some(cap_op) = CapOp::parse(op_str) else {
            return refuse(
                mem.property.span,
                format!("{op_str} is not a valid Caps capability"),
            );
        };
        if !self.caps_ops.contains(&cap_op) {
            return refuse(
                mem.property.span,
                format!("capability {op_str} is not declared in Caps"),
            );
        }
        if call.arguments.len() != cap_op.arity() {
            return refuse(
                call.span,
                format!(
                    "caps.{op_str} requires exactly {} argument(s)",
                    cap_op.arity()
                ),
            );
        }
        for arg in &call.arguments {
            if arg.as_expression().is_none() {
                return refuse_kind(arg);
            }
        }
        Ok((cap_op, call))
    }

    fn emit_await_suspend(&mut self, aw: &'a AwaitExpression<'a>) -> Allowed<()> {
        let (cap_op, call) = self.parse_await_call(aw)?;
        let live_slots = self.em.slots;

        // Evaluate arguments left-to-right into temporary scratch slots before suspending
        let mut arg_slots = Vec::with_capacity(call.arguments.len());
        for arg in &call.arguments {
            let expr = arg.as_expression().unwrap();
            self.em.expression(expr)?;
            let s = self.em.scratch_slot();
            self.em.emit(Op::Store(s));
            arg_slots.push(s);
        }

        let tag_slot = self.em.scratch_slot();
        let eff_slot = self.em.scratch_slot();

        // __seq += 1; tag = "__k" + __seq
        self.em.emit(Op::Load(SLOT_SEQ));
        self.em.emit_number(1.0);
        self.em.emit(Op::Add);
        self.em.emit(Op::Store(SLOT_SEQ));
        self.emit_text_str("__k");
        self.em.emit(Op::Load(SLOT_SEQ));
        self.em.emit(Op::Add);
        self.em.emit(Op::Store(tag_slot));

        let k_tag = self.em.context.names.intern_str("tag");
        match cap_op {
            CapOp::Ask => {
                let k_box = self.em.context.names.intern_str("box");
                let k_fn = self.em.context.names.intern_str("fn");
                let k_args = self.em.context.names.intern_str("args");
                let k_ask = self.em.context.names.intern_str("ask");
                self.em.emit(Op::Load(arg_slots[0]));
                self.em.emit(Op::Load(arg_slots[1]));
                self.em.emit(Op::Load(arg_slots[2]));
                self.em.emit(Op::Load(tag_slot));
                let inner_sh = self.em.intern_shape(vec![k_box, k_fn, k_args, k_tag]);
                self.em.emit(Op::Object(inner_sh));
                let outer_sh = self.em.intern_shape(vec![k_ask]);
                self.em.emit(Op::Object(outer_sh));
            }
            CapOp::Peer => {
                let k_to = self.em.context.names.intern_str("to");
                let k_msg = self.em.context.names.intern_str("msg");
                let k_peer = self.em.context.names.intern_str("peer");
                self.em.emit(Op::Load(arg_slots[0]));
                self.em.emit(Op::Load(arg_slots[1]));
                self.em.emit(Op::Load(tag_slot));
                let inner_sh = self.em.intern_shape(vec![k_to, k_msg, k_tag]);
                self.em.emit(Op::Object(inner_sh));
                let outer_sh = self.em.intern_shape(vec![k_peer]);
                self.em.emit(Op::Object(outer_sh));
            }
            CapOp::Http => {
                let k_http = self.em.context.names.intern_str("http");
                let req_obj_slot = self.em.scratch_slot();
                let empty_sh = self.em.intern_shape(Vec::new());
                self.em.emit(Op::Object(empty_sh));
                self.em.emit(Op::Load(arg_slots[0]));
                self.em.emit(Op::Builtin(Builtin::ObjAssign, 1));
                self.em.emit(Op::Store(req_obj_slot));
                self.em.emit(Op::Load(req_obj_slot));
                self.em.emit(Op::Load(tag_slot));
                self.em.emit(Op::Set(k_tag));
                self.em.emit(Op::Load(req_obj_slot));
                let outer_sh = self.em.intern_shape(vec![k_http]);
                self.em.emit(Op::Object(outer_sh));
            }
            CapOp::Timer => {
                let k_after = self.em.context.names.intern_str("afterMs");
                let k_timer = self.em.context.names.intern_str("timer");
                self.em.emit(Op::Load(arg_slots[0]));
                self.em.emit(Op::Load(tag_slot));
                let inner_sh = self.em.intern_shape(vec![k_after, k_tag]);
                self.em.emit(Op::Object(inner_sh));
                let outer_sh = self.em.intern_shape(vec![k_timer]);
                self.em.emit(Op::Object(outer_sh));
            }
        }
        self.em.emit(Op::Store(eff_slot));

        // Capture live slots: [SLOT_STATE, SLOT_MSG, SLOT_WORK_STATE, FIRST_USER_SLOT .. live_slots]
        let mut captured: Vec<u32> = vec![SLOT_STATE, SLOT_MSG, SLOT_WORK_STATE];
        for s in FIRST_USER_SLOT..live_slots {
            captured.push(s);
        }
        for &s in &captured {
            self.em.emit(Op::Load(s));
        }
        self.em.emit(Op::Array(captured.len() as u32));
        let locals_arr_slot = self.em.scratch_slot();
        self.em.emit(Op::Store(locals_arr_slot));

        let k_id = (self.resume_pcs.len() + 1) as u32;
        let k_k = self.em.context.names.intern_str("k");
        let k_locals = self.em.context.names.intern_str("locals");
        self.em.emit(Op::Load(tag_slot));
        self.em.emit_number(f64::from(k_id));
        self.em.emit(Op::Load(locals_arr_slot));
        let frame_sh = self.em.intern_shape(vec![k_tag, k_k, k_locals]);
        self.em.emit(Op::Object(frame_sh));
        let frame_obj_slot = self.em.scratch_slot();
        self.em.emit(Op::Store(frame_obj_slot));

        self.em.emit(Op::Load(SLOT_FRAMES));
        self.em.emit(Op::Receiver);
        self.em.emit(Op::Load(frame_obj_slot));
        self.em.emit(Op::Push);
        self.em.emit(Op::Pop);

        let k_wstate = self.em.context.names.intern_str("__tts_state");
        let k_wseq = self.em.context.names.intern_str("__tts_seq");
        let k_wframes = self.em.context.names.intern_str("__tts_frames");
        self.em.emit(Op::Load(SLOT_WORK_STATE));
        self.em.emit(Op::Load(SLOT_SEQ));
        self.em.emit(Op::Load(SLOT_FRAMES));
        let wrap_sh = self.em.intern_shape(vec![k_wstate, k_wseq, k_wframes]);
        self.em.emit(Op::Object(wrap_sh));
        self.em.emit(Op::Load(eff_slot));
        self.em.emit(Op::Array(2));
        let suspend_pc = self.em.code.len() as u32;
        self.em.emit(Op::Return);

        self.em.slots = live_slots;
        let resume_pc = self.em.code.len() as u32;
        self.resume_pcs.push(resume_pc);

        for (idx, &s) in captured.iter().enumerate() {
            self.em.emit(Op::Load(SLOT_LOCALS));
            self.em.emit_number(idx as f64);
            self.em.emit(Op::Index);
            self.em.emit(Op::Store(s));
        }
        let after_restore_pc = self.em.code.len() as u32;
        if let Some(sites) = self.em.context.await_sites.as_mut() {
            sites.push(super::loop_meta::AwaitSiteMeta {
                fn_id: self.em.context.cur_fn_id,
                suspend_pc,
                after_restore_pc,
                op_name: cap_op.as_str(),
            });
        }
        Ok(())
    }

    fn emit_terminal_return(&mut self, arg: Option<&'a Expression<'a>>) -> Allowed<()> {
        let Some(value) = arg else {
            self.emit_runtime_error();
            return Ok(());
        };
        let saved = self.em.slots;
        self.em.expression(value)?;
        let ret_slot = self.em.scratch_slot();
        self.em.emit(Op::Store(ret_slot));

        // Verify `Array.isArray(ret_slot)` (non-arrays end with `error`, never `unsupported`)
        self.em.emit(Op::Load(ret_slot));
        self.em.emit(Op::Receiver);
        self.em.emit_number(0.0);
        self.em.emit_number(0.0);
        self.em.emit(Op::Builtin(Builtin::Slice, 2));
        self.em.emit(Op::Receiver);
        self.em.emit(Op::Builtin(Builtin::Pop, 0));
        self.em.emit(Op::Pop);

        self.em.emit(Op::Load(SLOT_FRAMES));
        self.em.emit(Op::Length);
        self.em.emit_number(0.0);
        self.em.emit(Op::Eq);
        let still_open = self.em.jump(Op::JumpIfNot);
        let d0 = self.em.depth;
        self.em.emit(Op::Load(ret_slot));
        self.em.emit(Op::Return);

        self.em.depth = d0;
        self.em.land(still_open);
        let k_wstate = self.em.context.names.intern_str("__tts_state");
        let k_wseq = self.em.context.names.intern_str("__tts_seq");
        let k_wframes = self.em.context.names.intern_str("__tts_frames");
        self.em.emit(Op::Load(ret_slot));
        self.em.emit_number(0.0);
        self.em.emit(Op::Index);
        self.em.emit(Op::Load(SLOT_SEQ));
        self.em.emit(Op::Load(SLOT_FRAMES));
        let wrap_sh = self.em.intern_shape(vec![k_wstate, k_wseq, k_wframes]);
        self.em.emit(Op::Object(wrap_sh));
        self.em.emit(Op::Load(ret_slot));
        self.em.emit_number(1.0);
        self.em.emit(Op::Index);
        self.em.emit(Op::Array(2));
        self.em.emit(Op::Return);

        self.em.slots = saved;
        Ok(())
    }
}

impl<'a> CpsEmitter<'a, '_, '_> {
    fn block(&mut self, statements: &'a [Statement<'a>]) -> Allowed<()> {
        let slots = self.em.slots;
        self.em.scopes.push(Scope {
            declared: HashMap::new(),
            later: declared_in(statements),
        });
        for statement in statements {
            self.statement(statement)?;
        }
        self.em.scopes.pop();
        self.em.slots = slots;
        Ok(())
    }

    fn statement(&mut self, statement: &'a Statement<'a>) -> Allowed<()> {
        if self.em.nesting >= allow::MAX_NESTING {
            return allow::too_deep(statement.span().start as usize);
        }
        let prev_span = self.em.current_span;
        self.em.current_span = statement.span();
        self.em.nesting += 1;
        let res = self.statement_inner(statement);
        self.em.nesting -= 1;
        self.em.current_span = prev_span;
        res
    }

    fn statement_inner(&mut self, statement: &'a Statement<'a>) -> Allowed<()> {
        match statement {
            Statement::VariableDeclaration(decl) => self.declaration(decl)?,
            Statement::ExpressionStatement(es) => match &es.expression {
                Expression::AwaitExpression(aw) => self.emit_await_suspend(aw)?,
                Expression::AssignmentExpression(assign)
                    if matches!(&assign.right, Expression::AwaitExpression(_)) =>
                {
                    self.await_assignment(assign)?;
                }
                _ => self.em.statement(statement)?,
            },
            Statement::IfStatement(branch) => {
                self.em.expression(&branch.test)?;
                let otherwise = self.em.jump(Op::JumpIfNot);
                self.block(std::slice::from_ref(&branch.consequent))?;
                if let Some(alt) = &branch.alternate {
                    let end = self.em.jump(Op::Jump);
                    self.em.land(otherwise);
                    self.block(std::slice::from_ref(alt))?;
                    self.em.land(end);
                } else {
                    self.em.land(otherwise);
                }
            }
            Statement::WhileStatement(repeat) => {
                let again = self.em.code.len() as u32;
                let live_slots = self.em.slots;
                let inv = self.em.compile_loop_inv(repeat.span.start)?;
                self.em.expression(&repeat.test)?;
                let exit = self.em.jump(Op::JumpIfNot);
                let body_pc = self.em.code.len() as u32;
                self.em.flows.push(Flow {
                    kind: FlowKind::Loop {
                        continue_jumps: Vec::new(),
                    },
                    break_jumps: Vec::new(),
                });
                self.block(std::slice::from_ref(&repeat.body))?;
                let flow = self.em.flows.pop().unwrap();
                if let FlowKind::Loop { continue_jumps } = flow.kind {
                    for c in continue_jumps {
                        self.em.land_to(c, again);
                    }
                }
                self.em.emit(Op::Jump(again));
                self.em.land(exit);
                for b in flow.break_jumps {
                    self.em.land(b);
                }
                self.em.finish_loop_meta(
                    again,
                    Some(exit as u32),
                    body_pc,
                    live_slots,
                    super::loop_meta::LoopKindMeta::While,
                    repeat.span.start,
                    inv,
                );
            }
            Statement::ForStatement(f) => self.for_statement(f)?,
            Statement::ForOfStatement(fo) => self.for_of(fo)?,
            Statement::SwitchStatement(sw) => self.switch_statement(sw)?,
            Statement::ReturnStatement(done) => {
                self.emit_terminal_return(done.argument.as_ref())?;
            }
            Statement::BlockStatement(b) => self.block(&b.body)?,
            other => self.em.statement(other)?,
        }
        Ok(())
    }

    fn declaration(&mut self, declaration: &'a VariableDeclaration<'a>) -> Allowed<()> {
        if let [declarator] = declaration.declarations.as_slice()
            && let Some(Expression::AwaitExpression(aw)) = &declarator.init
        {
            let constant = match declaration.kind {
                VariableDeclarationKind::Const => true,
                VariableDeclarationKind::Let => false,
                other => {
                    return refuse(
                        declaration.span,
                        format!("{} is not allowed", other.as_str()),
                    );
                }
            };
            if declaration.declare || declarator.definite {
                return refuse(
                    declaration.span,
                    "declare and definite declarations are not allowed",
                );
            }
            self.em
                .validate_pattern(&declarator.id, &mut HashSet::new(), 0)?;
            self.em.check_annotation(&declarator.type_annotation)?;
            self.emit_await_suspend(aw)?;
            self.em.emit(Op::Load(SLOT_ANS));
            return self.em.emit_pattern_bind(&declarator.id, constant);
        }
        self.em.declaration(declaration)
    }

    fn await_assignment(&mut self, assign: &'a AssignmentExpression<'a>) -> Allowed<()> {
        if assign.operator != AssignmentOperator::Assign {
            return refuse(assign.span, "compound assignment with await is not allowed");
        }
        let AssignmentTarget::AssignmentTargetIdentifier(target) = &assign.left else {
            return refuse(
                assign.left.span(),
                "await assignment target must be a local or parameter",
            );
        };
        let name = target.name.as_str();
        if name == self.caps_name {
            return refuse(
                target.span,
                format!("the caps parameter {name} may not be assigned to"),
            );
        }
        let Some(local) = self.em.resolve(name, target.span)? else {
            return refuse(
                target.span,
                format!("{name} is not a local or a parameter and may not be assigned to"),
            );
        };
        if local.constant {
            return refuse(
                target.span,
                format!("the constant {name} may not be assigned to"),
            );
        }
        let Expression::AwaitExpression(aw) = &assign.right else {
            unreachable!()
        };
        self.emit_await_suspend(aw)?;
        self.em.emit(Op::Load(SLOT_ANS));
        self.em.emit(Op::Store(local.slot));
        Ok(())
    }

    fn for_statement(&mut self, for_stmt: &'a ForStatement<'a>) -> Allowed<()> {
        let saved_slots = self.em.slots;
        let mut init_later = HashSet::new();
        if let Some(ForStatementInit::VariableDeclaration(decl)) = &for_stmt.init {
            for declarator in &decl.declarations {
                collect_pattern_names(&declarator.id, &mut init_later);
            }
        }
        self.em.scopes.push(Scope {
            declared: HashMap::new(),
            later: init_later,
        });
        if let Some(init) = &for_stmt.init {
            match init {
                ForStatementInit::VariableDeclaration(decl) => self.em.declaration(decl)?,
                other => match other.as_expression() {
                    Some(Expression::AssignmentExpression(a)) => self.em.assignment(a)?,
                    Some(Expression::UpdateExpression(u)) => self.em.update_expression(u, false)?,
                    _ => {
                        return refuse(
                            other.span(),
                            "for initialiser must be a const or let declaration, assignment or ++/-- update",
                        );
                    }
                },
            }
        }
        let head = self.em.code.len() as u32;
        let live_slots = self.em.slots;
        let inv = self.em.compile_loop_inv(for_stmt.span.start)?;
        let exit = if let Some(test) = &for_stmt.test {
            self.em.expression(test)?;
            Some(self.em.jump(Op::JumpIfNot))
        } else {
            None
        };
        let body_pc = self.em.code.len() as u32;
        self.em.flows.push(Flow {
            kind: FlowKind::Loop {
                continue_jumps: Vec::new(),
            },
            break_jumps: Vec::new(),
        });
        self.block(std::slice::from_ref(&for_stmt.body))?;
        let flow = self.em.flows.pop().unwrap();
        let update_pc = self.em.code.len() as u32;
        if let FlowKind::Loop { continue_jumps } = flow.kind {
            for c in continue_jumps {
                self.em.land_to(c, update_pc);
            }
        }
        if let Some(upd) = &for_stmt.update {
            match upd {
                Expression::AssignmentExpression(a) => self.em.assignment(a)?,
                Expression::UpdateExpression(u) => self.em.update_expression(u, false)?,
                other => {
                    return refuse(
                        other.span(),
                        "for update must be an assignment or ++/-- update",
                    );
                }
            }
        }
        self.em.emit(Op::Jump(head));
        if let Some(e) = exit {
            self.em.land(e);
        }
        for b in flow.break_jumps {
            self.em.land(b);
        }
        self.em.finish_loop_meta(
            head,
            exit.map(|e| e as u32),
            body_pc,
            live_slots,
            super::loop_meta::LoopKindMeta::For,
            for_stmt.span.start,
            inv,
        );
        self.em.scopes.pop();
        self.em.slots = saved_slots;
        Ok(())
    }

    fn for_of(&mut self, for_of: &'a ForOfStatement<'a>) -> Allowed<()> {
        if for_of.r#await {
            return refuse(for_of.span, "for await ... of is not allowed");
        }
        let ForStatementLeft::VariableDeclaration(decl) = &for_of.left else {
            return refuse(
                for_of.left.span(),
                "for ... of requires a const or let declaration",
            );
        };
        let constant = match decl.kind {
            VariableDeclarationKind::Const => true,
            VariableDeclarationKind::Let => false,
            other => return refuse(decl.span, format!("{} is not allowed", other.as_str())),
        };
        let [declarator] = decl.declarations.as_slice() else {
            return refuse(decl.span, "for ... of requires a single binding");
        };
        if decl.declare || declarator.definite || declarator.init.is_some() {
            return refuse(declarator.span, "invalid for ... of binding");
        }
        self.em.check_annotation(&declarator.type_annotation)?;

        let saved_slots = self.em.slots;
        self.em.expression(&for_of.right)?;
        self.em.emit(Op::Builtin(Builtin::MapEntries, 0));
        let items_slot = self.em.scratch_slot();
        self.em.emit(Op::Store(items_slot));
        let idx_slot = self.em.scratch_slot();
        self.em.emit_number(0.0);
        self.em.emit(Op::Store(idx_slot));

        let head = self.em.code.len() as u32;
        let live_slots = self.em.slots;
        let inv = self.em.compile_loop_inv(for_of.span.start)?;
        self.em.emit(Op::Load(idx_slot));
        self.em.emit(Op::Load(items_slot));
        self.em.emit(Op::Length);
        self.em.emit(Op::Lt);
        let exit = self.em.jump(Op::JumpIfNot);
        let body_pc = self.em.code.len() as u32;

        let iter_slots = self.em.slots;
        let body_stmts = match &for_of.body {
            Statement::BlockStatement(b) => b.body.as_slice(),
            single => std::slice::from_ref(single),
        };
        self.em.scopes.push(Scope {
            declared: HashMap::new(),
            later: declared_in(body_stmts),
        });
        self.em
            .validate_pattern(&declarator.id, &mut HashSet::new(), 0)?;
        self.em.emit(Op::Load(items_slot));
        self.em.emit(Op::Load(idx_slot));
        self.em.emit(Op::Index);
        self.em.emit_pattern_bind(&declarator.id, constant)?;

        self.em.flows.push(Flow {
            kind: FlowKind::Loop {
                continue_jumps: Vec::new(),
            },
            break_jumps: Vec::new(),
        });
        for stmt in body_stmts {
            self.statement(stmt)?;
        }
        let flow = self.em.flows.pop().unwrap();
        self.em.scopes.pop();
        self.em.slots = iter_slots;

        let step_pc = self.em.code.len() as u32;
        if let FlowKind::Loop { continue_jumps } = flow.kind {
            for c in continue_jumps {
                self.em.land_to(c, step_pc);
            }
        }
        self.em.emit(Op::Load(idx_slot));
        self.em.emit_number(1.0);
        self.em.emit(Op::Add);
        self.em.emit(Op::Store(idx_slot));
        self.em.emit(Op::Jump(head));

        self.em.land(exit);
        for b in flow.break_jumps {
            self.em.land(b);
        }
        self.em.finish_loop_meta(
            head,
            Some(exit as u32),
            body_pc,
            live_slots,
            super::loop_meta::LoopKindMeta::ForOf {
                idx_slot,
                items_slot,
            },
            for_of.span.start,
            inv,
        );
        self.em.slots = saved_slots;
        Ok(())
    }

    fn switch_statement(&mut self, sw: &'a SwitchStatement<'a>) -> Allowed<()> {
        for idx in 0..sw.cases.len().saturating_sub(1) {
            let cur = &sw.cases[idx];
            if cur.consequent.is_empty() || stmts_terminate_switch_clause(&cur.consequent) {
                continue;
            }
            let mut crosses_await = cur.consequent.iter().any(stmt_has_await);
            for next in &sw.cases[idx + 1..] {
                if next.consequent.iter().any(stmt_has_await) {
                    crosses_await = true;
                }
                if !next.consequent.is_empty() && stmts_terminate_switch_clause(&next.consequent) {
                    break;
                }
            }
            if crosses_await {
                return refuse(
                    cur.span,
                    "switch clause fallthrough across await without break, continue or return is not allowed",
                );
            }
        }

        let saved_slots = self.em.slots;
        let mut all_later = HashSet::new();
        for case in &sw.cases {
            all_later.extend(declared_in(&case.consequent));
        }
        self.em.expression(&sw.discriminant)?;
        let disc_slot = self.em.scratch_slot();
        self.em.emit(Op::Store(disc_slot));

        self.em.scopes.push(Scope {
            declared: HashMap::new(),
            later: all_later,
        });
        let mut case_hits: Vec<Option<usize>> = Vec::with_capacity(sw.cases.len());
        let mut default_idx: Option<usize> = None;
        for (idx, case) in sw.cases.iter().enumerate() {
            match &case.test {
                Some(test_expr) => {
                    self.em.emit(Op::Load(disc_slot));
                    self.em.expression(test_expr)?;
                    self.em.emit(Op::Ne);
                    case_hits.push(Some(self.em.jump(Op::JumpIfNot)));
                }
                None => {
                    if default_idx.is_some() {
                        return refuse(case.span, "a switch may have at most one default clause");
                    }
                    default_idx = Some(idx);
                    case_hits.push(None);
                }
            }
        }
        let unmatched = self.em.jump(Op::Jump);

        self.em.flows.push(Flow {
            kind: FlowKind::Switch,
            break_jumps: Vec::new(),
        });
        for (idx, case) in sw.cases.iter().enumerate() {
            if let Some(hit) = case_hits[idx] {
                self.em.land(hit);
            } else {
                self.em.land(unmatched);
            }
            for stmt in &case.consequent {
                self.statement(stmt)?;
            }
        }
        let flow = self.em.flows.pop().unwrap();
        if default_idx.is_none() {
            self.em.land(unmatched);
        }
        for b in flow.break_jumps {
            self.em.land(b);
        }
        self.em.scopes.pop();
        self.em.slots = saved_slots;
        Ok(())
    }
}

pub(super) fn compile_async_handle<'a>(
    context: &mut Context<'a, '_>,
    function: &'a Function<'a>,
    caps_info: &CapsInfo<'a>,
) -> Allowed<bytecode::Function> {
    let Some(body) = &function.body else {
        return refuse(function.span, "a function needs a body");
    };

    if caps_info.caps_name.is_none() {
        for stmt in &body.statements {
            if stmt_has_await(stmt) {
                return refuse(
                    stmt.span(),
                    "async handle without a caps parameter may not use await",
                );
            }
        }
        let mut em = Emitter {
            context,
            code: Vec::new(),
            spans: Vec::new(),
            current_span: function.span,
            scopes: vec![Scope::default()],
            flows: Vec::new(),
            caps_name: None,
            slots: 0,
            most_slots: 0,
            depth: 0,
            most_depth: 0,
            nesting: 0,
        };
        for name in &caps_info.param_names {
            em.declare(name, false);
        }
        em.scopes[0].later = declared_in(&body.statements);
        for stmt in &body.statements {
            em.statement(stmt)?;
        }
        em.current_span = body.span;
        em.emit(Op::Undefined);
        em.emit(Op::Return);
        return Ok(bytecode::Function {
            name: "handle".to_string(),
            code: em.code,
            params: 2,
            slots: em.most_slots.max(2),
            frame: em.most_slots.max(2) + 2 + em.most_depth,
            file: em.context.file_id,
            spans: em.spans,
        });
    }

    let caps_name = caps_info.caps_name.unwrap();
    let mut cps = CpsEmitter {
        em: Emitter {
            context,
            code: Vec::new(),
            spans: Vec::new(),
            current_span: function.span,
            scopes: vec![Scope::default()],
            flows: Vec::new(),
            caps_name: Some(caps_name),
            slots: 0,
            most_slots: 0,
            depth: 0,
            most_depth: 0,
            nesting: 0,
        },
        caps_name,
        caps_ops: &caps_info.caps_ops,
        ask_err_keys: &caps_info.ask_err_keys,
        resume_pcs: Vec::new(),
    };

    // Reserve fixed slots 0..8 (`state`, `msg`, `work_state`, `seq`, `frames`, `ans`, `locals`, `k`)
    cps.em.declare(caps_info.param_names[0], false);
    cps.em.declare(caps_info.param_names[1], false);
    while cps.em.slots < FIRST_USER_SLOT {
        cps.em.scratch_slot();
    }

    cps.emit_unwrap_prologue();
    let to_dispatch = cps.emit_answer_check_and_resume();

    cps.em.scopes[0].later = declared_in(&body.statements);
    for stmt in &body.statements {
        cps.statement(stmt)?;
    }
    cps.em.current_span = body.span;
    cps.emit_runtime_error();

    // Emit resume dispatch table for k = 1 ..= resume_pcs.len()
    cps.em.land(to_dispatch);
    let pcs = cps.resume_pcs.clone();
    for (idx, &rpc) in pcs.iter().enumerate() {
        let k_num = (idx + 1) as f64;
        cps.em.emit(Op::Load(SLOT_RESUME_K));
        cps.em.emit_number(k_num);
        cps.em.emit(Op::Ne);
        let j = cps.em.jump(Op::JumpIfNot);
        cps.em.land_to(j, rpc);
    }
    cps.emit_runtime_error();

    Ok(bytecode::Function {
        name: "handle".to_string(),
        code: cps.em.code,
        params: 2,
        slots: cps.em.most_slots,
        frame: cps.em.most_slots + 2 + cps.em.most_depth,
        file: cps.em.context.file_id,
        spans: cps.em.spans,
    })
}
