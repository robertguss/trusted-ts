use std::collections::BTreeSet;
use std::mem;

use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, AwaitExpression, Expression, Function, Statement,
    SwitchStatement,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::AssignmentOperator;
use tts_kernel::bytecode::{self, Builtin, Op};

use super::super::check::async_helpers::{
    AsyncHelper, MAX_ASYNC_INLINE_DEPTH, MAX_ASYNC_INLINE_SITES,
};
use super::super::check::cps_caps::{CapOp, CapsInfo};
use super::super::check::start_const::find_in_stmt;
use super::super::diag::{Allowed, refuse, refuse_kind};
use super::super::loop_meta::AwaitSiteMeta;
use super::{Context, Emitter, InlineRetCtx, Scope, declared_in};

const SLOT_STATE: u32 = 0;
const SLOT_MSG: u32 = 1;
const SLOT_WORK_STATE: u32 = 2;
const SLOT_SEQ: u32 = 3;
const SLOT_FRAMES: u32 = 4;
pub(super) const SLOT_ANS: u32 = 5;
const SLOT_LOCALS: u32 = 6;
const SLOT_RESUME_K: u32 = 7;
const FIRST_USER_SLOT: u32 = 8;

pub(super) struct AwaitCapture {
    save_pc: usize,
    after_restore_pc: usize,
    captured: Vec<u32>,
}

pub(super) struct CpsState<'a, 'c> {
    pub(super) caps_ops: &'c BTreeSet<CapOp>,
    pub(super) ask_err_keys: &'c [&'a str],
    pub(super) resume_pcs: Vec<u32>,
    pub(super) captures: Vec<AwaitCapture>,
}

impl<'a, 'c, 'n> Emitter<'a, 'c, 'n> {
    fn cps(&self) -> &CpsState<'a, 'c> {
        self.cps.as_ref().expect("invariant: CPS state initialized")
    }

    fn cps_mut(&mut self) -> &mut CpsState<'a, 'c> {
        self.cps.as_mut().expect("invariant: CPS state initialized")
    }

    pub(crate) fn emit_invariant_wrapper(
        context: &mut Context<'_, '_>,
        user_inv_idx: u32,
        file_id: u32,
    ) -> bytecode::Function {
        context.file_id = file_id;
        let mut em = Emitter::new(context, Span::default());
        em.slots = 1;
        em.most_slots = 1;
        let (k_frames, k_state) = (em.intern("__tts_frames"), em.intern("__tts_state"));
        em.emit_is_wrapped_state(0, k_frames);

        let unwrapped = em.jump(Op::JumpIfNot);
        let base_depth = em.depth;
        em.emit_ops(&[
            Op::Load(0),
            Op::Get(k_state),
            Op::Call(user_inv_idx),
            Op::Return,
        ]);

        em.depth = base_depth;
        em.land(unwrapped);
        em.emit_ops(&[Op::Load(0), Op::Call(user_inv_idx), Op::Return]);
        em.into_function("__tts_invariant_wrap", 1, 1)
    }

    pub(crate) fn compile_async_handle(
        context: &mut Context<'a, '_>,
        function: &'a Function<'a>,
        caps_info: &CapsInfo<'a>,
    ) -> Allowed<bytecode::Function> {
        let Some(body) = &function.body else {
            return refuse(function.span, "a function needs a body");
        };

        let Some(caps_name) = caps_info.caps_name else {
            let mut em = Emitter::new(context, function.span);
            em.allow_await = true;
            for name in &caps_info.param_names {
                em.declare(name, false);
            }
            while em.slots <= SLOT_ANS {
                em.scratch_slot();
            }
            em.scopes[0].later = declared_in(&body.statements);
            for stmt in &body.statements {
                em.statement(stmt)?;
            }
            em.current_span = body.span;
            em.emit_ops(&[Op::Undefined, Op::Return]);
            return Ok(em.into_function("handle", 2, 2));
        };

        let mut em = Emitter::new(context, function.span);
        em.allow_await = true;
        em.caps_name = Some(caps_name);
        em.cps = Some(CpsState {
            caps_ops: &caps_info.caps_ops,
            ask_err_keys: &caps_info.ask_err_keys,
            resume_pcs: Vec::new(),
            captures: Vec::new(),
        });

        em.declare(caps_info.param_names[0], false);
        em.declare(caps_info.param_names[1], false);
        while em.slots < FIRST_USER_SLOT {
            em.scratch_slot();
        }

        em.emit_unwrap_prologue();
        let to_dispatch = em.emit_answer_check_and_resume();

        em.scopes[0].later = declared_in(&body.statements);
        for stmt in &body.statements {
            em.statement(stmt)?;
        }
        em.current_span = body.span;
        em.emit_runtime_error();

        em.land(to_dispatch);
        let pcs = em.cps().resume_pcs.clone();
        for (idx, &rpc) in pcs.iter().enumerate() {
            em.emit(Op::Load(SLOT_RESUME_K));
            em.emit_number((idx + 1) as f64);
            em.emit(Op::Ne);
            let j = em.jump(Op::JumpIfNot);
            em.land_to(j, rpc);
        }
        em.emit_runtime_error();
        em.prune_dead_cps_captures();
        Ok(em.into_function("handle", 2, 2))
    }

    pub(super) fn emit_get_to_slot(&mut self, src_slot: u32, key: u32, dst_slot: u32) {
        self.emit_ops(&[Op::Load(src_slot), Op::Get(key), Op::Store(dst_slot)]);
    }

    fn emit_has_key_str(&mut self, key: &str, obj_slot: u32) {
        self.emit_text_str(key);
        self.emit_ops(&[Op::Load(obj_slot), Op::Builtin(Builtin::HasKey, 1)]);
    }

    fn emit_push_slot(&mut self, arr_slot: u32, item_slot: u32) {
        self.emit_ops(&[
            Op::Load(arr_slot),
            Op::Receiver,
            Op::Load(item_slot),
            Op::Push,
            Op::Pop,
        ]);
    }

    fn emit_single_prop_obj_to_slot(&mut self, key: u32, dst_slot: u32) {
        let shape = self.intern_shape(vec![key]);
        self.emit_ops(&[Op::Object(shape), Op::Store(dst_slot)]);
    }

    pub(super) fn emit_runtime_error(&mut self) {
        self.emit_ops(&[Op::Null, Op::Length, Op::Return]);
    }

    fn emit_is_not_nullish(&mut self, slot: u32) {
        self.emit_ops(&[Op::Load(slot), Op::Null, Op::Ne]);
        let not_null = self.jump(Op::And);
        self.emit_ops(&[Op::Load(slot), Op::Undefined, Op::Ne]);
        self.land(not_null);
    }

    pub(super) fn emit_is_wrapped_state(&mut self, slot: u32, k_frames: u32) {
        self.emit_is_not_nullish(slot);
        let not_nullish = self.jump(Op::And);
        self.emit_ops(&[Op::Load(slot), Op::Get(k_frames), Op::Undefined, Op::Ne]);
        self.land(not_nullish);
    }

    fn emit_wrap_state_obj(&mut self) {
        let keys = vec![
            self.intern("__tts_state"),
            self.intern("__tts_seq"),
            self.intern("__tts_frames"),
        ];
        let wrap_sh = self.intern_shape(keys);
        self.emit(Op::Object(wrap_sh));
    }

    fn emit_unwrap_prologue(&mut self) {
        let (k_frames, k_state, k_seq) = (
            self.intern("__tts_frames"),
            self.intern("__tts_state"),
            self.intern("__tts_seq"),
        );
        self.emit_is_wrapped_state(SLOT_STATE, k_frames);

        let is_plain = self.jump(Op::JumpIfNot);
        self.emit_get_to_slot(SLOT_STATE, k_seq, SLOT_SEQ);
        self.emit_get_to_slot(SLOT_STATE, k_frames, SLOT_FRAMES);
        self.emit_get_to_slot(SLOT_STATE, k_state, SLOT_STATE);
        let done_unwrap = self.jump(Op::Jump);

        self.land(is_plain);
        self.emit_number(0.0);
        self.emit_ops(&[Op::Store(SLOT_SEQ), Op::Array(0), Op::Store(SLOT_FRAMES)]);

        self.land(done_unwrap);
        self.emit_ops(&[Op::Load(SLOT_STATE), Op::Store(SLOT_WORK_STATE)]);
    }
}

enum AwaitCall<'a> {
    Cap(CapOp, Vec<&'a Expression<'a>>),
    Helper(AsyncHelper<'a>, Vec<&'a Expression<'a>>),
}

impl<'a, 'c, 'n> Emitter<'a, 'c, 'n> {
    fn emit_answer_check_and_resume(&mut self) -> usize {
        let saved = self.slots;
        let [
            from_slot,
            tag_slot,
            idx_slot,
            next_frames_slot,
            matched_slot,
            cur_frame_slot,
            out_slot,
        ] = std::array::from_fn(|_| self.scratch_slot());

        let [k_from, k_tag, k_locals, k_k, k_ok, k_error] =
            ["from", "tag", "locals", "k", "ok", "error"].map(|k| self.intern(k));

        self.emit_is_not_nullish(SLOT_MSG);
        let not_obj = self.jump(Op::JumpIfNot);
        self.emit_get_to_slot(SLOT_MSG, k_from, from_slot);

        let ops_vec: Vec<CapOp> = self.cps().caps_ops.iter().copied().collect();
        let mut from_ors = Vec::new();
        for (i, op) in ops_vec.iter().enumerate() {
            self.emit(Op::Load(from_slot));
            self.emit_text_str(op.envelope_from());
            self.emit(Op::Eq);
            if i + 1 < ops_vec.len() {
                from_ors.push(self.jump(Op::Or));
            }
        }
        for j in from_ors {
            self.land(j);
        }
        let not_from = self.jump(Op::JumpIfNot);

        self.emit_has_key_str("peer", SLOT_MSG);
        self.emit(Op::Not);
        let has_peer = self.jump(Op::JumpIfNot);

        self.emit_get_to_slot(SLOT_MSG, k_tag, tag_slot);
        self.emit_ops(&[Op::Load(tag_slot), Op::Undefined, Op::Ne]);
        let j_tundef = self.jump(Op::And);
        self.emit_ops(&[
            Op::Undefined,
            Op::Load(tag_slot),
            Op::Builtin(Builtin::JsonStringify, 1),
            Op::Receiver,
        ]);
        self.emit_text_str("\"");
        self.emit(Op::Builtin(Builtin::StartsWith, 1));
        self.land(j_tundef);
        let not_str_tag = self.jump(Op::JumpIfNot);

        self.emit_number(0.0);
        self.emit_ops(&[
            Op::Store(idx_slot),
            Op::Array(0),
            Op::Store(next_frames_slot),
            Op::Undefined,
            Op::Store(matched_slot),
        ]);

        let loop_head = self.code.len() as u32;
        self.emit_ops(&[
            Op::Load(idx_slot),
            Op::Load(SLOT_FRAMES),
            Op::Length,
            Op::Lt,
        ]);
        let loop_done = self.jump(Op::JumpIfNot);

        self.emit_ops(&[
            Op::Load(SLOT_FRAMES),
            Op::Load(idx_slot),
            Op::Index,
            Op::Store(cur_frame_slot),
            Op::Load(matched_slot),
            Op::Undefined,
            Op::Eq,
        ]);
        let jm = self.jump(Op::And);
        self.emit_ops(&[
            Op::Load(cur_frame_slot),
            Op::Get(k_tag),
            Op::Load(tag_slot),
            Op::Eq,
        ]);
        self.land(jm);
        let no_match = self.jump(Op::JumpIfNot);

        self.emit_ops(&[Op::Load(cur_frame_slot), Op::Store(matched_slot)]);
        let skip_push = self.jump(Op::Jump);

        self.land(no_match);
        self.emit_push_slot(next_frames_slot, cur_frame_slot);

        self.land(skip_push);
        self.emit_inc_slot(idx_slot);
        self.emit(Op::Jump(loop_head));

        self.land(loop_done);
        self.emit_ops(&[Op::Load(matched_slot), Op::Undefined, Op::Eq]);
        let ok_match = self.jump(Op::JumpIfNot);
        let d0 = self.depth;
        self.emit_runtime_error();
        self.depth = d0;
        self.land(ok_match);

        self.emit_ops(&[Op::Load(next_frames_slot), Op::Store(SLOT_FRAMES)]);
        self.emit_get_to_slot(matched_slot, k_locals, SLOT_LOCALS);
        self.emit_get_to_slot(matched_slot, k_k, SLOT_RESUME_K);

        if self.context.test_mode {
            self.emit_ops(&[Op::Load(SLOT_MSG), Op::Store(SLOT_ANS)]);
        } else {
            self.emit_host_answer(from_slot, out_slot, k_ok, k_error);
        }
        self.slots = saved;
        let to_dispatch = self.jump(Op::Jump);
        [not_obj, not_from, has_peer, not_str_tag]
            .into_iter()
            .for_each(|j| self.land(j));
        to_dispatch
    }

    fn emit_host_answer(&mut self, from_slot: u32, out_slot: u32, k_ok: u32, k_error: u32) {
        let emit_copy_prop = |em: &mut Self, key: u32| {
            em.emit_ops(&[Op::Load(SLOT_MSG), Op::Get(key)]);
            em.emit_single_prop_obj_to_slot(key, SLOT_ANS);
        };
        self.emit(Op::Load(from_slot));
        self.emit_text_str("timer");
        self.emit(Op::Eq);
        let not_timer = self.jump(Op::JumpIfNot);

        self.emit_has_key_str("error", SLOT_MSG);
        let timer_ok = self.jump(Op::JumpIfNot);
        emit_copy_prop(self, k_error);
        let timer_done = self.jump(Op::Jump);

        self.land(timer_ok);
        self.emit(Op::True);
        self.emit_single_prop_obj_to_slot(k_ok, SLOT_ANS);
        self.land(timer_done);
        let after_strip = self.jump(Op::Jump);

        self.land(not_timer);
        self.emit_has_key_str("ok", SLOT_MSG);
        let is_err = self.jump(Op::JumpIfNot);
        emit_copy_prop(self, k_ok);
        let ok_done = self.jump(Op::Jump);

        self.land(is_err);
        let empty_shape = self.intern_shape(Vec::new());
        self.emit_ops(&[Op::Object(empty_shape), Op::Store(out_slot)]);
        let mut err_keys: Vec<&str> = self.cps().ask_err_keys.to_vec();
        if !err_keys.contains(&"error") {
            err_keys.insert(0, "error");
        }
        for ek in err_keys {
            self.emit_has_key_str(ek, SLOT_MSG);
            let skip_ek = self.jump(Op::JumpIfNot);
            let k_id = self.intern(ek);
            self.emit_ops(&[
                Op::Load(out_slot),
                Op::Load(SLOT_MSG),
                Op::Get(k_id),
                Op::Set(k_id),
            ]);
            self.land(skip_ek);
        }
        self.emit_ops(&[Op::Load(out_slot), Op::Store(SLOT_ANS)]);

        self.land(ok_done);
        self.land(after_strip);
    }

    fn parse_await_call(&self, aw: &'a AwaitExpression<'a>) -> Allowed<AwaitCall<'a>> {
        let Expression::CallExpression(call) = &aw.argument else {
            return refuse(
                aw.span,
                "await is only allowed on a direct caps.<op>(...) or async helper call",
            );
        };
        if call.optional || call.type_arguments.is_some() {
            return refuse(
                call.span,
                "optional calls and type arguments on await targets are not allowed",
            );
        }
        let args = call
            .arguments
            .iter()
            .map(|a| {
                a.as_expression()
                    .ok_or_else(|| refuse_kind::<()>(a).unwrap_err())
            })
            .collect::<Allowed<Vec<_>>>()?;
        if let Expression::Identifier(id) = &call.callee
            && let Some(helper) = self
                .context
                .async_helpers
                .get(self.context.file_id as usize)
                .and_then(|helpers| helpers.get(id.name.as_str()))
        {
            return Ok(AwaitCall::Helper(helper.clone(), args));
        }
        let Expression::StaticMemberExpression(mem) = &call.callee else {
            return refuse(
                call.callee.span(),
                "await is only allowed on caps.<op>(...) or a declared async helper",
            );
        };
        if mem.optional {
            return refuse(mem.span, "optional chaining on caps is not allowed");
        }
        let Expression::Identifier(recv) = &mem.object else {
            return refuse(mem.object.span(), "await is only allowed on caps.<op>(...)");
        };
        let Some(caps_name) = self.caps_name else {
            return refuse(recv.span, "await receiver must be a Caps parameter");
        };
        if recv.name.as_str() != caps_name {
            return refuse(recv.span, format!("await receiver must be {caps_name}"));
        }
        let op_str = mem.property.name.as_str();
        let Some(cap_op) = CapOp::parse(op_str) else {
            return refuse(
                mem.property.span,
                format!("{op_str} is not a valid Caps capability"),
            );
        };
        if !self.cps().caps_ops.contains(&cap_op) {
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
        Ok(AwaitCall::Cap(cap_op, args))
    }

    pub(crate) fn validate_async_helper(
        context: &mut Context<'a, 'n>,
        helper: AsyncHelper<'a>,
    ) -> Allowed<()> {
        let loop_invs = context.loop_invs.take();
        let await_sites = context.await_sites.take();
        let span = helper.function.span;
        let caps_ops = helper.caps_ops.clone();
        let ask_err_keys = helper.ask_err_keys.clone();
        let result = {
            let mut em = Emitter::new(context, span);
            em.allow_await = true;
            em.cps = Some(CpsState {
                caps_ops: &caps_ops,
                ask_err_keys: &ask_err_keys,
                resume_pcs: Vec::new(),
                captures: Vec::new(),
            });
            em.emit_inline_async_helper(helper, Vec::new(), span, true)
        };
        context.loop_invs = loop_invs;
        context.await_sites = await_sites;
        result
    }

    fn emit_inline_async_helper(
        &mut self,
        helper: AsyncHelper<'a>,
        args: Vec<&'a Expression<'a>>,
        call_span: Span,
        seed_validation: bool,
    ) -> Allowed<()> {
        if !seed_validation && args.len() != helper.params.len() {
            return refuse(
                call_span,
                format!(
                    "async helper {} requires exactly {} argument(s)",
                    helper.name,
                    helper.params.len()
                ),
            );
        }
        if self.inline_depth >= MAX_ASYNC_INLINE_DEPTH
            || self.inline_sites >= MAX_ASYNC_INLINE_SITES
        {
            let (what, limit) = if self.inline_depth >= MAX_ASYNC_INLINE_DEPTH {
                ("depth exceeds", MAX_ASYNC_INLINE_DEPTH)
            } else {
                ("sites exceed", MAX_ASYNC_INLINE_SITES)
            };
            return refuse(call_span, format!("async helper expansion {what} {limit}"));
        }
        self.inline_sites += 1;
        self.inline_depth += 1;

        let mut arg_slots = vec![None; helper.params.len()];
        for (idx, expr) in args.iter().enumerate() {
            if Some(idx) == helper.caps_param {
                let valid = matches!(
                    expr,
                    Expression::Identifier(id) if self.caps_name == Some(id.name.as_str())
                );
                if !valid {
                    return refuse(
                        expr.span(),
                        "an async helper Caps argument must be the caller caps parameter",
                    );
                }
            } else {
                self.expression(expr)?;
                arg_slots[idx] = Some(self.emit_store_scratch());
            }
        }

        let res_slot = self.scratch_slot();
        let module = helper.module;
        let saved = (
            mem::replace(&mut self.scopes, vec![Scope::default()]),
            mem::take(&mut self.flows),
            mem::take(&mut self.outer_cb_labels),
            mem::take(&mut self.finalizers),
            self.fn_ret_slot.take(),
            self.inline_ret.take(),
            self.caps_name,
            std::mem::take(&mut self.test_async),
        );
        let caller_module = self.context.file_id as usize;
        self.context.set_module(module);

        let body = helper
            .function
            .body
            .as_ref()
            .expect("invariant: validated async helper body");
        self.scopes[0].later = declared_in(&body.statements);
        for (idx, pname) in helper.params.iter().enumerate() {
            if Some(idx) != helper.caps_param {
                let slot = self.declare(pname, false);
                if let Some(arg_slot) = arg_slots[idx] {
                    self.emit_ops(&[Op::Load(arg_slot), Op::Store(slot)]);
                }
            }
        }
        self.caps_name = helper.caps_param.map(|idx| helper.params[idx]);
        self.inline_ret = Some(InlineRetCtx {
            res_slot,
            return_jumps: Vec::new(),
        });

        for statement in &body.statements {
            self.statement(statement)?;
        }
        self.emit_ops(&[Op::Undefined, Op::Store(res_slot)]);
        if let Some(ret) = self.inline_ret.take() {
            for jump in ret.return_jumps {
                self.land(jump);
            }
        }

        (
            self.scopes,
            self.flows,
            self.outer_cb_labels,
            self.finalizers,
            self.fn_ret_slot,
            self.inline_ret,
            self.caps_name,
            self.test_async,
        ) = saved;
        self.context.set_module(caller_module);
        self.inline_depth -= 1;
        self.emit_ops(&[Op::Load(res_slot), Op::Store(SLOT_ANS)]);
        Ok(())
    }

    fn emit_tagged_cap_effect(
        &mut self,
        arg_slots: &[u32],
        tag_slot: u32,
        k_tag: u32,
        fields: &[&str],
        outer: &str,
    ) {
        let mut keys: Vec<u32> = fields.iter().map(|f| self.intern(f)).collect();
        keys.push(k_tag);
        let k_outer = self.intern(outer);
        for &s in arg_slots {
            self.emit(Op::Load(s));
        }
        self.emit(Op::Load(tag_slot));
        let inner_sh = self.intern_shape(keys);
        let outer_sh = self.intern_shape(vec![k_outer]);
        self.emit_ops(&[Op::Object(inner_sh), Op::Object(outer_sh)]);
    }

    pub(super) fn emit_actor_await(&mut self, aw: &'a AwaitExpression<'a>) -> Allowed<()> {
        let (cap_op, args) = match self.parse_await_call(aw)? {
            AwaitCall::Cap(cap_op, args) => (cap_op, args),
            AwaitCall::Helper(helper, args) => {
                return self.emit_inline_async_helper(helper, args, aw.argument.span(), false);
            }
        };
        let live_slots = self.slots;

        let mut arg_slots = Vec::with_capacity(args.len());
        for expr in args {
            self.expression(expr)?;
            arg_slots.push(self.emit_store_scratch());
        }

        let (tag_slot, eff_slot) = (self.scratch_slot(), self.scratch_slot());
        self.emit_inc_slot(SLOT_SEQ);
        self.emit_text_str("__k");
        self.emit_ops(&[Op::Load(SLOT_SEQ), Op::Add, Op::Store(tag_slot)]);

        let k_tag = self.intern("tag");
        match cap_op {
            CapOp::Http | CapOp::Kv | CapOp::Crypto => {
                let k_outer = self.intern(cap_op.as_str());
                let req_obj_slot = self.scratch_slot();
                let empty_sh = self.intern_shape(Vec::new());
                let outer_sh = self.intern_shape(vec![k_outer]);
                self.emit_ops(&[
                    Op::Object(empty_sh),
                    Op::Load(arg_slots[0]),
                    Op::Builtin(Builtin::ObjAssign, 1),
                    Op::Store(req_obj_slot),
                    Op::Load(req_obj_slot),
                    Op::Load(tag_slot),
                    Op::Set(k_tag),
                    Op::Load(req_obj_slot),
                    Op::Object(outer_sh),
                ]);
            }
            CapOp::Ask | CapOp::Peer | CapOp::Timer => {
                let (fields, outer): (&[&str], &str) = match cap_op {
                    CapOp::Ask => (&["box", "fn", "args"], "ask"),
                    CapOp::Peer => (&["to", "msg"], "peer"),
                    CapOp::Timer => (&["afterMs"], "timer"),
                    _ => unreachable!(),
                };
                self.emit_tagged_cap_effect(&arg_slots, tag_slot, k_tag, fields, outer);
            }
        }
        self.emit(Op::Store(eff_slot));

        let mut captured: Vec<u32> = vec![SLOT_STATE, SLOT_MSG, SLOT_WORK_STATE];
        captured.extend(FIRST_USER_SLOT..live_slots);
        let save_pc = self.code.len();
        for &s in &captured {
            self.emit(Op::Load(s));
        }
        self.emit(Op::Array(captured.len() as u32));
        let locals_arr_slot = self.emit_store_scratch();

        let k_id = (self.cps().resume_pcs.len() + 1) as u32;
        let (k_k, k_locals) = (self.intern("k"), self.intern("locals"));
        self.emit(Op::Load(tag_slot));
        self.emit_number(f64::from(k_id));
        self.emit(Op::Load(locals_arr_slot));
        let frame_sh = self.intern_shape(vec![k_tag, k_k, k_locals]);
        self.emit(Op::Object(frame_sh));
        let frame_obj_slot = self.emit_store_scratch();

        self.emit_push_slot(SLOT_FRAMES, frame_obj_slot);

        self.emit_ops(&[
            Op::Load(SLOT_WORK_STATE),
            Op::Load(SLOT_SEQ),
            Op::Load(SLOT_FRAMES),
        ]);
        self.emit_wrap_state_obj();
        self.emit_ops(&[Op::Load(eff_slot), Op::Array(2)]);
        let suspend_pc = self.code.len() as u32;
        self.emit(Op::Return);

        self.slots = live_slots;
        let resume_pc = self.code.len() as u32;
        self.cps_mut().resume_pcs.push(resume_pc);

        for (idx, &s) in captured.iter().enumerate() {
            self.emit(Op::Load(SLOT_LOCALS));
            self.emit_number(idx as f64);
            self.emit_ops(&[Op::Index, Op::Store(s)]);
        }
        let after_restore_pc = self.code.len() as u32;
        if self.context.test_mode {
            // Throw only after restoring captured locals, at the await site inside
            // the actor's original catch/finally regions.
            self.emit_has_key_str(super::test_driver::MOCK_THROW, SLOT_ANS);
            let fulfilled = self.jump(Op::JumpIfNot);
            let key = self.intern(super::test_driver::MOCK_THROW);
            self.emit_ops(&[Op::Load(SLOT_ANS), Op::Get(key), Op::Throw]);
            self.land(fulfilled);
            let value = self.intern(super::test_driver::MOCK_VALUE);
            self.emit_get_to_slot(SLOT_ANS, value, SLOT_ANS);
        }
        self.cps_mut().captures.push(AwaitCapture {
            save_pc,
            after_restore_pc: after_restore_pc as usize,
            captured,
        });
        if let Some(sites) = self.context.await_sites.as_mut() {
            sites.push(AwaitSiteMeta {
                fn_id: self.context.cur_fn_id,
                suspend_pc,
                after_restore_pc,
                op_name: cap_op.as_str(),
            });
        }
        Ok(())
    }

    fn prune_dead_cps_captures(&mut self) {
        let captures = std::mem::take(&mut self.cps_mut().captures);
        if captures.is_empty() {
            return;
        }
        let n = self.code.len();
        loop {
            let mut live_in: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n];
            let mut changed = true;
            while changed {
                changed = false;
                for pc in (0..n).rev() {
                    let op = self.code[pc];
                    let mut cur = BTreeSet::new();
                    let next = pc + 1;
                    match op {
                        Op::Return | Op::Throw => {}
                        Op::Jump(t) => cur.extend(live_in[t as usize].iter().copied()),
                        Op::JumpIfNot(t) | Op::And(t) | Op::Or(t) => {
                            if next < n {
                                cur.extend(live_in[next].iter().copied());
                            }
                            cur.extend(live_in[t as usize].iter().copied());
                        }
                        _ => {
                            if next < n {
                                cur.extend(live_in[next].iter().copied());
                            }
                        }
                    }
                    if !matches!(op, Op::Store(_)) {
                        for h in &self.handlers {
                            if pc >= h.start as usize && pc < h.end as usize {
                                cur.extend(live_in[h.target as usize].iter().copied());
                            }
                        }
                    }
                    match op {
                        Op::Store(s) => {
                            cur.remove(&s);
                        }
                        Op::Load(s) => {
                            cur.insert(s);
                        }
                        _ => {}
                    }
                    if cur != live_in[pc] {
                        live_in[pc] = cur;
                        changed = true;
                    }
                }
            }
            let mut pruned = false;
            for cap in &captures {
                let live = &live_in[cap.after_restore_pc];
                for (idx, &slot) in cap.captured.iter().enumerate() {
                    if !live.contains(&slot) && self.code[cap.save_pc + idx] == Op::Load(slot) {
                        self.code[cap.save_pc + idx] = Op::Undefined;
                        pruned = true;
                    }
                }
            }
            if !pruned {
                break;
            }
        }
    }

    pub(super) fn emit_return_value(
        &mut self,
        argument: Option<&'a Expression<'a>>,
    ) -> Allowed<()> {
        match argument {
            Some(value) if self.emit_consumed_test_promise(value)? => Ok(()),
            Some(Expression::AwaitExpression(awaited)) if self.allow_await => {
                self.emit_await_suspend(awaited)?;
                self.emit(Op::Load(SLOT_ANS));
                Ok(())
            }
            Some(value) => self.expression(value),
            None => {
                self.emit(Op::Undefined);
                Ok(())
            }
        }
    }

    pub(super) fn emit_terminal_return(&mut self, arg: Option<&'a Expression<'a>>) -> Allowed<()> {
        let Some(value) = arg else {
            self.emit_runtime_error();
            return Ok(());
        };
        let saved = self.slots;
        self.emit_return_value(Some(value))?;
        let ret_slot = self.emit_store_scratch();
        self.emit_terminal_return_slot(ret_slot);
        self.slots = saved;
        Ok(())
    }

    pub(super) fn emit_terminal_return_slot(&mut self, ret_slot: u32) {
        self.emit_ops(&[Op::Load(ret_slot), Op::Receiver]);
        self.emit_number(0.0);
        self.emit_number(0.0);
        self.emit_ops(&[
            Op::Builtin(Builtin::Slice, 2),
            Op::Receiver,
            Op::Builtin(Builtin::Pop, 0),
            Op::Pop,
            Op::Load(SLOT_FRAMES),
            Op::Length,
        ]);
        self.emit_number(0.0);
        self.emit(Op::Eq);
        let still_open = self.jump(Op::JumpIfNot);
        let d0 = self.depth;
        self.emit_ops(&[Op::Load(ret_slot), Op::Return]);

        self.depth = d0;
        self.land(still_open);
        self.emit(Op::Load(ret_slot));
        self.emit_number(0.0);
        self.emit_ops(&[Op::Index, Op::Load(SLOT_SEQ), Op::Load(SLOT_FRAMES)]);
        self.emit_wrap_state_obj();
        self.emit(Op::Load(ret_slot));
        self.emit_number(1.0);
        self.emit_ops(&[Op::Index, Op::Array(2), Op::Return]);
    }

    pub(super) fn await_assignment(&mut self, assign: &'a AssignmentExpression<'a>) -> Allowed<()> {
        if assign.operator != AssignmentOperator::Assign {
            return refuse(assign.span, "compound assignment with await is not allowed");
        }
        let AssignmentTarget::AssignmentTargetIdentifier(target) = &assign.left else {
            return refuse(
                assign.left.span(),
                "await assignment target must be a local or parameter",
            );
        };
        let slot = self.resolve_mutable_local(target.name.as_str(), target.span, false)?;
        let Expression::AwaitExpression(aw) = &assign.right else {
            unreachable!()
        };
        self.emit_await_suspend(aw)?;
        self.emit_ops(&[Op::Load(SLOT_ANS), Op::Store(slot)]);
        Ok(())
    }
}

pub(super) fn check_switch_await_fallthrough(sw: &SwitchStatement<'_>) -> Allowed<()> {
    let has_await = |stmts: &[Statement<'_>]| stmts.iter().any(|s| find_await_stmt(s).is_some());
    for idx in 0..sw.cases.len().saturating_sub(1) {
        let cur = &sw.cases[idx];
        if cur.consequent.is_empty() || stmts_terminate_switch_clause(&cur.consequent) {
            continue;
        }
        let mut crosses_await = has_await(&cur.consequent);
        for next in &sw.cases[idx + 1..] {
            crosses_await |= has_await(&next.consequent);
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
    Ok(())
}

pub(super) fn find_await_stmt(stmt: &Statement<'_>) -> Option<Span> {
    find_in_stmt(stmt, &mut |expr| match expr {
        Expression::AwaitExpression(aw) => Some(aw.span),
        _ => None,
    })
}

fn stmts_terminate_switch_clause(stmts: &[Statement<'_>]) -> bool {
    stmts.iter().any(stmt_terminates_switch_clause)
}

fn stmt_terminates_switch_clause(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::BreakStatement(_)
        | Statement::ContinueStatement(_)
        | Statement::ReturnStatement(_)
        | Statement::ThrowStatement(_) => true,
        Statement::BlockStatement(b) => stmts_terminate_switch_clause(&b.body),
        Statement::IfStatement(i) => i.alternate.as_ref().is_some_and(|alt| {
            stmt_terminates_switch_clause(&i.consequent) && stmt_terminates_switch_clause(alt)
        }),
        Statement::TryStatement(t) => {
            t.finalizer
                .as_ref()
                .is_some_and(|f| stmts_terminate_switch_clause(&f.body))
                || (stmts_terminate_switch_clause(&t.block.body)
                    && t.handler
                        .as_ref()
                        .is_none_or(|c| stmts_terminate_switch_clause(&c.body.body)))
        }
        _ => false,
    }
}
