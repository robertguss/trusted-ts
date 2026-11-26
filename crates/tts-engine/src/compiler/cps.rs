use std::collections::{BTreeSet, HashSet};

use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, AwaitExpression, Expression, ForStatementInit,
    Function, ObjectPropertyKind, Statement, SwitchStatement, VariableDeclaration,
    VariableDeclarationKind,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::AssignmentOperator;
use tts_kernel::bytecode::{self, Builtin, Op};

use super::allow::{Allowed, refuse, refuse_kind};
use super::cps_caps::{CapOp, CapsInfo};
use super::emit::{Context, Emitter, declared_in};

const SLOT_STATE: u32 = 0;
const SLOT_MSG: u32 = 1;
const SLOT_WORK_STATE: u32 = 2;
const SLOT_SEQ: u32 = 3;
const SLOT_FRAMES: u32 = 4;
const SLOT_ANS: u32 = 5;
const SLOT_LOCALS: u32 = 6;
const SLOT_RESUME_K: u32 = 7;
const FIRST_USER_SLOT: u32 = 8;

pub(super) struct CpsState<'a, 'c> {
    pub(super) caps_name: &'a str,
    pub(super) caps_ops: &'c BTreeSet<CapOp>,
    pub(super) ask_err_keys: &'c [&'a str],
    pub(super) resume_pcs: Vec<u32>,
}

pub(super) fn emit_invariant_wrapper(
    context: &mut Context<'_, '_>,
    user_inv_idx: u32,
    file_id: u32,
) -> bytecode::Function {
    let mut em = Emitter::new(context, Span::default());
    em.slots = 1;
    em.most_slots = 1;
    let k_frames = em.context.names.intern_str("__tts_frames");
    let k_state = em.context.names.intern_str("__tts_state");
    em.emit_is_wrapped_state(0, k_frames);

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
        handlers: Vec::new(),
    }
}

impl<'a> Emitter<'a, '_, '_> {
    fn emit_text_str(&mut self, s: &str) {
        self.emit_text_units(s.encode_utf16().collect());
    }

    pub(super) fn emit_runtime_error(&mut self) {
        self.emit(Op::Null);
        self.emit(Op::Length);
        self.emit(Op::Return);
    }

    fn emit_is_wrapped_state(&mut self, slot: u32, k_frames: u32) {
        self.emit(Op::Load(slot));
        self.emit(Op::Null);
        self.emit(Op::Ne);
        let not_null = self.jump(Op::And);
        self.emit(Op::Load(slot));
        self.emit(Op::Undefined);
        self.emit(Op::Ne);
        let not_undef = self.jump(Op::And);
        self.emit(Op::Load(slot));
        self.emit(Op::Get(k_frames));
        self.emit(Op::Undefined);
        self.emit(Op::Ne);
        self.land(not_undef);
        self.land(not_null);
    }

    fn emit_wrap_state_obj(&mut self) {
        let k_wstate = self.context.names.intern_str("__tts_state");
        let k_wseq = self.context.names.intern_str("__tts_seq");
        let k_wframes = self.context.names.intern_str("__tts_frames");
        let wrap_sh = self.intern_shape(vec![k_wstate, k_wseq, k_wframes]);
        self.emit(Op::Object(wrap_sh));
    }

    fn emit_unwrap_prologue(&mut self) {
        let k_frames = self.context.names.intern_str("__tts_frames");
        let k_state = self.context.names.intern_str("__tts_state");
        let k_seq = self.context.names.intern_str("__tts_seq");
        self.emit_is_wrapped_state(SLOT_STATE, k_frames);

        let is_plain = self.jump(Op::JumpIfNot);
        self.emit(Op::Load(SLOT_STATE));
        self.emit(Op::Get(k_seq));
        self.emit(Op::Store(SLOT_SEQ));
        self.emit(Op::Load(SLOT_STATE));
        self.emit(Op::Get(k_frames));
        self.emit(Op::Store(SLOT_FRAMES));
        self.emit(Op::Load(SLOT_STATE));
        self.emit(Op::Get(k_state));
        self.emit(Op::Store(SLOT_STATE));
        let done_unwrap = self.jump(Op::Jump);

        self.land(is_plain);
        self.emit_number(0.0);
        self.emit(Op::Store(SLOT_SEQ));
        self.emit(Op::Array(0));
        self.emit(Op::Store(SLOT_FRAMES));

        self.land(done_unwrap);
        self.emit(Op::Load(SLOT_STATE));
        self.emit(Op::Store(SLOT_WORK_STATE));
    }
}

impl<'a> Emitter<'a, '_, '_> {
    fn emit_answer_check_and_resume(&mut self) -> usize {
        let saved = self.slots;
        let from_slot = self.scratch_slot();
        let tag_slot = self.scratch_slot();
        let idx_slot = self.scratch_slot();
        let next_frames_slot = self.scratch_slot();
        let matched_slot = self.scratch_slot();
        let cur_frame_slot = self.scratch_slot();
        let out_slot = self.scratch_slot();

        let k_from = self.context.names.intern_str("from");
        let k_tag = self.context.names.intern_str("tag");
        let k_locals = self.context.names.intern_str("locals");
        let k_k = self.context.names.intern_str("k");
        let k_ok = self.context.names.intern_str("ok");
        let k_error = self.context.names.intern_str("error");

        self.emit(Op::Load(SLOT_MSG));
        self.emit(Op::Null);
        self.emit(Op::Ne);
        let j_null = self.jump(Op::And);
        self.emit(Op::Load(SLOT_MSG));
        self.emit(Op::Undefined);
        self.emit(Op::Ne);
        self.land(j_null);
        let not_obj = self.jump(Op::JumpIfNot);

        self.emit(Op::Load(SLOT_MSG));
        self.emit(Op::Get(k_from));
        self.emit(Op::Store(from_slot));

        let ops_vec: Vec<CapOp> = self
            .cps
            .as_ref()
            .expect("invariant: CPS state initialized")
            .caps_ops
            .iter()
            .copied()
            .collect();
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

        self.emit_text_str("peer");
        self.emit(Op::Load(SLOT_MSG));
        self.emit(Op::Builtin(Builtin::HasKey, 1));
        self.emit(Op::Not);
        let has_peer = self.jump(Op::JumpIfNot);

        self.emit(Op::Load(SLOT_MSG));
        self.emit(Op::Get(k_tag));
        self.emit(Op::Store(tag_slot));
        self.emit(Op::Load(tag_slot));
        self.emit(Op::Undefined);
        self.emit(Op::Ne);
        let j_tundef = self.jump(Op::And);
        self.emit(Op::Undefined);
        self.emit(Op::Load(tag_slot));
        self.emit(Op::Builtin(Builtin::JsonStringify, 1));
        self.emit(Op::Receiver);
        self.emit_text_str("\"");
        self.emit(Op::Builtin(Builtin::StartsWith, 1));
        self.land(j_tundef);
        let not_str_tag = self.jump(Op::JumpIfNot);

        self.emit_number(0.0);
        self.emit(Op::Store(idx_slot));
        self.emit(Op::Array(0));
        self.emit(Op::Store(next_frames_slot));
        self.emit(Op::Undefined);
        self.emit(Op::Store(matched_slot));

        let loop_head = self.code.len() as u32;
        self.emit(Op::Load(idx_slot));
        self.emit(Op::Load(SLOT_FRAMES));
        self.emit(Op::Length);
        self.emit(Op::Lt);
        let loop_done = self.jump(Op::JumpIfNot);

        self.emit(Op::Load(SLOT_FRAMES));
        self.emit(Op::Load(idx_slot));
        self.emit(Op::Index);
        self.emit(Op::Store(cur_frame_slot));

        self.emit(Op::Load(matched_slot));
        self.emit(Op::Undefined);
        self.emit(Op::Eq);
        let jm = self.jump(Op::And);
        self.emit(Op::Load(cur_frame_slot));
        self.emit(Op::Get(k_tag));
        self.emit(Op::Load(tag_slot));
        self.emit(Op::Eq);
        self.land(jm);
        let no_match = self.jump(Op::JumpIfNot);

        self.emit(Op::Load(cur_frame_slot));
        self.emit(Op::Store(matched_slot));
        let skip_push = self.jump(Op::Jump);

        self.land(no_match);
        self.emit(Op::Load(next_frames_slot));
        self.emit(Op::Receiver);
        self.emit(Op::Load(cur_frame_slot));
        self.emit(Op::Push);
        self.emit(Op::Pop);

        self.land(skip_push);
        self.emit(Op::Load(idx_slot));
        self.emit_number(1.0);
        self.emit(Op::Add);
        self.emit(Op::Store(idx_slot));
        self.emit(Op::Jump(loop_head));

        self.land(loop_done);
        self.emit(Op::Load(matched_slot));
        self.emit(Op::Undefined);
        self.emit(Op::Eq);
        let ok_match = self.jump(Op::JumpIfNot);
        let d0 = self.depth;
        self.emit_runtime_error();
        self.depth = d0;
        self.land(ok_match);

        self.emit(Op::Load(next_frames_slot));
        self.emit(Op::Store(SLOT_FRAMES));
        self.emit(Op::Load(matched_slot));
        self.emit(Op::Get(k_locals));
        self.emit(Op::Store(SLOT_LOCALS));
        self.emit(Op::Load(matched_slot));
        self.emit(Op::Get(k_k));
        self.emit(Op::Store(SLOT_RESUME_K));

        self.emit(Op::Load(from_slot));
        self.emit_text_str("timer");
        self.emit(Op::Eq);
        let not_timer = self.jump(Op::JumpIfNot);

        self.emit_text_str("error");
        self.emit(Op::Load(SLOT_MSG));
        self.emit(Op::Builtin(Builtin::HasKey, 1));
        let timer_ok = self.jump(Op::JumpIfNot);
        self.emit(Op::Load(SLOT_MSG));
        self.emit(Op::Get(k_error));
        let err_shape = self.intern_shape(vec![k_error]);
        self.emit(Op::Object(err_shape));
        self.emit(Op::Store(SLOT_ANS));
        let timer_done = self.jump(Op::Jump);

        self.land(timer_ok);
        self.emit(Op::True);
        let ok_shape = self.intern_shape(vec![k_ok]);
        self.emit(Op::Object(ok_shape));
        self.emit(Op::Store(SLOT_ANS));
        self.land(timer_done);
        let after_strip = self.jump(Op::Jump);

        self.land(not_timer);
        self.emit_text_str("ok");
        self.emit(Op::Load(SLOT_MSG));
        self.emit(Op::Builtin(Builtin::HasKey, 1));
        let is_err = self.jump(Op::JumpIfNot);
        self.emit(Op::Load(SLOT_MSG));
        self.emit(Op::Get(k_ok));
        let ok_shape2 = self.intern_shape(vec![k_ok]);
        self.emit(Op::Object(ok_shape2));
        self.emit(Op::Store(SLOT_ANS));
        let ok_done = self.jump(Op::Jump);

        self.land(is_err);
        let empty_shape = self.intern_shape(Vec::new());
        self.emit(Op::Object(empty_shape));
        self.emit(Op::Store(out_slot));
        let mut err_keys: Vec<&str> = self
            .cps
            .as_ref()
            .expect("invariant: CPS state initialized")
            .ask_err_keys
            .to_vec();
        if !err_keys.contains(&"error") {
            err_keys.insert(0, "error");
        }
        for ek in err_keys {
            self.emit_text_str(ek);
            self.emit(Op::Load(SLOT_MSG));
            self.emit(Op::Builtin(Builtin::HasKey, 1));
            let skip_ek = self.jump(Op::JumpIfNot);
            let k_id = self.context.names.intern_str(ek);
            self.emit(Op::Load(out_slot));
            self.emit(Op::Load(SLOT_MSG));
            self.emit(Op::Get(k_id));
            self.emit(Op::Set(k_id));
            self.land(skip_ek);
        }
        self.emit(Op::Load(out_slot));
        self.emit(Op::Store(SLOT_ANS));

        self.land(ok_done);
        self.land(after_strip);

        self.slots = saved;
        let to_dispatch = self.jump(Op::Jump);

        self.land(not_obj);
        self.land(not_from);
        self.land(has_peer);
        self.land(not_str_tag);
        to_dispatch
    }

    fn parse_await_call(
        &self,
        aw: &'a AwaitExpression<'a>,
    ) -> Allowed<(CapOp, Vec<&'a Expression<'a>>)> {
        let cps = self.cps.as_ref().expect("invariant: CPS state initialized");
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
        if recv.name.as_str() != cps.caps_name {
            return refuse(
                recv.span,
                format!("await receiver must be {}", cps.caps_name),
            );
        }
        let op_str = mem.property.name.as_str();
        let Some(cap_op) = CapOp::parse(op_str) else {
            return refuse(
                mem.property.span,
                format!("{op_str} is not a valid Caps capability"),
            );
        };
        if !cps.caps_ops.contains(&cap_op) {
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
        let mut args = Vec::with_capacity(call.arguments.len());
        for arg in &call.arguments {
            let Some(expr) = arg.as_expression() else {
                return refuse_kind(arg);
            };
            args.push(expr);
        }
        Ok((cap_op, args))
    }

    fn emit_tagged_cap_effect(
        &mut self,
        arg_slots: &[u32],
        tag_slot: u32,
        k_tag: u32,
        fields: &[&str],
        outer: &str,
    ) {
        let mut keys = Vec::with_capacity(fields.len() + 1);
        for &f in fields {
            keys.push(self.context.names.intern_str(f));
        }
        keys.push(k_tag);
        let k_outer = self.context.names.intern_str(outer);
        for &s in arg_slots {
            self.emit(Op::Load(s));
        }
        self.emit(Op::Load(tag_slot));
        let inner_sh = self.intern_shape(keys);
        self.emit(Op::Object(inner_sh));
        let outer_sh = self.intern_shape(vec![k_outer]);
        self.emit(Op::Object(outer_sh));
    }

    pub(super) fn emit_await_suspend(&mut self, aw: &'a AwaitExpression<'a>) -> Allowed<()> {
        let (cap_op, args) = self.parse_await_call(aw)?;
        let live_slots = self.slots;

        let mut arg_slots = Vec::with_capacity(args.len());
        for expr in args {
            self.expression(expr)?;
            let s = self.scratch_slot();
            self.emit(Op::Store(s));
            arg_slots.push(s);
        }

        let tag_slot = self.scratch_slot();
        let eff_slot = self.scratch_slot();

        self.emit(Op::Load(SLOT_SEQ));
        self.emit_number(1.0);
        self.emit(Op::Add);
        self.emit(Op::Store(SLOT_SEQ));
        self.emit_text_str("__k");
        self.emit(Op::Load(SLOT_SEQ));
        self.emit(Op::Add);
        self.emit(Op::Store(tag_slot));

        let k_tag = self.context.names.intern_str("tag");
        match cap_op {
            CapOp::Ask => {
                self.emit_tagged_cap_effect(
                    &arg_slots,
                    tag_slot,
                    k_tag,
                    &["box", "fn", "args"],
                    "ask",
                );
            }
            CapOp::Peer => {
                self.emit_tagged_cap_effect(&arg_slots, tag_slot, k_tag, &["to", "msg"], "peer");
            }
            CapOp::Http => {
                let k_http = self.context.names.intern_str("http");
                let req_obj_slot = self.scratch_slot();
                let empty_sh = self.intern_shape(Vec::new());
                self.emit(Op::Object(empty_sh));
                self.emit(Op::Load(arg_slots[0]));
                self.emit(Op::Builtin(Builtin::ObjAssign, 1));
                self.emit(Op::Store(req_obj_slot));
                self.emit(Op::Load(req_obj_slot));
                self.emit(Op::Load(tag_slot));
                self.emit(Op::Set(k_tag));
                self.emit(Op::Load(req_obj_slot));
                let outer_sh = self.intern_shape(vec![k_http]);
                self.emit(Op::Object(outer_sh));
            }
            CapOp::Timer => {
                self.emit_tagged_cap_effect(&arg_slots, tag_slot, k_tag, &["afterMs"], "timer");
            }
        }
        self.emit(Op::Store(eff_slot));

        let mut captured: Vec<u32> = vec![SLOT_STATE, SLOT_MSG, SLOT_WORK_STATE];
        captured.extend(FIRST_USER_SLOT..live_slots);
        for &s in &captured {
            self.emit(Op::Load(s));
        }
        self.emit(Op::Array(captured.len() as u32));
        let locals_arr_slot = self.scratch_slot();
        self.emit(Op::Store(locals_arr_slot));

        let k_id = (self
            .cps
            .as_ref()
            .expect("invariant: CPS state initialized")
            .resume_pcs
            .len()
            + 1) as u32;
        let k_k = self.context.names.intern_str("k");
        let k_locals = self.context.names.intern_str("locals");
        self.emit(Op::Load(tag_slot));
        self.emit_number(f64::from(k_id));
        self.emit(Op::Load(locals_arr_slot));
        let frame_sh = self.intern_shape(vec![k_tag, k_k, k_locals]);
        self.emit(Op::Object(frame_sh));
        let frame_obj_slot = self.scratch_slot();
        self.emit(Op::Store(frame_obj_slot));

        self.emit(Op::Load(SLOT_FRAMES));
        self.emit(Op::Receiver);
        self.emit(Op::Load(frame_obj_slot));
        self.emit(Op::Push);
        self.emit(Op::Pop);

        self.emit(Op::Load(SLOT_WORK_STATE));
        self.emit(Op::Load(SLOT_SEQ));
        self.emit(Op::Load(SLOT_FRAMES));
        self.emit_wrap_state_obj();
        self.emit(Op::Load(eff_slot));
        self.emit(Op::Array(2));
        let suspend_pc = self.code.len() as u32;
        self.emit(Op::Return);

        self.slots = live_slots;
        let resume_pc = self.code.len() as u32;
        self.cps
            .as_mut()
            .expect("invariant: CPS state initialized")
            .resume_pcs
            .push(resume_pc);

        for (idx, &s) in captured.iter().enumerate() {
            self.emit(Op::Load(SLOT_LOCALS));
            self.emit_number(idx as f64);
            self.emit(Op::Index);
            self.emit(Op::Store(s));
        }
        let after_restore_pc = self.code.len() as u32;
        if let Some(sites) = self.context.await_sites.as_mut() {
            sites.push(super::loop_meta::AwaitSiteMeta {
                fn_id: self.context.cur_fn_id,
                suspend_pc,
                after_restore_pc,
                op_name: cap_op.as_str(),
            });
        }
        Ok(())
    }

    pub(super) fn emit_terminal_return(&mut self, arg: Option<&'a Expression<'a>>) -> Allowed<()> {
        let Some(value) = arg else {
            self.emit_runtime_error();
            return Ok(());
        };
        let saved = self.slots;
        self.expression(value)?;
        let ret_slot = self.scratch_slot();
        self.emit(Op::Store(ret_slot));
        self.emit_terminal_return_slot(ret_slot);
        self.slots = saved;
        Ok(())
    }

    pub(super) fn emit_terminal_return_slot(&mut self, ret_slot: u32) {
        self.emit(Op::Load(ret_slot));
        self.emit(Op::Receiver);
        self.emit_number(0.0);
        self.emit_number(0.0);
        self.emit(Op::Builtin(Builtin::Slice, 2));
        self.emit(Op::Receiver);
        self.emit(Op::Builtin(Builtin::Pop, 0));
        self.emit(Op::Pop);

        self.emit(Op::Load(SLOT_FRAMES));
        self.emit(Op::Length);
        self.emit_number(0.0);
        self.emit(Op::Eq);
        let still_open = self.jump(Op::JumpIfNot);
        let d0 = self.depth;
        self.emit(Op::Load(ret_slot));
        self.emit(Op::Return);

        self.depth = d0;
        self.land(still_open);
        self.emit(Op::Load(ret_slot));
        self.emit_number(0.0);
        self.emit(Op::Index);
        self.emit(Op::Load(SLOT_SEQ));
        self.emit(Op::Load(SLOT_FRAMES));
        self.emit_wrap_state_obj();
        self.emit(Op::Load(ret_slot));
        self.emit_number(1.0);
        self.emit(Op::Index);
        self.emit(Op::Array(2));
        self.emit(Op::Return);
    }

    pub(super) fn cps_declaration(
        &mut self,
        declaration: &'a VariableDeclaration<'a>,
    ) -> Allowed<()> {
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
            self.validate_pattern(&declarator.id, &mut HashSet::new(), 0)?;
            self.check_annotation(&declarator.type_annotation)?;
            self.emit_await_suspend(aw)?;
            self.emit(Op::Load(SLOT_ANS));
            return self.emit_pattern_bind(&declarator.id, constant);
        }
        self.declaration(declaration)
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
        self.emit(Op::Load(SLOT_ANS));
        self.emit(Op::Store(slot));
        Ok(())
    }
}

pub(super) fn check_switch_await_fallthrough(sw: &SwitchStatement<'_>) -> Allowed<()> {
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
    Ok(())
}

pub(super) fn compile_async_handle<'a>(
    context: &mut Context<'a, '_>,
    function: &'a Function<'a>,
    caps_info: &CapsInfo<'a>,
) -> Allowed<bytecode::Function> {
    let Some(body) = &function.body else {
        return refuse(function.span, "a function needs a body");
    };

    let Some(caps_name) = caps_info.caps_name else {
        for stmt in &body.statements {
            if stmt_has_await(stmt) {
                return refuse(
                    stmt.span(),
                    "async handle without a caps parameter may not use await",
                );
            }
        }
        let mut em = Emitter::new(context, function.span);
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
        let slots = em.most_slots.max(2);
        return Ok(bytecode::Function {
            name: "handle".to_string(),
            code: em.code,
            params: 2,
            slots,
            frame: slots + 2 + em.most_depth,
            file: em.context.file_id,
            spans: em.spans,
            handlers: em.handlers,
        });
    };

    let mut em = Emitter::new(context, function.span);
    em.caps_name = Some(caps_name);
    em.cps = Some(CpsState {
        caps_name,
        caps_ops: &caps_info.caps_ops,
        ask_err_keys: &caps_info.ask_err_keys,
        resume_pcs: Vec::new(),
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
    let pcs = em
        .cps
        .as_ref()
        .expect("invariant: CPS state initialized")
        .resume_pcs
        .clone();
    for (idx, &rpc) in pcs.iter().enumerate() {
        em.emit(Op::Load(SLOT_RESUME_K));
        em.emit_number((idx + 1) as f64);
        em.emit(Op::Ne);
        let j = em.jump(Op::JumpIfNot);
        em.land_to(j, rpc);
    }
    em.emit_runtime_error();

    Ok(bytecode::Function {
        name: "handle".to_string(),
        code: em.code,
        params: 2,
        slots: em.most_slots,
        frame: em.most_slots + 2 + em.most_depth,
        file: em.context.file_id,
        spans: em.spans,
        handlers: em.handlers,
    })
}

fn stmt_has_await(stmt: &Statement<'_>) -> bool {
    find_await_stmt(stmt).is_some()
}

pub(super) fn find_await_stmt(stmt: &Statement<'_>) -> Option<Span> {
    match stmt {
        Statement::BlockStatement(b) => b.body.iter().find_map(find_await_stmt),
        Statement::VariableDeclaration(d) => d
            .declarations
            .iter()
            .find_map(|v| v.init.as_ref().and_then(find_await_expr)),
        Statement::ExpressionStatement(e) => find_await_expr(&e.expression),
        Statement::IfStatement(i) => find_await_expr(&i.test)
            .or_else(|| find_await_stmt(&i.consequent))
            .or_else(|| i.alternate.as_ref().and_then(find_await_stmt)),
        Statement::WhileStatement(w) => {
            find_await_expr(&w.test).or_else(|| find_await_stmt(&w.body))
        }
        Statement::ForStatement(f) => f
            .init
            .as_ref()
            .and_then(|init| match init {
                ForStatementInit::VariableDeclaration(vd) => vd
                    .declarations
                    .iter()
                    .find_map(|v| v.init.as_ref().and_then(find_await_expr)),
                other => other.as_expression().and_then(find_await_expr),
            })
            .or_else(|| f.test.as_ref().and_then(find_await_expr))
            .or_else(|| f.update.as_ref().and_then(find_await_expr))
            .or_else(|| find_await_stmt(&f.body)),
        Statement::ForOfStatement(fo) => {
            find_await_expr(&fo.right).or_else(|| find_await_stmt(&fo.body))
        }
        Statement::SwitchStatement(sw) => find_await_expr(&sw.discriminant).or_else(|| {
            sw.cases.iter().find_map(|c| {
                c.test
                    .as_ref()
                    .and_then(find_await_expr)
                    .or_else(|| c.consequent.iter().find_map(find_await_stmt))
            })
        }),
        Statement::ReturnStatement(r) => r.argument.as_ref().and_then(find_await_expr),
        Statement::ThrowStatement(t) => find_await_expr(&t.argument),
        Statement::TryStatement(t) => t
            .block
            .body
            .iter()
            .find_map(find_await_stmt)
            .or_else(|| {
                t.handler
                    .as_ref()
                    .and_then(|c| c.body.body.iter().find_map(find_await_stmt))
            })
            .or_else(|| {
                t.finalizer
                    .as_ref()
                    .and_then(|f| f.body.iter().find_map(find_await_stmt))
            }),
        _ => None,
    }
}

fn find_await_expr(expr: &Expression<'_>) -> Option<Span> {
    match expr {
        Expression::AwaitExpression(aw) => Some(aw.span),
        Expression::ParenthesizedExpression(p) => find_await_expr(&p.expression),
        Expression::AssignmentExpression(a) => find_await_expr(&a.right),
        Expression::UnaryExpression(u) => find_await_expr(&u.argument),
        Expression::BinaryExpression(b) => {
            find_await_expr(&b.left).or_else(|| find_await_expr(&b.right))
        }
        Expression::LogicalExpression(l) => {
            find_await_expr(&l.left).or_else(|| find_await_expr(&l.right))
        }
        Expression::ConditionalExpression(c) => find_await_expr(&c.test)
            .or_else(|| find_await_expr(&c.consequent))
            .or_else(|| find_await_expr(&c.alternate)),
        Expression::CallExpression(c) => find_await_expr(&c.callee).or_else(|| {
            c.arguments
                .iter()
                .find_map(|a| a.as_expression().and_then(find_await_expr))
        }),
        Expression::StaticMemberExpression(m) => find_await_expr(&m.object),
        Expression::ComputedMemberExpression(m) => {
            find_await_expr(&m.object).or_else(|| find_await_expr(&m.expression))
        }
        Expression::ChainExpression(ch) => match &ch.expression {
            oxc_ast::ast::ChainElement::CallExpression(c) => {
                find_await_expr(&c.callee).or_else(|| {
                    c.arguments
                        .iter()
                        .find_map(|a| a.as_expression().and_then(find_await_expr))
                })
            }
            oxc_ast::ast::ChainElement::StaticMemberExpression(m) => find_await_expr(&m.object),
            oxc_ast::ast::ChainElement::ComputedMemberExpression(m) => {
                find_await_expr(&m.object).or_else(|| find_await_expr(&m.expression))
            }
            _ => None,
        },
        Expression::ArrayExpression(arr) => arr
            .elements
            .iter()
            .find_map(|el| el.as_expression().and_then(find_await_expr)),
        Expression::ObjectExpression(obj) => obj.properties.iter().find_map(|p| match p {
            ObjectPropertyKind::ObjectProperty(op) => find_await_expr(&op.value),
            ObjectPropertyKind::SpreadProperty(sp) => find_await_expr(&sp.argument),
        }),
        Expression::TemplateLiteral(t) => t.expressions.iter().find_map(find_await_expr),
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(e) = arrow.body.as_expression() {
                find_await_expr(e)
            } else if let Some(fb) = arrow.body.as_function_body() {
                fb.statements.iter().find_map(find_await_stmt)
            } else {
                None
            }
        }
        _ => None,
    }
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
            let try_terms = stmts_terminate_switch_clause(&t.block.body);
            let catch_terms = t
                .handler
                .as_ref()
                .is_none_or(|c| stmts_terminate_switch_clause(&c.body.body));
            let fin_terms = t
                .finalizer
                .as_ref()
                .is_some_and(|f| stmts_terminate_switch_clause(&f.body));
            fin_terms || (try_terms && catch_terms)
        }
        _ => false,
    }
}
