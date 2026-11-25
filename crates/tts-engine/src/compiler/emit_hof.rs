//! Zero-opcode lowering of inline pure array higher-order methods (`contract/contract.md` §2.3, §3.3).

use std::collections::HashMap;

use oxc_ast::ast::{Argument, ArrowFunctionExpression, BindingPattern, Expression, Statement};
use oxc_span::{GetSpan, Span};
use tts_kernel::bytecode::{Builtin, Op};

use super::allow::{self, Allowed, refuse, refuse_kind};
use super::emit::{CallbackCtx, Emitter, Scope, declared_in};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HofKind {
    Map,
    Filter,
    ForEach,
    FlatMap,
    Reduce,
    ReduceRight,
    Find,
    FindIndex,
    FindLast,
    FindLastIndex,
    Some,
    Every,
}

impl HofKind {
    pub(super) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "map" => Self::Map,
            "filter" => Self::Filter,
            "forEach" => Self::ForEach,
            "flatMap" => Self::FlatMap,
            "reduce" => Self::Reduce,
            "reduceRight" => Self::ReduceRight,
            "find" => Self::Find,
            "findIndex" => Self::FindIndex,
            "findLast" => Self::FindLast,
            "findLastIndex" => Self::FindLastIndex,
            "some" => Self::Some,
            "every" => Self::Every,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Map => "map",
            Self::Filter => "filter",
            Self::ForEach => "forEach",
            Self::FlatMap => "flatMap",
            Self::Reduce => "reduce",
            Self::ReduceRight => "reduceRight",
            Self::Find => "find",
            Self::FindIndex => "findIndex",
            Self::FindLast => "findLast",
            Self::FindLastIndex => "findLastIndex",
            Self::Some => "some",
            Self::Every => "every",
        }
    }

    fn is_reverse(self) -> bool {
        matches!(
            self,
            Self::ReduceRight | Self::FindLast | Self::FindLastIndex
        )
    }

    fn is_reduce(self) -> bool {
        matches!(self, Self::Reduce | Self::ReduceRight)
    }
}

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn validate_inline_arrow(
        &self,
        label: &str,
        max_params: usize,
        arrow: &'a ArrowFunctionExpression<'a>,
    ) -> Allowed<Vec<&'a str>> {
        if arrow.r#async {
            return refuse(arrow.span, "async arrow callbacks are not allowed");
        }
        if arrow.type_parameters.is_some() {
            return refuse(
                arrow.span,
                "generic type parameters on callbacks are not allowed",
            );
        }
        if let Some(rest) = &arrow.params.rest {
            return refuse(rest.span, "a rest parameter is not allowed");
        }
        if arrow.params.items.len() > max_params {
            return refuse(
                arrow.params.span,
                format!("{label} callback takes at most {max_params} parameters"),
            );
        }
        let mut param_names = Vec::with_capacity(arrow.params.items.len());
        for param in &arrow.params.items {
            let modified = param.accessibility.is_some() || param.readonly || param.r#override;
            let BindingPattern::BindingIdentifier(id) = &param.pattern else {
                return refuse(
                    param.span,
                    "a parameter must be a plain name (destructuring, defaults and modifiers are not allowed)",
                );
            };
            if param.initializer.is_some() || !param.decorators.is_empty() || modified {
                return refuse(
                    param.span,
                    "a parameter must be a plain name (destructuring, defaults and modifiers are not allowed)",
                );
            }
            let name = id.name.as_str();
            if self.caps_name == Some(name) {
                return refuse(
                    id.span,
                    format!("the caps parameter {name} may not be shadowed"),
                );
            }
            allow::local(name, id.span, &self.context.functions)?;
            if param_names.contains(&name) {
                return refuse(id.span, format!("the parameter {name} is declared twice"));
            }
            self.check_annotation(&param.type_annotation)?;
            param_names.push(name);
        }
        allow::return_annotation(&arrow.return_type, &self.context.aliases)?;
        if let Some(ret) = &arrow.return_type {
            allow::check_no_disallowed_alias(
                &ret.type_annotation,
                &self.context.disallowed_aliases,
                0,
            )?;
        }
        Ok(param_names)
    }

    pub(super) fn emit_check_array_receiver(&mut self, arr_slot: u32) {
        self.emit(Op::Undefined);
        self.emit(Op::Load(arr_slot));
        self.emit(Op::Builtin(Builtin::ArrIsArray, 1));
        self.emit(Op::Not);
        let is_arr = self.jump(Op::JumpIfNot);
        self.emit(Op::Null);
        self.emit(Op::Length);
        self.emit(Op::Pop);
        self.land(is_arr);
    }

    pub(super) fn emit_inline_arrow_to_slot(
        &mut self,
        arrow: &'a ArrowFunctionExpression<'a>,
        param_names: &[&'a str],
        arg_sources: &[u32],
        cb_res_slot: u32,
        expr_direct: bool,
    ) -> Allowed<()> {
        let cb_min_slot = self.slots;
        let body_stmts: &[Statement<'a>] = arrow
            .body
            .as_function_body()
            .map_or(&[], |fb| fb.statements.as_slice());
        self.scopes.push(Scope {
            declared: HashMap::new(),
            later: declared_in(body_stmts),
        });
        for (idx, &pname) in param_names.iter().enumerate() {
            let p_slot = self.declare(pname, false);
            self.emit(Op::Load(arg_sources[idx]));
            self.emit(Op::Store(p_slot));
        }

        let saved_cps = self.cps.take();
        let saved_flows = std::mem::take(&mut self.flows);
        let saved_finalizers = std::mem::take(&mut self.finalizers);
        let saved_fn_ret_slot = self.fn_ret_slot.take();
        let saved_cb = self.callback.replace(CallbackCtx {
            min_mutable_slot: cb_min_slot,
            res_slot: cb_res_slot,
            return_jumps: Vec::new(),
        });

        let body_res = if let Some(expr) = arrow.body.as_expression() {
            self.expression(expr).map(|()| {
                if !expr_direct {
                    self.emit(Op::Store(cb_res_slot));
                }
            })
        } else if let Some(fb) = arrow.body.as_function_body() {
            let mut st_res = Ok(());
            for stmt in &fb.statements {
                if let Err(e) = self.statement(stmt) {
                    st_res = Err(e);
                    break;
                }
            }
            st_res.map(|()| {
                self.emit(Op::Undefined);
                self.emit(Op::Store(cb_res_slot));
            })
        } else {
            refuse(arrow.span, "expected callback body")
        };

        let finished_cb = self.callback.take();
        self.callback = saved_cb;
        self.fn_ret_slot = saved_fn_ret_slot;
        self.finalizers = saved_finalizers;
        self.flows = saved_flows;
        self.cps = saved_cps;
        self.scopes.pop();
        self.slots = cb_min_slot;
        body_res?;

        if let Some(cb) = finished_cb {
            for rj in cb.return_jumps {
                self.land(rj);
            }
        }
        Ok(())
    }

    pub(super) fn emit_array_hof(
        &mut self,
        call_span: Span,
        kind: HofKind,
        arguments: &'a [Argument<'a>],
    ) -> Allowed<()> {
        for arg in arguments {
            if arg.as_expression().is_none() {
                return refuse_kind(arg);
            }
        }
        let expected_argc = if kind.is_reduce() { 2 } else { 1 };
        if arguments.len() != expected_argc {
            return refuse(
                call_span,
                format!(
                    "{} requires exactly {expected_argc} argument(s)",
                    kind.as_str()
                ),
            );
        }
        let Some(Expression::ArrowFunctionExpression(arrow)) = arguments[0].as_expression() else {
            return refuse(
                arguments[0].span(),
                format!(
                    "{} requires an inline arrow function callback",
                    kind.as_str()
                ),
            );
        };
        let max_params = if kind.is_reduce() { 3 } else { 2 };
        let param_names = self.validate_inline_arrow(kind.as_str(), max_params, arrow)?;

        let saved_slots = self.slots;
        self.emit(Op::Receiver);
        let arr_slot = self.scratch_slot();
        self.emit(Op::Store(arr_slot));

        let res_slot = self.scratch_slot();
        if kind.is_reduce() {
            let Some(init_expr) = arguments[1].as_expression() else {
                return refuse_kind(&arguments[1]);
            };
            self.expression(init_expr)?;
            self.emit(Op::Store(res_slot));
        }

        self.emit_check_array_receiver(arr_slot);

        match kind {
            HofKind::Map | HofKind::Filter | HofKind::FlatMap => {
                self.emit(Op::Array(0));
                self.emit(Op::Store(res_slot));
            }
            HofKind::Reduce | HofKind::ReduceRight => {}
            HofKind::ForEach | HofKind::Find | HofKind::FindLast => {
                self.emit(Op::Undefined);
                self.emit(Op::Store(res_slot));
            }
            HofKind::FindIndex | HofKind::FindLastIndex => {
                self.emit_number(-1.0);
                self.emit(Op::Store(res_slot));
            }
            HofKind::Some => {
                self.emit(Op::False);
                self.emit(Op::Store(res_slot));
            }
            HofKind::Every => {
                self.emit(Op::True);
                self.emit(Op::Store(res_slot));
            }
        }

        let len_slot = self.scratch_slot();
        self.emit(Op::Load(arr_slot));
        self.emit(Op::Length);
        self.emit(Op::Store(len_slot));

        let step_slot = self.scratch_slot();
        self.emit_number(0.0);
        self.emit(Op::Store(step_slot));

        let idx_slot = if kind.is_reverse() {
            let s = self.scratch_slot();
            self.emit_number(0.0);
            self.emit(Op::Store(s));
            s
        } else {
            step_slot
        };

        let elem_slot = self.scratch_slot();
        let cb_res_slot = self.scratch_slot();

        let head_pc = self.code.len() as u32;
        let live_slots = self.slots;
        self.emit(Op::Load(step_slot));
        self.emit(Op::Load(len_slot));
        self.emit(Op::Lt);
        let exit_jump = self.jump(Op::JumpIfNot);
        let body_pc = self.code.len() as u32;

        if kind.is_reverse() {
            self.emit(Op::Load(len_slot));
            self.emit_number(1.0);
            self.emit(Op::Sub);
            self.emit(Op::Load(step_slot));
            self.emit(Op::Sub);
            self.emit(Op::Store(idx_slot));
        }

        self.emit(Op::Load(arr_slot));
        self.emit(Op::Load(idx_slot));
        self.emit(Op::Index);
        self.emit(Op::Store(elem_slot));

        let arg_sources: [u32; 3] = if kind.is_reduce() {
            [res_slot, elem_slot, idx_slot]
        } else {
            [elem_slot, idx_slot, idx_slot]
        };
        let uses_cb_slot = matches!(kind, HofKind::Map | HofKind::FlatMap | HofKind::ForEach);
        let expr_direct = !uses_cb_slot && arrow.body.as_expression().is_some();
        self.emit_inline_arrow_to_slot(
            arrow,
            &param_names,
            &arg_sources,
            cb_res_slot,
            expr_direct,
        )?;

        let mut short_jump: Option<usize> = None;
        if !expr_direct && !uses_cb_slot {
            self.emit(Op::Load(cb_res_slot));
        }
        match kind {
            HofKind::ForEach => {}
            HofKind::Map => {
                self.emit(Op::Load(res_slot));
                self.emit(Op::Load(cb_res_slot));
                self.emit(Op::Push);
                self.emit(Op::Pop);
            }
            HofKind::FlatMap => {
                self.emit(Op::Undefined);
                self.emit(Op::Load(cb_res_slot));
                self.emit(Op::Builtin(Builtin::ArrIsArray, 1));
                let not_arr = self.jump(Op::JumpIfNot);
                self.emit(Op::Load(res_slot));
                self.emit(Op::Load(cb_res_slot));
                self.emit(Op::Builtin(Builtin::ArrSpread, 1));
                self.emit(Op::Pop);
                let done_flat = self.jump(Op::Jump);
                self.land(not_arr);
                self.emit(Op::Load(res_slot));
                self.emit(Op::Load(cb_res_slot));
                self.emit(Op::Push);
                self.emit(Op::Pop);
                self.land(done_flat);
            }
            HofKind::Filter => {
                let skip = self.jump(Op::JumpIfNot);
                self.emit(Op::Load(res_slot));
                self.emit(Op::Load(elem_slot));
                self.emit(Op::Push);
                self.emit(Op::Pop);
                self.land(skip);
            }
            HofKind::Reduce | HofKind::ReduceRight => {
                self.emit(Op::Store(res_slot));
            }
            HofKind::Find | HofKind::FindLast => {
                let next = self.jump(Op::JumpIfNot);
                self.emit(Op::Load(elem_slot));
                self.emit(Op::Store(res_slot));
                short_jump = Some(self.jump(Op::Jump));
                self.land(next);
            }
            HofKind::FindIndex | HofKind::FindLastIndex => {
                let next = self.jump(Op::JumpIfNot);
                self.emit(Op::Load(idx_slot));
                self.emit(Op::Store(res_slot));
                short_jump = Some(self.jump(Op::Jump));
                self.land(next);
            }
            HofKind::Some => {
                let next = self.jump(Op::JumpIfNot);
                self.emit(Op::True);
                self.emit(Op::Store(res_slot));
                short_jump = Some(self.jump(Op::Jump));
                self.land(next);
            }
            HofKind::Every => {
                self.emit(Op::Not);
                let next = self.jump(Op::JumpIfNot);
                self.emit(Op::False);
                self.emit(Op::Store(res_slot));
                short_jump = Some(self.jump(Op::Jump));
                self.land(next);
            }
        }

        self.emit(Op::Load(step_slot));
        self.emit_number(1.0);
        self.emit(Op::Add);
        self.emit(Op::Store(step_slot));
        self.emit(Op::Jump(head_pc));

        self.land(exit_jump);
        if let Some(sj) = short_jump {
            self.land(sj);
        }
        self.finish_loop_meta(
            head_pc,
            Some(exit_jump as u32),
            body_pc,
            live_slots,
            super::loop_meta::LoopKindMeta::Hof,
            call_span.start,
            None,
        );
        self.emit(Op::Load(res_slot));
        self.slots = saved_slots;
        Ok(())
    }
}
