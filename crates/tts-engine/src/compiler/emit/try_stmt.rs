//! Structured exception lowering for `try`/`catch`/`finally` and `throw` (`contract/contract.md` §2.2, §3.5).

use std::collections::HashMap;

use oxc_ast::ast::{
    BindingPattern, CatchClause, Expression, LabeledStatement, Statement, ThrowStatement,
    TryStatement,
};
use oxc_span::Span;
use tts_kernel::bytecode::{self, Op};

use super::super::diag::{Allowed, MAX_NESTING, refuse, too_deep};
use super::{Emitter, FlowKind, Scope, declared_in};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FinallyExit {
    Return,
    Break(usize),
    Continue(usize),
}

pub(super) struct FinallyCtx {
    pub kind_slot: u32,
    pub flow_depth: usize,
    pub to_finally_jumps: Vec<usize>,
    pub exits: Vec<FinallyExit>,
}

impl FinallyCtx {
    fn register_exit(&mut self, exit: FinallyExit) -> f64 {
        let idx = match self.exits.iter().position(|&existing| existing == exit) {
            Some(pos) => pos,
            None => {
                let pos = self.exits.len();
                self.exits.push(exit);
                pos
            }
        };
        (idx + 2) as f64
    }
}

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn throw_statement(&mut self, thr: &'a ThrowStatement<'a>) -> Allowed<()> {
        let entry_depth = self.depth;
        self.expression(&thr.argument)?;
        self.emit(Op::Throw);
        debug_assert_eq!(self.depth, entry_depth);
        Ok(())
    }

    pub(super) fn labeled_statement(&mut self, labeled: &'a LabeledStatement<'a>) -> Allowed<()> {
        let name = labeled.label.name.as_str();
        if self.outer_cb_labels.contains(name) || self.flows.iter().any(|f| f.label == Some(name)) {
            return refuse(
                labeled.label.span,
                format!("duplicate label {name} in enclosing scope"),
            );
        }
        let start = labeled.span.start;
        match &labeled.body {
            Statement::WhileStatement(w) => self.while_statement(w, Some(name), start),
            Statement::DoWhileStatement(d) => self.do_while_statement(d, Some(name), start),
            Statement::ForStatement(f) => self.for_statement(f, Some(name), start),
            Statement::ForOfStatement(fo) => self.for_of(fo, Some(name), start),
            _ => refuse(
                labeled.span,
                "labels are only allowed on while, do-while, for, and for-of loops",
            ),
        }
    }

    fn resolve_target_label(&self, lbl: &str, lbl_span: Span) -> Allowed<usize> {
        if let Some(idx) = self.flows.iter().rposition(|f| f.label == Some(lbl)) {
            return Ok(idx);
        }
        if self.outer_cb_labels.contains(lbl) {
            return refuse(
                lbl_span,
                format!("label {lbl} cannot be targeted across a callback boundary"),
            );
        }
        refuse(lbl_span, format!("unknown label {lbl}"))
    }

    pub(super) fn emit_break(&mut self, span: Span, label: Option<(&'a str, Span)>) -> Allowed<()> {
        let target_flow_idx = match label {
            Some((lbl, lbl_span)) => self.resolve_target_label(lbl, lbl_span)?,
            None => {
                let Some(idx) = self.flows.len().checked_sub(1) else {
                    return refuse(span, "break is only allowed inside a loop or switch");
                };
                idx
            }
        };
        self.route_break(target_flow_idx);
        Ok(())
    }

    pub(super) fn emit_continue(
        &mut self,
        span: Span,
        label: Option<(&'a str, Span)>,
    ) -> Allowed<()> {
        let target_flow_idx = match label {
            Some((lbl, lbl_span)) => self.resolve_target_label(lbl, lbl_span)?,
            None => {
                let Some(idx) = self
                    .flows
                    .iter()
                    .rposition(|f| matches!(f.kind, FlowKind::Loop { .. }))
                else {
                    return refuse(span, "continue is only allowed inside a loop");
                };
                idx
            }
        };
        self.route_continue(target_flow_idx);
        Ok(())
    }

    fn emit_opt_expr(&mut self, argument: Option<&'a Expression<'a>>) -> Allowed<()> {
        match argument {
            Some(value) => self.expression(value),
            None => {
                self.emit(Op::Undefined);
                Ok(())
            }
        }
    }

    pub(super) fn emit_return(&mut self, argument: Option<&'a Expression<'a>>) -> Allowed<()> {
        if self.finalizers.is_empty() {
            if let Some(res_slot) = self.callback.as_ref().map(|cb| cb.res_slot) {
                self.emit_opt_expr(argument)?;
                self.emit(Op::Store(res_slot));
                let j = self.jump(Op::Jump);
                if let Some(cb) = self.callback.as_mut() {
                    cb.return_jumps.push(j);
                }
            } else if self.cps.is_some() {
                self.emit_terminal_return(argument)?;
            } else {
                self.emit_opt_expr(argument)?;
                self.emit(Op::Return);
            }
            return Ok(());
        }

        if self.cps.is_some() && argument.is_none() {
            self.emit_runtime_error();
            return Ok(());
        }
        let dest_slot = match &self.callback {
            Some(cb) => cb.res_slot,
            None => self
                .fn_ret_slot
                .expect("invariant: outermost finally allocated fn_ret_slot"),
        };
        self.emit_opt_expr(argument)?;
        self.emit(Op::Store(dest_slot));
        self.route_return_after_store();
        Ok(())
    }

    fn try_route_to_finally(&mut self, min_flow: Option<usize>, exit: FinallyExit) -> bool {
        let Some((kind_slot, tag)) = self
            .finalizers
            .last_mut()
            .filter(|fin| min_flow.is_none_or(|idx| fin.flow_depth > idx))
            .map(|fin| (fin.kind_slot, fin.register_exit(exit)))
        else {
            return false;
        };
        self.emit_number(tag);
        self.emit(Op::Store(kind_slot));
        let j = self.jump(Op::Jump);
        self.finalizers.last_mut().unwrap().to_finally_jumps.push(j);
        true
    }

    fn route_break(&mut self, target_flow_idx: usize) {
        if !self.try_route_to_finally(Some(target_flow_idx), FinallyExit::Break(target_flow_idx)) {
            let j = self.jump(Op::Jump);
            self.flows[target_flow_idx].break_jumps.push(j);
        }
    }

    fn route_continue(&mut self, target_flow_idx: usize) {
        if !self.try_route_to_finally(
            Some(target_flow_idx),
            FinallyExit::Continue(target_flow_idx),
        ) {
            let j = self.jump(Op::Jump);
            if let FlowKind::Loop { continue_jumps } = &mut self.flows[target_flow_idx].kind {
                continue_jumps.push(j);
            }
        }
    }

    fn route_return_after_store(&mut self) {
        if self.try_route_to_finally(None, FinallyExit::Return) {
            return;
        }
        if self.callback.is_some() {
            let j = self.jump(Op::Jump);
            if let Some(cb) = self.callback.as_mut() {
                cb.return_jumps.push(j);
            }
        } else {
            let ret_slot = self.fn_ret_slot.unwrap();
            if self.cps.is_some() {
                self.emit_terminal_return_slot(ret_slot);
            } else {
                self.emit(Op::Load(ret_slot));
                self.emit(Op::Return);
            }
        }
    }

    fn emit_finally_exit(&mut self, exit: FinallyExit) {
        match exit {
            FinallyExit::Return => self.route_return_after_store(),
            FinallyExit::Break(target_flow_idx) => self.route_break(target_flow_idx),
            FinallyExit::Continue(target_flow_idx) => self.route_continue(target_flow_idx),
        }
    }

    pub(super) fn try_statement(&mut self, try_stmt: &'a TryStatement<'a>) -> Allowed<()> {
        if try_stmt.handler.is_none() && try_stmt.finalizer.is_none() {
            return refuse(try_stmt.span, "try statement requires catch or finally");
        }
        if self.finalizers.len() >= MAX_NESTING {
            return too_deep(try_stmt.span.start as usize);
        }

        let saved_slots = self.slots;
        let try_depth = self.depth;

        let Some(fin_block) = try_stmt.finalizer.as_deref() else {
            let catch_clause = try_stmt
                .handler
                .as_deref()
                .expect("invariant: catch present when finalizer absent");
            self.emit_try_catch(&try_stmt.block.body, catch_clause)?;
            self.slots = saved_slots;
            debug_assert_eq!(self.depth, try_depth);
            return Ok(());
        };

        let allocated_fn_ret = if self.callback.is_none() && self.fn_ret_slot.is_none() {
            let slot = self.scratch_slot();
            self.fn_ret_slot = Some(slot);
            true
        } else {
            false
        };
        let res = (|| -> Allowed<()> {
            let kind_slot = self.scratch_slot();
            let exc_slot = self.scratch_slot();
            self.finalizers.push(FinallyCtx {
                kind_slot,
                flow_depth: self.flows.len(),
                to_finally_jumps: Vec::new(),
                exits: Vec::new(),
            });

            let guarded_start = self.code.len() as u32;
            let guarded_res = match try_stmt.handler.as_deref() {
                Some(catch_clause) => self.emit_try_catch(&try_stmt.block.body, catch_clause),
                None => self.block(&try_stmt.block.body),
            };
            let fin_ctx = self
                .finalizers
                .pop()
                .expect("invariant: matching FinallyCtx pop");
            guarded_res?;
            let guarded_end = self.code.len() as u32;

            self.current_span = fin_block.span;
            self.emit_number(0.0);
            self.emit(Op::Store(kind_slot));
            let normal_to_fin = self.jump(Op::Jump);

            let has_rethrow_handler = guarded_start < guarded_end;
            if has_rethrow_handler {
                let rethrow_stub_pc = self.code.len() as u32;
                self.handlers.push(bytecode::Handler {
                    start: guarded_start,
                    end: guarded_end,
                    target: rethrow_stub_pc,
                    stack_depth: try_depth,
                });
                self.depth = try_depth + 1;
                self.most_depth = self.most_depth.max(self.depth);
                self.emit(Op::Store(exc_slot));
                self.emit_number(1.0);
                self.emit(Op::Store(kind_slot));
            }

            self.land(normal_to_fin);
            for jump in fin_ctx.to_finally_jumps {
                self.land(jump);
            }
            self.block(&fin_block.body)?;

            self.current_span = try_stmt.span;
            if has_rethrow_handler {
                self.emit(Op::Load(kind_slot));
                self.emit_number(1.0);
                self.emit(Op::Eq);
                let not_exc = self.jump(Op::JumpIfNot);
                self.emit(Op::Load(exc_slot));
                self.emit(Op::Throw);
                self.land(not_exc);
            }
            for (idx, exit) in fin_ctx.exits.into_iter().enumerate() {
                self.emit(Op::Load(kind_slot));
                self.emit_number((idx + 2) as f64);
                self.emit(Op::Eq);
                let not_this = self.jump(Op::JumpIfNot);
                self.emit_finally_exit(exit);
                self.land(not_this);
            }
            Ok(())
        })();

        if allocated_fn_ret {
            self.fn_ret_slot = None;
        }
        self.slots = saved_slots;
        res?;
        debug_assert_eq!(self.depth, try_depth);
        Ok(())
    }

    fn emit_try_catch(
        &mut self,
        try_body: &'a [Statement<'a>],
        catch_clause: &'a CatchClause<'a>,
    ) -> Allowed<()> {
        let catch_name: Option<&'a str> = match &catch_clause.param {
            None => None,
            Some(param) => {
                if param.type_annotation.is_some() {
                    return refuse(
                        param.span,
                        "a catch parameter may not have a type annotation",
                    );
                }
                let BindingPattern::BindingIdentifier(id) = &param.pattern else {
                    return refuse(param.span, "a catch parameter must be a plain identifier");
                };
                let name = id.name.as_str();
                self.check_local_name(name, id.span)?;
                Some(name)
            }
        };

        let try_depth = self.depth;
        let try_start = self.code.len() as u32;
        self.block(try_body)?;
        let try_end = self.code.len() as u32;
        let over_catch = self.jump(Op::Jump);

        let catch_target = self.code.len() as u32;
        if try_start < try_end {
            self.handlers.push(bytecode::Handler {
                start: try_start,
                end: try_end,
                target: catch_target,
                stack_depth: try_depth,
            });
        }

        let catch_saved_slots = self.slots;
        self.current_span = catch_clause.span;
        self.scopes.push(Scope {
            declared: HashMap::new(),
            later: declared_in(&catch_clause.body.body),
        });
        self.depth = try_depth + 1;
        self.most_depth = self.most_depth.max(self.depth);
        match catch_name {
            Some(name) => {
                let slot = self.declare(name, false);
                self.emit(Op::Store(slot));
            }
            None => {
                self.emit(Op::Pop);
            }
        }
        let catch_res = (|| -> Allowed<()> {
            for stmt in &catch_clause.body.body {
                self.statement(stmt)?;
            }
            Ok(())
        })();
        self.scopes.pop();
        self.slots = catch_saved_slots;
        catch_res?;

        self.land(over_catch);
        debug_assert_eq!(self.depth, try_depth);
        Ok(())
    }
}
