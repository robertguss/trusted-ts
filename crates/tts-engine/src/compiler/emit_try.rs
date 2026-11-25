//! Structured exception lowering for `try`/`catch`/`finally` and `throw` (`contract/contract.md` §2.2, §3.5).

use std::collections::HashMap;

use oxc_ast::ast::{
    BindingPattern, CatchClause, Expression, Statement, ThrowStatement, TryStatement,
};
use oxc_span::Span;
use tts_kernel::bytecode::{self, Op};

use super::allow::{self, Allowed, refuse};
use super::cps_caps::find_await_stmt;
use super::emit::{Emitter, FlowKind, Scope, declared_in};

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

fn find_await_in_try(try_stmt: &TryStatement<'_>) -> Option<Span> {
    try_stmt
        .block
        .body
        .iter()
        .find_map(find_await_stmt)
        .or_else(|| {
            try_stmt
                .handler
                .as_ref()
                .and_then(|c| c.body.body.iter().find_map(find_await_stmt))
        })
        .or_else(|| {
            try_stmt
                .finalizer
                .as_ref()
                .and_then(|f| f.body.iter().find_map(find_await_stmt))
        })
}

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn throw_statement(&mut self, thr: &'a ThrowStatement<'a>) -> Allowed<()> {
        let entry_depth = self.depth;
        self.expression(&thr.argument)?;
        self.emit(Op::Throw);
        debug_assert_eq!(self.depth, entry_depth);
        Ok(())
    }

    pub(super) fn emit_break(&mut self, span: Span, label_present: bool) -> Allowed<()> {
        if label_present {
            return refuse(span, "labelled break is not allowed");
        }
        let Some(target_flow_idx) = self.flows.len().checked_sub(1) else {
            return refuse(span, "break is only allowed inside a loop or switch");
        };
        self.route_break(target_flow_idx);
        Ok(())
    }

    pub(super) fn emit_continue(&mut self, span: Span, label_present: bool) -> Allowed<()> {
        if label_present {
            return refuse(span, "labelled continue is not allowed");
        }
        let Some(target_flow_idx) = self
            .flows
            .iter()
            .rposition(|f| matches!(f.kind, FlowKind::Loop { .. }))
        else {
            return refuse(span, "continue is only allowed inside a loop");
        };
        self.route_continue(target_flow_idx);
        Ok(())
    }

    pub(super) fn emit_return(&mut self, argument: Option<&'a Expression<'a>>) -> Allowed<()> {
        if self.finalizers.is_empty() {
            if let Some(res_slot) = self.callback.as_ref().map(|cb| cb.res_slot) {
                match argument {
                    Some(value) => self.expression(value)?,
                    None => self.emit(Op::Undefined),
                }
                self.emit(Op::Store(res_slot));
                let j = self.jump(Op::Jump);
                if let Some(cb) = self.callback.as_mut() {
                    cb.return_jumps.push(j);
                }
            } else if self.cps.is_some() {
                self.emit_terminal_return(argument)?;
            } else {
                match argument {
                    Some(value) => self.expression(value)?,
                    None => self.emit(Op::Undefined),
                }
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
        match argument {
            Some(value) => self.expression(value)?,
            None => self.emit(Op::Undefined),
        }
        self.emit(Op::Store(dest_slot));
        self.route_return_after_store();
        Ok(())
    }

    fn route_break(&mut self, target_flow_idx: usize) {
        if let Some((kind_slot, tag)) = self
            .finalizers
            .last_mut()
            .filter(|fin| fin.flow_depth > target_flow_idx)
            .map(|fin| {
                (
                    fin.kind_slot,
                    fin.register_exit(FinallyExit::Break(target_flow_idx)),
                )
            })
        {
            self.emit_number(tag);
            self.emit(Op::Store(kind_slot));
            let j = self.jump(Op::Jump);
            self.finalizers
                .last_mut()
                .expect("invariant: checked active finally")
                .to_finally_jumps
                .push(j);
        } else {
            let j = self.jump(Op::Jump);
            self.flows[target_flow_idx].break_jumps.push(j);
        }
    }

    fn route_continue(&mut self, target_flow_idx: usize) {
        if let Some((kind_slot, tag)) = self
            .finalizers
            .last_mut()
            .filter(|fin| fin.flow_depth > target_flow_idx)
            .map(|fin| {
                (
                    fin.kind_slot,
                    fin.register_exit(FinallyExit::Continue(target_flow_idx)),
                )
            })
        {
            self.emit_number(tag);
            self.emit(Op::Store(kind_slot));
            let j = self.jump(Op::Jump);
            self.finalizers
                .last_mut()
                .expect("invariant: checked active finally")
                .to_finally_jumps
                .push(j);
        } else {
            let j = self.jump(Op::Jump);
            if let FlowKind::Loop { continue_jumps } = &mut self.flows[target_flow_idx].kind {
                continue_jumps.push(j);
            }
        }
    }

    fn route_return_after_store(&mut self) {
        if let Some((kind_slot, tag)) = self
            .finalizers
            .last_mut()
            .map(|fin| (fin.kind_slot, fin.register_exit(FinallyExit::Return)))
        {
            self.emit_number(tag);
            self.emit(Op::Store(kind_slot));
            let j = self.jump(Op::Jump);
            self.finalizers
                .last_mut()
                .expect("invariant: checked active finally")
                .to_finally_jumps
                .push(j);
        } else if self.callback.is_some() {
            let j = self.jump(Op::Jump);
            if let Some(cb) = self.callback.as_mut() {
                cb.return_jumps.push(j);
            }
        } else if self.cps.is_some() {
            let ret_slot = self
                .fn_ret_slot
                .expect("invariant: fn_ret_slot allocated for finally return");
            self.emit_terminal_return_slot(ret_slot);
        } else {
            let ret_slot = self
                .fn_ret_slot
                .expect("invariant: fn_ret_slot allocated for finally return");
            self.emit(Op::Load(ret_slot));
            self.emit(Op::Return);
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
        if let Some(aw_span) = find_await_in_try(try_stmt) {
            return refuse(
                aw_span,
                "await is not allowed inside try, catch, or finally",
            );
        }
        if try_stmt.handler.is_none() && try_stmt.finalizer.is_none() {
            return refuse(try_stmt.span, "try statement requires catch or finally");
        }
        if self.finalizers.len() >= allow::MAX_NESTING {
            return allow::too_deep(try_stmt.span.start as usize);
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
        let kind_slot = self.scratch_slot();
        let exc_slot = self.scratch_slot();

        self.finalizers.push(FinallyCtx {
            kind_slot,
            flow_depth: self.flows.len(),
            to_finally_jumps: Vec::new(),
            exits: Vec::new(),
        });

        let guarded_start = self.code.len() as u32;
        let guarded_res = if let Some(catch_clause) = try_stmt.handler.as_deref() {
            self.emit_try_catch(&try_stmt.block.body, catch_clause)
        } else {
            self.block(&try_stmt.block.body)
        };
        let fin_ctx = self
            .finalizers
            .pop()
            .expect("invariant: matching FinallyCtx pop");
        if let Err(err) = guarded_res {
            if allocated_fn_ret {
                self.fn_ret_slot = None;
            }
            self.slots = saved_slots;
            return Err(err);
        }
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

        let fin_res = self.block(&fin_block.body);
        if let Err(err) = fin_res {
            if allocated_fn_ret {
                self.fn_ret_slot = None;
            }
            self.slots = saved_slots;
            return Err(err);
        }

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
            let tag = (idx + 2) as f64;
            self.emit(Op::Load(kind_slot));
            self.emit_number(tag);
            self.emit(Op::Eq);
            let not_this = self.jump(Op::JumpIfNot);
            self.emit_finally_exit(exit);
            self.land(not_this);
        }

        if allocated_fn_ret {
            self.fn_ret_slot = None;
        }
        self.slots = saved_slots;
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
                if self.caps_name == Some(name) {
                    return refuse(
                        id.span,
                        format!("the caps parameter {name} may not be shadowed"),
                    );
                }
                allow::local(name, id.span, &self.context.functions)?;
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
