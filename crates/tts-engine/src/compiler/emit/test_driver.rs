use oxc_ast::ast::{AwaitExpression, Expression, ObjectExpression, ObjectPropertyKind};
use oxc_span::GetSpan;
use tts_kernel::bytecode::{self, Builtin, Op};

use super::super::check::{allow, cps_caps::CapOp};
use super::super::diag::{Allowed, refuse};
use super::Context;
use super::cps::SLOT_ANS;
use super::{Emitter, InlineRetCtx, declared_in};

impl<'a> Emitter<'a, '_, '_> {
    pub(crate) fn compile_async_test(
        context: &mut Context<'a, '_>,
        function: &'a oxc_ast::ast::Function<'a>,
    ) -> Allowed<bytecode::Function> {
        let Some(body) = &function.body else {
            return refuse(function.span, "async test needs a body");
        };
        let mut em = Emitter::new(context, function.span);
        em.allow_await = true;
        em.test_async = true;
        while em.slots <= SLOT_ANS {
            em.scratch_slot();
        }
        em.scopes[0].later = declared_in(&body.statements);
        for stmt in &body.statements {
            em.statement(stmt)?;
        }
        em.emit_ops(&[Op::Undefined, Op::Return]);
        let name = function
            .id
            .as_ref()
            .map_or_else(String::new, |id| id.name.to_string());
        Ok(em.into_function(name, 0, 0))
    }

    pub(super) fn declare_test_mock(
        &mut self,
        name: &'a str,
        object: &'a ObjectExpression<'a>,
    ) -> Allowed<bool> {
        let is_method = |property: &ObjectPropertyKind<'_>| {
            matches!(property,
            ObjectPropertyKind::ObjectProperty(p) if matches!(p.value,
                Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)))
        };
        if !object.properties.iter().any(is_method) {
            return Ok(false);
        }
        for property in &object.properties {
            let ObjectPropertyKind::ObjectProperty(prop) = property else {
                return refuse(property.span(), "capability mocks require explicit methods");
            };
            if !is_method(property) || prop.computed || allow::static_key(&prop.key).is_none() {
                return refuse(prop.span, "capability mocks require explicit methods");
            }
        }
        if let Some(scope) = self.scopes.last_mut() {
            scope.later.remove(name);
            scope.mocks.insert(name, object);
        }
        Ok(true)
    }

    fn mock_object(&self, expr: &'a Expression<'a>) -> Allowed<&'a ObjectExpression<'a>> {
        if let Expression::ObjectExpression(object) = expr {
            return Ok(object);
        }
        if let Expression::Identifier(id) = expr {
            let name = id.name.as_str();
            for scope in self.scopes.iter().rev() {
                if let Some(&object) = scope.mocks.get(name) {
                    return Ok(object);
                }
                if scope.later.contains(name) || scope.declared.contains_key(name) {
                    break;
                }
            }
        }
        refuse(
            expr.span(),
            "awaited handle requires a literal capability mock object",
        )
    }

    pub(super) fn emit_test_await(&mut self, awaited: &'a AwaitExpression<'a>) -> Allowed<bool> {
        if !self.context.test_mode {
            return Ok(false);
        }
        let Expression::CallExpression(call) = &awaited.argument else {
            return Ok(false);
        };
        if self.emit_test_promise(call)? {
            self.emit(Op::Store(SLOT_ANS));
            return Ok(true);
        }
        let Expression::Identifier(id) = &call.callee else {
            return Ok(false);
        };
        let Some(&(callee, _)) = self.context.functions.get(id.name.as_str()) else {
            return Ok(false);
        };
        let Some(&(caps, invariant)) = self.context.test_handles.get(&callee) else {
            return Ok(false);
        };
        if !self.test_async || self.is_local_or_const(id.name.as_str(), id.span)? {
            return refuse(id.span, "async handle calls require an async test");
        }
        let expected = if caps == 0 { 2 } else { 3 };
        if call.optional || call.type_arguments.is_some() || call.arguments.len() != expected {
            return refuse(
                call.span,
                format!("awaited handle takes exactly {expected} arguments"),
            );
        }
        let args = call
            .arguments
            .iter()
            .map(|arg| {
                arg.as_expression()
                    .ok_or_else(|| super::super::diag::Refused {
                        at: arg.span().start,
                        what: "spread arguments are not allowed".into(),
                    })
            })
            .collect::<Allowed<Vec<_>>>()?;
        let mock = args.get(2).map(|expr| self.mock_object(expr)).transpose()?;
        let saved = self.slots;
        self.expression(args[0])?;
        let state = self.emit_store_scratch();
        self.expression(args[1])?;
        let msg = self.emit_store_scratch();
        self.drive_handle(callee, invariant, state, msg, mock)?;
        self.slots = saved;
        Ok(true)
    }

    fn drive_handle(
        &mut self,
        callee: u32,
        invariant: Option<u32>,
        state: u32,
        msg: u32,
        mock: Option<&'a ObjectExpression<'a>>,
    ) -> Allowed<()> {
        let result = self.scratch_slot();
        let point = self.code.len() as u32;
        self.emit_ops(&[
            Op::Load(state),
            Op::Load(msg),
            Op::Call(callee),
            Op::Store(result),
        ]);
        if invariant.is_some() || mock.is_some() {
            self.emit(Op::Load(result));
            self.emit_number(0.0);
            self.emit_ops(&[Op::Index, Op::Store(state)]);
        }
        if let Some(mock) = mock {
            let frames = self.intern("__tts_frames");
            self.emit_is_wrapped_state(state, frames);
            let finished = self.jump(Op::JumpIfNot);
            if let Some(invariant) = invariant {
                self.require_invariant(invariant, state, true);
            }
            self.emit(Op::Load(result));
            self.emit_number(1.0);
            self.emit(Op::Index);
            let effect = self.emit_store_scratch();
            for op in [
                CapOp::Ask,
                CapOp::Peer,
                CapOp::Http,
                CapOp::Timer,
                CapOp::Kv,
                CapOp::Crypto,
            ] {
                let key = self.intern(op.as_str());
                let request = self.scratch_slot();
                self.emit_get_to_slot(effect, key, request);
                self.emit_ops(&[Op::Load(request), Op::Undefined, Op::Ne]);
                let other = self.jump(Op::JumpIfNot);
                let depth = self.depth;
                if self.emit_mock_method(op, mock, request)? {
                    let answer = self.emit_store_scratch();
                    let tag = self.intern("tag");
                    let from = self.intern("from");
                    let shape = self.intern_shape(vec![from, tag]);
                    self.emit_text_str(op.envelope_from());
                    self.emit_ops(&[
                        Op::Load(request),
                        Op::Get(tag),
                        Op::Object(shape),
                        Op::Load(answer),
                        Op::Builtin(Builtin::ObjAssign, 1),
                        Op::Store(msg),
                        Op::Jump(point),
                    ]);
                } else {
                    self.emit_runtime_error();
                }
                self.depth = depth;
                self.land(other);
            }
            let depth = self.depth;
            self.emit_runtime_error();
            self.depth = depth;
            self.land(finished);
        }
        if let Some(invariant) = invariant {
            self.require_invariant(invariant, state, false);
        }
        self.emit_ops(&[Op::Load(result), Op::Store(SLOT_ANS)]);
        Ok(())
    }

    fn require_invariant(&mut self, invariant: u32, state: u32, wrapped: bool) {
        self.emit(Op::Load(state));
        if wrapped {
            let key = self.intern("__tts_state");
            self.emit(Op::Get(key));
        }
        self.emit_ops(&[Op::Call(invariant), Op::Not]);
        let ok = self.jump(Op::JumpIfNot);
        let depth = self.depth;
        self.emit_runtime_error();
        self.depth = depth;
        self.land(ok);
    }

    fn emit_mock_method(
        &mut self,
        op: CapOp,
        object: &'a ObjectExpression<'a>,
        request: u32,
    ) -> Allowed<bool> {
        let method = object.properties.iter().rev().find_map(|prop| match prop {
            ObjectPropertyKind::ObjectProperty(prop)
                if !prop.computed
                    && allow::static_key(&prop.key).is_some_and(|(key, _)| key == op.as_str()) =>
            {
                Some(&prop.value)
            }
            _ => None,
        });
        let (params, body, expr, span) = match method {
            Some(Expression::ArrowFunctionExpression(arrow)) => (
                &arrow.params,
                arrow.body.as_function_body(),
                arrow.body.as_expression(),
                arrow.span,
            ),
            Some(Expression::FunctionExpression(function)) => (
                &function.params,
                function.body.as_deref(),
                None,
                function.span,
            ),
            Some(other) => return refuse(other.span(), "a capability mock must be a method"),
            None => return Ok(false),
        };
        if params.rest.is_some() || params.items.len() > op.arity() {
            return refuse(span, "invalid capability mock parameters");
        }
        let args: &[&str] = match op {
            CapOp::Ask => &["box", "fn", "args"],
            CapOp::Peer => &["to", "msg"],
            CapOp::Timer => &["afterMs"],
            CapOp::Http | CapOp::Kv | CapOp::Crypto => &[],
        };
        let statements = body.map_or(&[][..], |body| body.statements.as_slice());
        let answer = self.scratch_slot();
        self.push_scope(declared_in(statements));
        for (i, param) in params.items.iter().enumerate() {
            let (name, _) = allow::plain_param(param)?;
            let slot = self.declare(name, false);
            self.emit(Op::Load(request));
            if let Some(field) = args.get(i) {
                let key = self.intern(field);
                self.emit(Op::Get(key));
            } else {
                self.emit_text_str("tag");
                self.emit(Op::Array(1));
                self.emit(Op::Builtin(Builtin::ObjOmit, 1));
            }
            self.emit(Op::Store(slot));
        }
        let old_ret = self.inline_ret.replace(InlineRetCtx {
            res_slot: answer,
            return_jumps: Vec::new(),
        });
        let old_flows = std::mem::take(&mut self.flows);
        let old_finalizers = std::mem::take(&mut self.finalizers);
        let old_fn_ret = self.fn_ret_slot.take();
        if let Some(expr) = expr {
            self.expression(expr)?;
        } else {
            for stmt in statements {
                self.statement(stmt)?;
            }
            self.emit(Op::Undefined);
        }
        self.emit(Op::Store(answer));
        if let Some(ret) = self.inline_ret.take() {
            for jump in ret.return_jumps {
                self.land(jump);
            }
        }
        self.inline_ret = old_ret;
        self.flows = old_flows;
        self.finalizers = old_finalizers;
        self.fn_ret_slot = old_fn_ret;
        self.scopes.pop();
        self.emit(Op::Load(answer));
        Ok(true)
    }
}
