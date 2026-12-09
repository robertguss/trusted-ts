mod context;
mod cps;
mod cps_eval;
mod expr;
mod hof;
mod ops;
mod primitives;
mod sort;
mod statements;
mod test_driver;
mod try_stmt;

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    BindingPattern, DoWhileStatement, Expression, ForOfStatement, ForStatement, ForStatementInit,
    ForStatementLeft, Function, Statement, SwitchStatement, TSTypeAnnotation, VariableDeclaration,
    WhileStatement,
};
use oxc_span::{GetSpan, Span};

use super::check::allow;
use super::diag::{Allowed, MAX_NESTING, line_col, refuse, refuse_kind, too_deep};
use super::loop_meta::LoopKindMeta;
use tts_kernel::bytecode::{self, Builtin, Op};

pub(crate) use context::Context;

#[derive(Clone, Copy)]
pub(super) struct Local {
    pub slot: u32,
    pub constant: bool,
}

pub(super) type ResolvedRegex = (Box<[u16]>, bool, Span);
type ScopeHit<'a> = Result<Option<Local>, &'a (Box<[u16]>, bool)>;

#[derive(Default)]
pub(super) struct Scope<'a> {
    pub declared: HashMap<&'a str, Local>,
    pub regexes: HashMap<&'a str, (Box<[u16]>, bool)>,
    pub mocks: HashMap<&'a str, &'a oxc_ast::ast::ObjectExpression<'a>>,
    pub later: HashSet<&'a str>,
}

pub(super) enum FlowKind {
    Loop { continue_jumps: Vec<usize> },
    Switch,
}

pub(super) struct Flow<'a> {
    pub label: Option<&'a str>,
    pub kind: FlowKind,
    pub break_jumps: Vec<usize>,
}

pub(super) struct CallbackCtx {
    pub min_mutable_slot: u32,
    pub res_slot: u32,
    pub return_jumps: Vec<usize>,
}

pub(super) struct InlineRetCtx {
    pub res_slot: u32,
    pub return_jumps: Vec<usize>,
}

pub(crate) struct Emitter<'a, 'c, 'n> {
    context: &'c mut Context<'a, 'n>,
    code: Vec<Op>,
    spans: Vec<(u32, u32)>,
    current_span: Span,
    scopes: Vec<Scope<'a>>,
    flows: Vec<Flow<'a>>,
    outer_cb_labels: HashSet<&'a str>,
    callback: Option<CallbackCtx>,
    inline_ret: Option<InlineRetCtx>,
    inline_depth: usize,
    inline_sites: usize,
    caps_name: Option<&'a str>,
    allow_await: bool,
    test_async: bool,
    cps: Option<cps::CpsState<'a, 'c>>,
    slots: u32,
    most_slots: u32,
    depth: u32,
    most_depth: u32,
    nesting: usize,
    handlers: Vec<bytecode::Handler>,
    finalizers: Vec<try_stmt::FinallyCtx>,
    fn_ret_slot: Option<u32>,
}

impl<'a, 'c, 'n> Emitter<'a, 'c, 'n> {
    pub(super) fn new(context: &'c mut Context<'a, 'n>, current_span: Span) -> Self {
        Self {
            context,
            code: Vec::new(),
            spans: Vec::new(),
            current_span,
            scopes: vec![Scope::default()],
            flows: Vec::new(),
            outer_cb_labels: HashSet::new(),
            callback: None,
            inline_ret: None,
            inline_depth: 0,
            inline_sites: 0,
            caps_name: None,
            allow_await: false,
            test_async: false,
            cps: None,
            slots: 0,
            most_slots: 0,
            depth: 0,
            most_depth: 0,
            nesting: 0,
            handlers: Vec::new(),
            finalizers: Vec::new(),
            fn_ret_slot: None,
        }
    }

    pub(crate) fn compile_function(
        context: &mut Context<'a, '_>,
        function: &'a Function<'a>,
        allow_defaults: bool,
    ) -> Allowed<bytecode::Function> {
        let params = allow::signature(
            function,
            &context.aliases,
            &context.functions,
            allow_defaults,
        )?;
        for ann in function
            .params
            .items
            .iter()
            .filter_map(|p| p.type_annotation.as_deref())
            .chain(function.return_type.as_deref())
        {
            allow::check_no_disallowed_alias(&ann.type_annotation, &context.disallowed_aliases, 0)?;
        }
        let Some(body) = &function.body else {
            return refuse(function.span, "a function needs a body");
        };
        let mut emitter = Emitter::new(context, function.span);
        let body_decls = declared_in(&body.statements);
        let mut init_later = body_decls.clone();
        init_later.extend(params.iter().map(|&(name, _)| name));
        emitter.scopes[0].later = init_later;
        let param_slots: Vec<u32> = (0..params.len()).map(|_| emitter.scratch_slot()).collect();
        let base_slots = emitter.slots;
        for (&(name, default_expr), &slot) in params.iter().zip(&param_slots) {
            if let Some(init_expr) = default_expr {
                emitter.emit_undef_default(slot, init_expr)?;
                emitter.slots = base_slots;
            }
            emitter.scopes[0].later.remove(name);
            emitter.scopes[0].declared.insert(
                name,
                Local {
                    slot,
                    constant: false,
                },
            );
        }
        emitter.scopes[0].later = body_decls;
        for statement in &body.statements {
            emitter.statement(statement)?;
        }
        emitter.current_span = body.span;
        emitter.emit_ops(&[Op::Undefined, Op::Return]);
        let fname = function
            .id
            .as_ref()
            .map_or_else(String::new, |id| id.name.to_string());
        Ok(emitter.into_function(fname, params.len() as u32, 0))
    }
}

impl<'a> Emitter<'a, '_, '_> {
    fn emit_await_suspend(
        &mut self,
        awaited: &'a oxc_ast::ast::AwaitExpression<'a>,
    ) -> Allowed<()> {
        if self.emit_test_await(awaited)? {
            Ok(())
        } else {
            self.emit_actor_await(awaited)
        }
    }

    fn emit_async_test_expression(&mut self, expression: &'a Expression<'a>) -> Allowed<bool> {
        if self.test_async
            && let Expression::AwaitExpression(awaited) = expression
        {
            self.emit_await_suspend(awaited)?;
            self.emit(Op::Load(cps::SLOT_ANS));
            return Ok(true);
        }
        Ok(false)
    }

    pub(super) fn block(&mut self, statements: &'a [Statement<'a>]) -> Allowed<()> {
        let slots = self.slots;
        self.push_scope(declared_in(statements));
        for statement in statements {
            self.statement(statement)?;
        }
        self.scopes.pop();
        self.slots = slots;
        Ok(())
    }

    pub(super) fn statement(&mut self, statement: &'a Statement<'a>) -> Allowed<()> {
        self.with_span_nesting(statement.span(), |this| this.statement_inner(statement))
    }

    fn statement_inner(&mut self, statement: &'a Statement<'a>) -> Allowed<()> {
        match statement {
            Statement::VariableDeclaration(declaration) => self.declaration(declaration)?,
            Statement::ExpressionStatement(statement) => match &statement.expression {
                Expression::AwaitExpression(aw) if self.allow_await => {
                    self.emit_await_suspend(aw)?;
                }
                Expression::AssignmentExpression(assignment)
                    if self.allow_await
                        && matches!(&assignment.right, Expression::AwaitExpression(_)) =>
                {
                    self.await_assignment(assignment)?;
                }
                Expression::AssignmentExpression(assignment) => self.assignment(assignment)?,
                Expression::UpdateExpression(update) => self.update_expression(update, false)?,
                expression => {
                    self.expression(expression)?;
                    self.emit(Op::Pop);
                }
            },
            Statement::IfStatement(branch) => {
                self.expression(&branch.test)?;
                let otherwise = self.jump(Op::JumpIfNot);
                self.block(std::slice::from_ref(&branch.consequent))?;
                if let Some(alternate) = &branch.alternate {
                    let end = self.jump(Op::Jump);
                    self.land(otherwise);
                    self.block(std::slice::from_ref(alternate))?;
                    self.land(end);
                } else {
                    self.land(otherwise);
                }
            }
            Statement::WhileStatement(r) => self.while_statement(r, None, r.span.start)?,
            Statement::DoWhileStatement(r) => self.do_while_statement(r, None, r.span.start)?,
            Statement::ForStatement(f) => self.for_statement(f, None, f.span.start)?,
            Statement::ForOfStatement(f) => self.for_of(f, None, f.span.start)?,
            Statement::LabeledStatement(l) => self.labeled_statement(l)?,
            Statement::SwitchStatement(sw) => {
                if self.cps.is_some() {
                    cps::check_switch_await_fallthrough(sw)?;
                }
                self.switch_statement(sw)?;
            }
            Statement::BreakStatement(brk) => self.emit_flow_jump(
                brk.span,
                brk.label.as_ref().map(|l| (l.name.as_str(), l.span)),
                false,
            )?,
            Statement::ContinueStatement(cont) => self.emit_flow_jump(
                cont.span,
                cont.label.as_ref().map(|l| (l.name.as_str(), l.span)),
                true,
            )?,
            Statement::ReturnStatement(done) => self.emit_return(done.argument.as_ref())?,
            Statement::ThrowStatement(thr) => self.throw_statement(thr)?,
            Statement::TryStatement(try_stmt) => self.try_statement(try_stmt)?,
            Statement::BlockStatement(block) => self.block(&block.body)?,
            Statement::FunctionDeclaration(function) => {
                return refuse(
                    function.span,
                    "a function inside a function is not allowed (no closures)",
                );
            }
            other => return refuse_kind(other),
        }
        Ok(())
    }
}

pub(super) fn collect_pattern_names<'a>(
    pattern: &'a BindingPattern<'a>,
    out: &mut HashSet<&'a str>,
) {
    match pattern {
        BindingPattern::BindingIdentifier(id) => {
            out.insert(id.name.as_str());
        }
        BindingPattern::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_pattern_names(&prop.value, out);
            }
            if let Some(rest) = &obj.rest {
                collect_pattern_names(&rest.argument, out);
            }
        }
        BindingPattern::ArrayPattern(arr) => {
            for elem in arr.elements.iter().flatten() {
                collect_pattern_names(elem, out);
            }
            if let Some(rest) = &arr.rest {
                collect_pattern_names(&rest.argument, out);
            }
        }
        BindingPattern::AssignmentPattern(assign) => {
            collect_pattern_names(&assign.left, out);
        }
    }
}

pub(super) fn declared_in<'a>(statements: &'a [Statement<'a>]) -> HashSet<&'a str> {
    let mut out = HashSet::new();
    for statement in statements {
        if let Statement::VariableDeclaration(declaration) = statement {
            for declarator in &declaration.declarations {
                collect_pattern_names(&declarator.id, &mut out);
            }
        }
    }
    out
}
