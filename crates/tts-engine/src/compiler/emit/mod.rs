mod cps;
mod expr;
mod hof;
mod ops;
mod sort;
mod try_stmt;

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    BindingPattern, DoWhileStatement, Expression, ForOfStatement, ForStatement, ForStatementInit,
    ForStatementLeft, Function, PropertyKey, Statement, SwitchStatement, TSTypeAnnotation,
    VariableDeclaration, WhileStatement,
};
use oxc_span::{GetSpan, Span};

use super::check::allow;
use super::check::async_helpers::HelperMap;
use super::diag::{Allowed, MAX_NESTING, line_col, refuse, refuse_kind, too_deep};
use super::loop_meta::{AwaitSiteMeta, LoopKindMeta, LoopMeta};
use tts_kernel::bytecode::{self, Builtin, Op, Program};
use tts_kernel::names::Names;

pub(crate) struct Context<'a, 'n> {
    pub functions: HashMap<&'a str, (u32, u32)>,
    pub consts: HashMap<&'a str, allow::PrimConst>,
    pub arity: Vec<u32>,
    pub aliases: HashSet<&'a str>,
    pub disallowed_aliases: HashSet<&'a str>,
    pub names: &'n mut Names,
    pub program: Program,
    pub numbers: HashMap<u64, u32>,
    pub texts: HashMap<Box<[u16]>, u32>,
    pub shapes: HashMap<Box<[u32]>, u32>,
    pub source: &'a str,
    pub comments: &'a [oxc_ast::Comment],
    pub file_id: u32,
    pub cur_fn_id: u32,
    pub loop_invs: Option<Vec<LoopMeta>>,
    pub await_sites: Option<Vec<AwaitSiteMeta>>,
    pub async_helpers: Vec<HelperMap<'a>>,
    pub module_functions: Vec<HashMap<&'a str, (u32, u32)>>,
    pub module_consts: Vec<HashMap<&'a str, allow::PrimConst>>,
    pub module_aliases: Vec<HashSet<&'a str>>,
    pub module_disallowed_aliases: Vec<HashSet<&'a str>>,
    pub module_sources: Vec<&'a str>,
    pub module_comments: Vec<&'a [oxc_ast::Comment]>,
}

impl<'a, 'n> Context<'a, 'n> {
    pub(crate) fn new_base(names: &'n mut Names, files: Vec<String>, want_meta: bool) -> Self {
        Self {
            functions: HashMap::new(),
            consts: HashMap::new(),
            arity: Vec::new(),
            aliases: HashSet::new(),
            disallowed_aliases: HashSet::new(),
            names,
            program: Program {
                files,
                ..Program::default()
            },
            numbers: HashMap::new(),
            texts: HashMap::new(),
            shapes: HashMap::new(),
            source: "",
            comments: &[],
            file_id: 0,
            cur_fn_id: 0,
            loop_invs: want_meta.then(Vec::new),
            await_sites: want_meta.then(Vec::new),
            async_helpers: Vec::new(),
            module_functions: Vec::new(),
            module_consts: Vec::new(),
            module_aliases: Vec::new(),
            module_disallowed_aliases: Vec::new(),
            module_sources: Vec::new(),
            module_comments: Vec::new(),
        }
    }

    pub(crate) fn set_module(&mut self, module: usize) {
        self.functions = self.module_functions[module].clone();
        self.consts = self.module_consts[module].clone();
        self.aliases = self.module_aliases[module].clone();
        self.disallowed_aliases = self.module_disallowed_aliases[module].clone();
        self.source = self.module_sources[module];
        self.comments = self.module_comments[module];
        self.file_id = module as u32;
    }
}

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

fn intern_pool<T: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<T, u32>,
    pool: &mut Vec<T>,
    item: T,
) -> u32 {
    if let Some(&at) = map.get(&item) {
        return at;
    }
    let at = pool.len() as u32;
    pool.push(item.clone());
    map.insert(item, at);
    at
}

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn into_function(
        self,
        name: impl Into<String>,
        params: u32,
        min_slots: u32,
    ) -> bytecode::Function {
        let slots = self.most_slots.max(min_slots);
        bytecode::Function {
            name: name.into(),
            code: self.code,
            params,
            slots,
            frame: slots + 2 + self.most_depth,
            file: self.context.file_id,
            spans: self.spans,
            handlers: self.handlers,
        }
    }

    pub(super) fn intern(&mut self, name: &str) -> u32 {
        self.context.names.intern_str(name)
    }

    pub(super) fn emit(&mut self, op: Op) {
        let (pops, pushes) =
            bytecode::stack_effect(op, &self.context.program.shapes, &self.context.arity);
        self.depth = self.depth - pops + pushes;
        self.most_depth = self.most_depth.max(self.depth);
        self.code.push(op);
        self.spans
            .push(line_col(self.context.source, self.current_span.start));
    }

    pub(super) fn emit_ops(&mut self, ops: &[Op]) {
        for &op in ops {
            self.emit(op);
        }
    }

    pub(super) fn emit_store_scratch(&mut self) -> u32 {
        let slot = self.scratch_slot();
        self.emit(Op::Store(slot));
        slot
    }

    pub(super) fn emit_num_store(&mut self, value: f64, slot: u32) {
        self.emit_number(value);
        self.emit(Op::Store(slot));
    }

    pub(super) fn emit_num_scratch(&mut self, value: f64) -> u32 {
        self.emit_number(value);
        self.emit_store_scratch()
    }

    pub(super) fn push_scope(&mut self, later: HashSet<&'a str>) {
        self.scopes.push(Scope {
            later,
            ..Scope::default()
        });
    }

    pub(super) fn emit_number(&mut self, value: f64) {
        let at = *self
            .context
            .numbers
            .entry(value.to_bits())
            .or_insert_with(|| {
                let at = self.context.program.numbers.len() as u32;
                self.context.program.numbers.push(value);
                at
            });
        self.emit(Op::Number(at));
    }

    pub(super) fn emit_text_units(&mut self, units: Box<[u16]>) {
        let at = intern_pool(
            &mut self.context.texts,
            &mut self.context.program.texts,
            units,
        );
        self.emit(Op::Text(at));
    }

    pub(super) fn emit_text_str(&mut self, s: &str) {
        self.emit_text_units(s.encode_utf16().collect());
    }

    pub(super) fn intern_shape(&mut self, keys: Vec<u32>) -> u32 {
        intern_pool(
            &mut self.context.shapes,
            &mut self.context.program.shapes,
            keys.into(),
        )
    }

    pub(super) fn jump(&mut self, make: fn(u32) -> Op) -> usize {
        self.emit(make(0));
        self.code.len() - 1
    }

    pub(super) fn land(&mut self, jump: usize) {
        let here = self.code.len() as u32;
        self.land_to(jump, here);
    }

    pub(super) fn land_to(&mut self, jump: usize, target: u32) {
        self.code[jump] = match self.code[jump] {
            Op::JumpIfNot(_) => Op::JumpIfNot(target),
            Op::And(_) => Op::And(target),
            Op::Or(_) => Op::Or(target),
            _ => Op::Jump(target),
        };
    }

    pub(super) fn scratch_slot(&mut self) -> u32 {
        let slot = self.slots;
        self.slots += 1;
        self.most_slots = self.most_slots.max(self.slots);
        slot
    }

    pub(super) fn declare(&mut self, name: &'a str, constant: bool) -> u32 {
        let slot = self.scratch_slot();
        if let Some(scope) = self.scopes.last_mut() {
            scope.declared.insert(name, Local { slot, constant });
        }
        slot
    }

    fn lookup_scope(&self, name: &str, span: Span) -> Allowed<ScopeHit<'_>> {
        for scope in self.scopes.iter().rev() {
            if let Some(&local) = scope.declared.get(name) {
                return Ok(Ok(Some(local)));
            }
            if let Some(re) = scope.regexes.get(name) {
                return Ok(Err(re));
            }
            if scope.later.contains(name) {
                return refuse(span, format!("{name} is used before its declaration"));
            }
        }
        Ok(Ok(None))
    }

    pub(super) fn resolve(&self, name: &str, span: Span) -> Allowed<Option<Local>> {
        Ok(self.lookup_scope(name, span)?.ok().flatten())
    }

    pub(super) fn has_local_regex(&self, name: &str) -> bool {
        self.scopes
            .iter()
            .rev()
            .find_map(|s| {
                s.declared
                    .contains_key(name)
                    .then_some(false)
                    .or_else(|| s.regexes.contains_key(name).then_some(true))
            })
            .unwrap_or(false)
    }

    pub(super) fn resolve_regex(
        &self,
        mut expr: &'a Expression<'a>,
    ) -> Allowed<Option<ResolvedRegex>> {
        while let Expression::ParenthesizedExpression(p) = expr {
            expr = &p.expression;
        }
        match expr {
            Expression::RegExpLiteral(re) => {
                let (spec, has_g) = allow::regex_const(re)?;
                Ok(Some((spec, has_g, re.span)))
            }
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                match self.lookup_scope(name, id.span)? {
                    Ok(Some(_)) => Ok(None),
                    Err((spec, has_g)) => Ok(Some((spec.clone(), *has_g, id.span))),
                    Ok(None) => {
                        if self.caps_name != Some(name)
                            && let Some(allow::PrimConst::RegExp { spec, has_g }) =
                                self.context.consts.get(name)
                        {
                            Ok(Some((spec.clone(), *has_g, id.span)))
                        } else {
                            Ok(None)
                        }
                    }
                }
            }
            _ => Ok(None),
        }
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

    pub(super) fn with_span_nesting(
        &mut self,
        span: Span,
        f: impl FnOnce(&mut Self) -> Allowed<()>,
    ) -> Allowed<()> {
        if self.nesting >= MAX_NESTING {
            return too_deep(span.start as usize);
        }
        let prev_span = self.current_span;
        self.current_span = span;
        self.nesting += 1;
        let result = f(self);
        self.nesting -= 1;
        self.current_span = prev_span;
        result
    }

    pub(super) fn emit_undef_default(
        &mut self,
        slot: u32,
        init_expr: &'a Expression<'a>,
    ) -> Allowed<()> {
        let prev_span = self.current_span;
        self.current_span = init_expr.span();
        self.emit_ops(&[Op::Load(slot), Op::Undefined, Op::Eq]);
        let keep = self.jump(Op::JumpIfNot);
        self.expression(init_expr)?;
        self.current_span = prev_span;
        self.emit(Op::Store(slot));
        self.land(keep);
        Ok(())
    }

    pub(super) fn check_local_name(&self, name: &str, span: Span) -> Allowed<()> {
        if self.caps_name == Some(name) {
            return refuse(
                span,
                format!("the caps parameter {name} may not be shadowed"),
            );
        }
        allow::local(name, span, &self.context.functions)
    }

    pub(super) fn emit_inc_slot(&mut self, slot: u32) {
        self.emit(Op::Load(slot));
        self.emit_number(1.0);
        self.emit_ops(&[Op::Add, Op::Store(slot)]);
    }

    pub(super) fn emit_arr_push_slot(&mut self, arr_slot: u32, val_slot: u32) {
        self.emit_ops(&[Op::Load(arr_slot), Op::Load(val_slot), Op::Push, Op::Pop]);
    }

    fn emit_for_step_expr(&mut self, expr: &'a Expression<'a>, err: &str) -> Allowed<()> {
        match expr {
            Expression::AssignmentExpression(assign) => self.assignment(assign),
            Expression::UpdateExpression(upd) => self.update_expression(upd, false),
            other => refuse(other.span(), err),
        }
    }

    fn push_loop_flow(&mut self, label: Option<&'a str>) {
        self.flows.push(Flow {
            label,
            kind: FlowKind::Loop {
                continue_jumps: Vec::new(),
            },
            break_jumps: Vec::new(),
        });
    }

    fn land_continues(&mut self, flow: &Flow<'a>, target: u32) {
        if let FlowKind::Loop { continue_jumps } = &flow.kind {
            for &c in continue_jumps {
                self.land_to(c, target);
            }
        }
    }

    fn land_loop_exit(&mut self, flow: Flow<'a>, back_target: u32, exit: Option<usize>) {
        self.emit(Op::Jump(back_target));
        if let Some(e) = exit {
            self.land(e);
        }
        for b in flow.break_jumps {
            self.land(b);
        }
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

    pub(super) fn while_statement(
        &mut self,
        repeat: &'a WhileStatement<'a>,
        label: Option<&'a str>,
        stmt_start: u32,
    ) -> Allowed<()> {
        let (again, live_slots) = (self.code.len() as u32, self.slots);
        let inv = self.compile_loop_inv(stmt_start)?;
        self.expression(&repeat.test)?;
        let exit = self.jump(Op::JumpIfNot);
        let body_pc = self.code.len() as u32;
        self.push_loop_flow(label);
        self.block(std::slice::from_ref(&repeat.body))?;
        let flow = self.flows.pop().unwrap();
        self.land_continues(&flow, again);
        self.land_loop_exit(flow, again, Some(exit));
        self.finish_loop_meta(
            (again, Some(exit as u32), body_pc, live_slots, stmt_start),
            LoopKindMeta::While,
            inv,
        );
        Ok(())
    }

    pub(super) fn do_while_statement(
        &mut self,
        repeat: &'a DoWhileStatement<'a>,
        label: Option<&'a str>,
        stmt_start: u32,
    ) -> Allowed<()> {
        let (body_pc, live_slots) = (self.code.len() as u32, self.slots);
        let inv = self.compile_loop_inv(stmt_start)?;
        self.push_loop_flow(label);
        self.block(std::slice::from_ref(&repeat.body))?;
        let flow = self.flows.pop().unwrap();
        self.land_continues(&flow, self.code.len() as u32);
        self.expression(&repeat.test)?;
        let exit = self.jump(Op::JumpIfNot);
        self.land_loop_exit(flow, body_pc, Some(exit));
        self.finish_loop_meta(
            (body_pc, None, body_pc, live_slots, stmt_start),
            LoopKindMeta::DoWhile,
            inv,
        );
        Ok(())
    }

    pub(super) fn for_statement(
        &mut self,
        for_stmt: &'a ForStatement<'a>,
        label: Option<&'a str>,
        stmt_start: u32,
    ) -> Allowed<()> {
        let saved_slots = self.slots;
        let mut init_later = HashSet::new();
        if let Some(ForStatementInit::VariableDeclaration(decl)) = &for_stmt.init {
            for declarator in &decl.declarations {
                collect_pattern_names(&declarator.id, &mut init_later);
            }
        }
        self.push_scope(init_later);
        if let Some(init) = &for_stmt.init {
            let msg =
                "for initialiser must be a const or let declaration, assignment or ++/-- update";
            match init {
                ForStatementInit::VariableDeclaration(decl) => self.declaration(decl)?,
                other => match other.as_expression() {
                    Some(expr) => self.emit_for_step_expr(expr, msg)?,
                    None => return refuse(other.span(), msg),
                },
            }
        }
        let (head, live_slots) = (self.code.len() as u32, self.slots);
        let inv = self.compile_loop_inv(stmt_start)?;
        let exit = if let Some(test) = &for_stmt.test {
            self.expression(test)?;
            Some(self.jump(Op::JumpIfNot))
        } else {
            None
        };
        let body_pc = self.code.len() as u32;
        self.push_loop_flow(label);
        self.block(std::slice::from_ref(&for_stmt.body))?;
        let flow = self.flows.pop().unwrap();
        self.land_continues(&flow, self.code.len() as u32);
        if let Some(upd) = &for_stmt.update {
            self.emit_for_step_expr(upd, "for update must be an assignment or ++/-- update")?;
        }
        self.land_loop_exit(flow, head, exit);
        self.finish_loop_meta(
            (
                head,
                exit.map(|e| e as u32),
                body_pc,
                live_slots,
                stmt_start,
            ),
            LoopKindMeta::For,
            inv,
        );
        self.scopes.pop();
        self.slots = saved_slots;
        Ok(())
    }

    pub(super) fn check_annotation(
        &self,
        annotation: &Option<oxc_allocator::Box<TSTypeAnnotation>>,
    ) -> Allowed<()> {
        allow::annotation(annotation, &self.context.aliases)?;
        if let Some(ann) = annotation {
            allow::check_no_disallowed_alias(
                &ann.type_annotation,
                &self.context.disallowed_aliases,
                0,
            )?;
        }
        Ok(())
    }

    fn validate_rest(
        &self,
        rest: &'a oxc_ast::ast::BindingRestElement<'a>,
        seen: &mut HashSet<&'a str>,
        depth: usize,
    ) -> Allowed<()> {
        if !matches!(&rest.argument, BindingPattern::BindingIdentifier(_)) {
            return refuse(rest.span, "rest destructuring must bind a plain identifier");
        }
        self.validate_pattern(&rest.argument, seen, depth + 1)
    }
    pub(super) fn validate_pattern(
        &self,
        pattern: &'a BindingPattern<'a>,
        seen: &mut HashSet<&'a str>,
        depth: usize,
    ) -> Allowed<()> {
        if depth > MAX_NESTING {
            return too_deep(pattern.span().start as usize);
        }
        match pattern {
            BindingPattern::BindingIdentifier(name) => {
                self.check_local_name(&name.name, name.span)?;
                if !seen.insert(name.name.as_str())
                    || self.scopes.last().is_some_and(|scope| {
                        scope.declared.contains_key(name.name.as_str())
                            || scope.regexes.contains_key(name.name.as_str())
                    })
                {
                    return refuse(
                        name.span,
                        format!("{} is declared twice in one block", name.name),
                    );
                }
                Ok(())
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    if prop.computed {
                        return refuse(prop.span, "computed keys in destructuring are not allowed");
                    }
                    let PropertyKey::StaticIdentifier(key_id) = &prop.key else {
                        return refuse(
                            prop.span,
                            "an object destructuring key must be a plain identifier",
                        );
                    };
                    if !matches!(key_id.name.as_str(), "length" | "size") {
                        allow::property(key_id.span, &key_id.name)?;
                    }
                    self.validate_pattern(&prop.value, seen, depth + 1)?;
                }
                if let Some(rest) = &obj.rest {
                    self.validate_rest(rest, seen, depth)?;
                }
                Ok(())
            }
            BindingPattern::ArrayPattern(arr) => {
                for elem in &arr.elements {
                    let Some(inner) = elem else {
                        return refuse(arr.span, "holes in array destructuring are not allowed");
                    };
                    self.validate_pattern(inner, seen, depth + 1)?;
                }
                if let Some(rest) = &arr.rest {
                    self.validate_rest(rest, seen, depth)?;
                }
                Ok(())
            }
            BindingPattern::AssignmentPattern(assign) => {
                self.validate_pattern(&assign.left, seen, depth + 1)
            }
        }
    }

    pub(super) fn emit_pattern_bind(
        &mut self,
        pattern: &'a BindingPattern<'a>,
        constant: bool,
    ) -> Allowed<()> {
        match pattern {
            BindingPattern::BindingIdentifier(name) => {
                let slot = self.declare(name.name.as_str(), constant);
                self.emit(Op::Store(slot));
            }
            BindingPattern::ObjectPattern(obj) => {
                if obj.properties.is_empty() && obj.rest.is_none() {
                    self.emit_ops(&[Op::Receiver, Op::Pop]);
                    return Ok(());
                }
                let tmp = self.emit_store_scratch();
                let mut omitted: Vec<&'a str> = Vec::new();
                for prop in &obj.properties {
                    let PropertyKey::StaticIdentifier(key_id) = &prop.key else {
                        unreachable!()
                    };
                    let kname = key_id.name.as_str();
                    if obj.rest.is_some() && !omitted.contains(&kname) {
                        omitted.push(kname);
                    }
                    self.emit(Op::Load(tmp));
                    let op = match kname {
                        "length" => Op::Length,
                        "size" => Op::Size,
                        other => Op::Get(self.intern(other)),
                    };
                    self.emit(op);
                    self.emit_pattern_bind(&prop.value, constant)?;
                }
                if let Some(rest) = &obj.rest {
                    self.emit(Op::Load(tmp));
                    for kname in &omitted {
                        self.emit_text_str(kname);
                    }
                    self.emit_ops(&[
                        Op::Array(omitted.len() as u32),
                        Op::Builtin(Builtin::ObjOmit, 1),
                    ]);
                    self.emit_pattern_bind(&rest.argument, constant)?;
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                let tmp = self.emit_store_scratch();
                if arr.elements.is_empty() {
                    if let Some(rest) = &arr.rest {
                        self.emit_ops(&[
                            Op::Array(0),
                            Op::Load(tmp),
                            Op::Builtin(Builtin::ArrSpread, 1),
                        ]);
                        self.emit_pattern_bind(&rest.argument, constant)?;
                    } else {
                        self.emit(Op::Load(tmp));
                        self.emit_number(0.0);
                        self.emit_ops(&[Op::Index, Op::Pop]);
                    }
                    return Ok(());
                }
                for (idx, elem) in arr.elements.iter().enumerate() {
                    let inner = elem.as_ref().expect("invariant: validated non-hole");
                    self.emit(Op::Load(tmp));
                    self.emit_number(idx as f64);
                    self.emit(Op::Index);
                    self.emit_pattern_bind(inner, constant)?;
                }
                if let Some(rest) = &arr.rest {
                    self.emit(Op::Load(tmp));
                    self.emit_number(arr.elements.len() as f64);
                    self.emit(Op::Builtin(Builtin::Slice, 1));
                    self.emit_pattern_bind(&rest.argument, constant)?;
                }
            }
            BindingPattern::AssignmentPattern(assign) => {
                let val_slot = self.emit_store_scratch();
                self.emit_undef_default(val_slot, &assign.right)?;
                self.emit(Op::Load(val_slot));
                self.emit_pattern_bind(&assign.left, constant)?;
            }
        }
        Ok(())
    }

    pub(super) fn declaration(&mut self, declaration: &'a VariableDeclaration<'a>) -> Allowed<()> {
        let constant = allow::decl_is_const(declaration.kind, declaration.span)?;
        let [declarator] = declaration.declarations.as_slice() else {
            return refuse(
                declaration.span,
                "two names in one declaration are not allowed",
            );
        };
        if declaration.declare || declarator.definite {
            return refuse(
                declaration.span,
                "declare and definite declarations are not allowed",
            );
        }
        self.validate_pattern(&declarator.id, &mut HashSet::new(), 0)?;
        let Some(initialiser) = &declarator.init else {
            return refuse(
                declarator.span,
                "a declaration without an initialiser is not allowed",
            );
        };
        let mut init_unwrapped = initialiser;
        while let Expression::ParenthesizedExpression(p) = init_unwrapped {
            init_unwrapped = &p.expression;
        }
        if constant
            && let BindingPattern::BindingIdentifier(id) = &declarator.id
            && let Expression::RegExpLiteral(re) = init_unwrapped
        {
            if !allow::is_regexp_annotation(&declarator.type_annotation) {
                self.check_annotation(&declarator.type_annotation)?;
            }
            let (spec, has_g) = allow::regex_const(re)?;
            if let Some(scope) = self.scopes.last_mut() {
                scope.regexes.insert(id.name.as_str(), (spec, has_g));
            }
            return Ok(());
        }
        self.check_annotation(&declarator.type_annotation)?;
        if self.allow_await
            && let Expression::AwaitExpression(aw) = initialiser
        {
            self.emit_await_suspend(aw)?;
            self.emit(Op::Load(cps::SLOT_ANS));
        } else {
            self.expression(initialiser)?;
        }
        self.emit_pattern_bind(&declarator.id, constant)
    }

    pub(super) fn for_of(
        &mut self,
        for_of: &'a ForOfStatement<'a>,
        label: Option<&'a str>,
        stmt_start: u32,
    ) -> Allowed<()> {
        if for_of.r#await {
            return refuse(for_of.span, "for await ... of is not allowed");
        }
        let ForStatementLeft::VariableDeclaration(decl) = &for_of.left else {
            return refuse(
                for_of.left.span(),
                "for ... of requires a const or let declaration",
            );
        };
        let constant = allow::decl_is_const(decl.kind, decl.span)?;
        let [declarator] = decl.declarations.as_slice() else {
            return refuse(decl.span, "for ... of requires a single binding");
        };
        if decl.declare || declarator.definite || declarator.init.is_some() {
            return refuse(declarator.span, "invalid for ... of binding");
        }
        self.check_annotation(&declarator.type_annotation)?;

        let saved_slots = self.slots;
        if !self.try_emit_map_iter_entries(&for_of.right)? {
            self.expression(&for_of.right)?;
            self.emit(Op::Builtin(Builtin::MapEntries, 0));
        }
        let items_slot = self.emit_store_scratch();
        let idx_slot = self.emit_num_scratch(0.0);

        let (head, live_slots) = (self.code.len() as u32, self.slots);
        let inv = self.compile_loop_inv(stmt_start)?;
        self.emit_ops(&[Op::Load(idx_slot), Op::Load(items_slot), Op::Length, Op::Lt]);
        let exit = self.jump(Op::JumpIfNot);
        let body_pc = self.code.len() as u32;

        let iter_slots = self.slots;
        let body_stmts = match &for_of.body {
            Statement::BlockStatement(b) => b.body.as_slice(),
            single => std::slice::from_ref(single),
        };
        let mut body_later = declared_in(body_stmts);
        collect_pattern_names(&declarator.id, &mut body_later);
        self.push_scope(body_later);
        self.validate_pattern(&declarator.id, &mut HashSet::new(), 0)?;
        self.emit_ops(&[Op::Load(items_slot), Op::Load(idx_slot), Op::Index]);
        self.emit_pattern_bind(&declarator.id, constant)?;

        self.push_loop_flow(label);
        for stmt in body_stmts {
            self.statement(stmt)?;
        }
        let flow = self.flows.pop().unwrap();
        self.scopes.pop();
        self.slots = iter_slots;

        self.land_continues(&flow, self.code.len() as u32);
        self.emit_inc_slot(idx_slot);
        self.land_loop_exit(flow, head, Some(exit));
        self.finish_loop_meta(
            (head, Some(exit as u32), body_pc, live_slots, stmt_start),
            LoopKindMeta::ForOf {
                idx_slot,
                items_slot,
            },
            inv,
        );
        self.slots = saved_slots;
        Ok(())
    }

    fn switch_statement(&mut self, sw: &'a SwitchStatement<'a>) -> Allowed<()> {
        let saved_slots = self.slots;
        let mut all_later = HashSet::new();
        for case in &sw.cases {
            all_later.extend(declared_in(&case.consequent));
        }
        self.expression(&sw.discriminant)?;
        let disc_slot = self.emit_store_scratch();
        self.push_scope(all_later);

        let mut case_hits = Vec::with_capacity(sw.cases.len());
        let mut default_idx = None;
        for (idx, case) in sw.cases.iter().enumerate() {
            match &case.test {
                Some(test_expr) => {
                    self.emit(Op::Load(disc_slot));
                    self.expression(test_expr)?;
                    self.emit(Op::Ne);
                    case_hits.push(Some(self.jump(Op::JumpIfNot)));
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
        let unmatched = self.jump(Op::Jump);

        self.flows.push(Flow {
            label: None,
            kind: FlowKind::Switch,
            break_jumps: Vec::new(),
        });
        for (idx, case) in sw.cases.iter().enumerate() {
            self.land(case_hits[idx].unwrap_or(unmatched));
            for stmt in &case.consequent {
                self.statement(stmt)?;
            }
        }
        let flow = self.flows.pop().unwrap();
        if default_idx.is_none() {
            self.land(unmatched);
        }
        for b in flow.break_jumps {
            self.land(b);
        }
        self.scopes.pop();
        self.slots = saved_slots;
        Ok(())
    }
}
