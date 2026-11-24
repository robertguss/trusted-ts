use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, BindingPattern, Expression, ForOfStatement,
    ForStatement, ForStatementInit, ForStatementLeft, Function, IdentifierReference, PropertyKey,
    SimpleAssignmentTarget, Statement, StaticMemberExpression, SwitchStatement, TSTypeAnnotation,
    TemplateLiteral, UpdateExpression, VariableDeclaration, VariableDeclarationKind,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, UpdateOperator};

use super::allow::{self, Allowed, refuse, refuse_kind, refuse_operator};
use super::bundle::line_col;
use tts_kernel::bytecode::{self, Builtin, Op, Program};
use tts_kernel::names::Names;

pub struct Context<'a, 'n> {
    pub functions: HashMap<&'a str, (u32, u32)>,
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
    pub loop_invs: Option<Vec<super::loop_meta::LoopMeta>>,
    pub await_sites: Option<Vec<super::loop_meta::AwaitSiteMeta>>,
}

#[derive(Clone, Copy)]
pub(super) struct Local {
    pub slot: u32,
    pub constant: bool,
}

#[derive(Default)]
pub(super) struct Scope<'a> {
    pub declared: HashMap<&'a str, Local>,
    pub later: HashSet<&'a str>,
}

pub(super) enum FlowKind {
    Loop { continue_jumps: Vec<usize> },
    Switch,
}

pub(super) struct Flow {
    pub kind: FlowKind,
    pub break_jumps: Vec<usize>,
}

pub(super) struct Emitter<'a, 'c, 'n> {
    pub context: &'c mut Context<'a, 'n>,
    pub code: Vec<Op>,
    pub spans: Vec<(u32, u32)>,
    pub current_span: Span,
    pub scopes: Vec<Scope<'a>>,
    pub flows: Vec<Flow>,
    pub caps_name: Option<&'a str>,
    pub cps: Option<super::cps::CpsState<'a, 'c>>,
    pub slots: u32,
    pub most_slots: u32,
    pub depth: u32,
    pub most_depth: u32,
    pub nesting: usize,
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
            caps_name: None,
            cps: None,
            slots: 0,
            most_slots: 0,
            depth: 0,
            most_depth: 0,
            nesting: 0,
        }
    }
}

pub fn function<'a>(
    context: &mut Context<'a, '_>,
    function: &'a Function<'a>,
) -> Allowed<bytecode::Function> {
    let params = allow::signature(function, &context.aliases, &context.functions)?;
    for p in &function.params.items {
        if let Some(ann) = &p.type_annotation {
            allow::check_no_disallowed_alias(&ann.type_annotation, &context.disallowed_aliases, 0)?;
        }
    }
    if let Some(ret) = &function.return_type {
        allow::check_no_disallowed_alias(&ret.type_annotation, &context.disallowed_aliases, 0)?;
    }
    let Some(body) = &function.body else {
        return refuse(function.span, "a function needs a body");
    };
    let mut emitter = Emitter::new(context, function.span);
    for name in &params {
        emitter.declare(name, false);
    }
    emitter.scopes[0].later = declared_in(&body.statements);
    for statement in &body.statements {
        emitter.statement(statement)?;
    }
    emitter.current_span = body.span;
    emitter.emit(Op::Undefined);
    emitter.emit(Op::Return);
    Ok(bytecode::Function {
        name: function
            .id
            .as_ref()
            .map_or_else(String::new, |id| id.name.to_string()),
        code: emitter.code,
        params: params.len() as u32,
        slots: emitter.most_slots,
        frame: emitter.most_slots + 2 + emitter.most_depth,
        file: emitter.context.file_id,
        spans: emitter.spans,
    })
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
        }
        BindingPattern::ArrayPattern(arr) => {
            for elem in arr.elements.iter().flatten() {
                collect_pattern_names(elem, out);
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

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn emit(&mut self, op: Op) {
        let (pops, pushes) =
            bytecode::stack_effect(op, &self.context.program.shapes, &self.context.arity);
        self.depth = self.depth - pops + pushes;
        self.most_depth = self.most_depth.max(self.depth);
        self.code.push(op);
        self.spans
            .push(line_col(self.context.source, self.current_span.start));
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
        let at = match self.context.texts.get(&units) {
            Some(&at) => at,
            None => {
                let at = self.context.program.texts.len() as u32;
                self.context.program.texts.push(units.clone());
                self.context.texts.insert(units, at);
                at
            }
        };
        self.emit(Op::Text(at));
    }

    pub(super) fn intern_shape(&mut self, keys: Vec<u32>) -> u32 {
        let shape: Box<[u32]> = keys.into();
        match self.context.shapes.get(&shape) {
            Some(&at) => at,
            None => {
                let at = self.context.program.shapes.len() as u32;
                self.context.program.shapes.push(shape.clone());
                self.context.shapes.insert(shape, at);
                at
            }
        }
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

    pub(super) fn resolve(&self, name: &str, span: Span) -> Allowed<Option<Local>> {
        for scope in self.scopes.iter().rev() {
            if let Some(local) = scope.declared.get(name) {
                return Ok(Some(*local));
            }
            if scope.later.contains(name) {
                return refuse(span, format!("{name} is used before its declaration"));
            }
        }
        Ok(None)
    }

    pub(super) fn block(&mut self, statements: &'a [Statement<'a>]) -> Allowed<()> {
        let slots = self.slots;
        self.scopes.push(Scope {
            declared: HashMap::new(),
            later: declared_in(statements),
        });
        for statement in statements {
            self.statement(statement)?;
        }
        self.scopes.pop();
        self.slots = slots;
        Ok(())
    }

    pub(super) fn statement(&mut self, statement: &'a Statement<'a>) -> Allowed<()> {
        if self.nesting >= allow::MAX_NESTING {
            return allow::too_deep(statement.span().start as usize);
        }
        let prev_span = self.current_span;
        self.current_span = statement.span();
        self.nesting += 1;
        let result = self.statement_inner(statement);
        self.nesting -= 1;
        self.current_span = prev_span;
        result
    }

    fn statement_inner(&mut self, statement: &'a Statement<'a>) -> Allowed<()> {
        match statement {
            Statement::VariableDeclaration(declaration) => {
                if self.cps.is_some() {
                    self.cps_declaration(declaration)?;
                } else {
                    self.declaration(declaration)?;
                }
            }
            Statement::ExpressionStatement(statement) => match &statement.expression {
                Expression::AwaitExpression(aw) if self.cps.is_some() => {
                    self.emit_await_suspend(aw)?;
                }
                Expression::AssignmentExpression(assignment)
                    if self.cps.is_some()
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
            Statement::WhileStatement(repeat) => {
                let again = self.code.len() as u32;
                let live_slots = self.slots;
                let inv = self.compile_loop_inv(repeat.span.start)?;
                self.expression(&repeat.test)?;
                let exit = self.jump(Op::JumpIfNot);
                let body_pc = self.code.len() as u32;
                self.flows.push(Flow {
                    kind: FlowKind::Loop {
                        continue_jumps: Vec::new(),
                    },
                    break_jumps: Vec::new(),
                });
                self.block(std::slice::from_ref(&repeat.body))?;
                let flow = self.flows.pop().unwrap();
                if let FlowKind::Loop { continue_jumps } = flow.kind {
                    for c in continue_jumps {
                        self.land_to(c, again);
                    }
                }
                self.emit(Op::Jump(again));
                self.land(exit);
                for b in flow.break_jumps {
                    self.land(b);
                }
                self.finish_loop_meta(
                    again,
                    Some(exit as u32),
                    body_pc,
                    live_slots,
                    super::loop_meta::LoopKindMeta::While,
                    repeat.span.start,
                    inv,
                );
            }
            Statement::ForStatement(for_stmt) => self.for_statement(for_stmt)?,
            Statement::ForOfStatement(for_of) => self.for_of(for_of)?,
            Statement::SwitchStatement(sw) => {
                if self.cps.is_some() {
                    super::cps::check_switch_await_fallthrough(sw)?;
                }
                self.switch_statement(sw)?;
            }
            Statement::BreakStatement(brk) => {
                if brk.label.is_some() {
                    return refuse(brk.span, "labelled break is not allowed");
                }
                if self.flows.is_empty() {
                    return refuse(brk.span, "break is only allowed inside a loop or switch");
                }
                let j = self.jump(Op::Jump);
                self.flows.last_mut().unwrap().break_jumps.push(j);
            }
            Statement::ContinueStatement(cont) => {
                if cont.label.is_some() {
                    return refuse(cont.span, "labelled continue is not allowed");
                }
                let j = self.jump(Op::Jump);
                let found = self.flows.iter_mut().rev().find_map(|f| match &mut f.kind {
                    FlowKind::Loop { continue_jumps } => Some(continue_jumps),
                    FlowKind::Switch => None,
                });
                let Some(continues) = found else {
                    return refuse(cont.span, "continue is only allowed inside a loop");
                };
                continues.push(j);
            }
            Statement::ReturnStatement(done) => {
                if self.cps.is_some() {
                    self.emit_terminal_return(done.argument.as_ref())?;
                } else {
                    match &done.argument {
                        Some(value) => self.expression(value)?,
                        None => self.emit(Op::Undefined),
                    }
                    self.emit(Op::Return);
                }
            }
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

    fn for_statement(&mut self, for_stmt: &'a ForStatement<'a>) -> Allowed<()> {
        let saved_slots = self.slots;
        let mut init_later = HashSet::new();
        if let Some(ForStatementInit::VariableDeclaration(decl)) = &for_stmt.init {
            for declarator in &decl.declarations {
                collect_pattern_names(&declarator.id, &mut init_later);
            }
        }
        self.scopes.push(Scope {
            declared: HashMap::new(),
            later: init_later,
        });
        if let Some(init) = &for_stmt.init {
            match init {
                ForStatementInit::VariableDeclaration(decl) => self.declaration(decl)?,
                other => match other.as_expression() {
                    Some(Expression::AssignmentExpression(assign)) => self.assignment(assign)?,
                    Some(Expression::UpdateExpression(upd)) => {
                        self.update_expression(upd, false)?
                    }
                    _ => {
                        return refuse(
                            other.span(),
                            "for initialiser must be a const or let declaration, assignment or ++/-- update",
                        );
                    }
                },
            }
        }
        let head = self.code.len() as u32;
        let live_slots = self.slots;
        let inv = self.compile_loop_inv(for_stmt.span.start)?;
        let exit = if let Some(test) = &for_stmt.test {
            self.expression(test)?;
            Some(self.jump(Op::JumpIfNot))
        } else {
            None
        };
        let body_pc = self.code.len() as u32;
        self.flows.push(Flow {
            kind: FlowKind::Loop {
                continue_jumps: Vec::new(),
            },
            break_jumps: Vec::new(),
        });
        self.block(std::slice::from_ref(&for_stmt.body))?;
        let flow = self.flows.pop().unwrap();
        let update_pc = self.code.len() as u32;
        if let FlowKind::Loop { continue_jumps } = flow.kind {
            for c in continue_jumps {
                self.land_to(c, update_pc);
            }
        }
        if let Some(upd) = &for_stmt.update {
            match upd {
                Expression::AssignmentExpression(assign) => self.assignment(assign)?,
                Expression::UpdateExpression(u) => self.update_expression(u, false)?,
                other => {
                    return refuse(
                        other.span(),
                        "for update must be an assignment or ++/-- update",
                    );
                }
            }
        }
        self.emit(Op::Jump(head));
        if let Some(e) = exit {
            self.land(e);
        }
        for b in flow.break_jumps {
            self.land(b);
        }
        self.finish_loop_meta(
            head,
            exit.map(|e| e as u32),
            body_pc,
            live_slots,
            super::loop_meta::LoopKindMeta::For,
            for_stmt.span.start,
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

    pub(super) fn validate_pattern(
        &self,
        pattern: &'a BindingPattern<'a>,
        seen: &mut HashSet<&'a str>,
        depth: usize,
    ) -> Allowed<()> {
        if depth > allow::MAX_NESTING {
            return allow::too_deep(pattern.span().start as usize);
        }
        match pattern {
            BindingPattern::BindingIdentifier(name) => {
                if self.caps_name == Some(name.name.as_str()) {
                    return refuse(
                        name.span,
                        format!("the caps parameter {} may not be shadowed", name.name),
                    );
                }
                allow::local(&name.name, name.span, &self.context.functions)?;
                if !seen.insert(name.name.as_str())
                    || self
                        .scopes
                        .last()
                        .is_some_and(|scope| scope.declared.contains_key(name.name.as_str()))
                {
                    return refuse(
                        name.span,
                        format!("{} is declared twice in one block", name.name),
                    );
                }
                Ok(())
            }
            BindingPattern::ObjectPattern(obj) => {
                if let Some(rest) = &obj.rest {
                    return refuse(rest.span, "rest destructuring is not allowed");
                }
                for prop in &obj.properties {
                    if prop.computed
                        || (prop.shorthand
                            && matches!(prop.value, BindingPattern::AssignmentPattern(_)))
                    {
                        return refuse(
                            prop.span,
                            "computed keys and defaults in destructuring are not allowed",
                        );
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
                Ok(())
            }
            BindingPattern::ArrayPattern(arr) => {
                if let Some(rest) = &arr.rest {
                    return refuse(rest.span, "rest destructuring is not allowed");
                }
                for elem in &arr.elements {
                    let Some(inner) = elem else {
                        return refuse(arr.span, "holes in array destructuring are not allowed");
                    };
                    self.validate_pattern(inner, seen, depth + 1)?;
                }
                Ok(())
            }
            BindingPattern::AssignmentPattern(assign) => refuse(
                assign.span,
                "default values in destructuring are not allowed",
            ),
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
                if obj.properties.is_empty() {
                    self.emit(Op::Receiver);
                    self.emit(Op::Pop);
                    return Ok(());
                }
                let tmp = self.scratch_slot();
                self.emit(Op::Store(tmp));
                for prop in &obj.properties {
                    let PropertyKey::StaticIdentifier(key_id) = &prop.key else {
                        unreachable!()
                    };
                    self.emit(Op::Load(tmp));
                    match key_id.name.as_str() {
                        "length" => self.emit(Op::Length),
                        "size" => self.emit(Op::Size),
                        other => {
                            let key = self.context.names.intern_str(other);
                            self.emit(Op::Get(key));
                        }
                    }
                    self.emit_pattern_bind(&prop.value, constant)?;
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                let tmp = self.scratch_slot();
                self.emit(Op::Store(tmp));
                if arr.elements.is_empty() {
                    self.emit(Op::Load(tmp));
                    self.emit_number(0.0);
                    self.emit(Op::Index);
                    self.emit(Op::Pop);
                    return Ok(());
                }
                for (idx, elem) in arr.elements.iter().enumerate() {
                    let inner = elem.as_ref().unwrap();
                    self.emit(Op::Load(tmp));
                    self.emit_number(idx as f64);
                    self.emit(Op::Index);
                    self.emit_pattern_bind(inner, constant)?;
                }
            }
            BindingPattern::AssignmentPattern(_) => unreachable!(),
        }
        Ok(())
    }

    pub(super) fn declaration(&mut self, declaration: &'a VariableDeclaration<'a>) -> Allowed<()> {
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
        self.check_annotation(&declarator.type_annotation)?;
        let Some(initialiser) = &declarator.init else {
            return refuse(
                declarator.span,
                "a declaration without an initialiser is not allowed",
            );
        };
        self.expression(initialiser)?;
        self.emit_pattern_bind(&declarator.id, constant)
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
        self.check_annotation(&declarator.type_annotation)?;

        let saved_slots = self.slots;
        self.expression(&for_of.right)?;
        self.emit(Op::Builtin(Builtin::MapEntries, 0));
        let items_slot = self.scratch_slot();
        self.emit(Op::Store(items_slot));
        let idx_slot = self.scratch_slot();
        self.emit_number(0.0);
        self.emit(Op::Store(idx_slot));

        let head = self.code.len() as u32;
        let live_slots = self.slots;
        let inv = self.compile_loop_inv(for_of.span.start)?;
        self.emit(Op::Load(idx_slot));
        self.emit(Op::Load(items_slot));
        self.emit(Op::Length);
        self.emit(Op::Lt);
        let exit = self.jump(Op::JumpIfNot);
        let body_pc = self.code.len() as u32;

        let iter_slots = self.slots;
        let body_stmts = match &for_of.body {
            Statement::BlockStatement(b) => b.body.as_slice(),
            single => std::slice::from_ref(single),
        };
        self.scopes.push(Scope {
            declared: HashMap::new(),
            later: declared_in(body_stmts),
        });
        self.validate_pattern(&declarator.id, &mut HashSet::new(), 0)?;
        self.emit(Op::Load(items_slot));
        self.emit(Op::Load(idx_slot));
        self.emit(Op::Index);
        self.emit_pattern_bind(&declarator.id, constant)?;

        self.flows.push(Flow {
            kind: FlowKind::Loop {
                continue_jumps: Vec::new(),
            },
            break_jumps: Vec::new(),
        });
        for stmt in body_stmts {
            self.statement(stmt)?;
        }
        let flow = self.flows.pop().unwrap();
        self.scopes.pop();
        self.slots = iter_slots;

        let step_pc = self.code.len() as u32;
        if let FlowKind::Loop { continue_jumps } = flow.kind {
            for c in continue_jumps {
                self.land_to(c, step_pc);
            }
        }
        self.emit(Op::Load(idx_slot));
        self.emit_number(1.0);
        self.emit(Op::Add);
        self.emit(Op::Store(idx_slot));
        self.emit(Op::Jump(head));

        self.land(exit);
        for b in flow.break_jumps {
            self.land(b);
        }
        self.finish_loop_meta(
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
        let disc_slot = self.scratch_slot();
        self.emit(Op::Store(disc_slot));

        self.scopes.push(Scope {
            declared: HashMap::new(),
            later: all_later,
        });

        let mut case_hits: Vec<Option<usize>> = Vec::with_capacity(sw.cases.len());
        let mut default_idx: Option<usize> = None;
        for (idx, case) in sw.cases.iter().enumerate() {
            match &case.test {
                Some(test_expr) => {
                    self.emit(Op::Load(disc_slot));
                    self.expression(test_expr)?;
                    self.emit(Op::Ne);
                    let hit = self.jump(Op::JumpIfNot);
                    case_hits.push(Some(hit));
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
            kind: FlowKind::Switch,
            break_jumps: Vec::new(),
        });
        for (idx, case) in sw.cases.iter().enumerate() {
            if let Some(hit) = case_hits[idx] {
                self.land(hit);
            } else {
                self.land(unmatched);
            }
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

    pub(super) fn assignment(&mut self, assignment: &'a AssignmentExpression<'a>) -> Allowed<()> {
        let compound_op = match assignment.operator {
            AssignmentOperator::Assign => None,
            AssignmentOperator::Addition => Some(Op::Add),
            AssignmentOperator::Subtraction => Some(Op::Sub),
            AssignmentOperator::Multiplication => Some(Op::Mul),
            AssignmentOperator::Division => Some(Op::Div),
            AssignmentOperator::Remainder => Some(Op::Rem),
            other => return refuse_operator(assignment.span, other.as_str()),
        };
        match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(target) => {
                let name = target.name.as_str();
                if self.caps_name == Some(name) {
                    return refuse(
                        target.span,
                        format!("the caps parameter {name} may not be assigned to"),
                    );
                }
                let Some(local) = self.resolve(name, target.span)? else {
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
                if let Some(op) = compound_op {
                    self.emit(Op::Load(local.slot));
                    self.expression(&assignment.right)?;
                    self.emit(op);
                } else {
                    self.expression(&assignment.right)?;
                }
                self.emit(Op::Store(local.slot));
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                if let Some(op) = compound_op {
                    if member.optional {
                        return refuse(member.span, "optional chaining is not allowed");
                    }
                    let saved = self.slots;
                    self.expression(&member.object)?;
                    allow::property(member.property.span, &member.property.name)?;
                    let key = self.context.names.intern_str(&member.property.name);
                    let obj_slot = self.scratch_slot();
                    self.emit(Op::Store(obj_slot));
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Get(key));
                    self.expression(&assignment.right)?;
                    self.emit(op);
                    self.emit(Op::Set(key));
                    self.slots = saved;
                } else {
                    let key = self.member(member)?;
                    self.expression(&assignment.right)?;
                    self.emit(Op::Set(key));
                }
            }
            AssignmentTarget::ComputedMemberExpression(member) if !member.optional => {
                if let Some(op) = compound_op {
                    let saved = self.slots;
                    self.expression(&member.object)?;
                    let arr_slot = self.scratch_slot();
                    self.emit(Op::Store(arr_slot));
                    self.expression(&member.expression)?;
                    let idx_slot = self.scratch_slot();
                    self.emit(Op::Store(idx_slot));
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Index);
                    self.expression(&assignment.right)?;
                    self.emit(op);
                    self.emit(Op::SetIndex);
                    self.slots = saved;
                } else {
                    self.expression(&member.object)?;
                    self.expression(&member.expression)?;
                    self.expression(&assignment.right)?;
                    self.emit(Op::SetIndex);
                }
            }
            other => return refuse_kind(other),
        }
        Ok(())
    }

    pub(super) fn update_expression(
        &mut self,
        upd: &'a UpdateExpression<'a>,
        keep_value: bool,
    ) -> Allowed<()> {
        // Subtracting -1.0 for `++` (and +1.0 for `--`) via `Op::Sub` preserves exact
        // IEEE-754 float semantics while rejecting non-number operands with `unsupported` (situation 2).
        let sub_rhs = match upd.operator {
            UpdateOperator::Increment => -1.0,
            UpdateOperator::Decrement => 1.0,
        };
        match &upd.argument {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(target) => {
                let name = target.name.as_str();
                if self.caps_name == Some(name) {
                    return refuse(
                        target.span,
                        format!("the caps parameter {name} may not be assigned to"),
                    );
                }
                let Some(local) = self.resolve(name, target.span)? else {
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
                if !keep_value || upd.prefix {
                    self.emit(Op::Load(local.slot));
                    self.emit_number(sub_rhs);
                    self.emit(Op::Sub);
                    self.emit(Op::Store(local.slot));
                    if keep_value {
                        self.emit(Op::Load(local.slot));
                    }
                } else {
                    let saved = self.slots;
                    let old_slot = self.scratch_slot();
                    self.emit(Op::Load(local.slot));
                    self.emit(Op::Store(old_slot));
                    self.emit(Op::Load(old_slot));
                    self.emit_number(sub_rhs);
                    self.emit(Op::Sub);
                    self.emit(Op::Store(local.slot));
                    self.emit(Op::Load(old_slot));
                    self.slots = saved;
                }
            }
            SimpleAssignmentTarget::StaticMemberExpression(member) => {
                if member.optional {
                    return refuse(member.span, "optional chaining is not allowed");
                }
                allow::property(member.property.span, &member.property.name)?;
                let key = self.context.names.intern_str(&member.property.name);
                let saved = self.slots;
                self.expression(&member.object)?;
                let obj_slot = self.scratch_slot();
                self.emit(Op::Store(obj_slot));
                if !keep_value {
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Get(key));
                    self.emit_number(sub_rhs);
                    self.emit(Op::Sub);
                    self.emit(Op::Set(key));
                } else {
                    let val_slot = self.scratch_slot();
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Get(key));
                    if upd.prefix {
                        self.emit_number(sub_rhs);
                        self.emit(Op::Sub);
                        self.emit(Op::Store(val_slot));
                        self.emit(Op::Load(obj_slot));
                        self.emit(Op::Load(val_slot));
                    } else {
                        self.emit(Op::Store(val_slot));
                        self.emit(Op::Load(obj_slot));
                        self.emit(Op::Load(val_slot));
                        self.emit_number(sub_rhs);
                        self.emit(Op::Sub);
                    }
                    self.emit(Op::Set(key));
                    self.emit(Op::Load(val_slot));
                }
                self.slots = saved;
            }
            SimpleAssignmentTarget::ComputedMemberExpression(member) if !member.optional => {
                let saved = self.slots;
                self.expression(&member.object)?;
                let arr_slot = self.scratch_slot();
                self.emit(Op::Store(arr_slot));
                self.expression(&member.expression)?;
                let idx_slot = self.scratch_slot();
                self.emit(Op::Store(idx_slot));
                if !keep_value {
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Index);
                    self.emit_number(sub_rhs);
                    self.emit(Op::Sub);
                    self.emit(Op::SetIndex);
                } else {
                    let val_slot = self.scratch_slot();
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Index);
                    if upd.prefix {
                        self.emit_number(sub_rhs);
                        self.emit(Op::Sub);
                        self.emit(Op::Store(val_slot));
                        self.emit(Op::Load(arr_slot));
                        self.emit(Op::Load(idx_slot));
                        self.emit(Op::Load(val_slot));
                    } else {
                        self.emit(Op::Store(val_slot));
                        self.emit(Op::Load(arr_slot));
                        self.emit(Op::Load(idx_slot));
                        self.emit(Op::Load(val_slot));
                        self.emit_number(sub_rhs);
                        self.emit(Op::Sub);
                    }
                    self.emit(Op::SetIndex);
                    self.emit(Op::Load(val_slot));
                }
                self.slots = saved;
            }
            other => return refuse_kind(other),
        }
        Ok(())
    }

    pub(super) fn member(&mut self, member: &'a StaticMemberExpression<'a>) -> Allowed<u32> {
        if member.optional {
            return refuse(member.span, "optional chaining is not allowed");
        }
        self.expression(&member.object)?;
        allow::property(member.property.span, &member.property.name)?;
        Ok(self.context.names.intern_str(&member.property.name))
    }

    pub(super) fn load(&mut self, name: &IdentifierReference<'a>) -> Allowed<()> {
        let text = name.name.as_str();
        if self.caps_name == Some(text) {
            return refuse(
                name.span,
                format!("the caps parameter {text} may appear only in await {text}.<op>(...)"),
            );
        }
        match self.resolve(text, name.span)? {
            Some(local) => self.emit(Op::Load(local.slot)),
            None if text == "undefined" => self.emit(Op::Undefined),
            None if text == "start" => {
                return refuse(name.span, "a function may not refer to start");
            }
            None if self.context.functions.contains_key(text) => {
                return refuse(name.span, format!("the function {text} is used as a value"));
            }
            None => {
                return refuse(
                    name.span,
                    format!("{text} is not declared (globals are not allowed)"),
                );
            }
        }
        Ok(())
    }

    pub(super) fn template_literal(&mut self, tpl: &'a TemplateLiteral<'a>) -> Allowed<()> {
        for quasi in &tpl.quasis {
            if quasi.value.cooked.is_none() {
                return refuse(quasi.span, "invalid escape sequence in template literal");
            }
        }
        let first: Box<[u16]> = tpl.quasis[0]
            .value
            .cooked
            .as_ref()
            .unwrap()
            .encode_utf16()
            .collect();
        self.emit_text_units(first);
        for (idx, expr) in tpl.expressions.iter().enumerate() {
            self.expression(expr)?;
            self.emit(Op::Add);
            let next_units: Box<[u16]> = tpl.quasis[idx + 1]
                .value
                .cooked
                .as_ref()
                .unwrap()
                .encode_utf16()
                .collect();
            if !next_units.is_empty() {
                self.emit_text_units(next_units);
                self.emit(Op::Add);
            }
        }
        Ok(())
    }
}
