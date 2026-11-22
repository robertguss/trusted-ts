use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    Argument, AssignmentExpression, AssignmentTarget, BindingPattern, CallExpression, Expression,
    ForOfStatement, ForStatementLeft, Function, IdentifierReference, PropertyKey, Statement,
    StaticMemberExpression, SwitchStatement, TemplateLiteral, VariableDeclaration,
    VariableDeclarationKind,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, LogicalOperator, UnaryOperator};

use super::allow::{self, Allowed, refuse, refuse_kind, refuse_operator};
use super::bundle::line_col;
use tts_kernel::bytecode::{self, Builtin, Op, Program};
use tts_kernel::names::Names;

pub struct Context<'a, 'n> {
    pub functions: HashMap<&'a str, (u32, u32)>,
    pub arity: Vec<u32>,
    pub aliases: HashSet<&'a str>,
    pub names: &'n mut Names,
    pub program: Program,
    pub numbers: HashMap<u64, u32>,
    pub texts: HashMap<Box<[u16]>, u32>,
    pub shapes: HashMap<Box<[u32]>, u32>,
    pub source: &'a str,
    pub file_id: u32,
}

#[derive(Clone, Copy)]
struct Local {
    slot: u32,
    constant: bool,
}

#[derive(Default)]
struct Scope<'a> {
    declared: HashMap<&'a str, Local>,
    later: HashSet<&'a str>,
}

enum FlowKind {
    Loop { continue_jumps: Vec<usize> },
    Switch,
}

struct Flow {
    kind: FlowKind,
    break_jumps: Vec<usize>,
}

struct Emitter<'a, 'c, 'n> {
    context: &'c mut Context<'a, 'n>,
    code: Vec<Op>,
    spans: Vec<(u32, u32)>,
    current_span: Span,
    scopes: Vec<Scope<'a>>,
    flows: Vec<Flow>,
    slots: u32,
    most_slots: u32,
    depth: u32,
    most_depth: u32,
    nesting: usize,
}

pub fn function<'a>(
    context: &mut Context<'a, '_>,
    function: &'a Function<'a>,
) -> Allowed<bytecode::Function> {
    let params = allow::signature(function, &context.aliases, &context.functions)?;
    let Some(body) = &function.body else {
        return refuse(function.span, "a function needs a body");
    };
    let mut emitter = Emitter {
        context,
        code: Vec::new(),
        spans: Vec::new(),
        current_span: function.span,
        scopes: vec![Scope::default()],
        flows: Vec::new(),
        slots: 0,
        most_slots: 0,
        depth: 0,
        most_depth: 0,
        nesting: 0,
    };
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

fn collect_pattern_names<'a>(pattern: &'a BindingPattern<'a>, out: &mut HashSet<&'a str>) {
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

fn declared_in<'a>(statements: &'a [Statement<'a>]) -> HashSet<&'a str> {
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
    fn emit(&mut self, op: Op) {
        let (pops, pushes) =
            bytecode::stack_effect(op, &self.context.program.shapes, &self.context.arity);
        self.depth = self.depth - pops + pushes;
        self.most_depth = self.most_depth.max(self.depth);
        self.code.push(op);
        self.spans
            .push(line_col(self.context.source, self.current_span.start));
    }

    fn emit_number(&mut self, value: f64) {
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

    fn emit_text_units(&mut self, units: Box<[u16]>) {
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

    fn jump(&mut self, make: fn(u32) -> Op) -> usize {
        self.emit(make(0));
        self.code.len() - 1
    }

    fn land(&mut self, jump: usize) {
        let here = self.code.len() as u32;
        self.land_to(jump, here);
    }

    fn land_to(&mut self, jump: usize, target: u32) {
        self.code[jump] = match self.code[jump] {
            Op::JumpIfNot(_) => Op::JumpIfNot(target),
            Op::And(_) => Op::And(target),
            Op::Or(_) => Op::Or(target),
            _ => Op::Jump(target),
        };
    }

    fn scratch_slot(&mut self) -> u32 {
        let slot = self.slots;
        self.slots += 1;
        self.most_slots = self.most_slots.max(self.slots);
        slot
    }

    fn declare(&mut self, name: &'a str, constant: bool) -> u32 {
        let slot = self.scratch_slot();
        if let Some(scope) = self.scopes.last_mut() {
            scope.declared.insert(name, Local { slot, constant });
        }
        slot
    }

    fn resolve(&self, name: &str, span: Span) -> Allowed<Option<Local>> {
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

    fn block(&mut self, statements: &'a [Statement<'a>]) -> Allowed<()> {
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

    fn statement(&mut self, statement: &'a Statement<'a>) -> Allowed<()> {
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
            Statement::VariableDeclaration(declaration) => self.declaration(declaration)?,
            Statement::ExpressionStatement(statement) => match &statement.expression {
                Expression::AssignmentExpression(assignment) => self.assignment(assignment)?,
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
                self.expression(&repeat.test)?;
                let exit = self.jump(Op::JumpIfNot);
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
            }
            Statement::ForOfStatement(for_of) => self.for_of(for_of)?,
            Statement::SwitchStatement(sw) => self.switch_statement(sw)?,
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
                match &done.argument {
                    Some(value) => self.expression(value)?,
                    None => self.emit(Op::Undefined),
                }
                self.emit(Op::Return);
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

    fn validate_pattern(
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

    fn emit_pattern_bind(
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

    fn declaration(&mut self, declaration: &'a VariableDeclaration<'a>) -> Allowed<()> {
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
        allow::annotation(&declarator.type_annotation, &self.context.aliases)?;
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
        allow::annotation(&declarator.type_annotation, &self.context.aliases)?;

        let saved_slots = self.slots;
        self.expression(&for_of.right)?;
        self.emit(Op::Builtin(Builtin::MapEntries, 0));
        let items_slot = self.scratch_slot();
        self.emit(Op::Store(items_slot));
        let idx_slot = self.scratch_slot();
        self.emit_number(0.0);
        self.emit(Op::Store(idx_slot));

        let head = self.code.len() as u32;
        self.emit(Op::Load(idx_slot));
        self.emit(Op::Load(items_slot));
        self.emit(Op::Length);
        self.emit(Op::Lt);
        let exit = self.jump(Op::JumpIfNot);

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

    fn assignment(&mut self, assignment: &'a AssignmentExpression<'a>) -> Allowed<()> {
        let compound_op = match assignment.operator {
            AssignmentOperator::Assign => None,
            AssignmentOperator::Addition => Some(Op::Add),
            AssignmentOperator::Subtraction => Some(Op::Sub),
            other => return refuse_operator(assignment.span, other.as_str()),
        };
        match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(target) => {
                let name = target.name.as_str();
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

    fn member(&mut self, member: &'a StaticMemberExpression<'a>) -> Allowed<u32> {
        if member.optional {
            return refuse(member.span, "optional chaining is not allowed");
        }
        self.expression(&member.object)?;
        allow::property(member.property.span, &member.property.name)?;
        Ok(self.context.names.intern_str(&member.property.name))
    }

    fn load(&mut self, name: &IdentifierReference<'a>) -> Allowed<()> {
        let text = name.name.as_str();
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

    fn call(&mut self, call: &'a CallExpression<'a>) -> Allowed<()> {
        if call.optional || call.type_arguments.is_some() {
            return refuse(
                call.span,
                "optional calls and type arguments are not allowed",
            );
        }
        match &call.callee {
            Expression::Identifier(name) => {
                if self.resolve(name.name.as_str(), name.span)?.is_some() {
                    return refuse(
                        name.span,
                        "only a declared function or built-in method may be called",
                    );
                }
                let Some(&(callee, params)) = self.context.functions.get(name.name.as_str()) else {
                    return refuse(
                        name.span,
                        format!("{} is not a declared function", name.name),
                    );
                };
                for (at, argument) in call.arguments.iter().enumerate() {
                    self.argument(argument)?;
                    if at as u32 >= params {
                        self.emit(Op::Pop);
                    }
                }
                for _ in call.arguments.len() as u32..params {
                    self.emit(Op::Undefined);
                }
                self.emit(Op::Call(callee));
            }
            Expression::StaticMemberExpression(member)
                if member.property.name == "push" && !member.optional =>
            {
                self.expression(&member.object)?;
                let [argument] = call.arguments.as_slice() else {
                    return refuse(call.span, "push takes exactly one argument");
                };
                self.emit(Op::Receiver);
                self.argument(argument)?;
                self.emit(Op::Push);
            }
            Expression::StaticMemberExpression(member) if !member.optional => {
                let (builtin, min_args, max_args) = match member.property.name.as_str() {
                    "pop" => (Builtin::Pop, 0, 0),
                    "slice" => (Builtin::Slice, 0, 2),
                    "indexOf" => (Builtin::IndexOf, 1, 2),
                    "startsWith" => (Builtin::StartsWith, 1, 2),
                    "endsWith" => (Builtin::EndsWith, 1, 2),
                    "charCodeAt" => (Builtin::CharCodeAt, 1, 1),
                    "get" => (Builtin::MapGet, 1, 1),
                    "set" => (Builtin::MapSet, 2, 2),
                    "has" => (Builtin::MapHas, 1, 1),
                    "delete" => (Builtin::MapDelete, 1, 1),
                    _ => {
                        return refuse(
                            call.callee.span(),
                            "only a declared function or built-in method may be called",
                        );
                    }
                };
                let argc = call.arguments.len();
                if argc < min_args || argc > max_args {
                    return refuse(
                        call.span,
                        format!(
                            "{} takes between {min_args} and {max_args} arguments",
                            member.property.name
                        ),
                    );
                }
                self.expression(&member.object)?;
                self.emit(Op::Receiver);
                for argument in &call.arguments {
                    self.argument(argument)?;
                }
                self.emit(Op::Builtin(builtin, argc as u8));
            }
            other => {
                return refuse(
                    other.span(),
                    "only a declared function or built-in method may be called",
                );
            }
        }
        Ok(())
    }

    fn argument(&mut self, argument: &'a Argument<'a>) -> Allowed<()> {
        match argument.as_expression() {
            Some(expression) => self.expression(expression),
            None => refuse_kind(argument),
        }
    }

    fn template_literal(&mut self, tpl: &'a TemplateLiteral<'a>) -> Allowed<()> {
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

    fn expression(&mut self, expression: &'a Expression<'a>) -> Allowed<()> {
        if self.nesting >= allow::MAX_NESTING {
            return allow::too_deep(expression.span().start as usize);
        }
        let prev_span = self.current_span;
        self.current_span = expression.span();
        self.nesting += 1;
        let result = self.expression_inner(expression);
        self.nesting -= 1;
        self.current_span = prev_span;
        result
    }

    fn expression_inner(&mut self, expression: &'a Expression<'a>) -> Allowed<()> {
        match expression {
            Expression::NumericLiteral(literal) => {
                let value = allow::number(literal)?;
                self.emit_number(value);
            }
            Expression::StringLiteral(literal) => {
                self.emit_text_units(literal.value.encode_utf16().collect());
            }
            Expression::TemplateLiteral(tpl) => self.template_literal(tpl)?,
            Expression::BooleanLiteral(literal) => {
                self.emit(if literal.value { Op::True } else { Op::False })
            }
            Expression::NullLiteral(_) => self.emit(Op::Null),
            Expression::Identifier(name) => self.load(name)?,
            Expression::ObjectExpression(object) => {
                let mut keys = Vec::new();
                for property in &object.properties {
                    let (name, span, value) = allow::key(property)?;
                    let key = self.context.names.intern_str(name);
                    if keys.contains(&key) {
                        return refuse(span, format!("the key {name} is repeated"));
                    }
                    keys.push(key);
                    self.expression(value)?;
                }
                let shape: Box<[u32]> = keys.into();
                let at = match self.context.shapes.get(&shape) {
                    Some(&at) => at,
                    None => {
                        let at = self.context.program.shapes.len() as u32;
                        self.context.program.shapes.push(shape.clone());
                        self.context.shapes.insert(shape, at);
                        at
                    }
                };
                self.emit(Op::Object(at));
            }
            Expression::ArrayExpression(array) => {
                for element in &array.elements {
                    match element.as_expression() {
                        Some(item) => self.expression(item)?,
                        None => return refuse_kind(element),
                    }
                }
                self.emit(Op::Array(array.elements.len() as u32));
            }
            Expression::NewExpression(made) => {
                let Expression::Identifier(name) = &made.callee else {
                    return refuse_kind(expression);
                };
                if name.name != "Map" || self.resolve("Map", name.span)?.is_some() {
                    return refuse_kind(expression);
                }
                if let Some(targs) = &made.type_arguments {
                    if targs.params.len() != 2 {
                        return refuse(targs.span, "Map requires exactly two type arguments");
                    }
                    allow::type_of(&targs.params[0], &self.context.aliases)?;
                    allow::type_of(&targs.params[1], &self.context.aliases)?;
                }
                match made.arguments.as_slice() {
                    [] => self.emit(Op::NewMap(0)),
                    [arg] => {
                        self.argument(arg)?;
                        self.emit(Op::NewMap(1));
                    }
                    _ => return refuse(made.span, "new Map takes at most one argument"),
                }
            }
            Expression::StaticMemberExpression(member)
                if member.property.name == "length" && !member.optional =>
            {
                self.expression(&member.object)?;
                self.emit(Op::Length);
            }
            Expression::StaticMemberExpression(member)
                if member.property.name == "size" && !member.optional =>
            {
                self.expression(&member.object)?;
                self.emit(Op::Size);
            }
            Expression::StaticMemberExpression(member) if member.property.name == "push" => {
                return refuse(
                    member.property.span,
                    "push may appear only as a call a.push(v)",
                );
            }
            Expression::StaticMemberExpression(member)
                if matches!(
                    member.property.name.as_str(),
                    "pop" | "slice" | "indexOf" | "startsWith" | "endsWith" | "charCodeAt"
                ) =>
            {
                return refuse(
                    member.property.span,
                    format!("{} may appear only as a method call", member.property.name),
                );
            }
            Expression::StaticMemberExpression(member) => {
                let key = self.member(member)?;
                self.emit(Op::Get(key));
            }
            Expression::ComputedMemberExpression(member) if !member.optional => {
                self.expression(&member.object)?;
                self.expression(&member.expression)?;
                self.emit(Op::Index);
            }
            Expression::CallExpression(call) => self.call(call)?,
            Expression::UnaryExpression(unary) => {
                let op = match unary.operator {
                    UnaryOperator::UnaryNegation => Op::Neg,
                    UnaryOperator::LogicalNot => Op::Not,
                    other => return refuse_operator(unary.span, other.as_str()),
                };
                self.expression(&unary.argument)?;
                self.emit(op);
            }
            Expression::BinaryExpression(binary) => {
                let op = match binary.operator {
                    BinaryOperator::Addition => Op::Add,
                    BinaryOperator::Subtraction => Op::Sub,
                    BinaryOperator::Multiplication => Op::Mul,
                    BinaryOperator::Division => Op::Div,
                    BinaryOperator::Remainder => Op::Rem,
                    BinaryOperator::LessThan => Op::Lt,
                    BinaryOperator::LessEqualThan => Op::Le,
                    BinaryOperator::GreaterThan => Op::Gt,
                    BinaryOperator::GreaterEqualThan => Op::Ge,
                    BinaryOperator::StrictEquality => Op::Eq,
                    BinaryOperator::StrictInequality => Op::Ne,
                    other => return refuse_operator(binary.span, other.as_str()),
                };
                self.expression(&binary.left)?;
                self.expression(&binary.right)?;
                self.emit(op);
            }
            Expression::LogicalExpression(logical) => match logical.operator {
                LogicalOperator::And => {
                    self.expression(&logical.left)?;
                    let skip = self.jump(Op::And);
                    self.expression(&logical.right)?;
                    self.land(skip);
                }
                LogicalOperator::Or => {
                    self.expression(&logical.left)?;
                    let skip = self.jump(Op::Or);
                    self.expression(&logical.right)?;
                    self.land(skip);
                }
                LogicalOperator::Coalesce => {
                    let saved = self.slots;
                    let base_depth = self.depth;
                    self.expression(&logical.left)?;
                    let tmp = self.scratch_slot();
                    self.emit(Op::Store(tmp));
                    self.emit(Op::Load(tmp));
                    self.emit(Op::Null);
                    self.emit(Op::Eq);
                    let is_null = self.jump(Op::Or);
                    self.emit(Op::Load(tmp));
                    self.emit(Op::Undefined);
                    self.emit(Op::Eq);
                    self.land(is_null);
                    let keep_left = self.jump(Op::JumpIfNot);
                    self.expression(&logical.right)?;
                    let to_end = self.jump(Op::Jump);
                    self.depth = base_depth;
                    self.land(keep_left);
                    self.emit(Op::Load(tmp));
                    self.land(to_end);
                    self.slots = saved;
                }
            },
            Expression::ConditionalExpression(cond) => {
                let base_depth = self.depth;
                self.expression(&cond.test)?;
                let to_alt = self.jump(Op::JumpIfNot);
                self.expression(&cond.consequent)?;
                let to_end = self.jump(Op::Jump);
                self.depth = base_depth;
                self.land(to_alt);
                self.expression(&cond.alternate)?;
                self.land(to_end);
            }
            Expression::ParenthesizedExpression(inner) => self.expression(&inner.expression)?,
            Expression::AssignmentExpression(assignment) => {
                return refuse(
                    assignment.span,
                    "an assignment inside an expression is not allowed",
                );
            }
            other => return refuse_kind(other),
        }
        Ok(())
    }
}
