use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    Argument, AssignmentExpression, AssignmentTarget, BindingPattern, CallExpression, Expression,
    Function, IdentifierReference, Statement, StaticMemberExpression, VariableDeclaration,
    VariableDeclarationKind,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, LogicalOperator, UnaryOperator};

use super::allow::{self, Allowed, refuse, refuse_kind, refuse_operator};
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

struct Emitter<'a, 'c, 'n> {
    context: &'c mut Context<'a, 'n>,
    code: Vec<Op>,
    scopes: Vec<Scope<'a>>,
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
        scopes: vec![Scope::default()],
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
    })
}

fn declared_in<'a>(statements: &'a [Statement<'a>]) -> HashSet<&'a str> {
    let names = statements.iter().filter_map(|statement| match statement {
        Statement::VariableDeclaration(declaration) => Some(&declaration.declarations),
        _ => None,
    });
    names
        .flatten()
        .filter_map(|declarator| declarator.id.get_binding_identifier())
        .map(|name| name.name.as_str())
        .collect()
}

impl<'a> Emitter<'a, '_, '_> {
    fn emit(&mut self, op: Op) {
        let (pops, pushes) =
            bytecode::stack_effect(op, &self.context.program.shapes, &self.context.arity);
        self.depth = self.depth - pops + pushes;
        self.most_depth = self.most_depth.max(self.depth);
        self.code.push(op);
    }

    fn jump(&mut self, make: fn(u32) -> Op) -> usize {
        self.emit(make(0));
        self.code.len() - 1
    }

    fn land(&mut self, jump: usize) {
        let here = self.code.len() as u32;
        self.code[jump] = match self.code[jump] {
            Op::JumpIfNot(_) => Op::JumpIfNot(here),
            Op::And(_) => Op::And(here),
            Op::Or(_) => Op::Or(here),
            _ => Op::Jump(here),
        };
    }

    fn declare(&mut self, name: &'a str, constant: bool) -> u32 {
        let slot = self.slots;
        self.slots += 1;
        self.most_slots = self.most_slots.max(self.slots);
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
        self.nesting += 1;
        let result = self.statement_inner(statement);
        self.nesting -= 1;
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
                self.block(std::slice::from_ref(&repeat.body))?;
                self.emit(Op::Jump(again));
                self.land(exit);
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
        let BindingPattern::BindingIdentifier(name) = &declarator.id else {
            return refuse(declarator.span, "destructuring is not allowed");
        };
        if declaration.declare || declarator.definite {
            return refuse(
                declaration.span,
                "declare and definite declarations are not allowed",
            );
        }
        allow::local(&name.name, name.span, &self.context.functions)?;
        if self
            .scopes
            .last()
            .is_some_and(|scope| scope.declared.contains_key(name.name.as_str()))
        {
            return refuse(
                name.span,
                format!("{} is declared twice in one block", name.name),
            );
        }
        allow::annotation(&declarator.type_annotation, &self.context.aliases)?;
        let Some(initialiser) = &declarator.init else {
            return refuse(
                declarator.span,
                "a declaration without an initialiser is not allowed",
            );
        };
        self.expression(initialiser)?;
        let slot = self.declare(name.name.as_str(), constant);
        self.emit(Op::Store(slot));
        Ok(())
    }

    fn assignment(&mut self, assignment: &'a AssignmentExpression<'a>) -> Allowed<()> {
        if assignment.operator != AssignmentOperator::Assign {
            return refuse_operator(assignment.span, assignment.operator.as_str());
        }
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
                self.expression(&assignment.right)?;
                self.emit(Op::Store(local.slot));
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                let key = self.member(member)?;
                self.expression(&assignment.right)?;
                self.emit(Op::Set(key));
            }
            AssignmentTarget::ComputedMemberExpression(member) if !member.optional => {
                self.expression(&member.object)?;
                self.expression(&member.expression)?;
                self.expression(&assignment.right)?;
                self.emit(Op::SetIndex);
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
                    "only a declared function or push may be called",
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

    fn expression(&mut self, expression: &'a Expression<'a>) -> Allowed<()> {
        if self.nesting >= allow::MAX_NESTING {
            return allow::too_deep(expression.span().start as usize);
        }
        self.nesting += 1;
        let result = self.expression_inner(expression);
        self.nesting -= 1;
        result
    }

    fn expression_inner(&mut self, expression: &'a Expression<'a>) -> Allowed<()> {
        match expression {
            Expression::NumericLiteral(literal) => {
                let value = allow::number(literal)?;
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
            Expression::StringLiteral(literal) => {
                let units: Box<[u16]> = literal.value.encode_utf16().collect();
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
            Expression::LogicalExpression(logical) => {
                let make = match logical.operator {
                    LogicalOperator::And => Op::And,
                    LogicalOperator::Or => Op::Or,
                    other => return refuse_operator(logical.span, other.as_str()),
                };
                self.expression(&logical.left)?;
                let skip = self.jump(make);
                self.expression(&logical.right)?;
                self.land(skip);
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
