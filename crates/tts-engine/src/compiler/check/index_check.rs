use std::collections::HashMap;

use oxc_ast::ast::{
    AssignmentTarget, BindingPattern, ChainElement, ComputedMemberExpression, Expression,
    ForStatementInit, ForStatementLeft, Function, Statement, TSLiteral, TSType, TSTypeName,
    VariableDeclaration,
};
use oxc_span::{GetSpan, Span};

use super::{allow, message};
use crate::compiler::diag::{AliasEntry, Refused, ResolvedNode, kind, top_function, top_var_decl};

#[derive(Clone, Copy)]
enum Known<'a> {
    Unknown,
    Text,
    Object,
    Typed(usize, &'a TSType<'a>),
    LiteralObject(&'a oxc_ast::ast::ObjectExpression<'a>),
}

#[derive(PartialEq, Eq)]
enum IndexKind {
    Unknown,
    Text,
    Object,
}

type Env<'a> = HashMap<&'a str, Known<'a>>;

struct Scan<'a, 's> {
    module: usize,
    aliases: &'s [HashMap<&'a str, AliasEntry<'a>>],
    errors: Vec<Refused>,
    test_mocks: bool,
}

impl<'a> Scan<'a, '_> {
    fn error(&mut self, span: Span, what: impl Into<String>) {
        self.errors.push(Refused {
            at: span.start,
            what: what.into(),
        });
    }

    fn type_kind(&self, module: usize, ty: &'a TSType<'a>, depth: usize) -> IndexKind {
        if depth == 16 {
            return IndexKind::Unknown;
        }
        let (module, node) = message::unwrap_alias_node(module, ty, self.aliases, true);
        match node {
            ResolvedNode::Interface(_) => IndexKind::Object,
            ResolvedNode::Type(ty) => match ty {
                TSType::TSStringKeyword(_) => IndexKind::Text,
                TSType::TSLiteralType(lit)
                    if matches!(lit.literal, TSLiteral::StringLiteral(_)) =>
                {
                    IndexKind::Text
                }
                TSType::TSTypeLiteral(_) => IndexKind::Object,
                TSType::TSTypeReference(reference) if matches!(&reference.type_name, TSTypeName::IdentifierReference(id) if matches!(id.name.as_str(), "Record" | "Map" | "Set")) => {
                    IndexKind::Object
                }
                TSType::TSUnionType(union) => {
                    let mut categories = union
                        .types
                        .iter()
                        .map(|item| self.type_kind(module, item, depth + 1));
                    let first = categories.next().unwrap_or(IndexKind::Unknown);
                    if categories.all(|category| category == first) {
                        first
                    } else {
                        IndexKind::Unknown
                    }
                }
                _ => IndexKind::Unknown,
            },
        }
    }

    fn index_kind(&self, known: Known<'a>) -> IndexKind {
        match known {
            Known::Unknown => IndexKind::Unknown,
            Known::Text => IndexKind::Text,
            Known::Object | Known::LiteralObject(_) => IndexKind::Object,
            Known::Typed(module, ty) => self.type_kind(module, ty, 0),
        }
    }

    fn property(&self, env: &Env<'a>, object: Known<'a>, key: &str, depth: usize) -> Known<'a> {
        match object {
            Known::Typed(module, ty) => {
                let (module, node) = message::unwrap_alias_node(module, ty, self.aliases, true);
                message::node_props(module, node, self.aliases, 0)
                    .ok()
                    .flatten()
                    .and_then(|props| props.into_iter().find(|(_, name, _, _)| *name == key))
                    .map_or_else(
                        || {
                            message::node_rest(module, node, self.aliases, 0)
                                .ok()
                                .flatten()
                                .map_or(Known::Unknown, |(m, ty)| Known::Typed(m, ty))
                        },
                        |(m, _, _, ty)| Known::Typed(m, ty),
                    )
            }
            Known::LiteralObject(object) => {
                for prop in object.properties.iter().rev() {
                    // A spread or unknown key can overwrite every earlier property.
                    let Ok((name, _, val)) = allow::key(prop) else {
                        break;
                    };
                    if name == key {
                        return self.infer(env, val, depth);
                    }
                }
                Known::Unknown
            }
            _ => Known::Unknown,
        }
    }

    fn infer(&self, env: &Env<'a>, expression: &'a Expression<'a>, depth: usize) -> Known<'a> {
        if depth == 32 {
            return Known::Unknown;
        }
        match expression {
            Expression::Identifier(id) => {
                env.get(id.name.as_str()).copied().unwrap_or(Known::Unknown)
            }
            Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => Known::Text,
            Expression::ObjectExpression(object) => Known::LiteralObject(object),
            Expression::NewExpression(new) if matches!(&new.callee, Expression::Identifier(id) if matches!(id.name.as_str(), "Map" | "Set") && !env.contains_key(id.name.as_str())) => {
                Known::Object
            }
            Expression::ParenthesizedExpression(inner) => {
                self.infer(env, &inner.expression, depth + 1)
            }
            Expression::StaticMemberExpression(member) => {
                let key = member.property.name.as_str();
                self.property(
                    env,
                    self.infer(env, &member.object, depth + 1),
                    key,
                    depth + 1,
                )
            }
            Expression::BinaryExpression(binary) if binary.operator.as_str() == "+" => {
                let left = self.infer(env, &binary.left, depth + 1);
                let right = self.infer(env, &binary.right, depth + 1);
                if self.index_kind(left) == IndexKind::Text
                    || self.index_kind(right) == IndexKind::Text
                {
                    Known::Text
                } else {
                    Known::Unknown
                }
            }
            Expression::ConditionalExpression(cond) => {
                let left = self.infer(env, &cond.consequent, depth + 1);
                let right = self.infer(env, &cond.alternate, depth + 1);
                match (self.index_kind(left), self.index_kind(right)) {
                    (IndexKind::Text, IndexKind::Text) => Known::Text,
                    (IndexKind::Object, IndexKind::Object) => Known::Object,
                    _ => Known::Unknown,
                }
            }
            _ => Known::Unknown,
        }
    }

    fn computed(&mut self, env: &Env<'a>, member: &'a ComputedMemberExpression<'a>) {
        let object = self.index_kind(self.infer(env, &member.object, 0));
        if object == IndexKind::Text {
            self.error(member.span, "string bracket indexing is not allowed");
        } else if object == IndexKind::Object
            || self.index_kind(self.infer(env, &member.expression, 0)) == IndexKind::Text
        {
            self.error(
                member.span,
                "object or string-key bracket indexing is not allowed",
            );
        }
        self.expression(env, &member.object);
        self.expression(env, &member.expression);
    }

    fn pattern(&self, env: &mut Env<'a>, target: &'a BindingPattern<'a>, value: Known<'a>) {
        match target {
            BindingPattern::BindingIdentifier(id) => {
                env.insert(id.name.as_str(), value);
            }
            BindingPattern::AssignmentPattern(assignment) => {
                self.pattern(env, &assignment.left, value)
            }
            BindingPattern::ObjectPattern(object) => {
                for prop in &object.properties {
                    let field = allow::static_key(&prop.key)
                        .map_or(Known::Unknown, |(key, _)| self.property(env, value, key, 0));
                    self.pattern(env, &prop.value, field);
                }
                if let Some(rest) = &object.rest {
                    self.pattern(env, &rest.argument, Known::Object);
                }
            }
            BindingPattern::ArrayPattern(array) => {
                for binding in array.elements.iter().flatten() {
                    self.pattern(env, binding, Known::Unknown);
                }
                if let Some(rest) = &array.rest {
                    self.pattern(env, &rest.argument, Known::Unknown);
                }
            }
        }
    }

    fn expression(&mut self, env: &Env<'a>, expression: &'a Expression<'a>) {
        let mut descend = |child| self.expression(env, child);
        match expression {
            Expression::ComputedMemberExpression(member) => self.computed(env, member),
            Expression::StaticMemberExpression(member) => descend(&member.object),
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::ComputedMemberExpression(member) => self.computed(env, member),
                ChainElement::StaticMemberExpression(member) => descend(&member.object),
                ChainElement::CallExpression(call) => {
                    descend(&call.callee);
                    for expr in call.arguments.iter().filter_map(|arg| arg.as_expression()) {
                        descend(expr);
                    }
                }
                _ => {}
            },
            Expression::ParenthesizedExpression(parent) => descend(&parent.expression),
            Expression::AwaitExpression(awaited) => descend(&awaited.argument),
            Expression::UnaryExpression(unary) => descend(&unary.argument),
            Expression::BinaryExpression(binary) => {
                descend(&binary.left);
                descend(&binary.right);
                if matches!(binary.operator.as_str(), "==" | "!=" | "instanceof") {
                    self.error(
                        binary.span,
                        format!("the operator {} is not allowed", binary.operator.as_str()),
                    );
                }
            }
            Expression::AssignmentExpression(assignment) => {
                descend(&assignment.right);
                if let AssignmentTarget::ComputedMemberExpression(member) = &assignment.left {
                    self.computed(env, member);
                }
            }
            Expression::LogicalExpression(logical) => {
                descend(&logical.left);
                descend(&logical.right);
            }
            Expression::ConditionalExpression(cond) => {
                descend(&cond.test);
                descend(&cond.consequent);
                descend(&cond.alternate);
            }
            Expression::ObjectExpression(object) => {
                for prop in &object.properties {
                    match prop {
                        oxc_ast::ast::ObjectPropertyKind::SpreadProperty(spread) => {
                            self.expression(env, &spread.argument)
                        }
                        oxc_ast::ast::ObjectPropertyKind::ObjectProperty(prop)
                            if self.test_mocks
                                && prop.method
                                && let Expression::FunctionExpression(function) = &prop.value =>
                        {
                            self.function(env, function);
                        }
                        other => match allow::key(other) {
                            Ok((_, _, value)) => self.expression(env, value),
                            Err(error) => self.errors.push(error),
                        },
                    }
                }
            }
            Expression::ArrayExpression(array) => {
                for element in &array.elements {
                    if let Some(expr) = element.as_expression() {
                        descend(expr);
                    } else if let oxc_ast::ast::ArrayExpressionElement::SpreadElement(spread) =
                        element
                    {
                        descend(&spread.argument);
                    }
                }
            }
            Expression::TemplateLiteral(template) => template.expressions.iter().for_each(descend),
            Expression::CallExpression(call) => {
                descend(&call.callee);
                for arg in &call.arguments {
                    if let Some(expr) = arg.as_expression() {
                        descend(expr);
                    }
                }
            }
            Expression::ArrowFunctionExpression(arrow) => {
                let mut inner = env.clone();
                for param in &arrow.params.items {
                    let ty = param
                        .type_annotation
                        .as_ref()
                        .map_or(Known::Unknown, |ann| {
                            Known::Typed(self.module, &ann.type_annotation)
                        });
                    self.pattern(&mut inner, &param.pattern, ty);
                }
                if let Some(body) = arrow.body.as_function_body() {
                    self.block(&inner, &body.statements);
                } else if let Some(expr) = arrow.body.as_expression() {
                    self.expression(&inner, expr);
                }
            }
            Expression::TSAsExpression(_)
            | Expression::TSSatisfiesExpression(_)
            | Expression::TSNonNullExpression(_) => {
                self.error(
                    expression.span(),
                    format!("{} is not allowed", kind(expression)),
                );
            }
            _ => {}
        }
    }

    fn variables(&mut self, env: &mut Env<'a>, decl: &'a VariableDeclaration<'a>) {
        for var in &decl.declarations {
            if let Some(init) = &var.init {
                self.expression(env, init);
            }
            let ty = if let Some(annotation) = &var.type_annotation {
                Known::Typed(self.module, &annotation.type_annotation)
            } else {
                var.init
                    .as_ref()
                    .map_or(Known::Unknown, |init| self.infer(env, init, 0))
            };
            self.pattern(env, &var.id, ty);
        }
    }

    fn block(&mut self, env: &Env<'a>, block: &'a [Statement<'a>]) {
        let mut inner = env.clone();
        for stmt in block {
            self.statement(&mut inner, stmt);
        }
    }

    fn statement(&mut self, env: &mut Env<'a>, stmt: &'a Statement<'a>) {
        match stmt {
            Statement::BlockStatement(body) => self.block(env, &body.body),
            Statement::VariableDeclaration(decl) => self.variables(env, decl),
            Statement::ExpressionStatement(expr) => self.expression(env, &expr.expression),
            Statement::ReturnStatement(ret) => {
                if let Some(expr) = &ret.argument {
                    self.expression(env, expr);
                }
            }
            Statement::ThrowStatement(thrown) => self.expression(env, &thrown.argument),
            Statement::IfStatement(branch) => {
                self.expression(env, &branch.test);
                self.statement(&mut env.clone(), &branch.consequent);
                if let Some(otherwise) = &branch.alternate {
                    self.statement(&mut env.clone(), otherwise);
                }
            }
            Statement::WhileStatement(loop_) => {
                self.expression(env, &loop_.test);
                self.statement(&mut env.clone(), &loop_.body);
            }
            Statement::DoWhileStatement(loop_) => {
                self.statement(&mut env.clone(), &loop_.body);
                self.expression(env, &loop_.test);
            }
            Statement::ForStatement(loop_) => {
                let mut inner = env.clone();
                if let Some(init) = &loop_.init {
                    if let ForStatementInit::VariableDeclaration(decl) = init {
                        self.variables(&mut inner, decl);
                    } else if let Some(expr) = init.as_expression() {
                        self.expression(&inner, expr);
                    }
                }
                for expr in loop_.test.iter().chain(&loop_.update) {
                    self.expression(&inner, expr);
                }
                self.statement(&mut inner, &loop_.body);
            }
            Statement::ForOfStatement(loop_) => {
                self.expression(env, &loop_.right);
                let mut inner = env.clone();
                if let ForStatementLeft::VariableDeclaration(decl) = &loop_.left {
                    self.variables(&mut inner, decl);
                }
                self.statement(&mut inner, &loop_.body);
            }
            Statement::TryStatement(tried) => {
                self.block(env, &tried.block.body);
                if let Some(handler) = &tried.handler {
                    let mut inner = env.clone();
                    if let Some(param) = &handler.param {
                        self.pattern(&mut inner, &param.pattern, Known::Unknown);
                    }
                    self.block(&inner, &handler.body.body);
                }
                if let Some(finalizer) = &tried.finalizer {
                    self.block(env, &finalizer.body);
                }
            }
            Statement::SwitchStatement(switch) => {
                self.expression(env, &switch.discriminant);
                for case in &switch.cases {
                    if let Some(test) = &case.test {
                        self.expression(env, test);
                    }
                    self.block(env, &case.consequent);
                }
            }
            Statement::LabeledStatement(label) => self.statement(env, &label.body),
            Statement::ForInStatement(_)
            | Statement::EmptyStatement(_)
            | Statement::DebuggerStatement(_) => {
                self.error(stmt.span(), format!("{} is not allowed", kind(stmt)));
            }
            _ => {}
        }
    }

    fn function(&mut self, globals: &Env<'a>, function: &'a Function<'a>) {
        let mut env = globals.clone();
        for param in &function.params.items {
            let ty = param
                .type_annotation
                .as_ref()
                .map_or(Known::Unknown, |ann| {
                    Known::Typed(self.module, &ann.type_annotation)
                });
            self.pattern(&mut env, &param.pattern, ty);
        }
        if let Some(body) = &function.body {
            self.block(&env, &body.statements);
        }
    }
}

pub(crate) fn scan<'a>(
    statements: &'a [Statement<'a>],
    module: usize,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    test_entry: bool,
) -> Vec<Refused> {
    let mut scan = Scan {
        module,
        aliases,
        errors: Vec::new(),
        test_mocks: false,
    };
    let mut globals = Env::new();
    for (decl, _) in statements.iter().filter_map(top_var_decl) {
        scan.variables(&mut globals, decl);
    }
    for (fun, exported) in statements.iter().filter_map(top_function) {
        scan.test_mocks = test_entry
            && exported
            && fun.r#async
            && fun
                .id
                .as_ref()
                .is_some_and(|id| id.name.starts_with("test_"));
        scan.function(&globals, fun);
    }
    scan.errors
}
