use std::collections::HashMap;

use oxc_ast::ast::*;
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};

use super::builtins;
use super::env::Checker;
use super::ty::*;

impl<'a> Checker<'a> {
    pub(super) fn infer(&mut self, expr: &Expression<'a>) -> TyId {
        self.expression(expr, None)
    }

    pub(super) fn check(&mut self, expr: &Expression<'a>, expected: TyId) -> TyId {
        let actual = self.expression(expr, Some(expected));
        self.expect(
            actual,
            expected,
            expr.span(),
            matches!(expr.without_parentheses(), Expression::ObjectExpression(_)),
        );
        actual
    }

    pub(super) fn expression(&mut self, expr: &Expression<'a>, expected: Option<TyId>) -> TyId {
        let ty = match expr {
            Expression::Identifier(id) => self.identifier(id),
            Expression::NumericLiteral(node) => self.types.add(Ty::NumberLit(node.value)),
            Expression::StringLiteral(node) => self.types.add(Ty::StringLit(
                node.value.as_str().unwrap_or_default().to_owned(),
            )),
            Expression::BooleanLiteral(node) => self.types.add(Ty::BoolLit(node.value)),
            Expression::NullLiteral(_) => NULL,
            Expression::RegExpLiteral(_) => REGEXP,
            Expression::TemplateLiteral(node) => {
                for expr in &node.expressions {
                    self.infer(expr);
                }
                if let [only] = node.quasis.as_slice()
                    && node.expressions.is_empty()
                {
                    let value = only
                        .value
                        .cooked
                        .and_then(|value| value.as_str())
                        .unwrap_or_default();
                    self.types.add(Ty::StringLit(value.to_owned()))
                } else if expected.is_some_and(|id| matches!(self.types.get(id), Ty::Template(_))) {
                    self.types.add(Ty::Template(
                        node.quasis
                            .iter()
                            .map(|part| part.value.raw.to_string())
                            .collect(),
                    ))
                } else {
                    STRING
                }
            }
            Expression::ObjectExpression(node) => self.object_literal(node, expected),
            Expression::ArrayExpression(node) => self.array_literal(node, expected),
            Expression::ParenthesizedExpression(node) => {
                self.expression(&node.expression, expected)
            }
            Expression::ConditionalExpression(node) => {
                self.infer(&node.test);
                let initial = self.flow.clone();
                self.refine(&node.test, true);
                let left = self.expression(&node.consequent, expected);
                let then_flow = std::mem::replace(&mut self.flow, initial);
                self.refine(&node.test, false);
                let right = self.expression(&node.alternate, expected);
                let else_flow = std::mem::take(&mut self.flow);
                self.flow = self.merge(then_flow, &else_flow);
                self.types.union([left, right])
            }
            Expression::LogicalExpression(node) => {
                self.infer(&node.left);
                let initial = self.flow.clone();
                let kept = if node.operator == LogicalOperator::Coalesce {
                    self.refine_nullish(&node.left, false)
                } else {
                    let yes = node.operator == LogicalOperator::Or;
                    let ty = self.refine_truth(&node.left, yes);
                    self.refine(&node.left, yes);
                    ty
                };
                let short = std::mem::replace(&mut self.flow, initial);
                if node.operator == LogicalOperator::Coalesce {
                    self.refine_nullish(&node.left, true);
                } else {
                    self.refine(&node.left, node.operator == LogicalOperator::And);
                }
                let right = self.expression(&node.right, expected);
                let rhs = std::mem::take(&mut self.flow);
                self.flow = self.merge(short, &rhs);
                self.types.union([kept, right])
            }
            Expression::UnaryExpression(node) => {
                let arg = self.infer(&node.argument);
                match node.operator {
                    UnaryOperator::LogicalNot | UnaryOperator::Delete => BOOLEAN,
                    UnaryOperator::Typeof => STRING,
                    UnaryOperator::Void => UNDEFINED,
                    UnaryOperator::UnaryPlus
                    | UnaryOperator::UnaryNegation
                    | UnaryOperator::BitwiseNot => {
                        self.expect(arg, NUMBER, node.argument.span(), false);
                        if node.operator == UnaryOperator::UnaryNegation
                            && let Ty::NumberLit(value) = self.types.get(arg)
                        {
                            self.types.add(Ty::NumberLit(-value))
                        } else {
                            NUMBER
                        }
                    }
                }
            }
            Expression::BinaryExpression(node) => {
                let left = self.infer(&node.left);
                let right = self.infer(&node.right);
                self.binary(node.operator, left, right, node.span)
            }
            Expression::AssignmentExpression(node) => (self.assign)(self, node),
            Expression::UpdateExpression(node) => (self.update)(self, node),
            Expression::AwaitExpression(node) => {
                let arg_expected = expected.map(|ty| self.types.add(Ty::Promise(ty)));
                let arg = self.expression(&node.argument, arg_expected);
                self.types.await_ty(arg)
            }
            Expression::CallExpression(node) => self.call(node, expected, &mut false),
            Expression::NewExpression(node) => self.construct(node, expected),
            Expression::ChainExpression(node) => {
                let mut skipped = false;
                let result = if let ChainElement::CallExpression(call) = &node.expression {
                    self.call(call, expected, &mut skipped)
                } else if let Some(member) = node.expression.as_member_expression() {
                    self.read_member(member, &mut skipped)
                } else {
                    INVALID
                };
                if skipped {
                    self.types.union([result, UNDEFINED])
                } else {
                    result
                }
            }
            Expression::ArrowFunctionExpression(node) => {
                let (signature, _) = self.arrow(node, expected, false);
                self.types.add(Ty::Func(signature))
            }
            Expression::TSAsExpression(node) => {
                self.infer(&node.expression);
                self.annotation_type(&node.type_annotation)
            }
            Expression::TSSatisfiesExpression(node) => {
                let ty = self.annotation_type(&node.type_annotation);
                self.check(&node.expression, ty)
            }
            _ => {
                if let Some(member) = expr.as_member_expression() {
                    self.read_member(member, &mut false)
                } else {
                    self.error(
                        expr.span(),
                        1109,
                        "Unsupported expression in the strict subset.",
                    );
                    INVALID
                }
            }
        };
        self.record(expr.span(), ty);
        ty
    }

    pub(super) fn identifier(&mut self, id: &IdentifierReference<'a>) -> TyId {
        if let Some(binding) = self.lookup(id.name.as_str()) {
            self.value(binding)
        } else if let Some(ty) = builtins::global(&mut self.types, id.name.as_str()) {
            ty
        } else {
            self.error(id.span, 2304, format!("Cannot find name '{}'.", id.name));
            INVALID
        }
    }

    fn object_literal(&mut self, node: &ObjectExpression<'a>, expected: Option<TyId>) -> TyId {
        let object_targets = expected
            .into_iter()
            .flat_map(|id| self.types.members(id))
            .filter_map(|id| {
                if let Ty::Object(object) = self.types.get(self.types.base(id)) {
                    Some(object.clone())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        let targets = object_targets
            .iter()
            .filter(|object| {
                node.properties.iter().all(|member| {
                    let ObjectPropertyKind::ObjectProperty(prop) = member else {
                        return true;
                    };
                    let Some(name) = prop.key.static_name() else {
                        return true;
                    };
                    let Some(field) = name.as_str().and_then(|name| object.fields.get(name)) else {
                        return true;
                    };
                    match (self.types.get(field.ty), &prop.value) {
                        (Ty::StringLit(want), Expression::StringLiteral(got)) => {
                            got.value.as_str() == Some(want)
                        }
                        (Ty::BoolLit(want), Expression::BooleanLiteral(got)) => got.value == *want,
                        (Ty::NumberLit(want), Expression::NumericLiteral(got)) => {
                            got.value == *want
                        }
                        _ => true,
                    }
                })
            })
            .collect::<Vec<_>>();
        let mut result = Object::default();
        for member in &node.properties {
            match member {
                ObjectPropertyKind::SpreadProperty(spread) => {
                    let ty = self.infer(&spread.argument);
                    self.spread_object(&mut result, ty, spread.span);
                }
                ObjectPropertyKind::ObjectProperty(prop) => {
                    let Some(name) = prop.key.static_name().and_then(|name| name.into_cow_str())
                    else {
                        self.infer(&prop.value);
                        continue;
                    };
                    let context_types = targets
                        .iter()
                        .filter_map(|object| {
                            object
                                .fields
                                .get(name.as_ref())
                                .copied()
                                .or(object.rest)
                                .map(|field| field.ty)
                        })
                        .collect::<Vec<_>>();
                    let context =
                        (!context_types.is_empty()).then(|| self.types.union(context_types));
                    let ty = if let Expression::FunctionExpression(function) = &prop.value {
                        let ctx = self.function_context(context);
                        let sig = self.function_value(function, ctx.as_ref());
                        self.types.add(Ty::Func(sig))
                    } else {
                        self.expression(&prop.value, context)
                    };
                    let ty = if context.is_none() {
                        self.types.widen(ty)
                    } else {
                        ty
                    };
                    if let Some(context) = context
                        && matches!(
                            prop.value.without_parentheses(),
                            Expression::ObjectExpression(_)
                        )
                    {
                        self.expect(ty, context, prop.value.span(), true);
                    }
                    result.fields.insert(name.into_owned(), Field::required(ty));
                }
            }
        }
        self.types.add(Ty::Object(result))
    }

    pub(super) fn spread_object(&mut self, into: &mut Object, ty: TyId, span: Span) {
        let members = self.types.members(ty);
        let mut fields = HashMap::<String, Vec<Field>>::new();
        for member in &members {
            match self.types.get(self.types.base(*member)) {
                Ty::Object(obj) => {
                    into.rest = obj.rest.or(into.rest);
                    for (name, field) in &obj.fields {
                        fields.entry(name.clone()).or_default().push(*field);
                    }
                }
                Ty::Any => into.rest = Some(Field::required(ANY)),
                Ty::Null | Ty::Undefined | Ty::Never | Ty::Invalid => {}
                _ => self.error(
                    span,
                    2698,
                    "Spread types may only be created from object types.",
                ),
            }
        }
        for (name, alternatives) in fields {
            let ty = self.types.union(alternatives.iter().map(|item| item.ty));
            let optional = alternatives.len() < members.len()
                || alternatives.iter().any(|field| field.optional);
            if optional && let Some(previous) = into.fields.get_mut(&name) {
                previous.ty = self.types.union([previous.ty, ty]);
            } else {
                into.fields.insert(
                    name,
                    Field {
                        ty,
                        optional,
                        readonly: false,
                    },
                );
            }
        }
    }

    fn array_literal(&mut self, node: &ArrayExpression<'a>, expected: Option<TyId>) -> TyId {
        let contexts = expected
            .into_iter()
            .flat_map(|id| self.types.members(id))
            .filter_map(|id| match self.types.get(self.types.base(id)) {
                ty @ (Ty::Array(..) | Ty::Tuple(..)) => Some(ty.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let has_spread = node
            .elements
            .iter()
            .any(|element| matches!(element, ArrayExpressionElement::SpreadElement(_)));
        let prefer_tuple = contexts.iter().any(|context| matches!(context, Ty::Tuple(fields, _) if has_spread || fields.len() == node.elements.len()));
        let contexts = contexts
            .into_iter()
            .filter(|context| matches!(context, Ty::Tuple(..)) == prefer_tuple)
            .collect::<Vec<_>>();
        let mut fields = Vec::new();
        let mut fixed_length = true;
        for element in &node.elements {
            match element {
                ArrayExpressionElement::SpreadElement(spread) => {
                    let ty = self.infer(&spread.argument);
                    if prefer_tuple
                        && node.elements.len() == 1
                        && matches!(self.types.get(ty), Ty::Union(_))
                    {
                        let alternatives = self
                            .types
                            .members(ty)
                            .into_iter()
                            .map(|id| match self.types.get(self.types.base(id)) {
                                Ty::Tuple(fields, _) => Some(Ty::Tuple(fields.clone(), false)),
                                _ => None,
                            })
                            .collect::<Option<Vec<_>>>();
                        if let Some(tuples) = alternatives {
                            let ids = tuples
                                .into_iter()
                                .map(|tuple| self.types.add(tuple))
                                .collect::<Vec<_>>();
                            return self.types.union(ids);
                        }
                    }
                    if let Ty::Tuple(elems, _) = self.types.get(self.types.base(ty)) {
                        fields.extend(elems.iter().copied());
                    } else {
                        fixed_length = false;
                        fields.push(Field::required(self.iterable(ty, spread.span)));
                    }
                }
                ArrayExpressionElement::Elision(_) => fields.push(Field::required(UNDEFINED)),
                element => {
                    let Some(expr) = element.as_expression() else {
                        continue;
                    };
                    let targets = contexts
                        .iter()
                        .filter_map(|context| match context {
                            Ty::Array(elem, _) => Some(*elem),
                            Ty::Tuple(fields_expected, _) => {
                                fields_expected.get(fields.len()).map(|field| field.ty)
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    let target = (!targets.is_empty()).then(|| self.types.union(targets));
                    let ty = if let Some(target) = target {
                        self.check(expr, target)
                    } else {
                        let inferred = self.infer(expr);
                        self.types.widen(inferred)
                    };
                    fields.push(Field::required(ty));
                }
            }
        }
        if prefer_tuple && fixed_length {
            self.types.add(Ty::Tuple(fields, false))
        } else {
            let elements = self.types.union(fields.into_iter().map(|field| field.ty));
            self.types.add(Ty::Array(elements, false))
        }
    }

    pub(super) fn iterable(&mut self, id: TyId, span: Span) -> TyId {
        builtins::element(&mut self.types, id).unwrap_or_else(|| {
            self.error(span, 2488, "Type must have an iterator.");
            INVALID
        })
    }

    pub(super) fn read_key(&mut self, id: TyId, key: &str, span: Span) -> TyId {
        self.access(id, Some(key), STRING, span, false).0
    }

    pub(super) fn read_index(&mut self, id: TyId, index: usize, span: Span) -> TyId {
        self.access(id, Some(&index.to_string()), NUMBER, span, false)
            .0
    }

    pub(super) fn access(
        &mut self,
        receiver: TyId,
        name: Option<&str>,
        index: TyId,
        span: Span,
        write: bool,
    ) -> (TyId, bool) {
        let fields = self
            .types
            .members(receiver)
            .into_iter()
            .map(|id| self.index_field(id, name, index, span, write))
            .collect::<Vec<_>>();
        if write && fields.iter().any(|field| field.readonly) {
            let (code, msg) =
                if name.is_none() || name.is_some_and(|key| key.parse::<usize>().is_ok()) {
                    (2542, "Index signature only permits reading.")
                } else {
                    (2540, "Cannot assign to a readonly property.")
                };
            self.error(span, code, msg);
        }
        let optional = fields.iter().any(|field| field.optional);
        let ty = if write {
            let mut candidates = fields.iter().map(|field| field.ty);
            let first = candidates.next().unwrap_or(NEVER);
            candidates.fold(first, |a, b| {
                if self.types.is_assignable(a, b) {
                    a
                } else if self.types.is_assignable(b, a) {
                    b
                } else {
                    NEVER
                }
            })
        } else {
            let members = fields
                .into_iter()
                .map(|field| self.types.optional(field))
                .collect::<Vec<_>>();
            self.types.union(members)
        };
        (ty, optional)
    }

    fn index_field(
        &mut self,
        id: TyId,
        name: Option<&str>,
        index: TyId,
        span: Span,
        write: bool,
    ) -> Field {
        if matches!(id, ANY | INVALID | NEVER) {
            return Field::required(id);
        }
        if name.is_some()
            && let Some(field) = name.and_then(|name| builtins::property(&mut self.types, id, name))
        {
            return field;
        }
        let numeric = name.map_or_else(
            || self.types.is_assignable(index, NUMBER),
            |name| name.parse::<f64>().is_ok(),
        );
        let (ty, readonly, optional) = match self.types.get(self.types.base(id)) {
            Ty::Array(elem, ro) if numeric => (*elem, *ro, true),
            Ty::Tuple(elems, ro) if numeric => {
                let readonly = *ro;
                if let Some(name) = name {
                    let field = name.parse::<usize>().ok().and_then(|i| elems.get(i));
                    if let Some(field) = field {
                        return Field { readonly, ..*field };
                    }
                    self.error(span, 2493, "Tuple has no element at this index.");
                    return Field::required(INVALID);
                }
                let elems = elems.iter().map(|field| field.ty).collect::<Vec<_>>();
                (self.types.union(elems), readonly, true)
            }
            Ty::String | Ty::StringLit(_) | Ty::Template(_) if numeric => (STRING, true, true),
            Ty::RegExpMatchArray if numeric => (STRING, false, name != Some("0")),
            Ty::Object(object) if object.rest.is_some() => {
                let field = object.rest.unwrap_or_else(|| Field::required(INVALID));
                if !self.types.is_assignable(index, STRING)
                    && !self.types.is_assignable(index, NUMBER)
                {
                    self.error(span, 2538, "Type cannot be used as an index type.");
                }
                (field.ty, field.readonly, true)
            }
            Ty::Null | Ty::Undefined | Ty::Void => {
                self.error(span, 18048, "Object is possibly null or undefined.");
                return Field::required(INVALID);
            }
            Ty::Unknown | Ty::NonNullUnknown => {
                self.error(span, 18046, "Object is of type unknown.");
                return Field::required(INVALID);
            }
            _ => {
                self.error(
                    span,
                    if name.is_some() { 2339 } else { 7053 },
                    name.map_or_else(
                        || "Element implicitly has no index signature.".into(),
                        |name| format!("Property '{name}' does not exist on this type."),
                    ),
                );
                return Field::required(INVALID);
            }
        };
        Field {
            ty,
            readonly,
            optional: optional && !write,
        }
    }

    fn chain_receiver(
        &mut self,
        receiver: &Expression<'a>,
        optional: bool,
        skipped: &mut bool,
    ) -> TyId {
        let ty = if let Some(member) = receiver.as_member_expression() {
            self.read_member(member, skipped)
        } else if let Expression::CallExpression(call) = receiver {
            self.call(call, None, skipped)
        } else {
            self.infer(receiver)
        };
        if optional {
            let base = self.types.without(ty, Types::nullish);
            *skipped |= self
                .types
                .members(ty)
                .into_iter()
                .any(|id| self.types.nullish(id));
            base
        } else {
            ty
        }
    }

    fn read_member(&mut self, member: &MemberExpression<'a>, skipped: &mut bool) -> TyId {
        let receiver = self.chain_receiver(member.object(), member.optional(), skipped);
        let path = self.member_path(member);
        if let Some(&ty) = path.as_ref().and_then(|path| self.flow.get(path)) {
            return ty;
        }
        let (name, index) = self.member_key(member);
        let ty = self
            .access(receiver, name.as_deref(), index, member.span(), false)
            .0;
        self.record(member.span(), ty);
        ty
    }

    pub(super) fn member_key(&mut self, member: &MemberExpression<'a>) -> (Option<String>, TyId) {
        match member {
            MemberExpression::StaticMemberExpression(node) => {
                (Some(node.property.name.to_string()), STRING)
            }
            MemberExpression::ComputedMemberExpression(node) => {
                let index = self.infer(&node.expression);
                let name = match self.types.get(index) {
                    Ty::NumberLit(value) => Some(value.to_string()),
                    Ty::StringLit(value) => Some(value.clone()),
                    _ => None,
                };
                (name, index)
            }
            MemberExpression::PrivateFieldExpression(_) => (None, INVALID),
        }
    }

    fn binary(&mut self, op: BinaryOperator, left: TyId, right: TyId, span: Span) -> TyId {
        match op {
            BinaryOperator::StrictEquality
            | BinaryOperator::StrictInequality
            | BinaryOperator::Equality
            | BinaryOperator::Inequality => {
                if !self.types.nullish(left)
                    && !self.types.nullish(right)
                    && !self.types.overlap(left, right)
                {
                    self.error(span, 2367, "This comparison appears to be unintentional because the types have no overlap.");
                }
                BOOLEAN
            }
            BinaryOperator::In => {
                if !builtins::is_object(&self.types, right) {
                    self.error(
                        span,
                        2322,
                        "The right-hand side of 'in' must be a non-primitive object.",
                    );
                }
                let key = self.types.union([STRING, NUMBER]);
                self.expect(left, key, span, false);
                BOOLEAN
            }
            BinaryOperator::Instanceof => BOOLEAN,
            BinaryOperator::Addition => self.addition(left, right, span),
            BinaryOperator::LessThan
            | BinaryOperator::LessEqualThan
            | BinaryOperator::GreaterThan
            | BinaryOperator::GreaterEqualThan => {
                let numeric = self.types.is_assignable(left, NUMBER)
                    && self.types.is_assignable(right, NUMBER);
                let textual = self.types.is_assignable(left, STRING)
                    && self.types.is_assignable(right, STRING);
                if !numeric && !textual {
                    self.error(
                        span,
                        2365,
                        "Relational operands must both be numbers or both be strings.",
                    );
                }
                BOOLEAN
            }
            _ => {
                self.expect(left, NUMBER, span, false);
                self.expect(right, NUMBER, span, false);
                NUMBER
            }
        }
    }

    pub(super) fn addition(&mut self, left: TyId, right: TyId, span: Span) -> TyId {
        if matches!(left, ANY | INVALID) {
            return left;
        }
        if matches!(right, ANY | INVALID) {
            return right;
        }
        if self.types.is_assignable(left, STRING) || self.types.is_assignable(right, STRING) {
            let primitive = self.types.union([NUMBER, STRING, BOOLEAN, NULL, UNDEFINED]);
            self.expect(left, primitive, span, false);
            self.expect(right, primitive, span, false);
            STRING
        } else {
            self.expect(left, NUMBER, span, false);
            self.expect(right, NUMBER, span, false);
            NUMBER
        }
    }

    fn function_context(&self, expected: Option<TyId>) -> Option<FuncSig> {
        expected
            .into_iter()
            .flat_map(|id| self.types.members(id))
            .find_map(|id| {
                if let Ty::Func(sig) = self.types.get(id) {
                    Some(sig.clone())
                } else {
                    None
                }
            })
    }

    pub(super) fn parameters(
        &mut self,
        params: &FormalParameters<'a>,
        context: Option<&FuncSig>,
    ) -> Vec<Field> {
        params
            .items
            .iter()
            .enumerate()
            .map(|(i, param)| {
                let ty = if let Some(ann) = &param.type_annotation {
                    self.annotation(ann)
                } else if let Some(field) = context.and_then(|sig| sig.param(i)) {
                    field.ty
                } else if let Some(init) = &param.initializer {
                    let ty = self.infer(init);
                    self.types.widen(ty)
                } else {
                    self.error(param.span, 7006, "Parameter implicitly has an any type.");
                    INVALID
                };
                let incoming = if param.optional {
                    self.types.union([ty, UNDEFINED])
                } else {
                    ty
                };
                if let Some(init) = &param.initializer {
                    self.check(init, ty);
                }
                (self.bind_pattern)(self, &param.pattern, incoming, true, incoming);
                Field {
                    ty,
                    optional: param.optional || param.initializer.is_some(),
                    readonly: false,
                }
            })
            .collect()
    }

    fn arrow(
        &mut self,
        node: &ArrowFunctionExpression<'a>,
        expected: Option<TyId>,
        predicate: bool,
    ) -> (FuncSig, Option<TyId>) {
        let initial = self.flow.clone();
        self.push_scope();
        let expected = self.function_context(expected);
        let params = self.parameters(&node.params, expected.as_ref());
        let ret = self.result_context(node.return_type.as_deref(), expected.as_ref(), node.r#async);
        let ty = if let ArrowFunctionBody::FunctionBody(body) = &node.body {
            (self.block)(self, body, ret, node.r#async)
        } else {
            let expr = node.body.to_expression();
            let actual = self.expression(expr, ret);
            let actual = if node.r#async {
                self.types.await_ty(actual)
            } else {
                actual
            };
            if let Some(ret) = ret
                && ret != VOID
            {
                self.expect(
                    actual,
                    ret,
                    expr.span(),
                    matches!(expr, Expression::ObjectExpression(_)),
                );
            }
            actual
        };
        let ret = if node.return_type.is_some() {
            ret.unwrap_or(ty)
        } else {
            ty
        };
        let ret = if node.r#async {
            self.types.add(Ty::Promise(ret))
        } else {
            ret
        };
        let narrowed = if predicate && ret == BOOLEAN && node.return_type.is_none() && !node.r#async
        {
            self.inferred_predicate(node)
        } else {
            None
        };
        self.pop_scope();
        self.flow = initial;
        (
            FuncSig {
                params,
                rest: None,
                ret,
            },
            narrowed,
        )
    }

    fn inferred_predicate(&mut self, node: &ArrowFunctionExpression<'a>) -> Option<TyId> {
        let param = node.params.items.first()?;
        let BindingPattern::BindingIdentifier(id) = &param.pattern else {
            return None;
        };
        let binding = self.lookup(id.name.as_str())?;
        let expr = match &node.body {
            ArrowFunctionBody::FunctionBody(body) => {
                let [Statement::ReturnStatement(ret)] = body.statements.as_slice() else {
                    return None;
                };
                ret.argument.as_ref()?
            }
            body => body.to_expression(),
        };
        if !predicate_expression(expr) || param.initializer.is_some() {
            return None;
        }
        // TS infers an iff predicate: after assuming the narrowed type,
        // evaluating the same condition to false must be impossible.
        let initial = self.flow.clone();
        self.refine_predicate(expr, true);
        let yes = self.value(binding);
        self.flow = initial.clone();
        self.refine_predicate(expr, false);
        let no = self.value(binding);
        if yes != NEVER && (no == NEVER || !self.types.overlap(yes, no)) {
            return Some(yes);
        }
        self.flow = initial;
        self.set_value(
            super::env::PathKey {
                root: binding.id,
                fields: vec![],
            },
            yes,
        );
        self.refine_predicate(expr, false);
        (yes != NEVER && self.value(binding) == NEVER).then_some(yes)
    }

    fn refine_predicate(&mut self, expr: &Expression<'a>, yes: bool) {
        if let Expression::BinaryExpression(node) = expr.without_parentheses()
            && matches!(
                node.operator,
                BinaryOperator::Equality | BinaryOperator::Inequality
            )
        {
            let other = if matches!(node.left.without_parentheses(), Expression::NullLiteral(_)) {
                &node.right
            } else if matches!(node.right.without_parentheses(), Expression::NullLiteral(_)) {
                &node.left
            } else {
                return;
            };
            self.refine_nullish(other, yes == (node.operator == BinaryOperator::Equality));
        } else {
            self.refine(expr, yes);
        }
    }

    fn function_value(&mut self, node: &Function<'a>, expected: Option<&FuncSig>) -> FuncSig {
        let initial = self.flow.clone();
        self.push_scope();
        let params = self.parameters(&node.params, expected);
        let ret = self.result_context(node.return_type.as_deref(), expected, node.r#async);
        let actual = node
            .body
            .as_ref()
            .map_or(VOID, |body| (self.block)(self, body, ret, node.r#async));
        let ret = if node.return_type.is_some() {
            ret.unwrap_or(actual)
        } else {
            actual
        };
        let ret = if node.r#async {
            self.types.add(Ty::Promise(ret))
        } else {
            ret
        };
        self.pop_scope();
        self.flow = initial;
        FuncSig {
            params,
            rest: None,
            ret,
        }
    }

    fn result_context(
        &mut self,
        annotation: Option<&TSTypeAnnotation<'a>>,
        expected: Option<&FuncSig>,
        asynchronous: bool,
    ) -> Option<TyId> {
        let result = annotation
            .map(|annotation| self.annotation(annotation))
            .or_else(|| expected.map(|sig| sig.ret));
        if asynchronous {
            result.map(|ty| self.types.await_ty(ty))
        } else {
            result
        }
    }

    fn call(
        &mut self,
        node: &CallExpression<'a>,
        expected: Option<TyId>,
        skipped: &mut bool,
    ) -> TyId {
        let mut namespace = None;
        let callee = if let Some(member) = node.callee.as_member_expression() {
            let receiver = self.chain_receiver(member.object(), member.optional(), skipped);
            let (name, index) = self.member_key(member);
            if let Some(name) = &name {
                if let Ty::Namespace(root) = self.types.get(receiver) {
                    namespace = Some((*root, name.clone()));
                }
                if is_array_method(&self.types, receiver, name) {
                    return self.hof(receiver, name, node, expected);
                }
            }
            self.access(receiver, name.as_deref(), index, member.span(), false)
                .0
        } else {
            self.infer(&node.callee)
        };
        let callee = if node.optional {
            *skipped |= self
                .types
                .members(callee)
                .into_iter()
                .any(|id| self.types.nullish(id));
            self.types.without(callee, Types::nullish)
        } else {
            callee
        };

        let sig = match self.types.get(callee) {
            Ty::Overloads(choices) => return self.call_overloads(&choices.clone(), node),
            Ty::Func(sig) => Some(sig.clone()),
            &Ty::Namespace(name) => builtins::callable_namespace(&mut self.types, name),
            Ty::Any | Ty::Invalid | Ty::Never => {
                for arg in &node.arguments {
                    if let Some(expr) = arg.as_expression() {
                        self.infer(expr);
                    }
                }
                return callee;
            }
            Ty::Union(members) => {
                let signatures = members
                    .iter()
                    .map(|&id| match self.types.get(id) {
                        Ty::Func(sig) => Some(sig.clone()),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>();
                signatures.and_then(|mut sigs| {
                    let mut sig = sigs.pop()?;
                    if sigs
                        .iter()
                        .any(|other| !self.equivalent_params(&sig, other))
                    {
                        return None;
                    }
                    sig.ret = self
                        .types
                        .union(sigs.into_iter().map(|sig| sig.ret).chain([sig.ret]));
                    Some(sig)
                })
            }
            _ => None,
        };
        let Some(sig) = sig else {
            self.error(node.span, 2349, "This expression is not callable.");
            return INVALID;
        };
        if matches!(&namespace, Some(("Object", name)) if name == "fromEntries") {
            return self.check_from_entries(node);
        }
        let actuals = self.arguments(&node.arguments, &sig, node.span);
        if let Some((root, name)) = namespace {
            return self.special_call(root, &name, &actuals, node.span, sig.ret);
        }
        sig.ret
    }

    fn call_overloads(&mut self, choices: &[TyId], node: &CallExpression<'a>) -> TyId {
        let before = self.flow_snapshot();
        let count = self.diagnostics.len();
        for &candidate in choices {
            if let Ty::Func(sig) = self.types.get(candidate) {
                let sig = sig.clone();
                self.arguments(&node.arguments, &sig, node.span);
                if self.diagnostics.len() == count {
                    return sig.ret;
                }
                self.diagnostics.truncate(count);
                self.restore_flow(before.clone());
            }
        }
        self.error(node.span, 2769, "No overload matches this call.");
        INVALID
    }

    fn equivalent_params(&self, left: &FuncSig, right: &FuncSig) -> bool {
        left.params.len() == right.params.len()
            && left.rest == right.rest
            && left.params.iter().zip(&right.params).all(|(left, right)| {
                left.optional == right.optional
                    && self.types.is_assignable(left.ty, right.ty)
                    && self.types.is_assignable(right.ty, left.ty)
            })
    }

    fn arguments(&mut self, args: &[Argument<'a>], sig: &FuncSig, span: Span) -> Vec<TyId> {
        let required = sig
            .params
            .iter()
            .rposition(|arg| !arg.optional)
            .map_or(0, |i| i + 1);
        if args.len() < required || (sig.rest.is_none() && args.len() > sig.params.len()) {
            self.error(span, 2554, "Unexpected number of arguments.");
        }
        args.iter()
            .enumerate()
            .filter_map(|(i, arg)| {
                let expr = arg.as_expression()?;
                let ty = if let Some(field) = sig.param(i) {
                    let expected = self.types.optional(field);
                    let actual = self.expression(expr, Some(expected));
                    if let Err(mismatch) = self.types.assign(
                        actual,
                        expected,
                        matches!(expr.without_parentheses(), Expression::ObjectExpression(_)),
                    ) {
                        if mismatch == Mismatch::Type {
                            self.error(
                                expr.span(),
                                2345,
                                "Argument is not assignable to its parameter type.",
                            );
                        } else {
                            self.expect(
                                actual,
                                expected,
                                expr.span(),
                                matches!(
                                    expr.without_parentheses(),
                                    Expression::ObjectExpression(_)
                                ),
                            );
                        }
                    }
                    actual
                } else {
                    self.infer(expr)
                };
                Some(ty)
            })
            .collect()
    }

    fn check_from_entries(&mut self, call: &CallExpression<'a>) -> TyId {
        let args = self.type_args(call.type_arguments.as_deref());
        let (row, result) = match args.as_slice() {
            // The fallback accepts arbitrary readonly arrays, including
            // the unknown[][] produced by the repro generator.
            [] => (self.types.add(Ty::Array(UNKNOWN, true)), ANY),
            [value] => {
                let key = self.types.union([STRING, NUMBER]);
                let pair = self.types.add(Ty::Tuple(
                    vec![Field::required(key), Field::required(*value)],
                    true,
                ));
                let object = Object {
                    rest: Some(Field::required(*value)),
                    ..Object::default()
                };
                (pair, self.types.add(Ty::Object(object)))
            }
            _ => {
                self.error(call.span, 2558, "Expected at most one type argument.");
                return INVALID;
            }
        };
        let [arg] = call.arguments.as_slice() else {
            self.error(call.span, 2554, "Expected one entries argument.");
            return INVALID;
        };
        let Some(expr) = arg.as_expression() else {
            self.error(
                call.span,
                2556,
                "Expected one entries argument, not a spread.",
            );
            return INVALID;
        };
        let context = self.types.add(Ty::Array(row, true));
        let input = self.expression(expr, (!args.is_empty()).then_some(context));
        if !builtins::element(&mut self.types, input)
            .is_some_and(|elem| self.types.is_assignable(elem, row))
        {
            self.error(call.span, 2769, "No overload matches this call.");
        }
        result
    }

    fn special_call(
        &mut self,
        root: &str,
        name: &str,
        args: &[TyId],
        span: Span,
        fallback: TyId,
    ) -> TyId {
        let first = args.first().copied().unwrap_or(UNDEFINED);
        match (root, name) {
            ("Promise", "resolve") => {
                let result = self.types.await_ty(first);
                self.types.add(Ty::Promise(result))
            }
            ("Array", "from") => {
                let element = self.iterable(first, span);
                self.types.add(Ty::Array(element, false))
            }
            ("Array", "of") => {
                let element = self.types.union(args.iter().copied());
                self.types.add(Ty::Array(element, false))
            }
            ("Object", "keys" | "hasOwn" | "values" | "entries" | "assign") => {
                if !builtins::is_object(&self.types, first)
                    && !(name == "keys" && self.types.is_assignable(first, STRING))
                {
                    self.error(span, 2345, "Argument must be a non-primitive object.");
                }
                match name {
                    "values" | "entries" => {
                        let value = if let Ty::Object(object) = self.types.get(first) {
                            let fields = object
                                .fields
                                .values()
                                .chain(object.rest.iter())
                                .map(|field| field.ty)
                                .collect::<Vec<_>>();
                            self.types.union(fields)
                        } else {
                            builtins::element(&mut self.types, first).unwrap_or(UNKNOWN)
                        };
                        let element = if name == "entries" {
                            builtins::pair(&mut self.types, STRING, value)
                        } else {
                            value
                        };
                        self.types.add(Ty::Array(element, false))
                    }
                    "assign" if args.contains(&ANY) => ANY,
                    "assign" => {
                        let mut result = Object::default();
                        for &ty in args {
                            self.spread_object(&mut result, ty, span);
                        }
                        self.types.add(Ty::Object(result))
                    }
                    _ => fallback,
                }
            }
            _ => fallback,
        }
    }

    fn hof(
        &mut self,
        receiver: TyId,
        name: &str,
        call: &CallExpression<'a>,
        expected: Option<TyId>,
    ) -> TyId {
        let elem = self.iterable(receiver, call.span);
        let Some(callback) = call.arguments.first().and_then(Argument::as_expression) else {
            self.error(call.span, 2554, "Expected an array callback.");
            return INVALID;
        };
        let mut params = vec![elem, NUMBER, receiver];
        let result_hint = if matches!(name, "reduce" | "reduceRight") {
            let explicit = self.type_args(call.type_arguments.as_deref());
            if explicit.len() > 1 {
                self.error(call.span, 2558, "Expected one accumulator type argument.");
            }
            let initial = call
                .arguments
                .get(1)
                .and_then(Argument::as_expression)
                .map_or(elem, |init| {
                    if let Some(&acc) = explicit.first() {
                        self.check(init, acc);
                        return acc;
                    }
                    let ty = self.expression(init, expected);
                    if self.types.is_assignable(ty, elem) {
                        elem
                    } else {
                        self.types.widen(ty)
                    }
                });
            params.insert(0, initial);
            if !explicit.is_empty() && call.arguments.len() < 2 {
                self.error(call.span, 2554, "Expected an initial accumulator.");
            }
            initial
        } else {
            UNKNOWN
        };
        let signature = self
            .types
            .add(Ty::Func(FuncSig::fixed(params, result_hint)));
        let (callback_ty, narrowed) = if matches!(name, "filter" | "find" | "findLast")
            && let Expression::ArrowFunctionExpression(arrow) = callback.without_parentheses()
        {
            let (sig, narrowed) = self.arrow(arrow, Some(signature), true);
            let ty = self.types.add(Ty::Func(sig));
            self.record(callback.span(), ty);
            self.expect(ty, signature, callback.span(), false);
            (ty, narrowed)
        } else {
            (self.check(callback, signature), None)
        };
        let elem = narrowed
            .filter(|&ty| self.types.is_assignable(ty, elem))
            .unwrap_or(elem);
        let ret = if let Ty::Func(sig) = self.types.get(callback_ty) {
            sig.ret
        } else {
            INVALID
        };
        match name {
            "map" => {
                let element = self.types.widen(ret);
                self.types.add(Ty::Array(element, false))
            }
            "flatMap" => {
                let elements = self
                    .types
                    .members(ret)
                    .into_iter()
                    .map(|part| match self.types.get(part) {
                        Ty::Array(..) | Ty::Tuple(..) => {
                            builtins::element(&mut self.types, part).unwrap_or(part)
                        }
                        _ => part,
                    })
                    .collect::<Vec<_>>();
                let element = self.types.union(elements);
                self.types.add(Ty::Array(element, false))
            }
            "filter" => self.types.add(Ty::Array(elem, false)),
            "some" | "every" => BOOLEAN,
            "find" | "findLast" => self.types.union([elem, UNDEFINED]),
            "findIndex" | "findLastIndex" => NUMBER,
            "reduce" | "reduceRight" => result_hint,
            _ => VOID,
        }
    }

    fn construct(&mut self, node: &NewExpression<'a>, expected: Option<TyId>) -> TyId {
        let callee = self.infer(&node.callee);
        let &Ty::Namespace(name) = self.types.get(callee) else {
            self.error(node.span, 2351, "This expression is not constructable.");
            return INVALID;
        };
        if !matches!(name, "Map" | "Set") {
            if let Some(sig) = builtins::callable_namespace(&mut self.types, name) {
                self.arguments(&node.arguments, &sig, node.span);
                return sig.ret;
            }
            self.error(node.span, 2351, "This expression is not constructable.");
            return INVALID;
        }
        let map = name == "Map";
        let explicit = self.type_args(node.type_arguments.as_deref());
        let contextual = expected.and_then(|id| match self.types.get(id) {
            Ty::Map(key, actual, _) if map => Some(vec![*key, *actual]),
            Ty::Set(id, _) if !map => Some(vec![*id]),
            _ => None,
        });
        let types = if explicit.is_empty() {
            contextual
        } else {
            Some(explicit)
        };
        let contextual_element = match types.as_deref() {
            Some([key, value]) if map => Some(builtins::pair(&mut self.types, *key, *value)),
            Some([elem]) if !map => Some(*elem),
            Some(_) => {
                self.error(node.span, 2558, "Unexpected number of type arguments.");
                None
            }
            None => None,
        };
        let source = node.arguments.first().and_then(Argument::as_expression);
        let inferred = source.map(|expr| {
            let target = contextual_element.map(|elem| self.types.add(Ty::Array(elem, true)));
            if map
                && target.is_none()
                && let Expression::ArrayExpression(array) = expr
            {
                let mut keys = Vec::new();
                let mut values = Vec::new();
                for item in &array.elements {
                    if let Some(Expression::ArrayExpression(pair)) = item.as_expression()
                        && let [key, value] = pair.elements.as_slice()
                        && let (Some(key), Some(value)) =
                            (key.as_expression(), value.as_expression())
                    {
                        let key = self.infer(key);
                        let value = self.infer(value);
                        keys.push(self.types.widen(key));
                        values.push(self.types.widen(value));
                    } else {
                        self.error(item.span(), 2769, "Map entries must be key-value pairs.");
                    }
                }
                let key = self.types.union(keys);
                let value = self.types.union(values);
                return builtins::pair(&mut self.types, key, value);
            }
            let actual = self.expression(expr, target);
            if matches!(actual, NULL | UNDEFINED) {
                return NEVER;
            }
            let elem = self.iterable(actual, expr.span());
            if let Some(expected) = contextual_element {
                self.expect(elem, expected, expr.span(), false);
            }
            elem
        });
        if node.arguments.len() > 1 {
            self.error(
                node.span,
                2554,
                "Unexpected number of constructor arguments.",
            );
        }
        if map {
            let pair = contextual_element.or(inferred);
            if let Some(pair) = pair
                && let Ty::Tuple(elems, _) = self.types.get(pair)
                && let [key, value] = elems.as_slice()
            {
                return self.types.add(Ty::Map(key.ty, value.ty, false));
            }
            self.types.add(Ty::Map(UNKNOWN, UNKNOWN, false))
        } else {
            let elem = contextual_element.or(inferred).unwrap_or(UNKNOWN);
            self.types.add(Ty::Set(elem, false))
        }
    }
}

// Only replay side-effect-free guards. In particular a reassigned parameter
// or an arbitrary boolean-returning call is not an inferred type predicate.
fn predicate_expression(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::Identifier(_)
        | Expression::NullLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_) => true,
        Expression::StaticMemberExpression(node) => predicate_expression(&node.object),
        Expression::UnaryExpression(node) => {
            matches!(
                node.operator,
                UnaryOperator::Typeof | UnaryOperator::LogicalNot
            ) && predicate_expression(&node.argument)
        }
        Expression::BinaryExpression(node) => {
            matches!(
                node.operator,
                BinaryOperator::StrictEquality
                    | BinaryOperator::StrictInequality
                    | BinaryOperator::In
                    | BinaryOperator::Equality
                    | BinaryOperator::Inequality
            ) && predicate_expression(&node.left)
                && predicate_expression(&node.right)
        }
        Expression::LogicalExpression(node) => {
            predicate_expression(&node.left) && predicate_expression(&node.right)
        }
        Expression::CallExpression(node) => {
            node.callee.as_member_expression().is_some_and(|member| {
                matches!(member.object(), Expression::Identifier(root) if root.name == "Array")
                    && member
                        .static_property_name()
                        .is_some_and(|name| name.as_str() == Some("isArray"))
            }) && matches!(node.arguments.as_slice(), [arg] if arg.as_expression().is_some_and(predicate_expression))
        }
        _ => false,
    }
}

fn is_array_method(types: &Types, receiver: TyId, name: &str) -> bool {
    matches!(
        name,
        "map"
            | "flatMap"
            | "filter"
            | "forEach"
            | "some"
            | "every"
            | "find"
            | "findLast"
            | "findIndex"
            | "findLastIndex"
            | "reduce"
            | "reduceRight"
    ) && types.members(receiver).into_iter().all(|member| {
        matches!(
            types.get(types.base(member)),
            Ty::Array(..) | Ty::Tuple(..) | Ty::RegExpMatchArray
        )
    })
}
