use oxc_ast::ast::{Argument, Expression};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};

use super::env::{Checker, FlowEnv, PathField, PathKey};
use super::ty::*;

#[derive(Clone)]
enum Test {
    Equal(TyId),
    Typeof(String),
    Has(String),
    Array,
    Truthy,
    Nullish,
}

impl Checker<'_> {
    pub(super) fn merge(&mut self, mut a: FlowEnv, b: &FlowEnv) -> FlowEnv {
        a.retain(|key, ty| {
            if let Some(other) = b.get(key) {
                *ty = self.types.union([*ty, *other]);
                true
            } else {
                false
            }
        });
        a
    }
}

impl<'a> Checker<'a> {
    pub(super) fn record(&mut self, at: Span, ty: TyId) {
        self.observed.insert((at.start, at.end), ty);
    }

    fn observed_ty(&self, expr: &Expression<'a>) -> TyId {
        self.path(expr)
            .and_then(|key| self.flow.get(&key))
            .copied()
            .unwrap_or_else(|| {
                let span = expr.span();
                self.observed
                    .get(&(span.start, span.end))
                    .copied()
                    .unwrap_or(UNKNOWN)
            })
    }

    pub(super) fn refine(&mut self, expr: &Expression<'a>, yes: bool) {
        let expr = expr.without_parentheses();
        match expr {
            Expression::UnaryExpression(node) if node.operator == UnaryOperator::LogicalNot => {
                self.refine(&node.argument, !yes);
            }
            Expression::LogicalExpression(node) => {
                let left_yes = node.operator == LogicalOperator::And;
                if node.operator == LogicalOperator::Coalesce {
                    return;
                }
                if yes == left_yes {
                    self.refine(&node.left, left_yes);
                    self.refine(&node.right, yes);
                } else {
                    let initial = self.flow.clone();
                    self.refine(&node.left, !left_yes);
                    let short = std::mem::replace(&mut self.flow, initial);
                    self.refine(&node.left, left_yes);
                    self.refine(&node.right, yes);
                    let right = std::mem::take(&mut self.flow);
                    self.flow = self.merge(short, &right);
                }
            }
            Expression::BinaryExpression(node) => {
                let left = node.left.without_parentheses();
                let right = node.right.without_parentheses();
                match node.operator {
                    BinaryOperator::StrictEquality | BinaryOperator::StrictInequality => {
                        let equal = yes == (node.operator == BinaryOperator::StrictEquality);
                        self.refine_comparison(left, right, equal);
                        self.refine_comparison(right, left, equal);
                    }
                    BinaryOperator::In => {
                        if let Expression::StringLiteral(property) = left
                            && let Some(name) = property.value.as_str()
                        {
                            self.refine_path(right, &Test::Has(name.to_owned()), yes);
                        }
                    }
                    _ => {}
                }
            }
            Expression::CallExpression(call) => {
                if let Some(member) = call.callee.as_member_expression()
                    && let Expression::Identifier(root) = member.object().without_parentheses()
                    && self.lookup(root.name.as_str()).is_none()
                    && let Some(method) = member.static_property_name()
                {
                    match (
                        root.name.as_str(),
                        method.as_str(),
                        call.arguments.as_slice(),
                    ) {
                        ("Array", Some("isArray"), [value]) => {
                            if let Some(value) = value.as_expression() {
                                self.refine_path(value, &Test::Array, yes);
                            }
                        }
                        ("Object", Some("hasOwn"), [value, Argument::StringLiteral(key)]) => {
                            if let (Some(value), Some(key)) =
                                (value.as_expression(), key.value.as_str())
                            {
                                self.refine_path(value, &Test::Has(key.to_owned()), yes);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {
                self.refine_path(expr, &Test::Truthy, yes);
            }
        }
    }

    fn refine_comparison(&mut self, left: &Expression<'a>, right: &Expression<'a>, equal: bool) {
        let right_ty = self.observed_ty(right);
        if let Expression::UnaryExpression(node) = left
            && node.operator == UnaryOperator::Typeof
            && let Ty::StringLit(tag) = self.types.get(right_ty)
        {
            let test = Test::Typeof(tag.clone());
            self.refine_path(&node.argument, &test, equal);
        } else if matches!(
            self.types.get(right_ty),
            Ty::StringLit(_) | Ty::NumberLit(_) | Ty::BoolLit(_) | Ty::Null | Ty::Undefined
        ) {
            self.refine_path(left, &Test::Equal(right_ty), equal);
        }
    }

    pub(super) fn refine_equal(&mut self, expr: &Expression<'a>, value: TyId, equal: bool) -> TyId {
        self.refine_path(expr, &Test::Equal(value), equal)
    }

    pub(super) fn refine_nullish(&mut self, expr: &Expression<'a>, yes: bool) -> TyId {
        self.refine_path(expr, &Test::Nullish, yes)
    }

    pub(super) fn refine_truth(&mut self, expr: &Expression<'a>, yes: bool) -> TyId {
        self.refine_path(expr, &Test::Truthy, yes)
    }

    pub(super) fn left_assignment_value(&mut self, ty: TyId, operator: LogicalOperator) -> TyId {
        match operator {
            LogicalOperator::Coalesce => self.filter(ty, &Test::Nullish, false),
            LogicalOperator::And => self.filter(ty, &Test::Truthy, false),
            LogicalOperator::Or => self.filter(ty, &Test::Truthy, true),
        }
    }

    fn refine_path(&mut self, expr: &Expression<'a>, test: &Test, yes: bool) -> TyId {
        let ty = self.observed_ty(expr);
        let narrowed = self.filter(ty, test, yes);
        if matches!(expr.without_parentheses(), Expression::ChainExpression(_)) {
            // If short-circuiting satisfies this test, the guard says nothing about an
            // ordinary (non-optional) access to the same property.
            if self.filter(UNDEFINED, test, yes) != NEVER {
                return narrowed;
            }
            let mut receiver = expr;
            while let Some(member) = Self::flow_member(receiver) {
                receiver = member.object();
                if member.optional()
                    && let Some(key) = self.path(receiver)
                {
                    let ty = self.observed_ty(receiver);
                    let nonnull = self.types.without(ty, Types::nullish);
                    self.flow.insert(key, nonnull);
                }
            }
        }
        if let Some(path) = self.path(expr) {
            if yes && let Test::Has(name) = test {
                let present = self
                    .types
                    .members(narrowed)
                    .into_iter()
                    .filter_map(|id| {
                        if let Ty::Object(object) = self.types.get(self.types.base(id)) {
                            object
                                .fields
                                .get(name)
                                .copied()
                                .or(object.rest)
                                .map(|field| field.ty)
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>();
                if !present.is_empty() {
                    let ty = self.types.union(present);
                    let mut property = path.clone();
                    property.fields.push(PathField::Named(name.clone()));
                    self.flow.insert(property, ty);
                }
            }
            self.flow.insert(path, narrowed);
            let mut parent = expr.without_parentheses();
            let mut fields = Vec::new();
            while let Some(member) = Self::flow_member(parent) {
                let Some(name) = member.static_property_name() else {
                    break;
                };
                let Some(name) = name.as_str() else {
                    break;
                };
                fields.push(name.to_owned());
                parent = member.object().without_parentheses();
                let parent_ty = self.observed_ty(parent);
                let members = self.types.members(parent_ty);
                if members.len() < 2 {
                    continue;
                }
                let kept = members
                    .into_iter()
                    .filter(|&id| self.field_can_match(id, &fields, test, yes))
                    .collect::<Vec<_>>();
                let narrowed_parent = self.types.union(kept);
                if let Some(key) = self.path(parent) {
                    self.flow.insert(key, narrowed_parent);
                }
            }
        }
        narrowed
    }

    fn field_can_match(&mut self, id: TyId, fields: &[String], test: &Test, yes: bool) -> bool {
        let Some((name, parent)) = fields.split_last() else {
            return self.filter(id, test, yes) != NEVER;
        };
        if let Ty::Object(object) = self.types.get(self.types.base(id))
            && let Some(field) = object.fields.get(name).copied().or(object.rest)
        {
            let ty = self.types.optional(field);
            return self
                .types
                .members(ty)
                .into_iter()
                .any(|part| self.field_can_match(part, parent, test, yes));
        }
        // Arrays, strings and other built-ins also have properties (e.g. length);
        // not finding an object field is no evidence against these union members.
        if !matches!(
            self.types.get(self.types.base(id)),
            Ty::Object(_) | Ty::Null | Ty::Undefined | Ty::Void
        ) {
            return true;
        }
        self.field_can_match(UNDEFINED, parent, test, yes)
    }

    fn filter(&mut self, ty: TyId, test: &Test, yes: bool) -> TyId {
        let members = self
            .types
            .members(ty)
            .into_iter()
            .filter_map(|member| self.test_member(member, test, yes))
            .collect::<Vec<_>>();
        self.types.union(members)
    }

    fn test_member(&mut self, id: TyId, test: &Test, yes: bool) -> Option<TyId> {
        if matches!(id, ANY | INVALID) {
            return Some(id);
        }
        match test {
            Test::Equal(rhs) if yes => {
                if !self.types.overlap(id, *rhs) {
                    return None;
                }
                if self.types.is_assignable(*rhs, id) {
                    Some(*rhs)
                } else {
                    Some(id)
                }
            }
            Test::Equal(rhs) if id == UNKNOWN && (*rhs == NULL || *rhs == UNDEFINED) => {
                let other = if *rhs == NULL { UNDEFINED } else { NULL };
                Some(self.types.union([NON_NULL_UNKNOWN, other]))
            }
            Test::Equal(rhs) => (!self.types.is_assignable(id, *rhs)).then_some(id),
            Test::Array if matches!(id, UNKNOWN | NON_NULL_UNKNOWN) && yes => {
                Some(self.types.add(Ty::Array(UNKNOWN, false)))
            }
            Test::Array if matches!(id, UNKNOWN | NON_NULL_UNKNOWN) => Some(id),
            Test::Array => {
                let array = matches!(
                    self.types.get(self.types.base(id)),
                    Ty::Array(..) | Ty::Tuple(..) | Ty::RegExpMatchArray
                );
                let readonly = matches!(
                    self.types.get(self.types.base(id)),
                    Ty::Array(_, true) | Ty::Tuple(_, true)
                );
                (yes == array || !yes && readonly).then_some(id)
            }
            Test::Has(name) if id == UNKNOWN => {
                if !yes {
                    return Some(id);
                }
                let mut object = Object::default();
                object.fields.insert(name.clone(), Field::required(UNKNOWN));
                Some(self.types.add(Ty::Object(object)))
            }
            Test::Has(name) => {
                if let Ty::Object(object) = self.types.get(self.types.base(id)) {
                    if let Some(field) = object.fields.get(name) {
                        return (yes || field.optional).then_some(id);
                    }
                    if object.rest.is_some() {
                        return Some(id);
                    }
                    if yes && object.fields.is_empty() {
                        let mut object = object.clone();
                        object.fields.insert(name.clone(), Field::required(UNKNOWN));
                        return Some(self.types.add(Ty::Object(object)));
                    }
                }
                (!yes).then_some(id)
            }
            Test::Typeof(tag) if matches!(id, UNKNOWN | NON_NULL_UNKNOWN) && yes => {
                let ty = match tag.as_str() {
                    "string" => STRING,
                    "number" => NUMBER,
                    "boolean" => BOOLEAN,
                    "undefined" => {
                        if id == NON_NULL_UNKNOWN {
                            NEVER
                        } else {
                            UNDEFINED
                        }
                    }
                    "object" => {
                        let object = self.types.add(Ty::Object(Object::default()));
                        if id == NON_NULL_UNKNOWN {
                            object
                        } else {
                            self.types.union([object, NULL])
                        }
                    }
                    _ => UNKNOWN,
                };
                Some(ty)
            }
            Test::Typeof(_) if matches!(id, UNKNOWN | NON_NULL_UNKNOWN) => Some(id),
            Test::Typeof(tag) => (yes == (typeof_tag(&self.types, id) == tag)).then_some(id),
            Test::Nullish if id == UNKNOWN => Some(if yes {
                self.types.union([NULL, UNDEFINED])
            } else {
                UNKNOWN
            }),
            Test::Nullish => (yes == self.types.nullish(id)).then_some(id),
            Test::Truthy if id == BOOLEAN => Some(self.types.add(Ty::BoolLit(yes))),
            Test::Truthy => {
                let known = truth(&self.types, id);
                known.is_none_or(|value| yes == value).then_some(id)
            }
        }
    }

    pub(super) fn write_path(&mut self, path: Option<PathKey>, ty: TyId) {
        if let Some(changes) = &mut self.finally_writes {
            changes.push(path.clone());
        }
        if let Some(path) = path {
            if let Some(writes) = &mut self.writes {
                writes.push((path.clone(), ty));
            }
            self.flow.retain(|key, _| !key.invalidated_by(&path));
            self.set_value(path, ty);
        } else {
            // An untracked computed write may alias any tracked property.
            self.flow.retain(|key, _| key.fields.is_empty());
        }
        if let Some(before) = self.exceptions.take() {
            let now = self.flow_snapshot();
            self.exceptions = Some(self.merge(before, &now));
        }
    }
}

fn typeof_tag(types: &Types, id: TyId) -> &'static str {
    match types.primitive(id) {
        NUMBER => "number",
        STRING => "string",
        BOOLEAN => "boolean",
        UNDEFINED | VOID => "undefined",
        id if matches!(types.get(id), Ty::Func(_) | Ty::Overloads(_)) => "function",
        _ => "object",
    }
}

fn truth(types: &Types, id: TyId) -> Option<bool> {
    match types.get(types.base(id)) {
        Ty::Null | Ty::Undefined | Ty::Void => Some(false),
        Ty::NumberLit(value) => Some(*value != 0.0),
        Ty::StringLit(value) => Some(!value.is_empty()),
        Ty::BoolLit(value) => Some(*value),
        Ty::Object(_)
        | Ty::Array(..)
        | Ty::Tuple(..)
        | Ty::Map(..)
        | Ty::Set(..)
        | Ty::RegExp
        | Ty::RegExpMatchArray
        | Ty::Error
        | Ty::Promise(_)
        | Ty::IterableIterator(_)
        | Ty::Func(_)
        | Ty::Overloads(_)
        | Ty::Namespace(_) => Some(true),
        _ => None,
    }
}
