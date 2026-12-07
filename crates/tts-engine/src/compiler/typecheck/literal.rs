use std::collections::HashMap;

use oxc_ast::ast::*;
use oxc_span::{GetSpan, Span};

use super::env::Checker;
use super::ty::*;

impl<'a> Checker<'a> {
    pub(super) fn object_literal(
        &mut self,
        node: &ObjectExpression<'a>,
        expected: Option<TyId>,
    ) -> TyId {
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

    pub(super) fn array_literal(
        &mut self,
        node: &ArrayExpression<'a>,
        expected: Option<TyId>,
    ) -> TyId {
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
}
