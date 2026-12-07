use oxc_span::Span;
use oxc_syntax::operator::BinaryOperator;

use super::builtins;
use super::env::Checker;
use super::ty::*;

impl Checker<'_> {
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

    pub(super) fn binary(
        &mut self,
        op: BinaryOperator,
        left: TyId,
        right: TyId,
        span: Span,
    ) -> TyId {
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
}

pub(super) fn is_array_method(types: &Types, receiver: TyId, name: &str) -> bool {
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
