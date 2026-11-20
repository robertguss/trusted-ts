use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    BindingPattern, Expression, Function, PropertyKey, TSLiteral, TSSignature, TSTupleElement,
    TSType, TSTypeLiteral, TSTypeName,
};
use oxc_span::GetSpan;
use oxc_syntax::operator::UnaryOperator;

use super::allow::{self, Allowed, refuse};
use crate::engine::names::Names;

#[derive(Clone, Debug, PartialEq)]
pub enum Literal {
    Number(f64),
    Text(Box<[u16]>),
    Bool(bool),
    Null,
}

#[derive(Clone, Debug)]
pub struct Field {
    pub key: u32,
    pub optional: bool,
    pub ty: u32,
}

#[derive(Clone, Debug)]
pub struct Object {
    pub fields: Box<[Field]>,
    pub by_key: Box<[(u32, u32)]>,
    pub required: usize,
}

impl Object {
    pub fn find(&self, key: u64) -> Option<usize> {
        let key = u32::try_from(key).ok()?;
        let at = self.by_key.binary_search_by_key(&key, |&(k, _)| k).ok()?;
        Some(self.by_key[at].1 as usize)
    }
}

#[derive(Clone, Debug)]
pub struct TagKey {
    pub field: u32,
    pub values: Box<[Literal]>,
}

#[derive(Clone, Debug)]
pub struct Member {
    pub ty: u32,
    pub tags: Box<[TagKey]>,
}

impl Member {
    pub fn tag(&self, field: usize) -> Option<&[Literal]> {
        let field = field as u32;
        let at = self
            .tags
            .binary_search_by_key(&field, |tag| tag.field)
            .ok()?;
        Some(&self.tags[at].values)
    }
}

#[derive(Clone, Debug)]
pub enum Type {
    Number,
    String,
    Boolean,
    Null,
    Undefined,
    Literal(Literal),
    Array(u32),
    Tuple(Box<[u32]>),
    Object(Object),
    Union(Box<[Member]>),
}

pub struct MessageType {
    pub root: u32,
    pub types: Vec<Type>,
}

impl Default for MessageType {
    fn default() -> MessageType {
        MessageType {
            root: 0,
            types: vec![Type::Undefined],
        }
    }
}

struct Prop<'a> {
    name: &'a str,
    optional: bool,
    literals: Option<Vec<Literal>>,
}

enum MemberInfo<'a> {
    Simple,
    Array,
    Tuple(usize),
    Object(Vec<Prop<'a>>),
}

struct Builder<'a, 'n> {
    source: &'a str,
    aliases: &'a HashMap<&'a str, Option<&'a TSType<'a>>>,
    names: &'n mut Names,
    types: Vec<Type>,
    ready: HashMap<usize, u32>,
}

pub fn build<'a>(
    source: &'a str,
    handle: &'a Function<'a>,
    aliases: &'a HashMap<&'a str, Option<&'a TSType<'a>>>,
    names: &mut Names,
) -> Allowed<MessageType> {
    let Some(parameter) = handle.params.items.get(1) else {
        return refuse(
            handle.params.span,
            "handle has no parameter for the message",
        );
    };
    let Some(annotation) = &parameter.type_annotation else {
        let name = match &parameter.pattern {
            BindingPattern::BindingIdentifier(id) => id.name.as_str(),
            _ => "msg",
        };
        return refuse(
            parameter.span,
            format!("the message parameter {name} of handle has no type"),
        );
    };
    let mut builder = Builder {
        source,
        aliases,
        names,
        types: Vec::new(),
        ready: HashMap::new(),
    };
    let root = builder.prepare(&annotation.type_annotation, 0)?;
    Ok(MessageType {
        root,
        types: builder.types,
    })
}

fn describe(source: &str, ty: &TSType) -> String {
    let span = ty.span();
    let raw = &source[span.start as usize..span.end as usize];
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn literal_of(literal: &TSLiteral) -> Allowed<Literal> {
    match literal {
        TSLiteral::BooleanLiteral(value) => Ok(Literal::Bool(value.value)),
        TSLiteral::StringLiteral(value) => Ok(Literal::Text(value.value.encode_utf16().collect())),
        TSLiteral::NumericLiteral(value) => Ok(Literal::Number(allow::number(value)?)),
        TSLiteral::UnaryExpression(unary) => match &unary.argument {
            Expression::NumericLiteral(value) if unary.operator == UnaryOperator::UnaryNegation => {
                Ok(Literal::Number(-allow::number(value)?))
            }
            _ => refuse(unary.span, "this literal type is not allowed"),
        },
        other => refuse(other.span(), "this literal type is not allowed"),
    }
}

fn object_props<'a>(
    literal: &'a TSTypeLiteral<'a>,
) -> Allowed<Vec<(&'a str, bool, &'a TSType<'a>)>> {
    let mut props = Vec::with_capacity(literal.members.len());
    for member in &literal.members {
        let TSSignature::TSPropertySignature(property) = member else {
            return refuse(
                member.span(),
                "only plain properties are allowed in an object type",
            );
        };
        let PropertyKey::StaticIdentifier(id) = &property.key else {
            return refuse(
                property.span,
                "only plain properties are allowed in an object type",
            );
        };
        let name = id.name.as_str();
        if props.iter().any(|&(seen, _, _)| seen == name) {
            return refuse(property.span, format!("the key {name} is declared twice"));
        }
        let Some(annotation) = &property.type_annotation else {
            return refuse(property.span, format!("the key {name} has no type"));
        };
        props.push((name, property.optional, &annotation.type_annotation));
    }
    Ok(props)
}

fn apart(left: &MemberInfo, right: &MemberInfo) -> bool {
    match (left, right) {
        (MemberInfo::Simple, _) | (_, MemberInfo::Simple) => true,
        (MemberInfo::Object(_), MemberInfo::Array | MemberInfo::Tuple(_))
        | (MemberInfo::Array | MemberInfo::Tuple(_), MemberInfo::Object(_)) => true,
        (MemberInfo::Tuple(a), MemberInfo::Tuple(b)) => a != b,
        (MemberInfo::Array, MemberInfo::Array | MemberInfo::Tuple(_))
        | (MemberInfo::Tuple(_), MemberInfo::Array) => false,
        (MemberInfo::Object(a), MemberInfo::Object(b)) => {
            let unique_required = |from: &[Prop], other: &[Prop]| {
                from.iter()
                    .any(|p| !p.optional && !other.iter().any(|q| q.name == p.name))
            };
            if unique_required(a, b) || unique_required(b, a) {
                return true;
            }
            a.iter().any(|p| {
                !p.optional
                    && p.literals.as_ref().is_some_and(|la| {
                        b.iter().any(|q| {
                            q.name == p.name
                                && !q.optional
                                && q.literals
                                    .as_ref()
                                    .is_some_and(|lb| !la.iter().any(|v| lb.contains(v)))
                        })
                    })
            })
        }
    }
}

impl<'a> Builder<'a, '_> {
    fn reserve(&mut self) -> u32 {
        let id = self.types.len() as u32;
        self.types.push(Type::Undefined);
        id
    }

    fn unwrap_key(&self, mut ty: &'a TSType<'a>) -> &'a TSType<'a> {
        let mut seen = HashSet::new();
        loop {
            match ty {
                TSType::TSParenthesizedType(inner) => ty = &inner.type_annotation,
                TSType::TSTypeReference(reference) => {
                    if let TSTypeName::IdentifierReference(id) = &reference.type_name {
                        let name = id.name.as_str();
                        if seen.insert(name)
                            && let Some(Some(target)) = self.aliases.get(name)
                        {
                            ty = target;
                            continue;
                        }
                    }
                    return ty;
                }
                _ => return ty,
            }
        }
    }

    fn flatten(
        &self,
        ty: &'a TSType<'a>,
        seen: &mut HashSet<&'a str>,
        path: &mut Vec<&'a str>,
        out: &mut Vec<&'a TSType<'a>>,
        depth: usize,
    ) -> Allowed<()> {
        if depth > allow::MAX_NESTING {
            return allow::too_deep(ty.span().start as usize);
        }
        match ty {
            TSType::TSParenthesizedType(inner) => {
                self.flatten(&inner.type_annotation, seen, path, out, depth + 1)
            }
            TSType::TSUnionType(union) => {
                for member in &union.types {
                    self.flatten(member, seen, path, out, depth + 1)?;
                }
                Ok(())
            }
            TSType::TSTypeReference(reference) => {
                let TSTypeName::IdentifierReference(id) = &reference.type_name else {
                    return refuse(reference.span, "this type reference is not allowed");
                };
                let name = id.name.as_str();
                if path.contains(&name) {
                    return refuse(reference.span, format!("the type {name} stands for itself"));
                }
                if !seen.insert(name) {
                    return Ok(());
                }
                let Some(entry) = self.aliases.get(name) else {
                    return refuse(id.span, format!("the type {name} is not a declared alias"));
                };
                let Some(target) = entry else {
                    return refuse(id.span, format!("the type {name} is declared twice"));
                };
                path.push(name);
                let result = self.flatten(target, seen, path, out, depth + 1);
                path.pop();
                result
            }
            other => {
                out.push(other);
                Ok(())
            }
        }
    }

    fn literals_of(&self, ty: &'a TSType<'a>, depth: usize) -> Allowed<Option<Vec<Literal>>> {
        let mut flat = Vec::new();
        self.flatten(
            ty,
            &mut HashSet::new(),
            &mut Vec::new(),
            &mut flat,
            depth + 1,
        )?;
        let mut values = Vec::new();
        for member in flat {
            match member {
                TSType::TSLiteralType(literal) => values.push(literal_of(&literal.literal)?),
                TSType::TSNullKeyword(_) => values.push(Literal::Null),
                TSType::TSBooleanKeyword(_) => {
                    values.push(Literal::Bool(true));
                    values.push(Literal::Bool(false));
                }
                _ => return Ok(None),
            }
        }
        Ok(Some(values))
    }

    fn member_info(&self, ty: &'a TSType<'a>, depth: usize) -> Allowed<MemberInfo<'a>> {
        match ty {
            TSType::TSNumberKeyword(_)
            | TSType::TSStringKeyword(_)
            | TSType::TSBooleanKeyword(_)
            | TSType::TSNullKeyword(_)
            | TSType::TSUndefinedKeyword(_)
            | TSType::TSLiteralType(_) => Ok(MemberInfo::Simple),
            TSType::TSArrayType(_) => Ok(MemberInfo::Array),
            TSType::TSTupleType(tuple) => Ok(MemberInfo::Tuple(tuple.element_types.len())),
            TSType::TSTypeLiteral(literal) => {
                let raw = object_props(literal)?;
                let mut props = Vec::with_capacity(raw.len());
                for (name, optional, field_ty) in raw {
                    let literals = if optional {
                        None
                    } else {
                        self.literals_of(field_ty, depth + 1)?
                    };
                    props.push(Prop {
                        name,
                        optional,
                        literals,
                    });
                }
                Ok(MemberInfo::Object(props))
            }
            other => refuse(other.span(), "this type is not allowed in a message type"),
        }
    }

    fn build_single(&mut self, ty: &'a TSType<'a>, depth: usize) -> Allowed<Type> {
        Ok(match ty {
            TSType::TSNumberKeyword(_) => Type::Number,
            TSType::TSStringKeyword(_) => Type::String,
            TSType::TSBooleanKeyword(_) => Type::Boolean,
            TSType::TSNullKeyword(_) => Type::Null,
            TSType::TSUndefinedKeyword(_) => Type::Undefined,
            TSType::TSLiteralType(literal) => Type::Literal(literal_of(&literal.literal)?),
            TSType::TSArrayType(array) => {
                Type::Array(self.prepare(&array.element_type, depth + 1)?)
            }
            TSType::TSTupleType(tuple) => {
                let mut elements = Vec::with_capacity(tuple.element_types.len());
                for element in &tuple.element_types {
                    match element {
                        TSTupleElement::TSOptionalType(_)
                        | TSTupleElement::TSRestType(_)
                        | TSTupleElement::TSNamedTupleMember(_) => {
                            return refuse(
                                element.span(),
                                "only plain elements are allowed in a tuple type",
                            );
                        }
                        plain => elements.push(self.prepare(plain.to_ts_type(), depth + 1)?),
                    }
                }
                Type::Tuple(elements.into_boxed_slice())
            }
            TSType::TSTypeLiteral(literal) => {
                let raw = object_props(literal)?;
                let mut fields = Vec::with_capacity(raw.len());
                let mut by_key = Vec::with_capacity(raw.len());
                let mut required = 0;
                for (index, (name, optional, field_ty)) in raw.into_iter().enumerate() {
                    let key = self.names.intern_str(name);
                    let ty = self.prepare(field_ty, depth + 1)?;
                    if !optional {
                        required += 1;
                    }
                    fields.push(Field { key, optional, ty });
                    by_key.push((key, index as u32));
                }
                by_key.sort_unstable_by_key(|&(key, _)| key);
                Type::Object(Object {
                    fields: fields.into_boxed_slice(),
                    by_key: by_key.into_boxed_slice(),
                    required,
                })
            }
            other => return refuse(other.span(), "this type is not allowed in a message type"),
        })
    }

    fn prepare(&mut self, ty: &'a TSType<'a>, depth: usize) -> Allowed<u32> {
        if depth > allow::MAX_NESTING {
            return allow::too_deep(ty.span().start as usize);
        }
        let key = self.unwrap_key(ty) as *const TSType<'a> as usize;
        if let Some(&id) = self.ready.get(&key) {
            return Ok(id);
        }
        let mut list = Vec::new();
        self.flatten(ty, &mut HashSet::new(), &mut Vec::new(), &mut list, depth)?;
        if let [only] = list.as_slice() {
            let only_key = *only as *const TSType<'a> as usize;
            if let Some(&id) = self.ready.get(&only_key) {
                self.ready.insert(key, id);
                return Ok(id);
            }
            let id = self.reserve();
            self.ready.insert(key, id);
            self.ready.insert(only_key, id);
            let built = self.build_single(only, depth + 1)?;
            self.types[id as usize] = built;
            return Ok(id);
        }
        let mut infos = Vec::with_capacity(list.len());
        for &member in &list {
            infos.push(self.member_info(member, depth + 1)?);
        }
        for i in 0..infos.len() {
            for j in (i + 1)..infos.len() {
                if !apart(&infos[i], &infos[j]) {
                    return refuse(
                        ty.span(),
                        format!(
                            "union members {} and {} cannot be told apart",
                            describe(self.source, list[i]),
                            describe(self.source, list[j])
                        ),
                    );
                }
            }
        }
        let id = self.reserve();
        self.ready.insert(key, id);
        let mut members = Vec::with_capacity(list.len());
        for (i, &member) in list.iter().enumerate() {
            let mut tags = Vec::new();
            if let MemberInfo::Object(props) = &infos[i] {
                for (field, prop) in props.iter().enumerate() {
                    let Some(values) = &prop.literals else {
                        continue;
                    };
                    let shared = infos.iter().enumerate().any(|(j, other)| {
                        j != i
                            && matches!(other, MemberInfo::Object(other_props) if other_props
                                .iter()
                                .any(|q| q.name == prop.name && q.literals.is_some()))
                    });
                    if shared {
                        tags.push(TagKey {
                            field: field as u32,
                            values: values.clone().into_boxed_slice(),
                        });
                    }
                }
            }
            let member_ty = self.prepare(member, depth + 1)?;
            members.push(Member {
                ty: member_ty,
                tags: tags.into_boxed_slice(),
            });
        }
        self.types[id as usize] = Type::Union(members.into_boxed_slice());
        Ok(id)
    }
}
