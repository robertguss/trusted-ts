use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    BindingPattern, Expression, Function, PropertyKey, TSLiteral, TSSignature, TSTupleElement,
    TSType, TSTypeLiteral, TSTypeName,
};
use oxc_span::GetSpan;
use oxc_syntax::operator::UnaryOperator;

use super::allow::{self, Allowed, refuse};
use tts_kernel::message::{Field, Literal, Member, MessageType, Object, TagKey, Type};
use tts_kernel::names::Names;

#[derive(Clone, Copy)]
pub enum AliasEntry<'a> {
    Defined { module: usize, ty: &'a TSType<'a> },
    Duplicate,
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

struct Builder<'a, 's, 'n> {
    sources: &'s [&'a str],
    aliases: &'s [HashMap<&'a str, AliasEntry<'a>>],
    names: &'n mut Names,
    types: Vec<Type>,
    ready: HashMap<(usize, usize), u32>,
}

pub fn build<'a>(
    sources: &[&'a str],
    entry_mod: usize,
    handle: &'a Function<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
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
        sources,
        aliases,
        names,
        types: Vec::new(),
        ready: HashMap::new(),
    };
    let root = builder.prepare(entry_mod, &annotation.type_annotation, 0)?;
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
    if allow::label_brand(literal)?.is_some() {
        return refuse(literal.span, "a __label brand must intersect a base type");
    }
    let mut props = Vec::with_capacity(literal.members.len());
    for member in &literal.members {
        let TSSignature::TSPropertySignature(property) = member else {
            return refuse(
                member.span(),
                "only plain properties are allowed in an object type",
            );
        };
        if property.computed || property.readonly {
            return refuse(
                property.span,
                "only plain properties are allowed in an object type",
            );
        }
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

impl<'a> Builder<'a, '_, '_> {
    fn reserve(&mut self) -> u32 {
        let id = self.types.len() as u32;
        self.types.push(Type::Undefined);
        id
    }

    fn unwrap_key(&self, mut mod_id: usize, mut ty: &'a TSType<'a>) -> (usize, &'a TSType<'a>) {
        let mut seen = HashSet::new();
        loop {
            match ty {
                TSType::TSParenthesizedType(inner) => ty = &inner.type_annotation,
                TSType::TSIntersectionType(inter) if !inter.types.is_empty() => {
                    ty = &inter.types[0];
                }
                TSType::TSTypeReference(reference) if reference.type_arguments.is_none() => {
                    if let TSTypeName::IdentifierReference(id) = &reference.type_name {
                        let name = id.name.as_str();
                        if seen.insert((mod_id, name))
                            && let Some(AliasEntry::Defined {
                                module: next_mod,
                                ty: target,
                            }) = self.aliases[mod_id].get(name)
                        {
                            mod_id = *next_mod;
                            ty = target;
                            continue;
                        }
                    }
                    return (mod_id, ty);
                }
                _ => return (mod_id, ty),
            }
        }
    }

    fn flatten(
        &self,
        mod_id: usize,
        ty: &'a TSType<'a>,
        seen: &mut HashSet<(usize, &'a str)>,
        path: &mut Vec<(usize, &'a str)>,
        out: &mut Vec<(usize, &'a TSType<'a>)>,
        depth: usize,
    ) -> Allowed<()> {
        if depth > allow::MAX_NESTING {
            return allow::too_deep(ty.span().start as usize);
        }
        match ty {
            TSType::TSParenthesizedType(inner) => {
                self.flatten(mod_id, &inner.type_annotation, seen, path, out, depth + 1)
            }
            TSType::TSUnionType(union) => {
                for member in &union.types {
                    self.flatten(mod_id, member, seen, path, out, depth + 1)?;
                }
                Ok(())
            }
            TSType::TSIntersectionType(inter) => {
                if inter.types.len() < 2 {
                    return refuse(inter.span, "only __label brand intersections are allowed");
                }
                for rhs in &inter.types[1..] {
                    verify_brand_rhs(mod_id, rhs, self.aliases, path, depth + 1)?;
                }
                self.flatten(mod_id, &inter.types[0], seen, path, out, depth + 1)
            }
            TSType::TSTypeReference(reference) => {
                if reference.type_arguments.is_some() {
                    return refuse(
                        reference.span,
                        "Map and generic types are not allowed in a message type",
                    );
                }
                let TSTypeName::IdentifierReference(id) = &reference.type_name else {
                    return refuse(reference.span, "this type reference is not allowed");
                };
                let name = id.name.as_str();
                let Some(entry) = self.aliases[mod_id].get(name) else {
                    return refuse(id.span, format!("the type {name} is not a declared alias"));
                };
                let AliasEntry::Defined {
                    module: target_mod,
                    ty: target,
                } = *entry
                else {
                    return refuse(id.span, format!("the type {name} is declared twice"));
                };
                let key = (target_mod, name);
                if path.contains(&key) {
                    return refuse(reference.span, format!("the type {name} stands for itself"));
                }
                if !seen.insert(key) {
                    return Ok(());
                }
                path.push(key);
                let result = self.flatten(target_mod, target, seen, path, out, depth + 1);
                path.pop();
                result
            }
            other => {
                out.push((mod_id, other));
                Ok(())
            }
        }
    }

    fn literals_of(
        &self,
        mod_id: usize,
        ty: &'a TSType<'a>,
        depth: usize,
    ) -> Allowed<Option<Vec<Literal>>> {
        let mut flat = Vec::new();
        self.flatten(
            mod_id,
            ty,
            &mut HashSet::new(),
            &mut Vec::new(),
            &mut flat,
            depth + 1,
        )?;
        let mut values = Vec::new();
        for (_, member) in flat {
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

    fn member_info(
        &self,
        mod_id: usize,
        ty: &'a TSType<'a>,
        depth: usize,
    ) -> Allowed<MemberInfo<'a>> {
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
                        self.literals_of(mod_id, field_ty, depth + 1)?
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

    fn build_single(&mut self, mod_id: usize, ty: &'a TSType<'a>, depth: usize) -> Allowed<Type> {
        Ok(match ty {
            TSType::TSNumberKeyword(_) => Type::Number,
            TSType::TSStringKeyword(_) => Type::String,
            TSType::TSBooleanKeyword(_) => Type::Boolean,
            TSType::TSNullKeyword(_) => Type::Null,
            TSType::TSUndefinedKeyword(_) => Type::Undefined,
            TSType::TSLiteralType(literal) => Type::Literal(literal_of(&literal.literal)?),
            TSType::TSArrayType(array) => {
                Type::Array(self.prepare(mod_id, &array.element_type, depth + 1)?)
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
                        plain => {
                            elements.push(self.prepare(mod_id, plain.to_ts_type(), depth + 1)?)
                        }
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
                    let ty = self.prepare(mod_id, field_ty, depth + 1)?;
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

    fn prepare(&mut self, mod_id: usize, ty: &'a TSType<'a>, depth: usize) -> Allowed<u32> {
        if depth > allow::MAX_NESTING {
            return allow::too_deep(ty.span().start as usize);
        }
        let (unwrapped_mod, unwrapped_ty) = self.unwrap_key(mod_id, ty);
        let key = (unwrapped_mod, unwrapped_ty as *const TSType<'a> as usize);
        if let Some(&id) = self.ready.get(&key) {
            return Ok(id);
        }
        let mut list = Vec::new();
        self.flatten(
            mod_id,
            ty,
            &mut HashSet::new(),
            &mut Vec::new(),
            &mut list,
            depth,
        )?;
        if let [(only_mod, only)] = list.as_slice() {
            let only_key = (*only_mod, *only as *const TSType<'a> as usize);
            if let Some(&id) = self.ready.get(&only_key) {
                self.ready.insert(key, id);
                return Ok(id);
            }
            let id = self.reserve();
            self.ready.insert(key, id);
            self.ready.insert(only_key, id);
            let built = self.build_single(*only_mod, only, depth + 1)?;
            self.types[id as usize] = built;
            return Ok(id);
        }
        let mut infos = Vec::with_capacity(list.len());
        for &(m_id, member) in &list {
            infos.push(self.member_info(m_id, member, depth + 1)?);
        }
        for i in 0..infos.len() {
            for j in (i + 1)..infos.len() {
                if !apart(&infos[i], &infos[j]) {
                    let (mi, ti) = list[i];
                    let (mj, tj) = list[j];
                    return refuse(
                        ty.span(),
                        format!(
                            "union members {} and {} cannot be told apart",
                            describe(self.sources[mi], ti),
                            describe(self.sources[mj], tj)
                        ),
                    );
                }
            }
        }
        let id = self.reserve();
        self.ready.insert(key, id);
        let mut members = Vec::with_capacity(list.len());
        for (i, &(m_id, member)) in list.iter().enumerate() {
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
            let member_ty = self.prepare(m_id, member, depth + 1)?;
            members.push(Member {
                ty: member_ty,
                tags: tags.into_boxed_slice(),
            });
        }
        self.types[id as usize] = Type::Union(members.into_boxed_slice());
        Ok(id)
    }
}

pub fn verify_brand_rhs<'a>(
    mut mod_id: usize,
    mut ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    path: &mut Vec<(usize, &'a str)>,
    depth: usize,
) -> Allowed<&'a str> {
    if depth > allow::MAX_NESTING {
        return allow::too_deep(ty.span().start as usize);
    }
    let mut local_path = Vec::new();
    loop {
        match ty {
            TSType::TSParenthesizedType(paren) => ty = &paren.type_annotation,
            TSType::TSTypeLiteral(literal) => {
                return allow::label_brand(literal)?.ok_or_else(|| {
                    allow::refuse::<()>(
                        literal.span,
                        "only __label brand intersections are allowed",
                    )
                    .unwrap_err()
                });
            }
            TSType::TSTypeReference(reference) if reference.type_arguments.is_none() => {
                let TSTypeName::IdentifierReference(id) = &reference.type_name else {
                    return refuse(
                        reference.span,
                        "only __label brand intersections are allowed",
                    );
                };
                let name = id.name.as_str();
                let Some(entry) = aliases[mod_id].get(name) else {
                    return refuse(id.span, format!("the type {name} is not a declared alias"));
                };
                let AliasEntry::Defined {
                    module: next_mod,
                    ty: target,
                } = *entry
                else {
                    return refuse(id.span, format!("the type {name} is declared twice"));
                };
                let key = (next_mod, name);
                if path.contains(&key) || local_path.contains(&key) {
                    return refuse(reference.span, format!("the type {name} stands for itself"));
                }
                local_path.push(key);
                mod_id = next_mod;
                ty = target;
            }
            other => return refuse(other.span(), "only __label brand intersections are allowed"),
        }
    }
}

pub fn is_boolean_annotation<'a>(
    mut mod_id: usize,
    mut ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> bool {
    let mut seen = HashSet::new();
    loop {
        match ty {
            TSType::TSParenthesizedType(paren) => ty = &paren.type_annotation,
            TSType::TSBooleanKeyword(_) => return true,
            TSType::TSTypeReference(reference) if reference.type_arguments.is_none() => {
                let TSTypeName::IdentifierReference(id) = &reference.type_name else {
                    return false;
                };
                let name = id.name.as_str();
                if !seen.insert((mod_id, name)) {
                    return false;
                }
                let Some(AliasEntry::Defined {
                    module: next_mod,
                    ty: target,
                }) = aliases[mod_id].get(name)
                else {
                    return false;
                };
                mod_id = *next_mod;
                ty = target;
            }
            _ => return false,
        }
    }
}

pub fn check_type_brands<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    allow_bare_brand: bool,
    depth: usize,
) -> Allowed<()> {
    if depth > allow::MAX_NESTING {
        return allow::too_deep(ty.span().start as usize);
    }
    match ty {
        TSType::TSParenthesizedType(paren) => check_type_brands(
            mod_id,
            &paren.type_annotation,
            aliases,
            allow_bare_brand,
            depth + 1,
        ),
        TSType::TSLiteralType(_)
        | TSType::TSNumberKeyword(_)
        | TSType::TSStringKeyword(_)
        | TSType::TSBooleanKeyword(_)
        | TSType::TSNullKeyword(_)
        | TSType::TSUndefinedKeyword(_) => Ok(()),
        TSType::TSTypeReference(reference) => {
            if let Some(args) = &reference.type_arguments {
                for param in &args.params {
                    check_type_brands(mod_id, param, aliases, false, depth + 1)?;
                }
            } else if let TSTypeName::IdentifierReference(id) = &reference.type_name
                && !allow_bare_brand
            {
                let mut cur_mod = mod_id;
                let mut cur_name = id.name.as_str();
                let mut seen = HashSet::new();
                while seen.insert((cur_mod, cur_name))
                    && let Some(AliasEntry::Defined {
                        module: next_mod,
                        ty: target,
                    }) = aliases[cur_mod].get(cur_name)
                {
                    let mut inner = *target;
                    while let TSType::TSParenthesizedType(p) = inner {
                        inner = &p.type_annotation;
                    }
                    if let TSType::TSTypeLiteral(lit) = inner
                        && allow::label_brand(lit)?.is_some()
                    {
                        return refuse(
                            reference.span,
                            "a __label brand must intersect a base type",
                        );
                    }
                    if let TSType::TSTypeReference(next_ref) = inner
                        && next_ref.type_arguments.is_none()
                        && let TSTypeName::IdentifierReference(next_id) = &next_ref.type_name
                    {
                        cur_mod = *next_mod;
                        cur_name = next_id.name.as_str();
                        continue;
                    }
                    break;
                }
            }
            Ok(())
        }
        TSType::TSUnionType(union) => union
            .types
            .iter()
            .try_for_each(|m| check_type_brands(mod_id, m, aliases, false, depth + 1)),
        TSType::TSIntersectionType(inter) => {
            check_type_brands(mod_id, &inter.types[0], aliases, false, depth + 1)?;
            for rhs in &inter.types[1..] {
                verify_brand_rhs(mod_id, rhs, aliases, &mut Vec::new(), depth + 1)?;
            }
            Ok(())
        }
        TSType::TSArrayType(arr) => {
            check_type_brands(mod_id, &arr.element_type, aliases, false, depth + 1)
        }
        TSType::TSTupleType(tuple) => tuple.element_types.iter().try_for_each(|el| {
            check_type_brands(mod_id, el.to_ts_type(), aliases, false, depth + 1)
        }),
        TSType::TSTypeLiteral(lit) => {
            if allow::label_brand(lit)?.is_some() {
                if allow_bare_brand {
                    return Ok(());
                }
                return refuse(lit.span, "a __label brand must intersect a base type");
            }
            for member in &lit.members {
                if let TSSignature::TSPropertySignature(prop) = member
                    && let Some(ann) = &prop.type_annotation
                {
                    check_type_brands(mod_id, &ann.type_annotation, aliases, false, depth + 1)?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
