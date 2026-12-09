use super::super::diag::unwrap_parens;
use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    BindingPattern, Expression, Function, TSInterfaceDeclaration, TSLiteral, TSSignature, TSType,
    TSTypeLiteral, TSTypeName,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;

pub use super::super::diag::{AliasEntry, AliasTarget};
use super::super::diag::{
    Allowed, MAX_NESTING, ResolvedNode, SynthEnvelope, SynthField, label_brand, plain_tuple_elem,
    refuse, too_deep,
};
use super::allow;
use tts_kernel::message::{Field, Literal, Member, MessageType, Object, TagKey, Type};
use tts_kernel::names::Names;

struct Prop<'a> {
    name: &'a str,
    optional: bool,
    literals: Option<Vec<Literal>>,
}

enum MemberInfo<'a> {
    Simple,
    Array,
    Tuple(usize),
    Object(Vec<Prop<'a>>, bool),
    Map,
    Set,
}

struct Builder<'a, 's, 'n> {
    sources: &'s [&'a str],
    aliases: &'s [HashMap<&'a str, AliasEntry<'a>>],
    names: &'n mut Names,
    types: Vec<Type>,
    ready: HashMap<(usize, usize), u32>,
    allow_collections: bool,
}

pub fn build<'a>(
    sources: &[&'a str],
    entry_mod: usize,
    handle: &'a Function<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    names: &mut Names,
) -> Allowed<MessageType> {
    build_with_envelopes(sources, entry_mod, handle, aliases, &[], names)
}

pub(crate) fn build_from_type<'a>(
    sources: &[&'a str],
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    allow_collections: bool,
    names: &mut Names,
) -> Allowed<MessageType> {
    let mut b = Builder {
        sources,
        aliases,
        names,
        types: Vec::new(),
        ready: HashMap::new(),
        allow_collections,
    };
    let root = b.prepare(mod_id, ty, 0)?;
    Ok(MessageType {
        root,
        types: b.types,
    })
}

pub(crate) fn validate_crossing_type<'a>(
    sources: &[&'a str],
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    names: &mut Names,
) -> Allowed<()> {
    let mut b = Builder {
        sources,
        aliases,
        names,
        types: Vec::new(),
        ready: HashMap::new(),
        allow_collections: false,
    };
    b.prepare(mod_id, ty, 0).map(|_| ())
}

pub(crate) fn build_with_envelopes<'a>(
    sources: &[&'a str],
    entry_mod: usize,
    handle: &'a Function<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    envelopes: &[SynthEnvelope<'a>],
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
    let mut b = Builder {
        sources,
        aliases,
        names,
        types: Vec::new(),
        ready: HashMap::new(),
        allow_collections: false,
    };
    let root = if envelopes.is_empty() {
        b.prepare(entry_mod, &annotation.type_annotation, 0)?
    } else {
        b.prepare_augmented_root(entry_mod, &annotation.type_annotation, envelopes)?
    };
    Ok(MessageType {
        root,
        types: b.types,
    })
}

fn lookup_defined_alias<'a>(
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    mod_id: usize,
    id: &oxc_ast::ast::IdentifierReference<'a>,
) -> Allowed<(usize, AliasTarget<'a>)> {
    let name = id.name.as_str();
    match aliases[mod_id].get(name) {
        Some(AliasEntry::Defined { module, target, .. }) => Ok((*module, *target)),
        Some(AliasEntry::Duplicate) => {
            refuse(id.span, format!("the type {name} is declared twice"))
        }
        None => refuse(id.span, format!("the type {name} is not a declared alias")),
    }
}

fn check_pairwise_apart(
    infos: &[MemberInfo<'_>],
    err_info: impl Fn(usize, usize) -> (Span, String, String),
) -> Allowed<()> {
    for i in 0..infos.len() {
        for j in (i + 1)..infos.len() {
            if !apart(&infos[i], &infos[j]) {
                let (span, li, lj) = err_info(i, j);
                return refuse(
                    span,
                    format!("union members {li} and {lj} cannot be told apart"),
                );
            }
        }
    }
    Ok(())
}

fn describe(source: &str, span: Span) -> String {
    source
        .get(span.start as usize..span.end as usize)
        .unwrap_or("<type>")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn literal_of(literal: &TSLiteral) -> Allowed<Literal> {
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

pub(crate) fn object_props<'a>(
    literal: &'a TSTypeLiteral<'a>,
) -> Allowed<Vec<(&'a str, bool, &'a TSType<'a>)>> {
    if label_brand(literal)?.is_some() {
        return refuse(literal.span, "a __label brand must intersect a base type");
    }
    Ok(dedup_sigs(literal.members.iter().map(|m| (0, m)))?
        .into_iter()
        .map(|(_, n, o, t)| (n, o, t))
        .collect())
}

fn signature_prop<'a>(member: &'a TSSignature<'a>) -> Allowed<(&'a str, bool, &'a TSType<'a>)> {
    let TSSignature::TSPropertySignature(property) = member else {
        return refuse(
            member.span(),
            "only plain properties are allowed in an object type",
        );
    };
    let (false, Some((name, _))) = (property.computed, super::allow::static_key(&property.key))
    else {
        return refuse(
            member.span(),
            "only plain properties are allowed in an object type",
        );
    };
    super::allow::quoted_key(&property.key)?;
    if property.readonly && name == "__label" {
        return refuse(
            property.span,
            "a __label brand must hold one non-empty string literal",
        );
    }
    let Some(annotation) = &property.type_annotation else {
        return refuse(property.span, format!("the key {name} has no type"));
    };
    Ok((name, property.optional, &annotation.type_annotation))
}

pub(crate) type RawProp<'a> = (usize, &'a str, bool, &'a TSType<'a>);

fn dedup_sigs<'a>(
    sigs: impl IntoIterator<Item = (usize, &'a TSSignature<'a>)>,
) -> Allowed<Vec<RawProp<'a>>> {
    let mut props: Vec<RawProp<'a>> = Vec::new();
    for (smod, member) in sigs {
        if matches!(member, TSSignature::TSIndexSignature(_)) {
            continue;
        }
        let (name, opt, fty) = signature_prop(member)?;
        if props.iter().any(|&(_, seen, _, _)| seen == name) {
            return refuse(member.span(), format!("the key {name} is declared twice"));
        }
        props.push((smod, name, opt, fty));
    }
    Ok(props)
}

pub(crate) fn flatten_interface_sigs<'a>(
    mod_id: usize,
    iface: &'a TSInterfaceDeclaration<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    depth: usize,
) -> Allowed<Vec<(usize, &'a TSSignature<'a>)>> {
    let mut out = Vec::new();
    let mut path = vec![(mod_id, iface.id.name.as_str())];
    flatten_iface_into(mod_id, iface, aliases, &mut path, &mut out, depth)?;
    Ok(out)
}

fn flatten_iface_into<'a>(
    mod_id: usize,
    iface: &'a TSInterfaceDeclaration<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    path: &mut Vec<(usize, &'a str)>,
    out: &mut Vec<(usize, &'a TSSignature<'a>)>,
    depth: usize,
) -> Allowed<()> {
    if depth > MAX_NESTING {
        return too_deep(iface.span.start as usize);
    }
    if iface.declare || iface.type_parameters.is_some() {
        return refuse(iface.span, "interface type parameters are not allowed");
    }
    for h in &iface.extends {
        let (None, TSTypeName::IdentifierReference(pid)) = (&h.type_arguments, &h.type_name) else {
            return refuse(
                h.span,
                "interface extends parent must be a plain interface name",
            );
        };
        let pname = pid.name.as_str();
        let (pmod, target) = lookup_defined_alias(aliases, mod_id, pid)?;
        let AliasTarget::Interface(piface) = target else {
            return refuse(
                h.span,
                format!("interface extends target {pname} must be an interface"),
            );
        };
        let pkey = (pmod, piface.id.name.as_str());
        if path.contains(&pkey) {
            return refuse(h.span, format!("the interface {pname} extends itself"));
        }
        path.push(pkey);
        flatten_iface_into(pmod, piface, aliases, path, out, depth + 1)?;
        path.pop();
    }
    for sig in &iface.body.body {
        out.push((mod_id, sig));
    }
    Ok(())
}

pub(crate) fn referenced_array<'a>(ty: &'a TSType<'a>) -> Option<&'a TSType<'a>> {
    let TSType::TSTypeReference(reference) = ty else {
        return None;
    };
    let TSTypeName::IdentifierReference(id) = &reference.type_name else {
        return None;
    };
    let [element] = reference.type_arguments.as_ref()?.params.as_slice() else {
        return None;
    };
    matches!(id.name.as_str(), "Array" | "ReadonlyArray").then_some(element)
}

fn collection_type<'a>(ty: &'a TSType<'a>) -> Option<Option<&'a TSType<'a>>> {
    let TSType::TSTypeReference(reference) = ty else {
        return None;
    };
    let TSTypeName::IdentifierReference(id) = &reference.type_name else {
        return None;
    };
    match (
        id.name.as_str(),
        reference.type_arguments.as_ref()?.params.as_slice(),
    ) {
        ("Map", [key, value]) if matches!(unwrap_parens(key), TSType::TSStringKeyword(_)) => {
            Some(Some(value))
        }
        ("Set", [element]) if matches!(unwrap_parens(element), TSType::TSStringKeyword(_)) => {
            Some(None)
        }
        _ => None,
    }
}

pub(crate) fn record_value<'a>(ty: &'a TSType<'a>) -> Option<&'a TSType<'a>> {
    let TSType::TSTypeReference(reference) = ty else {
        return None;
    };
    let TSTypeName::IdentifierReference(id) = &reference.type_name else {
        return None;
    };
    let [key, value] = reference.type_arguments.as_ref()?.params.as_slice() else {
        return None;
    };
    (id.name == "Record" && matches!(unwrap_parens(key), TSType::TSStringKeyword(_)))
        .then_some(value)
}

pub(crate) fn node_rest<'a>(
    mod_id: usize,
    node: ResolvedNode<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    depth: usize,
) -> Allowed<Option<(usize, &'a TSType<'a>)>> {
    let sigs = match node {
        ResolvedNode::Interface(iface) => flatten_interface_sigs(mod_id, iface, aliases, depth)?,
        ResolvedNode::Type(TSType::TSTypeLiteral(literal)) => {
            literal.members.iter().map(|m| (mod_id, m)).collect()
        }
        ResolvedNode::Type(ty) => return Ok(record_value(ty).map(|value| (mod_id, value))),
    };
    let mut rest = None;
    for (source, member) in sigs {
        if let TSSignature::TSIndexSignature(index) = member {
            if rest.is_some() {
                return refuse(
                    index.span,
                    "an object may have only one string index signature",
                );
            }
            rest = Some((source, allow::index_value(index)?));
        }
    }
    Ok(rest)
}

pub(crate) fn node_props<'a>(
    mod_id: usize,
    node: ResolvedNode<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    depth: usize,
) -> Allowed<Option<Vec<RawProp<'a>>>> {
    Ok(Some(match node {
        ResolvedNode::Type(TSType::TSTypeLiteral(literal)) => object_props(literal)?
            .into_iter()
            .map(|(n, o, t)| (mod_id, n, o, t))
            .collect(),
        ResolvedNode::Interface(iface) => flatten_interface_props(mod_id, iface, aliases, depth)?,
        ResolvedNode::Type(ty) if record_value(ty).is_some() => Vec::new(),
        _ => return Ok(None),
    }))
}

pub(crate) fn flatten_interface_props<'a>(
    mod_id: usize,
    iface: &'a TSInterfaceDeclaration<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    depth: usize,
) -> Allowed<Vec<RawProp<'a>>> {
    dedup_sigs(flatten_interface_sigs(mod_id, iface, aliases, depth)?)
}

fn apart(left: &MemberInfo, right: &MemberInfo) -> bool {
    match (left, right) {
        (MemberInfo::Simple, _) | (_, MemberInfo::Simple) => true,
        (MemberInfo::Map, MemberInfo::Map) | (MemberInfo::Set, MemberInfo::Set) => false,
        (MemberInfo::Map | MemberInfo::Set, _) | (_, MemberInfo::Map | MemberInfo::Set) => true,
        (MemberInfo::Object(..), MemberInfo::Array | MemberInfo::Tuple(_))
        | (MemberInfo::Array | MemberInfo::Tuple(_), MemberInfo::Object(..)) => true,
        (MemberInfo::Tuple(a), MemberInfo::Tuple(b)) => a != b,
        (MemberInfo::Array, MemberInfo::Array | MemberInfo::Tuple(_))
        | (MemberInfo::Tuple(_), MemberInfo::Array) => false,
        (MemberInfo::Object(a, open_a), MemberInfo::Object(b, open_b)) => {
            let unique_required = |from: &[Prop], other: &[Prop]| {
                from.iter()
                    .any(|p| !p.optional && !other.iter().any(|q| q.name == p.name))
            };
            if (!open_b && unique_required(a, b)) || (!open_a && unique_required(b, a)) {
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

struct FlattenWalk<'a, 's> {
    aliases: &'s [HashMap<&'a str, AliasEntry<'a>>],
    allow_generic_leaf: bool,
    seen: HashSet<(usize, &'a str)>,
    path: Vec<(usize, &'a str)>,
    out: Vec<(usize, ResolvedNode<'a>)>,
}

impl<'a> FlattenWalk<'a, '_> {
    fn visit(&mut self, mod_id: usize, ty: &'a TSType<'a>, depth: usize) -> Allowed<()> {
        if depth > MAX_NESTING {
            return too_deep(ty.span().start as usize);
        }
        match ty {
            TSType::TSParenthesizedType(inner) => {
                self.visit(mod_id, &inner.type_annotation, depth + 1)
            }
            TSType::TSUnionType(union) => union
                .types
                .iter()
                .try_for_each(|m| self.visit(mod_id, m, depth + 1)),
            TSType::TSIntersectionType(inter) => {
                if inter.types.len() < 2 {
                    return refuse(inter.span, "only __label brand intersections are allowed");
                }
                for rhs in &inter.types[1..] {
                    verify_brand_rhs(mod_id, rhs, self.aliases, &mut self.path, depth + 1)?;
                }
                self.visit(mod_id, &inter.types[0], depth + 1)
            }
            TSType::TSTypeReference(reference) if reference.type_arguments.is_some() => {
                if self.allow_generic_leaf
                    || record_value(ty).is_some()
                    || referenced_array(ty).is_some()
                {
                    self.out.push((mod_id, ResolvedNode::Type(ty)));
                    Ok(())
                } else {
                    refuse(
                        reference.span,
                        "Map and generic types are not allowed in a message type",
                    )
                }
            }
            TSType::TSTypeReference(reference) => {
                let TSTypeName::IdentifierReference(id) = &reference.type_name else {
                    return refuse(reference.span, "this type reference is not allowed");
                };
                let name = id.name.as_str();
                let (target_mod, target) = lookup_defined_alias(self.aliases, mod_id, id)?;
                let key = (target_mod, name);
                if self.path.contains(&key) {
                    return refuse(reference.span, format!("the type {name} stands for itself"));
                }
                if !self.seen.insert(key) {
                    return Ok(());
                }
                match target {
                    AliasTarget::Type(target_ty) => {
                        self.path.push(key);
                        let res = self.visit(target_mod, target_ty, depth + 1);
                        self.path.pop();
                        res
                    }
                    AliasTarget::Interface(body) => {
                        self.out.push((target_mod, ResolvedNode::Interface(body)));
                        Ok(())
                    }
                }
            }
            other => {
                self.out.push((mod_id, ResolvedNode::Type(other)));
                Ok(())
            }
        }
    }
}

pub(crate) fn flatten_union_nodes<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    allow_generic_leaf: bool,
    depth: usize,
) -> Allowed<Vec<(usize, ResolvedNode<'a>)>> {
    let mut walk = FlattenWalk {
        aliases,
        allow_generic_leaf,
        seen: HashSet::new(),
        path: Vec::new(),
        out: Vec::new(),
    };
    walk.visit(mod_id, ty, depth)?;
    Ok(walk.out)
}

pub(crate) fn unwrap_alias_node<'a>(
    mut mod_id: usize,
    mut ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    unwrap_inter: bool,
) -> (usize, ResolvedNode<'a>) {
    let mut seen = HashSet::new();
    loop {
        match ty {
            TSType::TSParenthesizedType(inner) => ty = &inner.type_annotation,
            TSType::TSIntersectionType(inter) if unwrap_inter && !inter.types.is_empty() => {
                ty = &inter.types[0];
            }
            TSType::TSTypeReference(reference) if reference.type_arguments.is_none() => {
                if let TSTypeName::IdentifierReference(id) = &reference.type_name {
                    let name = id.name.as_str();
                    if seen.insert((mod_id, name))
                        && let Some(AliasEntry::Defined {
                            module: next_mod,
                            target,
                            ..
                        }) = aliases[mod_id].get(name)
                    {
                        match *target {
                            AliasTarget::Type(next_ty) => {
                                mod_id = *next_mod;
                                ty = next_ty;
                                continue;
                            }
                            AliasTarget::Interface(body) => {
                                return (*next_mod, ResolvedNode::Interface(body));
                            }
                        }
                    }
                }
                return (mod_id, ResolvedNode::Type(ty));
            }
            _ => return (mod_id, ResolvedNode::Type(ty)),
        }
    }
}

impl<'a> Builder<'a, '_, '_> {
    fn push_type(&mut self, ty: Type) -> u32 {
        let id = self.types.len() as u32;
        self.types.push(ty);
        id
    }

    fn reserve(&mut self) -> u32 {
        self.push_type(Type::Undefined)
    }

    fn literals_of(
        &self,
        mod_id: usize,
        ty: &'a TSType<'a>,
        depth: usize,
    ) -> Allowed<Option<Vec<Literal>>> {
        let flat =
            flatten_union_nodes(mod_id, ty, self.aliases, self.allow_collections, depth + 1)?;
        let mut values = Vec::new();
        for (_, member) in flat {
            match member {
                ResolvedNode::Type(TSType::TSLiteralType(literal)) => {
                    values.push(literal_of(&literal.literal)?)
                }
                ResolvedNode::Type(TSType::TSNullKeyword(_)) => values.push(Literal::Null),
                ResolvedNode::Type(TSType::TSBooleanKeyword(_)) => {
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
        node: ResolvedNode<'a>,
        depth: usize,
    ) -> Allowed<MemberInfo<'a>> {
        let Some(raw) = node_props(mod_id, node, self.aliases, depth + 1)? else {
            let ResolvedNode::Type(ty) = node else {
                unreachable!()
            };
            return match ty {
                TSType::TSNumberKeyword(_)
                | TSType::TSStringKeyword(_)
                | TSType::TSBooleanKeyword(_)
                | TSType::TSNullKeyword(_)
                | TSType::TSUndefinedKeyword(_)
                | TSType::TSLiteralType(_) => Ok(MemberInfo::Simple),
                TSType::TSArrayType(_) => Ok(MemberInfo::Array),
                ty if referenced_array(ty).is_some() => Ok(MemberInfo::Array),
                ty if self.allow_collections && collection_type(ty).is_some() => {
                    Ok(if collection_type(ty).flatten().is_some() {
                        MemberInfo::Map
                    } else {
                        MemberInfo::Set
                    })
                }
                TSType::TSTupleType(tuple) => Ok(MemberInfo::Tuple(tuple.element_types.len())),
                other => refuse(other.span(), "this type is not allowed in a message type"),
            };
        };
        let mut props = Vec::with_capacity(raw.len());
        for (pmod, name, optional, field_ty) in raw {
            let literals = if optional {
                None
            } else {
                self.literals_of(pmod, field_ty, depth + 1)?
            };
            props.push(Prop {
                name,
                optional,
                literals,
            });
        }
        Ok(MemberInfo::Object(
            props,
            node_rest(mod_id, node, self.aliases, depth + 1)?.is_some(),
        ))
    }
}

fn finish_object(fields: Vec<Field>, rest: Option<u32>) -> Type {
    let required = fields.iter().filter(|f| !f.optional).count();
    let mut by_key: Vec<(u32, u32)> = fields
        .iter()
        .enumerate()
        .map(|(i, f)| (f.key, i as u32))
        .collect();
    by_key.sort_unstable_by_key(|&(k, _)| k);
    Type::Object(Object {
        fields: fields.into_boxed_slice(),
        by_key: by_key.into_boxed_slice(),
        required,
        rest,
    })
}

fn union_member_tags(i: usize, infos: &[MemberInfo<'_>]) -> Box<[TagKey]> {
    let MemberInfo::Object(props, _) = &infos[i] else {
        return Box::new([]);
    };
    props
        .iter()
        .enumerate()
        .filter_map(|(field, prop)| {
            let values = prop.literals.as_ref()?;
            let shared = infos.iter().enumerate().any(|(j, other)| {
                j != i
                    && matches!(other, MemberInfo::Object(op, _) if op
                        .iter()
                        .any(|q| q.name == prop.name && q.literals.is_some()))
            });
            shared.then(|| TagKey {
                field: field as u32,
                values: values.clone().into_boxed_slice(),
            })
        })
        .collect()
}

impl<'a> Builder<'a, '_, '_> {
    fn build_object(
        &mut self,
        raw: Vec<RawProp<'a>>,
        rest: Option<(usize, &'a TSType<'a>)>,
        depth: usize,
    ) -> Allowed<Type> {
        let mut fields = Vec::with_capacity(raw.len());
        for (pmod, name, optional, field_ty) in raw {
            let key = self.names.intern_str(name);
            let ty = self.prepare(pmod, field_ty, depth + 1)?;
            fields.push(Field { key, optional, ty });
        }
        let rest = rest
            .map(|(m, ty)| self.prepare(m, ty, depth + 1))
            .transpose()?;
        Ok(finish_object(fields, rest))
    }

    fn build_single(
        &mut self,
        mod_id: usize,
        node: ResolvedNode<'a>,
        depth: usize,
    ) -> Allowed<Type> {
        if let Some(raw) = node_props(mod_id, node, self.aliases, depth + 1)? {
            return self.build_object(
                raw,
                node_rest(mod_id, node, self.aliases, depth + 1)?,
                depth,
            );
        }
        let ResolvedNode::Type(ty) = node else {
            unreachable!()
        };
        if let Some(element) = referenced_array(ty) {
            return Ok(Type::Array(self.prepare(mod_id, element, depth + 1)?));
        }
        if self.allow_collections
            && let Some(collection) = collection_type(ty)
        {
            return Ok(match collection {
                Some(value) => Type::Map(self.prepare(mod_id, value, depth + 1)?),
                None => Type::Set,
            });
        }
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
                let elements = tuple
                    .element_types
                    .iter()
                    .map(|el| self.prepare(mod_id, plain_tuple_elem(el)?, depth + 1))
                    .collect::<Allowed<Vec<_>>>()?;
                Type::Tuple(elements.into_boxed_slice())
            }
            other => return refuse(other.span(), "this type is not allowed in a message type"),
        })
    }

    fn build_cached(
        &mut self,
        mod_id: usize,
        node: ResolvedNode<'a>,
        alias_key: Option<(usize, usize)>,
        depth: usize,
    ) -> Allowed<u32> {
        let key = (mod_id, node.ptr_key());
        if let Some(&id) = self.ready.get(&key) {
            if let Some(ak) = alias_key {
                self.ready.insert(ak, id);
            }
            return Ok(id);
        }
        let id = self.reserve();
        self.ready.insert(key, id);
        if let Some(ak) = alias_key {
            self.ready.insert(ak, id);
        }
        let built = self.build_single(mod_id, node, depth + 1)?;
        self.types[id as usize] = built;
        Ok(id)
    }

    fn prepare_node(
        &mut self,
        mod_id: usize,
        node: ResolvedNode<'a>,
        depth: usize,
    ) -> Allowed<u32> {
        match node {
            ResolvedNode::Type(ty) => self.prepare(mod_id, ty, depth),
            ResolvedNode::Interface(_) => self.build_cached(mod_id, node, None, depth),
        }
    }

    fn finish_union(&mut self, id: u32, infos: &[MemberInfo<'a>], tys: Vec<u32>) -> u32 {
        let members: Vec<Member> = tys
            .into_iter()
            .enumerate()
            .map(|(i, ty)| Member {
                ty,
                tags: union_member_tags(i, infos),
            })
            .collect();
        self.types[id as usize] = Type::Union(members.into_boxed_slice());
        id
    }

    fn prepare(&mut self, mod_id: usize, ty: &'a TSType<'a>, depth: usize) -> Allowed<u32> {
        if depth > MAX_NESTING {
            return too_deep(ty.span().start as usize);
        }
        let (unwrapped_mod, unwrapped_node) = unwrap_alias_node(mod_id, ty, self.aliases, true);
        let key = (!super::super::diag::is_specialization(&self.aliases[mod_id], ty))
            .then(|| (unwrapped_mod, unwrapped_node.ptr_key()));
        if let Some(key) = key
            && let Some(&id) = self.ready.get(&key)
        {
            return Ok(id);
        }
        let list = flatten_union_nodes(mod_id, ty, self.aliases, self.allow_collections, depth)?;
        if let [(only_mod, only)] = list.as_slice() {
            if key.is_none() {
                let built = self.build_single(*only_mod, *only, depth + 1)?;
                return Ok(self.push_type(built));
            }
            return self.build_cached(*only_mod, *only, key, depth);
        }
        let infos = list
            .iter()
            .map(|&(m_id, member)| self.member_info(m_id, member, depth + 1))
            .collect::<Allowed<Vec<_>>>()?;
        check_pairwise_apart(&infos, |i, j| {
            let ((mi, ti), (mj, tj)) = (list[i], list[j]);
            (
                ty.span(),
                describe(self.sources[mi], ti.span()),
                describe(self.sources[mj], tj.span()),
            )
        })?;
        let id = self.reserve();
        if let Some(key) = key {
            self.ready.insert(key, id);
        }
        let tys = list
            .iter()
            .map(|&(m_id, member)| self.prepare_node(m_id, member, depth + 1))
            .collect::<Allowed<Vec<_>>>()?;
        Ok(self.finish_union(id, &infos, tys))
    }

    fn prepare_augmented_root(
        &mut self,
        entry_mod: usize,
        entry_ty: &'a TSType<'a>,
        envelopes: &[SynthEnvelope<'a>],
    ) -> Allowed<u32> {
        let entry_list = flatten_union_nodes(entry_mod, entry_ty, self.aliases, false, 0)?;
        let total = entry_list.len() + envelopes.len();
        let (mut infos, mut labels) = (Vec::with_capacity(total), Vec::with_capacity(total));
        for &(m_id, member) in &entry_list {
            infos.push(self.member_info(m_id, member, 1)?);
            labels.push(describe(self.sources[m_id], member.span()));
        }
        for env in envelopes {
            let (mut props, mut desc_parts) = (
                Vec::with_capacity(env.fields.len()),
                Vec::with_capacity(env.fields.len()),
            );
            for (fname, optional, sfield) in &env.fields {
                let (fname, optional) = (*fname, *optional);
                let (literals, desc) = match sfield {
                    SynthField::LiteralStr(s) => (
                        (!optional).then(|| vec![Literal::Text(s.encode_utf16().collect())]),
                        format!("{fname}: {s:?}"),
                    ),
                    SynthField::AnyString => (None, format!("{fname}: string")),
                    SynthField::AstUnion(_) => (None, format!("{fname}: peer overload union")),
                    SynthField::AstType(m, fty) => (
                        if optional {
                            None
                        } else {
                            self.literals_of(*m, fty, 1)?
                        },
                        format!(
                            "{fname}{}: {}",
                            if optional { "?" } else { "" },
                            describe(self.sources[*m], fty.span())
                        ),
                    ),
                };
                desc_parts.push(desc);
                props.push(Prop {
                    name: fname,
                    optional,
                    literals,
                });
            }
            infos.push(MemberInfo::Object(props, false));
            labels.push(format!("{{ {} }}", desc_parts.join("; ")));
        }
        check_pairwise_apart(&infos, |i, j| {
            let span = if j >= entry_list.len() {
                envelopes[j - entry_list.len()].span
            } else {
                entry_ty.span()
            };
            (span, labels[i].clone(), labels[j].clone())
        })?;
        let root_id = self.reserve();
        let mut tys = Vec::with_capacity(total);
        for &(m_id, member) in &entry_list {
            tys.push(self.prepare_node(m_id, member, 1)?);
        }
        for env in envelopes {
            tys.push(self.build_synth_envelope(env)?);
        }
        Ok(self.finish_union(root_id, &infos, tys))
    }

    fn build_synth_envelope(&mut self, env: &SynthEnvelope<'a>) -> Allowed<u32> {
        let obj_id = self.reserve();
        let mut fields = Vec::with_capacity(env.fields.len());
        let peer = matches!(
            env.fields.first(),
            Some(("from", _, SynthField::LiteralStr("peer")))
        );
        for (fname, optional, sfield) in &env.fields {
            let key = self.names.intern_str(fname);
            let fty = match sfield {
                SynthField::LiteralStr(s) => {
                    self.push_type(Type::Literal(Literal::Text(s.encode_utf16().collect())))
                }
                SynthField::AnyString => self.push_type(Type::String),
                SynthField::AstUnion(choices) => self.prepare_peer_union(choices, env.span)?,
                SynthField::AstType(m, ast_ty) if peer => {
                    self.prepare_peer_union(&[(*m, *ast_ty)], env.span)?
                }
                SynthField::AstType(m, ast_ty) => self.prepare(*m, ast_ty, 1)?,
            };
            fields.push(Field {
                key,
                optional: *optional,
                ty: fty,
            });
        }
        self.types[obj_id as usize] = finish_object(fields, None);
        Ok(obj_id)
    }

    fn prepare_peer_union(
        &mut self,
        choices: &[(usize, &'a TSType<'a>)],
        span: Span,
    ) -> Allowed<u32> {
        let mut candidates = Vec::new();
        for &(module, ty) in choices {
            for (module, node) in flatten_union_nodes(module, ty, self.aliases, false, 1)? {
                candidates.push((module, node, self.prepare_node(module, node, 1)?));
            }
        }
        if let [(_, _, id)] = candidates.as_slice() {
            return Ok(*id);
        }
        // Only the wire validator is shared. The original, labelled overloads
        // remain the source for both the TS declarations and taint extraction.
        let classes = wire_classes(&self.types);
        let mut seen = HashSet::new();
        let mut members = Vec::new();
        let mut infos = Vec::new();
        let mut labels = Vec::new();
        for (module, node, id) in candidates {
            if seen.insert(classes[id as usize]) {
                infos.push(self.member_info(module, node, 1)?);
                labels.push(describe(self.sources[module], node.span()));
                members.push(id);
            }
        }
        check_pairwise_apart(&infos, |left, right| {
            (span, labels[left].clone(), labels[right].clone())
        })?;
        let root = self.reserve();
        Ok(self.finish_union(root, &infos, members))
    }
}

/// Partition regular type graphs by wire structure, including recursive types.
/// Field/union order and alias sharing are not observable on the wire.
fn wire_classes(types: &[Type]) -> Vec<usize> {
    #[derive(Eq, Hash, PartialEq)]
    enum Key<'a> {
        Leaf(std::mem::Discriminant<Type>),
        Text(&'a [u16]),
        Number(u64),
        Bool(bool),
        Children(std::mem::Discriminant<Type>, Vec<usize>),
        Object(Vec<(u32, bool, usize)>, Option<usize>),
    }
    let mut classes = vec![0; types.len()];
    loop {
        let class = |id: u32| classes[id as usize];
        let mut keys = HashMap::new();
        let next = types
            .iter()
            .map(|ty| {
                let tag = std::mem::discriminant(ty);
                let key = match ty {
                    Type::Literal(Literal::Text(s)) => Key::Text(s),
                    Type::Literal(Literal::Number(n)) => {
                        Key::Number(if *n == 0.0 { 0 } else { n.to_bits() })
                    }
                    Type::Literal(Literal::Bool(b)) => Key::Bool(*b),
                    Type::Literal(Literal::Null) => Key::Leaf(std::mem::discriminant(&Type::Null)),
                    Type::Array(i) | Type::Map(i) => Key::Children(tag, vec![class(*i)]),
                    Type::Tuple(items) => {
                        Key::Children(tag, items.iter().map(|&i| class(i)).collect())
                    }
                    Type::Union(items) => {
                        let mut choices: Vec<_> = items.iter().map(|item| class(item.ty)).collect();
                        choices.sort_unstable();
                        choices.dedup();
                        Key::Children(tag, choices)
                    }
                    Type::Object(o) => Key::Object(
                        o.by_key
                            .iter()
                            .map(|&(key, index)| {
                                let f = &o.fields[index as usize];
                                (key, f.optional, class(f.ty))
                            })
                            .collect(),
                        o.rest.map(class),
                    ),
                    _ => Key::Leaf(tag),
                };
                let id = keys.len();
                *keys.entry(key).or_insert(id)
            })
            .collect();
        if classes == next {
            return classes;
        }
        classes = next;
    }
}

pub fn verify_brand_rhs<'a>(
    mut mod_id: usize,
    mut ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    path: &mut Vec<(usize, &'a str)>,
    depth: usize,
) -> Allowed<&'a str> {
    if depth > MAX_NESTING {
        return too_deep(ty.span().start as usize);
    }
    let bad = |sp| refuse(sp, "only __label brand intersections are allowed");
    let mut local_path = Vec::new();
    loop {
        match ty {
            TSType::TSParenthesizedType(paren) => ty = &paren.type_annotation,
            TSType::TSTypeLiteral(literal) => {
                return match label_brand(literal)? {
                    Some(tag) => Ok(tag),
                    None => bad(literal.span),
                };
            }
            TSType::TSTypeReference(reference) if reference.type_arguments.is_none() => {
                let TSTypeName::IdentifierReference(id) = &reference.type_name else {
                    return bad(reference.span);
                };
                let name = id.name.as_str();
                let (next_mod, target) = lookup_defined_alias(aliases, mod_id, id)?;
                let AliasTarget::Type(target_ty) = target else {
                    return bad(reference.span);
                };
                let key = (next_mod, name);
                if path.contains(&key) || local_path.contains(&key) {
                    return refuse(reference.span, format!("the type {name} stands for itself"));
                }
                local_path.push(key);
                mod_id = next_mod;
                ty = target_ty;
            }
            other => return bad(other.span()),
        }
    }
}

pub fn is_boolean_annotation<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> bool {
    matches!(
        unwrap_alias_node(mod_id, ty, aliases, false).1,
        ResolvedNode::Type(TSType::TSBooleanKeyword(_))
    )
}

pub fn check_type_brands<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    allow_bare_brand: bool,
    depth: usize,
) -> Allowed<()> {
    if depth > MAX_NESTING {
        return too_deep(ty.span().start as usize);
    }
    let rec = |t| check_type_brands(mod_id, t, aliases, false, depth + 1);
    match ty {
        TSType::TSParenthesizedType(p) => check_type_brands(
            mod_id,
            &p.type_annotation,
            aliases,
            allow_bare_brand,
            depth + 1,
        ),
        TSType::TSTypeReference(reference) => {
            if let Some(args) = &reference.type_arguments {
                args.params.iter().try_for_each(rec)?;
            } else if !allow_bare_brand
                && let ResolvedNode::Type(TSType::TSTypeLiteral(lit)) =
                    unwrap_alias_node(mod_id, ty, aliases, false).1
                && label_brand(lit)?.is_some()
            {
                return refuse(reference.span, "a __label brand must intersect a base type");
            }
            Ok(())
        }
        TSType::TSUnionType(u) => u.types.iter().try_for_each(rec),
        TSType::TSIntersectionType(inter) => {
            rec(&inter.types[0])?;
            for rhs in &inter.types[1..] {
                verify_brand_rhs(mod_id, rhs, aliases, &mut Vec::new(), depth + 1)?;
            }
            Ok(())
        }
        TSType::TSArrayType(a) => rec(&a.element_type),
        TSType::TSTupleType(t) => t
            .element_types
            .iter()
            .try_for_each(|el| rec(el.to_ts_type())),
        TSType::TSTypeLiteral(lit) => {
            if label_brand(lit)?.is_some() {
                return if allow_bare_brand {
                    Ok(())
                } else {
                    refuse(lit.span, "a __label brand must intersect a base type")
                };
            }
            lit.members.iter().try_for_each(|member| {
                if let TSSignature::TSPropertySignature(prop) = member
                    && let Some(ann) = &prop.type_annotation
                {
                    rec(&ann.type_annotation)?;
                }
                if let TSSignature::TSIndexSignature(index) = member {
                    rec(allow::index_value(index)?)?;
                }
                Ok(())
            })
        }
        _ => Ok(()),
    }
}
