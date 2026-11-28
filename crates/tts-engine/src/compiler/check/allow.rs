//! Strict TypeScript subset allow-list for syntax, types, signatures, and properties.

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    BindingPattern, Expression, FormalParameter, Function, NumericLiteral, ObjectPropertyKind,
    PropertyKey, PropertyKind, TSInterfaceDeclaration, TSLiteral, TSSignature, TSTupleElement,
    TSType, TSTypeAnnotation, TSTypeName, VariableDeclarationKind,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;

use super::super::diag::{
    AliasEntry, Allowed, MAX_NESTING, label_brand, refuse, refuse_kind, too_deep, unwrap_parens,
};

const REFUSED_PROPERTIES: &[&str] = &[
    "__defineGetter__",
    "__defineSetter__",
    "__lookupGetter__",
    "__lookupSetter__",
    "__proto__",
    "anchor",
    "at",
    "big",
    "blink",
    "bold",
    "charAt",
    "charCodeAt",
    "codePointAt",
    "concat",
    "constructor",
    "copyWithin",
    "endsWith",
    "entries",
    "every",
    "fill",
    "filter",
    "find",
    "findIndex",
    "findLast",
    "findLastIndex",
    "fixed",
    "flat",
    "flatMap",
    "fontcolor",
    "fontsize",
    "forEach",
    "fromEntries",
    "hasOwnProperty",
    "includes",
    "indexOf",
    "isPrototypeOf",
    "isWellFormed",
    "italics",
    "join",
    "keys",
    "lastIndexOf",
    "link",
    "localeCompare",
    "map",
    "match",
    "matchAll",
    "normalize",
    "padEnd",
    "padStart",
    "pop",
    "propertyIsEnumerable",
    "push",
    "reduce",
    "reduceRight",
    "repeat",
    "replace",
    "replaceAll",
    "reverse",
    "search",
    "shift",
    "slice",
    "small",
    "some",
    "sort",
    "splice",
    "split",
    "startsWith",
    "strike",
    "sub",
    "substr",
    "substring",
    "sup",
    "toExponential",
    "toFixed",
    "toLocaleLowerCase",
    "toLocaleString",
    "toLocaleUpperCase",
    "toLowerCase",
    "toPrecision",
    "toReversed",
    "toSorted",
    "toSpliced",
    "toString",
    "toUpperCase",
    "toWellFormed",
    "trim",
    "trimEnd",
    "trimLeft",
    "trimRight",
    "trimStart",
    "unshift",
    "valueOf",
    "values",
    "with",
];

pub(crate) fn property(span: Span, name: &str) -> Allowed<()> {
    if REFUSED_PROPERTIES.contains(&name) {
        return refuse(span, format!("the property name {name} is not allowed"));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) enum PrimConst {
    Number(f64),
    String(Box<[u16]>),
    Bool(bool),
    Null,
    Undefined,
    RegExp { spec: Box<[u16]>, has_g: bool },
}

pub(crate) fn regex_const(re: &oxc_ast::ast::RegExpLiteral<'_>) -> Allowed<(Box<[u16]>, bool)> {
    let raw_flags = re
        .raw
        .as_ref()
        .and_then(|r| r.as_str().rsplit_once('/').map(|(_, f)| f));
    let fallback;
    let flags = match raw_flags {
        Some(f) => f,
        None => {
            fallback = re.regex.flags.to_string();
            fallback.as_str()
        }
    };
    super::regex_validate::encode_spec(re.regex.pattern.text.as_str(), flags).map_err(|msg| {
        super::super::diag::Refused {
            at: re.span.start,
            what: msg,
        }
    })
}

pub(crate) fn is_regexp_annotation(
    annotation: &Option<oxc_allocator::Box<TSTypeAnnotation>>,
) -> bool {
    annotation.as_ref().is_some_and(|ann| {
        matches!(
            unwrap_parens(&ann.type_annotation),
            TSType::TSTypeReference(r)
                if r.type_arguments.is_none()
                    && matches!(&r.type_name, TSTypeName::IdentifierReference(id) if id.name == "RegExp")
        )
    })
}

pub(crate) fn prim_const(expression: &Expression) -> Allowed<PrimConst> {
    Ok(match expression {
        Expression::NumericLiteral(literal) => PrimConst::Number(number(literal)?),
        Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::UnaryNegation => {
            match &unary.argument {
                Expression::NumericLiteral(literal) => PrimConst::Number(-number(literal)?),
                other => {
                    return refuse(
                        other.span(),
                        "top-level const must hold a primitive literal or regular expression",
                    );
                }
            }
        }
        Expression::StringLiteral(literal) => {
            PrimConst::String(literal.value.encode_utf16().collect())
        }
        Expression::BooleanLiteral(literal) => PrimConst::Bool(literal.value),
        Expression::NullLiteral(_) => PrimConst::Null,
        Expression::Identifier(name) if name.name == "undefined" => PrimConst::Undefined,
        Expression::RegExpLiteral(re) => {
            let (spec, has_g) = regex_const(re)?;
            PrimConst::RegExp { spec, has_g }
        }
        other => {
            return refuse(
                other.span(),
                "top-level const must hold a primitive literal or regular expression",
            );
        }
    })
}

pub(crate) fn number(literal: &NumericLiteral) -> Allowed<f64> {
    let valid = literal.raw.is_some_and(|raw| {
        let bytes = raw.as_bytes();
        !(bytes.first() == Some(&b'0') && bytes.get(1).is_some_and(u8::is_ascii_digit))
    });
    if !valid {
        return refuse(literal.span, "legacy octal number literals are not allowed");
    }
    Ok(literal.value)
}

pub(crate) fn annotation(
    annotation: &Option<oxc_allocator::Box<TSTypeAnnotation>>,
    aliases: &HashSet<&str>,
) -> Allowed<()> {
    annotation_at(annotation, aliases, 0)
}

pub(crate) fn return_annotation(
    annotation: &Option<oxc_allocator::Box<TSTypeAnnotation>>,
    aliases: &HashSet<&str>,
) -> Allowed<()> {
    annotation.as_ref().map_or(Ok(()), |annotation| {
        return_type_at(&annotation.type_annotation, aliases, 0)
    })
}

fn return_type_at(ty: &TSType, aliases: &HashSet<&str>, depth: usize) -> Allowed<()> {
    if depth > MAX_NESTING {
        return too_deep(ty.span().start as usize);
    }
    match ty {
        TSType::TSVoidKeyword(_) => Ok(()),
        TSType::TSParenthesizedType(inner) => {
            return_type_at(&inner.type_annotation, aliases, depth + 1)
        }
        TSType::TSUnionType(union) => union
            .types
            .iter()
            .try_for_each(|member| return_type_at(member, aliases, depth + 1)),
        other => type_at(other, aliases, depth),
    }
}

fn annotation_at(
    annotation: &Option<oxc_allocator::Box<TSTypeAnnotation>>,
    aliases: &HashSet<&str>,
    depth: usize,
) -> Allowed<()> {
    annotation.as_ref().map_or(Ok(()), |annotation| {
        type_at(&annotation.type_annotation, aliases, depth)
    })
}

pub(crate) fn alias_type(ty: &TSType, aliases: &HashSet<&str>) -> Allowed<()> {
    if let TSType::TSTypeLiteral(literal) = unwrap_parens(ty)
        && label_brand(literal)?.is_some()
    {
        return Ok(());
    }
    type_of(ty, aliases)
}

pub(crate) fn type_of(ty: &TSType, aliases: &HashSet<&str>) -> Allowed<()> {
    type_at(ty, aliases, 0)
}

pub(crate) fn check_no_disallowed_alias(
    ty: &TSType,
    disallowed: &HashSet<&str>,
    depth: usize,
) -> Allowed<()> {
    if depth > MAX_NESTING {
        return too_deep(ty.span().start as usize);
    }
    match ty {
        TSType::TSTypeReference(r) => {
            if let TSTypeName::IdentifierReference(id) = &r.type_name
                && r.type_arguments.is_none()
                && disallowed.contains(id.name.as_str())
            {
                return refuse(
                    id.span,
                    format!(
                        "Caps type {} may appear only as the third parameter of async handle",
                        id.name
                    ),
                );
            }
            if let Some(args) = &r.type_arguments {
                for p in &args.params {
                    check_no_disallowed_alias(p, disallowed, depth + 1)?;
                }
            }
            Ok(())
        }
        TSType::TSParenthesizedType(p) => {
            check_no_disallowed_alias(&p.type_annotation, disallowed, depth + 1)
        }
        TSType::TSUnionType(u) => u
            .types
            .iter()
            .try_for_each(|m| check_no_disallowed_alias(m, disallowed, depth + 1)),
        TSType::TSIntersectionType(i) => i
            .types
            .iter()
            .try_for_each(|m| check_no_disallowed_alias(m, disallowed, depth + 1)),
        TSType::TSArrayType(a) => check_no_disallowed_alias(&a.element_type, disallowed, depth + 1),
        TSType::TSTupleType(t) => t
            .element_types
            .iter()
            .try_for_each(|e| check_no_disallowed_alias(e.to_ts_type(), disallowed, depth + 1)),
        TSType::TSTypeLiteral(lit) => lit.members.iter().try_for_each(|m| match m {
            TSSignature::TSPropertySignature(p) => p.type_annotation.as_ref().map_or(Ok(()), |a| {
                check_no_disallowed_alias(&a.type_annotation, disallowed, depth + 1)
            }),
            _ => Ok(()),
        }),
        _ => Ok(()),
    }
}

pub(crate) fn annotation_non_caps<'a>(
    annotation: &Option<oxc_allocator::Box<'a, TSTypeAnnotation<'a>>>,
    aliases: &HashSet<&str>,
    mod_id: usize,
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    caps_aliases: &HashSet<(usize, &'a str)>,
) -> Allowed<()> {
    annotation.as_ref().map_or(Ok(()), |a| {
        type_non_caps(
            &a.type_annotation,
            aliases,
            mod_id,
            alias_maps,
            caps_aliases,
        )
    })
}

pub(crate) fn disallowed_caps_aliases<'a>(
    mod_id: usize,
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    caps_aliases: &HashSet<(usize, &'a str)>,
) -> HashSet<&'a str> {
    alias_maps[mod_id]
        .iter()
        .filter_map(|(&local, entry)| match *entry {
            AliasEntry::Defined { module, target }
                if caps_aliases.contains(&(module, local))
                    || caps_aliases.iter().any(|&(cm, cn)| {
                        cm == module
                            && alias_maps[cm].get(cn).is_some_and(|ce| {
                                matches!(
                                    *ce,
                                    AliasEntry::Defined { target: ct, .. }
                                        if ct.ptr_eq(target)
                                )
                            })
                    }) =>
            {
                Some(local)
            }
            _ => None,
        })
        .collect()
}

pub(crate) fn type_non_caps<'a>(
    ty: &'a TSType<'a>,
    aliases: &HashSet<&str>,
    mod_id: usize,
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    caps_aliases: &HashSet<(usize, &'a str)>,
) -> Allowed<()> {
    type_of(ty, aliases)?;
    let disallowed = disallowed_caps_aliases(mod_id, alias_maps, caps_aliases);
    check_no_disallowed_alias(ty, &disallowed, 0)
}

fn type_at(ty: &TSType, aliases: &HashSet<&str>, depth: usize) -> Allowed<()> {
    if depth > MAX_NESTING {
        return too_deep(ty.span().start as usize);
    }
    match ty {
        TSType::TSNumberKeyword(_)
        | TSType::TSStringKeyword(_)
        | TSType::TSBooleanKeyword(_)
        | TSType::TSNullKeyword(_)
        | TSType::TSUndefinedKeyword(_)
        | TSType::TSUnknownKeyword(_) => Ok(()),
        TSType::TSLiteralType(literal) => match &literal.literal {
            TSLiteral::BooleanLiteral(_) | TSLiteral::StringLiteral(_) => Ok(()),
            TSLiteral::NumericLiteral(value) => number(value).map(drop),
            TSLiteral::UnaryExpression(unary) => match &unary.argument {
                Expression::NumericLiteral(value)
                    if unary.operator == UnaryOperator::UnaryNegation =>
                {
                    number(value).map(drop)
                }
                _ => refuse(unary.span, "this literal type is not allowed"),
            },
            other => refuse_kind(other),
        },
        TSType::TSTypeReference(reference) => match &reference.type_name {
            TSTypeName::IdentifierReference(name) if reference.type_arguments.is_none() => {
                if aliases.contains(name.name.as_str()) {
                    Ok(())
                } else {
                    refuse(
                        name.span,
                        format!("the type {} is not a declared alias", name.name),
                    )
                }
            }
            TSTypeName::IdentifierReference(name)
                if name.name == "Map"
                    && reference
                        .type_arguments
                        .as_ref()
                        .is_some_and(|args| args.params.len() == 2) =>
            {
                let params = &reference.type_arguments.as_ref().unwrap().params;
                type_at(&params[0], aliases, depth + 1)?;
                type_at(&params[1], aliases, depth + 1)
            }
            TSTypeName::IdentifierReference(name)
                if name.name == "Set"
                    && reference
                        .type_arguments
                        .as_ref()
                        .is_some_and(|args| args.params.len() == 1) =>
            {
                let params = &reference.type_arguments.as_ref().unwrap().params;
                type_at(&params[0], aliases, depth + 1)
            }
            _ => refuse(
                reference.span,
                "a type with type arguments or a qualified name is not allowed",
            ),
        },
        TSType::TSUnionType(union) => union
            .types
            .iter()
            .try_for_each(|member| type_at(member, aliases, depth + 1)),
        TSType::TSIntersectionType(inter) => {
            if inter.types.len() < 2 {
                return refuse(inter.span, "only __label brand intersections are allowed");
            }
            type_at(&inter.types[0], aliases, depth + 1)?;
            for rhs in &inter.types[1..] {
                match unwrap_parens(rhs) {
                    TSType::TSTypeLiteral(literal) if label_brand(literal)?.is_some() => {}
                    TSType::TSTypeReference(reference)
                        if reference.type_arguments.is_none()
                            && matches!(
                                &reference.type_name,
                                TSTypeName::IdentifierReference(name) if aliases.contains(name.name.as_str())
                            ) => {}
                    _ => return refuse(rhs.span(), "only __label brand intersections are allowed"),
                }
            }
            Ok(())
        }
        TSType::TSTypeLiteral(literal) => {
            if label_brand(literal)?.is_some() {
                return refuse(literal.span, "a __label brand must intersect a base type");
            }
            object_members(&literal.members, aliases, depth)
        }
        TSType::TSArrayType(array) => type_at(&array.element_type, aliases, depth + 1),
        TSType::TSTupleType(tuple) => {
            tuple
                .element_types
                .iter()
                .try_for_each(|element| match element {
                    TSTupleElement::TSOptionalType(_)
                    | TSTupleElement::TSRestType(_)
                    | TSTupleElement::TSNamedTupleMember(_) => refuse(
                        element.span(),
                        "only plain elements are allowed in a tuple type",
                    ),
                    plain => type_at(plain.to_ts_type(), aliases, depth + 1),
                })
        }
        TSType::TSParenthesizedType(inner) => type_at(&inner.type_annotation, aliases, depth + 1),
        other => refuse_kind(other),
    }
}

fn object_members(members: &[TSSignature], aliases: &HashSet<&str>, depth: usize) -> Allowed<()> {
    members.iter().try_for_each(|member| match member {
        TSSignature::TSPropertySignature(property)
            if !property.computed && matches!(&property.key, PropertyKey::StaticIdentifier(_)) =>
        {
            if let PropertyKey::StaticIdentifier(id) = &property.key
                && property.readonly
                && id.name == "__label"
            {
                return refuse(
                    property.span,
                    "a __label brand must hold one non-empty string literal",
                );
            }
            annotation_at(&property.type_annotation, aliases, depth + 1)
        }
        other => refuse(
            other.span(),
            "only plain properties are allowed in an object type",
        ),
    })
}

pub(crate) fn interface_declaration(
    iface: &TSInterfaceDeclaration,
    aliases: &HashSet<&str>,
) -> Allowed<()> {
    if iface.declare || iface.type_parameters.is_some() {
        return refuse(iface.span, "interface type parameters are not allowed");
    }
    for h in &iface.extends {
        if h.type_arguments.is_some() || !matches!(&h.type_name, TSTypeName::IdentifierReference(_))
        {
            return refuse(
                h.span,
                "interface extends parent must be a plain interface name",
            );
        }
    }
    object_members(&iface.body.body, aliases, 0)
}

pub(crate) fn signature<'a>(
    function: &'a Function<'a>,
    aliases: &HashSet<&str>,
    functions: &HashMap<&str, (u32, u32)>,
    allow_defaults: bool,
) -> Allowed<Vec<(&'a str, Option<&'a Expression<'a>>)>> {
    let plain = !function.r#async && !function.generator && !function.declare;
    if !plain
        || function.type_parameters.is_some()
        || function.this_param.is_some()
        || function.body.is_none()
    {
        return refuse(
            function.span,
            "async functions, generators, generics, this parameters and overloads are not allowed",
        );
    }
    let mut params = Vec::with_capacity(function.params.items.len());
    for parameter in &function.params.items {
        let Some((name, span, default_init)) = param_binding_and_init(parameter) else {
            return refuse(
                parameter.span,
                "a parameter must be a plain name (destructuring and modifiers are not allowed)",
            );
        };
        if default_init.is_some() {
            if !allow_defaults {
                return refuse(
                    parameter.span,
                    "default parameter initialisers are not allowed on entry handle or invariant",
                );
            }
            if parameter.optional {
                return refuse(
                    parameter.span,
                    "a parameter cannot be both optional and have a default initialiser",
                );
            }
        }
        local(name, span, functions)?;
        if params.iter().any(|&(existing, _)| existing == name) {
            return refuse(span, format!("the parameter {name} is declared twice"));
        }
        params.push((name, default_init));
        annotation(&parameter.type_annotation, aliases)?;
    }
    if let Some(rest) = &function.params.rest {
        return refuse(rest.span, "a rest parameter is not allowed");
    }
    return_annotation(&function.return_type, aliases)?;
    Ok(params)
}

pub(crate) fn param_binding_and_init<'a>(
    parameter: &'a FormalParameter<'a>,
) -> Option<(&'a str, Span, Option<&'a Expression<'a>>)> {
    let modified = parameter.accessibility.is_some() || parameter.readonly || parameter.r#override;
    if !parameter.decorators.is_empty() || modified {
        return None;
    }
    match &parameter.pattern {
        BindingPattern::BindingIdentifier(name) => Some((
            name.name.as_str(),
            name.span,
            parameter.initializer.as_deref(),
        )),
        BindingPattern::AssignmentPattern(assign) if parameter.initializer.is_none() => {
            match &assign.left {
                BindingPattern::BindingIdentifier(name) => {
                    Some((name.name.as_str(), name.span, Some(&assign.right)))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub(crate) fn plain_param<'a>(p: &'a FormalParameter<'a>) -> Allowed<(&'a str, Span)> {
    match param_binding_and_init(p) {
        Some((name, span, None)) => Ok((name, span)),
        _ => refuse(
            p.span,
            "a parameter must be a plain name (destructuring, defaults and modifiers are not allowed)",
        ),
    }
}

pub(crate) fn decl_is_const(kind: VariableDeclarationKind, span: Span) -> Allowed<bool> {
    match kind {
        VariableDeclarationKind::Const => Ok(true),
        VariableDeclarationKind::Let => Ok(false),
        other => refuse(span, format!("{} is not allowed", other.as_str())),
    }
}

pub(crate) fn local(name: &str, span: Span, functions: &HashMap<&str, (u32, u32)>) -> Allowed<()> {
    if name == "undefined" || name == "start" || functions.contains_key(name) {
        return refuse(
            span,
            format!("a local or a parameter may not be named {name}"),
        );
    }
    Ok(())
}

pub(crate) fn key<'a>(
    property: &'a ObjectPropertyKind<'a>,
) -> Allowed<(&'a str, Span, &'a Expression<'a>)> {
    if let ObjectPropertyKind::ObjectProperty(plain) = property
        && plain.kind == PropertyKind::Init
        && !plain.method
        && !plain.computed
        && let PropertyKey::StaticIdentifier(name) = &plain.key
    {
        self::property(name.span, &name.name)?;
        return Ok((&name.name, name.span, &plain.value));
    }
    refuse(
        property.span(),
        "only plain properties are allowed in an object literal",
    )
}
