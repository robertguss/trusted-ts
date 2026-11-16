use std::collections::{HashMap, HashSet};
use std::fmt::{self, Debug, Write};

use oxc_ast::ast::{
    BindingPattern, Expression, FormalParameter, Function, NumericLiteral, ObjectPropertyKind,
    PropertyKey, PropertyKind, TSLiteral, TSSignature, TSTupleElement, TSType, TSTypeAnnotation,
    TSTypeName,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;

pub struct Refused {
    pub at: u32,
    pub what: String,
}

pub type Allowed<T> = Result<T, Refused>;

pub fn refuse<T>(span: Span, what: impl Into<String>) -> Allowed<T> {
    Err(Refused {
        at: span.start,
        what: what.into(),
    })
}

struct Head(String);

impl Write for Head {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for letter in text.chars() {
            if !letter.is_alphanumeric() {
                return Err(fmt::Error);
            }
            self.0.push(letter);
        }
        Ok(())
    }
}

pub fn kind(node: &impl Debug) -> String {
    let mut head = Head(String::new());
    let _ = write!(head, "{node:?}");
    head.0
}

pub fn refuse_kind<T>(node: &(impl Debug + GetSpan)) -> Allowed<T> {
    refuse(node.span(), format!("{} is not allowed", kind(node)))
}

pub fn refuse_operator<T>(span: Span, operator: &str) -> Allowed<T> {
    refuse(span, format!("the operator {operator} is not allowed"))
}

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

pub fn property(span: Span, name: &str) -> Allowed<()> {
    if REFUSED_PROPERTIES.contains(&name) {
        return refuse(span, format!("the property name {name} is not allowed"));
    }
    Ok(())
}

pub fn number(literal: &NumericLiteral) -> Allowed<f64> {
    let decimal = literal.raw.is_some_and(|raw| {
        raw.bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'))
    });
    if !(decimal && literal.base.is_base_10()) {
        return refuse(
            literal.span,
            "a number that is not written in decimal form is not allowed",
        );
    }
    Ok(literal.value)
}

pub fn annotation(
    annotation: &Option<oxc_allocator::Box<TSTypeAnnotation>>,
    aliases: &HashSet<&str>,
) -> Allowed<()> {
    annotation.as_ref().map_or(Ok(()), |annotation| {
        type_of(&annotation.type_annotation, aliases)
    })
}

pub fn type_of(ty: &TSType, aliases: &HashSet<&str>) -> Allowed<()> {
    match ty {
        TSType::TSNumberKeyword(_)
        | TSType::TSStringKeyword(_)
        | TSType::TSBooleanKeyword(_)
        | TSType::TSNullKeyword(_)
        | TSType::TSUndefinedKeyword(_) => Ok(()),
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
            _ => refuse(
                reference.span,
                "a type with type arguments or a qualified name is not allowed",
            ),
        },
        TSType::TSUnionType(union) => union
            .types
            .iter()
            .try_for_each(|member| type_of(member, aliases)),
        TSType::TSTypeLiteral(literal) => {
            literal.members.iter().try_for_each(|member| match member {
                TSSignature::TSPropertySignature(property)
                    if !property.computed
                        && !property.readonly
                        && matches!(property.key, PropertyKey::StaticIdentifier(_)) =>
                {
                    annotation(&property.type_annotation, aliases)
                }
                other => refuse(
                    other.span(),
                    "only plain properties are allowed in an object type",
                ),
            })
        }
        TSType::TSArrayType(array) => type_of(&array.element_type, aliases),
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
                    plain => type_of(plain.to_ts_type(), aliases),
                })
        }
        TSType::TSParenthesizedType(inner) => type_of(&inner.type_annotation, aliases),
        other => refuse_kind(other),
    }
}

pub fn signature<'a>(
    function: &'a Function<'a>,
    aliases: &HashSet<&str>,
    functions: &HashMap<&str, (u32, u32)>,
) -> Allowed<Vec<&'a str>> {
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
    let mut names = Vec::new();
    for parameter in &function.params.items {
        let (name, span) = parameter_name(parameter)?;
        local(name, span, functions)?;
        if names.contains(&name) {
            return refuse(span, format!("the parameter {name} is declared twice"));
        }
        names.push(name);
        annotation(&parameter.type_annotation, aliases)?;
    }
    if let Some(rest) = &function.params.rest {
        return refuse(rest.span, "a rest parameter is not allowed");
    }
    annotation(&function.return_type, aliases)?;
    Ok(names)
}

fn parameter_name<'a>(parameter: &'a FormalParameter<'a>) -> Allowed<(&'a str, Span)> {
    let modified = parameter.accessibility.is_some() || parameter.readonly || parameter.r#override;
    match &parameter.pattern {
        BindingPattern::BindingIdentifier(name)
            if parameter.initializer.is_none() && parameter.decorators.is_empty() && !modified =>
        {
            Ok((name.name.as_str(), name.span))
        }
        _ => refuse(
            parameter.span,
            "a parameter must be a plain name (destructuring, defaults and modifiers are not allowed)",
        ),
    }
}

pub fn local(name: &str, span: Span, functions: &HashMap<&str, (u32, u32)>) -> Allowed<()> {
    if name == "undefined" || name == "start" || functions.contains_key(name) {
        return refuse(
            span,
            format!("a local or a parameter may not be named {name}"),
        );
    }
    Ok(())
}

pub fn key<'a>(
    property: &'a ObjectPropertyKind<'a>,
) -> Allowed<(&'a str, Span, &'a Expression<'a>)> {
    if let ObjectPropertyKind::ObjectProperty(plain) = property
        && let PropertyKey::StaticIdentifier(name) = &plain.key
        && plain.kind == PropertyKind::Init
        && !plain.method
        && !plain.computed
    {
        self::property(name.span, &name.name)?;
        return Ok((name.name.as_str(), name.span, &plain.value));
    }
    refuse(
        property.span(),
        "an object key must be a plain name (spread, methods, accessors and computed keys are not allowed)",
    )
}
