//! Shared leaf compiler diagnostics, span utilities, brand/alias AST nodes, and top-level helpers.

use std::fmt::{self, Debug, Write};

use oxc_ast::ast::{
    Declaration, Function, PropertyKey, Statement, TSInterfaceDeclaration, TSLiteral, TSSignature,
    TSType, TSTypeAliasDeclaration, TSTypeLiteral, VariableDeclaration, VariableDeclarationKind,
};
use oxc_span::{GetSpan, Span};

pub struct Refused {
    pub at: u32,
    pub what: String,
}

pub type Allowed<T> = Result<T, Refused>;

pub(crate) fn refuse<T>(span: Span, what: impl Into<String>) -> Allowed<T> {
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

pub(crate) fn kind(node: &impl Debug) -> String {
    let mut head = Head(String::new());
    let _ = write!(head, "{node:?}");
    head.0
}

pub(crate) fn refuse_kind<T>(node: &(impl Debug + GetSpan)) -> Allowed<T> {
    refuse(node.span(), format!("{} is not allowed", kind(node)))
}

pub(crate) fn refuse_operator<T>(span: Span, operator: &str) -> Allowed<T> {
    refuse(span, format!("the operator {operator} is not allowed"))
}

pub(crate) const MAX_NESTING: usize = 256;
const MAX_STEPS: usize = 512;

pub(crate) fn too_deep<T>(at: usize) -> Allowed<T> {
    refuse(Span::empty(at as u32), "the program is nested too deeply")
}

fn next_char(bytes: &[u8], mut i: usize) -> usize {
    i += 1;
    while i < bytes.len() && (bytes[i] & 0xC0) == 0x80 {
        i += 1;
    }
    i
}

pub(crate) fn nesting(source: &str) -> Allowed<()> {
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut brackets = 0usize;
    let mut steps = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' | 0x0B | 0x0C => i += 1,
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i = next_char(bytes, i);
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        i += 2;
                        break;
                    }
                    i = next_char(bytes, i);
                }
            }
            b'\'' | b'"' => {
                let quote = bytes[i];
                i += 1;
                while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            i = next_char(bytes, i);
                        }
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        break;
                    }
                    i = next_char(bytes, i);
                }
            }
            b'`' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            i = next_char(bytes, i);
                        }
                        continue;
                    }
                    if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
                        brackets += 1;
                        steps += 1;
                        if brackets > MAX_NESTING || steps > MAX_STEPS {
                            return too_deep(i + 1);
                        }
                        i += 2;
                        break;
                    }
                    if bytes[i] == b'`' {
                        i += 1;
                        break;
                    }
                    i = next_char(bytes, i);
                }
            }
            b'(' | b'[' | b'{' => {
                brackets += 1;
                steps = if bytes[i] == b'{' { 0 } else { steps + 1 };
                if brackets > MAX_NESTING || steps > MAX_STEPS {
                    return too_deep(i);
                }
                i += 1;
            }
            b')' | b']' | b'}' => {
                brackets = brackets.saturating_sub(1);
                if bytes[i] == b'}' {
                    steps = 0;
                }
                i += 1;
            }
            b';' | b',' => {
                steps = 0;
                i += 1;
            }
            b if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80 => {
                steps += 1;
                if steps > MAX_STEPS {
                    return too_deep(i);
                }
                i = next_char(bytes, i);
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric()
                        || bytes[i] == b'_'
                        || bytes[i] == b'$'
                        || bytes[i] >= 0x80)
                {
                    i = next_char(bytes, i);
                }
            }
            _ => {
                steps += 1;
                if steps > MAX_STEPS {
                    return too_deep(i);
                }
                i += 1;
            }
        }
    }
    Ok(())
}

pub(crate) fn line_col(source: &str, byte_offset: u32) -> (u32, u32) {
    let mut end = (byte_offset as usize).min(source.len());
    while end > 0 && !source.is_char_boundary(end) {
        end -= 1;
    }
    let before = &source[..end];
    let line_start = before.rfind('\n').map_or(0, |at| at + 1);
    let line = before.matches('\n').count() as u32 + 1;
    let col = before[line_start..].encode_utf16().count() as u32 + 1;
    (line, col)
}

pub(crate) fn format_refused(shown: &str, source: &str, refused: Refused) -> String {
    let (line, col) = line_col(source, refused.at);
    format!("{shown}:{line}:{col}: {}", refused.what)
}

pub(crate) fn unwrap_parens<'a>(mut ty: &'a TSType<'a>) -> &'a TSType<'a> {
    while let TSType::TSParenthesizedType(paren) = ty {
        ty = &paren.type_annotation;
    }
    ty
}

pub(crate) fn label_brand<'a>(literal: &'a TSTypeLiteral<'a>) -> Allowed<Option<&'a str>> {
    if let [TSSignature::TSPropertySignature(property)] = literal.members.as_slice()
        && !property.computed
        && property.readonly
        && matches!(&property.key, PropertyKey::StaticIdentifier(id) if id.name == "__label")
    {
        let (true, Some(annotation)) = (property.optional, &property.type_annotation) else {
            return refuse(
                property.span,
                "a __label brand must write readonly __label?: \"<tag>\"",
            );
        };
        if let TSType::TSLiteralType(lit) = unwrap_parens(&annotation.type_annotation)
            && let TSLiteral::StringLiteral(tag) = &lit.literal
            && let Some(text) = tag.value.as_str()
            && !text.is_empty()
        {
            return Ok(Some(text));
        }
        return refuse(
            property.span,
            "a __label brand must hold one non-empty string literal",
        );
    }
    Ok(None)
}

#[derive(Clone, Copy)]
pub enum AliasTarget<'a> {
    Type(&'a TSType<'a>),
    Interface(&'a TSInterfaceDeclaration<'a>),
}

impl<'a> AliasTarget<'a> {
    pub(crate) fn ptr_eq(self, other: Self) -> bool {
        match (self, other) {
            (AliasTarget::Type(a), AliasTarget::Type(b)) => std::ptr::eq(a, b),
            (AliasTarget::Interface(a), AliasTarget::Interface(b)) => std::ptr::eq(a, b),
            _ => false,
        }
    }
}

#[derive(Clone, Copy)]
pub enum AliasEntry<'a> {
    Defined {
        module: usize,
        target: AliasTarget<'a>,
    },
    Duplicate,
}

#[derive(Clone, Copy)]
pub(crate) enum ResolvedNode<'a> {
    Type(&'a TSType<'a>),
    Interface(&'a TSInterfaceDeclaration<'a>),
}

impl<'a> ResolvedNode<'a> {
    pub(crate) fn ptr_key(self) -> usize {
        match self {
            ResolvedNode::Type(t) => t as *const TSType<'a> as usize,
            ResolvedNode::Interface(iface) => iface as *const TSInterfaceDeclaration<'a> as usize,
        }
    }

    pub(crate) fn span(self) -> Span {
        match self {
            ResolvedNode::Type(t) => t.span(),
            ResolvedNode::Interface(iface) => iface.body.span,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum SynthField<'a> {
    LiteralStr(&'static str),
    AnyString,
    AstType(usize, &'a TSType<'a>),
}

pub(crate) struct SynthEnvelope<'a> {
    pub span: Span,
    pub fields: Vec<(&'a str, bool, SynthField<'a>)>,
}

pub(crate) fn top_function<'a>(statement: &'a Statement<'a>) -> Option<(&'a Function<'a>, bool)> {
    match statement {
        Statement::FunctionDeclaration(function) => Some((function, false)),
        Statement::ExportDeclaration(export) => match &export.declaration {
            Declaration::FunctionDeclaration(function) => Some((function, true)),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn top_type_alias<'a>(
    statement: &'a Statement<'a>,
) -> Option<(&'a TSTypeAliasDeclaration<'a>, bool)> {
    match statement {
        Statement::TSTypeAliasDeclaration(alias) => Some((alias, false)),
        Statement::ExportDeclaration(export) => match &export.declaration {
            Declaration::TSTypeAliasDeclaration(alias) => Some((alias, true)),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn top_interface<'a>(
    statement: &'a Statement<'a>,
) -> Option<(&'a TSInterfaceDeclaration<'a>, bool)> {
    match statement {
        Statement::TSInterfaceDeclaration(iface) => Some((iface, false)),
        Statement::ExportDeclaration(export) => match &export.declaration {
            Declaration::TSInterfaceDeclaration(iface) => Some((iface, true)),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn top_var_decl<'a>(
    statement: &'a Statement<'a>,
) -> Option<(&'a VariableDeclaration<'a>, bool)> {
    match statement {
        Statement::VariableDeclaration(v)
            if !v.declare && v.kind == VariableDeclarationKind::Const =>
        {
            Some((v, false))
        }
        Statement::ExportDeclaration(export) => match &export.declaration {
            Declaration::VariableDeclaration(v)
                if !v.declare && v.kind == VariableDeclarationKind::Const =>
            {
                Some((v, true))
            }
            _ => None,
        },
        _ => None,
    }
}
