use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    BindingPattern, FormalParameter, Function, PropertyKey, TSFunctionType, TSInterfaceDeclaration,
    TSLiteral, TSMethodSignatureKind, TSSignature, TSTupleElement, TSType, TSTypeName,
};
use oxc_span::{GetSpan, Span};

use super::allow::{self, Allowed, refuse};
use super::message::{self, AliasEntry, AliasTarget};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum CapOp {
    Ask,
    Peer,
    Http,
    Timer,
}

impl CapOp {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ask" => Some(Self::Ask),
            "peer" => Some(Self::Peer),
            "http" => Some(Self::Http),
            "timer" => Some(Self::Timer),
            _ => None,
        }
    }

    pub fn envelope_from(self) -> &'static str {
        match self {
            Self::Ask => "box",
            Self::Peer => "peer",
            Self::Http => "http",
            Self::Timer => "timer",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Peer => "peer",
            Self::Http => "http",
            Self::Timer => "timer",
        }
    }

    pub fn arity(self) -> usize {
        match self {
            Self::Ask => 3,
            Self::Peer => 2,
            Self::Http | Self::Timer => 1,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum SynthField<'a> {
    LiteralStr(&'static str),
    AnyString,
    AstType(usize, &'a TSType<'a>),
}

pub(super) struct SynthEnvelope<'a> {
    pub span: Span,
    pub fields: Vec<(&'a str, bool, SynthField<'a>)>,
}

#[derive(Default)]
pub(super) struct CapsInfo<'a> {
    pub param_names: Vec<&'a str>,
    pub caps_name: Option<&'a str>,
    pub caps_ops: BTreeSet<CapOp>,
    pub ask_err_keys: Vec<&'a str>,
    pub envelopes: Vec<SynthEnvelope<'a>>,
}

#[derive(Clone, Copy)]
enum FlatNode<'a> {
    Type(usize, &'a TSType<'a>),
    Iface(usize, &'a TSInterfaceDeclaration<'a>),
}

type FlatProp<'a> = (usize, &'a str, bool, &'a TSType<'a>);

fn node_props<'a>(
    item: FlatNode<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    err_span: Span,
    err_msg: &str,
) -> Allowed<(Span, Vec<FlatProp<'a>>)> {
    match item {
        FlatNode::Type(m, TSType::TSTypeLiteral(lit)) => Ok((
            lit.span,
            message::object_props(lit)?
                .into_iter()
                .map(|(k, o, t)| (m, k, o, t))
                .collect(),
        )),
        FlatNode::Iface(m, iface) => Ok((
            iface.body.span,
            message::flatten_interface_props(m, iface, aliases, 0)?,
        )),
        _ => refuse(err_span, err_msg.to_string()),
    }
}

pub(super) fn collect_caps_aliases<'a>(
    entry_mod: usize,
    handle: &'a Function<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> HashSet<(usize, &'a str)> {
    let mut out = HashSet::new();
    let Some(caps_param) = handle.params.items.get(2) else {
        return out;
    };
    let Some(ann) = &caps_param.type_annotation else {
        return out;
    };
    mark_caps_ty(entry_mod, &ann.type_annotation, aliases, &mut out, 0);
    out
}

fn mark_caps_sigs<'a>(
    mod_id: usize,
    sigs: &'a [TSSignature<'a>],
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    seen: &mut HashSet<(usize, &'a str)>,
    depth: usize,
) {
    for sig in sigs {
        match sig {
            TSSignature::TSPropertySignature(ps) => {
                if let Some(pa) = &ps.type_annotation {
                    mark_caps_ty(mod_id, &pa.type_annotation, aliases, seen, depth + 1);
                }
            }
            TSSignature::TSMethodSignature(ms) => {
                if let Some(ra) = &ms.return_type {
                    mark_caps_ty(mod_id, &ra.type_annotation, aliases, seen, depth + 1);
                }
            }
            _ => {}
        }
    }
}

fn mark_caps_target<'a>(
    mod_id: usize,
    target: AliasTarget<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    seen: &mut HashSet<(usize, &'a str)>,
    depth: usize,
) {
    if depth > 64 {
        return;
    }
    match target {
        AliasTarget::Type(t) => mark_caps_ty(mod_id, t, aliases, seen, depth + 1),
        AliasTarget::Interface(iface) => {
            for h in &iface.extends {
                if h.type_arguments.is_none()
                    && let TSTypeName::IdentifierReference(pid) = &h.type_name
                {
                    mark_caps_ref(mod_id, pid.name.as_str(), aliases, seen, depth + 1);
                }
            }
            mark_caps_sigs(mod_id, &iface.body.body, aliases, seen, depth);
        }
    }
}

fn mark_caps_ref<'a>(
    mod_id: usize,
    name: &'a str,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    seen: &mut HashSet<(usize, &'a str)>,
    depth: usize,
) {
    if let Some(AliasEntry::Defined {
        module: nm,
        target: nt,
    }) = aliases[mod_id].get(name)
        && is_cap_bearing_target(*nm, *nt, aliases, 0)
        && seen.insert((*nm, name))
    {
        mark_caps_target(*nm, *nt, aliases, seen, depth);
    }
}

fn mark_caps_ty<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    seen: &mut HashSet<(usize, &'a str)>,
    depth: usize,
) {
    if depth > 64 {
        return;
    }
    match ty {
        TSType::TSParenthesizedType(p) => {
            mark_caps_ty(mod_id, &p.type_annotation, aliases, seen, depth + 1);
        }
        TSType::TSUnionType(u) => {
            for m in &u.types {
                mark_caps_ty(mod_id, m, aliases, seen, depth + 1);
            }
        }
        TSType::TSTypeReference(r) if r.type_arguments.is_none() => {
            if let TSTypeName::IdentifierReference(id) = &r.type_name {
                mark_caps_ref(mod_id, id.name.as_str(), aliases, seen, depth + 1);
            }
        }
        TSType::TSTypeLiteral(lit) => mark_caps_sigs(mod_id, &lit.members, aliases, seen, depth),
        TSType::TSFunctionType(f) => {
            mark_caps_ty(
                mod_id,
                &f.return_type.type_annotation,
                aliases,
                seen,
                depth + 1,
            );
        }
        _ => {}
    }
}

fn is_cap_bearing_target<'a>(
    mod_id: usize,
    target: AliasTarget<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    depth: usize,
) -> bool {
    if depth > 32 {
        return false;
    }
    match target {
        AliasTarget::Interface(iface) => {
            (iface.extends.is_empty() && iface.body.body.is_empty())
                || (!iface.body.body.is_empty()
                    && sigs_have_cap(mod_id, &iface.body.body, aliases, depth + 1))
                || iface.extends.iter().any(|h| {
                    h.type_arguments.is_none()
                        && matches!(&h.type_name, TSTypeName::IdentifierReference(pid)
                            if matches!(aliases[mod_id].get(pid.name.as_str()),
                                Some(AliasEntry::Defined { module: pm, target: pt })
                                if is_cap_bearing_target(*pm, *pt, aliases, depth + 1)))
                })
        }
        AliasTarget::Type(t) => ty_has_cap(mod_id, t, aliases, depth + 1),
    }
}

fn sigs_have_cap<'a>(
    mod_id: usize,
    sigs: &'a [TSSignature<'a>],
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    depth: usize,
) -> bool {
    sigs.is_empty()
        || sigs.iter().any(|s| match s {
            TSSignature::TSMethodSignature(_) => true,
            TSSignature::TSPropertySignature(p) => p
                .type_annotation
                .as_ref()
                .is_some_and(|a| ty_has_cap(mod_id, &a.type_annotation, aliases, depth + 1)),
            _ => true,
        })
}

fn ty_has_cap<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    depth: usize,
) -> bool {
    if depth > 32 {
        return false;
    }
    match ty {
        TSType::TSParenthesizedType(p) => {
            ty_has_cap(mod_id, &p.type_annotation, aliases, depth + 1)
        }
        TSType::TSFunctionType(_) => true,
        TSType::TSTypeLiteral(lit) => sigs_have_cap(mod_id, &lit.members, aliases, depth + 1),
        TSType::TSTypeReference(r) => match &r.type_name {
            TSTypeName::IdentifierReference(id) if id.name == "Promise" => true,
            TSTypeName::IdentifierReference(id) if r.type_arguments.is_none() => aliases[mod_id]
                .get(id.name.as_str())
                .is_some_and(|e| match *e {
                    AliasEntry::Defined {
                        module: nm,
                        target: nt,
                    } => is_cap_bearing_target(nm, nt, aliases, depth + 1),
                    AliasEntry::Duplicate => false,
                }),
            _ => false,
        },
        TSType::TSUnionType(u) => u
            .types
            .iter()
            .any(|m| ty_has_cap(mod_id, m, aliases, depth + 1)),
        _ => false,
    }
}

fn flatten_any<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    seen: &mut HashSet<(usize, &'a str)>,
    path: &mut Vec<(usize, &'a str)>,
    out: &mut Vec<FlatNode<'a>>,
    depth: usize,
) -> Allowed<()> {
    if depth > allow::MAX_NESTING {
        return allow::too_deep(ty.span().start as usize);
    }
    match ty {
        TSType::TSParenthesizedType(p) => flatten_any(
            mod_id,
            &p.type_annotation,
            aliases,
            seen,
            path,
            out,
            depth + 1,
        ),
        TSType::TSUnionType(u) => {
            for m in &u.types {
                flatten_any(mod_id, m, aliases, seen, path, out, depth + 1)?;
            }
            Ok(())
        }
        TSType::TSIntersectionType(inter) => {
            if inter.types.len() < 2 {
                return refuse(inter.span, "only __label brand intersections are allowed");
            }
            for rhs in &inter.types[1..] {
                message::verify_brand_rhs(mod_id, rhs, aliases, path, depth + 1)?;
            }
            flatten_any(mod_id, &inter.types[0], aliases, seen, path, out, depth + 1)
        }
        TSType::TSTypeReference(r) if r.type_arguments.is_none() => {
            let TSTypeName::IdentifierReference(id) = &r.type_name else {
                return refuse(r.span, "this type reference is not allowed");
            };
            let name = id.name.as_str();
            let Some(entry) = aliases[mod_id].get(name) else {
                return refuse(id.span, format!("the type {name} is not a declared alias"));
            };
            let AliasEntry::Defined {
                module: next_mod,
                target,
            } = *entry
            else {
                return refuse(id.span, format!("the type {name} is declared twice"));
            };
            let key = (next_mod, name);
            if path.contains(&key) {
                return refuse(r.span, format!("the type {name} stands for itself"));
            }
            if !seen.insert(key) {
                return Ok(());
            }
            match target {
                AliasTarget::Type(t) => {
                    path.push(key);
                    let res = flatten_any(next_mod, t, aliases, seen, path, out, depth + 1);
                    path.pop();
                    res
                }
                AliasTarget::Interface(b) => {
                    out.push(FlatNode::Iface(next_mod, b));
                    Ok(())
                }
            }
        }
        other => {
            out.push(FlatNode::Type(mod_id, other));
            Ok(())
        }
    }
}

fn flat_members<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> Allowed<Vec<FlatNode<'a>>> {
    let mut out = Vec::new();
    flatten_any(
        mod_id,
        ty,
        aliases,
        &mut HashSet::new(),
        &mut Vec::new(),
        &mut out,
        0,
    )?;
    Ok(out)
}

fn is_string_or_lit<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> Allowed<bool> {
    let list = flat_members(mod_id, ty, aliases)?;
    Ok(!list.is_empty()
        && list.iter().all(|m| match m {
            FlatNode::Type(_, TSType::TSStringKeyword(_)) => true,
            FlatNode::Type(_, TSType::TSLiteralType(l)) => {
                matches!(l.literal, TSLiteral::StringLiteral(_))
            }
            _ => false,
        }))
}

fn is_number_or_lit<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> Allowed<bool> {
    let list = flat_members(mod_id, ty, aliases)?;
    if list.is_empty() {
        return Ok(false);
    }
    for m in list {
        match m {
            FlatNode::Type(_, TSType::TSNumberKeyword(_)) => {}
            FlatNode::Type(_, TSType::TSLiteralType(lit)) => {
                if !matches!(
                    &lit.literal,
                    TSLiteral::NumericLiteral(_) | TSLiteral::UnaryExpression(_)
                ) || !matches!(
                    message::literal_of(&lit.literal)?,
                    tts_kernel::message::Literal::Number(_)
                ) {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

fn promise_inner<'a>(ty: &'a TSType<'a>) -> Option<&'a TSType<'a>> {
    let mut inner = ty;
    while let TSType::TSParenthesizedType(p) = inner {
        inner = &p.type_annotation;
    }
    let TSType::TSTypeReference(r) = inner else {
        return None;
    };
    let TSTypeName::IdentifierReference(id) = &r.type_name else {
        return None;
    };
    let args = r.type_arguments.as_ref()?;
    (id.name == "Promise" && args.params.len() == 1).then(|| &args.params[0])
}

fn check_crossing_shape<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    visited: &mut HashSet<(usize, usize)>,
    depth: usize,
) -> Allowed<()> {
    if depth > allow::MAX_NESTING {
        return allow::too_deep(ty.span().start as usize);
    }
    let key = (mod_id, ty as *const TSType<'a> as usize);
    if !visited.insert(key) {
        return Ok(());
    }
    for item in flat_members(mod_id, ty, aliases)? {
        match item {
            FlatNode::Type(
                _,
                TSType::TSNumberKeyword(_)
                | TSType::TSStringKeyword(_)
                | TSType::TSBooleanKeyword(_)
                | TSType::TSNullKeyword(_)
                | TSType::TSUndefinedKeyword(_),
            ) => {}
            FlatNode::Type(_, TSType::TSLiteralType(lit)) => {
                let _ = message::literal_of(&lit.literal)?;
            }
            FlatNode::Type(m, TSType::TSArrayType(arr)) => {
                check_crossing_shape(m, &arr.element_type, aliases, visited, depth + 1)?;
            }
            FlatNode::Type(m, TSType::TSTupleType(tup)) => {
                for el in &tup.element_types {
                    match el {
                        TSTupleElement::TSOptionalType(_)
                        | TSTupleElement::TSRestType(_)
                        | TSTupleElement::TSNamedTupleMember(_) => {
                            return refuse(
                                el.span(),
                                "only plain elements are allowed in a tuple type",
                            );
                        }
                        plain => {
                            check_crossing_shape(
                                m,
                                plain.to_ts_type(),
                                aliases,
                                visited,
                                depth + 1,
                            )?;
                        }
                    }
                }
            }
            FlatNode::Type(m, TSType::TSTypeLiteral(lit)) => {
                for (_, _, fty) in message::object_props(lit)? {
                    check_crossing_shape(m, fty, aliases, visited, depth + 1)?;
                }
            }
            FlatNode::Iface(m, iface) => {
                let ikey = (m, iface as *const TSInterfaceDeclaration<'a> as usize);
                if visited.insert(ikey) {
                    for (pm, _, _, fty) in
                        message::flatten_interface_props(m, iface, aliases, depth + 1)?
                    {
                        check_crossing_shape(pm, fty, aliases, visited, depth + 1)?;
                    }
                }
            }
            FlatNode::Type(_, TSType::TSTypeReference(r)) => {
                return refuse(
                    r.span,
                    "Map, Promise and generic types are not allowed in a crossing type",
                );
            }
            FlatNode::Type(_, TSType::TSFunctionType(f)) => {
                return refuse(f.span, "function types are not allowed in a message type");
            }
            FlatNode::Type(_, other) => {
                return refuse(other.span(), "this type is not allowed in a message type");
            }
        }
    }
    Ok(())
}

fn check_no_unknown<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    visited: &mut HashSet<(usize, usize)>,
    depth: usize,
) -> Allowed<()> {
    if depth > allow::MAX_NESTING {
        return allow::too_deep(ty.span().start as usize);
    }
    let key = (mod_id, ty as *const TSType<'a> as usize);
    if !visited.insert(key) {
        return Ok(());
    }
    for item in flat_members(mod_id, ty, aliases)? {
        match item {
            FlatNode::Type(_, TSType::TSUnknownKeyword(u)) => {
                return refuse(
                    u.span,
                    "unknown is not allowed in Caps capability signatures",
                );
            }
            FlatNode::Type(m, TSType::TSArrayType(arr)) => {
                check_no_unknown(m, &arr.element_type, aliases, visited, depth + 1)?;
            }
            FlatNode::Type(m, TSType::TSTupleType(tup)) => {
                for el in &tup.element_types {
                    if !matches!(
                        el,
                        TSTupleElement::TSOptionalType(_)
                            | TSTupleElement::TSRestType(_)
                            | TSTupleElement::TSNamedTupleMember(_)
                    ) {
                        check_no_unknown(m, el.to_ts_type(), aliases, visited, depth + 1)?;
                    }
                }
            }
            FlatNode::Type(m, TSType::TSTypeLiteral(lit)) => {
                if allow::label_brand(lit)?.is_none() {
                    for (_, _, fty) in message::object_props(lit)? {
                        check_no_unknown(m, fty, aliases, visited, depth + 1)?;
                    }
                }
            }
            FlatNode::Iface(m, iface) => {
                let ikey = (m, iface as *const TSInterfaceDeclaration<'a> as usize);
                if visited.insert(ikey) {
                    for (pm, _, _, fty) in
                        message::flatten_interface_props(m, iface, aliases, depth + 1)?
                    {
                        check_no_unknown(pm, fty, aliases, visited, depth + 1)?;
                    }
                }
            }
            FlatNode::Type(m, TSType::TSTypeReference(r)) => {
                if let Some(args) = &r.type_arguments {
                    for arg in &args.params {
                        check_no_unknown(m, arg, aliases, visited, depth + 1)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn plain_param<'a>(p: &'a FormalParameter<'a>) -> Allowed<(&'a str, Span)> {
    let modified = p.accessibility.is_some() || p.readonly || p.r#override;
    match &p.pattern {
        BindingPattern::BindingIdentifier(id)
            if p.initializer.is_none() && p.decorators.is_empty() && !modified =>
        {
            Ok((id.name.as_str(), id.span))
        }
        _ => refuse(
            p.span,
            "a parameter must be a plain name (destructuring, defaults and modifiers are not allowed)",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn validate_async_handle<'a>(
    sources: &[&'a str],
    entry_mod: usize,
    function: &'a Function<'a>,
    local_types: &[HashSet<&'a str>],
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    functions: &HashMap<&'a str, (u32, u32)>,
    caps_aliases: &HashSet<(usize, &'a str)>,
    names: &mut tts_kernel::names::Names,
) -> Allowed<CapsInfo<'a>> {
    if function.generator
        || function.declare
        || function.type_parameters.is_some()
        || function.this_param.is_some()
        || function.body.is_none()
    {
        return refuse(
            function.span,
            "generators, generics, this parameters and overloads are not allowed",
        );
    }
    if let Some(rest) = &function.params.rest {
        return refuse(rest.span, "a rest parameter is not allowed");
    }
    if function.params.items.len() > 3 {
        return refuse(
            function.params.span,
            "async handle may declare at most three parameters",
        );
    }

    let mut param_names = Vec::new();
    for (idx, p) in function.params.items.iter().enumerate() {
        let (pname, pspan) = plain_param(p)?;
        allow::local(pname, pspan, functions)?;
        if param_names.contains(&pname) {
            return refuse(pspan, format!("the parameter {pname} is declared twice"));
        }
        param_names.push(pname);
        if idx < 2 {
            allow::annotation_non_caps(
                &p.type_annotation,
                &local_types[entry_mod],
                entry_mod,
                aliases,
                caps_aliases,
            )?;
            if let Some(ann) = &p.type_annotation {
                message::check_type_brands(entry_mod, &ann.type_annotation, aliases, false, 0)?;
            }
        }
    }

    if let Some(ret) = &function.return_type {
        let Some(inner_ty) = promise_inner(&ret.type_annotation) else {
            return refuse(ret.span, "return type of async handle must be Promise<T>");
        };
        allow::type_non_caps(
            inner_ty,
            &local_types[entry_mod],
            entry_mod,
            aliases,
            caps_aliases,
        )?;
        message::check_type_brands(entry_mod, inner_ty, aliases, false, 0)?;
    }

    let mut info = CapsInfo {
        param_names,
        ..CapsInfo::default()
    };
    let Some(caps_param) = function.params.items.get(2) else {
        return Ok(info);
    };
    let (cname, _) = plain_param(caps_param)?;
    let Some(caps_ann) = &caps_param.type_annotation else {
        return refuse(
            caps_param.span,
            "the caps parameter of async handle has no type",
        );
    };
    info.caps_name = Some(cname);

    let caps_flat = flat_members(entry_mod, &caps_ann.type_annotation, aliases)?;
    let sigs: Vec<(usize, &'a TSSignature<'a>)> = match caps_flat.as_slice() {
        [FlatNode::Type(m, TSType::TSTypeLiteral(lit))] => {
            if allow::label_brand(lit)?.is_some() {
                return refuse(lit.span, "Caps must be an interface or object type");
            }
            lit.members.iter().map(|s| (*m, s)).collect()
        }
        [FlatNode::Iface(m, iface)] => message::flatten_interface_sigs(*m, iface, aliases, 0)?,
        _ => return refuse(caps_ann.span, "Caps must be an interface or object type"),
    };
    if sigs.is_empty() {
        return refuse(caps_ann.span, "Caps must declare at least one capability");
    }

    let mut seen_keys = HashSet::new();
    for (smod, member) in sigs {
        validate_cap_member(
            sources,
            smod,
            member,
            local_types,
            aliases,
            caps_aliases,
            names,
            &mut seen_keys,
            &mut info,
        )?;
    }
    Ok(info)
}

#[allow(clippy::too_many_arguments)]
fn validate_cap_member<'a>(
    sources: &[&'a str],
    caps_mod: usize,
    member: &'a TSSignature<'a>,
    local_types: &[HashSet<&'a str>],
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    caps_aliases: &HashSet<(usize, &'a str)>,
    names: &mut tts_kernel::names::Names,
    seen_keys: &mut HashSet<&'a str>,
    info: &mut CapsInfo<'a>,
) -> Allowed<()> {
    let (op_name, span, optional, sig_mod, params, ret_ty): (
        &'a str,
        Span,
        bool,
        usize,
        &'a [FormalParameter<'a>],
        &'a TSType<'a>,
    ) = match member {
        TSSignature::TSMethodSignature(m) => {
            if m.computed
                || m.kind != TSMethodSignatureKind::Method
                || m.type_parameters.is_some()
                || m.this_param.is_some()
                || m.params.rest.is_some()
            {
                return refuse(m.span, "Caps capability must be a plain method signature");
            }
            let PropertyKey::StaticIdentifier(id) = &m.key else {
                return refuse(m.span, "Caps capability must have a plain identifier name");
            };
            let Some(ret) = &m.return_type else {
                return refuse(m.span, format!("the key {} has no type", id.name));
            };
            (
                id.name.as_str(),
                m.span,
                m.optional,
                caps_mod,
                &m.params.items,
                &ret.type_annotation,
            )
        }
        TSSignature::TSPropertySignature(p) => {
            if p.computed {
                return refuse(p.span, "Caps capability must have a plain identifier name");
            }
            let PropertyKey::StaticIdentifier(id) = &p.key else {
                return refuse(p.span, "Caps capability must have a plain identifier name");
            };
            if p.readonly && id.name == "__label" {
                return refuse(
                    p.span,
                    "a __label brand must hold one non-empty string literal",
                );
            }
            let Some(ann) = &p.type_annotation else {
                return refuse(p.span, format!("the key {} has no type", id.name));
            };
            let fn_list = flat_members(caps_mod, &ann.type_annotation, aliases)?;
            let [FlatNode::Type(fm, TSType::TSFunctionType(f))]: &[FlatNode<'a>] =
                fn_list.as_slice()
            else {
                let kname = id.name.as_str();
                if CapOp::parse(kname).is_none() {
                    return refuse(p.span, format!("{kname} is not a valid Caps capability"));
                }
                return refuse(
                    p.span,
                    format!("Caps capability {kname} must be a method or function signature"),
                );
            };
            let f: &'a TSFunctionType<'a> = f;
            if f.type_parameters.is_some() || f.this_param.is_some() || f.params.rest.is_some() {
                return refuse(
                    f.span,
                    "Caps capability function type may not use generics or rest",
                );
            }
            (
                id.name.as_str(),
                p.span,
                p.optional,
                *fm,
                &f.params.items,
                &f.return_type.type_annotation,
            )
        }
        other => {
            return refuse(
                other.span(),
                "Caps capability must be a method or function signature",
            );
        }
    };

    if !seen_keys.insert(op_name) {
        return refuse(span, format!("the key {op_name} is declared twice"));
    }
    let Some(cap_op) = CapOp::parse(op_name) else {
        return refuse(span, format!("{op_name} is not a valid Caps capability"));
    };
    if optional {
        return refuse(
            span,
            format!("Caps capability {op_name} may not be optional"),
        );
    }

    let mut seen_pnames = HashSet::new();
    let mut param_tys = Vec::with_capacity(params.len());
    for p in params {
        let (pname, pspan) = plain_param(p)?;
        if !seen_pnames.insert(pname) {
            return refuse(pspan, format!("the parameter {pname} is declared twice"));
        }
        if p.optional || p.type_annotation.is_none() {
            return refuse(
                p.span,
                format!("parameter {pname} of Caps.{op_name} must be required and typed"),
            );
        }
        let pty = &p.type_annotation.as_ref().unwrap().type_annotation;
        allow::type_non_caps(pty, &local_types[sig_mod], sig_mod, aliases, caps_aliases)?;
        check_no_unknown(sig_mod, pty, aliases, &mut HashSet::new(), 0)?;
        message::check_type_brands(sig_mod, pty, aliases, false, 0)?;
        param_tys.push(pty);
    }

    match cap_op {
        CapOp::Ask => {
            if param_tys.len() != 3 {
                return refuse(span, "Caps.ask must take (box, fn, args)");
            }
            if !is_string_or_lit(sig_mod, param_tys[0], aliases)?
                || !is_string_or_lit(sig_mod, param_tys[1], aliases)?
            {
                return refuse(
                    span,
                    "Caps.ask box and fn parameters must be string or string literals",
                );
            }
            let args_list = flat_members(sig_mod, param_tys[2], aliases)?;
            if args_list.is_empty()
                || !args_list.iter().all(|m| {
                    matches!(
                        m,
                        FlatNode::Type(_, TSType::TSArrayType(_) | TSType::TSTupleType(_))
                    )
                })
            {
                return refuse(
                    param_tys[2].span(),
                    "Caps.ask args parameter must be a tuple or array type",
                );
            }
            check_crossing_shape(sig_mod, param_tys[2], aliases, &mut HashSet::new(), 0)?;
        }
        CapOp::Peer => {
            if param_tys.len() != 2 {
                return refuse(span, "Caps.peer must take (to, msg)");
            }
            if !is_string_or_lit(sig_mod, param_tys[0], aliases)? {
                return refuse(
                    param_tys[0].span(),
                    "Caps.peer to parameter must be string or string literals",
                );
            }
            message::validate_crossing_type(sources, sig_mod, param_tys[1], aliases, names)?;
        }
        CapOp::Http => {
            const HTTP_KEYS: &[&str] = &[
                "origin", "method", "path", "headers", "body", "json", "parse",
            ];
            if param_tys.len() != 1 {
                return refuse(span, "Caps.http must take (req)");
            }
            let req_list = flat_members(sig_mod, param_tys[0], aliases)?;
            if req_list.is_empty() {
                return refuse(
                    param_tys[0].span(),
                    "Caps.http req parameter must be an object type",
                );
            }
            for &item in &req_list {
                let (_, props) = node_props(
                    item,
                    aliases,
                    param_tys[0].span(),
                    "Caps.http req parameter must be an object type",
                )?;
                for req_key in ["origin", "method", "path"] {
                    let ok = props
                        .iter()
                        .find(|&&(_, k, opt, _)| k == req_key && !opt)
                        .map(|&(pm, _, _, kt)| is_string_or_lit(pm, kt, aliases))
                        .transpose()?
                        .unwrap_or(false);
                    if !ok {
                        return refuse(
                            param_tys[0].span(),
                            format!("Caps.http req requires string field {req_key}"),
                        );
                    }
                }
                for &(_, k, _, _) in &props {
                    if !HTTP_KEYS.contains(&k) {
                        return refuse(
                            param_tys[0].span(),
                            format!("Caps.http req field {k} is not allowed"),
                        );
                    }
                }
            }
            check_crossing_shape(sig_mod, param_tys[0], aliases, &mut HashSet::new(), 0)?;
        }
        CapOp::Timer => {
            if param_tys.len() != 1 || !is_number_or_lit(sig_mod, param_tys[0], aliases)? {
                return refuse(span, "Caps.timer must take (afterMs: number)");
            }
        }
    }

    let ret_list = flat_members(sig_mod, ret_ty, aliases)?;
    let [FlatNode::Type(pm, pr_ty)] = ret_list.as_slice() else {
        return refuse(
            ret_ty.span(),
            format!("Caps.{op_name} must return Promise<Ans>"),
        );
    };
    let Some(ans_ty) = promise_inner(pr_ty) else {
        return refuse(
            ret_ty.span(),
            format!("Caps.{op_name} must return Promise<Ans>"),
        );
    };
    allow::type_non_caps(ans_ty, &local_types[*pm], *pm, aliases, caps_aliases)?;
    check_no_unknown(*pm, ans_ty, aliases, &mut HashSet::new(), 0)?;
    message::check_type_brands(*pm, ans_ty, aliases, false, 0)?;

    let ans_members = flat_members(*pm, ans_ty, aliases)?;
    if ans_members.is_empty() {
        return refuse(
            ans_ty.span(),
            format!("Caps.{op_name} answer type is empty"),
        );
    }
    info.caps_ops.insert(cap_op);
    let from_lit = SynthField::LiteralStr(cap_op.envelope_from());

    for ans in ans_members {
        let err_sp = match ans {
            FlatNode::Type(_, t) => t.span(),
            FlatNode::Iface(_, i) => i.span,
        };
        let (aspan, props) = node_props(
            ans,
            aliases,
            err_sp,
            &format!("Caps.{op_name} answer member must be an object type"),
        )?;
        if let [(am, "ok", false, ok_ty)] = props.as_slice() {
            if cap_op == CapOp::Timer {
                let ok_flat = flat_members(*am, ok_ty, aliases)?;
                let is_true = matches!(
                    ok_flat.as_slice(),
                    [FlatNode::Type(_, TSType::TSLiteralType(lit))]
                        if matches!(&lit.literal, TSLiteral::BooleanLiteral(b) if b.value)
                );
                if !is_true {
                    return refuse(aspan, "Caps.timer ok member must be { ok: true }");
                }
                info.envelopes.push(SynthEnvelope {
                    span: aspan,
                    fields: vec![
                        ("from", false, from_lit),
                        ("tag", false, SynthField::AnyString),
                    ],
                });
            } else {
                check_crossing_shape(*am, ok_ty, aliases, &mut HashSet::new(), 0)?;
                info.envelopes.push(SynthEnvelope {
                    span: aspan,
                    fields: vec![
                        ("from", false, from_lit),
                        ("tag", false, SynthField::AnyString),
                        ("ok", false, SynthField::AstType(*am, ok_ty)),
                    ],
                });
            }
        } else if props.iter().any(|&(_, k, opt, _)| k == "error" && !opt) {
            for &(pm, k, _, kty) in &props {
                let allowed_key = match cap_op {
                    CapOp::Ask => matches!(k, "error" | "code" | "text"),
                    _ => k == "error",
                };
                if !allowed_key || !is_string_or_lit(pm, kty, aliases)? {
                    return refuse(
                        aspan,
                        format!("Caps.{op_name} error member has invalid key {k}"),
                    );
                }
                if cap_op == CapOp::Ask && !info.ask_err_keys.contains(&k) {
                    info.ask_err_keys.push(k);
                }
            }
            let mut env_fields = vec![
                ("from", false, from_lit),
                ("tag", false, SynthField::AnyString),
            ];
            for (pm, k, opt, kty) in props {
                env_fields.push((k, opt, SynthField::AstType(pm, kty)));
            }
            info.envelopes.push(SynthEnvelope {
                span: aspan,
                fields: env_fields,
            });
        } else {
            return refuse(
                aspan,
                format!("Caps.{op_name} answer member must be an ok or error object"),
            );
        }
    }
    Ok(())
}
