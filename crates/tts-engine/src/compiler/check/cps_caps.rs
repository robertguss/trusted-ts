use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    Function, PropertyKey, TSInterfaceDeclaration, TSLiteral, TSMethodSignatureKind, TSSignature,
    TSType, TSTypeName,
};
use oxc_span::{GetSpan, Span};
use tts_kernel::bytecode::CAPS_FROM;

use super::super::diag::{
    AliasEntry, AliasTarget, Allowed, MAX_NESTING, ResolvedNode, SynthEnvelope, SynthField,
    label_brand, plain_tuple_elem, refuse, too_deep,
};
use super::allow;
use super::message;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum CapOp {
    Ask,
    Peer,
    Http,
    Timer,
    Kv,
    Crypto,
}

const CAP_TABLE: [(CapOp, &str, usize); 6] = [
    (CapOp::Ask, "ask", 3),
    (CapOp::Peer, "peer", 2),
    (CapOp::Http, "http", 1),
    (CapOp::Timer, "timer", 1),
    (CapOp::Kv, "kv", 1),
    (CapOp::Crypto, "crypto", 1),
];

impl CapOp {
    fn row(self) -> &'static (CapOp, &'static str, usize) {
        &CAP_TABLE[self as usize]
    }
    pub(crate) fn parse(name: &str) -> Option<Self> {
        CAP_TABLE
            .iter()
            .find_map(|&(op, n, _)| (n == name).then_some(op))
    }
    pub(crate) fn envelope_from(self) -> &'static str {
        CAPS_FROM[self as usize]
    }
    pub(crate) fn as_str(self) -> &'static str {
        self.row().1
    }
    pub(crate) fn arity(self) -> usize {
        self.row().2
    }
}

#[derive(Clone, Default)]
pub(crate) struct CapsInfo<'a> {
    pub param_names: Vec<&'a str>,
    pub caps_name: Option<&'a str>,
    pub caps_ops: BTreeSet<CapOp>,
    pub ask_err_keys: Vec<&'a str>,
    pub envelopes: Vec<SynthEnvelope<'a>>,
}

impl CapsInfo<'_> {
    pub(crate) fn caps_from_mask(&self) -> u8 {
        self.caps_ops
            .iter()
            .fold(0, |mask, &op| mask | 1 << op as u8)
    }
}

type FlatNode<'a> = (usize, ResolvedNode<'a>);
type FlatProp<'a> = (usize, &'a str, bool, &'a TSType<'a>);
type AliasTable<'a> = [HashMap<&'a str, AliasEntry<'a>>];

struct CapMarker<'a, 'b> {
    aliases: &'b AliasTable<'a>,
    seen: HashSet<(usize, &'a str)>,
}

impl<'a> CapMarker<'a, '_> {
    fn mark_sigs(&mut self, mod_id: usize, sigs: &'a [TSSignature<'a>], depth: usize) {
        for sig in sigs {
            let ty = match sig {
                TSSignature::TSPropertySignature(ps) => {
                    ps.type_annotation.as_ref().map(|a| &a.type_annotation)
                }
                TSSignature::TSMethodSignature(ms) => {
                    ms.return_type.as_ref().map(|a| &a.type_annotation)
                }
                _ => None,
            };
            if let Some(ty) = ty {
                self.mark_ty(mod_id, ty, depth + 1);
            }
        }
    }

    fn mark_ref(&mut self, mod_id: usize, name: &'a str, depth: usize) {
        if let Some(AliasEntry::Defined {
            module: nm,
            target: nt,
            ..
        }) = self.aliases[mod_id].get(name)
            && self.target_has_cap(*nm, *nt, 0)
            && self.seen.insert((*nm, name))
            && depth <= 64
        {
            match *nt {
                AliasTarget::Type(t) => self.mark_ty(*nm, t, depth + 1),
                AliasTarget::Interface(iface) => {
                    for h in &iface.extends {
                        if h.type_arguments.is_none()
                            && let TSTypeName::IdentifierReference(pid) = &h.type_name
                        {
                            self.mark_ref(*nm, pid.name.as_str(), depth + 1);
                        }
                    }
                    self.mark_sigs(*nm, &iface.body.body, depth);
                }
            }
        }
    }

    fn mark_ty(&mut self, mod_id: usize, ty: &'a TSType<'a>, depth: usize) {
        if depth > 64 {
            return;
        }
        match ty {
            TSType::TSParenthesizedType(p) => self.mark_ty(mod_id, &p.type_annotation, depth + 1),
            TSType::TSUnionType(u) => u
                .types
                .iter()
                .for_each(|m| self.mark_ty(mod_id, m, depth + 1)),
            TSType::TSTypeReference(r) if r.type_arguments.is_none() => {
                if let TSTypeName::IdentifierReference(id) = &r.type_name {
                    self.mark_ref(mod_id, id.name.as_str(), depth + 1);
                }
            }
            TSType::TSTypeLiteral(lit) => self.mark_sigs(mod_id, &lit.members, depth),
            TSType::TSFunctionType(f) => {
                self.mark_ty(mod_id, &f.return_type.type_annotation, depth + 1)
            }
            _ => {}
        }
    }

    fn name_has_cap(&self, mod_id: usize, name: &str, depth: usize) -> bool {
        matches!(
            self.aliases[mod_id].get(name),
            Some(AliasEntry::Defined { module: nm, target: nt, .. })
                if self.target_has_cap(*nm, *nt, depth + 1)
        )
    }

    fn target_has_cap(&self, mod_id: usize, target: AliasTarget<'a>, depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        match target {
            AliasTarget::Interface(iface) => {
                (iface.extends.is_empty() && iface.body.body.is_empty())
                    || (!iface.body.body.is_empty()
                        && self.sigs_have_cap(mod_id, &iface.body.body, depth + 1))
                    || iface.extends.iter().any(|h| {
                        h.type_arguments.is_none()
                            && matches!(&h.type_name, TSTypeName::IdentifierReference(pid)
                                if self.name_has_cap(mod_id, pid.name.as_str(), depth))
                    })
            }
            AliasTarget::Type(t) => self.ty_has_cap(mod_id, t, depth + 1),
        }
    }

    fn sigs_have_cap(&self, mod_id: usize, sigs: &'a [TSSignature<'a>], depth: usize) -> bool {
        sigs.is_empty()
            || sigs.iter().any(|s| match s {
                TSSignature::TSPropertySignature(p) => p
                    .type_annotation
                    .as_ref()
                    .is_some_and(|a| self.ty_has_cap(mod_id, &a.type_annotation, depth + 1)),
                _ => true,
            })
    }

    fn ty_has_cap(&self, mod_id: usize, ty: &'a TSType<'a>, depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        match ty {
            TSType::TSParenthesizedType(p) => {
                self.ty_has_cap(mod_id, &p.type_annotation, depth + 1)
            }
            TSType::TSFunctionType(_) => true,
            TSType::TSTypeLiteral(lit) => self.sigs_have_cap(mod_id, &lit.members, depth + 1),
            TSType::TSTypeReference(r) => match &r.type_name {
                TSTypeName::IdentifierReference(id) if id.name == "Promise" => true,
                TSTypeName::IdentifierReference(id) if r.type_arguments.is_none() => {
                    self.name_has_cap(mod_id, id.name.as_str(), depth)
                }
                _ => false,
            },
            TSType::TSUnionType(u) => u
                .types
                .iter()
                .any(|m| self.ty_has_cap(mod_id, m, depth + 1)),
            _ => false,
        }
    }
}

pub(crate) fn collect_caps_aliases_at<'a>(
    entry_mod: usize,
    function: &'a Function<'a>,
    param_idx: usize,
    aliases: &AliasTable<'a>,
) -> HashSet<(usize, &'a str)> {
    let mut marker = CapMarker {
        aliases,
        seen: HashSet::new(),
    };
    if let Some(caps_param) = function.params.items.get(param_idx)
        && let Some(ann) = &caps_param.type_annotation
    {
        marker.mark_ty(entry_mod, &ann.type_annotation, 0);
    }
    marker.seen
}

pub(crate) fn collect_caps_aliases<'a>(
    entry_mod: usize,
    handle: &'a Function<'a>,
    aliases: &AliasTable<'a>,
) -> HashSet<(usize, &'a str)> {
    collect_caps_aliases_at(entry_mod, handle, 2, aliases)
}

pub(crate) fn collect_param_caps_aliases_with<'a>(
    mod_id: usize,
    function: &'a Function<'a>,
    aliases: &AliasTable<'a>,
    has_cap: impl Fn(usize, &'a TSType<'a>) -> bool,
) -> HashSet<(usize, &'a str)> {
    let mut marker = CapMarker {
        aliases,
        seen: HashSet::new(),
    };
    for param in &function.params.items {
        if let Some(ann) = &param.type_annotation
            && has_cap(mod_id, &ann.type_annotation)
        {
            marker.mark_ty(mod_id, &ann.type_annotation, 0);
        }
    }
    marker.seen
}

pub(crate) fn collect_param_caps_aliases<'a>(
    mod_id: usize,
    function: &'a Function<'a>,
    aliases: &AliasTable<'a>,
) -> HashSet<(usize, &'a str)> {
    collect_param_caps_aliases_with(mod_id, function, aliases, |m, ty| {
        type_has_cap_member(m, ty, aliases)
    })
}

pub(crate) fn promise_inner<'a>(ty: &'a TSType<'a>) -> Option<&'a TSType<'a>> {
    let TSType::TSTypeReference(r) = super::super::diag::unwrap_parens(ty) else {
        return None;
    };
    let (TSTypeName::IdentifierReference(id), Some(args)) = (&r.type_name, &r.type_arguments)
    else {
        return None;
    };
    (id.name == "Promise" && args.params.len() == 1).then(|| &args.params[0])
}

pub(crate) fn static_sig_name<'a>(
    key: &'a PropertyKey<'a>,
    computed: bool,
    span: Span,
) -> Allowed<&'a str> {
    if !computed && let Some((name, _)) = allow::static_key(key) {
        allow::quoted_key(key)?;
        Ok(name)
    } else {
        refuse(span, "Caps capability must have a plain identifier name")
    }
}

pub(crate) struct CapChecker<'a, 'b> {
    sources: &'b [&'a str],
    local_types: &'b [HashSet<&'a str>],
    aliases: &'b AliasTable<'a>,
    caps_aliases: &'b HashSet<(usize, &'a str)>,
    names: &'b mut tts_kernel::names::Names,
}

impl<'a> CapChecker<'a, '_> {
    fn flat(&self, mod_id: usize, ty: &'a TSType<'a>) -> Allowed<Vec<FlatNode<'a>>> {
        message::flatten_union_nodes(mod_id, ty, self.aliases, true, 0)
    }

    fn node_props(
        &self,
        item: FlatNode<'a>,
        err_span: Span,
        err_msg: &str,
    ) -> Allowed<(Span, Vec<FlatProp<'a>>)> {
        if message::node_rest(item.0, item.1, self.aliases, 0)?.is_some() {
            return refuse(
                item.1.span(),
                "a Caps request or answer envelope cannot have an index signature",
            );
        }
        match message::node_props(item.0, item.1, self.aliases, 0)? {
            Some(props) => Ok((item.1.span(), props)),
            None => refuse(err_span, err_msg.to_string()),
        }
    }

    fn is_string_or_lit(&self, mod_id: usize, ty: &'a TSType<'a>) -> Allowed<bool> {
        let list = self.flat(mod_id, ty)?;
        Ok(!list.is_empty()
            && list.iter().all(|m| match m {
                (
                    _,
                    ResolvedNode::Type(
                        TSType::TSStringKeyword(_) | TSType::TSTemplateLiteralType(_),
                    ),
                ) => true,
                (_, ResolvedNode::Type(TSType::TSLiteralType(l))) => {
                    matches!(l.literal, TSLiteral::StringLiteral(_))
                }
                _ => false,
            }))
    }

    fn is_number_or_lit(&self, mod_id: usize, ty: &'a TSType<'a>) -> Allowed<bool> {
        let list = self.flat(mod_id, ty)?;
        for m in &list {
            match m {
                (_, ResolvedNode::Type(TSType::TSNumberKeyword(_))) => {}
                (_, ResolvedNode::Type(TSType::TSLiteralType(lit)))
                    if matches!(
                        &lit.literal,
                        TSLiteral::NumericLiteral(_) | TSLiteral::UnaryExpression(_)
                    ) && matches!(
                        message::literal_of(&lit.literal)?,
                        tts_kernel::message::Literal::Number(_)
                    ) => {}
                _ => return Ok(false),
            }
        }
        Ok(!list.is_empty())
    }

    fn walk_flat(
        &self,
        mod_id: usize,
        ty: &'a TSType<'a>,
        crossing_only: bool,
        visited: &mut HashSet<(usize, usize)>,
        depth: usize,
    ) -> Allowed<()> {
        if depth > MAX_NESTING {
            return too_deep(ty.span().start as usize);
        }
        if !visited.insert((mod_id, ty as *const TSType<'a> as usize)) {
            return Ok(());
        }
        for item in self.flat(mod_id, ty)? {
            match item {
                (_, ResolvedNode::Type(TSType::TSUnknownKeyword(u))) if !crossing_only => {
                    return refuse(
                        u.span,
                        "unknown is not allowed in Caps capability signatures",
                    );
                }
                (
                    _,
                    ResolvedNode::Type(
                        TSType::TSNumberKeyword(_)
                        | TSType::TSStringKeyword(_)
                        | TSType::TSBooleanKeyword(_)
                        | TSType::TSNullKeyword(_)
                        | TSType::TSUndefinedKeyword(_),
                    ),
                ) => {}
                (_, ResolvedNode::Type(TSType::TSLiteralType(lit))) if crossing_only => {
                    let _ = message::literal_of(&lit.literal)?;
                }
                (m, ResolvedNode::Type(TSType::TSArrayType(arr))) => {
                    self.walk_flat(m, &arr.element_type, crossing_only, visited, depth + 1)?;
                }
                (m, ResolvedNode::Type(TSType::TSTupleType(tup))) => {
                    for el in &tup.element_types {
                        match plain_tuple_elem(el) {
                            Ok(t) => self.walk_flat(m, t, crossing_only, visited, depth + 1)?,
                            Err(e) if crossing_only => return Err(e),
                            Err(_) => {}
                        }
                    }
                }
                (m, ResolvedNode::Type(TSType::TSTypeLiteral(lit)))
                    if crossing_only || label_brand(lit)?.is_none() =>
                {
                    for (_, _, fty) in message::object_props(lit)? {
                        self.walk_flat(m, fty, crossing_only, visited, depth + 1)?;
                    }
                    if let Some((source, rest)) =
                        message::node_rest(m, item.1, self.aliases, depth + 1)?
                    {
                        self.walk_flat(source, rest, crossing_only, visited, depth + 1)?;
                    }
                }
                (m, ResolvedNode::Interface(iface))
                    if visited.insert((m, iface as *const TSInterfaceDeclaration<'a> as usize)) =>
                {
                    for (pm, _, _, fty) in
                        message::flatten_interface_props(m, iface, self.aliases, depth + 1)?
                    {
                        self.walk_flat(pm, fty, crossing_only, visited, depth + 1)?;
                    }
                    if let Some((source, rest)) =
                        message::node_rest(m, item.1, self.aliases, depth + 1)?
                    {
                        self.walk_flat(source, rest, crossing_only, visited, depth + 1)?;
                    }
                }
                (m, ResolvedNode::Type(reference @ TSType::TSTypeReference(r))) => {
                    if let Some(value) = message::record_value(reference)
                        .or_else(|| message::referenced_array(reference))
                    {
                        self.walk_flat(m, value, crossing_only, visited, depth + 1)?;
                        continue;
                    }
                    if crossing_only {
                        return refuse(
                            r.span,
                            "Map, Promise and generic types are not allowed in a crossing type",
                        );
                    }
                    if let Some(args) = &r.type_arguments {
                        for arg in &args.params {
                            self.walk_flat(m, arg, crossing_only, visited, depth + 1)?;
                        }
                    }
                }
                (_, ResolvedNode::Type(TSType::TSFunctionType(f))) if crossing_only => {
                    return refuse(f.span, "function types are not allowed in a message type");
                }
                (_, ResolvedNode::Type(other)) if crossing_only => {
                    return refuse(other.span(), "this type is not allowed in a message type");
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn check_crossing_shape(&self, mod_id: usize, ty: &'a TSType<'a>) -> Allowed<()> {
        self.walk_flat(mod_id, ty, true, &mut HashSet::new(), 0)
    }

    pub(crate) fn check_non_caps_type<'b>(
        sources: &[&'a str],
        mod_id: usize,
        ty: &'a TSType<'a>,
        local_types: &'b [HashSet<&'a str>],
        aliases: &'b AliasTable<'a>,
        caps_aliases: &'b HashSet<(usize, &'a str)>,
        names: &'b mut tts_kernel::names::Names,
    ) -> Allowed<()> {
        let checker = CapChecker {
            sources,
            local_types,
            aliases,
            caps_aliases,
            names,
        };
        checker.check_non_caps_known(mod_id, ty)
    }

    fn check_non_caps_known(&self, mod_id: usize, ty: &'a TSType<'a>) -> Allowed<()> {
        allow::type_non_caps(
            ty,
            &self.local_types[mod_id],
            mod_id,
            self.aliases,
            self.caps_aliases,
        )?;
        self.walk_flat(mod_id, ty, false, &mut HashSet::new(), 0)?;
        message::check_type_brands(mod_id, ty, self.aliases, false, 0)
    }

    fn validate_cap_member(
        &mut self,
        caps_mod: usize,
        member: &'a TSSignature<'a>,
        seen_keys: &mut HashSet<&'a str>,
        info: &mut CapsInfo<'a>,
    ) -> Allowed<()> {
        let (op_name, span, optional, sig_mod, params, ret_ty) = match member {
            TSSignature::TSMethodSignature(m) => {
                if m.computed
                    || m.kind != TSMethodSignatureKind::Method
                    || m.type_parameters.is_some()
                    || m.this_param.is_some()
                    || m.params.rest.is_some()
                {
                    return refuse(m.span, "Caps capability must be a plain method signature");
                }
                let kname = static_sig_name(&m.key, false, m.span)?;
                let Some(ret) = &m.return_type else {
                    return refuse(m.span, format!("the key {kname} has no type"));
                };
                (
                    kname,
                    m.span,
                    m.optional,
                    caps_mod,
                    m.params.items.as_slice(),
                    &ret.type_annotation,
                )
            }
            TSSignature::TSPropertySignature(p) => {
                let kname = static_sig_name(&p.key, p.computed, p.span)?;
                if p.readonly && kname == "__label" {
                    return refuse(
                        p.span,
                        "a __label brand must hold one non-empty string literal",
                    );
                }
                let Some(ann) = &p.type_annotation else {
                    return refuse(p.span, format!("the key {kname} has no type"));
                };
                let fn_list = self.flat(caps_mod, &ann.type_annotation)?;
                let [(fm, ResolvedNode::Type(TSType::TSFunctionType(f)))] = fn_list.as_slice()
                else {
                    let msg = if CapOp::parse(kname).is_none() {
                        format!("{kname} is not a valid Caps capability")
                    } else {
                        format!("Caps capability {kname} must be a method or function signature")
                    };
                    return refuse(p.span, msg);
                };
                if f.type_parameters.is_some() || f.this_param.is_some() || f.params.rest.is_some()
                {
                    return refuse(
                        f.span,
                        "Caps capability function type may not use generics or rest",
                    );
                }
                (
                    kname,
                    p.span,
                    p.optional,
                    *fm,
                    f.params.items.as_slice(),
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

        if !seen_keys.insert(op_name) && op_name != "peer" {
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
            let (pname, pspan) = allow::plain_param(p)?;
            if !seen_pnames.insert(pname) {
                return refuse(pspan, format!("the parameter {pname} is declared twice"));
            }
            let (false, Some(ann)) = (p.optional, &p.type_annotation) else {
                return refuse(
                    p.span,
                    format!("parameter {pname} of Caps.{op_name} must be required and typed"),
                );
            };
            self.check_non_caps_known(sig_mod, &ann.type_annotation)?;
            param_tys.push(&ann.type_annotation);
        }

        match cap_op {
            CapOp::Ask => {
                if param_tys.len() != 3 {
                    return refuse(span, "Caps.ask must take (box, fn, args)");
                }
                if !self.is_string_or_lit(sig_mod, param_tys[0])?
                    || !self.is_string_or_lit(sig_mod, param_tys[1])?
                {
                    return refuse(
                        span,
                        "Caps.ask box and fn parameters must be string or string literals",
                    );
                }
                let args_list = self.flat(sig_mod, param_tys[2])?;
                if args_list.is_empty()
                    || !args_list.iter().all(|m| {
                        matches!(
                            m,
                            (
                                _,
                                ResolvedNode::Type(TSType::TSArrayType(_) | TSType::TSTupleType(_))
                            )
                        )
                    })
                {
                    return refuse(
                        param_tys[2].span(),
                        "Caps.ask args parameter must be a tuple or array type",
                    );
                }
                self.check_crossing_shape(sig_mod, param_tys[2])?;
            }
            CapOp::Peer => {
                if param_tys.len() != 2 {
                    return refuse(span, "Caps.peer must take (to, msg)");
                }
                if !self.is_string_or_lit(sig_mod, param_tys[0])? {
                    return refuse(
                        param_tys[0].span(),
                        "Caps.peer to parameter must be string or string literals",
                    );
                }
                message::validate_crossing_type(
                    self.sources,
                    sig_mod,
                    param_tys[1],
                    self.aliases,
                    self.names,
                )?;
            }
            CapOp::Http | CapOp::Kv | CapOp::Crypto => {
                let (req_keys, allowed_keys): (&[&str], &[&str]) = match cap_op {
                    CapOp::Http => (
                        &["origin", "method", "path"],
                        &[
                            "origin",
                            "method",
                            "path",
                            "headers",
                            "body",
                            "bodyBase64",
                            "json",
                            "parse",
                        ],
                    ),
                    CapOp::Kv => (
                        &["store", "op"],
                        &[
                            "store",
                            "op",
                            "key",
                            "value",
                            "expected",
                            "ttlMs",
                            "prefix",
                            "limit",
                            "includeValues",
                        ],
                    ),
                    CapOp::Crypto => (
                        &["op"],
                        &["op", "data", "a", "b", "key", "signature", "encoding"],
                    ),
                    _ => unreachable!(),
                };
                if param_tys.len() != 1 {
                    return refuse(span, format!("Caps.{op_name} must take (req)"));
                }
                let req_list = self.flat(sig_mod, param_tys[0])?;
                if req_list.is_empty() {
                    return refuse(
                        param_tys[0].span(),
                        format!("Caps.{op_name} req parameter must be an object type"),
                    );
                }
                for &item in &req_list {
                    let (_, props) = self.node_props(
                        item,
                        param_tys[0].span(),
                        &format!("Caps.{op_name} req parameter must be an object type"),
                    )?;
                    for &req_key in req_keys {
                        let ok = props
                            .iter()
                            .find(|&&(_, k, opt, _)| k == req_key && !opt)
                            .map(|&(pm, _, _, kt)| self.is_string_or_lit(pm, kt))
                            .transpose()?
                            .unwrap_or(false);
                        if !ok {
                            return refuse(
                                param_tys[0].span(),
                                format!("Caps.{op_name} req requires string field {req_key}"),
                            );
                        }
                    }
                    if let Some(&(_, k, _, _)) = props
                        .iter()
                        .find(|&&(_, k, _, _)| !allowed_keys.contains(&k))
                    {
                        return refuse(
                            param_tys[0].span(),
                            format!("Caps.{op_name} req field {k} is not allowed"),
                        );
                    }
                }
                self.check_crossing_shape(sig_mod, param_tys[0])?;
            }
            CapOp::Timer => {
                if param_tys.len() != 1 || !self.is_number_or_lit(sig_mod, param_tys[0])? {
                    return refuse(span, "Caps.timer must take (afterMs: number)");
                }
            }
        }

        let ret_list = self.flat(sig_mod, ret_ty)?;
        let Some((pm, ans_ty)) = (match ret_list.as_slice() {
            [(pm, ResolvedNode::Type(pr_ty))] => promise_inner(pr_ty).map(|ans| (*pm, ans)),
            _ => None,
        }) else {
            return refuse(
                ret_ty.span(),
                format!("Caps.{op_name} must return Promise<Ans>"),
            );
        };
        self.check_non_caps_known(pm, ans_ty)?;

        let ans_members = self.flat(pm, ans_ty)?;
        if ans_members.is_empty() {
            return refuse(
                ans_ty.span(),
                format!("Caps.{op_name} answer type is empty"),
            );
        }
        info.caps_ops.insert(cap_op);
        let from = cap_op.envelope_from();
        let push_env =
            |info: &mut CapsInfo<'a>, span: Span, extra: Vec<(&'a str, bool, SynthField<'a>)>| {
                let mut fields = vec![
                    ("from", false, SynthField::LiteralStr(from)),
                    ("tag", false, SynthField::AnyString),
                ];
                fields.extend(extra);
                info.envelopes.push(SynthEnvelope { span, fields });
            };

        for ans in ans_members {
            let err_sp = ans.1.span();
            let (aspan, props) = self.node_props(
                ans,
                err_sp,
                &format!("Caps.{op_name} answer member must be an object type"),
            )?;
            if let [(am, "ok", false, ok_ty)] = props.as_slice() {
                if cap_op == CapOp::Timer {
                    let ok_flat = self.flat(*am, ok_ty)?;
                    let is_true = matches!(
                        ok_flat.as_slice(),
                        [(_, ResolvedNode::Type(TSType::TSLiteralType(lit)))]
                            if matches!(&lit.literal, TSLiteral::BooleanLiteral(b) if b.value)
                    );
                    if !is_true {
                        return refuse(aspan, "Caps.timer ok member must be { ok: true }");
                    }
                    push_env(info, aspan, Vec::new());
                } else {
                    self.check_crossing_shape(*am, ok_ty)?;
                    push_env(
                        info,
                        aspan,
                        vec![("ok", false, SynthField::AstType(*am, ok_ty))],
                    );
                }
            } else if props.iter().any(|&(_, k, opt, _)| k == "error" && !opt) {
                for &(pm, k, _, kty) in &props {
                    let allowed_key = match cap_op {
                        CapOp::Ask => matches!(k, "error" | "code" | "text"),
                        _ => k == "error",
                    };
                    if !allowed_key || !self.is_string_or_lit(pm, kty)? {
                        return refuse(
                            aspan,
                            format!("Caps.{op_name} error member has invalid key {k}"),
                        );
                    }
                    if cap_op == CapOp::Ask && !info.ask_err_keys.contains(&k) {
                        info.ask_err_keys.push(k);
                    }
                }
                let extra = props
                    .into_iter()
                    .map(|(pm, k, opt, kty)| (k, opt, SynthField::AstType(pm, kty)))
                    .collect();
                push_env(info, aspan, extra);
            } else {
                return refuse(
                    aspan,
                    format!("Caps.{op_name} answer member must be an ok or error object"),
                );
            }
        }
        Ok(())
    }
}

fn sig_has_cap_key(sig: &TSSignature<'_>) -> bool {
    let key = match sig {
        TSSignature::TSMethodSignature(m) => Some((&m.key, m.computed)),
        TSSignature::TSPropertySignature(p) => Some((&p.key, p.computed)),
        _ => None,
    };
    key.and_then(|(key, computed)| {
        (!computed)
            .then(|| allow::static_key(key))
            .flatten()
            .map(|(name, _)| name)
    })
    .and_then(CapOp::parse)
    .is_some()
}

pub(crate) fn interface_has_cap_member<'a>(
    mod_id: usize,
    iface: &'a TSInterfaceDeclaration<'a>,
    aliases: &AliasTable<'a>,
) -> bool {
    message::flatten_interface_sigs(mod_id, iface, aliases, 0).is_ok_and(|sigs| {
        sigs.iter().any(|(_, sig)| {
            matches!(sig, TSSignature::TSMethodSignature(_)) && sig_has_cap_key(sig)
        })
    })
}

pub(crate) fn type_has_cap_member<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &AliasTable<'a>,
) -> bool {
    let Ok(nodes) = message::flatten_union_nodes(mod_id, ty, aliases, true, 0) else {
        return false;
    };
    nodes.iter().any(|(m, node)| match node {
        ResolvedNode::Type(TSType::TSTypeLiteral(lit)) => lit.members.iter().any(sig_has_cap_key),
        ResolvedNode::Interface(iface) => interface_has_cap_member(*m, iface, aliases),
        _ => false,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_caps_type<'a>(
    sources: &[&'a str],
    caps_mod: usize,
    ty: &'a TSType<'a>,
    err_span: Span,
    local_types: &[HashSet<&'a str>],
    aliases: &AliasTable<'a>,
    caps_aliases: &HashSet<(usize, &'a str)>,
    names: &mut tts_kernel::names::Names,
) -> Allowed<CapsInfo<'a>> {
    let mut checker = CapChecker {
        sources,
        local_types,
        aliases,
        caps_aliases,
        names,
    };
    let caps_flat = checker.flat(caps_mod, ty)?;
    let sigs: Vec<(usize, &'a TSSignature<'a>)> = match caps_flat.as_slice() {
        [(m, ResolvedNode::Type(TSType::TSTypeLiteral(lit)))] => {
            if label_brand(lit)?.is_some() {
                return refuse(lit.span, "Caps must be an interface or object type");
            }
            lit.members.iter().map(|s| (*m, s)).collect()
        }
        [(m, ResolvedNode::Interface(iface))] => {
            message::flatten_interface_sigs(*m, iface, aliases, 0)?
        }
        _ => return refuse(err_span, "Caps must be an interface or object type"),
    };
    validate_caps_sigs(&mut checker, sigs, err_span)
}

fn validate_caps_sigs<'a>(
    checker: &mut CapChecker<'a, '_>,
    sigs: Vec<(usize, &'a TSSignature<'a>)>,
    err_span: Span,
) -> Allowed<CapsInfo<'a>> {
    if sigs.is_empty() {
        return refuse(err_span, "Caps must declare at least one capability");
    }
    let mut info = CapsInfo::default();
    let mut seen_keys = HashSet::new();
    for (smod, member) in sigs {
        checker.validate_cap_member(smod, member, &mut seen_keys, &mut info)?;
    }
    merge_peer_envelopes(&mut info.envelopes);
    Ok(info)
}

fn merge_peer_envelopes(envelopes: &mut Vec<SynthEnvelope<'_>>) {
    let mut peer_fields = HashMap::<&str, usize>::new();
    let mut merged: Vec<SynthEnvelope<'_>> = Vec::with_capacity(envelopes.len());
    for envelope in envelopes.drain(..) {
        if let [
            (_, _, SynthField::LiteralStr("peer")),
            _,
            (name, _, SynthField::AstType(module, ty)),
        ] = envelope.fields.as_slice()
        {
            if let Some(&index) = peer_fields.get(name) {
                let field = &mut merged[index].fields[2].2;
                match field {
                    SynthField::AstType(first_module, first_ty) => {
                        *field =
                            SynthField::AstUnion(vec![(*first_module, *first_ty), (*module, *ty)]);
                    }
                    SynthField::AstUnion(members) => members.push((*module, *ty)),
                    SynthField::LiteralStr(_) | SynthField::AnyString => unreachable!(),
                }
                continue;
            }
            peer_fields.insert(*name, merged.len());
        }
        merged.push(envelope);
    }
    *envelopes = merged;
}

pub(crate) fn validate_caps_interface<'a>(
    sources: &[&'a str],
    caps_mod: usize,
    iface: &'a TSInterfaceDeclaration<'a>,
    local_types: &[HashSet<&'a str>],
    aliases: &AliasTable<'a>,
    caps_aliases: &HashSet<(usize, &'a str)>,
    names: &mut tts_kernel::names::Names,
) -> Allowed<CapsInfo<'a>> {
    let mut checker = CapChecker {
        sources,
        local_types,
        aliases,
        caps_aliases,
        names,
    };
    let sigs = message::flatten_interface_sigs(caps_mod, iface, aliases, 0)?;
    validate_caps_sigs(&mut checker, sigs, iface.span)
}

pub(crate) fn check_async_shape(function: &Function<'_>) -> Allowed<()> {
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
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_async_handle<'a>(
    sources: &[&'a str],
    entry_mod: usize,
    function: &'a Function<'a>,
    local_types: &[HashSet<&'a str>],
    aliases: &AliasTable<'a>,
    functions: &HashMap<&'a str, (u32, u32)>,
    caps_aliases: &HashSet<(usize, &'a str)>,
    names: &mut tts_kernel::names::Names,
) -> Allowed<CapsInfo<'a>> {
    check_async_shape(function)?;
    if function.params.items.len() > 3 {
        return refuse(
            function.params.span,
            "async handle may declare at most three parameters",
        );
    }

    let mut param_names = Vec::new();
    for (idx, p) in function.params.items.iter().enumerate() {
        let (pname, pspan) = allow::plain_param(p)?;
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
    let (cname, _) = allow::plain_param(caps_param)?;
    let Some(caps_ann) = &caps_param.type_annotation else {
        return refuse(
            caps_param.span,
            "the caps parameter of async handle has no type",
        );
    };
    info.caps_name = Some(cname);

    let caps_info = validate_caps_type(
        sources,
        entry_mod,
        &caps_ann.type_annotation,
        caps_ann.span,
        local_types,
        aliases,
        caps_aliases,
        names,
    )?;
    Ok(CapsInfo {
        param_names: info.param_names,
        caps_name: info.caps_name,
        ..caps_info
    })
}
