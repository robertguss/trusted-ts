//! Eval `Caps` interface validation and async `main` checks (`contract/contract.md` §10.4).

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{Function, TSInterfaceDeclaration, TSMethodSignatureKind, TSSignature, TSType};
use oxc_span::{GetSpan, Span};
use tts_kernel::names::Names;

use super::super::bundle::Module;
use super::super::diag::{
    AliasEntry, Allowed, Refused, ResolvedNode, label_brand, refuse, top_function, top_interface,
};
use super::allow;
use super::cps_caps::{
    CapChecker, check_async_shape, collect_caps_aliases_at, collect_param_caps_aliases_with,
    promise_inner, static_sig_name,
};
use super::message;

#[derive(Clone, Default)]
pub(crate) struct EvalCapsInfo<'a> {
    pub param_names: Vec<&'a str>,
    pub caps_name: Option<&'a str>,
    pub tools: HashMap<&'a str, Vec<(usize, usize)>>,
}

pub(crate) type EvalCapsBundle<'a> = (Option<&'a Function<'a>>, Option<EvalCapsInfo<'a>>);

fn sig_is_eval_cap<'a>(
    mod_id: usize,
    sig: &'a TSSignature<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> bool {
    match sig {
        TSSignature::TSMethodSignature(m) => {
            !m.computed
                && m.return_type
                    .as_ref()
                    .is_some_and(|r| promise_inner(&r.type_annotation).is_some())
        }
        TSSignature::TSPropertySignature(p) => {
            !p.computed
                && p.type_annotation.as_ref().is_some_and(|a| {
                    matches!(
                        message::unwrap_alias_node(mod_id, &a.type_annotation, aliases, false),
                        (_, ResolvedNode::Type(TSType::TSFunctionType(f)))
                            if promise_inner(&f.return_type.type_annotation).is_some()
                    )
                })
        }
        _ => false,
    }
}

pub(crate) fn interface_has_eval_cap<'a>(
    mod_id: usize,
    iface: &'a TSInterfaceDeclaration<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> bool {
    message::flatten_interface_sigs(mod_id, iface, aliases, 0).is_ok_and(|sigs| {
        sigs.iter()
            .any(|(m, sig)| sig_is_eval_cap(*m, sig, aliases))
    })
}

pub(crate) fn type_has_eval_cap<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> bool {
    let Ok(nodes) = message::flatten_union_nodes(mod_id, ty, aliases, true, 0) else {
        return false;
    };
    nodes.iter().any(|(m, node)| match node {
        ResolvedNode::Type(TSType::TSTypeLiteral(lit)) => lit
            .members
            .iter()
            .any(|sig| sig_is_eval_cap(*m, sig, aliases)),
        ResolvedNode::Interface(iface) => interface_has_eval_cap(*m, iface, aliases),
        _ => false,
    })
}

pub(crate) fn collect_eval_param_caps_aliases<'a>(
    mod_id: usize,
    function: &'a Function<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
) -> HashSet<(usize, &'a str)> {
    collect_param_caps_aliases_with(mod_id, function, aliases, |m, ty| {
        type_has_eval_cap(m, ty, aliases)
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_sigs<'a>(
    sources: &[&'a str],
    sigs: Vec<(usize, &'a TSSignature<'a>)>,
    local_types: &[HashSet<&'a str>],
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    caps_aliases: &HashSet<(usize, &'a str)>,
    names: &mut Names,
) -> Allowed<EvalCapsInfo<'a>> {
    let mut info = EvalCapsInfo::default();
    for (smod, member) in sigs {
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
                    smod,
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
                let fn_list =
                    message::flatten_union_nodes(smod, &ann.type_annotation, aliases, true, 0)?;
                let [(fm, ResolvedNode::Type(TSType::TSFunctionType(f)))] = fn_list.as_slice()
                else {
                    return refuse(
                        p.span,
                        format!("Caps capability {kname} must be a method or function signature"),
                    );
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
        if optional {
            return refuse(
                span,
                format!("Caps capability {op_name} may not be optional"),
            );
        }
        let mut seen_pnames = HashSet::new();
        let mut min_args = 0usize;
        let mut saw_opt = false;
        for p in params {
            let (pname, pspan) = allow::plain_param(p)?;
            if !seen_pnames.insert(pname) {
                return refuse(pspan, format!("the parameter {pname} is declared twice"));
            }
            if p.optional {
                saw_opt = true;
            } else if saw_opt {
                return refuse(
                    p.span,
                    format!(
                        "required parameter {pname} of Caps.{op_name} cannot follow an optional parameter"
                    ),
                );
            } else {
                min_args += 1;
            }
            let Some(ann) = &p.type_annotation else {
                return refuse(
                    p.span,
                    format!("parameter {pname} of Caps.{op_name} must be typed"),
                );
            };
            CapChecker::check_non_caps_type(
                sources,
                sig_mod,
                &ann.type_annotation,
                local_types,
                aliases,
                caps_aliases,
                names,
            )?;
        }
        let ret_list = message::flatten_union_nodes(sig_mod, ret_ty, aliases, true, 0)?;
        let Some((pm, ans_ty)) = (match ret_list.as_slice() {
            [(pm, ResolvedNode::Type(pr_ty))] => promise_inner(pr_ty).map(|ans| (*pm, ans)),
            _ => None,
        }) else {
            return refuse(
                ret_ty.span(),
                format!("Caps.{op_name} must return Promise<T>"),
            );
        };
        CapChecker::check_non_caps_type(
            sources,
            pm,
            ans_ty,
            local_types,
            aliases,
            caps_aliases,
            names,
        )?;
        info.tools
            .entry(op_name)
            .or_default()
            .push((min_args, params.len()));
    }
    Ok(info)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_caps_type<'a>(
    sources: &[&'a str],
    caps_mod: usize,
    ty: &'a TSType<'a>,
    err_span: Span,
    local_types: &[HashSet<&'a str>],
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    caps_aliases: &HashSet<(usize, &'a str)>,
    names: &mut Names,
) -> Allowed<EvalCapsInfo<'a>> {
    let caps_flat = message::flatten_union_nodes(caps_mod, ty, aliases, true, 0)?;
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
    validate_sigs(sources, sigs, local_types, aliases, caps_aliases, names)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_caps_interface<'a>(
    sources: &[&'a str],
    caps_mod: usize,
    iface: &'a TSInterfaceDeclaration<'a>,
    local_types: &[HashSet<&'a str>],
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    caps_aliases: &HashSet<(usize, &'a str)>,
    names: &mut Names,
) -> Allowed<EvalCapsInfo<'a>> {
    let sigs = message::flatten_interface_sigs(caps_mod, iface, aliases, 0)?;
    validate_sigs(sources, sigs, local_types, aliases, caps_aliases, names)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_async_main<'a>(
    sources: &[&'a str],
    entry_mod: usize,
    function: &'a Function<'a>,
    local_types: &[HashSet<&'a str>],
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    functions: &HashMap<&'a str, (u32, u32)>,
    caps_aliases: &HashSet<(usize, &'a str)>,
    names: &mut Names,
) -> Allowed<EvalCapsInfo<'a>> {
    check_async_shape(function)?;
    if function.params.items.len() > 2 {
        return refuse(
            function.params.span,
            "async main may declare at most two parameters",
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
        if idx == 0 {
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
            return refuse(ret.span, "return type of async main must be Promise<T>");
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
    let mut info = EvalCapsInfo {
        param_names,
        ..EvalCapsInfo::default()
    };
    let Some(caps_param) = function.params.items.get(1) else {
        return Ok(info);
    };
    let (cname, _) = allow::plain_param(caps_param)?;
    let Some(caps_ann) = &caps_param.type_annotation else {
        return refuse(
            caps_param.span,
            "the caps parameter of async main has no type",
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
    Ok(EvalCapsInfo {
        param_names: info.param_names,
        caps_name: info.caps_name,
        tools: caps_info.tools,
    })
}

pub(crate) fn collect_and_validate_eval_caps<'a>(
    modules: &'a [Module<'a>],
    sources: &[&'a str],
    local_types: &[HashSet<&'a str>],
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    local_fns: &[HashMap<&'a str, (u32, u32)>],
    caps_aliases: &mut HashSet<(usize, &'a str)>,
    names: &mut Names,
) -> Result<EvalCapsBundle<'a>, (usize, Refused)> {
    let entry_idx = modules.len() - 1;
    let mut entry_async_main = None;
    for st in &modules[entry_idx].program.body {
        if let Some((f, true)) = top_function(st)
            && f.r#async
            && f.id.as_ref().is_some_and(|id| id.name == "main")
        {
            entry_async_main = Some(f);
            caps_aliases.extend(collect_caps_aliases_at(entry_idx, f, 1, alias_maps));
        }
    }
    for (m_idx, module) in modules.iter().enumerate() {
        for st in &module.program.body {
            if let Some((iface, _)) = top_interface(st)
                && interface_has_eval_cap(m_idx, iface, alias_maps)
            {
                validate_caps_interface(
                    sources,
                    m_idx,
                    iface,
                    local_types,
                    alias_maps,
                    caps_aliases,
                    names,
                )
                .map_err(|r| (m_idx, r))?;
                caps_aliases.insert((m_idx, iface.id.name.as_str()));
            }
        }
    }
    let info = entry_async_main
        .map(|f| {
            validate_async_main(
                sources,
                entry_idx,
                f,
                local_types,
                alias_maps,
                &local_fns[entry_idx],
                caps_aliases,
                names,
            )
            .map_err(|r| (entry_idx, r))
        })
        .transpose()?;
    Ok((entry_async_main, info))
}
