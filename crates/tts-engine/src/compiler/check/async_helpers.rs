use std::collections::{BTreeSet, HashMap, HashSet};

use tts_kernel::names::Names;

use oxc_ast::ast::{Expression, Function};
use oxc_span::Span;

use super::super::check::start_const::{find_in_expr, find_in_stmts};
use super::super::diag::{AliasEntry, Allowed, Refused, refuse};
use super::{allow, cps_caps};

pub(crate) const MAX_ASYNC_INLINE_DEPTH: usize = 16;
pub(crate) const MAX_ASYNC_INLINE_SITES: usize = 128;

#[derive(Clone)]
pub(crate) struct AsyncHelper<'a> {
    pub module: usize,
    pub name: &'a str,
    pub function: &'a Function<'a>,
    pub params: Vec<&'a str>,
    pub caps_param: Option<usize>,
    pub caps_ops: BTreeSet<cps_caps::CapOp>,
    pub eval_caps: HashMap<&'a str, Vec<(usize, usize)>>,
    pub ask_err_keys: Vec<&'a str>,
}

pub(crate) type HelperMap<'a> = HashMap<&'a str, AsyncHelper<'a>>;
type HelperGraph<'a> = HashMap<(usize, &'a str), Vec<(usize, &'a str, Span)>>;
type HelperTable<'a> = [HelperMap<'a>];
type AliasTable<'a> = [HashMap<&'a str, AliasEntry<'a>>];

fn direct_ident_call<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    if let Expression::CallExpression(call) = expr
        && let Expression::Identifier(id) = &call.callee
    {
        return Some(id.name.as_str());
    }
    None
}

fn scan_exprs<'a>(
    func: &'a Function<'a>,
    pred: &mut impl FnMut(&'a Expression<'a>) -> Option<Span>,
) -> Option<Span> {
    for param in &func.params.items {
        if let Some((_, _, Some(init))) = allow::param_binding_and_init(param)
            && let Some(span) = find_in_expr(init, pred)
        {
            return Some(span);
        }
    }
    func.body
        .as_ref()
        .and_then(|body| find_in_stmts(&body.statements, pred))
}

fn scan_function<'a>(
    module: usize,
    func: &'a Function<'a>,
    helpers: &HelperTable<'a>,
) -> Vec<(usize, &'a str, Span)> {
    let mut edges = Vec::new();
    let mut pred = |expr: &'a Expression<'a>| {
        if let Expression::AwaitExpression(aw) = expr
            && let Some(name) = direct_ident_call(&aw.argument)
            && let Some(helper) = helpers[module].get(name)
        {
            edges.push((helper.module, helper.name, aw.span));
        }
        None
    };
    let _ = scan_exprs(func, &mut pred);
    edges
}

#[allow(clippy::too_many_arguments)]
fn validate_signature<'a>(
    helper: &mut AsyncHelper<'a>,
    handle_ops: Option<&BTreeSet<cps_caps::CapOp>>,
    eval_handle_caps: Option<&HashMap<&'a str, Vec<(usize, usize)>>>,
    eval_mode: bool,
    sources: &[&'a str],
    local_types: &[HashSet<&'a str>],
    aliases: &AliasTable<'a>,
    caps_aliases: &HashSet<(usize, &'a str)>,
    functions: &HashMap<&'a str, (u32, u32)>,
    names: &mut Names,
) -> Allowed<()> {
    let f = helper.function;
    cps_caps::check_async_shape(f)?;
    let mut params = Vec::with_capacity(f.params.items.len());
    let mut caps_param = None;
    for (idx, param) in f.params.items.iter().enumerate() {
        if param.optional {
            return refuse(
                param.span,
                "optional parameters are not allowed on async helpers",
            );
        }
        let (pname, pspan) = allow::plain_param(param)?;
        allow::local(pname, pspan, functions)?;
        if params.contains(&pname) {
            return refuse(pspan, format!("the parameter {pname} is declared twice"));
        }
        params.push(pname);
        let Some(ann) = &param.type_annotation else {
            continue;
        };
        let is_cap = if eval_mode {
            super::eval_caps::type_has_eval_cap(helper.module, &ann.type_annotation, aliases)
        } else {
            cps_caps::type_has_cap_member(helper.module, &ann.type_annotation, aliases)
        };
        if is_cap {
            if caps_param.replace(idx).is_some() {
                return refuse(
                    f.params.span,
                    "an async helper may declare at most one Caps parameter",
                );
            }
            if eval_mode {
                let info = super::eval_caps::validate_caps_type(
                    sources,
                    helper.module,
                    &ann.type_annotation,
                    ann.span,
                    local_types,
                    aliases,
                    caps_aliases,
                    names,
                )?;
                if let Some(allowed) = eval_handle_caps
                    && !info.tools.keys().all(|k| allowed.contains_key(k))
                {
                    return refuse(
                        ann.span,
                        format!(
                            "async helper {} Caps capabilities must be a subset of async main Caps",
                            helper.name
                        ),
                    );
                }
                helper.eval_caps = info.tools;
            } else {
                let info = cps_caps::validate_caps_type(
                    sources,
                    helper.module,
                    &ann.type_annotation,
                    ann.span,
                    local_types,
                    aliases,
                    caps_aliases,
                    names,
                )?;
                if let Some(ops) = handle_ops
                    && !info.caps_ops.is_subset(ops)
                {
                    return refuse(
                        ann.span,
                        format!(
                            "async helper {} Caps capabilities must be a subset of async handle Caps",
                            helper.name
                        ),
                    );
                }
                helper.caps_ops = info.caps_ops;
                helper.ask_err_keys = info.ask_err_keys;
            }
        } else {
            allow::annotation_non_caps(
                &param.type_annotation,
                &local_types[helper.module],
                helper.module,
                aliases,
                caps_aliases,
            )?;
        }
    }
    if let Some(ret) = &f.return_type {
        let Some(inner) = cps_caps::promise_inner(&ret.type_annotation) else {
            return refuse(ret.span, "return type of async helper must be Promise<T>");
        };
        allow::type_non_caps(
            inner,
            &local_types[helper.module],
            helper.module,
            aliases,
            caps_aliases,
        )?;
    }
    helper.params = params;
    helper.caps_param = caps_param;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate<'a>(
    helpers: &mut HelperTable<'a>,
    handle_ops: Option<&BTreeSet<cps_caps::CapOp>>,
    eval_handle_caps: Option<&HashMap<&'a str, Vec<(usize, usize)>>>,
    eval_mode: bool,
    sources: &[&'a str],
    local_types: &[HashSet<&'a str>],
    aliases: &AliasTable<'a>,
    caps_aliases: &HashSet<(usize, &'a str)>,
    local_fns: &[HashMap<&'a str, (u32, u32)>],
    names: &mut Names,
) -> Result<(), (usize, Refused)> {
    for table in helpers.iter_mut() {
        for raw in table.values_mut() {
            validate_signature(
                raw,
                handle_ops,
                eval_handle_caps,
                eval_mode,
                sources,
                local_types,
                aliases,
                caps_aliases,
                &local_fns[raw.module],
                names,
            )
            .map_err(|r| (raw.module, r))?;
        }
    }

    let mut graph: HelperGraph<'a> = HashMap::new();
    for (m_idx, table) in helpers.iter().enumerate() {
        for &name in table.keys() {
            let func = table[name].function;
            graph.insert((m_idx, name), scan_function(m_idx, func, helpers));
        }
    }
    let mut colors = HashMap::new();
    fn visit<'a>(
        node: (usize, &'a str),
        graph: &HelperGraph<'a>,
        colors: &mut HashMap<(usize, &'a str), u8>,
    ) -> Allowed<()> {
        colors.insert(node, 1);
        if let Some(edges) = graph.get(&node) {
            for &(target_mod, target_name, span) in edges {
                let target = (target_mod, target_name);
                match colors.get(&target).copied().unwrap_or(0) {
                    1 => {
                        return refuse(
                            span,
                            format!("recursive async helper {target_name} is not allowed"),
                        );
                    }
                    0 => visit(target, graph, colors)?,
                    _ => {}
                }
            }
        }
        colors.insert(node, 2);
        Ok(())
    }
    for key in graph.keys().copied().collect::<Vec<_>>() {
        if colors.get(&key).copied().unwrap_or(0) == 0 {
            visit(key, &graph, &mut colors).map_err(|r| (key.0, r))?;
        }
    }
    Ok(())
}
