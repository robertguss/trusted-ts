//! Symbolic execution models for Slice 12 & Slice 14 stdlib builtins (`At`, `ArrFlat`, `ObjFromEntries`, `ArrIsArray`, `ObjHasOwn`, `StrFromCharCode`).

use tts_engine::compiler::meta::ShapeKind;
use tts_kernel::message::Type;

use super::helpers::{
    OriginCheck, arg_or_undef, for_each_num_arg, for_each_str_arg, is_all_str,
    resolve_concrete_smt_str, step_sym_arr_checked,
};
use crate::domain::SymCtx;
use crate::smt::{
    const_f64, parse_const_finite, push_conds, smt_and_all, smt_or_all, smt_string_literal,
};
use crate::types::{ElemOrigin, OpenObjKind, ProveEnv, SymArr, SymField, SymHeap, SymObj, SymVal};
use crate::unwind_sym::{
    PathState, StepQueues, alloc_bounded_arr, branch_choices, flatten_choices, fold_val_choices,
};

fn parse_const_at_idx(s: &str) -> Option<i64> {
    let n = const_f64(s)?;
    if n.is_nan() {
        Some(0)
    } else {
        n.is_finite().then_some(n.trunc() as i64)
    }
}

pub(super) fn step_at_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    if !matches!(recv, SymVal::Str(_) | SymVal::Arr(_)) {
        return q.catchable_error(st);
    }
    let arg0 = arg_or_undef(args, 0);
    for (mut st0, v0) in branch_choices(&st, &arg0) {
        let idx_kind = match &v0 {
            SymVal::Undefined => Some(0),
            SymVal::Num(n) if n == "num-pinf" || n == "num-ninf" => {
                q.push_val(st0, f_idx, SymVal::Undefined);
                continue;
            }
            SymVal::Num(n) => parse_const_at_idx(n),
            _ => {
                q.unsupported(st0);
                continue;
            }
        };
        let out = match &recv {
            SymVal::Str(s) => {
                if let Some(units) = resolve_concrete_smt_str(s, &st0.conds)
                    && let Some(idx) = idx_kind
                {
                    let index = if idx < 0 {
                        units.len() as i64 + idx
                    } else {
                        idx
                    };
                    let out = usize::try_from(index)
                        .ok()
                        .and_then(|i| units.get(i))
                        .map_or(SymVal::Undefined, |&unit| {
                            SymVal::Str(smt_string_literal(&[unit]))
                        });
                    q.push_val(st0, f_idx, out);
                    continue;
                }
                let len = ctx.utf16_len_smt(s, &st0.conds);
                let bmp = ctx.str_is_bmp(s, &st0.conds);
                let (cond, pos) = match idx_kind {
                    Some(k) if k >= 0 => (format!("(> {len} {k})"), Some(k.to_string())),
                    Some(k) => (
                        format!("(>= {len} {})", -k),
                        Some(format!("(- {len} {})", -k)),
                    ),
                    None => {
                        let ib = ctx.fresh_decl("sat_ib", "Bool");
                        ctx.assert_global(&format!("(=> {ib} (> {len} 0))"));
                        (ib, None)
                    }
                };
                let then_s = if let Some(pos) = pos.filter(|_| bmp) {
                    format!("(str.substr {s} {pos} 1)")
                } else {
                    let cv = ctx.fresh_decl("sat_s", "String");
                    ctx.mark_bmp(&cv);
                    ctx.assert_global(&format!("(= (str.len {cv}) 1)"));
                    cv
                };
                SymVal::choice(cond, SymVal::Str(then_s), SymVal::Undefined)
            }
            SymVal::Arr(aid) => match st0.heap.array(*aid).clone() {
                SymArr::Exact(items) => match idx_kind {
                    Some(k) => {
                        let r = if k < 0 { items.len() as i64 + k } else { k };
                        items
                            .get(usize::try_from(r).unwrap_or(usize::MAX))
                            .cloned()
                            .unwrap_or(SymVal::Undefined)
                    }
                    None => {
                        let mut variants = vec![SymVal::Undefined];
                        variants.extend(items);
                        fold_val_choices(ctx, "aat_c", variants)
                    }
                },
                mut sym @ SymArr::Symbolic { .. } => {
                    ctx.consolidate_pushed(&mut sym);
                    let len = sym.sym_len_smt();
                    let (cond, idx_s) = match idx_kind {
                        Some(k) if k >= 0 => (format!("(> {len} {k})"), k.to_string()),
                        Some(k) => (format!("(>= {len} {})", -k), format!("(- {len} {})", -k)),
                        None => {
                            let (ib, iv) = (
                                ctx.fresh_decl("aat_ib", "Bool"),
                                ctx.fresh_decl("aat_i", "Int"),
                            );
                            ctx.assert_global(&format!(
                                "(=> {ib} (and (>= {iv} 0) (< {iv} {len})))"
                            ));
                            (ib, iv)
                        }
                    };
                    if let Some(mut in_bounds) = st0.forked_with(cond.clone()) {
                        let elem = ctx.read_symbolic_elem(
                            *aid,
                            &sym,
                            &idx_s,
                            &mut in_bounds.heap,
                            &in_bounds.conds,
                        );
                        st0.heap = in_bounds.heap;
                        SymVal::choice(cond, elem, SymVal::Undefined)
                    } else {
                        SymVal::Undefined
                    }
                }
            },
            _ => SymVal::Undefined,
        };
        q.push_val(st0, f_idx, out);
    }
}

fn try_flatten_exact(heap: &SymHeap, items: &[SymVal], depth: usize) -> Option<Vec<SymVal>> {
    if depth == 0 {
        return Some(items.to_vec());
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            SymVal::Arr(cid) => match heap.array(*cid) {
                SymArr::Exact(child) => out.extend(try_flatten_exact(heap, child, depth - 1)?),
                SymArr::Symbolic { .. } => return None,
            },
            SymVal::Choice { .. } => return None,
            other => out.push(other.clone()),
        }
    }
    Some(out)
}

fn flat_origin(env: ProveEnv<'_>, heap: &SymHeap, src: &ElemOrigin, depth: usize) -> ElemOrigin {
    if depth == 0 || matches!(src, ElemOrigin::Shape(_, _, d) | ElemOrigin::MsgType(_, d) if *d > 6)
    {
        return src.clone();
    }
    let project = |origin: &ElemOrigin| flat_origin(env, heap, origin, depth - 1);
    match src {
        ElemOrigin::MsgType(id, level) => match &env.program.message.types[*id as usize] {
            Type::Array(inner) => project(&ElemOrigin::MsgType(*inner, level + 1)),
            Type::Tuple(items) => ElemOrigin::Union(
                items
                    .iter()
                    .map(|id| project(&ElemOrigin::MsgType(*id, level + 1)))
                    .collect(),
            ),
            Type::Union(items) => ElemOrigin::Union(
                items
                    .iter()
                    .map(|item| {
                        flat_origin(env, heap, &ElemOrigin::MsgType(item.ty, level + 1), depth)
                    })
                    .collect(),
            ),
            _ => src.clone(),
        },
        ElemOrigin::Shape(source, id, level) => match source
            .schema(env.meta)
            .and_then(|s| s.nodes.get(*id as usize))
            .map(|n| &n.kind)
        {
            Some(ShapeKind::Array(inner)) => {
                project(&ElemOrigin::Shape(*source, *inner, level + 1))
            }
            Some(ShapeKind::Tuple(items)) => ElemOrigin::Union(
                items
                    .iter()
                    .map(|id| project(&ElemOrigin::Shape(*source, *id, level + 1)))
                    .collect(),
            ),
            Some(ShapeKind::Union(items)) => ElemOrigin::Union(
                items
                    .iter()
                    .map(|id| {
                        flat_origin(
                            env,
                            heap,
                            &ElemOrigin::Shape(*source, *id, level + 1),
                            depth,
                        )
                    })
                    .collect(),
            ),
            _ => src.clone(),
        },
        ElemOrigin::Values(items) => ElemOrigin::Union(
            items
                .iter()
                .flat_map(flatten_choices)
                .map(|(_, val)| match val {
                    SymVal::Arr(id) => project(&heap.array(id).inferred_origin()),
                    _ => ElemOrigin::Filled(Box::new(val)),
                })
                .collect(),
        ),
        ElemOrigin::Filled(v) => {
            flat_origin(env, heap, &ElemOrigin::Values(vec![(**v).clone()]), depth)
        }
        ElemOrigin::Union(items) => ElemOrigin::Union(
            items
                .iter()
                .map(|item| flat_origin(env, heap, item, depth))
                .collect(),
        ),
        ElemOrigin::Entry(value, numeric) => {
            let key = if *numeric {
                ElemOrigin::FreshNumber
            } else {
                ElemOrigin::FreshString
            };
            ElemOrigin::Union(vec![key, project(value)])
        }
        _ => src.clone(),
    }
}

pub(super) fn step_arr_flat(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let SymVal::Arr(aid) = recv else {
        return q.catchable_error(st);
    };
    let arg0 = arg_or_undef(args, 0);
    for (mut st0, v0) in branch_choices(&st, &arg0) {
        let depth_known = match &v0 {
            SymVal::Undefined => Some(1),
            SymVal::Num(n) if n == "num-nan" || n == "num-ninf" => Some(0),
            SymVal::Num(n) if n == "num-pinf" => Some(64),
            SymVal::Num(n) => parse_const_finite(n).filter(|f| f.is_finite()).map(|f| {
                if f <= 0.0 {
                    0
                } else {
                    (f.trunc() as usize).min(64)
                }
            }),
            _ => {
                q.unsupported(st0);
                continue;
            }
        };
        let arr = st0.heap.array(aid).clone();
        let out_id = if let SymArr::Exact(items) = &arr
            && let Some(flat) = depth_known.and_then(|d| try_flatten_exact(&st0.heap, items, d))
        {
            st0.heap.alloc_arr(SymArr::Exact(flat))
        } else {
            let src = arr.inferred_origin();
            let origin = depth_known.map_or_else(
                || {
                    ElemOrigin::Union(
                        (0..=64)
                            .map(|d| flat_origin(q.env, &st0.heap, &src, d))
                            .collect(),
                    )
                },
                |depth| flat_origin(q.env, &st0.heap, &src, depth),
            );
            alloc_bounded_arr(ctx, &mut st0.heap, "flat_len", None, origin)
        };
        q.push_val(st0, f_idx, SymVal::Arr(out_id));
    }
}

fn is_valid_sym_pair(heap: &SymHeap, item: &SymVal) -> bool {
    flatten_choices(item)
        .into_iter()
        .all(|(_, leaf)| match leaf {
            SymVal::Arr(pid) => matches!(heap.array(pid), SymArr::Exact(pair) if pair.first().is_some_and(is_all_str)),
            _ => false,
        })
}

fn entry_value_origin(
    env: ProveEnv<'_>,
    heap: &SymHeap,
    origin: &ElemOrigin,
) -> Option<ElemOrigin> {
    let item = |value: &SymVal| -> Option<Vec<SymVal>> {
        flatten_choices(value)
            .into_iter()
            .map(|(_, leaf)| {
                let SymVal::Arr(id) = leaf else { return None };
                let SymArr::Exact(pair) = heap.array(id) else {
                    return None;
                };
                Some(arg_or_undef(pair, 1))
            })
            .collect()
    };
    Some(match origin {
        ElemOrigin::Shape(source, ty, depth) => {
            let ShapeKind::Tuple(items) = &source.schema(env.meta)?.nodes.get(*ty as usize)?.kind
            else {
                return None;
            };
            items.get(1).map_or_else(
                || ElemOrigin::Values(vec![SymVal::Undefined]),
                |k| ElemOrigin::Shape(*source, *k, depth + 1),
            )
        }
        ElemOrigin::MsgType(ty, depth) => {
            let Type::Tuple(items) = env.program.message.types.get(*ty as usize)? else {
                return None;
            };
            items.get(1).map_or_else(
                || ElemOrigin::Values(vec![SymVal::Undefined]),
                |k| ElemOrigin::MsgType(*k, depth + 1),
            )
        }
        ElemOrigin::Entry(o, _) => (**o).clone(),
        ElemOrigin::Filled(v) => ElemOrigin::Values(item(v)?),
        ElemOrigin::Values(values) => {
            let values = values.iter().map(item).collect::<Option<Vec<_>>>()?;
            ElemOrigin::Values(values.into_iter().flatten().collect())
        }
        ElemOrigin::Union(origins) => ElemOrigin::Union(
            origins
                .iter()
                .map(|o| entry_value_origin(env, heap, o))
                .collect::<Option<Vec<_>>>()?,
        ),
        _ => return None,
    })
}

pub(super) fn step_obj_from_entries(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    arg0: &SymVal,
    q: &mut StepQueues<'_, '_, '_>,
) {
    for (mut st0, v0) in branch_choices(&state, arg0) {
        match v0 {
            SymVal::Null | SymVal::Undefined => q.catchable_error(st0),
            SymVal::Arr(aid) => match st0.heap.array(aid).clone() {
                SymArr::Exact(items) if items.iter().all(|it| is_valid_sym_pair(&st0.heap, it)) => {
                    let mut obj = SymObj::default();
                    for item in items {
                        for (item_conds, leaf) in flatten_choices(&item) {
                            let SymVal::Arr(pid) = leaf else { continue };
                            let SymArr::Exact(pair) = st0.heap.array(pid) else {
                                continue;
                            };
                            for (key_conds, key) in flatten_choices(&pair[0]) {
                                let SymVal::Str(key) = key else { continue };
                                let presence = smt_and_all(&[
                                    smt_and_all(&item_conds),
                                    smt_and_all(&key_conds),
                                ]);
                                obj.dyn_entries.push((
                                    key,
                                    SymField {
                                        val: arg_or_undef(pair, 1),
                                        present: presence,
                                    },
                                ));
                            }
                        }
                    }
                    let oid = st0.heap.alloc_sym_obj(obj);
                    q.push_val(st0, f_idx, SymVal::Obj(oid));
                }
                SymArr::Exact(_) => q.unsupported(st0),
                arr @ SymArr::Symbolic { .. } => {
                    let SymArr::Symbolic {
                        len_var,
                        origin,
                        writes,
                        pushed,
                        ..
                    } = &arr
                    else {
                        unreachable!()
                    };
                    let values = entry_value_origin(q.env, &st0.heap, &arr.inferred_origin());
                    if values.is_none()
                        && super::helpers::origin_matches(q.env, origin, OriginCheck::IsValidEntry)
                            == Some(true)
                    {
                        q.push_unwind(st0.conds);
                        continue;
                    }
                    let open_presence = values.as_ref().map(|_| ctx.fresh_key_predicate());
                    step_sym_arr_checked(
                        st0,
                        f_idx,
                        len_var,
                        origin,
                        writes,
                        pushed,
                        OriginCheck::IsValidEntry,
                        is_valid_sym_pair,
                        |h| {
                            SymVal::Obj(h.alloc_sym_obj(SymObj {
                                open_kind: values.map(|origin| {
                                    OpenObjKind::FromEntries(origin, arr.sym_len_smt())
                                }),
                                open_presence,
                                ..SymObj::default()
                            }))
                        },
                        |h| SymVal::Obj(h.alloc_sym_obj(SymObj::default())),
                        q,
                    );
                }
            },
            _ => q.unsupported(st0),
        }
    }
}

pub(super) fn step_arr_is_array(
    state: PathState,
    f_idx: usize,
    arg0: &SymVal,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let arr_disj: Vec<String> = flatten_choices(arg0)
        .into_iter()
        .filter_map(|(cs_0, v0)| {
            matches!(v0, SymVal::Arr(_))
                .then(|| {
                    let mut full = state.conds.clone();
                    push_conds(&mut full, &cs_0).then(|| smt_and_all(&cs_0))
                })
                .flatten()
        })
        .collect();
    q.push_val(state, f_idx, SymVal::Bool(smt_or_all(&arr_disj)));
}

pub(super) fn step_obj_has_own(
    state: PathState,
    f_idx: usize,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let arg0 = arg_or_undef(args, 0);
    for (sto, obj_v) in branch_choices(&state, &arg0) {
        match obj_v {
            SymVal::Null | SymVal::Undefined => q.catchable_error(sto),
            SymVal::Obj(oid) => for_each_str_arg(&sto, args, 1, q, |stk, ks, q| {
                let has = crate::obj_sym::has(q.env.names, stk.heap.object(oid), &ks);
                q.push_val(stk, f_idx, SymVal::Bool(has));
            }),
            _ => q.unsupported(sto),
        }
    }
}

pub(super) fn step_str_from_char_code(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    arg0: &SymVal,
    q: &mut StepQueues<'_, '_, '_>,
) {
    for_each_num_arg(&state, std::slice::from_ref(arg0), 0, q, |st0, n, q| {
        let out = if let Some(f) = const_f64(&n) {
            let unit = if !f.is_finite() || f == 0.0 {
                0u16
            } else {
                f.trunc().rem_euclid(65_536.0) as u16
            };
            SymVal::Str(smt_string_literal(&[unit]))
        } else {
            let cv = ctx.fresh_decl("sfcc_s", "String");
            ctx.assert_global(&format!("(= (str.len {cv}) 1)"));
            SymVal::Str(cv)
        };
        q.push_val(st0, f_idx, out);
    });
}
