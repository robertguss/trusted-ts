//! Shared leaf helpers for symbolic builtin execution (`contract.md` §10.2).

use std::collections::HashSet;

use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};
use tts_kernel::message::{Literal, MessageType, Type};

use crate::domain::SymCtx;
use crate::smt::{parse_const_finite, push_conds, smt_not};
use crate::types::{ElemOrigin, IntConstraint, ProveEnv, SymArr, SymHeap, SymVal};
use crate::unwind_sym::{PathState, StepQueues, branch_choices, flatten_choices};

#[derive(Clone, Copy)]
pub(super) enum OriginCheck {
    CanBeComposite,
    CanHoldMap,
    IsValidEntry,
    IsStr,
}

pub(super) fn arg_or_undef(args: &[SymVal], idx: usize) -> SymVal {
    args.get(idx).cloned().unwrap_or(SymVal::Undefined)
}

pub(super) fn fresh_str(ctx: &mut SymCtx<'_>, prefix: &str) -> SymVal {
    SymVal::Str(ctx.fresh_decl(&format!("{prefix}_s"), "String"))
}

pub(super) fn int_num(iv: String) -> SymVal {
    SymVal::Num(format!("(num-finite (to_real {iv}))"))
}

pub(super) fn fresh_bounded_int(ctx: &mut SymCtx<'_>, prefix: &str, min: i64) -> SymVal {
    int_num(ctx.fresh_int(prefix, IntConstraint::Range(min, None, false)))
}

pub(super) fn fresh_int_eq(ctx: &mut SymCtx<'_>, prefix: &str, expr: &str) -> String {
    ctx.fresh_int(prefix, IntConstraint::Eq(expr, None))
}

pub(super) fn exact_arg_arr(st: &PathState, args: &[SymVal], idx: usize) -> Option<Vec<SymVal>> {
    let SymVal::Arr(aid) = args.get(idx)? else {
        return None;
    };
    match st.heap.array(*aid) {
        SymArr::Exact(items) => Some(items.clone()),
        SymArr::Symbolic { .. } => None,
    }
}

pub(super) fn fork_err_cond(
    mut st: PathState,
    err_cond: String,
    catchable: bool,
    q: &mut StepQueues<'_, '_, '_>,
) -> Option<PathState> {
    if let Some(bad) = st.forked_with(err_cond.clone()) {
        if catchable {
            q.catchable_error(bad);
        } else {
            q.unsupported(bad);
        }
    }
    st.push_cond(smt_not(&err_cond)).then_some(st)
}

fn for_each_typed_arg(
    st: &PathState,
    args: &[SymVal],
    idx: usize,
    want_str: bool,
    q: &mut StepQueues<'_, '_, '_>,
    mut f: impl FnMut(PathState, String, &mut StepQueues<'_, '_, '_>),
) {
    let arg = arg_or_undef(args, idx);
    for (next, v) in branch_choices(st, &arg) {
        match (want_str, v) {
            (true, SymVal::Str(s)) | (false, SymVal::Num(s)) => f(next, s, q),
            _ => q.unsupported(next),
        }
    }
}

pub(super) fn for_each_str_arg(
    st: &PathState,
    args: &[SymVal],
    idx: usize,
    q: &mut StepQueues<'_, '_, '_>,
    f: impl FnMut(PathState, String, &mut StepQueues<'_, '_, '_>),
) {
    for_each_typed_arg(st, args, idx, true, q, f);
}

pub(super) fn for_each_num_arg(
    st: &PathState,
    args: &[SymVal],
    idx: usize,
    q: &mut StepQueues<'_, '_, '_>,
    f: impl FnMut(PathState, String, &mut StepQueues<'_, '_, '_>),
) {
    for_each_typed_arg(st, args, idx, false, q, f);
}

pub(super) fn alloc_or_update_arr(
    heap: &mut SymHeap,
    aid: usize,
    in_place: bool,
    arr: SymArr,
) -> usize {
    if in_place {
        *heap.array_mut(aid) = arr;
        aid
    } else {
        heap.alloc_arr(arr)
    }
}

pub(super) fn fork_empty_sym_arr(
    mut st: PathState,
    len_var: &str,
    f_idx: usize,
    q: &mut StepQueues<'_, '_, '_>,
    make_empty: impl FnOnce(&mut SymHeap) -> SymVal,
    on_nonempty: impl FnOnce(PathState, &mut StepQueues<'_, '_, '_>),
) {
    if let Some(mut empty_st) = st.forked_with(format!("(= {len_var} 0)")) {
        let val = make_empty(&mut empty_st.heap);
        q.push_val(empty_st, f_idx, val);
    }
    if st.push_cond(format!("(> {len_var} 0)")) {
        on_nonempty(st, q);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn step_sym_arr_checked(
    mut st: PathState,
    f_idx: usize,
    len_var: &str,
    origin: &ElemOrigin,
    writes: &[(String, SymVal)],
    pushed: &[SymVal],
    check: OriginCheck,
    elem_ok: impl Fn(&SymHeap, &SymVal) -> bool,
    make_ok: impl FnOnce(&mut SymHeap) -> SymVal,
    make_empty: impl FnOnce(&mut SymHeap) -> SymVal,
    q: &mut StepQueues<'_, '_, '_>,
) {
    if !pushed
        .iter()
        .chain(writes.iter().map(|(_, v)| v))
        .all(|it| elem_ok(&st.heap, it))
    {
        return q.unsupported(st);
    }
    let origin_ok = origin_matches(q.env, origin, check)
        .unwrap_or_else(|| matches!(origin, ElemOrigin::Filled(v) if elem_ok(&st.heap, v)));
    if origin_ok {
        let out = make_ok(&mut st.heap);
        q.push_val(st, f_idx, out);
    } else {
        fork_empty_sym_arr(st, len_var, f_idx, q, make_empty, |st, q| q.unsupported(st));
    }
}

pub(super) fn is_all_str(v: &SymVal) -> bool {
    flatten_choices(v)
        .into_iter()
        .all(|(_, l)| matches!(l, SymVal::Str(_)))
}

fn schema_matches(sc: &ShapeSchema, id: u32, check: OriginCheck, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return !matches!(check, OriginCheck::CanBeComposite | OriginCheck::CanHoldMap);
    }
    let Some(node) = sc.nodes.get(id as usize) else {
        return matches!(check, OriginCheck::CanBeComposite);
    };
    match (check, &node.kind) {
        (
            OriginCheck::CanBeComposite,
            ShapeKind::Any
            | ShapeKind::Array(_)
            | ShapeKind::Tuple(_)
            | ShapeKind::Object { .. }
            | ShapeKind::Map(_)
            | ShapeKind::Set(_),
        ) => true,
        (OriginCheck::CanHoldMap, ShapeKind::Map(_) | ShapeKind::Set(_)) => true,
        (OriginCheck::CanHoldMap, ShapeKind::Array(e)) => schema_matches(sc, *e, check, seen),
        (OriginCheck::CanHoldMap, ShapeKind::Tuple(xs) | ShapeKind::Union(xs)) => {
            xs.iter().any(|&m| schema_matches(sc, m, check, seen))
        }
        (OriginCheck::CanHoldMap, ShapeKind::Object { fields, rest }) => fields
            .iter()
            .map(|f| f.ty)
            .chain(rest.iter().copied())
            .any(|ty| schema_matches(sc, ty, check, seen)),
        (OriginCheck::CanBeComposite, ShapeKind::Union(ms)) => {
            ms.iter().any(|&m| schema_matches(sc, m, check, seen))
        }
        (OriginCheck::IsStr, ShapeKind::String | ShapeKind::Literal(Literal::Text(_))) => true,
        (OriginCheck::IsValidEntry, ShapeKind::Tuple(elems)) => elems
            .first()
            .is_some_and(|&kty| schema_matches(sc, kty, OriginCheck::IsStr, &mut HashSet::new())),
        (OriginCheck::IsStr | OriginCheck::IsValidEntry, ShapeKind::Union(ms)) => {
            ms.iter().all(|&m| schema_matches(sc, m, check, seen))
        }
        _ => false,
    }
}

fn msg_type_matches(
    mt: &MessageType,
    id: u32,
    check: OriginCheck,
    seen: &mut HashSet<u32>,
) -> bool {
    if !seen.insert(id) {
        return !matches!(check, OriginCheck::CanBeComposite);
    }
    match (check, &mt.types[id as usize]) {
        (OriginCheck::CanBeComposite, Type::Array(_) | Type::Tuple(_) | Type::Object(_)) => true,
        (OriginCheck::CanBeComposite, Type::Union(ms)) => {
            ms.iter().any(|m| msg_type_matches(mt, m.ty, check, seen))
        }
        (OriginCheck::IsStr, Type::String | Type::Literal(Literal::Text(_))) => true,
        (OriginCheck::IsValidEntry, Type::Tuple(elems)) => elems
            .first()
            .is_some_and(|&kty| msg_type_matches(mt, kty, OriginCheck::IsStr, &mut HashSet::new())),
        (OriginCheck::IsStr | OriginCheck::IsValidEntry, Type::Union(ms)) => {
            ms.iter().all(|m| msg_type_matches(mt, m.ty, check, seen))
        }
        _ => false,
    }
}

pub(super) fn origin_matches(
    env: ProveEnv<'_>,
    origin: &ElemOrigin,
    check: OriginCheck,
) -> Option<bool> {
    match origin {
        ElemOrigin::Shape(source, ty, _) => source
            .schema(env.meta)
            .map(|schema| schema_matches(schema, *ty, check, &mut HashSet::new())),
        ElemOrigin::MsgType(ty, _) => Some(msg_type_matches(
            &env.program.message,
            *ty,
            check,
            &mut HashSet::new(),
        )),
        ElemOrigin::FreshString => Some(matches!(check, OriginCheck::IsStr)),
        ElemOrigin::FreshNumber | ElemOrigin::FreshBool => Some(false),
        ElemOrigin::OpaqueTuple => Some(matches!(
            check,
            OriginCheck::CanBeComposite | OriginCheck::CanHoldMap
        )),
        ElemOrigin::JsonVal(_) => Some(matches!(check, OriginCheck::CanBeComposite)),
        ElemOrigin::Entry(value, numeric) => Some(match check {
            OriginCheck::CanBeComposite => true,
            OriginCheck::IsValidEntry => !numeric,
            OriginCheck::CanHoldMap => origin_matches(env, value, check).unwrap_or(true),
            OriginCheck::IsStr => false,
        }),
        ElemOrigin::Union(origins) => {
            let results = origins.iter().map(|o| origin_matches(env, o, check));
            Some(
                if matches!(check, OriginCheck::CanBeComposite | OriginCheck::CanHoldMap) {
                    results.into_iter().any(|o| o.unwrap_or(true))
                } else {
                    results.into_iter().all(|o| o.unwrap_or(false))
                },
            )
        }
        ElemOrigin::Values(values) => matches!(check, OriginCheck::IsStr).then(|| {
            values
                .iter()
                .flat_map(flatten_choices)
                .all(|(_, v)| matches!(v, SymVal::Str(_)))
        }),
        ElemOrigin::Filled(_) => None,
    }
}

pub(super) fn check_arr_no_composite(
    st: &PathState,
    aid: usize,
    q: &mut StepQueues<'_, '_, '_>,
) -> bool {
    let emit_bad = |it: &SymVal, q: &mut StepQueues<'_, '_, '_>| -> bool {
        let mut uncond = false;
        for (cs_i, leaf) in flatten_choices(it) {
            if matches!(
                leaf,
                SymVal::Obj(_) | SymVal::Arr(_) | SymVal::Map(_) | SymVal::Set(_)
            ) {
                let mut bst = st.clone();
                if push_conds(&mut bst.conds, &cs_i) {
                    q.unsupported(bst);
                }
                uncond |= cs_i.is_empty();
            }
        }
        uncond
    };
    match st.heap.array(aid).clone() {
        SymArr::Exact(items) => !items.iter().any(|it| emit_bad(it, q)),
        SymArr::Symbolic {
            len_var,
            origin,
            writes,
            pushed,
            ..
        } => {
            match (
                &origin,
                origin_matches(q.env, &origin, OriginCheck::CanBeComposite),
            ) {
                (_, Some(true)) => {
                    if let Some(bst) = st.forked_with(format!("(> {len_var} 0)")) {
                        q.unsupported(bst);
                    }
                }
                (ElemOrigin::Filled(v), None) if emit_bad(v, q) => return false,
                _ => {}
            }
            !pushed
                .iter()
                .chain(writes.iter().map(|(_, v)| v))
                .any(|it| emit_bad(it, q))
        }
    }
}

fn check_arg_pred(
    st: &PathState,
    arg_opt: Option<&SymVal>,
    allow_missing: bool,
    q: &mut StepQueues<'_, '_, '_>,
    pred: impl Fn(&SymVal) -> bool,
) -> Vec<PathState> {
    let Some(arg) = arg_opt else {
        return if allow_missing {
            vec![st.clone()]
        } else {
            Vec::new()
        };
    };
    let mut out = Vec::new();
    for (next, v) in branch_choices(st, arg) {
        if pred(&v) {
            out.push(next);
        } else {
            q.unsupported(next);
        }
    }
    out
}

pub(super) fn check_optional_num_arg(
    st: &PathState,
    arg_opt: Option<&SymVal>,
    q: &mut StepQueues<'_, '_, '_>,
) -> Vec<PathState> {
    check_arg_pred(st, arg_opt, true, q, |v| {
        matches!(v, SymVal::Undefined | SymVal::Num(_))
    })
}

pub(super) fn check_str_arg(
    st: &PathState,
    arg_opt: Option<&SymVal>,
    allow_undef: bool,
    q: &mut StepQueues<'_, '_, '_>,
) -> Vec<PathState> {
    check_arg_pred(st, arg_opt, allow_undef, q, |v| {
        matches!(v, SymVal::Str(_)) || (allow_undef && matches!(v, SymVal::Undefined))
    })
}

pub(super) fn combine_arrays(ctx: &mut SymCtx<'_>, left: &SymArr, right: &SymArr) -> SymArr {
    match (left, right) {
        (SymArr::Exact(a), SymArr::Exact(b)) => SymArr::Exact(a.iter().chain(b).cloned().collect()),
        (SymArr::Exact(a), sym @ SymArr::Symbolic { .. }) if a.is_empty() => sym.clone(),
        (sym @ SymArr::Symbolic { .. }, SymArr::Exact(b)) => {
            let mut combined = sym.clone();
            if let SymArr::Symbolic { pushed, .. } = &mut combined {
                pushed.extend(b.iter().cloned());
            }
            combined
        }
        _ => {
            let lv = fresh_int_eq(
                ctx,
                "cat_len",
                &format!("(+ {} {})", left.sym_len_smt(), right.sym_len_smt()),
            );
            SymArr::symbolic(
                lv,
                ElemOrigin::Union(vec![left.inferred_origin(), right.inferred_origin()]),
            )
        }
    }
}

pub(super) fn parse_const_slice_bound(s: &str) -> Option<i64> {
    match s {
        "num-nan" => Some(0),
        "num-pinf" => Some(i64::MAX / 2),
        "num-ninf" => Some(i64::MIN / 2),
        _ => parse_const_finite(s)
            .filter(|n| n.is_finite())
            .map(|n| n.trunc() as i64),
    }
}

pub(super) fn clamp_slice_bounds(len: usize, sr: i64, eo: Option<i64>) -> (usize, usize) {
    let n = len as i64;
    let clamp = |v: i64| (if v < 0 { (n + v).max(0) } else { v.min(n) }) as usize;
    (clamp(sr), clamp(eo.unwrap_or(n)))
}

pub(super) fn for_each_slice_bounds(
    st: &PathState,
    start_raw: &SymVal,
    end_raw: &SymVal,
    q: &mut StepQueues<'_, '_, '_>,
    mut body: impl FnMut(PathState, Option<i64>, Option<Option<i64>>, &mut StepQueues<'_, '_, '_>),
) {
    let parse_b = |v: &SymVal, undef: Option<Option<i64>>| match v {
        SymVal::Undefined => Ok(undef),
        SymVal::Num(n) => Ok(parse_const_slice_bound(n).map(Some)),
        _ => Err(()),
    };
    for (st0, v0) in branch_choices(st, start_raw) {
        let Ok(s_opt) = parse_b(&v0, Some(Some(0))) else {
            q.unsupported(st0);
            continue;
        };
        let start_i64 = s_opt.flatten();
        for (st1, v1) in branch_choices(&st0, end_raw) {
            let Ok(end_opt) = parse_b(&v1, Some(None)) else {
                q.unsupported(st1);
                continue;
            };
            body(st1, start_i64, end_opt, q);
        }
    }
}

pub(super) use crate::smt::resolve_concrete_smt_str;
