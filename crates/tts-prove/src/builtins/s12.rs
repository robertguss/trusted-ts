//! Symbolic execution models for Slice 12 & Slice 14 stdlib builtins (`At`, `ArrFlat`, `ObjFromEntries`, `ArrIsArray`, `ObjHasOwn`, `StrFromCharCode`).

use std::collections::BTreeMap;

use tts_engine::compiler::meta::ShapeKind;
use tts_kernel::message::Type;

use super::helpers::{
    OriginCheck, arg_or_undef, fork_empty_sym_arr, is_all_str, origin_matches,
    resolve_concrete_smt_str, sym_obj_has_own_smt,
};
use crate::domain::SymCtx;
use crate::smt::{
    const_f64, parse_const_finite, push_conds, smt_and_all, smt_or_all, smt_string_literal,
};
use crate::types::{ElemOrigin, ProveEnv, SymArr, SymField, SymHeap, SymVal};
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
                let (cond, then_s) = match idx_kind {
                    Some(k) if k >= 0 => (
                        format!("(> (str.len {s}) {k})"),
                        format!("(str.substr {s} {k} 1)"),
                    ),
                    Some(k) => {
                        let need = -k;
                        (
                            format!("(>= (str.len {s}) {need})"),
                            format!("(str.substr {s} (- (str.len {s}) {need}) 1)"),
                        )
                    }
                    None => {
                        let cv = ctx.fresh_decl("sat_s", "String");
                        let ib = ctx.fresh_decl("sat_ib", "Bool");
                        ctx.assert_global(&format!(
                            "(and (= (str.len {cv}) 1) (=> {ib} (> (str.len {s}) 0)))"
                        ));
                        (ib, cv)
                    }
                };
                SymVal::choice(cond, SymVal::Str(then_s), SymVal::Undefined)
            }
            SymVal::Arr(aid) => match st0.heap.arrays[*aid].clone() {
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
                ref sym @ SymArr::Symbolic { ref origin, .. } => {
                    let total_len = sym.sym_len_smt();
                    let (cond, idx_s) = match idx_kind {
                        Some(k) if k >= 0 => (format!("(> {total_len} {k})"), k.to_string()),
                        Some(k) => {
                            let need = -k;
                            (
                                format!("(>= {total_len} {need})"),
                                format!("(- {total_len} {need})"),
                            )
                        }
                        None => {
                            let ib = ctx.fresh_decl("aat_ib", "Bool");
                            let iv = ctx.fresh_decl("aat_i", "Int");
                            ctx.assert_global(&format!(
                                "(and (>= {iv} 0) (=> {ib} (> {total_len} 0)))"
                            ));
                            (ib, iv)
                        }
                    };
                    let elem = ctx.symbolic_array_elem(*aid, origin, Some(&idx_s), &mut st0.heap);
                    SymVal::choice(cond, elem, SymVal::Undefined)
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
            SymVal::Arr(cid) => match &heap.arrays[*cid] {
                SymArr::Exact(child) => out.extend(try_flatten_exact(heap, child, depth - 1)?),
                SymArr::Symbolic { .. } => return None,
            },
            SymVal::Choice { .. } => return None,
            other => out.push(other.clone()),
        }
    }
    Some(out)
}

fn unwrap_array_origin(env: ProveEnv<'_>, origin: &ElemOrigin, depth: usize) -> ElemOrigin {
    let mut cur = origin.clone();
    for _ in 0..depth {
        match cur {
            ElemOrigin::MsgType(ty)
                if let Type::Array(inner) = &env.program.message.types[ty as usize] =>
            {
                cur = ElemOrigin::MsgType(*inner);
            }
            ElemOrigin::StateSchema(ty)
                if let Some(n) = env.meta.state_schema.nodes.get(ty as usize)
                    && let ShapeKind::Array(inner) = &n.kind =>
            {
                cur = ElemOrigin::StateSchema(*inner);
            }
            _ => return cur,
        }
    }
    cur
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
        let out_id = match st0.heap.arrays[aid].clone() {
            SymArr::Exact(items) => {
                if let Some(flat) =
                    depth_known.and_then(|d| try_flatten_exact(&st0.heap, &items, d))
                {
                    st0.heap.alloc_arr(SymArr::Exact(flat))
                } else {
                    alloc_bounded_arr(
                        ctx,
                        &mut st0.heap,
                        "flat_len",
                        None,
                        ElemOrigin::FreshNumber,
                    )
                }
            }
            SymArr::Symbolic { origin, .. } => {
                let unwrapped = unwrap_array_origin(q.env, &origin, depth_known.unwrap_or(1));
                alloc_bounded_arr(ctx, &mut st0.heap, "flat_len", None, unwrapped)
            }
        };
        q.push_val(st0, f_idx, SymVal::Arr(out_id));
    }
}

fn is_valid_sym_pair(heap: &SymHeap, item: &SymVal) -> bool {
    flatten_choices(item)
        .into_iter()
        .all(|(_, leaf)| match leaf {
            SymVal::Arr(pid) => matches!(&heap.arrays[pid], SymArr::Exact(pair) if pair.first().is_some_and(is_all_str)),
            _ => false,
        })
}

pub(super) fn step_obj_from_entries(
    state: PathState,
    f_idx: usize,
    arg0: &SymVal,
    q: &mut StepQueues<'_, '_, '_>,
) {
    for (mut st0, v0) in branch_choices(&state, arg0) {
        match v0 {
            SymVal::Null | SymVal::Undefined => q.catchable_error(st0),
            SymVal::Arr(aid) => match st0.heap.arrays[aid].clone() {
                SymArr::Exact(items) if items.iter().all(|it| is_valid_sym_pair(&st0.heap, it)) => {
                    let mut fields = BTreeMap::new();
                    for it in &items {
                        if let SymVal::Arr(pid) = it
                            && let SymArr::Exact(pair) = &st0.heap.arrays[*pid]
                            && let Some(SymVal::Str(ks)) = pair.first()
                            && let Some(units) = resolve_concrete_smt_str(ks, &st0.conds)
                            && let Some(kid) = q.env.names.find(&units)
                        {
                            fields.insert(kid, SymField::definite(arg_or_undef(pair, 1)));
                        }
                    }
                    let oid = st0.heap.alloc_obj(fields);
                    q.push_val(st0, f_idx, SymVal::Obj(oid));
                }
                SymArr::Exact(_) => q.unsupported(st0),
                SymArr::Symbolic {
                    len_var,
                    origin,
                    writes,
                    pushed,
                } => {
                    if !pushed
                        .iter()
                        .chain(writes.iter().map(|(_, v)| v))
                        .all(|it| is_valid_sym_pair(&st0.heap, it))
                    {
                        q.unsupported(st0);
                        continue;
                    }
                    let origin_ok = origin_matches(q.env, &origin, OriginCheck::IsValidEntry)
                        .unwrap_or_else(|| {
                            matches!(&origin, ElemOrigin::Filled(v) if is_valid_sym_pair(&st0.heap, v))
                        });
                    if origin_ok {
                        let oid = st0.heap.alloc_obj(BTreeMap::new());
                        q.push_val(st0, f_idx, SymVal::Obj(oid));
                    } else {
                        fork_empty_sym_arr(
                            st0,
                            &len_var,
                            f_idx,
                            q,
                            |h| SymVal::Obj(h.alloc_obj(BTreeMap::new())),
                            |st, q| q.unsupported(st),
                        );
                    }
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
    let (arg0, arg1) = (arg_or_undef(args, 0), arg_or_undef(args, 1));
    for (sto, obj_v) in branch_choices(&state, &arg0) {
        match obj_v {
            SymVal::Null | SymVal::Undefined => q.catchable_error(sto),
            SymVal::Obj(oid) => {
                for (stk, key_v) in branch_choices(&sto, &arg1) {
                    let SymVal::Str(ks) = key_v else {
                        q.unsupported(stk);
                        continue;
                    };
                    let has = sym_obj_has_own_smt(q.env.names, &stk.heap.objs[oid], &ks);
                    q.push_val(stk, f_idx, SymVal::Bool(has));
                }
            }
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
    for (st0, v0) in branch_choices(&state, arg0) {
        let SymVal::Num(n) = v0 else {
            q.unsupported(st0);
            continue;
        };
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
    }
}
