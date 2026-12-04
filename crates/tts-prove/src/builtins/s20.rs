//! Symbolic execution models for Engine Contract v18 (`Set`, `toSpliced`/`splice`, `isWellFormed`/`toWellFormed`, `Math.fround`, `contract/contract.md` §3.3, §10.2).

use tts_kernel::bytecode::Builtin;

use super::helpers::{
    OriginCheck, arg_or_undef, clamp_slice_bounds, exact_arg_arr, for_each_str_arg, fresh_int_eq,
    is_all_str, parse_const_slice_bound, step_sym_arr_checked,
};
use crate::domain::SymCtx;
use crate::smt::{const_f64, parse_const_finite, push_conds, smt_real_literal};
use crate::types::{ElemOrigin, IntConstraint, ShapeSource, SymArr, SymHeap, SymMap, SymVal};
use crate::unwind_sym::{
    PathState, StepQueues, alloc_bounded_arr, branch_choices, flatten_choices,
};

const SYM_STR_SET_SENTINEL: u32 = u32::MAX;

fn dedup_lit_entries(entries: &[(String, SymVal)]) -> Option<Vec<(String, SymVal)>> {
    if !entries.iter().all(|(k, _)| k.starts_with('"')) {
        return None;
    }
    let mut out: Vec<(String, SymVal)> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        if let Some(slot) = out.iter_mut().find(|(ek, _)| ek == k) {
            slot.1 = v.clone();
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    Some(out)
}

fn push_unique_set_key(entries: &mut Vec<(String, SymVal)>, no_deleted: bool, ks: String) {
    let dup = ks.starts_with('"')
        && no_deleted
        && entries.iter().all(|(ek, _)| ek.starts_with('"'))
        && entries.iter().any(|(ek, _)| ek == &ks);
    if !dup {
        entries.push((ks, SymVal::Undefined));
    }
}

fn exact_map_rows(m: &SymMap, is_set: bool) -> Option<Vec<(String, SymVal)>> {
    (m.val_schema.is_none() && m.deleted.is_empty()).then(|| {
        dedup_lit_entries(&m.entries)
            .or_else(|| (!is_set || m.entries.len() <= 1).then(|| m.entries.clone()))
    })?
}

fn iter_array(heap: &mut SymHeap, array: usize, mode: u8) -> Option<SymArr> {
    match heap.array(array).clone() {
        source @ SymArr::Exact(_) if mode == 1 => Some(source),
        SymArr::Exact(items) => Some(SymArr::Exact(
            items
                .into_iter()
                .enumerate()
                .map(|(i, value)| {
                    let index = SymVal::Num(smt_real_literal(i as f64));
                    if mode == 0 {
                        index
                    } else {
                        SymVal::Arr(heap.alloc_arr(SymArr::Exact(vec![index, value])))
                    }
                })
                .collect(),
        )),
        source if mode == 0 => Some(SymArr::symbolic(
            source.sym_len_smt(),
            ElemOrigin::FreshNumber,
        )),
        // Values (including entry values) share element identity with the
        // source. A new symbolic array ID would sample them independently.
        _ => None,
    }
}

pub(super) fn materialize_set_elements(
    ctx: &mut SymCtx<'_>,
    heap: &mut SymHeap,
    mid: usize,
) -> SymArr {
    let m = heap.map(mid);
    if let Some(rows) = exact_map_rows(m, true) {
        return SymArr::Exact(rows.into_iter().map(|(k, _)| SymVal::Str(k)).collect());
    }
    let origin = m.val_origin.clone().unwrap_or(ElemOrigin::FreshString);
    let lv = ctx.fresh_int(
        "set_len",
        IntConstraint::Range(0, Some(4_294_967_295), false),
    );
    SymArr::symbolic(lv, origin)
}

#[derive(Clone, Copy)]
enum DelMode {
    ToEnd,
    Const(usize),
    Symbolic,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn step_s20_builtin(
    ctx: &mut SymCtx<'_>,
    mut st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    args: &[SymVal],
    argc: u8,
    q: &mut StepQueues<'_, '_, '_>,
) -> Option<(PathState, SymVal)> {
    match builtin {
        Builtin::SetNew => step_set_new(st, f_idx, args, argc, q),
        Builtin::SetAdd => {
            let SymVal::Set(mid) = recv else {
                q.catchable_error(st);
                return None;
            };
            for_each_str_arg(&st, args, 0, q, |mut stk, ks, q| {
                let m = stk.heap.map_mut(mid);
                m.deleted.retain(|d| d != &ks);
                let no_deleted = m.deleted.is_empty();
                push_unique_set_key(&mut m.entries, no_deleted, ks);
                q.push_val(stk, f_idx, SymVal::Set(mid));
            });
        }
        Builtin::SetValues | Builtin::ArrayFrom => {
            let is_set = matches!(recv, SymVal::Set(_));
            let mode = if builtin == Builtin::ArrayFrom {
                if matches!(recv, SymVal::Map(_)) { 2 } else { 1 }
            } else {
                args.first()
                    .and_then(|arg| {
                        if let SymVal::Num(n) = arg {
                            parse_const_finite(n)
                        } else {
                            None
                        }
                    })
                    .map_or(0, |value| value as u8)
            };
            if let SymVal::Arr(array) = recv {
                let Some(items) = iter_array(&mut st.heap, array, mode) else {
                    q.push_unwind(st.conds);
                    return None;
                };
                let output = st.heap.alloc_arr(items);
                q.push_val(st, f_idx, SymVal::Arr(output));
                return None;
            }
            let (SymVal::Set(mid) | SymVal::Map(mid)) = recv else {
                q.catchable_error(st);
                return None;
            };
            let m = st.heap.map(mid).clone();
            let aid = if let Some(rows) = exact_map_rows(&m, is_set) {
                let items = rows
                    .into_iter()
                    .map(|(k, v)| {
                        let val = if is_set { SymVal::Str(k.clone()) } else { v };
                        match mode {
                            0 => SymVal::Str(k),
                            1 => val,
                            _ => SymVal::Arr(
                                st.heap.alloc_arr(SymArr::Exact(vec![SymVal::Str(k), val])),
                            ),
                        }
                    })
                    .collect();
                st.heap.alloc_arr(SymArr::Exact(items))
            } else {
                let values = m.val_origin.clone().or_else(|| {
                    m.val_schema
                        .filter(|&v| v != SYM_STR_SET_SENTINEL)
                        .map(|ty| ElemOrigin::Shape(ShapeSource::State, ty, 2))
                });
                let origin = match mode {
                    0 => ElemOrigin::FreshString,
                    1 => values.unwrap_or(if is_set {
                        ElemOrigin::FreshString
                    } else {
                        ElemOrigin::FreshNumber
                    }),
                    _ => {
                        let val = if is_set {
                            ElemOrigin::FreshString
                        } else {
                            values.unwrap_or(ElemOrigin::FreshNumber)
                        };
                        ElemOrigin::Entry(Box::new(val), false)
                    }
                };
                alloc_bounded_arr(ctx, &mut st.heap, "iter_len", Some("4294967295"), origin)
            };
            q.push_val(st, f_idx, SymVal::Arr(aid));
        }
        Builtin::ArrToSpliced | Builtin::ArrSplice => {
            step_arr_splice(ctx, st, f_idx, recv, args, builtin == Builtin::ArrSplice, q);
        }
        Builtin::StrIsWellFormed | Builtin::StrToWellFormed => {
            let SymVal::Str(s) = recv else {
                q.catchable_error(st);
                return None;
            };
            let out = ctx.step_str_well_formed(s, builtin == Builtin::StrToWellFormed, &st.conds);
            q.push_val(st, f_idx, out);
        }
        Builtin::MathFround => {
            let SymVal::Num(n) = recv else {
                q.unsupported(st);
                return None;
            };
            let out = if let Some(f) = const_f64(&n) {
                SymVal::Num(smt_real_literal(f64::from(f as f32)))
            } else {
                let (fk, fv) = (
                    ctx.fresh_decl("fr_nk", "Int"),
                    ctx.fresh_decl("fr_nv", "Real"),
                );
                ctx.assert_global(&format!(
                    "(and (or (= {fk} 0) (= {fk} 1) (= {fk} (- 1)) (= {fk} 2)) \
                     (=> (not (= {fk} 0)) (= {fv} 0.0)) (= (= {fk} 2) (= (nkind {n}) 2)) \
                     (=> (= (nkind {n}) 1) (= {fk} 1)) (=> (= (nkind {n}) (- 1)) (= {fk} (- 1))) \
                     (=> (and (= (nkind {n}) 0) (= (nval {n}) 0.0)) (and (= {fk} 0) (= {fv} 0.0))) \
                     (=> (and (= (nkind {n}) 0) (> (nval {n}) 0.0)) (or (and (= {fk} 0) (>= {fv} 0.0)) (= {fk} 1))) \
                     (=> (and (= (nkind {n}) 0) (< (nval {n}) 0.0)) (or (and (= {fk} 0) (<= {fv} 0.0)) (= {fk} (- 1)))) \
                     (=> (and (= (nkind {n}) 0) (>= (nval {n}) (- 340000000000000000000000000000000000000.0)) \
                              (<= (nval {n}) 340000000000000000000000000000000000000.0)) (= {fk} 0)))"
                ));
                SymVal::Num(format!(
                    "(mk-num {fk} {fv} (and (= {fk} 0) (= {fv} 0.0) (num-negative {n})))"
                ))
            };
            q.push_val(st, f_idx, out);
        }
        _ => return Some((st, recv)),
    }
    None
}

fn step_set_new(
    mut st: PathState,
    f_idx: usize,
    args: &[SymVal],
    argc: u8,
    q: &mut StepQueues<'_, '_, '_>,
) {
    if argc == 0 {
        let mid = st.heap.alloc_map(SymMap::empty(None));
        return q.push_val(st, f_idx, SymVal::Set(mid));
    }
    let arg0 = arg_or_undef(args, 0);
    for (mut st0, leaf) in branch_choices(&st, &arg0) {
        match leaf {
            SymVal::Undefined => {
                let mid = st0.heap.alloc_map(SymMap::empty(None));
                q.push_val(st0, f_idx, SymVal::Set(mid));
            }
            SymVal::Null => q.catchable_error(st0),
            SymVal::Set(src_mid) => {
                let mid = st0.heap.alloc_map(st0.heap.map(src_mid).clone());
                q.push_val(st0, f_idx, SymVal::Set(mid));
            }
            SymVal::Arr(aid) => match st0.heap.array(aid).clone() {
                SymArr::Exact(items) => {
                    let (mut entries, mut has_choice, mut uncond_bad) = (Vec::new(), false, false);
                    for it in &items {
                        let mut any_str = false;
                        for (cs, l) in flatten_choices(it) {
                            if matches!(l, SymVal::Str(_)) {
                                any_str = true;
                            } else {
                                let mut bst = st0.clone();
                                if push_conds(&mut bst.conds, &cs) {
                                    q.unsupported(bst);
                                }
                                uncond_bad |= cs.is_empty();
                            }
                        }
                        if uncond_bad || !any_str {
                            uncond_bad = true;
                            break;
                        }
                        match it {
                            SymVal::Str(ks) => push_unique_set_key(&mut entries, true, ks.clone()),
                            _ => has_choice = true,
                        }
                    }
                    if !uncond_bad {
                        let map = if has_choice {
                            SymMap::empty(Some(SYM_STR_SET_SENTINEL))
                        } else {
                            SymMap {
                                entries,
                                ..SymMap::empty(None)
                            }
                        };
                        let mid = st0.heap.alloc_map(map);
                        q.push_val(st0, f_idx, SymVal::Set(mid));
                    }
                }
                SymArr::Symbolic {
                    len_var,
                    origin,
                    writes,
                    pushed,
                    ..
                } => step_sym_arr_checked(
                    st0,
                    f_idx,
                    &len_var,
                    &origin,
                    &writes,
                    &pushed,
                    OriginCheck::IsStr,
                    |_, v| is_all_str(v),
                    |h| SymVal::Set(h.alloc_map(SymMap::empty(Some(SYM_STR_SET_SENTINEL)))),
                    |h| SymVal::Set(h.alloc_map(SymMap::empty(None))),
                    q,
                ),
            },
            _ => q.unsupported(st0),
        }
    }
}

fn step_arr_splice(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    in_place: bool,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let SymVal::Arr(aid) = recv else {
        return q.catchable_error(st);
    };
    let Some(r_items) = exact_arg_arr(&st, args, 1) else {
        return q.unsupported(st);
    };
    let start_raw = arg_or_undef(args, 0);
    let ins_opt = r_items.get(1).cloned();

    for (st0, sv) in branch_choices(&st, &start_raw) {
        let start_opt = match &sv {
            SymVal::Undefined => Some(0),
            SymVal::Num(n) => parse_const_slice_bound(n),
            _ => {
                q.unsupported(st0);
                continue;
            }
        };
        let del_branches: Vec<(PathState, DelMode)> = if r_items.is_empty() {
            vec![(st0, DelMode::ToEnd)]
        } else {
            branch_choices(&st0, &r_items[0])
                .into_iter()
                .filter_map(|(st1, dv)| {
                    let dm = match &dv {
                        SymVal::Undefined => DelMode::Const(0),
                        SymVal::Num(n) => match const_f64(n) {
                            Some(f) if f.is_infinite() && f.is_sign_positive() => DelMode::ToEnd,
                            Some(f) if !f.is_finite() || f <= 0.0 => DelMode::Const(0),
                            Some(f) => DelMode::Const(f.trunc() as usize),
                            None => DelMode::Symbolic,
                        },
                        _ => {
                            q.unsupported(st1);
                            return None;
                        }
                    };
                    Some((st1, dm))
                })
                .collect()
        };

        for (mut st1, del_mode) in del_branches {
            let src_arr = st1.heap.array(aid).clone();
            let (next_spliced, removed) =
                if let (SymArr::Exact(items), Some(sr), DelMode::ToEnd | DelMode::Const(_)) =
                    (&src_arr, start_opt, del_mode)
                {
                    let actual_start = clamp_slice_bounds(items.len(), sr, None).0;
                    let max_del = items.len() - actual_start;
                    let actual_del = match del_mode {
                        DelMode::ToEnd => max_del,
                        DelMode::Const(d) => d.min(max_del),
                        DelMode::Symbolic => unreachable!(),
                    };
                    let rem = items[actual_start..actual_start + actual_del].to_vec();
                    let mut sp = items[..actual_start].to_vec();
                    sp.extend(ins_opt.clone());
                    sp.extend_from_slice(&items[actual_start + actual_del..]);
                    (SymArr::Exact(sp), SymArr::Exact(rem))
                } else {
                    let src_len = src_arr.sym_len_smt();
                    let base_origin = src_arr.inferred_origin();
                    let rem_lv = ctx.fresh_decl("sp_rem", "Int");
                    let rem_rel = match (start_opt, del_mode) {
                        (_, DelMode::Const(0)) => format!("(= {rem_lv} 0)"),
                        (Some(0), DelMode::ToEnd) => format!("(= {rem_lv} {src_len})"),
                        (Some(0), DelMode::Const(d)) => {
                            format!("(= {rem_lv} (ite (<= {src_len} {d}) {src_len} {d}))")
                        }
                        (_, DelMode::Const(d)) => {
                            format!(
                                "(and (>= {rem_lv} 0) (<= {rem_lv} {src_len}) (<= {rem_lv} {d}))"
                            )
                        }
                        _ => format!("(and (>= {rem_lv} 0) (<= {rem_lv} {src_len}))"),
                    };
                    ctx.assert_global(&rem_rel);
                    let kept_lv = fresh_int_eq(ctx, "sp_kept", &format!("(- {src_len} {rem_lv})"));
                    let sp = if let Some(inserted) = &ins_opt {
                        let new_len = fresh_int_eq(ctx, "sp_insert", &format!("(+ {kept_lv} 1)"));
                        SymArr::symbolic(
                            new_len,
                            ElemOrigin::Union(vec![
                                base_origin.clone(),
                                ElemOrigin::Filled(Box::new(inserted.clone())),
                            ]),
                        )
                    } else {
                        SymArr::symbolic(kept_lv, base_origin.clone())
                    };
                    (sp, SymArr::symbolic(rem_lv, base_origin))
                };
            let out_id = if in_place {
                *st1.heap.array_mut(aid) = next_spliced;
                st1.heap.alloc_arr(removed)
            } else {
                st1.heap.alloc_arr(next_spliced)
            };
            q.push_val(st1, f_idx, SymVal::Arr(out_id));
        }
    }
}
