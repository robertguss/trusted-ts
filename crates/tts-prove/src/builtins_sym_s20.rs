//! Symbolic execution models for Engine Contract v18 (`Set`, `toSpliced`/`splice`, `isWellFormed`/`toWellFormed`, `Math.fround`, `contract/contract.md` §3.3, §10.2).

use std::collections::HashSet;

use tts_kernel::bytecode::Builtin;

use super::builtins_sym_ext::{
    clamp_slice_bounds, parse_const_slice_bound, resolve_concrete_smt_str,
};
use super::builtins_sym_s12::{msg_type_is_str, schema_is_str};
use super::builtins_sym_s15::const_f64;
use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymHeap, SymMap, SymVal, branch_choices, flatten_choices,
    push_conds,
};
use super::interp_sym::{PathState, parse_const_finite};
use super::smt::{smt_real_literal, smt_string_literal};
use super::unwind_sym::StepQueues;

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

pub(super) fn materialize_set_elements(
    ctx: &mut SymCtx<'_>,
    heap: &mut SymHeap,
    mid: usize,
) -> SymArr {
    let m = &heap.maps[mid];
    if m.val_schema.is_none() && m.deleted.is_empty() {
        if let Some(deduped) = dedup_lit_entries(&m.entries) {
            return SymArr::Exact(deduped.into_iter().map(|(k, _)| SymVal::Str(k)).collect());
        }
        if m.entries.len() <= 1 {
            return SymArr::Exact(
                m.entries
                    .iter()
                    .map(|(k, _)| SymVal::Str(k.clone()))
                    .collect(),
            );
        }
    }
    let origin = m
        .val_schema
        .filter(|&vty| vty != SYM_STR_SET_SENTINEL)
        .map_or(ElemOrigin::FreshString, ElemOrigin::StateSchema);
    let lv = ctx.fresh_decl("set_len", "Int");
    ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} 4294967295))"));
    SymArr::symbolic(lv, origin)
}

fn is_all_str(v: &SymVal) -> bool {
    flatten_choices(v)
        .into_iter()
        .all(|(_, l)| matches!(l, SymVal::Str(_)))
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
    q: &mut StepQueues<'_, '_>,
) {
    match builtin {
        Builtin::SetNew => step_set_new(ctx, st, f_idx, args, argc, q),
        Builtin::SetAdd => {
            let SymVal::Set(mid) = recv else {
                return q.catchable_error(ctx, st);
            };
            let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
            for (mut stk, v) in branch_choices(&st, &arg0) {
                let SymVal::Str(ks) = v else {
                    q.unsupported(ctx.program, stk);
                    continue;
                };
                let m = &mut stk.heap.maps[mid];
                m.deleted.retain(|d| d != &ks);
                let dup = ks.starts_with('"')
                    && m.deleted.is_empty()
                    && m.entries.iter().all(|(ek, _)| ek.starts_with('"'))
                    && m.entries.iter().any(|(ek, _)| ek == &ks);
                if !dup {
                    m.entries.push((ks, SymVal::Undefined));
                }
                q.push_val(stk, f_idx, SymVal::Set(mid));
            }
        }
        Builtin::SetValues => {
            let is_set = matches!(recv, SymVal::Set(_));
            let (SymVal::Set(mid) | SymVal::Map(mid)) = recv else {
                return q.catchable_error(ctx, st);
            };
            let mode = args
                .first()
                .and_then(|v| match v {
                    SymVal::Num(n) => parse_const_finite(n).map(|f| f as u8),
                    _ => None,
                })
                .unwrap_or(0);
            let m = st.heap.maps[mid].clone();
            let exact_rows = if m.val_schema.is_none() && m.deleted.is_empty() {
                dedup_lit_entries(&m.entries)
                    .or_else(|| (!is_set || m.entries.len() <= 1).then_some(m.entries))
            } else {
                None
            };
            let aid = if let Some(rows) = exact_rows {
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
                let vschema = m.val_schema.filter(|&v| v != SYM_STR_SET_SENTINEL);
                let default_v = if is_set {
                    ElemOrigin::FreshString
                } else {
                    ElemOrigin::FreshNumber
                };
                let origin = match mode {
                    0 => ElemOrigin::FreshString,
                    1 => vschema.map_or(default_v, ElemOrigin::StateSchema),
                    _ => {
                        let k_el = ctx.fresh_str("iter_k", false).0;
                        let v_el = if is_set {
                            k_el.clone()
                        } else if let Some(vty) = vschema {
                            let schema = ctx.meta.state_schema.clone();
                            ctx.instantiate_state_node(&schema, vty, &mut st.heap, false, 2)
                                .0
                        } else {
                            ctx.fresh_num("iter_v", true, false).0
                        };
                        let pid = st.heap.alloc_arr(SymArr::Exact(vec![k_el, v_el]));
                        ElemOrigin::Filled(Box::new(SymVal::Arr(pid)))
                    }
                };
                ctx.alloc_bounded_arr(&mut st.heap, "iter_len", Some("4294967295"), origin)
            };
            q.push_val(st, f_idx, SymVal::Arr(aid));
        }
        Builtin::ArrToSpliced | Builtin::ArrSplice => {
            step_arr_splice(ctx, st, f_idx, recv, args, builtin == Builtin::ArrSplice, q);
        }
        Builtin::StrIsWellFormed | Builtin::StrToWellFormed => {
            let SymVal::Str(s) = recv else {
                return q.catchable_error(ctx, st);
            };
            let out = if builtin == Builtin::StrIsWellFormed {
                if let Some(units) = resolve_concrete_smt_str(&s, &st.conds) {
                    let ok = char::decode_utf16(units.iter().copied()).all(|r| r.is_ok());
                    SymVal::Bool(ok.to_string())
                } else if ctx.well_formed_strs.contains(&s) {
                    SymVal::Bool("true".to_string())
                } else {
                    let wf = ctx.fresh_decl("str_wf", "Bool");
                    ctx.assert_global(&format!("(=> (= {s} \"\") {wf})"));
                    SymVal::Bool(wf)
                }
            } else if let Some(units) = resolve_concrete_smt_str(&s, &st.conds) {
                let mut buf = Vec::with_capacity(units.len());
                let mut ch_buf = [0u16; 2];
                for item in char::decode_utf16(units.iter().copied()) {
                    match item {
                        Ok(ch) => buf.extend_from_slice(ch.encode_utf16(&mut ch_buf)),
                        Err(_) => buf.push(0xFFFD),
                    }
                }
                let lit = smt_string_literal(&buf);
                ctx.well_formed_strs.insert(lit.clone());
                SymVal::Str(lit)
            } else if ctx.well_formed_strs.contains(&s) {
                SymVal::Str(s)
            } else {
                let sv = ctx.fresh_decl("str_twf", "String");
                ctx.assert_global(&format!("(= (str.len {sv}) (str.len {s}))"));
                ctx.well_formed_strs.insert(sv.clone());
                SymVal::Str(sv)
            };
            q.push_val(st, f_idx, out);
        }
        Builtin::MathFround => {
            let SymVal::Num(n) = recv else {
                return q.unsupported(ctx.program, st);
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
                SymVal::Num(format!("(mk-num {fk} {fv})"))
            };
            q.push_val(st, f_idx, out);
        }
        _ => unreachable!(),
    }
}

fn step_set_new(
    ctx: &SymCtx<'_>,
    mut st: PathState,
    f_idx: usize,
    args: &[SymVal],
    argc: u8,
    q: &mut StepQueues<'_, '_>,
) {
    if argc == 0 {
        let mid = st.heap.alloc_map(SymMap::empty(None));
        return q.push_val(st, f_idx, SymVal::Set(mid));
    }
    let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    for (mut st0, leaf) in branch_choices(&st, &arg0) {
        match leaf {
            SymVal::Undefined => {
                let mid = st0.heap.alloc_map(SymMap::empty(None));
                q.push_val(st0, f_idx, SymVal::Set(mid));
            }
            SymVal::Null => q.catchable_error(ctx, st0),
            SymVal::Set(src_mid) => {
                let mid = st0.heap.alloc_map(st0.heap.maps[src_mid].clone());
                q.push_val(st0, f_idx, SymVal::Set(mid));
            }
            SymVal::Arr(aid) => match st0.heap.arrays[aid].clone() {
                SymArr::Exact(items) => {
                    let mut entries: Vec<(String, SymVal)> = Vec::new();
                    let (mut has_choice, mut uncond_bad) = (false, false);
                    for it in &items {
                        let mut any_str = false;
                        for (cs, l) in flatten_choices(it) {
                            if matches!(l, SymVal::Str(_)) {
                                any_str = true;
                            } else {
                                let mut bst = st0.clone();
                                if push_conds(&mut bst.conds, &cs) {
                                    q.unsupported(ctx.program, bst);
                                }
                                uncond_bad |= cs.is_empty();
                            }
                        }
                        if uncond_bad || !any_str {
                            uncond_bad = true;
                            break;
                        }
                        if let SymVal::Str(ks) = it {
                            let dup = ks.starts_with('"')
                                && entries.iter().all(|(ek, _)| ek.starts_with('"'))
                                && entries.iter().any(|(ek, _)| ek == ks);
                            if !dup {
                                entries.push((ks.clone(), SymVal::Undefined));
                            }
                        } else {
                            has_choice = true;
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
                } => {
                    if !pushed
                        .iter()
                        .chain(writes.iter().map(|(_, v)| v))
                        .all(is_all_str)
                    {
                        q.unsupported(ctx.program, st0);
                        continue;
                    }
                    let origin_str = match &origin {
                        ElemOrigin::FreshString => true,
                        ElemOrigin::MsgType(ty) => {
                            msg_type_is_str(&ctx.program.message, *ty, &mut HashSet::new())
                        }
                        ElemOrigin::StateSchema(ty) => {
                            schema_is_str(&ctx.meta.state_schema, *ty, &mut HashSet::new())
                        }
                        ElemOrigin::Filled(v) => is_all_str(v),
                        ElemOrigin::FreshNumber => false,
                    };
                    if origin_str {
                        let mid = st0
                            .heap
                            .alloc_map(SymMap::empty(Some(SYM_STR_SET_SENTINEL)));
                        q.push_val(st0, f_idx, SymVal::Set(mid));
                    } else {
                        let mut empty_st = st0.clone();
                        if push_conds(&mut empty_st.conds, &[format!("(= {len_var} 0)")]) {
                            let mid = empty_st.heap.alloc_map(SymMap::empty(None));
                            q.push_val(empty_st, f_idx, SymVal::Set(mid));
                        }
                        if push_conds(&mut st0.conds, &[format!("(> {len_var} 0)")]) {
                            q.unsupported(ctx.program, st0);
                        }
                    }
                }
            },
            _ => q.unsupported(ctx.program, st0),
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
    q: &mut StepQueues<'_, '_>,
) {
    let SymVal::Arr(aid) = recv else {
        return q.catchable_error(ctx, st);
    };
    let Some(SymVal::Arr(raid)) = args.get(1).cloned() else {
        return q.unsupported(ctx.program, st);
    };
    let SymArr::Exact(r_items) = st.heap.arrays[raid].clone() else {
        return q.unsupported(ctx.program, st);
    };
    let start_raw = args.first().cloned().unwrap_or(SymVal::Undefined);
    let ins_opt = r_items.get(1).cloned();

    for (st0, sv) in branch_choices(&st, &start_raw) {
        let start_opt = match &sv {
            SymVal::Undefined => Some(0),
            SymVal::Num(n) => parse_const_slice_bound(n),
            _ => {
                q.unsupported(ctx.program, st0);
                continue;
            }
        };
        let del_branches: Vec<(PathState, DelMode)> = if r_items.is_empty() {
            vec![(st0, DelMode::ToEnd)]
        } else {
            let mut out = Vec::new();
            for (st1, dv) in branch_choices(&st0, &r_items[0]) {
                let dm = match &dv {
                    SymVal::Undefined => DelMode::Const(0),
                    SymVal::Num(n) if n == "num-nan" || n == "num-ninf" => DelMode::Const(0),
                    SymVal::Num(n) if n == "num-pinf" => DelMode::ToEnd,
                    SymVal::Num(n) => match parse_const_finite(n) {
                        Some(f) if f <= 0.0 => DelMode::Const(0),
                        Some(f) => DelMode::Const(f.trunc() as usize),
                        None => DelMode::Symbolic,
                    },
                    _ => {
                        q.unsupported(ctx.program, st1);
                        continue;
                    }
                };
                out.push((st1, dm));
            }
            out
        };

        for (mut st1, del_mode) in del_branches {
            let src_arr = st1.heap.arrays[aid].clone();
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
                let removed = items[actual_start..actual_start + actual_del].to_vec();
                let mut spliced = items[..actual_start].to_vec();
                spliced.extend(ins_opt.clone());
                spliced.extend_from_slice(&items[actual_start + actual_del..]);
                let out_id = if in_place {
                    st1.heap.arrays[aid] = SymArr::Exact(spliced);
                    st1.heap.alloc_arr(SymArr::Exact(removed))
                } else {
                    st1.heap.alloc_arr(SymArr::Exact(spliced))
                };
                q.push_val(st1, f_idx, SymVal::Arr(out_id));
                continue;
            }

            let src_len = src_arr.sym_len_smt();
            let base_origin = match &src_arr {
                SymArr::Symbolic { origin, .. } => origin.clone(),
                SymArr::Exact(items) if matches!(items.first(), Some(SymVal::Str(_))) => {
                    ElemOrigin::FreshString
                }
                SymArr::Exact(_) => ElemOrigin::FreshNumber,
            };
            let rem_lv = ctx.fresh_decl("sp_rem", "Int");
            let rem_rel = match (start_opt, del_mode) {
                (_, DelMode::Const(0)) => format!("(= {rem_lv} 0)"),
                (Some(0), DelMode::ToEnd) => format!("(= {rem_lv} {src_len})"),
                (Some(0), DelMode::Const(d)) => {
                    format!("(= {rem_lv} (ite (<= {src_len} {d}) {src_len} {d}))")
                }
                (_, DelMode::Const(d)) => {
                    format!("(and (>= {rem_lv} 0) (<= {rem_lv} {src_len}) (<= {rem_lv} {d}))")
                }
                _ => format!("(and (>= {rem_lv} 0) (<= {rem_lv} {src_len}))"),
            };
            ctx.assert_global(&rem_rel);
            let kept_lv = ctx.fresh_int_eq("sp_kept", &format!("(- {src_len} {rem_lv})"));
            let next_spliced = SymArr::Symbolic {
                len_var: kept_lv,
                origin: base_origin.clone(),
                writes: Vec::new(),
                pushed: ins_opt.iter().cloned().collect(),
            };
            let out_id = if in_place {
                st1.heap.arrays[aid] = next_spliced;
                st1.heap.alloc_arr(SymArr::symbolic(rem_lv, base_origin))
            } else {
                st1.heap.alloc_arr(next_spliced)
            };
            q.push_val(st1, f_idx, SymVal::Arr(out_id));
        }
    }
}
