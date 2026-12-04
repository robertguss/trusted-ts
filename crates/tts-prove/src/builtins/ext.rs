//! Symbolic execution handlers for global, namespace, and `Map` builtins (`contract.md` §10.2).

use std::collections::HashSet;

use tts_engine::engine::interp::{Machine, Step};
use tts_kernel::bytecode::{Builtin, Function, Op, Program};
use tts_kernel::names::{LENGTH, SIZE};
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

use super::helpers::{
    OriginCheck, arg_or_undef, check_optional_num_arg, clamp_slice_bounds, for_each_num_arg,
    for_each_slice_bounds, for_each_str_arg, fork_err_cond, fresh_int_eq, fresh_str, int_num,
    origin_matches, resolve_concrete_smt_str,
};
use crate::domain::SymCtx;
use crate::smt::{parse_const_finite, push_conds, smt_not, smt_real_literal, smt_string_literal};
use crate::types::{
    ElemOrigin, IntConstraint, OpenObjKind, ProveEnv, ShapeSource, SymArr, SymField, SymHeap,
    SymMap, SymObj, SymVal,
};
use crate::unwind_sym::{
    PathState, StepQueues, alloc_bounded_arr, branch_choices, sym_val_cycle_cond,
};

fn origin_can_hold_map(
    env: ProveEnv<'_>,
    heap: &SymHeap,
    origin: &ElemOrigin,
    seen_objs: &mut HashSet<usize>,
    seen_arrs: &mut HashSet<usize>,
) -> bool {
    match origin {
        ElemOrigin::Filled(value) => sym_val_can_hold_map(env, heap, value, seen_objs, seen_arrs),
        ElemOrigin::Values(values) => values
            .iter()
            .any(|v| sym_val_can_hold_map(env, heap, v, seen_objs, seen_arrs)),
        ElemOrigin::Union(origins) => origins
            .iter()
            .any(|o| origin_can_hold_map(env, heap, o, seen_objs, seen_arrs)),
        ElemOrigin::Entry(o, _) => origin_can_hold_map(env, heap, o, seen_objs, seen_arrs),
        _ => origin_matches(env, origin, OriginCheck::CanHoldMap).unwrap_or(true),
    }
}

fn sym_val_can_hold_map(
    env: ProveEnv<'_>,
    heap: &SymHeap,
    val: &SymVal,
    seen_objs: &mut HashSet<usize>,
    seen_arrs: &mut HashSet<usize>,
) -> bool {
    match val {
        SymVal::Map(_) | SymVal::Set(_) => true,
        SymVal::Choice {
            then_val, else_val, ..
        } => {
            sym_val_can_hold_map(env, heap, then_val, seen_objs, seen_arrs)
                || sym_val_can_hold_map(env, heap, else_val, seen_objs, seen_arrs)
        }
        SymVal::Obj(oid) if seen_objs.insert(*oid) => {
            let obj = heap.object(*oid);
            matches!(&obj.open_kind, Some(OpenObjKind::FromEntries(origin, _))
                if origin_can_hold_map(env, heap, origin, seen_objs, seen_arrs))
                || obj
                    .fields
                    .values()
                    .chain(obj.dyn_entries.iter().map(|(_, f)| f))
                    .chain(obj.open_reads.values())
                    .filter(|f| f.present != "false")
                    .any(|f| sym_val_can_hold_map(env, heap, &f.val, seen_objs, seen_arrs))
        }
        SymVal::Arr(aid) if seen_arrs.insert(*aid) => match heap.array(*aid) {
            SymArr::Exact(items) => items
                .iter()
                .any(|it| sym_val_can_hold_map(env, heap, it, seen_objs, seen_arrs)),
            SymArr::Symbolic {
                origin,
                pushed,
                writes,
                ..
            } => {
                origin_can_hold_map(env, heap, origin, seen_objs, seen_arrs)
                    || pushed
                        .iter()
                        .chain(writes.iter().map(|(_, it)| it))
                        .any(|it| sym_val_can_hold_map(env, heap, it, seen_objs, seen_arrs))
            }
        },
        _ => false,
    }
}

pub(super) fn step_global_or_ns_builtin(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    builtin: Builtin,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) -> Option<PathState> {
    let arg0 = arg_or_undef(args, 0);
    match builtin {
        Builtin::NumIsFinite
        | Builtin::NumIsNaN
        | Builtin::NumIsInteger
        | Builtin::NumIsSafeInteger => {
            for (st0, v0) in branch_choices(&state, &arg0) {
                let b_expr = if let SymVal::Num(n) = v0 {
                    match builtin {
                        Builtin::NumIsFinite => format!("(num-is-finite {n})"),
                        Builtin::NumIsNaN => format!("(num-is-nan {n})"),
                        Builtin::NumIsInteger => ctx.is_int_smt(&n, false),
                        Builtin::NumIsSafeInteger => ctx.is_int_smt(&n, true),
                        _ => unreachable!(),
                    }
                } else {
                    "false".to_string()
                };
                q.push_val(st0, f_idx, SymVal::Bool(b_expr));
            }
        }
        Builtin::MathFloor
        | Builtin::MathCeil
        | Builtin::MathRound
        | Builtin::MathTrunc
        | Builtin::MathAbs => for_each_num_arg(&state, args, 0, q, |st0, n, q| {
            let expr = if let Some(f) = parse_const_finite(&n) {
                let c = match builtin {
                    Builtin::MathFloor => f.floor(),
                    Builtin::MathCeil => f.ceil(),
                    Builtin::MathRound => {
                        let floor = f.floor();
                        let rounded = if f - floor < 0.5 { floor } else { floor + 1.0 };
                        if rounded == 0.0 {
                            0.0_f64.copysign(f)
                        } else {
                            rounded
                        }
                    }
                    Builtin::MathTrunc => f.trunc(),
                    Builtin::MathAbs => f.abs(),
                    _ => unreachable!(),
                };
                smt_real_literal(c)
            } else if builtin == Builtin::MathAbs {
                let res = ctx.fresh_decl("mabs", "SymNum");
                ctx.assert_global(&format!("(= {res} (num-abs {n}))"));
                res
            } else {
                let (iv, res) = (
                    ctx.fresh_decl("mint", "Int"),
                    ctx.fresh_decl("mres", "SymNum"),
                );
                let rel = match builtin {
                    Builtin::MathFloor => format!(
                        "(and (<= (to_real {iv}) (nval {n})) (< (nval {n}) (+ (to_real {iv}) 1.0)))"
                    ),
                    Builtin::MathCeil => format!(
                        "(and (<= (nval {n}) (to_real {iv})) (< (- (to_real {iv}) 1.0) (nval {n})))"
                    ),
                    Builtin::MathRound => format!(
                        "(and (<= (to_real {iv}) (+ (nval {n}) 0.5)) (< (+ (nval {n}) 0.5) (+ (to_real {iv}) 1.0)))"
                    ),
                    Builtin::MathTrunc => format!(
                        "(ite (>= (nval {n}) 0.0) (and (<= (to_real {iv}) (nval {n})) (< (nval {n}) (+ (to_real {iv}) 1.0))) (and (< (- (to_real {iv}) 1.0) (nval {n})) (<= (nval {n}) (to_real {iv}))))"
                    ),
                    _ => unreachable!(),
                };
                ctx.assert_global(&format!(
                    "(and (=> (= (nkind {n}) 0) {rel}) (= {res} (ite (= (nkind {n}) 0) (num-signed (to_real {iv}) (num-negative {n})) {n})))"
                ));
                ctx.mark_int_frac(&res, format!("(= (nkind {n}) 0)"));
                res
            };
            q.push_val(st0, f_idx, SymVal::Num(expr));
        }),
        Builtin::MathMin | Builtin::MathMax => {
            for_each_num_arg(&state, args, 0, q, |st0, a, q| {
                for_each_num_arg(&st0, args, 1, q, |st1, b, q| {
                    let is_min = builtin == Builtin::MathMin;
                    let expr = if let (Some(af), Some(bf)) =
                        (parse_const_finite(&a), parse_const_finite(&b))
                    {
                        let result = if af == 0.0 && bf == 0.0 {
                            let negative = if is_min {
                                af.is_sign_negative() || bf.is_sign_negative()
                            } else {
                                af.is_sign_negative() && bf.is_sign_negative()
                            };
                            if negative { -0.0 } else { 0.0 }
                        } else if is_min {
                            af.min(bf)
                        } else {
                            af.max(bf)
                        };
                        smt_real_literal(result)
                    } else {
                        let op = if is_min { "num-min" } else { "num-max" };
                        let res = ctx.fresh_decl("mminmax", "SymNum");
                        ctx.assert_global(&format!("(= {res} ({op} {a} {b}))"));
                        ctx.propagate_minmax_frac(&res, &a, &b);
                        res
                    };
                    q.push_val(st1, f_idx, SymVal::Num(expr));
                });
            });
        }
        Builtin::ParseInt | Builtin::ParseFloat => {
            for_each_str_arg(&state, args, 0, q, |st0, _, q| {
                let cont = if builtin == Builtin::ParseInt {
                    check_optional_num_arg(&st0, args.get(1), q)
                } else {
                    vec![st0]
                };
                for st1 in cont {
                    let res = if builtin == Builtin::ParseInt {
                        let (kv, rv) = (
                            ctx.fresh_decl("pint_nk", "Int"),
                            ctx.fresh_decl("pint_nv", "Real"),
                        );
                        ctx.assert_global(&format!(
                            "(and (or (= {kv} 0) (= {kv} 1) (= {kv} (- 1)) (= {kv} 2)) \
                         (=> (not (= {kv} 0)) (= {rv} 0.0)) (=> (= {kv} 0) (is_int {rv})))"
                        ));
                        let zv = ctx.fresh_decl("pint_nz", "Bool");
                        ctx.assert_global(&crate::num_ieee::input_constraint(&kv, &rv, &zv));
                        let expr = format!("(mk-num {kv} {rv} {zv})");
                        ctx.mark_int_frac(&expr, format!("(= {kv} 0)"));
                        SymVal::Num(expr)
                    } else {
                        ctx.fresh_num("pflt", true)
                    };
                    q.push_val(st1, f_idx, res);
                }
            })
        }
        Builtin::ObjKeys | Builtin::ObjValues | Builtin::ObjEntries => {
            for (st0, v0) in branch_choices(&state, &arg0) {
                match v0 {
                    SymVal::Null | SymVal::Undefined => q.catchable_error(st0),
                    SymVal::Obj(oid) => emit_obj_iter(ctx, st0, f_idx, oid, builtin, q),
                    _ => q.unsupported(st0),
                }
            }
        }
        Builtin::JsonParse => {
            for (st0, v0) in branch_choices(&state, &arg0) {
                let SymVal::Str(s) = v0 else {
                    q.catchable_error(st0);
                    continue;
                };
                step_json_parse_str(ctx, st0, f_idx, &s, q);
            }
        }
        Builtin::JsonStringify => {
            for (st0, v0) in branch_choices(&state, &arg0) {
                let (mut s_o, mut s_a) = (HashSet::new(), HashSet::new());
                if matches!(v0, SymVal::Undefined) {
                    q.push_val(st0, f_idx, SymVal::Undefined);
                } else if matches!(v0, SymVal::Map(_) | SymVal::Set(_)) {
                    q.unsupported(st0);
                } else {
                    if sym_val_can_hold_map(q.env, &st0.heap, &v0, &mut s_o, &mut s_a) {
                        // A rest field or array element might be absent.
                        // Explore both the fault and the continuation.
                        q.unsupported(st0.clone());
                    }
                    let cycle = sym_val_cycle_cond(ctx, q.env.names, &st0.heap, &v0);
                    if let Some(ok) = fork_err_cond(st0, cycle, true, q) {
                        let out = fresh_str(ctx, "json_s");
                        q.push_val(ok, f_idx, out);
                    }
                }
            }
        }
        _ => return Some(state),
    }
    None
}

pub(super) fn step_map_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let mid = match (&builtin, &recv) {
        (Builtin::MapGet | Builtin::MapSet, SymVal::Map(m)) => *m,
        (Builtin::MapHas | Builtin::MapDelete, SymVal::Map(m) | SymVal::Set(m)) => *m,
        _ => return q.catchable_error(st),
    };
    for_each_str_arg(&st, args, 0, q, |mut stk, ks, q| match builtin {
        Builtin::MapSet => {
            let val = arg_or_undef(args, 1);
            stk.heap.map_mut(mid).deleted.retain(|d| d != &ks);
            stk.heap.map_mut(mid).entries.push((ks, val));
            q.push_val(stk, f_idx, SymVal::Map(mid));
        }
        Builtin::MapDelete => {
            let map_ref = stk.heap.map_mut(mid);
            let all_lit = ks.starts_with('"')
                && map_ref.val_schema.is_none()
                && map_ref.deleted.is_empty()
                && map_ref.entries.iter().all(|(ek, _)| ek.starts_with('"'));
            let res = if all_lit {
                let had = map_ref.entries.iter().any(|(ek, _)| ek == &ks);
                map_ref.entries.retain(|(ek, _)| ek != &ks);
                SymVal::Bool(had.to_string())
            } else {
                map_ref.deleted.push(ks);
                SymVal::Bool(ctx.fresh_decl("mdel_b", "Bool"))
            };
            q.push_val(stk, f_idx, res);
        }
        Builtin::MapHas => {
            let m = stk.heap.map(mid).clone();
            let base = if m.val_schema.is_some() {
                ctx.fresh_decl("mhas", "Bool")
            } else {
                "false".to_string()
            };
            let acc = m
                .deleted
                .iter()
                .fold(base, |a, d| format!("(ite (= {ks} {d}) false {a})"));
            let acc = m
                .entries
                .iter()
                .fold(acc, |a, (ek, _)| format!("(ite (= {ks} {ek}) true {a})"));
            q.push_val(stk, f_idx, SymVal::Bool(acc));
        }
        Builtin::MapGet => {
            let m = stk.heap.map(mid).clone();
            let origin = m.val_origin.clone().or_else(|| {
                m.val_schema
                    .map(|ty| ElemOrigin::Shape(ShapeSource::State, ty, 2))
            });
            let base = if let Some(origin) = origin {
                let has = ctx.fresh_decl("mget_has", "Bool");
                let mut conds = stk.conds.clone();
                conds.push(has.clone());
                let fv = ctx
                    .instantiate_elem(&origin, &mut stk.heap, false, &conds)
                    .0;
                SymVal::choice(has, fv, SymVal::Undefined)
            } else {
                SymVal::Undefined
            };
            let acc = m.deleted.iter().fold(base, |a, d| {
                SymVal::choice(format!("(= {ks} {d})"), SymVal::Undefined, a)
            });
            let acc = m.entries.iter().fold(acc, |a, (ek, ev)| {
                SymVal::choice(format!("(= {ks} {ek})"), ev.clone(), a)
            });
            q.push_val(stk, f_idx, acc);
        }
        _ => unreachable!(),
    });
}

pub(crate) fn step_prop_or_metric(
    ctx: &mut SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    obj_key: u32,
    q: &mut StepQueues<'_, '_, '_>,
    mut non_obj: impl FnMut(&mut SymCtx<'_>, &PathState, &SymVal) -> SymVal,
) {
    let target = state.frames[f_idx].stack.pop().unwrap();
    for (mut st, leaf) in branch_choices(&state, &target) {
        let out = match &leaf {
            SymVal::Null | SymVal::Undefined => {
                q.catchable_error(st);
                continue;
            }
            SymVal::Obj(oid) if st.heap.object(*oid).is_closed_shape() => st
                .heap
                .object(*oid)
                .fields
                .get(&obj_key)
                .map_or(SymVal::Undefined, SymField::get_val),
            SymVal::Obj(oid) => {
                let key = smt_string_literal(q.env.names.units(obj_key));
                super::obj_sym::get(ctx, q.env.names, &mut st, *oid, &key)
            }
            _ => non_obj(ctx, &st, &leaf),
        };
        q.push_val(st, f_idx, out);
    }
}

pub(crate) fn step_length(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    q: &mut StepQueues<'_, '_, '_>,
) {
    step_prop_or_metric(ctx, state, f_idx, LENGTH, q, |ctx, st, leaf| match leaf {
        SymVal::Arr(aid) => SymVal::Num(st.heap.array(*aid).sym_len_num_smt()),
        SymVal::Str(s) => int_num(ctx.utf16_len_smt(s, &st.conds)),
        _ => SymVal::Undefined,
    });
}

pub(crate) fn step_size(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    q: &mut StepQueues<'_, '_, '_>,
) {
    step_prop_or_metric(ctx, state, f_idx, SIZE, q, |ctx, st, leaf| match leaf {
        SymVal::Map(mid) | SymVal::Set(mid) => SymVal::Num(sym_map_size(ctx, st.heap.map(*mid))),
        _ => SymVal::Undefined,
    });
}

fn sym_map_size(ctx: &mut SymCtx<'_>, m: &SymMap) -> String {
    let (mut uniq_keys, mut uniq_lits): (Vec<&str>, HashSet<&str>) =
        (Vec::with_capacity(m.entries.len()), HashSet::new());
    for (k, _) in &m.entries {
        if !uniq_keys.contains(&k.as_str()) {
            uniq_keys.push(k.as_str());
        }
        if k.starts_with('"') {
            uniq_lits.insert(k.as_str());
        }
    }
    if m.val_schema.is_none() && m.deleted.is_empty() {
        if uniq_keys.len() == uniq_lits.len() {
            return smt_real_literal(uniq_keys.len() as f64);
        }
        if uniq_keys.len() <= 8 {
            let mut terms = vec!["1".to_string()];
            for i in 1..uniq_keys.len() {
                let ki = uniq_keys[i];
                let eqs: Vec<String> = (0..i)
                    .filter(|&j| !(ki.starts_with('"') && uniq_keys[j].starts_with('"')))
                    .map(|j| format!("(= {ki} {})", uniq_keys[j]))
                    .collect();
                terms.push(match eqs.as_slice() {
                    [] => "1".to_string(),
                    [only] => format!("(ite {only} 0 1)"),
                    many => format!("(ite (or {}) 0 1)", many.join(" ")),
                });
            }
            let sz = fresh_int_eq(ctx, "map_sz", &format!("(+ {})", terms.join(" ")));
            return format!("(num-finite (to_real {sz}))");
        }
    }
    let min_sz = if m.deleted.is_empty() {
        uniq_lits.len().max(usize::from(!uniq_keys.is_empty())) as i64
    } else {
        0
    };
    let max_sz = m.val_schema.is_none().then_some(uniq_keys.len() as i64);
    let sz = ctx.fresh_int("map_sz", IntConstraint::Range(min_sz, max_sz, false));
    format!("(num-finite (to_real {sz}))")
}

fn emit_obj_iter(
    ctx: &mut SymCtx<'_>,
    mut st0: PathState,
    f_idx: usize,
    oid: usize,
    builtin: Builtin,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let obj = st0.heap.object(oid).clone();
    let rows = obj.entries(q.env.names);
    let optional = rows.iter().filter(|(_, f)| f.present != "true").count();
    if !obj.is_closed_shape() || optional > 4 || (builtin == Builtin::ObjKeys && optional > 0) {
        let mut len_terms = Vec::new();
        for (i, (key, field)) in rows.iter().enumerate() {
            let distinct = crate::smt::smt_not(&crate::smt::smt_or_all(
                &rows[..i]
                    .iter()
                    .map(|(prior, f)| {
                        crate::smt::smt_and_all(&[
                            crate::smt::matches_key(key, prior),
                            f.present.clone(),
                        ])
                    })
                    .collect::<Vec<_>>(),
            ));
            let new_key = crate::smt::smt_and_all(&[field.present.clone(), distinct]);
            len_terms.push(format!("(ite {new_key} 1 0)"));
        }
        let len = match len_terms.as_slice() {
            [] => "0".to_string(),
            [term] => term.clone(),
            terms => format!("(+ {})", terms.join(" ")),
        };
        let max = match &obj.open_kind {
            Some(OpenObjKind::Json(_)) => "4294967295".to_string(),
            Some(OpenObjKind::FromEntries(_, len)) => format!("(+ {len} {})", rows.len()),
            None => len.clone(),
        };
        let source_values = ElemOrigin::Values(
            rows.into_iter()
                .map(|(_, f)| f.val)
                .chain(obj.open_reads.values().map(|f| f.val.clone()))
                .collect(),
        );
        let value_origin = match &obj.open_kind {
            Some(OpenObjKind::Json(depth)) => {
                ElemOrigin::Union(vec![source_values, ElemOrigin::JsonVal(*depth)])
            }
            Some(OpenObjKind::FromEntries(origin, _)) => {
                ElemOrigin::Union(vec![source_values, origin.clone()])
            }
            None => source_values,
        };
        let origin = match builtin {
            Builtin::ObjKeys => ElemOrigin::FreshString,
            Builtin::ObjValues => value_origin,
            _ => ElemOrigin::Entry(Box::new(value_origin), false),
        };
        let aid = alloc_bounded_arr(ctx, &mut st0.heap, "obj_iter", Some(&max), origin);
        let len_sym = st0.heap.array(aid).sym_len_smt();
        ctx.assert_global(&format!("(>= {len_sym} {len})"));
        if let Some(OpenObjKind::FromEntries(_, source_len)) = &obj.open_kind
            && len == "0"
            && obj.omitted.is_empty()
        {
            ctx.assert_global(&format!("(= (= {len_sym} 0) (= {source_len} 0))"));
        }
        return q.push_val(st0, f_idx, SymVal::Arr(aid));
    }
    let fields = obj.fields;
    let mut sorted_keys: Vec<u32> = fields.keys().copied().collect();
    sorted_keys.sort_by_key(|&k| q.env.names.index(k).map_or((1u8, 0), |i| (0, i)));
    let opt_keys: Vec<u32> = sorted_keys
        .iter()
        .copied()
        .filter(|k| fields[k].present != "true")
        .collect();
    for mask in 0..(1usize << opt_keys.len()) {
        let mut st_b = st0.clone();
        let cs: Vec<String> = opt_keys
            .iter()
            .enumerate()
            .map(|(bit, &ok)| {
                let p = &fields[&ok].present;
                if (mask & (1 << bit)) != 0 {
                    p.clone()
                } else {
                    smt_not(p)
                }
            })
            .collect();
        if !push_conds(&mut st_b.conds, &cs) {
            continue;
        }
        let items = sorted_keys
            .iter()
            .copied()
            .filter(|&k| {
                fields[&k].present == "true"
                    || opt_keys
                        .iter()
                        .position(|&ok| ok == k)
                        .is_some_and(|b| (mask & (1 << b)) != 0)
            })
            .map(|k| match builtin {
                Builtin::ObjKeys => SymVal::Str(smt_string_literal(q.env.names.units(k))),
                Builtin::ObjValues => fields[&k].val.clone(),
                _ => {
                    let ks = SymVal::Str(smt_string_literal(q.env.names.units(k)));
                    SymVal::Arr(
                        st_b.heap
                            .alloc_arr(SymArr::Exact(vec![ks, fields[&k].val.clone()])),
                    )
                }
            })
            .collect();
        let aid = st_b.heap.alloc_arr(SymArr::Exact(items));
        q.push_val(st_b, f_idx, SymVal::Arr(aid));
    }
}

pub(super) fn step_arr_slice(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    src_aid: usize,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let (a0, a1) = (arg_or_undef(args, 0), arg_or_undef(args, 1));
    for_each_slice_bounds(&st, &a0, &a1, q, |mut st1, start_i64, end_opt, q| {
        let src_arr = st1.heap.array(src_aid).clone();
        match src_arr {
            SymArr::Exact(items) => {
                let dst = if let (Some(sr), Some(eo)) = (start_i64, end_opt) {
                    let (s, e) = clamp_slice_bounds(items.len(), sr, eo);
                    let sliced = if s < e {
                        items[s..e].to_vec()
                    } else {
                        Vec::new()
                    };
                    st1.heap.alloc_arr(SymArr::Exact(sliced))
                } else {
                    let max_n = items.len().to_string();
                    alloc_bounded_arr(
                        ctx,
                        &mut st1.heap,
                        "slice_len",
                        Some(&max_n),
                        ElemOrigin::Values(items),
                    )
                };
                q.push_val(st1, f_idx, SymVal::Arr(dst));
            }
            ref sym @ SymArr::Symbolic {
                ref writes,
                ref pushed,
                ..
            } => {
                let src_len = sym.sym_len_smt();
                let mut alias_k: Option<usize> = None;
                let lv = match (start_i64, end_opt) {
                    (Some(0), Some(Some(k))) if k <= 0 => {
                        ctx.fresh_int("slice_len", IntConstraint::Eq("0", Some(0)))
                    }
                    (Some(0), Some(Some(k))) => {
                        if writes.is_empty() && pushed.is_empty() && k <= 16 {
                            alias_k = Some(k as usize);
                        }
                        let expr = format!("(ite (<= {src_len} {k}) {src_len} {k})");
                        ctx.fresh_int("slice_len", IntConstraint::Eq(&expr, Some(k)))
                    }
                    (Some(0), Some(None)) => fresh_int_eq(ctx, "slice_len", &src_len),
                    (Some(k), Some(None)) if k > 0 => fresh_int_eq(
                        ctx,
                        "slice_len",
                        &format!("(ite (> {src_len} {k}) (- {src_len} {k}) 0)"),
                    ),
                    _ => {
                        let lv = ctx.fresh_decl("slice_len", "Int");
                        ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} {src_len}))"));
                        lv
                    }
                };
                let dst = st1
                    .heap
                    .alloc_arr(SymArr::symbolic(lv, sym.inferred_origin()));
                if let Some(cnt) = alias_k {
                    ctx.alias_slice_elems(src_aid, dst, &st1.heap, cnt, &st1.conds);
                }
                q.push_val(st1, f_idx, SymVal::Arr(dst));
            }
        }
    });
}

fn vm_value_to_sym(region: &Region, v: Value, heap: &mut SymHeap, depth: usize) -> Option<SymVal> {
    if depth > 64 {
        return None;
    }
    if let Some(n) = v.as_number() {
        return Some(SymVal::Num(smt_real_literal(n)));
    }
    Some(match v.tag() {
        Tag::Undefined => SymVal::Undefined,
        Tag::Null => SymVal::Null,
        Tag::False => SymVal::Bool("false".to_string()),
        Tag::True => SymVal::Bool("true".to_string()),
        Tag::Str => SymVal::Str(smt_string_literal(region.units(v))),
        Tag::Arr => {
            let items = (0..region.array_len(v))
                .map(|i| vm_value_to_sym(region, region.item(v, i), heap, depth + 1))
                .collect::<Option<Vec<_>>>()?;
            SymVal::Arr(heap.alloc_arr(SymArr::Exact(items)))
        }
        Tag::Obj => {
            let mut obj = SymObj::default();
            let mut chunk = v.index();
            while chunk != 0 {
                let (used, next) = region.chunk(chunk);
                for i in 0..used {
                    let (raw_k, fv) = region.entry(chunk, i);
                    let sv = SymField::definite(vm_value_to_sym(region, fv, heap, depth + 1)?);
                    let key = Value::from_bits(raw_k);
                    if key.tag() == Tag::Str {
                        obj.dyn_entries
                            .push((smt_string_literal(region.units(key)), sv));
                    } else {
                        obj.fields.insert(raw_k as u32, sv);
                    }
                }
                chunk = next;
            }
            SymVal::Obj(heap.alloc_sym_obj(obj))
        }
        _ => return None,
    })
}

fn step_json_parse_str(
    ctx: &mut SymCtx<'_>,
    mut st0: PathState,
    f_idx: usize,
    s: &str,
    q: &mut StepQueues<'_, '_, '_>,
) {
    if let Some(units) = resolve_concrete_smt_str(s, &st0.conds) {
        let _ = tts_kernel::region::reserved();
        let prog = Program {
            texts: vec![units.into_boxed_slice()],
            functions: vec![Function {
                name: String::new(),
                code: vec![
                    Op::Null,
                    Op::Text(0),
                    Op::Builtin(Builtin::JsonParse, 1),
                    Op::Return,
                ],
                params: 0,
                slots: 0,
                frame: 4,
                file: 0,
                spans: Vec::new(),
                handlers: Vec::new(),
            }],
            ..Program::default()
        };
        if let Some(region) = Region::map(1024 * 1024, 4096) {
            let mut machine = Machine::new(region, Meter::new(1024 * 1024, 1024 * 1024), 64);
            if machine.start_fn(&prog, 0, &[]).is_ok() {
                let mut fuel = 1_000_000i64;
                match machine.run_with_names(&prog, q.env.names, &mut fuel) {
                    Step::Returned(v) => {
                        if let Some(sv) = vm_value_to_sym(&machine.region, v, &mut st0.heap, 0) {
                            return q.push_val(st0, f_idx, sv);
                        }
                        return q.push_unwind(st0.conds);
                    }
                    Step::Ended(End::Error) | Step::Paused => return q.catchable_error(st0),
                    Step::Ended(reason) => return q.push_fault(st0.conds, reason),
                }
            }
        }
    }
    let jp_err = ctx.fresh_decl("jp_err", "Bool");
    ctx.assert_global(&format!(
        "(and (=> (= {s} \"\") {jp_err}) \
         (=> {jp_err} (not (or (= {s} \"null\") (= {s} \"true\") (= {s} \"false\") (= {s} \"0\") (= {s} \"[]\") (= {s} \"{{}}\")))))"
    ));
    if let Some(mut ok_st) = fork_err_cond(st0, jp_err, true, q) {
        let out = ctx
            .instantiate_elem(
                &ElemOrigin::JsonVal(0),
                &mut ok_st.heap,
                false,
                &ok_st.conds,
            )
            .0;
        q.push_val(ok_st, f_idx, out);
    }
}
