//! Symbolic execution handlers for global, namespace, and `Map` builtins (`contract.md` §10.2).

use std::collections::{BTreeMap, HashSet};

use tts_engine::engine::interp::{Machine, Step};
use tts_kernel::bytecode::{Builtin, Function, Op, Program};
use tts_kernel::names::{LENGTH, Names, SIZE};
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

use super::helpers::{
    OriginCheck, arg_or_undef, check_optional_num_arg, clamp_slice_bounds, for_each_slice_bounds,
    fresh_int_eq, fresh_str, origin_matches, resolve_concrete_smt_str,
};
use crate::domain::SymCtx;
use crate::smt::{parse_const_finite, push_conds, smt_not, smt_real_literal, smt_string_literal};
use crate::types::{
    ElemOrigin, InstSource, IntConstraint, ProveEnv, SymArr, SymField, SymHeap, SymMap, SymVal,
};
use crate::unwind_sym::{
    FaultPath, PathState, StepQueues, alloc_bounded_arr, branch_choices, fresh_json_val,
    sym_val_has_cycle,
};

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
        SymVal::Obj(oid) => {
            seen_objs.insert(*oid)
                && heap.objs[*oid]
                    .values()
                    .any(|f| sym_val_can_hold_map(env, heap, &f.val, seen_objs, seen_arrs))
        }
        SymVal::Arr(aid) if seen_arrs.insert(*aid) => match &heap.arrays[*aid] {
            SymArr::Exact(items) => items
                .iter()
                .any(|it| sym_val_can_hold_map(env, heap, it, seen_objs, seen_arrs)),
            SymArr::Symbolic {
                origin,
                pushed,
                writes,
                ..
            } => {
                let base_has = origin_matches(env, origin, OriginCheck::CanHoldMap)
                    .unwrap_or_else(|| {
                        matches!(origin, ElemOrigin::Filled(v) if sym_val_can_hold_map(env, heap, v, seen_objs, seen_arrs))
                    });
                base_has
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
        | Builtin::MathAbs => {
            for (st0, v0) in branch_choices(&state, &arg0) {
                let SymVal::Num(n) = v0 else {
                    q.unsupported(st0);
                    continue;
                };
                if let Some(f) = parse_const_finite(&n) {
                    let c = match builtin {
                        Builtin::MathFloor => f.floor(),
                        Builtin::MathCeil => f.ceil(),
                        Builtin::MathRound => (f + 0.5).floor(),
                        Builtin::MathTrunc => f.trunc(),
                        Builtin::MathAbs => f.abs(),
                        _ => unreachable!(),
                    };
                    q.push_val(st0, f_idx, SymVal::Num(smt_real_literal(c)));
                    continue;
                }
                let expr = if builtin == Builtin::MathAbs {
                    let res = ctx.fresh_decl("mabs", "SymNum");
                    ctx.assert_global(&format!("(= {res} (num-abs {n}))"));
                    res
                } else {
                    let iv = ctx.fresh_decl("mint", "Int");
                    let res = ctx.fresh_decl("mres", "SymNum");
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
                    ctx.assert_global(&format!("(=> (= (nkind {n}) 0) {rel})"));
                    ctx.assert_global(&format!(
                        "(= {res} (ite (= (nkind {n}) 0) (mk-num 0 (to_real {iv})) {n}))"
                    ));
                    res
                };
                q.push_val(st0, f_idx, SymVal::Num(expr));
            }
        }
        Builtin::MathMin | Builtin::MathMax => {
            let arg1 = arg_or_undef(args, 1);
            for (st0, v0) in branch_choices(&state, &arg0) {
                let SymVal::Num(a) = v0 else {
                    q.unsupported(st0);
                    continue;
                };
                for (st1, v1) in branch_choices(&st0, &arg1) {
                    let SymVal::Num(b) = v1 else {
                        q.unsupported(st1);
                        continue;
                    };
                    if let (Some(af), Some(bf)) = (parse_const_finite(&a), parse_const_finite(&b)) {
                        let c = if builtin == Builtin::MathMin {
                            af.min(bf)
                        } else {
                            af.max(bf)
                        };
                        q.push_val(st1, f_idx, SymVal::Num(smt_real_literal(c)));
                        continue;
                    }
                    let op = if builtin == Builtin::MathMin {
                        "num-min"
                    } else {
                        "num-max"
                    };
                    let res = ctx.fresh_decl("mminmax", "SymNum");
                    ctx.assert_global(&format!("(= {res} ({op} {a} {b}))"));
                    q.push_val(st1, f_idx, SymVal::Num(res));
                }
            }
        }
        Builtin::ParseInt | Builtin::ParseFloat => {
            for (st0, v0) in branch_choices(&state, &arg0) {
                if !matches!(v0, SymVal::Str(_)) {
                    q.unsupported(st0);
                    continue;
                }
                let cont_states = if builtin == Builtin::ParseInt {
                    check_optional_num_arg(&st0, args.get(1), q)
                } else {
                    vec![st0]
                };
                for st1 in cont_states {
                    let res = if builtin == Builtin::ParseInt {
                        let kv = ctx.fresh_decl("pint_nk", "Int");
                        let rv = ctx.fresh_decl("pint_nv", "Real");
                        ctx.assert_global(&format!(
                            "(and (or (= {kv} 0) (= {kv} 1) (= {kv} (- 1)) (= {kv} 2)) \
                             (=> (not (= {kv} 0)) (= {rv} 0.0)) (=> (= {kv} 0) (is_int {rv})))"
                        ));
                        SymVal::Num(format!("(mk-num {kv} {rv})"))
                    } else {
                        ctx.fresh_num("pflt", true)
                    };
                    q.push_val(st1, f_idx, res);
                }
            }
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
                if matches!(v0, SymVal::Undefined) {
                    q.push_val(st0, f_idx, SymVal::Undefined);
                } else if sym_val_can_hold_map(
                    q.env,
                    &st0.heap,
                    &v0,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                ) {
                    q.unsupported(st0);
                } else if sym_val_has_cycle(
                    &st0.heap,
                    &v0,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                ) {
                    q.catchable_error(st0);
                } else {
                    let out = fresh_str(ctx, "json_s");
                    q.push_val(st0, f_idx, out);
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
    let arg0 = arg_or_undef(args, 0);
    for (mut stk, kv) in branch_choices(&st, &arg0) {
        let SymVal::Str(ks) = kv else {
            q.unsupported(stk);
            continue;
        };
        match builtin {
            Builtin::MapSet => {
                let val = arg_or_undef(args, 1);
                stk.heap.maps[mid].deleted.retain(|d| d != &ks);
                stk.heap.maps[mid].entries.push((ks, val));
                q.push_val(stk, f_idx, SymVal::Map(mid));
            }
            Builtin::MapDelete => {
                let map_ref = &mut stk.heap.maps[mid];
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
                let m = stk.heap.maps[mid].clone();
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
                let m = stk.heap.maps[mid].clone();
                let base = if let Some(vty) = m.val_schema {
                    let (fv, _) = ctx.instantiate(InstSource::State(vty), &mut stk.heap, false, 2);
                    SymVal::choice(ctx.fresh_decl("mget_has", "Bool"), fv, SymVal::Undefined)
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
        }
    }
}

fn step_prop_or_metric(
    mut state: PathState,
    f_idx: usize,
    obj_key: u32,
    q: &mut StepQueues<'_, '_, '_>,
    mut non_obj: impl FnMut(&PathState, &SymVal) -> SymVal,
) {
    let target = state.frames[f_idx].stack.pop().unwrap();
    for (st, leaf) in branch_choices(&state, &target) {
        let out = match &leaf {
            SymVal::Null | SymVal::Undefined => {
                q.catchable_error(st);
                continue;
            }
            SymVal::Obj(oid) => st.heap.objs[*oid]
                .get(&obj_key)
                .map_or(SymVal::Undefined, SymField::get_val),
            _ => non_obj(&st, &leaf),
        };
        q.push_val(st, f_idx, out);
    }
}

pub(crate) fn step_length(state: PathState, f_idx: usize, q: &mut StepQueues<'_, '_, '_>) {
    step_prop_or_metric(state, f_idx, LENGTH, q, |st, leaf| match leaf {
        SymVal::Arr(aid) => SymVal::Num(st.heap.arrays[*aid].sym_len_num_smt()),
        SymVal::Str(s) => SymVal::Num(match resolve_concrete_smt_str(s, &st.conds) {
            Some(u) => smt_real_literal(u.len() as f64),
            None => format!("(num-finite (to_real (str.len {s})))"),
        }),
        _ => SymVal::Undefined,
    });
}

pub(crate) fn step_size(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    q: &mut StepQueues<'_, '_, '_>,
) {
    step_prop_or_metric(state, f_idx, SIZE, q, |st, leaf| match leaf {
        SymVal::Map(mid) | SymVal::Set(mid) => SymVal::Num(sym_map_size(ctx, &st.heap.maps[*mid])),
        _ => SymVal::Undefined,
    });
}

fn sym_map_size(ctx: &mut SymCtx<'_>, m: &SymMap) -> String {
    let mut uniq_keys: Vec<&str> = Vec::with_capacity(m.entries.len());
    let mut uniq_lits: HashSet<&str> = HashSet::new();
    for (k, _) in &m.entries {
        if !uniq_keys.contains(&k.as_str()) {
            uniq_keys.push(k.as_str());
        }
        if k.starts_with('"') {
            uniq_lits.insert(k.as_str());
        }
    }
    if m.val_schema.is_none() && m.deleted.is_empty() {
        if uniq_keys.is_empty() {
            return "(num-finite 0.0)".to_string();
        }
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
                match eqs.as_slice() {
                    [] => terms.push("1".to_string()),
                    [only] => terms.push(format!("(ite {only} 0 1)")),
                    many => terms.push(format!("(ite (or {}) 0 1)", many.join(" "))),
                }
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

fn sort_obj_keys(names: &Names, keys: impl Iterator<Item = u32>) -> Vec<u32> {
    let (mut idx_keys, mut str_keys) = (Vec::new(), Vec::new());
    for k in keys {
        if let Some(idx) = names.index(k) {
            idx_keys.push((idx, k));
        } else {
            str_keys.push(k);
        }
    }
    idx_keys.sort_unstable_by_key(|&(idx, _)| idx);
    let mut out: Vec<u32> = idx_keys.into_iter().map(|(_, k)| k).collect();
    out.extend(str_keys);
    out
}

fn emit_obj_iter(
    ctx: &mut SymCtx<'_>,
    mut st0: PathState,
    f_idx: usize,
    oid: usize,
    builtin: Builtin,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let fields = st0.heap.objs[oid].clone();
    let sorted_keys = sort_obj_keys(q.env.names, fields.keys().copied());
    let opt_keys: Vec<u32> = sorted_keys
        .iter()
        .copied()
        .filter(|k| fields[k].present != "true")
        .collect();
    if opt_keys.len() > 4 || (builtin == Builtin::ObjKeys && !opt_keys.is_empty()) {
        let prefix = if builtin == Builtin::ObjKeys {
            "okeys_len"
        } else {
            "oent_len"
        };
        let max_n = sorted_keys.len().to_string();
        let aid = alloc_bounded_arr(
            ctx,
            &mut st0.heap,
            prefix,
            Some(&max_n),
            ElemOrigin::FreshString,
        );
        return q.push_val(st0, f_idx, SymVal::Arr(aid));
    }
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
        let mut items = Vec::with_capacity(sorted_keys.len());
        for &k in &sorted_keys {
            let included = fields[&k].present == "true"
                || opt_keys
                    .iter()
                    .position(|&ok| ok == k)
                    .is_some_and(|bit| (mask & (1 << bit)) != 0);
            if !included {
                continue;
            }
            let item = match builtin {
                Builtin::ObjKeys => SymVal::Str(smt_string_literal(q.env.names.units(k))),
                Builtin::ObjValues => fields[&k].val.clone(),
                _ => {
                    let k_str = SymVal::Str(smt_string_literal(q.env.names.units(k)));
                    let pid = st_b
                        .heap
                        .alloc_arr(SymArr::Exact(vec![k_str, fields[&k].val.clone()]));
                    SymVal::Arr(pid)
                }
            };
            items.push(item);
        }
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
        let src_arr = st1.heap.arrays[src_aid].clone();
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
                        ElemOrigin::FreshNumber,
                    )
                };
                q.push_val(st1, f_idx, SymVal::Arr(dst));
            }
            ref sym @ SymArr::Symbolic {
                ref origin,
                ref writes,
                ref pushed,
                ..
            } => {
                let src_len = sym.sym_len_smt();
                let mut alias_k: Option<usize> = None;
                let lv = if start_i64 == Some(0)
                    && let Some(Some(k)) = end_opt
                {
                    if k <= 0 {
                        ctx.fresh_int("slice_len", IntConstraint::Eq("0", Some(0)))
                    } else {
                        if writes.is_empty() && pushed.is_empty() && k <= 16 {
                            alias_k = Some(k as usize);
                        }
                        ctx.fresh_int(
                            "slice_len",
                            IntConstraint::Eq(
                                &format!("(ite (<= {src_len} {k}) {src_len} {k})"),
                                Some(k),
                            ),
                        )
                    }
                } else if start_i64 == Some(0) && end_opt == Some(None) {
                    fresh_int_eq(ctx, "slice_len", &src_len)
                } else if let (Some(k), Some(None)) = (start_i64, end_opt)
                    && k > 0
                {
                    fresh_int_eq(
                        ctx,
                        "slice_len",
                        &format!("(ite (> {src_len} {k}) (- {src_len} {k}) 0)"),
                    )
                } else {
                    let lv = ctx.fresh_decl("slice_len", "Int");
                    ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} {src_len}))"));
                    lv
                };
                let dst = st1.heap.alloc_arr(SymArr::symbolic(lv, origin.clone()));
                if let Some(cnt) = alias_k {
                    ctx.alias_slice_elems(src_aid, dst, origin, cnt);
                }
                q.push_val(st1, f_idx, SymVal::Arr(dst));
            }
        }
    });
}

fn vm_value_to_sym(region: &Region, v: Value, heap: &mut SymHeap, depth: usize) -> SymVal {
    if depth > 64 {
        return SymVal::Null;
    }
    if let Some(n) = v.as_number() {
        return SymVal::Num(smt_real_literal(n));
    }
    match v.tag() {
        Tag::Undefined => SymVal::Undefined,
        Tag::Null => SymVal::Null,
        Tag::False => SymVal::Bool("false".to_string()),
        Tag::True => SymVal::Bool("true".to_string()),
        Tag::Str => SymVal::Str(smt_string_literal(region.units(v))),
        Tag::Arr => {
            let items = (0..region.array_len(v))
                .map(|i| vm_value_to_sym(region, region.item(v, i), heap, depth + 1))
                .collect();
            SymVal::Arr(heap.alloc_arr(SymArr::Exact(items)))
        }
        Tag::Obj => {
            let mut map = BTreeMap::new();
            let mut chunk = v.index();
            while chunk != 0 {
                let (used, next) = region.chunk(chunk);
                for i in 0..used {
                    let (raw_k, fv) = region.entry(chunk, i);
                    if Value::from_bits(raw_k).tag() != Tag::Str {
                        let sv = vm_value_to_sym(region, fv, heap, depth + 1);
                        map.insert(raw_k as u32, SymField::definite(sv));
                    }
                }
                chunk = next;
            }
            SymVal::Obj(heap.alloc_obj(map))
        }
        _ => SymVal::Null,
    }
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
        let mut prog = Program::default();
        prog.texts.push(units.into_boxed_slice());
        prog.functions.push(Function {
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
        });
        if let Some(region) = Region::map(1024 * 1024, 4096) {
            let meter = Meter::new(1024 * 1024, 1024 * 1024);
            let mut machine = Machine::new(region, meter, 64);
            if machine.start_fn(&prog, 0, &[]).is_ok() {
                let mut fuel = 1_000_000i64;
                match machine.run_with_names(&prog, q.env.names, &mut fuel) {
                    Step::Returned(v) => {
                        let sv = vm_value_to_sym(&machine.region, v, &mut st0.heap, 0);
                        return q.push_val(st0, f_idx, sv);
                    }
                    Step::Ended(End::Error) | Step::Paused => return q.catchable_error(st0),
                    Step::Ended(reason) => {
                        let loc = q.loc();
                        q.faults.push(FaultPath {
                            conds: st0.conds,
                            reason,
                            location: loc,
                        });
                        return;
                    }
                }
            }
        }
    }
    let jp_err = ctx.fresh_decl("jp_err", "Bool");
    ctx.assert_global(&format!("(=> (= {s} \"\") {jp_err})"));
    ctx.assert_global(&format!(
        "(=> {jp_err} (not (or (= {s} \"null\") (= {s} \"true\") (= {s} \"false\") (= {s} \"0\") (= {s} \"[]\") (= {s} \"{{}}\"))))"
    ));
    if let Some(bad_st) = st0.forked_with(jp_err.clone()) {
        q.catchable_error(bad_st);
    }
    if st0.push_cond(smt_not(&jp_err)) {
        let out = fresh_json_val(ctx, &mut st0.heap);
        q.push_val(st0, f_idx, out);
    }
}
