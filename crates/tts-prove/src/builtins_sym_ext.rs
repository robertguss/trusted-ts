//! Symbolic execution handlers for global, namespace, and `Map` builtins (`contract.md` §10.2).

use std::collections::{BTreeMap, HashSet};

use tts_kernel::bytecode::{Builtin, Function, Op, Program};
use tts_kernel::names::{LENGTH, Names, SIZE};
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

use super::builtins_sym::check_optional_num_arg;
use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymField, SymHeap, SymMap, SymVal, branch_choices, push_conds,
    smt_not,
};
use super::interp_sym::{FaultPath, PathState, parse_const_finite};
use super::smt::{smt_real_literal, smt_string_literal};
use super::unwind_sym::{StepQueues, fresh_json_val, sym_val_has_cycle};
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};
use tts_engine::engine::interp::{Machine, Step};

fn schema_can_hold_map(schema: &ShapeSchema, id: u32, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return false;
    }
    let Some(node) = schema.nodes.get(id as usize) else {
        return false;
    };
    match &node.kind {
        ShapeKind::Map(_) | ShapeKind::Set(_) => true,
        ShapeKind::Array(e) => schema_can_hold_map(schema, *e, seen),
        ShapeKind::Tuple(items) | ShapeKind::Union(items) => {
            items.iter().any(|&m| schema_can_hold_map(schema, m, seen))
        }
        ShapeKind::Object(fields) => fields
            .iter()
            .any(|f| schema_can_hold_map(schema, f.ty, seen)),
        _ => false,
    }
}

fn sym_val_can_hold_map(
    ctx: &SymCtx<'_>,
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
            sym_val_can_hold_map(ctx, heap, then_val, seen_objs, seen_arrs)
                || sym_val_can_hold_map(ctx, heap, else_val, seen_objs, seen_arrs)
        }
        SymVal::Obj(oid) => {
            if !seen_objs.insert(*oid) {
                return false;
            }
            heap.objs[*oid]
                .values()
                .any(|f| sym_val_can_hold_map(ctx, heap, &f.val, seen_objs, seen_arrs))
        }
        SymVal::Arr(aid) => {
            if !seen_arrs.insert(*aid) {
                return false;
            }
            match &heap.arrays[*aid] {
                SymArr::Exact(items) => items
                    .iter()
                    .any(|it| sym_val_can_hold_map(ctx, heap, it, seen_objs, seen_arrs)),
                SymArr::Symbolic {
                    origin,
                    pushed,
                    writes,
                    ..
                } => {
                    let base_has = match origin {
                        ElemOrigin::StateSchema(ty) => {
                            schema_can_hold_map(&ctx.meta.state_schema, *ty, &mut HashSet::new())
                        }
                        ElemOrigin::MsgType(_)
                        | ElemOrigin::FreshString
                        | ElemOrigin::FreshNumber => false,
                        ElemOrigin::Filled(v) => {
                            sym_val_can_hold_map(ctx, heap, v, seen_objs, seen_arrs)
                        }
                    };
                    base_has
                        || pushed
                            .iter()
                            .any(|it| sym_val_can_hold_map(ctx, heap, it, seen_objs, seen_arrs))
                        || writes.iter().any(|(_, it)| {
                            sym_val_can_hold_map(ctx, heap, it, seen_objs, seen_arrs)
                        })
                }
            }
        }
        _ => false,
    }
}

pub(super) fn step_global_or_ns_builtin(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    builtin: Builtin,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_>,
) {
    let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    match builtin {
        Builtin::NumIsFinite
        | Builtin::NumIsNaN
        | Builtin::NumIsInteger
        | Builtin::NumIsSafeInteger => {
            for (st0, v0) in branch_choices(&state, &arg0) {
                let b_expr = if let SymVal::Num(n) = v0 {
                    match (builtin, ctx.lookup_frac(&n)) {
                        (Builtin::NumIsFinite, _) => format!("(num-is-finite {n})"),
                        (Builtin::NumIsNaN, _) => format!("(num-is-nan {n})"),
                        (Builtin::NumIsInteger, Some(fi)) => fi.is_int_smt(),
                        (Builtin::NumIsInteger, None) => format!("(num-is-int {n})"),
                        (Builtin::NumIsSafeInteger, Some(fi)) => format!(
                            "(and {} (<= (- 9007199254740991.0) (nval {n})) (<= (nval {n}) 9007199254740991.0))",
                            fi.is_int_smt()
                        ),
                        (Builtin::NumIsSafeInteger, None) => format!("(num-is-safe-int {n})"),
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
                    q.unsupported(ctx.program, st0);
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
            let arg1 = args.get(1).cloned().unwrap_or(SymVal::Undefined);
            for (st0, v0) in branch_choices(&state, &arg0) {
                let SymVal::Num(a) = v0 else {
                    q.unsupported(ctx.program, st0);
                    continue;
                };
                for (st1, v1) in branch_choices(&st0, &arg1) {
                    let SymVal::Num(b) = v1 else {
                        q.unsupported(ctx.program, st1);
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
                    q.unsupported(ctx.program, st0);
                    continue;
                }
                let cont_states = if builtin == Builtin::ParseInt {
                    check_optional_num_arg(ctx.program, &st0, args.get(1), q)
                } else {
                    vec![st0]
                };
                for st1 in cont_states {
                    let res = if builtin == Builtin::ParseInt {
                        let kv = ctx.fresh_decl("pint_nk", "Int");
                        let rv = ctx.fresh_decl("pint_nv", "Real");
                        ctx.assert_global(&format!(
                            "(or (= {kv} 0) (= {kv} 1) (= {kv} (- 1)) (= {kv} 2))"
                        ));
                        ctx.assert_global(&format!("(=> (not (= {kv} 0)) (= {rv} 0.0))"));
                        ctx.assert_global(&format!("(=> (= {kv} 0) (is_int {rv}))"));
                        SymVal::Num(format!("(mk-num {kv} {rv})"))
                    } else {
                        ctx.fresh_num("pflt", true, false).0
                    };
                    q.push_val(st1, f_idx, res);
                }
            }
        }
        Builtin::ObjKeys => {
            for (mut st0, v0) in branch_choices(&state, &arg0) {
                match v0 {
                    SymVal::Null | SymVal::Undefined => q.catchable_error(ctx, st0),
                    SymVal::Obj(oid) => {
                        let fields = &st0.heap.objs[oid];
                        let sorted_keys = sort_obj_keys(ctx.names, fields.keys().copied());
                        let aid = if fields.values().all(|f| f.present == "true") {
                            let items = sorted_keys
                                .into_iter()
                                .map(|k| SymVal::Str(smt_string_literal(ctx.names.units(k))))
                                .collect();
                            st0.heap.alloc_arr(SymArr::Exact(items))
                        } else {
                            let max_n = fields.len().to_string();
                            ctx.alloc_bounded_arr(
                                &mut st0.heap,
                                "okeys_len",
                                Some(&max_n),
                                ElemOrigin::FreshString,
                            )
                        };
                        q.push_val(st0, f_idx, SymVal::Arr(aid));
                    }
                    _ => q.unsupported(ctx.program, st0),
                }
            }
        }
        Builtin::ObjValues | Builtin::ObjEntries => {
            let as_entries = builtin == Builtin::ObjEntries;
            for (st0, v0) in branch_choices(&state, &arg0) {
                match v0 {
                    SymVal::Null | SymVal::Undefined => q.catchable_error(ctx, st0),
                    SymVal::Obj(oid) => {
                        emit_obj_values_or_entries(ctx, st0, f_idx, oid, as_entries, q.worklist);
                    }
                    _ => q.unsupported(ctx.program, st0),
                }
            }
        }
        Builtin::ObjFromEntries => {
            super::builtins_sym_s12::step_obj_from_entries(ctx, state, f_idx, &arg0, q);
        }
        Builtin::ArrIsArray => {
            super::builtins_sym_s12::step_arr_is_array(state, f_idx, &arg0, q);
        }
        Builtin::ObjHasOwn => {
            super::builtins_sym_s12::step_obj_has_own(ctx, state, f_idx, args, q);
        }
        Builtin::StrFromCharCode => {
            super::builtins_sym_s12::step_str_from_char_code(ctx, state, f_idx, &arg0, q);
        }
        Builtin::JsonParse => {
            for (st0, v0) in branch_choices(&state, &arg0) {
                let SymVal::Str(s) = v0 else {
                    q.catchable_error(ctx, st0);
                    continue;
                };
                step_json_parse_str(ctx, st0, f_idx, &s, q);
            }
        }
        Builtin::JsonStringify => {
            for (mut st0, v0) in branch_choices(&state, &arg0) {
                if matches!(v0, SymVal::Undefined) {
                    st0.frames[f_idx].stack.push(SymVal::Undefined);
                    q.worklist.push(st0);
                } else if sym_val_can_hold_map(
                    ctx,
                    &st0.heap,
                    &v0,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                ) {
                    q.unsupported(ctx.program, st0);
                } else if sym_val_has_cycle(
                    &st0.heap,
                    &v0,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                ) {
                    q.catchable_error(ctx, st0);
                } else {
                    let out = ctx.fresh_str("json_s", false).0;
                    st0.frames[f_idx].stack.push(out);
                    q.worklist.push(st0);
                }
            }
        }
        _ => unreachable!(),
    }
}

pub(super) fn step_map_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_>,
) {
    let mid = match (&builtin, &recv) {
        (Builtin::MapGet | Builtin::MapSet, SymVal::Map(m)) => *m,
        (Builtin::MapHas | Builtin::MapDelete, SymVal::Map(m) | SymVal::Set(m)) => *m,
        _ => {
            q.catchable_error(ctx, st);
            return;
        }
    };
    let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    for (mut stk, kv) in branch_choices(&st, &arg0) {
        let SymVal::Str(ks) = kv else {
            q.unsupported(ctx.program, stk);
            continue;
        };
        match builtin {
            Builtin::MapSet => {
                let val = args.get(1).cloned().unwrap_or(SymVal::Undefined);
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
                    ctx.fresh_bool("mdel", false).0
                };
                q.push_val(stk, f_idx, res);
            }
            Builtin::MapHas => {
                let map_snapshot = stk.heap.maps[mid].clone();
                let mut acc = if map_snapshot.val_schema.is_some() {
                    ctx.fresh_decl("mhas", "Bool")
                } else {
                    "false".to_string()
                };
                for d in &map_snapshot.deleted {
                    acc = format!("(ite (= {ks} {d}) false {acc})");
                }
                for (ek, _) in &map_snapshot.entries {
                    acc = format!("(ite (= {ks} {ek}) true {acc})");
                }
                q.push_val(stk, f_idx, SymVal::Bool(acc));
            }
            Builtin::MapGet => {
                let map_snapshot = stk.heap.maps[mid].clone();
                let mut acc = if let Some(vty) = map_snapshot.val_schema {
                    let schema = ctx.meta.state_schema.clone();
                    let (fv, _) = ctx.instantiate_state_node(&schema, vty, &mut stk.heap, false, 2);
                    SymVal::Choice {
                        cond: ctx.fresh_decl("mget_has", "Bool"),
                        then_val: Box::new(fv),
                        else_val: Box::new(SymVal::Undefined),
                    }
                } else {
                    SymVal::Undefined
                };
                for d in &map_snapshot.deleted {
                    acc = SymVal::Choice {
                        cond: format!("(= {ks} {d})"),
                        then_val: Box::new(SymVal::Undefined),
                        else_val: Box::new(acc),
                    };
                }
                for (ek, ev) in &map_snapshot.entries {
                    acc = SymVal::Choice {
                        cond: format!("(= {ks} {ek})"),
                        then_val: Box::new(ev.clone()),
                        else_val: Box::new(acc),
                    };
                }
                q.push_val(stk, f_idx, acc);
            }
            _ => unreachable!(),
        }
    }
}

pub(super) fn step_length(
    ctx: &SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    q: &mut StepQueues<'_, '_>,
) {
    let target = state.frames[f_idx].stack.pop().unwrap();
    for (st, leaf) in branch_choices(&state, &target) {
        let out = match leaf {
            SymVal::Null | SymVal::Undefined => {
                q.catchable_error(ctx, st);
                continue;
            }
            SymVal::Obj(oid) => st.heap.objs[oid]
                .get(&LENGTH)
                .map_or(SymVal::Undefined, SymField::get_val),
            SymVal::Arr(aid) => SymVal::Num(match &st.heap.arrays[aid] {
                SymArr::Exact(items) => smt_real_literal(items.len() as f64),
                SymArr::Symbolic {
                    len_var, pushed, ..
                } if pushed.is_empty() => format!("(num-finite (to_real {len_var}))"),
                SymArr::Symbolic {
                    len_var, pushed, ..
                } => format!("(num-finite (+ (to_real {len_var}) {}.0))", pushed.len()),
            }),
            SymVal::Str(s) => SymVal::Num(match resolve_concrete_smt_str(&s, &st.conds) {
                Some(u) => smt_real_literal(u.len() as f64),
                None => format!("(num-finite (to_real (str.len {s})))"),
            }),
            _ => SymVal::Undefined,
        };
        q.push_val(st, f_idx, out);
    }
}

pub(super) fn step_size(
    ctx: &mut SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    q: &mut StepQueues<'_, '_>,
) {
    let target = state.frames[f_idx].stack.pop().unwrap();
    for (st, leaf) in branch_choices(&state, &target) {
        let out = match leaf {
            SymVal::Null | SymVal::Undefined => {
                q.catchable_error(ctx, st);
                continue;
            }
            SymVal::Obj(oid) => st.heap.objs[oid]
                .get(&SIZE)
                .map_or(SymVal::Undefined, SymField::get_val),
            SymVal::Map(mid) | SymVal::Set(mid) => {
                SymVal::Num(sym_map_size(ctx, &st.heap.maps[mid]))
            }
            _ => SymVal::Undefined,
        };
        q.push_val(st, f_idx, out);
    }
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
            let sz = ctx.fresh_int_eq("map_sz", &format!("(+ {})", terms.join(" ")));
            return format!("(num-finite (to_real {sz}))");
        }
    }
    let min_sz = if m.deleted.is_empty() {
        uniq_lits.len().max(usize::from(!uniq_keys.is_empty()))
    } else {
        0
    };
    let sz = ctx.fresh_decl("map_sz", "Int");
    if m.val_schema.is_none() {
        ctx.assert_global(&format!(
            "(and (>= {sz} {min_sz}) (<= {sz} {}))",
            uniq_keys.len()
        ));
    } else {
        ctx.assert_global(&format!("(>= {sz} {min_sz})"));
    }
    format!("(num-finite (to_real {sz}))")
}

fn sort_obj_keys(names: &Names, keys: impl Iterator<Item = u32>) -> Vec<u32> {
    let mut idx_keys: Vec<(u32, u32)> = Vec::new();
    let mut str_keys: Vec<u32> = Vec::new();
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

fn emit_obj_values_or_entries(
    ctx: &mut SymCtx<'_>,
    st0: PathState,
    f_idx: usize,
    oid: usize,
    as_entries: bool,
    worklist: &mut Vec<PathState>,
) {
    let fields = st0.heap.objs[oid].clone();
    let sorted_keys = sort_obj_keys(ctx.names, fields.keys().copied());
    let opt_keys: Vec<u32> = sorted_keys
        .iter()
        .copied()
        .filter(|k| fields[k].present != "true")
        .collect();
    if opt_keys.len() <= 4 {
        for mask in 0..(1usize << opt_keys.len()) {
            let mut st_b = st0.clone();
            let mut cs = Vec::with_capacity(opt_keys.len());
            for (bit, &ok) in opt_keys.iter().enumerate() {
                let p = &fields[&ok].present;
                if (mask & (1 << bit)) != 0 {
                    cs.push(p.clone());
                } else {
                    cs.push(smt_not(p));
                }
            }
            if !push_conds(&mut st_b.conds, &cs) {
                continue;
            }
            let mut items = Vec::with_capacity(sorted_keys.len());
            for &k in &sorted_keys {
                let included = if fields[&k].present == "true" {
                    true
                } else {
                    opt_keys
                        .iter()
                        .position(|&ok| ok == k)
                        .is_some_and(|bit| (mask & (1 << bit)) != 0)
                };
                if !included {
                    continue;
                }
                let val = fields[&k].val.clone();
                if as_entries {
                    let k_str = SymVal::Str(smt_string_literal(ctx.names.units(k)));
                    let pid = st_b.heap.alloc_arr(SymArr::Exact(vec![k_str, val]));
                    items.push(SymVal::Arr(pid));
                } else {
                    items.push(val);
                }
            }
            let aid = st_b.heap.alloc_arr(SymArr::Exact(items));
            st_b.frames[f_idx].stack.push(SymVal::Arr(aid));
            worklist.push(st_b);
        }
    } else {
        let mut st_b = st0;
        let max_n = sorted_keys.len().to_string();
        let aid = ctx.alloc_bounded_arr(
            &mut st_b.heap,
            "oent_len",
            Some(&max_n),
            ElemOrigin::FreshString,
        );
        st_b.frames[f_idx].stack.push(SymVal::Arr(aid));
        worklist.push(st_b);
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
    program: &Program,
    st: &PathState,
    start_raw: &SymVal,
    end_raw: &SymVal,
    q: &mut StepQueues<'_, '_>,
    mut body: impl FnMut(PathState, Option<i64>, Option<Option<i64>>, &mut StepQueues<'_, '_>),
) {
    for (st0, v0) in branch_choices(st, start_raw) {
        let start_i64 = match &v0 {
            SymVal::Undefined => Some(0),
            SymVal::Num(n) => parse_const_slice_bound(n),
            _ => {
                q.unsupported(program, st0);
                continue;
            }
        };
        for (st1, v1) in branch_choices(&st0, end_raw) {
            let end_opt = match &v1 {
                SymVal::Undefined => Some(None),
                SymVal::Num(n) => parse_const_slice_bound(n).map(Some),
                _ => {
                    q.unsupported(program, st1);
                    continue;
                }
            };
            body(st1, start_i64, end_opt, q);
        }
    }
}

pub(super) fn step_arr_slice(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    src_aid: usize,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_>,
) {
    let a0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    let a1 = args.get(1).cloned().unwrap_or(SymVal::Undefined);
    for_each_slice_bounds(
        ctx.program,
        &st,
        &a0,
        &a1,
        q,
        |mut st1, start_i64, end_opt, q| {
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
                        ctx.alloc_bounded_arr(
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
                    let lv = ctx.fresh_decl("slice_len", "Int");
                    let mut alias_k: Option<usize> = None;
                    if start_i64 == Some(0)
                        && let Some(Some(k)) = end_opt
                    {
                        if k <= 0 {
                            ctx.assert_global(&format!("(= {lv} 0)"));
                            ctx.max_int_bounds.insert(lv.clone(), 0);
                        } else {
                            ctx.assert_global(&format!(
                                "(= {lv} (ite (<= {src_len} {k}) {src_len} {k}))"
                            ));
                            ctx.max_int_bounds.insert(lv.clone(), k);
                            if writes.is_empty() && pushed.is_empty() && k <= 16 {
                                alias_k = Some(k as usize);
                            }
                        }
                    } else if start_i64 == Some(0) && end_opt == Some(None) {
                        ctx.assert_global(&format!("(= {lv} {src_len})"));
                    } else if let (Some(k), Some(None)) = (start_i64, end_opt)
                        && k > 0
                    {
                        ctx.assert_global(&format!(
                            "(= {lv} (ite (> {src_len} {k}) (- {src_len} {k}) 0))"
                        ));
                    } else {
                        ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} {src_len}))"));
                    }
                    let dst = st1.heap.alloc_arr(SymArr::symbolic(lv, origin.clone()));
                    if let Some(cnt) = alias_k {
                        ctx.alias_slice_elems(src_aid, dst, origin, cnt);
                    }
                    q.push_val(st1, f_idx, SymVal::Arr(dst));
                }
            }
        },
    );
}

fn decode_smt_str_lit(lit: &str) -> Option<Vec<u16>> {
    let inner = lit.strip_prefix('"')?.strip_suffix('"')?;
    let mut units = Vec::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            if chars.next() != Some('"') {
                return None;
            }
            units.push(u16::from(b'"'));
        } else if c == '\\' {
            if chars.next() != Some('u') || chars.next() != Some('{') {
                return None;
            }
            let mut hex = String::new();
            for hc in chars.by_ref() {
                if hc == '}' {
                    break;
                }
                hex.push(hc);
            }
            let cp = u32::from_str_radix(&hex, 16).ok()?;
            if cp <= 0xFFFF {
                units.push(cp as u16);
            } else if cp <= 0x10FFFF {
                let adj = cp - 0x10000;
                units.push(0xD800 + ((adj >> 10) as u16));
                units.push(0xDC00 + ((adj & 0x3FF) as u16));
            } else {
                return None;
            }
        } else {
            let mut buf = [0u16; 2];
            units.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    Some(units)
}

pub(super) fn resolve_concrete_smt_str(s: &str, conds: &[String]) -> Option<Vec<u16>> {
    if let Some(u) = decode_smt_str_lit(s) {
        return Some(u);
    }
    let lhs_pat = format!("(= {s} ");
    for c in conds {
        if let Some(rest) = c.strip_prefix(&lhs_pat).and_then(|r| r.strip_suffix(')'))
            && let Some(u) = decode_smt_str_lit(rest)
        {
            return Some(u);
        }
        if let Some(rest) = c
            .strip_prefix("(= ")
            .and_then(|r| r.strip_suffix(&format!(" {s})")))
            && let Some(u) = decode_smt_str_lit(rest)
        {
            return Some(u);
        }
    }
    None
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
            let len = region.array_len(v);
            let mut items = Vec::with_capacity(len);
            for i in 0..len {
                items.push(vm_value_to_sym(region, region.item(v, i), heap, depth + 1));
            }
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
                        map.insert(
                            raw_k as u32,
                            SymField {
                                present: "true".to_string(),
                                val: sv,
                            },
                        );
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
    q: &mut StepQueues<'_, '_>,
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
                match machine.run_with_names(&prog, ctx.names, &mut fuel) {
                    Step::Returned(v) => {
                        let sv = vm_value_to_sym(&machine.region, v, &mut st0.heap, 0);
                        st0.frames[f_idx].stack.push(sv);
                        q.worklist.push(st0);
                        return;
                    }
                    Step::Ended(End::Error) | Step::Paused => {
                        q.catchable_error(ctx, st0);
                        return;
                    }
                    Step::Ended(reason) => {
                        let loc = q.loc(ctx.program);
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
    let jp_err = ctx.fresh("jp_err");
    ctx.decl_const(&jp_err, "Bool", false);
    ctx.assert_global(&format!("(=> (= {s} \"\") {jp_err})"));
    ctx.assert_global(&format!(
        "(=> {jp_err} (not (or (= {s} \"null\") (= {s} \"true\") (= {s} \"false\") (= {s} \"0\") (= {s} \"[]\") (= {s} \"{{}}\"))))"
    ));
    let mut bad_st = st0.clone();
    if push_conds(&mut bad_st.conds, std::slice::from_ref(&jp_err)) {
        q.catchable_error(ctx, bad_st);
    }
    if push_conds(&mut st0.conds, &[smt_not(&jp_err)]) {
        let out = fresh_json_val(ctx, &mut st0.heap);
        st0.frames[f_idx].stack.push(out);
        q.worklist.push(st0);
    }
}
