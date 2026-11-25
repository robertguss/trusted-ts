//! Symbolic execution handlers for global, namespace, and `Map` builtins (`contract.md` §10.2).

use std::collections::{BTreeMap, HashSet};

use tts_kernel::bytecode::{Builtin, Function, Op, Program};
use tts_kernel::names::{LENGTH, Names, SIZE};
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

use super::builtins_sym::check_optional_num_arg;
use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymField, SymHeap, SymMap, SymVal, flatten_choices, push_conds,
    smt_not,
};
use super::interp_sym::{FaultPath, PathState, format_loc};
use super::smt::{smt_real_literal, smt_string_literal};
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};
use tts_engine::engine::interp::{Machine, Step};

pub(super) fn parse_const_num(s: &str) -> Option<f64> {
    if let Some(neg) = s
        .strip_prefix("(num-finite (- ")
        .and_then(|r| r.strip_suffix("))"))
    {
        return neg.parse::<f64>().ok().map(|v| -v);
    }
    s.strip_prefix("(num-finite ")?
        .strip_suffix(')')?
        .parse::<f64>()
        .ok()
}

fn schema_can_hold_map(schema: &ShapeSchema, id: u32, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return false;
    }
    let Some(node) = schema.nodes.get(id as usize) else {
        return false;
    };
    match &node.kind {
        ShapeKind::Map(_) => true,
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
        SymVal::Map(_) => true,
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

#[allow(clippy::too_many_arguments)]
pub(super) fn step_global_or_ns_builtin(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    builtin: Builtin,
    args: &[SymVal],
    loc: &str,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    match builtin {
        Builtin::NumIsFinite
        | Builtin::NumIsNaN
        | Builtin::NumIsInteger
        | Builtin::NumIsSafeInteger => {
            for (cs_0, v0) in flatten_choices(&arg0) {
                let mut st0 = state.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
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
                st0.frames[f_idx].stack.push(SymVal::Bool(b_expr));
                worklist.push(st0);
            }
        }
        Builtin::MathFloor
        | Builtin::MathCeil
        | Builtin::MathRound
        | Builtin::MathTrunc
        | Builtin::MathAbs => {
            for (cs_0, v0) in flatten_choices(&arg0) {
                let mut st0 = state.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
                let SymVal::Num(n) = v0 else {
                    faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Unsupported,
                        location: loc.to_string(),
                    });
                    continue;
                };
                if let Some(f) = parse_const_num(&n) {
                    let c = match builtin {
                        Builtin::MathFloor => f.floor(),
                        Builtin::MathCeil => f.ceil(),
                        Builtin::MathRound => (f + 0.5).floor(),
                        Builtin::MathTrunc => f.trunc(),
                        Builtin::MathAbs => f.abs(),
                        _ => unreachable!(),
                    };
                    st0.frames[f_idx]
                        .stack
                        .push(SymVal::Num(smt_real_literal(c)));
                    worklist.push(st0);
                    continue;
                }
                let expr = match builtin {
                    Builtin::MathAbs => {
                        let res = ctx.fresh("mabs");
                        ctx.decl_const(&res, "SymNum", false);
                        ctx.assert_global(&format!("(= {res} (num-abs {n}))"));
                        res
                    }
                    Builtin::MathFloor
                    | Builtin::MathCeil
                    | Builtin::MathRound
                    | Builtin::MathTrunc => {
                        let iv = ctx.fresh("mint");
                        let res = ctx.fresh("mres");
                        ctx.decl_const(&iv, "Int", false);
                        ctx.decl_const(&res, "SymNum", false);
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
                    }
                    _ => unreachable!(),
                };
                st0.frames[f_idx].stack.push(SymVal::Num(expr));
                worklist.push(st0);
            }
        }
        Builtin::MathMin | Builtin::MathMax => {
            let arg1 = args.get(1).cloned().unwrap_or(SymVal::Undefined);
            for (cs_0, v0) in flatten_choices(&arg0) {
                let mut st0 = state.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
                let SymVal::Num(a) = v0 else {
                    faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Unsupported,
                        location: loc.to_string(),
                    });
                    continue;
                };
                for (cs_1, v1) in flatten_choices(&arg1) {
                    let mut st1 = st0.clone();
                    if !push_conds(&mut st1.conds, &cs_1) {
                        continue;
                    }
                    let SymVal::Num(b) = v1 else {
                        faults.push(FaultPath {
                            conds: st1.conds,
                            reason: End::Unsupported,
                            location: loc.to_string(),
                        });
                        continue;
                    };
                    let raw = if builtin == Builtin::MathMin {
                        format!("(num-min {a} {b})")
                    } else {
                        format!("(num-max {a} {b})")
                    };
                    let res = ctx.fresh("mminmax");
                    ctx.decl_const(&res, "SymNum", false);
                    ctx.assert_global(&format!("(= {res} {raw})"));
                    st1.frames[f_idx].stack.push(SymVal::Num(res));
                    worklist.push(st1);
                }
            }
        }
        Builtin::ParseInt | Builtin::ParseFloat => {
            for (cs_0, v0) in flatten_choices(&arg0) {
                let mut st0 = state.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
                if !matches!(v0, SymVal::Str(_)) {
                    faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Unsupported,
                        location: loc.to_string(),
                    });
                    continue;
                }
                let cont_states = if builtin == Builtin::ParseInt {
                    check_optional_num_arg(&st0, args.get(1), loc, faults)
                } else {
                    vec![st0]
                };
                for mut st1 in cont_states {
                    let res = if builtin == Builtin::ParseInt {
                        let kv = ctx.fresh("pint_nk");
                        let rv = ctx.fresh("pint_nv");
                        ctx.decl_const(&kv, "Int", false);
                        ctx.decl_const(&rv, "Real", false);
                        ctx.assert_global(&format!(
                            "(or (= {kv} 0) (= {kv} 1) (= {kv} (- 1)) (= {kv} 2))"
                        ));
                        ctx.assert_global(&format!("(=> (not (= {kv} 0)) (= {rv} 0.0))"));
                        ctx.assert_global(&format!("(=> (= {kv} 0) (is_int {rv}))"));
                        SymVal::Num(format!("(mk-num {kv} {rv})"))
                    } else {
                        ctx.fresh_num("pflt", true, false).0
                    };
                    st1.frames[f_idx].stack.push(res);
                    worklist.push(st1);
                }
            }
        }
        Builtin::ObjKeys => {
            for (cs_0, v0) in flatten_choices(&arg0) {
                let mut st0 = state.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
                match v0 {
                    SymVal::Null | SymVal::Undefined => faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Error,
                        location: loc.to_string(),
                    }),
                    SymVal::Obj(oid) => {
                        let fields = &st0.heap.objs[oid];
                        let sorted_keys = sort_obj_keys(ctx.names, fields.keys().copied());
                        if fields.values().all(|f| f.present == "true") {
                            let items: Vec<SymVal> = sorted_keys
                                .into_iter()
                                .map(|k| SymVal::Str(smt_string_literal(ctx.names.units(k))))
                                .collect();
                            let aid = st0.heap.alloc_arr(SymArr::Exact(items));
                            st0.frames[f_idx].stack.push(SymVal::Arr(aid));
                        } else {
                            let max_n = fields.len();
                            let lv = ctx.fresh("okeys_len");
                            ctx.decl_const(&lv, "Int", false);
                            ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} {max_n}))"));
                            let aid = st0.heap.alloc_arr(SymArr::Symbolic {
                                len_var: lv,
                                origin: ElemOrigin::FreshString,
                                writes: Vec::new(),
                                pushed: Vec::new(),
                            });
                            st0.frames[f_idx].stack.push(SymVal::Arr(aid));
                        }
                        worklist.push(st0);
                    }
                    _ => faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Unsupported,
                        location: loc.to_string(),
                    }),
                }
            }
        }
        Builtin::ObjValues | Builtin::ObjEntries => {
            let as_entries = builtin == Builtin::ObjEntries;
            for (cs_0, v0) in flatten_choices(&arg0) {
                let mut st0 = state.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
                match v0 {
                    SymVal::Null | SymVal::Undefined => faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Error,
                        location: loc.to_string(),
                    }),
                    SymVal::Obj(oid) => {
                        emit_obj_values_or_entries(ctx, st0, f_idx, oid, as_entries, worklist);
                    }
                    _ => faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Unsupported,
                        location: loc.to_string(),
                    }),
                }
            }
        }
        Builtin::ObjFromEntries => {
            super::builtins_sym_s12::step_obj_from_entries(
                ctx, state, f_idx, &arg0, loc, worklist, faults,
            );
        }
        Builtin::JsonParse => {
            for (cs_0, v0) in flatten_choices(&arg0) {
                let mut st0 = state.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
                let SymVal::Str(s) = v0 else {
                    faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Error,
                        location: loc.to_string(),
                    });
                    continue;
                };
                step_json_parse_str(ctx, st0, f_idx, &s, loc, worklist, faults);
            }
        }
        Builtin::JsonStringify => {
            for (cs_0, v0) in flatten_choices(&arg0) {
                let mut st0 = state.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
                if matches!(v0, SymVal::Undefined) {
                    st0.frames[f_idx].stack.push(SymVal::Undefined);
                    worklist.push(st0);
                } else if sym_val_can_hold_map(
                    ctx,
                    &st0.heap,
                    &v0,
                    &mut HashSet::new(),
                    &mut HashSet::new(),
                ) {
                    faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Unsupported,
                        location: loc.to_string(),
                    });
                } else {
                    let out = ctx.fresh_str("json_s", false).0;
                    st0.frames[f_idx].stack.push(out);
                    worklist.push(st0);
                }
            }
        }
        _ => unreachable!(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn step_map_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    args: &[SymVal],
    loc: &str,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    let SymVal::Map(mid) = recv else {
        faults.push(FaultPath {
            conds: st.conds,
            reason: End::Error,
            location: loc.to_string(),
        });
        return;
    };
    let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    for (cs_k, kv) in flatten_choices(&arg0) {
        let mut stk = st.clone();
        if !push_conds(&mut stk.conds, &cs_k) {
            continue;
        }
        let SymVal::Str(ks) = kv else {
            faults.push(FaultPath {
                conds: stk.conds,
                reason: End::Unsupported,
                location: loc.to_string(),
            });
            continue;
        };
        match builtin {
            Builtin::MapSet => {
                let val = args.get(1).cloned().unwrap_or(SymVal::Undefined);
                stk.heap.maps[mid].deleted.retain(|d| d != &ks);
                stk.heap.maps[mid].entries.push((ks, val));
                stk.frames[f_idx].stack.push(SymVal::Map(mid));
                worklist.push(stk);
            }
            Builtin::MapDelete => {
                stk.heap.maps[mid].deleted.push(ks);
                let res = ctx.fresh_bool("mdel", false).0;
                stk.frames[f_idx].stack.push(res);
                worklist.push(stk);
            }
            Builtin::MapHas => {
                let map_snapshot = stk.heap.maps[mid].clone();
                let mut acc = if map_snapshot.val_schema.is_some() {
                    let hb = ctx.fresh("mhas");
                    ctx.decl_const(&hb, "Bool", false);
                    hb
                } else {
                    "false".to_string()
                };
                for d in &map_snapshot.deleted {
                    acc = format!("(ite (= {ks} {d}) false {acc})");
                }
                for (ek, _) in &map_snapshot.entries {
                    acc = format!("(ite (= {ks} {ek}) true {acc})");
                }
                stk.frames[f_idx].stack.push(SymVal::Bool(acc));
                worklist.push(stk);
            }
            Builtin::MapGet => {
                let map_snapshot = stk.heap.maps[mid].clone();
                let mut acc = if let Some(vty) = map_snapshot.val_schema {
                    let schema = ctx.meta.state_schema.clone();
                    let (fv, _) = ctx.instantiate_state_node(&schema, vty, &mut stk.heap, false, 2);
                    let hb = ctx.fresh("mget_has");
                    ctx.decl_const(&hb, "Bool", false);
                    SymVal::Choice {
                        cond: hb,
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
                stk.frames[f_idx].stack.push(acc);
                worklist.push(stk);
            }
            _ => unreachable!(),
        }
    }
}

pub(super) fn step_length(
    program: &Program,
    mut state: PathState,
    f_idx: usize,
    cur_fn: u32,
    cur_pc: u32,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    let target = state.frames[f_idx].stack.pop().unwrap();
    for (cs, leaf) in flatten_choices(&target) {
        let mut st = state.clone();
        if !push_conds(&mut st.conds, &cs) {
            continue;
        }
        match leaf {
            SymVal::Null | SymVal::Undefined => faults.push(FaultPath {
                conds: st.conds,
                reason: End::Error,
                location: format_loc(program, cur_fn, cur_pc),
            }),
            SymVal::Obj(oid) => {
                let v = st.heap.objs[oid]
                    .get(&LENGTH)
                    .map_or(SymVal::Undefined, SymField::get_val);
                st.frames[f_idx].stack.push(v);
                worklist.push(st);
            }
            SymVal::Arr(aid) => {
                let n_expr = match &st.heap.arrays[aid] {
                    SymArr::Exact(items) => smt_real_literal(items.len() as f64),
                    SymArr::Symbolic {
                        len_var, pushed, ..
                    } => {
                        if pushed.is_empty() {
                            format!("(num-finite (to_real {len_var}))")
                        } else {
                            format!("(num-finite (+ (to_real {len_var}) {}.0))", pushed.len())
                        }
                    }
                };
                st.frames[f_idx].stack.push(SymVal::Num(n_expr));
                worklist.push(st);
            }
            SymVal::Str(s) => {
                st.frames[f_idx]
                    .stack
                    .push(SymVal::Num(format!("(num-finite (to_real (str.len {s})))")));
                worklist.push(st);
            }
            _ => {
                st.frames[f_idx].stack.push(SymVal::Undefined);
                worklist.push(st);
            }
        }
    }
}

pub(super) fn step_size(
    ctx: &mut SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    cur_fn: u32,
    cur_pc: u32,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    let target = state.frames[f_idx].stack.pop().unwrap();
    for (cs, leaf) in flatten_choices(&target) {
        let mut st = state.clone();
        if !push_conds(&mut st.conds, &cs) {
            continue;
        }
        match leaf {
            SymVal::Null | SymVal::Undefined => faults.push(FaultPath {
                conds: st.conds,
                reason: End::Error,
                location: format_loc(ctx.program, cur_fn, cur_pc),
            }),
            SymVal::Obj(oid) => {
                let v = st.heap.objs[oid]
                    .get(&SIZE)
                    .map_or(SymVal::Undefined, SymField::get_val);
                st.frames[f_idx].stack.push(v);
                worklist.push(st);
            }
            SymVal::Map(mid) => {
                let sz = sym_map_size(ctx, &st.heap.maps[mid]);
                st.frames[f_idx].stack.push(SymVal::Num(sz));
                worklist.push(st);
            }
            _ => {
                st.frames[f_idx].stack.push(SymVal::Undefined);
                worklist.push(st);
            }
        }
    }
}

fn sym_map_size(ctx: &mut SymCtx<'_>, m: &SymMap) -> String {
    if m.entries.is_empty() && m.val_schema.is_none() {
        return "(num-finite 0.0)".to_string();
    }
    let sz = ctx.fresh("map_sz");
    ctx.decl_const(&sz, "Int", false);
    ctx.assert_global(&format!("(>= {sz} 0)"));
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
        let max_n = sorted_keys.len();
        let lv = ctx.fresh("oent_len");
        ctx.decl_const(&lv, "Int", false);
        ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} {max_n}))"));
        let aid = st_b.heap.alloc_arr(SymArr::Symbolic {
            len_var: lv,
            origin: ElemOrigin::FreshString,
            writes: Vec::new(),
            pushed: Vec::new(),
        });
        st_b.frames[f_idx].stack.push(SymVal::Arr(aid));
        worklist.push(st_b);
    }
}

fn parse_const_slice_bound(s: &str) -> Option<i64> {
    if s == "num-nan" {
        return Some(0);
    }
    if s == "num-pinf" {
        return Some(i64::MAX / 2);
    }
    if s == "num-ninf" {
        return Some(i64::MIN / 2);
    }
    let n = parse_const_num(s)?;
    if n.is_finite() {
        Some(n.trunc() as i64)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn step_arr_slice(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    src_aid: usize,
    args: &[SymVal],
    loc: &str,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    let a0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    let a1 = args.get(1).cloned().unwrap_or(SymVal::Undefined);
    for (cs0, v0) in flatten_choices(&a0) {
        let mut st0 = st.clone();
        if !push_conds(&mut st0.conds, &cs0) {
            continue;
        }
        let start_i64 = match &v0 {
            SymVal::Undefined => Some(0),
            SymVal::Num(n) => parse_const_slice_bound(n),
            _ => {
                faults.push(FaultPath {
                    conds: st0.conds,
                    reason: End::Unsupported,
                    location: loc.to_string(),
                });
                continue;
            }
        };
        for (cs1, v1) in flatten_choices(&a1) {
            let mut st1 = st0.clone();
            if !push_conds(&mut st1.conds, &cs1) {
                continue;
            }
            let end_opt: Option<Option<i64>> = match &v1 {
                SymVal::Undefined => Some(None),
                SymVal::Num(n) => parse_const_slice_bound(n).map(Some),
                _ => {
                    faults.push(FaultPath {
                        conds: st1.conds,
                        reason: End::Unsupported,
                        location: loc.to_string(),
                    });
                    continue;
                }
            };
            let src_arr = st1.heap.arrays[src_aid].clone();
            match src_arr {
                SymArr::Exact(items) => {
                    if let (Some(sr), Some(eo)) = (start_i64, end_opt) {
                        let n = items.len() as i64;
                        let s = if sr < 0 { (n + sr).max(0) } else { sr.min(n) } as usize;
                        let e_raw = eo.unwrap_or(n);
                        let e = if e_raw < 0 {
                            (n + e_raw).max(0)
                        } else {
                            e_raw.min(n)
                        } as usize;
                        let sliced = if s < e {
                            items[s..e].to_vec()
                        } else {
                            Vec::new()
                        };
                        let dst = st1.heap.alloc_arr(SymArr::Exact(sliced));
                        st1.frames[f_idx].stack.push(SymVal::Arr(dst));
                    } else {
                        let max_n = items.len();
                        let lv = ctx.fresh("slice_len");
                        ctx.decl_const(&lv, "Int", false);
                        ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} {max_n}))"));
                        let dst = st1.heap.alloc_arr(SymArr::Symbolic {
                            len_var: lv,
                            origin: ElemOrigin::FreshNumber,
                            writes: Vec::new(),
                            pushed: Vec::new(),
                        });
                        st1.frames[f_idx].stack.push(SymVal::Arr(dst));
                    }
                    worklist.push(st1);
                }
                SymArr::Symbolic {
                    len_var,
                    origin,
                    writes,
                    pushed,
                } => {
                    let src_len = if pushed.is_empty() {
                        len_var
                    } else {
                        format!("(+ {len_var} {})", pushed.len())
                    };
                    let lv = ctx.fresh("slice_len");
                    ctx.decl_const(&lv, "Int", false);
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
                    } else {
                        ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} {src_len}))"));
                    }
                    let dst = st1.heap.alloc_arr(SymArr::Symbolic {
                        len_var: lv,
                        origin: origin.clone(),
                        writes: Vec::new(),
                        pushed: Vec::new(),
                    });
                    if let Some(cnt) = alias_k {
                        ctx.alias_slice_elems(src_aid, dst, &origin, cnt);
                    }
                    st1.frames[f_idx].stack.push(SymVal::Arr(dst));
                    worklist.push(st1);
                }
            }
        }
    }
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
    loc: &str,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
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
                        worklist.push(st0);
                        return;
                    }
                    Step::Ended(reason) => {
                        faults.push(FaultPath {
                            conds: st0.conds,
                            reason,
                            location: loc.to_string(),
                        });
                        return;
                    }
                    Step::Paused => {
                        faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Error,
                            location: loc.to_string(),
                        });
                        return;
                    }
                }
            }
        }
    }
    let bad_json = format!("(= {s} \"{{\")");
    let mut bad_st = st0.clone();
    if push_conds(&mut bad_st.conds, std::slice::from_ref(&bad_json)) {
        faults.push(FaultPath {
            conds: bad_st.conds,
            reason: End::Error,
            location: loc.to_string(),
        });
    }
    if push_conds(&mut st0.conds, &[smt_not(&bad_json)]) {
        let out = ctx.fresh_str("jparse", false).0;
        st0.frames[f_idx].stack.push(out);
        worklist.push(st0);
    }
}
