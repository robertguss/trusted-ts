//! Symbolic execution handlers for global, namespace, and `Map` builtins (`contract.md` §10.2).

use std::collections::HashSet;

use tts_kernel::End;
use tts_kernel::bytecode::{Builtin, Program};
use tts_kernel::names::{LENGTH, SIZE};

use super::builtins_sym::check_optional_num_arg;
use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymField, SymHeap, SymMap, SymVal, flatten_choices, push_conds,
};
use super::interp_sym::{FaultPath, PathState, format_loc};
use super::smt::{smt_real_literal, smt_string_literal};
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};

fn parse_const_num(s: &str) -> Option<f64> {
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
                    match builtin {
                        Builtin::NumIsFinite => format!("(num-is-finite {n})"),
                        Builtin::NumIsNaN => format!("(num-is-nan {n})"),
                        Builtin::NumIsInteger => format!("(num-is-int {n})"),
                        Builtin::NumIsSafeInteger => format!("(num-is-safe-int {n})"),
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
                        if fields.values().all(|f| f.present == "true") {
                            let items: Vec<SymVal> = fields
                                .keys()
                                .map(|&k| SymVal::Str(smt_string_literal(ctx.names.units(k))))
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
