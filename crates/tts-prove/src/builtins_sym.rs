//! Symbolic execution handlers for `Op::NewMap` and receiver-based `Builtin` operations (`contract.md` §10.2).

use std::collections::HashSet;

use tts_kernel::End;
use tts_kernel::bytecode::Builtin;
use tts_kernel::message::{MessageType, Type};

use super::builtins_sym_ext::{step_arr_slice, step_global_or_ns_builtin, step_map_builtin};
use super::builtins_sym_s12::{step_arr_flat, step_at_builtin};
use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymField, SymMap, SymVal, flatten_choices, push_conds, smt_and_all,
    smt_not, smt_or_all,
};
use super::interp_sym::{FaultPath, PathState, UnwindPath, format_loc};
use super::smt::smt_string_literal;
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};

#[allow(clippy::too_many_arguments)]
pub(super) fn step_new_map(
    ctx: &SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    cur_fn: u32,
    cur_pc: u32,
    argc: u8,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
    unwinds: &mut Vec<UnwindPath>,
) {
    let Some(arg) = (argc == 1).then(|| state.frames[f_idx].stack.pop().unwrap()) else {
        let mid = state.heap.alloc_map(SymMap {
            entries: Vec::new(),
            deleted: Vec::new(),
            val_schema: None,
        });
        state.frames[f_idx].stack.push(SymVal::Map(mid));
        worklist.push(state);
        return;
    };
    for (cs, leaf) in flatten_choices(&arg) {
        let mut st = state.clone();
        if !push_conds(&mut st.conds, &cs) {
            continue;
        }
        match leaf {
            SymVal::Null | SymVal::Undefined => {
                let mid = st.heap.alloc_map(SymMap {
                    entries: Vec::new(),
                    deleted: Vec::new(),
                    val_schema: None,
                });
                st.frames[f_idx].stack.push(SymVal::Map(mid));
                worklist.push(st);
            }
            SymVal::Arr(aid) => match st.heap.arrays[aid].clone() {
                SymArr::Exact(items) => {
                    let mut entries = Vec::new();
                    let mut ok = true;
                    for item in items {
                        if let SymVal::Arr(pid) = item
                            && let SymArr::Exact(pair) = &st.heap.arrays[pid]
                            && pair.len() == 2
                            && let SymVal::Str(ks) = &pair[0]
                        {
                            entries.push((ks.clone(), pair[1].clone()));
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        let mid = st.heap.alloc_map(SymMap {
                            entries,
                            deleted: Vec::new(),
                            val_schema: None,
                        });
                        st.frames[f_idx].stack.push(SymVal::Map(mid));
                        worklist.push(st);
                    } else {
                        faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Unsupported,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        });
                    }
                }
                SymArr::Symbolic { len_var, .. } => {
                    let mut empty_st = st.clone();
                    if push_conds(&mut empty_st.conds, &[format!("(= {len_var} 0)")]) {
                        let mid = empty_st.heap.alloc_map(SymMap {
                            entries: Vec::new(),
                            deleted: Vec::new(),
                            val_schema: None,
                        });
                        empty_st.frames[f_idx].stack.push(SymVal::Map(mid));
                        worklist.push(empty_st);
                    }
                    if push_conds(&mut st.conds, &[format!("(> {len_var} 0)")]) {
                        unwinds.push(UnwindPath {
                            conds: st.conds,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        });
                    }
                }
            },
            _ => faults.push(FaultPath {
                conds: st.conds,
                reason: End::Unsupported,
                location: format_loc(ctx.program, cur_fn, cur_pc),
            }),
        }
    }
}

fn fresh_bounded_int(ctx: &mut SymCtx<'_>, prefix: &str, min_val: i64) -> SymVal {
    let iv = ctx.fresh(prefix);
    ctx.decl_const(&iv, "Int", false);
    ctx.assert_global(&format!(
        "(>= {iv} {})",
        if min_val < 0 {
            format!("(- {})", -min_val)
        } else {
            min_val.to_string()
        }
    ));
    SymVal::Num(format!("(num-finite (to_real {iv}))"))
}

fn schema_can_be_composite(schema: &ShapeSchema, id: u32, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return false;
    }
    let Some(node) = schema.nodes.get(id as usize) else {
        return true;
    };
    match &node.kind {
        ShapeKind::Any
        | ShapeKind::Array(_)
        | ShapeKind::Tuple(_)
        | ShapeKind::Object(_)
        | ShapeKind::Map(_) => true,
        ShapeKind::Union(members) => members
            .iter()
            .any(|&m| schema_can_be_composite(schema, m, seen)),
        _ => false,
    }
}

fn msg_type_can_be_composite(mt: &MessageType, id: u32, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return false;
    }
    match &mt.types[id as usize] {
        Type::Array(_) | Type::Tuple(_) | Type::Object(_) => true,
        Type::Union(members) => members
            .iter()
            .any(|m| msg_type_can_be_composite(mt, m.ty, seen)),
        _ => false,
    }
}

pub(super) fn check_optional_num_arg(
    st: &PathState,
    arg_opt: Option<&SymVal>,
    loc: &str,
    faults: &mut Vec<FaultPath>,
) -> Vec<PathState> {
    let Some(arg) = arg_opt else {
        return vec![st.clone()];
    };
    let mut out = Vec::new();
    for (cs, v) in flatten_choices(arg) {
        let mut next = st.clone();
        if !push_conds(&mut next.conds, &cs) {
            continue;
        }
        if matches!(v, SymVal::Undefined | SymVal::Num(_)) {
            out.push(next);
        } else {
            faults.push(FaultPath {
                conds: next.conds,
                reason: End::Unsupported,
                location: loc.to_string(),
            });
        }
    }
    out
}

fn combine_arrays(ctx: &mut SymCtx<'_>, left: &SymArr, right: &SymArr) -> SymArr {
    match (left, right) {
        (SymArr::Exact(a), SymArr::Exact(b)) => {
            let mut out = a.clone();
            out.extend(b.iter().cloned());
            SymArr::Exact(out)
        }
        (SymArr::Exact(a), sym @ SymArr::Symbolic { .. }) if a.is_empty() => sym.clone(),
        (
            SymArr::Symbolic {
                len_var,
                origin,
                writes,
                pushed,
            },
            SymArr::Exact(b),
        ) => {
            let mut p = pushed.clone();
            p.extend(b.iter().cloned());
            SymArr::Symbolic {
                len_var: len_var.clone(),
                origin: origin.clone(),
                writes: writes.clone(),
                pushed: p,
            }
        }
        _ => {
            let lv = ctx.fresh("cat_len");
            ctx.decl_const(&lv, "Int", false);
            let len_expr = |arr: &SymArr| match arr {
                SymArr::Exact(items) => items.len().to_string(),
                SymArr::Symbolic {
                    len_var, pushed, ..
                } => {
                    if pushed.is_empty() {
                        len_var.clone()
                    } else {
                        format!("(+ {len_var} {})", pushed.len())
                    }
                }
            };
            ctx.assert_global(&format!(
                "(= {lv} (+ {} {}))",
                len_expr(left),
                len_expr(right)
            ));
            let origin = match (left, right) {
                (SymArr::Symbolic { origin, .. }, _) => origin.clone(),
                (_, SymArr::Symbolic { origin, .. }) => origin.clone(),
                _ => ElemOrigin::FreshString,
            };
            SymArr::Symbolic {
                len_var: lv,
                origin,
                writes: Vec::new(),
                pushed: Vec::new(),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn step_builtin(
    ctx: &mut SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    cur_fn: u32,
    cur_pc: u32,
    builtin: Builtin,
    argc: u8,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
    unwinds: &mut Vec<UnwindPath>,
) {
    let mut args = vec![SymVal::Undefined; argc as usize];
    for i in (0..argc as usize).rev() {
        args[i] = state.frames[f_idx].stack.pop().unwrap();
    }
    let recv_raw = state.frames[f_idx].stack.pop().unwrap();
    let loc = format_loc(ctx.program, cur_fn, cur_pc);

    if matches!(
        builtin,
        Builtin::MathFloor
            | Builtin::MathCeil
            | Builtin::MathRound
            | Builtin::MathTrunc
            | Builtin::MathAbs
            | Builtin::MathMin
            | Builtin::MathMax
            | Builtin::NumIsFinite
            | Builtin::NumIsNaN
            | Builtin::NumIsInteger
            | Builtin::NumIsSafeInteger
            | Builtin::ParseInt
            | Builtin::ParseFloat
            | Builtin::ObjKeys
            | Builtin::ObjValues
            | Builtin::ObjEntries
            | Builtin::ObjFromEntries
            | Builtin::JsonStringify
            | Builtin::JsonParse
    ) {
        step_global_or_ns_builtin(ctx, state, f_idx, builtin, &args, &loc, worklist, faults);
        return;
    }

    for (cs_r, recv) in flatten_choices(&recv_raw) {
        let mut st = state.clone();
        if !push_conds(&mut st.conds, &cs_r) {
            continue;
        }
        match builtin {
            Builtin::Pop => {
                if let SymVal::Arr(aid) = recv {
                    match &mut st.heap.arrays[aid] {
                        SymArr::Exact(items) => {
                            let out = items.pop().unwrap_or(SymVal::Undefined);
                            st.frames[f_idx].stack.push(out);
                            worklist.push(st);
                        }
                        SymArr::Symbolic { pushed, .. } if !pushed.is_empty() => {
                            let out = pushed.pop().unwrap();
                            st.frames[f_idx].stack.push(out);
                            worklist.push(st);
                        }
                        SymArr::Symbolic { .. } => unwinds.push(UnwindPath {
                            conds: st.conds,
                            location: loc.clone(),
                        }),
                    }
                } else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                }
            }
            Builtin::StartsWith
            | Builtin::EndsWith
            | Builtin::IndexOf
            | Builtin::Includes
            | Builtin::LastIndexOf => {
                step_search_builtin(ctx, st, f_idx, builtin, recv, &args, &loc, worklist, faults);
            }
            Builtin::At => step_at_builtin(ctx, st, f_idx, recv, &args, &loc, worklist, faults),
            Builtin::ArrFlat => {
                step_arr_flat(ctx, st, f_idx, recv, &args, &loc, worklist, faults);
            }
            Builtin::ArrToReversed => {
                if let SymVal::Arr(aid) = recv {
                    let next_arr = match st.heap.arrays[aid].clone() {
                        SymArr::Exact(mut items) => {
                            items.reverse();
                            SymArr::Exact(items)
                        }
                        SymArr::Symbolic {
                            len_var,
                            origin,
                            pushed,
                            ..
                        } => {
                            let lv = ctx.fresh("rev_len");
                            ctx.decl_const(&lv, "Int", false);
                            let src_len = if pushed.is_empty() {
                                len_var
                            } else {
                                format!("(+ {len_var} {})", pushed.len())
                            };
                            ctx.assert_global(&format!("(= {lv} {src_len})"));
                            SymArr::Symbolic {
                                len_var: lv,
                                origin,
                                writes: Vec::new(),
                                pushed: Vec::new(),
                            }
                        }
                    };
                    let out_id = st.heap.alloc_arr(next_arr);
                    st.frames[f_idx].stack.push(SymVal::Arr(out_id));
                    worklist.push(st);
                } else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                }
            }
            Builtin::StrCharAt => {
                let SymVal::Str(s) = recv else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                    continue;
                };
                for mut st_ok in check_optional_num_arg(&st, args.first(), &loc, faults) {
                    let out = ctx.fresh_str("charat", false).0;
                    if let SymVal::Str(ref cv) = out {
                        ctx.assert_global(&format!(
                            "(and (<= (str.len {cv}) 1) (<= (str.len {cv}) (str.len {s})))"
                        ));
                    }
                    st_ok.frames[f_idx].stack.push(out);
                    worklist.push(st_ok);
                }
            }
            Builtin::StrSubstring => {
                let SymVal::Str(s) = recv else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                    continue;
                };
                for st_ok in check_optional_num_arg(&st, args.first(), &loc, faults) {
                    for mut st_ok2 in check_optional_num_arg(&st_ok, args.get(1), &loc, faults) {
                        let out = ctx.fresh_str("substr", false).0;
                        if let SymVal::Str(ref sv) = out {
                            ctx.assert_global(&format!("(<= (str.len {sv}) (str.len {s}))"));
                        }
                        st_ok2.frames[f_idx].stack.push(out);
                        worklist.push(st_ok2);
                    }
                }
            }
            Builtin::Slice => match recv {
                SymVal::Str(_) => {
                    for st_ok in check_optional_num_arg(&st, args.first(), &loc, faults) {
                        for mut st_ok2 in check_optional_num_arg(&st_ok, args.get(1), &loc, faults)
                        {
                            let out = ctx.fresh_str("slice", false).0;
                            st_ok2.frames[f_idx].stack.push(out);
                            worklist.push(st_ok2);
                        }
                    }
                }
                SymVal::Arr(src_aid) => {
                    step_arr_slice(ctx, st, f_idx, src_aid, &args, &loc, worklist, faults);
                }
                _ => faults.push(FaultPath {
                    conds: st.conds,
                    reason: End::Error,
                    location: loc.clone(),
                }),
            },
            Builtin::Typeof => {
                let tag_str = match recv {
                    SymVal::Undefined => "\"undefined\"",
                    SymVal::Bool(_) => "\"boolean\"",
                    SymVal::Num(_) => "\"number\"",
                    SymVal::Str(_) => "\"string\"",
                    SymVal::Null | SymVal::Obj(_) | SymVal::Arr(_) | SymVal::Map(_) => "\"object\"",
                    SymVal::Choice { .. } => unreachable!(),
                };
                st.frames[f_idx]
                    .stack
                    .push(SymVal::Str(tag_str.to_string()));
                worklist.push(st);
            }
            Builtin::CharCodeAt => {
                let SymVal::Str(_) = recv else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (cs_0, idx_v) in flatten_choices(&arg0) {
                    let mut st0 = st.clone();
                    if !push_conds(&mut st0.conds, &cs_0) {
                        continue;
                    }
                    if matches!(idx_v, SymVal::Num(_)) {
                        let c = ctx.fresh_num("charcode", true, false).0;
                        st0.frames[f_idx].stack.push(c);
                        worklist.push(st0);
                    } else {
                        faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        });
                    }
                }
            }
            Builtin::Trim
            | Builtin::TrimStart
            | Builtin::TrimEnd
            | Builtin::ToLowerCase
            | Builtin::ToUpperCase => {
                if matches!(recv, SymVal::Str(_)) {
                    let out = ctx.fresh_str("str_u", false).0;
                    st.frames[f_idx].stack.push(out);
                    worklist.push(st);
                } else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                }
            }
            Builtin::Split => {
                let SymVal::Str(_) = recv else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (cs_0, sep_v) in flatten_choices(&arg0) {
                    let mut st0 = st.clone();
                    if !push_conds(&mut st0.conds, &cs_0) {
                        continue;
                    }
                    if !matches!(sep_v, SymVal::Str(_)) {
                        faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        });
                        continue;
                    }
                    for mut st1 in check_optional_num_arg(&st0, args.get(1), &loc, faults) {
                        let lv = ctx.fresh("split_len");
                        ctx.decl_const(&lv, "Int", false);
                        ctx.assert_global(&format!("(>= {lv} 0)"));
                        let aid = st1.heap.alloc_arr(SymArr::Symbolic {
                            len_var: lv,
                            origin: ElemOrigin::FreshString,
                            writes: Vec::new(),
                            pushed: Vec::new(),
                        });
                        st1.frames[f_idx].stack.push(SymVal::Arr(aid));
                        worklist.push(st1);
                    }
                }
            }
            Builtin::Replace | Builtin::ReplaceAll => {
                let SymVal::Str(_) = recv else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                let arg1 = args.get(1).cloned().unwrap_or(SymVal::Undefined);
                for (cs_0, s_v) in flatten_choices(&arg0) {
                    let mut st0 = st.clone();
                    if !push_conds(&mut st0.conds, &cs_0) {
                        continue;
                    }
                    if !matches!(s_v, SymVal::Str(_)) {
                        faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        });
                        continue;
                    }
                    for (cs_1, r_v) in flatten_choices(&arg1) {
                        let mut st1 = st0.clone();
                        if !push_conds(&mut st1.conds, &cs_1) {
                            continue;
                        }
                        if matches!(r_v, SymVal::Str(_)) {
                            let out = ctx.fresh_str("repl", false).0;
                            st1.frames[f_idx].stack.push(out);
                            worklist.push(st1);
                        } else {
                            faults.push(FaultPath {
                                conds: st1.conds,
                                reason: End::Unsupported,
                                location: loc.clone(),
                            });
                        }
                    }
                }
            }
            Builtin::PadStart | Builtin::PadEnd => {
                let SymVal::Str(_) = recv else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (cs_0, len_v) in flatten_choices(&arg0) {
                    let mut st0 = st.clone();
                    if !push_conds(&mut st0.conds, &cs_0) {
                        continue;
                    }
                    if !matches!(len_v, SymVal::Num(_)) {
                        faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        });
                        continue;
                    }
                    if let Some(arg1) = args.get(1) {
                        for (cs_1, fill_v) in flatten_choices(arg1) {
                            let mut st1 = st0.clone();
                            if !push_conds(&mut st1.conds, &cs_1) {
                                continue;
                            }
                            if matches!(fill_v, SymVal::Undefined | SymVal::Str(_)) {
                                let out = ctx.fresh_str("pad", false).0;
                                st1.frames[f_idx].stack.push(out);
                                worklist.push(st1);
                            } else {
                                faults.push(FaultPath {
                                    conds: st1.conds,
                                    reason: End::Unsupported,
                                    location: loc.clone(),
                                });
                            }
                        }
                    } else {
                        let out = ctx.fresh_str("pad", false).0;
                        st0.frames[f_idx].stack.push(out);
                        worklist.push(st0);
                    }
                }
            }
            Builtin::Repeat => {
                let SymVal::Str(_) = recv else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (cs_0, cnt_v) in flatten_choices(&arg0) {
                    let mut st0 = st.clone();
                    if !push_conds(&mut st0.conds, &cs_0) {
                        continue;
                    }
                    let SymVal::Num(n_expr) = cnt_v else {
                        faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        });
                        continue;
                    };
                    let bad_cnt = format!(
                        "(or (= (nkind {n_expr}) (- 1)) (= (nkind {n_expr}) 1) (and (= (nkind {n_expr}) 0) (< (nval {n_expr}) 0.0)))"
                    );
                    let mut bad_st = st0.clone();
                    if push_conds(&mut bad_st.conds, std::slice::from_ref(&bad_cnt)) {
                        faults.push(FaultPath {
                            conds: bad_st.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        });
                    }
                    if push_conds(&mut st0.conds, &[smt_not(&bad_cnt)]) {
                        let out = ctx.fresh_str("rep", false).0;
                        st0.frames[f_idx].stack.push(out);
                        worklist.push(st0);
                    }
                }
            }
            Builtin::ArrJoin => {
                let SymVal::Arr(aid) = recv else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                    continue;
                };
                let mut sep_states = Vec::new();
                if let Some(arg0) = args.first() {
                    for (cs_0, sv) in flatten_choices(arg0) {
                        let mut st0 = st.clone();
                        if !push_conds(&mut st0.conds, &cs_0) {
                            continue;
                        }
                        if matches!(sv, SymVal::Undefined | SymVal::Str(_)) {
                            sep_states.push(st0);
                        } else {
                            faults.push(FaultPath {
                                conds: st0.conds,
                                reason: End::Unsupported,
                                location: loc.clone(),
                            });
                        }
                    }
                } else {
                    sep_states.push(st);
                }
                for mut st_ok in sep_states {
                    let arr_snap = st_ok.heap.arrays[aid].clone();
                    match arr_snap {
                        SymArr::Exact(items) => {
                            let mut has_bad = false;
                            for it in &items {
                                for (cs_i, leaf) in flatten_choices(it) {
                                    if matches!(
                                        leaf,
                                        SymVal::Obj(_) | SymVal::Arr(_) | SymVal::Map(_)
                                    ) {
                                        let mut bst = st_ok.clone();
                                        if push_conds(&mut bst.conds, &cs_i) {
                                            faults.push(FaultPath {
                                                conds: bst.conds,
                                                reason: End::Unsupported,
                                                location: loc.clone(),
                                            });
                                        }
                                        if cs_i.is_empty() {
                                            has_bad = true;
                                        }
                                    }
                                }
                            }
                            if !has_bad {
                                let out = ctx.fresh_str("join", false).0;
                                st_ok.frames[f_idx].stack.push(out);
                                worklist.push(st_ok);
                            }
                        }
                        SymArr::Symbolic {
                            len_var,
                            origin,
                            pushed,
                            ..
                        } => {
                            let origin_bad = match &origin {
                                ElemOrigin::StateSchema(ty) => schema_can_be_composite(
                                    &ctx.meta.state_schema,
                                    *ty,
                                    &mut HashSet::new(),
                                ),
                                ElemOrigin::MsgType(ty) => msg_type_can_be_composite(
                                    &ctx.program.message,
                                    *ty,
                                    &mut HashSet::new(),
                                ),
                                ElemOrigin::FreshString | ElemOrigin::FreshNumber => false,
                            };
                            if origin_bad {
                                let mut bst = st_ok.clone();
                                if push_conds(&mut bst.conds, &[format!("(> {len_var} 0)")]) {
                                    faults.push(FaultPath {
                                        conds: bst.conds,
                                        reason: End::Unsupported,
                                        location: loc.clone(),
                                    });
                                }
                            }
                            for it in &pushed {
                                for (cs_i, leaf) in flatten_choices(it) {
                                    if matches!(
                                        leaf,
                                        SymVal::Obj(_) | SymVal::Arr(_) | SymVal::Map(_)
                                    ) {
                                        let mut bst = st_ok.clone();
                                        if push_conds(&mut bst.conds, &cs_i) {
                                            faults.push(FaultPath {
                                                conds: bst.conds,
                                                reason: End::Unsupported,
                                                location: loc.clone(),
                                            });
                                        }
                                    }
                                }
                            }
                            let out = ctx.fresh_str("join", false).0;
                            st_ok.frames[f_idx].stack.push(out);
                            worklist.push(st_ok);
                        }
                    }
                }
            }
            Builtin::ArrConcat => {
                if matches!(recv, SymVal::Str(_)) {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Unsupported,
                        location: loc.clone(),
                    });
                    continue;
                }
                let SymVal::Arr(aid1) = recv else {
                    faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Error,
                        location: loc.clone(),
                    });
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (cs_0, other_v) in flatten_choices(&arg0) {
                    let mut st0 = st.clone();
                    if !push_conds(&mut st0.conds, &cs_0) {
                        continue;
                    }
                    let SymVal::Arr(aid2) = other_v else {
                        faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        });
                        continue;
                    };
                    let combined =
                        combine_arrays(ctx, &st0.heap.arrays[aid1], &st0.heap.arrays[aid2]);
                    let out_id = st0.heap.alloc_arr(combined);
                    st0.frames[f_idx].stack.push(SymVal::Arr(out_id));
                    worklist.push(st0);
                }
            }
            Builtin::ArrSpread => {
                let SymVal::Arr(dst_aid) = recv else {
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (cs_0, src_v) in flatten_choices(&arg0) {
                    let mut st0 = st.clone();
                    if !push_conds(&mut st0.conds, &cs_0) {
                        continue;
                    }
                    match src_v {
                        SymVal::Null | SymVal::Undefined => faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Error,
                            location: loc.clone(),
                        }),
                        SymVal::Arr(src_aid) => {
                            let combined = combine_arrays(
                                ctx,
                                &st0.heap.arrays[dst_aid],
                                &st0.heap.arrays[src_aid],
                            );
                            st0.heap.arrays[dst_aid] = combined;
                            st0.frames[f_idx].stack.push(SymVal::Arr(dst_aid));
                            worklist.push(st0);
                        }
                        _ => faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        }),
                    }
                }
            }
            Builtin::HasKey => {
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (cs_o, obj_v) in flatten_choices(&arg0) {
                    let mut sto = st.clone();
                    if !push_conds(&mut sto.conds, &cs_o) {
                        continue;
                    }
                    match obj_v {
                        SymVal::Null
                        | SymVal::Undefined
                        | SymVal::Num(_)
                        | SymVal::Str(_)
                        | SymVal::Bool(_) => faults.push(FaultPath {
                            conds: sto.conds,
                            reason: End::Error,
                            location: loc.clone(),
                        }),
                        SymVal::Arr(_) | SymVal::Map(_) => faults.push(FaultPath {
                            conds: sto.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        }),
                        SymVal::Obj(oid) => {
                            let SymVal::Str(ref ks) = recv else {
                                faults.push(FaultPath {
                                    conds: sto.conds,
                                    reason: End::Unsupported,
                                    location: loc.clone(),
                                });
                                continue;
                            };
                            let mut disj = Vec::new();
                            for (&fk, sf) in &sto.heap.objs[oid] {
                                let fk_smt = smt_string_literal(ctx.names.units(fk));
                                if ks == &fk_smt {
                                    disj.push(sf.present.clone());
                                } else if !(ks.starts_with('"') && fk_smt.starts_with('"')) {
                                    disj.push(smt_and_all(&[
                                        format!("(= {ks} {fk_smt})"),
                                        sf.present.clone(),
                                    ]));
                                }
                            }
                            sto.frames[f_idx]
                                .stack
                                .push(SymVal::Bool(smt_or_all(&disj)));
                            worklist.push(sto);
                        }
                        SymVal::Choice { .. } => unreachable!(),
                    }
                }
            }
            Builtin::ObjAssign => {
                let SymVal::Obj(dst_oid) = recv else {
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (cs_0, src_v) in flatten_choices(&arg0) {
                    let mut st0 = st.clone();
                    if !push_conds(&mut st0.conds, &cs_0) {
                        continue;
                    }
                    match src_v {
                        SymVal::Null | SymVal::Undefined => {
                            st0.frames[f_idx].stack.push(SymVal::Obj(dst_oid));
                            worklist.push(st0);
                        }
                        SymVal::Obj(src_oid) => {
                            let src_fields = st0.heap.objs[src_oid].clone();
                            let dst_fields = &mut st0.heap.objs[dst_oid];
                            for (k, sf) in src_fields {
                                if sf.present == "true" {
                                    dst_fields.insert(k, sf);
                                } else if let Some(prev) = dst_fields.get(&k).cloned() {
                                    let present =
                                        smt_or_all(&[prev.present.clone(), sf.present.clone()]);
                                    let val = SymVal::Choice {
                                        cond: sf.present,
                                        then_val: Box::new(sf.val),
                                        else_val: Box::new(prev.get_val()),
                                    };
                                    dst_fields.insert(k, SymField { present, val });
                                } else {
                                    dst_fields.insert(k, sf);
                                }
                            }
                            st0.frames[f_idx].stack.push(SymVal::Obj(dst_oid));
                            worklist.push(st0);
                        }
                        _ => faults.push(FaultPath {
                            conds: st0.conds,
                            reason: End::Unsupported,
                            location: loc.clone(),
                        }),
                    }
                }
            }
            Builtin::MapGet | Builtin::MapSet | Builtin::MapHas | Builtin::MapDelete => {
                step_map_builtin(ctx, st, f_idx, builtin, recv, &args, &loc, worklist, faults);
            }
            Builtin::MapEntries => match recv {
                SymVal::Arr(aid) => {
                    st.frames[f_idx].stack.push(SymVal::Arr(aid));
                    worklist.push(st);
                }
                SymVal::Map(mid) => {
                    let m = st.heap.maps[mid].clone();
                    if m.val_schema.is_some() {
                        unwinds.push(UnwindPath {
                            conds: st.conds,
                            location: loc.clone(),
                        });
                    } else {
                        let mut items = Vec::new();
                        for (ek, ev) in m.entries {
                            let pid = st.heap.alloc_arr(SymArr::Exact(vec![SymVal::Str(ek), ev]));
                            items.push(SymVal::Arr(pid));
                        }
                        let out_id = st.heap.alloc_arr(SymArr::Exact(items));
                        st.frames[f_idx].stack.push(SymVal::Arr(out_id));
                        worklist.push(st);
                    }
                }
                SymVal::Null | SymVal::Undefined => faults.push(FaultPath {
                    conds: st.conds,
                    reason: End::Error,
                    location: loc.clone(),
                }),
                _ => faults.push(FaultPath {
                    conds: st.conds,
                    reason: End::Unsupported,
                    location: loc.clone(),
                }),
            },
            _ => unreachable!(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_search_builtin(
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
    match recv {
        SymVal::Str(hay) => {
            let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
            for (cs_0, needle_v) in flatten_choices(&arg0) {
                let mut st0 = st.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
                let SymVal::Str(needle) = needle_v else {
                    faults.push(FaultPath {
                        conds: st0.conds,
                        reason: End::Unsupported,
                        location: loc.to_string(),
                    });
                    continue;
                };
                if let Some(arg1) = args.get(1) {
                    for (cs_1, pos_v) in flatten_choices(arg1) {
                        let mut st1 = st0.clone();
                        if !push_conds(&mut st1.conds, &cs_1) {
                            continue;
                        }
                        if !matches!(pos_v, SymVal::Undefined | SymVal::Num(_)) {
                            faults.push(FaultPath {
                                conds: st1.conds,
                                reason: End::Unsupported,
                                location: loc.to_string(),
                            });
                            continue;
                        }
                        let has_pos = !matches!(pos_v, SymVal::Undefined);
                        push_str_search_res(ctx, &mut st1, f_idx, builtin, &hay, &needle, has_pos);
                        worklist.push(st1);
                    }
                } else {
                    push_str_search_res(ctx, &mut st0, f_idx, builtin, &hay, &needle, false);
                    worklist.push(st0);
                }
            }
        }
        SymVal::Arr(_)
            if matches!(
                builtin,
                Builtin::IndexOf | Builtin::Includes | Builtin::LastIndexOf
            ) =>
        {
            for mut st1 in check_optional_num_arg(&st, args.get(1), loc, faults) {
                let res = match builtin {
                    Builtin::Includes => ctx.fresh_bool("ainc", false).0,
                    _ => fresh_bounded_int(ctx, "aidx", -1),
                };
                st1.frames[f_idx].stack.push(res);
                worklist.push(st1);
            }
        }
        _ => faults.push(FaultPath {
            conds: st.conds,
            reason: End::Error,
            location: loc.to_string(),
        }),
    }
}

fn push_str_search_res(
    ctx: &mut SymCtx<'_>,
    st: &mut PathState,
    f_idx: usize,
    builtin: Builtin,
    hay: &str,
    needle: &str,
    has_pos_arg: bool,
) {
    if has_pos_arg {
        let out = match builtin {
            Builtin::IndexOf | Builtin::LastIndexOf => fresh_bounded_int(ctx, "sidx", -1),
            _ => ctx.fresh_bool("ssw", false).0,
        };
        st.frames[f_idx].stack.push(out);
        return;
    }
    let val = match builtin {
        Builtin::StartsWith => SymVal::Bool(format!("(str.prefixof {needle} {hay})")),
        Builtin::EndsWith => SymVal::Bool(format!("(str.suffixof {needle} {hay})")),
        Builtin::Includes => SymVal::Bool(format!("(str.contains {hay} {needle})")),
        Builtin::IndexOf => SymVal::Num(format!(
            "(num-finite (to_real (str.indexof {hay} {needle} 0)))"
        )),
        Builtin::LastIndexOf => fresh_bounded_int(ctx, "slidx", -1),
        _ => unreachable!(),
    };
    st.frames[f_idx].stack.push(val);
}
