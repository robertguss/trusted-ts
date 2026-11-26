//! Symbolic execution handlers for `Op::NewMap` and receiver-based `Builtin` operations (`contract.md` §10.2).

use std::collections::{BTreeMap, HashSet};

use tts_kernel::bytecode::{Builtin, Program};
use tts_kernel::message::{MessageType, Type};
use tts_kernel::names::Names;

use super::builtins_sym_ext::{step_arr_slice, step_global_or_ns_builtin, step_map_builtin};
use super::builtins_sym_s12::{step_arr_flat, step_at_builtin};
use super::builtins_sym_s15::step_s15_builtin;
use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymField, SymMap, SymVal, branch_choices, flatten_choices,
    push_conds, smt_and_all, smt_not, smt_or_all,
};
use super::interp_sym::PathState;
use super::smt::smt_string_literal;
use super::unwind_sym::StepQueues;
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};

pub(super) fn step_new_map(
    ctx: &SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    argc: u8,
    q: &mut StepQueues<'_, '_>,
) {
    let Some(arg) = (argc == 1).then(|| state.frames[f_idx].stack.pop().unwrap()) else {
        let mid = state.heap.alloc_map(SymMap {
            entries: Vec::new(),
            deleted: Vec::new(),
            val_schema: None,
        });
        state.frames[f_idx].stack.push(SymVal::Map(mid));
        q.worklist.push(state);
        return;
    };
    for (mut st, leaf) in branch_choices(&state, &arg) {
        match leaf {
            SymVal::Null | SymVal::Undefined => {
                let mid = st.heap.alloc_map(SymMap {
                    entries: Vec::new(),
                    deleted: Vec::new(),
                    val_schema: None,
                });
                st.frames[f_idx].stack.push(SymVal::Map(mid));
                q.worklist.push(st);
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
                        q.worklist.push(st);
                    } else {
                        q.unsupported(ctx.program, st);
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
                        q.worklist.push(empty_st);
                    }
                    if push_conds(&mut st.conds, &[format!("(> {len_var} 0)")]) {
                        q.push_unwind(ctx.program, st.conds);
                    }
                }
            },
            _ => q.unsupported(ctx.program, st),
        }
    }
}

pub(super) fn sym_obj_has_own_smt(
    names: &Names,
    fields: &BTreeMap<u32, SymField>,
    ks: &str,
) -> String {
    let mut disj = Vec::new();
    for (&fk, sf) in fields {
        let fk_smt = smt_string_literal(names.units(fk));
        if ks == fk_smt {
            disj.push(sf.present.clone());
        } else if !(ks.starts_with('"') && fk_smt.starts_with('"')) {
            disj.push(smt_and_all(&[
                format!("(= {ks} {fk_smt})"),
                sf.present.clone(),
            ]));
        }
    }
    smt_or_all(&disj)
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

pub(super) fn check_arr_no_composite(
    ctx: &SymCtx<'_>,
    st: &PathState,
    aid: usize,
    q: &mut StepQueues<'_, '_>,
) -> bool {
    let emit_bad = |it: &SymVal, q: &mut StepQueues<'_, '_>| -> bool {
        let mut uncond = false;
        for (cs_i, leaf) in flatten_choices(it) {
            if matches!(leaf, SymVal::Obj(_) | SymVal::Arr(_) | SymVal::Map(_)) {
                let mut bst = st.clone();
                if push_conds(&mut bst.conds, &cs_i) {
                    q.unsupported(ctx.program, bst);
                }
                if cs_i.is_empty() {
                    uncond = true;
                }
            }
        }
        uncond
    };
    match st.heap.arrays[aid].clone() {
        SymArr::Exact(items) => !items.iter().any(|it| emit_bad(it, q)),
        SymArr::Symbolic {
            len_var,
            origin,
            writes,
            pushed,
        } => {
            let origin_bad = match &origin {
                ElemOrigin::StateSchema(ty) => {
                    schema_can_be_composite(&ctx.meta.state_schema, *ty, &mut HashSet::new())
                }
                ElemOrigin::MsgType(ty) => {
                    msg_type_can_be_composite(&ctx.program.message, *ty, &mut HashSet::new())
                }
                ElemOrigin::FreshString | ElemOrigin::FreshNumber => false,
                ElemOrigin::Filled(v) => {
                    if emit_bad(v, q) {
                        return false;
                    }
                    false
                }
            };
            if origin_bad {
                let mut bst = st.clone();
                if push_conds(&mut bst.conds, &[format!("(> {len_var} 0)")]) {
                    q.unsupported(ctx.program, bst);
                }
            }
            !pushed
                .iter()
                .chain(writes.iter().map(|(_, v)| v))
                .any(|it| emit_bad(it, q))
        }
    }
}

pub(super) fn check_optional_num_arg(
    program: &Program,
    st: &PathState,
    arg_opt: Option<&SymVal>,
    q: &mut StepQueues<'_, '_>,
) -> Vec<PathState> {
    let Some(arg) = arg_opt else {
        return vec![st.clone()];
    };
    let mut out = Vec::new();
    for (next, v) in branch_choices(st, arg) {
        if matches!(v, SymVal::Undefined | SymVal::Num(_)) {
            out.push(next);
        } else {
            q.unsupported(program, next);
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
            let lv = ctx.fresh_int_eq(
                "cat_len",
                &format!("(+ {} {})", left.sym_len_smt(), right.sym_len_smt()),
            );
            let origin = match (left, right) {
                (SymArr::Symbolic { origin, .. }, _) | (_, SymArr::Symbolic { origin, .. }) => {
                    origin.clone()
                }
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

pub(super) fn step_builtin(
    ctx: &mut SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    builtin: Builtin,
    argc: u8,
    q: &mut StepQueues<'_, '_>,
) {
    let mut args = vec![SymVal::Undefined; argc as usize];
    for i in (0..argc as usize).rev() {
        args[i] = state.frames[f_idx].stack.pop().unwrap();
    }
    let recv_raw = state.frames[f_idx].stack.pop().unwrap();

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
            | Builtin::ArrIsArray
            | Builtin::ObjHasOwn
            | Builtin::StrFromCharCode
            | Builtin::JsonStringify
            | Builtin::JsonParse
    ) {
        step_global_or_ns_builtin(ctx, state, f_idx, builtin, &args, q);
        return;
    }

    for (mut st, recv) in branch_choices(&state, &recv_raw) {
        match builtin {
            Builtin::Pop => {
                if let SymVal::Arr(aid) = recv {
                    match &mut st.heap.arrays[aid] {
                        SymArr::Exact(items) => {
                            let out = items.pop().unwrap_or(SymVal::Undefined);
                            st.frames[f_idx].stack.push(out);
                            q.worklist.push(st);
                        }
                        SymArr::Symbolic { pushed, .. } if !pushed.is_empty() => {
                            let out = pushed.pop().unwrap();
                            st.frames[f_idx].stack.push(out);
                            q.worklist.push(st);
                        }
                        SymArr::Symbolic { .. } => q.push_unwind(ctx.program, st.conds),
                    }
                } else {
                    q.catchable_error(ctx, st);
                }
            }
            Builtin::StartsWith
            | Builtin::EndsWith
            | Builtin::IndexOf
            | Builtin::Includes
            | Builtin::LastIndexOf => {
                step_search_builtin(ctx, st, f_idx, builtin, recv, &args, q);
            }
            Builtin::At => step_at_builtin(ctx, st, f_idx, recv, &args, q),
            Builtin::ArrFlat => step_arr_flat(ctx, st, f_idx, recv, &args, q),
            Builtin::ArrToReversed => {
                if let SymVal::Arr(aid) = recv {
                    let src_arr = st.heap.arrays[aid].clone();
                    let next_arr = match src_arr {
                        SymArr::Exact(mut items) => {
                            items.reverse();
                            SymArr::Exact(items)
                        }
                        ref sym @ SymArr::Symbolic { ref origin, .. } => SymArr::Symbolic {
                            len_var: ctx.fresh_int_eq("rev_len", &sym.sym_len_smt()),
                            origin: origin.clone(),
                            writes: Vec::new(),
                            pushed: Vec::new(),
                        },
                    };
                    let out_id = st.heap.alloc_arr(next_arr);
                    st.frames[f_idx].stack.push(SymVal::Arr(out_id));
                    q.worklist.push(st);
                } else {
                    q.catchable_error(ctx, st);
                }
            }
            Builtin::StrCharAt => {
                let SymVal::Str(s) = recv else {
                    q.catchable_error(ctx, st);
                    continue;
                };
                for mut st_ok in check_optional_num_arg(ctx.program, &st, args.first(), q) {
                    let out = ctx.fresh_str("charat", false).0;
                    if let SymVal::Str(ref cv) = out {
                        ctx.assert_global(&format!(
                            "(and (<= (str.len {cv}) 1) (<= (str.len {cv}) (str.len {s})))"
                        ));
                    }
                    st_ok.frames[f_idx].stack.push(out);
                    q.worklist.push(st_ok);
                }
            }
            Builtin::StrSubstring => {
                let SymVal::Str(s) = recv else {
                    q.catchable_error(ctx, st);
                    continue;
                };
                for st_ok in check_optional_num_arg(ctx.program, &st, args.first(), q) {
                    for mut st_ok2 in check_optional_num_arg(ctx.program, &st_ok, args.get(1), q) {
                        let out = ctx.fresh_str("substr", false).0;
                        if let SymVal::Str(ref sv) = out {
                            ctx.assert_global(&format!("(<= (str.len {sv}) (str.len {s}))"));
                        }
                        st_ok2.frames[f_idx].stack.push(out);
                        q.worklist.push(st_ok2);
                    }
                }
            }
            Builtin::Slice => match recv {
                SymVal::Str(_) => {
                    for st_ok in check_optional_num_arg(ctx.program, &st, args.first(), q) {
                        for mut st_ok2 in
                            check_optional_num_arg(ctx.program, &st_ok, args.get(1), q)
                        {
                            let out = ctx.fresh_str("slice", false).0;
                            st_ok2.frames[f_idx].stack.push(out);
                            q.worklist.push(st_ok2);
                        }
                    }
                }
                SymVal::Arr(src_aid) => step_arr_slice(ctx, st, f_idx, src_aid, &args, q),
                _ => q.catchable_error(ctx, st),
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
                q.worklist.push(st);
            }
            Builtin::CharCodeAt => {
                let SymVal::Str(_) = recv else {
                    q.catchable_error(ctx, st);
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (mut st0, idx_v) in branch_choices(&st, &arg0) {
                    if matches!(idx_v, SymVal::Num(_)) {
                        let c = ctx.fresh_num("charcode", true, false).0;
                        st0.frames[f_idx].stack.push(c);
                        q.worklist.push(st0);
                    } else {
                        q.unsupported(ctx.program, st0);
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
                    q.worklist.push(st);
                } else {
                    q.catchable_error(ctx, st);
                }
            }
            Builtin::Split => {
                let SymVal::Str(_) = recv else {
                    q.catchable_error(ctx, st);
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (st0, sep_v) in branch_choices(&st, &arg0) {
                    if !matches!(sep_v, SymVal::Str(_)) {
                        q.unsupported(ctx.program, st0);
                        continue;
                    }
                    for mut st1 in check_optional_num_arg(ctx.program, &st0, args.get(1), q) {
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
                        q.worklist.push(st1);
                    }
                }
            }
            Builtin::Replace | Builtin::ReplaceAll => {
                let SymVal::Str(_) = recv else {
                    q.catchable_error(ctx, st);
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                let arg1 = args.get(1).cloned().unwrap_or(SymVal::Undefined);
                for (st0, s_v) in branch_choices(&st, &arg0) {
                    if !matches!(s_v, SymVal::Str(_)) {
                        q.unsupported(ctx.program, st0);
                        continue;
                    }
                    for (mut st1, r_v) in branch_choices(&st0, &arg1) {
                        if matches!(r_v, SymVal::Str(_)) {
                            let out = ctx.fresh_str("repl", false).0;
                            st1.frames[f_idx].stack.push(out);
                            q.worklist.push(st1);
                        } else {
                            q.unsupported(ctx.program, st1);
                        }
                    }
                }
            }
            Builtin::PadStart | Builtin::PadEnd => {
                let SymVal::Str(_) = recv else {
                    q.catchable_error(ctx, st);
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (mut st0, len_v) in branch_choices(&st, &arg0) {
                    if !matches!(len_v, SymVal::Num(_)) {
                        q.unsupported(ctx.program, st0);
                        continue;
                    }
                    if let Some(arg1) = args.get(1) {
                        for (mut st1, fill_v) in branch_choices(&st0, arg1) {
                            if matches!(fill_v, SymVal::Undefined | SymVal::Str(_)) {
                                let out = ctx.fresh_str("pad", false).0;
                                st1.frames[f_idx].stack.push(out);
                                q.worklist.push(st1);
                            } else {
                                q.unsupported(ctx.program, st1);
                            }
                        }
                    } else {
                        let out = ctx.fresh_str("pad", false).0;
                        st0.frames[f_idx].stack.push(out);
                        q.worklist.push(st0);
                    }
                }
            }
            Builtin::Repeat => {
                let SymVal::Str(_) = recv else {
                    q.catchable_error(ctx, st);
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (mut st0, cnt_v) in branch_choices(&st, &arg0) {
                    let SymVal::Num(n_expr) = cnt_v else {
                        q.unsupported(ctx.program, st0);
                        continue;
                    };
                    let bad_cnt = format!(
                        "(or (= (nkind {n_expr}) (- 1)) (= (nkind {n_expr}) 1) (and (= (nkind {n_expr}) 0) (< (nval {n_expr}) 0.0)))"
                    );
                    let mut bad_st = st0.clone();
                    if push_conds(&mut bad_st.conds, std::slice::from_ref(&bad_cnt)) {
                        q.unsupported(ctx.program, bad_st);
                    }
                    if push_conds(&mut st0.conds, &[smt_not(&bad_cnt)]) {
                        let out = ctx.fresh_str("rep", false).0;
                        st0.frames[f_idx].stack.push(out);
                        q.worklist.push(st0);
                    }
                }
            }
            Builtin::ArrJoin => {
                let SymVal::Arr(aid) = recv else {
                    q.catchable_error(ctx, st);
                    continue;
                };
                let mut sep_states = Vec::new();
                if let Some(arg0) = args.first() {
                    for (st0, sv) in branch_choices(&st, arg0) {
                        if matches!(sv, SymVal::Undefined | SymVal::Str(_)) {
                            sep_states.push(st0);
                        } else {
                            q.unsupported(ctx.program, st0);
                        }
                    }
                } else {
                    sep_states.push(st);
                }
                for mut st_ok in sep_states {
                    if check_arr_no_composite(ctx, &st_ok, aid, q) {
                        let out = ctx.fresh_str("join", false).0;
                        st_ok.frames[f_idx].stack.push(out);
                        q.worklist.push(st_ok);
                    }
                }
            }
            Builtin::ArrConcat => {
                if matches!(recv, SymVal::Str(_)) {
                    q.unsupported(ctx.program, st);
                    continue;
                }
                let SymVal::Arr(aid1) = recv else {
                    q.catchable_error(ctx, st);
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (mut st0, other_v) in branch_choices(&st, &arg0) {
                    let SymVal::Arr(aid2) = other_v else {
                        q.unsupported(ctx.program, st0);
                        continue;
                    };
                    let combined =
                        combine_arrays(ctx, &st0.heap.arrays[aid1], &st0.heap.arrays[aid2]);
                    let out_id = st0.heap.alloc_arr(combined);
                    st0.frames[f_idx].stack.push(SymVal::Arr(out_id));
                    q.worklist.push(st0);
                }
            }
            Builtin::ArrSpread => {
                let SymVal::Arr(dst_aid) = recv else {
                    continue;
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (mut st0, src_v) in branch_choices(&st, &arg0) {
                    match src_v {
                        SymVal::Null | SymVal::Undefined => q.catchable_error(ctx, st0),
                        SymVal::Arr(src_aid) => {
                            let combined = combine_arrays(
                                ctx,
                                &st0.heap.arrays[dst_aid],
                                &st0.heap.arrays[src_aid],
                            );
                            st0.heap.arrays[dst_aid] = combined;
                            st0.frames[f_idx].stack.push(SymVal::Arr(dst_aid));
                            q.worklist.push(st0);
                        }
                        _ => q.unsupported(ctx.program, st0),
                    }
                }
            }
            Builtin::HasKey => {
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (mut sto, obj_v) in branch_choices(&st, &arg0) {
                    match obj_v {
                        SymVal::Null
                        | SymVal::Undefined
                        | SymVal::Num(_)
                        | SymVal::Str(_)
                        | SymVal::Bool(_) => q.catchable_error(ctx, sto),
                        SymVal::Arr(_) | SymVal::Map(_) => q.unsupported(ctx.program, sto),
                        SymVal::Obj(oid) => {
                            let SymVal::Str(ref ks) = recv else {
                                q.unsupported(ctx.program, sto);
                                continue;
                            };
                            let has = sym_obj_has_own_smt(ctx.names, &sto.heap.objs[oid], ks);
                            sto.frames[f_idx].stack.push(SymVal::Bool(has));
                            q.worklist.push(sto);
                        }
                        SymVal::Choice { .. } => unreachable!(),
                    }
                }
            }
            Builtin::ObjAssign => {
                let dst_oid = match recv {
                    SymVal::Null | SymVal::Undefined => {
                        q.catchable_error(ctx, st);
                        continue;
                    }
                    SymVal::Obj(oid) => oid,
                    _ => {
                        q.unsupported(ctx.program, st);
                        continue;
                    }
                };
                let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
                for (mut st0, src_v) in branch_choices(&st, &arg0) {
                    match src_v {
                        SymVal::Null | SymVal::Undefined => {
                            st0.frames[f_idx].stack.push(SymVal::Obj(dst_oid));
                            q.worklist.push(st0);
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
                            q.worklist.push(st0);
                        }
                        _ => q.unsupported(ctx.program, st0),
                    }
                }
            }
            Builtin::MapGet | Builtin::MapSet | Builtin::MapHas | Builtin::MapDelete => {
                step_map_builtin(ctx, st, f_idx, builtin, recv, &args, q);
            }
            Builtin::Pow
            | Builtin::BitAnd
            | Builtin::BitOr
            | Builtin::BitXor
            | Builtin::BitNot
            | Builtin::Shl
            | Builtin::Shr
            | Builtin::Ushr
            | Builtin::ArrReverse
            | Builtin::ArrShift
            | Builtin::ArrUnshift
            | Builtin::ArrToSorted
            | Builtin::ArrSort
            | Builtin::ObjOmit
            | Builtin::MapClear
            | Builtin::ArrWith
            | Builtin::ArrFill
            | Builtin::MathSqrt
            | Builtin::MathSign
            | Builtin::MathImul
            | Builtin::ObjIs
            | Builtin::StrCodePointAt
            | Builtin::StrFromCodePoint
            | Builtin::MathClz32 => step_s15_builtin(ctx, st, f_idx, builtin, recv, &args, q),
            Builtin::MapEntries => match recv {
                SymVal::Arr(aid) => {
                    st.frames[f_idx].stack.push(SymVal::Arr(aid));
                    q.worklist.push(st);
                }
                SymVal::Map(mid) => {
                    let m = st.heap.maps[mid].clone();
                    if m.val_schema.is_some() {
                        q.push_unwind(ctx.program, st.conds);
                    } else {
                        let mut items = Vec::new();
                        for (ek, ev) in m.entries {
                            let pid = st.heap.alloc_arr(SymArr::Exact(vec![SymVal::Str(ek), ev]));
                            items.push(SymVal::Arr(pid));
                        }
                        let out_id = st.heap.alloc_arr(SymArr::Exact(items));
                        st.frames[f_idx].stack.push(SymVal::Arr(out_id));
                        q.worklist.push(st);
                    }
                }
                SymVal::Null | SymVal::Undefined => q.catchable_error(ctx, st),
                _ => q.unsupported(ctx.program, st),
            },
            _ => unreachable!(),
        }
    }
}

fn step_search_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_>,
) {
    match recv {
        SymVal::Str(hay) => {
            let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
            for (mut st0, needle_v) in branch_choices(&st, &arg0) {
                let SymVal::Str(needle) = needle_v else {
                    q.unsupported(ctx.program, st0);
                    continue;
                };
                if let Some(arg1) = args.get(1) {
                    for (mut st1, pos_v) in branch_choices(&st0, arg1) {
                        if !matches!(pos_v, SymVal::Undefined | SymVal::Num(_)) {
                            q.unsupported(ctx.program, st1);
                            continue;
                        }
                        let has_pos = !matches!(pos_v, SymVal::Undefined);
                        push_str_search_res(ctx, &mut st1, f_idx, builtin, &hay, &needle, has_pos);
                        q.worklist.push(st1);
                    }
                } else {
                    push_str_search_res(ctx, &mut st0, f_idx, builtin, &hay, &needle, false);
                    q.worklist.push(st0);
                }
            }
        }
        SymVal::Arr(_)
            if matches!(
                builtin,
                Builtin::IndexOf | Builtin::Includes | Builtin::LastIndexOf
            ) =>
        {
            for mut st1 in check_optional_num_arg(ctx.program, &st, args.get(1), q) {
                let res = match builtin {
                    Builtin::Includes => ctx.fresh_bool("ainc", false).0,
                    _ => fresh_bounded_int(ctx, "aidx", -1),
                };
                st1.frames[f_idx].stack.push(res);
                q.worklist.push(st1);
            }
        }
        _ => q.catchable_error(ctx, st),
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
