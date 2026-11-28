//! Symbolic execution dispatch for `Op::NewMap`, `Op::Length`, `Op::Size`, and `Builtin` operations (`contract.md` §10.2).

mod ext;
mod helpers;
mod s12;
mod s15;
mod s20;
mod s22;

use tts_kernel::bytecode::Builtin;

use self::ext::{step_arr_slice, step_global_or_ns_builtin, step_map_builtin};
pub(crate) use self::ext::{step_length, step_size};
use self::helpers::{
    arg_or_undef, check_arr_no_composite, check_optional_num_arg, check_str_arg, combine_arrays,
    fork_empty_sym_arr, fresh_str, sym_obj_has_own_smt,
};
use self::s12::{
    step_arr_flat, step_arr_is_array, step_at_builtin, step_obj_from_entries, step_obj_has_own,
    step_str_from_char_code,
};
use self::s15::step_s15_builtin;
use self::s20::{materialize_set_elements, step_s20_builtin};
use self::s22::step_s22_builtin;
use crate::domain::SymCtx;
use crate::smt::{smt_not, smt_or_all};
use crate::types::{ElemOrigin, IntConstraint, SymArr, SymField, SymMap, SymVal};
use crate::unwind_sym::{PathState, StepQueues, alloc_bounded_arr, branch_choices, pop_n};

pub(crate) fn step_new_map(
    mut state: PathState,
    f_idx: usize,
    argc: u8,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let Some(arg) = (argc == 1).then(|| state.frames[f_idx].stack.pop().unwrap()) else {
        let mid = state.heap.alloc_map(SymMap::empty(None));
        q.push_val(state, f_idx, SymVal::Map(mid));
        return;
    };
    for (mut st, leaf) in branch_choices(&state, &arg) {
        match leaf {
            SymVal::Null | SymVal::Undefined => {
                let mid = st.heap.alloc_map(SymMap::empty(None));
                q.push_val(st, f_idx, SymVal::Map(mid));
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
                            ..SymMap::empty(None)
                        });
                        q.push_val(st, f_idx, SymVal::Map(mid));
                    } else {
                        q.unsupported(st);
                    }
                }
                SymArr::Symbolic { len_var, .. } => fork_empty_sym_arr(
                    st,
                    &len_var,
                    f_idx,
                    q,
                    |h| SymVal::Map(h.alloc_map(SymMap::empty(None))),
                    |st, q| q.push_unwind(st.conds),
                ),
            },
            _ => q.unsupported(st),
        }
    }
}

pub(crate) fn step_builtin(
    ctx: &mut SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    builtin: Builtin,
    argc: u8,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let args = pop_n(&mut state.frames[f_idx].stack, argc as usize);
    let recv_raw = state.frames[f_idx].stack.pop().unwrap();

    match builtin {
        Builtin::ObjFromEntries => {
            return step_obj_from_entries(state, f_idx, &arg_or_undef(&args, 0), q);
        }
        Builtin::ArrIsArray => {
            return step_arr_is_array(state, f_idx, &arg_or_undef(&args, 0), q);
        }
        Builtin::ObjHasOwn => return step_obj_has_own(state, f_idx, &args, q),
        Builtin::StrFromCharCode => {
            return step_str_from_char_code(ctx, state, f_idx, &arg_or_undef(&args, 0), q);
        }
        _ => {
            let Some(rem) = step_global_or_ns_builtin(ctx, state, f_idx, builtin, &args, q) else {
                return;
            };
            state = rem;
        }
    }

    for (mut st, recv) in branch_choices(&state, &recv_raw) {
        match builtin {
            Builtin::Pop => {
                if let SymVal::Arr(aid) = recv {
                    match &mut st.heap.arrays[aid] {
                        SymArr::Exact(items) => {
                            let out = items.pop().unwrap_or(SymVal::Undefined);
                            q.push_val(st, f_idx, out);
                        }
                        SymArr::Symbolic { pushed, .. } if !pushed.is_empty() => {
                            let out = pushed.pop().unwrap();
                            q.push_val(st, f_idx, out);
                        }
                        SymArr::Symbolic { .. } => q.push_unwind(st.conds),
                    }
                } else {
                    q.catchable_error(st);
                }
            }
            Builtin::StartsWith
            | Builtin::EndsWith
            | Builtin::IndexOf
            | Builtin::Includes
            | Builtin::LastIndexOf => step_search_builtin(ctx, st, f_idx, builtin, recv, &args, q),
            Builtin::At => step_at_builtin(ctx, st, f_idx, recv, &args, q),
            Builtin::ArrFlat => step_arr_flat(ctx, st, f_idx, recv, &args, q),
            Builtin::Slice => match recv {
                SymVal::Str(_) => {
                    for st_ok in check_optional_num_arg(&st, args.first(), q) {
                        for st_ok2 in check_optional_num_arg(&st_ok, args.get(1), q) {
                            let out = fresh_str(ctx, "slice");
                            q.push_val(st_ok2, f_idx, out);
                        }
                    }
                }
                SymVal::Arr(src_aid) => step_arr_slice(ctx, st, f_idx, src_aid, &args, q),
                _ => q.catchable_error(st),
            },
            Builtin::Typeof => {
                let tag_str = match recv {
                    SymVal::Undefined => "\"undefined\"",
                    SymVal::Bool(_) => "\"boolean\"",
                    SymVal::Num(_) => "\"number\"",
                    SymVal::Str(_) => "\"string\"",
                    SymVal::Null
                    | SymVal::Obj(_)
                    | SymVal::Arr(_)
                    | SymVal::Map(_)
                    | SymVal::Set(_) => "\"object\"",
                    SymVal::Choice { .. } => unreachable!(),
                };
                q.push_val(st, f_idx, SymVal::Str(tag_str.to_string()));
            }
            Builtin::ArrJoin => {
                let SymVal::Arr(aid) = recv else {
                    q.catchable_error(st);
                    continue;
                };
                for st_ok in check_str_arg(&st, args.first(), true, q) {
                    if check_arr_no_composite(&st_ok, aid, q) {
                        let out = fresh_str(ctx, "join");
                        q.push_val(st_ok, f_idx, out);
                    }
                }
            }
            Builtin::ArrConcat => {
                if matches!(recv, SymVal::Str(_)) {
                    q.unsupported(st);
                    continue;
                }
                let SymVal::Arr(aid1) = recv else {
                    q.catchable_error(st);
                    continue;
                };
                let arg0 = arg_or_undef(&args, 0);
                for (mut st0, other_v) in branch_choices(&st, &arg0) {
                    let SymVal::Arr(aid2) = other_v else {
                        q.unsupported(st0);
                        continue;
                    };
                    let combined =
                        combine_arrays(ctx, &st0.heap.arrays[aid1], &st0.heap.arrays[aid2]);
                    let out_id = st0.heap.alloc_arr(combined);
                    q.push_val(st0, f_idx, SymVal::Arr(out_id));
                }
            }
            Builtin::ArrSpread => {
                let SymVal::Arr(dst_aid) = recv else {
                    continue;
                };
                let arg0 = arg_or_undef(&args, 0);
                for (mut st0, src_v) in branch_choices(&st, &arg0) {
                    match src_v {
                        SymVal::Null | SymVal::Undefined => q.catchable_error(st0),
                        SymVal::Arr(src_aid) => {
                            let combined = combine_arrays(
                                ctx,
                                &st0.heap.arrays[dst_aid],
                                &st0.heap.arrays[src_aid],
                            );
                            st0.heap.arrays[dst_aid] = combined;
                            q.push_val(st0, f_idx, SymVal::Arr(dst_aid));
                        }
                        SymVal::Set(mid) => {
                            let set_arr = materialize_set_elements(ctx, &mut st0.heap, mid);
                            st0.heap.arrays[dst_aid] =
                                combine_arrays(ctx, &st0.heap.arrays[dst_aid], &set_arr);
                            q.push_val(st0, f_idx, SymVal::Arr(dst_aid));
                        }
                        _ => q.unsupported(st0),
                    }
                }
            }
            Builtin::HasKey => {
                let arg0 = arg_or_undef(&args, 0);
                for (sto, obj_v) in branch_choices(&st, &arg0) {
                    match obj_v {
                        SymVal::Null
                        | SymVal::Undefined
                        | SymVal::Num(_)
                        | SymVal::Str(_)
                        | SymVal::Bool(_) => q.catchable_error(sto),
                        SymVal::Arr(_) | SymVal::Map(_) | SymVal::Set(_) => q.unsupported(sto),
                        SymVal::Obj(oid) => {
                            let SymVal::Str(ref ks) = recv else {
                                q.unsupported(sto);
                                continue;
                            };
                            let has = sym_obj_has_own_smt(q.env.names, &sto.heap.objs[oid], ks);
                            q.push_val(sto, f_idx, SymVal::Bool(has));
                        }
                        SymVal::Choice { .. } => unreachable!(),
                    }
                }
            }
            Builtin::ObjAssign => {
                let dst_oid = match recv {
                    SymVal::Null | SymVal::Undefined => {
                        q.catchable_error(st);
                        continue;
                    }
                    SymVal::Obj(oid) => oid,
                    _ => {
                        q.unsupported(st);
                        continue;
                    }
                };
                let arg0 = arg_or_undef(&args, 0);
                for (mut st0, src_v) in branch_choices(&st, &arg0) {
                    match src_v {
                        SymVal::Null | SymVal::Undefined => {
                            q.push_val(st0, f_idx, SymVal::Obj(dst_oid));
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
                                    let val = SymVal::choice(sf.present, sf.val, prev.get_val());
                                    dst_fields.insert(k, SymField { present, val });
                                } else {
                                    dst_fields.insert(k, sf);
                                }
                            }
                            q.push_val(st0, f_idx, SymVal::Obj(dst_oid));
                        }
                        _ => q.unsupported(st0),
                    }
                }
            }
            Builtin::MapGet | Builtin::MapSet | Builtin::MapHas | Builtin::MapDelete => {
                step_map_builtin(ctx, st, f_idx, builtin, recv, &args, q);
            }
            Builtin::MapEntries => match recv {
                SymVal::Arr(aid) => q.push_val(st, f_idx, SymVal::Arr(aid)),
                SymVal::Map(mid) => {
                    let m = st.heap.maps[mid].clone();
                    if m.val_schema.is_some() {
                        q.push_unwind(st.conds);
                    } else {
                        let items = m
                            .entries
                            .into_iter()
                            .map(|(ek, ev)| {
                                SymVal::Arr(
                                    st.heap.alloc_arr(SymArr::Exact(vec![SymVal::Str(ek), ev])),
                                )
                            })
                            .collect();
                        let out_id = st.heap.alloc_arr(SymArr::Exact(items));
                        q.push_val(st, f_idx, SymVal::Arr(out_id));
                    }
                }
                SymVal::Set(mid) => {
                    let arr = materialize_set_elements(ctx, &mut st.heap, mid);
                    let aid = st.heap.alloc_arr(arr);
                    q.push_val(st, f_idx, SymVal::Arr(aid));
                }
                SymVal::Null | SymVal::Undefined => q.catchable_error(st),
                _ => q.unsupported(st),
            },
            _ => {
                if let Some((st, recv)) = step_str_builtin(ctx, st, f_idx, builtin, recv, &args, q)
                    && let Some((st, recv)) =
                        step_s15_builtin(ctx, st, f_idx, builtin, recv, &args, q)
                    && let Some((st, recv)) =
                        step_s22_builtin(ctx, st, f_idx, builtin, recv, &args, q)
                {
                    step_s20_builtin(ctx, st, f_idx, builtin, recv, &args, argc, q);
                }
            }
        }
    }
}

fn step_str_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) -> Option<(PathState, SymVal)> {
    if !matches!(
        builtin,
        Builtin::StrCharAt
            | Builtin::StrSubstring
            | Builtin::CharCodeAt
            | Builtin::Trim
            | Builtin::TrimStart
            | Builtin::TrimEnd
            | Builtin::ToLowerCase
            | Builtin::ToUpperCase
            | Builtin::Split
            | Builtin::Replace
            | Builtin::ReplaceAll
            | Builtin::PadStart
            | Builtin::PadEnd
            | Builtin::Repeat
    ) {
        return Some((st, recv));
    }
    let SymVal::Str(s) = recv else {
        q.catchable_error(st);
        return None;
    };
    match builtin {
        Builtin::StrCharAt | Builtin::StrSubstring => {
            for st_ok in check_optional_num_arg(&st, args.first(), q) {
                let nexts = if builtin == Builtin::StrSubstring {
                    check_optional_num_arg(&st_ok, args.get(1), q)
                } else {
                    vec![st_ok]
                };
                for st_ok2 in nexts {
                    let sv = ctx.fresh_decl("substr_s", "String");
                    let b = if builtin == Builtin::StrCharAt {
                        format!("(and (<= (str.len {sv}) 1) (<= (str.len {sv}) (str.len {s})))")
                    } else {
                        format!("(<= (str.len {sv}) (str.len {s}))")
                    };
                    ctx.assert_global(&b);
                    q.push_val(st_ok2, f_idx, SymVal::Str(sv));
                }
            }
        }
        Builtin::CharCodeAt => {
            let arg0 = arg_or_undef(args, 0);
            for (st0, idx_v) in branch_choices(&st, &arg0) {
                if matches!(idx_v, SymVal::Num(_)) {
                    let c = ctx.fresh_num("charcode", true);
                    q.push_val(st0, f_idx, c);
                } else {
                    q.unsupported(st0);
                }
            }
        }
        Builtin::Trim
        | Builtin::TrimStart
        | Builtin::TrimEnd
        | Builtin::ToLowerCase
        | Builtin::ToUpperCase => {
            let out = fresh_str(ctx, "str_u");
            q.push_val(st, f_idx, out);
        }
        Builtin::Split => {
            let arg0 = arg_or_undef(args, 0);
            for st0 in check_str_arg(&st, Some(&arg0), false, q) {
                for mut st1 in check_optional_num_arg(&st0, args.get(1), q) {
                    let aid = alloc_bounded_arr(
                        ctx,
                        &mut st1.heap,
                        "split_len",
                        None,
                        ElemOrigin::FreshString,
                    );
                    q.push_val(st1, f_idx, SymVal::Arr(aid));
                }
            }
        }
        Builtin::Replace | Builtin::ReplaceAll => {
            let (arg0, arg1) = (arg_or_undef(args, 0), arg_or_undef(args, 1));
            for st0 in check_str_arg(&st, Some(&arg0), false, q) {
                for st1 in check_str_arg(&st0, Some(&arg1), false, q) {
                    let out = fresh_str(ctx, "repl");
                    q.push_val(st1, f_idx, out);
                }
            }
        }
        Builtin::PadStart | Builtin::PadEnd => {
            let arg0 = arg_or_undef(args, 0);
            for (st0, len_v) in branch_choices(&st, &arg0) {
                if !matches!(len_v, SymVal::Num(_)) {
                    q.unsupported(st0);
                    continue;
                }
                for st1 in check_str_arg(&st0, args.get(1), true, q) {
                    let out = fresh_str(ctx, "pad");
                    q.push_val(st1, f_idx, out);
                }
            }
        }
        Builtin::Repeat => {
            let arg0 = arg_or_undef(args, 0);
            for (mut st0, cnt_v) in branch_choices(&st, &arg0) {
                let SymVal::Num(n_expr) = cnt_v else {
                    q.unsupported(st0);
                    continue;
                };
                let bad_cnt = format!(
                    "(or (= (nkind {n_expr}) (- 1)) (= (nkind {n_expr}) 1) (and (= (nkind {n_expr}) 0) (< (nval {n_expr}) 0.0)))"
                );
                if let Some(bad_st) = st0.forked_with(bad_cnt.clone()) {
                    q.unsupported(bad_st);
                }
                if st0.push_cond(smt_not(&bad_cnt)) {
                    let out = fresh_str(ctx, "rep");
                    q.push_val(st0, f_idx, out);
                }
            }
        }
        _ => unreachable!(),
    }
    None
}

fn fresh_bounded_int(ctx: &mut SymCtx<'_>, prefix: &str, min: i64) -> SymVal {
    let iv = ctx.fresh_int(prefix, IntConstraint::Range(min, None, false));
    SymVal::Num(format!("(num-finite (to_real {iv}))"))
}

fn step_search_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    match recv {
        SymVal::Str(hay) => {
            let arg0 = arg_or_undef(args, 0);
            for (st0, needle_v) in branch_choices(&st, &arg0) {
                let SymVal::Str(needle) = needle_v else {
                    q.unsupported(st0);
                    continue;
                };
                let pos_states: Vec<(PathState, bool)> = match args.get(1) {
                    Some(arg1) => branch_choices(&st0, arg1)
                        .into_iter()
                        .filter_map(|(st1, pos_v)| match pos_v {
                            SymVal::Undefined => Some((st1, false)),
                            SymVal::Num(_) => Some((st1, true)),
                            _ => {
                                q.unsupported(st1);
                                None
                            }
                        })
                        .collect(),
                    None => vec![(st0, false)],
                };
                for (st1, has_pos) in pos_states {
                    let res = str_search_res(ctx, builtin, &hay, &needle, has_pos);
                    q.push_val(st1, f_idx, res);
                }
            }
        }
        SymVal::Arr(_)
            if matches!(
                builtin,
                Builtin::IndexOf | Builtin::Includes | Builtin::LastIndexOf
            ) =>
        {
            for st1 in check_optional_num_arg(&st, args.get(1), q) {
                let res = match builtin {
                    Builtin::Includes => SymVal::Bool(ctx.fresh_decl("ainc_b", "Bool")),
                    _ => fresh_bounded_int(ctx, "aidx", -1),
                };
                q.push_val(st1, f_idx, res);
            }
        }
        _ => q.catchable_error(st),
    }
}

fn str_search_res(
    ctx: &mut SymCtx<'_>,
    builtin: Builtin,
    hay: &str,
    needle: &str,
    has_pos_arg: bool,
) -> SymVal {
    if has_pos_arg {
        return match builtin {
            Builtin::IndexOf | Builtin::LastIndexOf => fresh_bounded_int(ctx, "sidx", -1),
            _ => SymVal::Bool(ctx.fresh_decl("ssw_b", "Bool")),
        };
    }
    match builtin {
        Builtin::StartsWith => SymVal::Bool(format!("(str.prefixof {needle} {hay})")),
        Builtin::EndsWith => SymVal::Bool(format!("(str.suffixof {needle} {hay})")),
        Builtin::Includes => SymVal::Bool(format!("(str.contains {hay} {needle})")),
        Builtin::IndexOf => SymVal::Num(format!(
            "(num-finite (to_real (str.indexof {hay} {needle} 0)))"
        )),
        Builtin::LastIndexOf => fresh_bounded_int(ctx, "slidx", -1),
        _ => unreachable!(),
    }
}
