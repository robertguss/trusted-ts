//! Symbolic execution dispatch for `Op::NewMap`, `Op::Length`, `Op::Size`, and `Builtin` operations (`contract.md` §10.2).

mod ext;
mod helpers;
mod s12;
mod s15;
mod s20;
mod s22;

use tts_kernel::bytecode::Builtin;

use self::ext::{step_arr_slice, step_global_or_ns_builtin, step_map_builtin};
pub(crate) use self::ext::{step_length, step_prop_or_metric, step_size};
use self::helpers::{
    arg_or_undef, check_arr_no_composite, check_optional_num_arg, check_str_arg, combine_arrays,
    for_each_num_arg, for_each_str_arg, fork_empty_sym_arr, fork_err_cond, fresh_bounded_int,
    fresh_str,
};
use self::s12::{
    step_arr_flat, step_arr_is_array, step_at_builtin, step_obj_from_entries, step_obj_has_own,
    step_str_from_char_code,
};
use self::s15::step_s15_builtin;
use self::s20::{materialize_set_elements, step_s20_builtin};
use self::s22::step_s22_builtin;
use crate::domain::SymCtx;
use crate::smt::smt_or_all;
use crate::types::{ElemOrigin, SymArr, SymField, SymMap, SymVal};
use crate::unwind_sym::{PathState, StepQueues, alloc_bounded_arr, branch_choices, pop_n};

pub(crate) fn step_new_map(
    mut state: PathState,
    f_idx: usize,
    argc: u8,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let arg = if argc == 1 {
        state.frames[f_idx].stack.pop().unwrap()
    } else {
        SymVal::Undefined
    };
    for (mut st, leaf) in branch_choices(&state, &arg) {
        match leaf {
            SymVal::Null | SymVal::Undefined => {
                let mid = st.heap.alloc_map(SymMap::empty(None));
                q.push_val(st, f_idx, SymVal::Map(mid));
            }
            SymVal::Arr(aid) => match st.heap.array(aid).clone() {
                SymArr::Exact(items) => {
                    let entries: Option<Vec<_>> = items
                        .into_iter()
                        .map(|item| match item {
                            SymVal::Arr(pid) => match st.heap.array(pid) {
                                SymArr::Exact(p) if p.len() == 2 => match &p[0] {
                                    SymVal::Str(ks) => Some((ks.clone(), p[1].clone())),
                                    _ => None,
                                },
                                _ => None,
                            },
                            _ => None,
                        })
                        .collect();
                    if let Some(entries) = entries {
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
        Builtin::ObjHasOwn => return step_obj_has_own(ctx, state, f_idx, &args, q),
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
            Builtin::Pop => match recv {
                SymVal::Arr(aid) => match st.heap.array_mut(aid) {
                    SymArr::Exact(items) => {
                        let out = items.pop().unwrap_or(SymVal::Undefined);
                        q.push_val(st, f_idx, out);
                    }
                    SymArr::Symbolic { pushed, .. } if !pushed.is_empty() => {
                        let out = pushed.pop().unwrap();
                        q.push_val(st, f_idx, out);
                    }
                    SymArr::Symbolic { .. } => q.push_unwind(st.conds),
                },
                _ => q.catchable_error(st),
            },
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
            Builtin::ArrJoin => match recv {
                SymVal::Arr(aid) => {
                    for st_ok in check_str_arg(&st, args.first(), true, q) {
                        if check_arr_no_composite(&st_ok, aid, q) {
                            let out = fresh_str(ctx, "join");
                            q.push_val(st_ok, f_idx, out);
                        }
                    }
                }
                _ => q.catchable_error(st),
            },
            Builtin::ArrConcat => match recv {
                SymVal::Str(_) => q.unsupported(st),
                SymVal::Arr(aid1) => {
                    let arg0 = arg_or_undef(&args, 0);
                    for (mut st0, other_v) in branch_choices(&st, &arg0) {
                        let SymVal::Arr(aid2) = other_v else {
                            q.unsupported(st0);
                            continue;
                        };
                        let c = combine_arrays(ctx, st0.heap.array(aid1), st0.heap.array(aid2));
                        let out = st0.heap.alloc_arr(c);
                        q.push_val(st0, f_idx, SymVal::Arr(out));
                    }
                }
                _ => q.catchable_error(st),
            },
            Builtin::ArrSpread => {
                let SymVal::Arr(dst_aid) = recv else {
                    continue;
                };
                let arg0 = arg_or_undef(&args, 0);
                for (mut st0, src_v) in branch_choices(&st, &arg0) {
                    let rhs = match src_v {
                        SymVal::Null | SymVal::Undefined => {
                            q.catchable_error(st0);
                            continue;
                        }
                        SymVal::Arr(src_aid) => st0.heap.array(src_aid).clone(),
                        SymVal::Set(mid) => materialize_set_elements(ctx, &mut st0.heap, mid),
                        _ => {
                            q.unsupported(st0);
                            continue;
                        }
                    };
                    *st0.heap.array_mut(dst_aid) =
                        combine_arrays(ctx, st0.heap.array(dst_aid), &rhs);
                    q.push_val(st0, f_idx, SymVal::Arr(dst_aid));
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
                            let has =
                                crate::obj_sym::has(ctx, q.env.names, sto.heap.object(oid), ks);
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
                        SymVal::Null | SymVal::Undefined => {}
                        SymVal::Obj(src_oid) => {
                            let src = st0.heap.object(src_oid).clone();
                            let dst = st0.heap.object_mut(dst_oid);
                            if src.open_kind.is_some() || dst.open_kind.is_some() {
                                q.push_unwind(st0.conds);
                                continue;
                            }
                            if !src.dyn_entries.is_empty() || !dst.dyn_entries.is_empty() {
                                dst.dyn_entries
                                    .extend(crate::obj_sym::entries(q.env.names, &src));
                                q.push_val(st0, f_idx, SymVal::Obj(dst_oid));
                                continue;
                            }
                            for (k, sf) in src.fields {
                                let merged = match dst.fields.get(&k) {
                                    Some(prev) if sf.present != "true" => SymField {
                                        present: smt_or_all(&[
                                            prev.present.clone(),
                                            sf.present.clone(),
                                        ]),
                                        val: SymVal::choice(sf.present, sf.val, prev.get_val()),
                                    },
                                    _ => sf,
                                };
                                dst.fields.insert(k, merged);
                            }
                        }
                        _ => {
                            q.unsupported(st0);
                            continue;
                        }
                    }
                    q.push_val(st0, f_idx, SymVal::Obj(dst_oid));
                }
            }
            Builtin::MapGet | Builtin::MapSet | Builtin::MapHas | Builtin::MapDelete => {
                step_map_builtin(ctx, st, f_idx, builtin, recv, &args, q);
            }
            Builtin::MapEntries => match recv {
                SymVal::Arr(aid) => q.push_val(st, f_idx, SymVal::Arr(aid)),
                SymVal::Map(mid) => {
                    let m = st.heap.map(mid).clone();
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
                if let Some((st, recv)) = step_s15_builtin(ctx, st, f_idx, builtin, recv, &args, q)
                    && let Some((st, recv)) =
                        step_s22_builtin(ctx, st, f_idx, builtin, recv, &args, q)
                    && let Some((st, recv)) =
                        step_s20_builtin(ctx, st, f_idx, builtin, recv, &args, argc, q)
                {
                    step_str_builtin(ctx, st, f_idx, builtin, recv, &args, q);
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
) {
    let SymVal::Str(s) = recv else {
        return q.catchable_error(st);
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
                    if builtin == Builtin::StrCharAt {
                        ctx.mark_bmp(&sv);
                        ctx.assert_global(&format!("(<= (str.len {sv}) 1)"));
                    }
                    let input_len = ctx.utf16_len_smt(&s, &st_ok2.conds);
                    let output_len = ctx.utf16_len_smt(&sv, &st_ok2.conds);
                    let b = format!("(<= {output_len} {input_len})");
                    ctx.assert_global(&b);
                    q.push_val(st_ok2, f_idx, SymVal::Str(sv));
                }
            }
        }
        Builtin::CharCodeAt => for_each_num_arg(&st, args, 0, q, |st0, _, q| {
            let c = ctx.fresh_num("charcode", true);
            q.push_val(st0, f_idx, c);
        }),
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
        Builtin::PadStart | Builtin::PadEnd => for_each_num_arg(&st, args, 0, q, |st0, _, q| {
            for st1 in check_str_arg(&st0, args.get(1), true, q) {
                let out = fresh_str(ctx, "pad");
                q.push_val(st1, f_idx, out);
            }
        }),
        Builtin::Repeat => for_each_num_arg(&st, args, 0, q, |st0, n_expr, q| {
            let bad = format!(
                "(or (= (nkind {n_expr}) (- 1)) (= (nkind {n_expr}) 1) (and (= (nkind {n_expr}) 0) (< (nval {n_expr}) 0.0)))"
            );
            if let Some(ok_st) = fork_err_cond(st0, bad, false, q) {
                let out = fresh_str(ctx, "rep");
                q.push_val(ok_st, f_idx, out);
            }
        }),
        _ => unreachable!(),
    }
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
        SymVal::Str(hay) => for_each_str_arg(&st, args, 0, q, |st0, needle, q| {
            let mut push = |st1: PathState, has_pos, q: &mut StepQueues<'_, '_, '_>| {
                let res = str_search_res(ctx, builtin, &hay, &needle, has_pos, &st1.conds);
                q.push_val(st1, f_idx, res);
            };
            match args.get(1) {
                None => push(st0, false, q),
                Some(arg1) => {
                    for (st1, pos_v) in branch_choices(&st0, arg1) {
                        match pos_v {
                            SymVal::Undefined => push(st1, false, q),
                            SymVal::Num(_) => push(st1, true, q),
                            _ => q.unsupported(st1),
                        }
                    }
                }
            }
        }),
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
    conds: &[String],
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
        Builtin::IndexOf => {
            let resolve = helpers::resolve_concrete_smt_str;
            if let (Some(hay), Some(needle)) = (resolve(hay, conds), resolve(needle, conds)) {
                let index = if needle.is_empty() {
                    0
                } else {
                    hay.windows(needle.len())
                        .position(|part| part == needle)
                        .map_or(-1, |index| index as i64)
                };
                return SymVal::Num(crate::smt::smt_real_literal(index as f64));
            }
            let scalar = format!("(str.indexof {hay} {needle} 0)");
            let idx = if ctx.str_is_bmp(hay, conds) {
                scalar
            } else {
                let utf16 = ctx.fresh_decl("index_u16", "Int");
                if ctx.str_guards(needle, false).0
                    || resolve(needle, conds)
                        .is_some_and(|u| char::decode_utf16(u).all(|c| c.is_ok()))
                {
                    ctx.assert_global(&format!(
                        "(ite (<= {scalar} 0) (= {utf16} {scalar})
                          (and (>= {utf16} {scalar}) (<= {utf16} (* 2 {scalar}))))"
                    ));
                } else {
                    let len = ctx.utf16_len_smt(hay, conds);
                    ctx.assert_global(&format!(
                        "(and (>= {utf16} (- 1)) (<= {utf16} {len})
                              (=> (>= {scalar} 0) (and (>= {utf16} 0) (<= {utf16} (* 2 {scalar})))))"
                    ));
                }
                utf16
            };
            SymVal::Num(format!("(num-finite (to_real {idx}))"))
        }
        Builtin::LastIndexOf => fresh_bounded_int(ctx, "slidx", -1),
        _ => unreachable!(),
    }
}
