//! Symbolic execution handlers for the 11 `Builtin` array, string, and `Map` operations.

use tts_kernel::End;
use tts_kernel::bytecode::Builtin;

use super::domain::{SymArr, SymCtx, SymVal, flatten_choices, push_conds};
use super::interp_sym::{FaultPath, PathState, UnwindPath, format_loc};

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
            Builtin::StartsWith | Builtin::EndsWith | Builtin::IndexOf => {
                let SymVal::Str(hay) = recv else {
                    if matches!(builtin, Builtin::IndexOf) && matches!(recv, SymVal::Arr(_)) {
                        let res = ctx.fresh_num("idxof", false, false).0;
                        st.frames[f_idx].stack.push(res);
                        worklist.push(st);
                    } else {
                        faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Error,
                            location: loc.clone(),
                        });
                    }
                    continue;
                };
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
                            location: loc.clone(),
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
                                    location: loc.clone(),
                                });
                                continue;
                            }
                            push_str_search_res(ctx, &mut st1, f_idx, builtin, &hay, &needle, true);
                            worklist.push(st1);
                        }
                    } else {
                        push_str_search_res(ctx, &mut st0, f_idx, builtin, &hay, &needle, false);
                        worklist.push(st0);
                    }
                }
            }
            Builtin::Slice => match recv {
                SymVal::Str(_) | SymVal::Arr(_) => {
                    for arg in &args {
                        for (cs_a, av) in flatten_choices(arg) {
                            let mut bad = st.clone();
                            if !matches!(av, SymVal::Undefined | SymVal::Num(_))
                                && push_conds(&mut bad.conds, &cs_a)
                            {
                                faults.push(FaultPath {
                                    conds: bad.conds,
                                    reason: End::Unsupported,
                                    location: loc.clone(),
                                });
                            }
                        }
                    }
                    let out = if matches!(recv, SymVal::Str(_)) {
                        ctx.fresh_str("slice", false).0
                    } else {
                        SymVal::Arr(st.heap.alloc_arr(SymArr::Exact(Vec::new())))
                    };
                    st.frames[f_idx].stack.push(out);
                    worklist.push(st);
                }
                _ => faults.push(FaultPath {
                    conds: st.conds,
                    reason: End::Error,
                    location: loc.clone(),
                }),
            },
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
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_map_builtin(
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
            Builtin::IndexOf => ctx.fresh_num("sidx", false, false).0,
            _ => ctx.fresh_bool("ssw", false).0,
        };
        st.frames[f_idx].stack.push(out);
        return;
    }
    let val = match builtin {
        Builtin::StartsWith => SymVal::Bool(format!("(str.prefixof {needle} {hay})")),
        Builtin::EndsWith => SymVal::Bool(format!("(str.suffixof {needle} {hay})")),
        Builtin::IndexOf => SymVal::Num(format!(
            "(num-finite (to_real (str.indexof {hay} {needle} 0)))"
        )),
        _ => unreachable!(),
    };
    st.frames[f_idx].stack.push(val);
}
