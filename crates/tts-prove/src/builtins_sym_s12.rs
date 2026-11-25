//! Symbolic execution models for Slice 12 & Slice 14 stdlib builtins (`At`, `ArrFlat`, `ObjFromEntries`, `ArrIsArray`, `ObjHasOwn`, `StrFromCharCode`).

use std::collections::{BTreeMap, HashSet};

use tts_kernel::message::{Literal, MessageType, Type};

use super::builtins_sym_ext::{parse_const_num, resolve_concrete_smt_str};
use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymField, SymHeap, SymVal, flatten_choices, push_conds,
    smt_and_all, smt_or_all,
};
use super::interp_sym::PathState;
use super::smt::smt_string_literal;
use super::unwind_sym::StepQueues;
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};

fn parse_const_at_idx(s: &str) -> Option<i64> {
    if s == "num-nan" {
        return Some(0);
    }
    let n = parse_const_num(s)?;
    n.is_finite().then_some(n.trunc() as i64)
}

pub(super) fn step_at_builtin(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_>,
) {
    if !matches!(recv, SymVal::Str(_) | SymVal::Arr(_)) {
        q.catchable_error(ctx, st);
        return;
    }
    let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    for (cs_0, v0) in flatten_choices(&arg0) {
        let mut st0 = st.clone();
        if !push_conds(&mut st0.conds, &cs_0) {
            continue;
        }
        let parsed: Option<Option<i64>> = match &v0 {
            SymVal::Undefined => Some(Some(0)),
            SymVal::Num(n) if n == "num-pinf" || n == "num-ninf" => Some(None),
            SymVal::Num(n) => Some(parse_const_at_idx(n)),
            _ => None,
        };
        let Some(idx_kind) = parsed else {
            q.unsupported(ctx.program, st0);
            continue;
        };
        if matches!(&v0, SymVal::Num(n) if n == "num-pinf" || n == "num-ninf") {
            st0.frames[f_idx].stack.push(SymVal::Undefined);
            q.worklist.push(st0);
            continue;
        }
        let out = match &recv {
            SymVal::Str(s) => match idx_kind {
                Some(k) if k >= 0 => SymVal::Choice {
                    cond: format!("(> (str.len {s}) {k})"),
                    then_val: Box::new(SymVal::Str(format!("(str.substr {s} {k} 1)"))),
                    else_val: Box::new(SymVal::Undefined),
                },
                Some(k) => {
                    let need = -k;
                    SymVal::Choice {
                        cond: format!("(>= (str.len {s}) {need})"),
                        then_val: Box::new(SymVal::Str(format!(
                            "(str.substr {s} (- (str.len {s}) {need}) 1)"
                        ))),
                        else_val: Box::new(SymVal::Undefined),
                    }
                }
                None => {
                    let ch = ctx.fresh_str("sat", false).0;
                    if let SymVal::Str(ref cv) = ch {
                        ctx.assert_global(&format!("(= (str.len {cv}) 1)"));
                    }
                    let ib = ctx.fresh("sat_ib");
                    ctx.decl_const(&ib, "Bool", false);
                    ctx.assert_global(&format!("(=> {ib} (> (str.len {s}) 0))"));
                    SymVal::Choice {
                        cond: ib,
                        then_val: Box::new(ch),
                        else_val: Box::new(SymVal::Undefined),
                    }
                }
            },
            SymVal::Arr(aid) => match st0.heap.arrays[*aid].clone() {
                SymArr::Exact(items) => match idx_kind {
                    Some(k) => {
                        let n = items.len() as i64;
                        let r = if k < 0 { n + k } else { k };
                        if r >= 0 && (r as usize) < items.len() {
                            items[r as usize].clone()
                        } else {
                            SymVal::Undefined
                        }
                    }
                    None => {
                        let mut acc = SymVal::Undefined;
                        for item in items.into_iter().rev() {
                            let c = ctx.fresh("aat_c");
                            ctx.decl_const(&c, "Bool", false);
                            acc = SymVal::Choice {
                                cond: c,
                                then_val: Box::new(item),
                                else_val: Box::new(acc),
                            };
                        }
                        acc
                    }
                },
                SymArr::Symbolic {
                    len_var,
                    origin,
                    pushed,
                    ..
                } => {
                    let total_len = if pushed.is_empty() {
                        len_var
                    } else {
                        format!("(+ {len_var} {})", pushed.len())
                    };
                    let (cond, idx_s) = match idx_kind {
                        Some(k) if k >= 0 => (format!("(> {total_len} {k})"), k.to_string()),
                        Some(k) => {
                            let need = -k;
                            (
                                format!("(>= {total_len} {need})"),
                                format!("(- {total_len} {need})"),
                            )
                        }
                        None => {
                            let ib = ctx.fresh("aat_ib");
                            let iv = ctx.fresh("aat_i");
                            ctx.decl_const(&ib, "Bool", false);
                            ctx.decl_const(&iv, "Int", false);
                            ctx.assert_global(&format!(
                                "(and (>= {iv} 0) (=> {ib} (> {total_len} 0)))"
                            ));
                            (ib, iv)
                        }
                    };
                    let elem = ctx.symbolic_array_elem(*aid, &origin, &idx_s, &mut st0.heap);
                    SymVal::Choice {
                        cond,
                        then_val: Box::new(elem),
                        else_val: Box::new(SymVal::Undefined),
                    }
                }
            },
            _ => SymVal::Undefined,
        };
        st0.frames[f_idx].stack.push(out);
        q.worklist.push(st0);
    }
}

fn try_flatten_exact(heap: &SymHeap, items: &[SymVal], depth: usize) -> Option<Vec<SymVal>> {
    if depth == 0 {
        return Some(items.to_vec());
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            SymVal::Arr(cid) => match &heap.arrays[*cid] {
                SymArr::Exact(child) => out.extend(try_flatten_exact(heap, child, depth - 1)?),
                SymArr::Symbolic { .. } => return None,
            },
            SymVal::Choice { .. } => return None,
            other => out.push(other.clone()),
        }
    }
    Some(out)
}

fn unwrap_array_origin(ctx: &SymCtx<'_>, origin: &ElemOrigin, mut depth: usize) -> ElemOrigin {
    let mut cur = origin.clone();
    while depth > 0 {
        depth -= 1;
        match cur {
            ElemOrigin::MsgType(ty) => match &ctx.program.message.types[ty as usize] {
                Type::Array(inner) => cur = ElemOrigin::MsgType(*inner),
                _ => return ElemOrigin::MsgType(ty),
            },
            ElemOrigin::StateSchema(ty) => match ctx.meta.state_schema.nodes.get(ty as usize) {
                Some(n) => match &n.kind {
                    ShapeKind::Array(inner) => cur = ElemOrigin::StateSchema(*inner),
                    _ => return ElemOrigin::StateSchema(ty),
                },
                None => return ElemOrigin::StateSchema(ty),
            },
            other => return other,
        }
    }
    cur
}

pub(super) fn step_arr_flat(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_>,
) {
    let SymVal::Arr(aid) = recv else {
        q.catchable_error(ctx, st);
        return;
    };
    let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    for (cs_0, v0) in flatten_choices(&arg0) {
        let mut st0 = st.clone();
        if !push_conds(&mut st0.conds, &cs_0) {
            continue;
        }
        let depth_opt: Option<Option<usize>> = match &v0 {
            SymVal::Undefined => Some(Some(1)),
            SymVal::Num(n) if n == "num-nan" || n == "num-ninf" => Some(Some(0)),
            SymVal::Num(n) if n == "num-pinf" => Some(Some(64)),
            SymVal::Num(n) => Some(parse_const_num(n).filter(|f| f.is_finite()).map(|f| {
                if f <= 0.0 {
                    0
                } else {
                    (f.trunc() as usize).min(64)
                }
            })),
            _ => None,
        };
        let Some(depth_known) = depth_opt else {
            q.unsupported(ctx.program, st0);
            continue;
        };
        let next_arr = match st0.heap.arrays[aid].clone() {
            SymArr::Exact(items) => {
                if let Some(d) = depth_known
                    && let Some(flat) = try_flatten_exact(&st0.heap, &items, d)
                {
                    SymArr::Exact(flat)
                } else {
                    let lv = ctx.fresh("flat_len");
                    ctx.decl_const(&lv, "Int", false);
                    ctx.assert_global(&format!("(>= {lv} 0)"));
                    SymArr::Symbolic {
                        len_var: lv,
                        origin: ElemOrigin::FreshNumber,
                        writes: Vec::new(),
                        pushed: Vec::new(),
                    }
                }
            }
            SymArr::Symbolic { origin, .. } => {
                let unwrapped = unwrap_array_origin(ctx, &origin, depth_known.unwrap_or(1));
                let lv = ctx.fresh("flat_len");
                ctx.decl_const(&lv, "Int", false);
                ctx.assert_global(&format!("(>= {lv} 0)"));
                SymArr::Symbolic {
                    len_var: lv,
                    origin: unwrapped,
                    writes: Vec::new(),
                    pushed: Vec::new(),
                }
            }
        };
        let out_id = st0.heap.alloc_arr(next_arr);
        st0.frames[f_idx].stack.push(SymVal::Arr(out_id));
        q.worklist.push(st0);
    }
}

fn msg_type_is_str(mt: &MessageType, id: u32, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return true;
    }
    match &mt.types[id as usize] {
        Type::String | Type::Literal(Literal::Text(_)) => true,
        Type::Union(members) => members.iter().all(|m| msg_type_is_str(mt, m.ty, seen)),
        _ => false,
    }
}

fn msg_type_is_valid_entry(mt: &MessageType, id: u32, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return true;
    }
    match &mt.types[id as usize] {
        Type::Tuple(elems) => elems
            .first()
            .is_some_and(|&kty| msg_type_is_str(mt, kty, &mut HashSet::new())),
        Type::Union(members) => members
            .iter()
            .all(|m| msg_type_is_valid_entry(mt, m.ty, seen)),
        _ => false,
    }
}

fn schema_is_str(sc: &ShapeSchema, id: u32, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return true;
    }
    let Some(node) = sc.nodes.get(id as usize) else {
        return false;
    };
    match &node.kind {
        ShapeKind::String | ShapeKind::Literal(Literal::Text(_)) => true,
        ShapeKind::Union(members) => members.iter().all(|&m| schema_is_str(sc, m, seen)),
        _ => false,
    }
}

fn schema_is_valid_entry(sc: &ShapeSchema, id: u32, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return true;
    }
    let Some(node) = sc.nodes.get(id as usize) else {
        return false;
    };
    match &node.kind {
        ShapeKind::Tuple(elems) => elems
            .first()
            .is_some_and(|&kty| schema_is_str(sc, kty, &mut HashSet::new())),
        ShapeKind::Union(members) => members.iter().all(|&m| schema_is_valid_entry(sc, m, seen)),
        _ => false,
    }
}

fn is_valid_sym_pair(heap: &SymHeap, item: &SymVal) -> bool {
    flatten_choices(item)
        .into_iter()
        .all(|(_, leaf)| match leaf {
            SymVal::Arr(pid) => match &heap.arrays[pid] {
                SymArr::Exact(pair) => pair.first().is_some_and(|k| {
                    flatten_choices(k)
                        .into_iter()
                        .all(|(_, kl)| matches!(kl, SymVal::Str(_)))
                }),
                SymArr::Symbolic { .. } => false,
            },
            _ => false,
        })
}

pub(super) fn step_obj_from_entries(
    ctx: &SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    arg0: &SymVal,
    q: &mut StepQueues<'_, '_>,
) {
    for (cs_0, v0) in flatten_choices(arg0) {
        let mut st0 = state.clone();
        if !push_conds(&mut st0.conds, &cs_0) {
            continue;
        }
        match v0 {
            SymVal::Null | SymVal::Undefined => q.catchable_error(ctx, st0),
            SymVal::Arr(aid) => match st0.heap.arrays[aid].clone() {
                SymArr::Exact(items) => {
                    if items.iter().all(|it| is_valid_sym_pair(&st0.heap, it)) {
                        let mut fields = BTreeMap::new();
                        for it in &items {
                            if let SymVal::Arr(pid) = it
                                && let SymArr::Exact(pair) = &st0.heap.arrays[*pid]
                                && let Some(SymVal::Str(ks)) = pair.first()
                                && let Some(units) = resolve_concrete_smt_str(ks, &st0.conds)
                                && let Some(kid) = ctx.names.find(&units)
                            {
                                let v = pair.get(1).cloned().unwrap_or(SymVal::Undefined);
                                fields.insert(kid, SymField::definite(v));
                            }
                        }
                        let oid = st0.heap.alloc_obj(fields);
                        st0.frames[f_idx].stack.push(SymVal::Obj(oid));
                        q.worklist.push(st0);
                    } else {
                        q.unsupported(ctx.program, st0);
                    }
                }
                SymArr::Symbolic {
                    len_var,
                    origin,
                    writes,
                    pushed,
                } => {
                    let extra_ok = pushed
                        .iter()
                        .chain(writes.iter().map(|(_, v)| v))
                        .all(|it| is_valid_sym_pair(&st0.heap, it));
                    if !extra_ok {
                        q.unsupported(ctx.program, st0);
                        continue;
                    }
                    let origin_ok = match &origin {
                        ElemOrigin::MsgType(ty) => {
                            msg_type_is_valid_entry(&ctx.program.message, *ty, &mut HashSet::new())
                        }
                        ElemOrigin::StateSchema(ty) => {
                            schema_is_valid_entry(&ctx.meta.state_schema, *ty, &mut HashSet::new())
                        }
                        ElemOrigin::FreshString | ElemOrigin::FreshNumber => false,
                    };
                    if origin_ok {
                        let oid = st0.heap.alloc_obj(BTreeMap::new());
                        st0.frames[f_idx].stack.push(SymVal::Obj(oid));
                        q.worklist.push(st0);
                    } else {
                        let mut empty_st = st0.clone();
                        if push_conds(&mut empty_st.conds, &[format!("(= {len_var} 0)")]) {
                            let oid = empty_st.heap.alloc_obj(BTreeMap::new());
                            empty_st.frames[f_idx].stack.push(SymVal::Obj(oid));
                            q.worklist.push(empty_st);
                        }
                        if push_conds(&mut st0.conds, &[format!("(> {len_var} 0)")]) {
                            q.unsupported(ctx.program, st0);
                        }
                    }
                }
            },
            _ => q.unsupported(ctx.program, st0),
        }
    }
}

pub(super) fn step_arr_is_array(
    mut state: PathState,
    f_idx: usize,
    arg0: &SymVal,
    q: &mut StepQueues<'_, '_>,
) {
    let mut arr_disj = Vec::new();
    for (cs_0, v0) in flatten_choices(arg0) {
        if matches!(v0, SymVal::Arr(_)) {
            let mut full = state.conds.clone();
            if push_conds(&mut full, &cs_0) {
                arr_disj.push(smt_and_all(&cs_0));
            }
        }
    }
    state.frames[f_idx]
        .stack
        .push(SymVal::Bool(smt_or_all(&arr_disj)));
    q.worklist.push(state);
}

pub(super) fn step_obj_has_own(
    ctx: &SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_>,
) {
    let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    let arg1 = args.get(1).cloned().unwrap_or(SymVal::Undefined);
    for (cs_o, obj_v) in flatten_choices(&arg0) {
        let mut sto = state.clone();
        if !push_conds(&mut sto.conds, &cs_o) {
            continue;
        }
        match obj_v {
            SymVal::Null | SymVal::Undefined => q.catchable_error(ctx, sto),
            SymVal::Obj(oid) => {
                for (cs_k, key_v) in flatten_choices(&arg1) {
                    let mut stk = sto.clone();
                    if !push_conds(&mut stk.conds, &cs_k) {
                        continue;
                    }
                    let SymVal::Str(ks) = key_v else {
                        q.unsupported(ctx.program, stk);
                        continue;
                    };
                    let mut disj = Vec::new();
                    for (&fk, sf) in &stk.heap.objs[oid] {
                        let fk_smt = smt_string_literal(ctx.names.units(fk));
                        if ks == fk_smt {
                            disj.push(sf.present.clone());
                        } else if !(ks.starts_with('"') && fk_smt.starts_with('"')) {
                            disj.push(smt_and_all(&[
                                format!("(= {ks} {fk_smt})"),
                                sf.present.clone(),
                            ]));
                        }
                    }
                    stk.frames[f_idx]
                        .stack
                        .push(SymVal::Bool(smt_or_all(&disj)));
                    q.worklist.push(stk);
                }
            }
            _ => q.unsupported(ctx.program, sto),
        }
    }
}

pub(super) fn step_str_from_char_code(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    arg0: &SymVal,
    q: &mut StepQueues<'_, '_>,
) {
    for (cs_0, v0) in flatten_choices(arg0) {
        let mut st0 = state.clone();
        if !push_conds(&mut st0.conds, &cs_0) {
            continue;
        }
        let SymVal::Num(n) = v0 else {
            q.unsupported(ctx.program, st0);
            continue;
        };
        let out = if n == "num-nan" || n == "num-pinf" || n == "num-ninf" {
            SymVal::Str(smt_string_literal(&[0u16]))
        } else if let Some(f) = parse_const_num(&n) {
            let unit = if !f.is_finite() || f == 0.0 {
                0u16
            } else {
                f.trunc().rem_euclid(65_536.0) as u16
            };
            SymVal::Str(smt_string_literal(&[unit]))
        } else {
            let ch = ctx.fresh_str("sfcc", false).0;
            if let SymVal::Str(ref cv) = ch {
                ctx.assert_global(&format!("(= (str.len {cv}) 1)"));
            }
            ch
        };
        st0.frames[f_idx].stack.push(out);
        q.worklist.push(st0);
    }
}
