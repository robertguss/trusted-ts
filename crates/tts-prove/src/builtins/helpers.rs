//! Shared leaf helpers for symbolic builtin execution (`contract.md` §10.2).

use std::collections::{BTreeMap, HashSet};

use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};
use tts_kernel::message::{Literal, MessageType, Type};
use tts_kernel::names::Names;

use crate::domain::SymCtx;
use crate::smt::{parse_const_finite, push_conds, smt_and_all, smt_or_all, smt_string_literal};
use crate::types::{ElemOrigin, IntConstraint, ProveEnv, SymArr, SymField, SymHeap, SymVal};
use crate::unwind_sym::{PathState, StepQueues, branch_choices, flatten_choices};

#[derive(Clone, Copy)]
pub(super) enum OriginCheck {
    CanBeComposite,
    CanHoldMap,
    IsValidEntry,
    IsStr,
}

pub(super) fn arg_or_undef(args: &[SymVal], idx: usize) -> SymVal {
    args.get(idx).cloned().unwrap_or(SymVal::Undefined)
}

pub(super) fn fresh_str(ctx: &mut SymCtx<'_>, prefix: &str) -> SymVal {
    SymVal::Str(ctx.fresh_decl(&format!("{prefix}_s"), "String"))
}

pub(super) fn fresh_int_eq(ctx: &mut SymCtx<'_>, prefix: &str, expr: &str) -> String {
    ctx.fresh_int(prefix, IntConstraint::Eq(expr, None))
}

pub(super) fn alloc_or_update_arr(
    heap: &mut SymHeap,
    aid: usize,
    in_place: bool,
    arr: SymArr,
) -> usize {
    if in_place {
        heap.arrays[aid] = arr;
        aid
    } else {
        heap.alloc_arr(arr)
    }
}

pub(super) fn fork_empty_sym_arr(
    mut st: PathState,
    len_var: &str,
    f_idx: usize,
    q: &mut StepQueues<'_, '_, '_>,
    make_empty: impl FnOnce(&mut SymHeap) -> SymVal,
    on_nonempty: impl FnOnce(PathState, &mut StepQueues<'_, '_, '_>),
) {
    if let Some(mut empty_st) = st.forked_with(format!("(= {len_var} 0)")) {
        let val = make_empty(&mut empty_st.heap);
        q.push_val(empty_st, f_idx, val);
    }
    if st.push_cond(format!("(> {len_var} 0)")) {
        on_nonempty(st, q);
    }
}

pub(super) fn is_all_str(v: &SymVal) -> bool {
    flatten_choices(v)
        .into_iter()
        .all(|(_, l)| matches!(l, SymVal::Str(_)))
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

fn schema_matches(sc: &ShapeSchema, id: u32, check: OriginCheck, seen: &mut HashSet<u32>) -> bool {
    if !seen.insert(id) {
        return !matches!(check, OriginCheck::CanBeComposite | OriginCheck::CanHoldMap);
    }
    let Some(node) = sc.nodes.get(id as usize) else {
        return matches!(check, OriginCheck::CanBeComposite);
    };
    match (check, &node.kind) {
        (
            OriginCheck::CanBeComposite,
            ShapeKind::Any
            | ShapeKind::Array(_)
            | ShapeKind::Tuple(_)
            | ShapeKind::Object(_)
            | ShapeKind::Map(_)
            | ShapeKind::Set(_),
        ) => true,
        (OriginCheck::CanHoldMap, ShapeKind::Map(_) | ShapeKind::Set(_)) => true,
        (OriginCheck::CanHoldMap, ShapeKind::Array(e)) => schema_matches(sc, *e, check, seen),
        (OriginCheck::CanHoldMap, ShapeKind::Tuple(xs) | ShapeKind::Union(xs)) => {
            xs.iter().any(|&m| schema_matches(sc, m, check, seen))
        }
        (OriginCheck::CanHoldMap, ShapeKind::Object(fs)) => {
            fs.iter().any(|f| schema_matches(sc, f.ty, check, seen))
        }
        (OriginCheck::CanBeComposite, ShapeKind::Union(ms)) => {
            ms.iter().any(|&m| schema_matches(sc, m, check, seen))
        }
        (OriginCheck::IsStr, ShapeKind::String | ShapeKind::Literal(Literal::Text(_))) => true,
        (OriginCheck::IsValidEntry, ShapeKind::Tuple(elems)) => elems
            .first()
            .is_some_and(|&kty| schema_matches(sc, kty, OriginCheck::IsStr, &mut HashSet::new())),
        (OriginCheck::IsStr | OriginCheck::IsValidEntry, ShapeKind::Union(ms)) => {
            ms.iter().all(|&m| schema_matches(sc, m, check, seen))
        }
        _ => false,
    }
}

fn msg_type_matches(
    mt: &MessageType,
    id: u32,
    check: OriginCheck,
    seen: &mut HashSet<u32>,
) -> bool {
    if !seen.insert(id) {
        return !matches!(check, OriginCheck::CanBeComposite);
    }
    match (check, &mt.types[id as usize]) {
        (OriginCheck::CanBeComposite, Type::Array(_) | Type::Tuple(_) | Type::Object(_)) => true,
        (OriginCheck::CanBeComposite, Type::Union(ms)) => {
            ms.iter().any(|m| msg_type_matches(mt, m.ty, check, seen))
        }
        (OriginCheck::IsStr, Type::String | Type::Literal(Literal::Text(_))) => true,
        (OriginCheck::IsValidEntry, Type::Tuple(elems)) => elems
            .first()
            .is_some_and(|&kty| msg_type_matches(mt, kty, OriginCheck::IsStr, &mut HashSet::new())),
        (OriginCheck::IsStr | OriginCheck::IsValidEntry, Type::Union(ms)) => {
            ms.iter().all(|m| msg_type_matches(mt, m.ty, check, seen))
        }
        _ => false,
    }
}

pub(super) fn origin_matches(
    env: ProveEnv<'_>,
    origin: &ElemOrigin,
    check: OriginCheck,
) -> Option<bool> {
    match origin {
        ElemOrigin::StateSchema(ty) => Some(schema_matches(
            &env.meta.state_schema,
            *ty,
            check,
            &mut HashSet::new(),
        )),
        ElemOrigin::MsgType(ty) => Some(msg_type_matches(
            &env.program.message,
            *ty,
            check,
            &mut HashSet::new(),
        )),
        ElemOrigin::FreshString => Some(matches!(check, OriginCheck::IsStr)),
        ElemOrigin::FreshNumber => Some(false),
        ElemOrigin::Filled(_) => None,
    }
}

pub(super) fn check_arr_no_composite(
    st: &PathState,
    aid: usize,
    q: &mut StepQueues<'_, '_, '_>,
) -> bool {
    let emit_bad = |it: &SymVal, q: &mut StepQueues<'_, '_, '_>| -> bool {
        let mut uncond = false;
        for (cs_i, leaf) in flatten_choices(it) {
            if matches!(
                leaf,
                SymVal::Obj(_) | SymVal::Arr(_) | SymVal::Map(_) | SymVal::Set(_)
            ) {
                let mut bst = st.clone();
                if push_conds(&mut bst.conds, &cs_i) {
                    q.unsupported(bst);
                }
                uncond |= cs_i.is_empty();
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
            let origin_bad = match (
                &origin,
                origin_matches(q.env, &origin, OriginCheck::CanBeComposite),
            ) {
                (_, Some(bad)) => bad,
                (ElemOrigin::Filled(v), None) => {
                    if emit_bad(v, q) {
                        return false;
                    }
                    false
                }
                _ => false,
            };
            if origin_bad && let Some(bst) = st.forked_with(format!("(> {len_var} 0)")) {
                q.unsupported(bst);
            }
            !pushed
                .iter()
                .chain(writes.iter().map(|(_, v)| v))
                .any(|it| emit_bad(it, q))
        }
    }
}

fn check_arg_pred(
    st: &PathState,
    arg_opt: Option<&SymVal>,
    allow_missing: bool,
    q: &mut StepQueues<'_, '_, '_>,
    pred: impl Fn(&SymVal) -> bool,
) -> Vec<PathState> {
    let Some(arg) = arg_opt else {
        return if allow_missing {
            vec![st.clone()]
        } else {
            Vec::new()
        };
    };
    let mut out = Vec::new();
    for (next, v) in branch_choices(st, arg) {
        if pred(&v) {
            out.push(next);
        } else {
            q.unsupported(next);
        }
    }
    out
}

pub(super) fn check_optional_num_arg(
    st: &PathState,
    arg_opt: Option<&SymVal>,
    q: &mut StepQueues<'_, '_, '_>,
) -> Vec<PathState> {
    check_arg_pred(st, arg_opt, true, q, |v| {
        matches!(v, SymVal::Undefined | SymVal::Num(_))
    })
}

pub(super) fn check_str_arg(
    st: &PathState,
    arg_opt: Option<&SymVal>,
    allow_undef: bool,
    q: &mut StepQueues<'_, '_, '_>,
) -> Vec<PathState> {
    check_arg_pred(st, arg_opt, allow_undef, q, |v| {
        matches!(v, SymVal::Str(_)) || (allow_undef && matches!(v, SymVal::Undefined))
    })
}

pub(super) fn combine_arrays(ctx: &mut SymCtx<'_>, left: &SymArr, right: &SymArr) -> SymArr {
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
            let lv = fresh_int_eq(
                ctx,
                "cat_len",
                &format!("(+ {} {})", left.sym_len_smt(), right.sym_len_smt()),
            );
            let origin = match (left, right) {
                (SymArr::Symbolic { origin, .. }, _) | (_, SymArr::Symbolic { origin, .. }) => {
                    origin.clone()
                }
                _ => ElemOrigin::FreshString,
            };
            SymArr::symbolic(lv, origin)
        }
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
    st: &PathState,
    start_raw: &SymVal,
    end_raw: &SymVal,
    q: &mut StepQueues<'_, '_, '_>,
    mut body: impl FnMut(PathState, Option<i64>, Option<Option<i64>>, &mut StepQueues<'_, '_, '_>),
) {
    for (st0, v0) in branch_choices(st, start_raw) {
        let start_i64 = match &v0 {
            SymVal::Undefined => Some(0),
            SymVal::Num(n) => parse_const_slice_bound(n),
            _ => {
                q.unsupported(st0);
                continue;
            }
        };
        for (st1, v1) in branch_choices(&st0, end_raw) {
            let end_opt = match &v1 {
                SymVal::Undefined => Some(None),
                SymVal::Num(n) => parse_const_slice_bound(n).map(Some),
                _ => {
                    q.unsupported(st1);
                    continue;
                }
            };
            body(st1, start_i64, end_opt, q);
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
            let hex: String = chars.by_ref().take_while(|&hc| hc != '}').collect();
            let cp = u32::from_str_radix(&hex, 16).ok()?;
            if cp <= 0xFFFF {
                units.push(cp as u16);
            } else {
                let mut buf = [0u16; 2];
                units.extend_from_slice(char::from_u32(cp)?.encode_utf16(&mut buf));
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
    let (lhs_pat, rhs_pat) = (format!("(= {s} "), format!(" {s})"));
    for c in conds {
        let rest = c
            .strip_prefix(&lhs_pat)
            .and_then(|r| r.strip_suffix(')'))
            .or_else(|| c.strip_prefix("(= ").and_then(|r| r.strip_suffix(&rhs_pat)));
        if let Some(u) = rest.and_then(decode_smt_str_lit) {
            return Some(u);
        }
    }
    None
}
