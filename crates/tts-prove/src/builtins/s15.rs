//! Symbolic execution models for Slice 15 & 16 builtins (`**`, bitwise/shift, `reverse`/`shift`/`unshift`, `toSorted`/`sort`, `ObjOmit`, `MapClear`, `ArrWith`, `MathSqrt`, `MathSign`).

use tts_engine::engine::number::{js_pow, units_of};
use tts_kernel::bytecode::{Builtin, Op};

use super::helpers::{
    alloc_or_update_arr, arg_or_undef, check_arr_no_composite, clamp_slice_bounds, exact_arg_arr,
    for_each_num_arg, for_each_slice_bounds, fork_err_cond, fresh_int_eq, int_num,
    resolve_concrete_smt_str,
};
use crate::domain::SymCtx;
use crate::smt::{const_f64, smt_not, smt_real_literal, smt_string_literal};
use crate::types::{ElemOrigin, IntConstraint, SymArr, SymMap, SymVal};
use crate::unwind_sym::{PathState, StepQueues, branch_choices, sym_equal};

fn to_u32(n: f64) -> u32 {
    if !n.is_finite() || n == 0.0 {
        0
    } else {
        n.trunc().rem_euclid(4_294_967_296.0) as u32
    }
}

fn to_i32(n: f64) -> i32 {
    to_u32(n) as i32
}

fn concrete_sort_key(val: &SymVal, conds: &[String]) -> Option<Option<Vec<u16>>> {
    match val {
        SymVal::Undefined => Some(None),
        SymVal::Null => Some(Some(b"null".map(u16::from).to_vec())),
        SymVal::Bool(b) if b == "true" => Some(Some(b"true".map(u16::from).to_vec())),
        SymVal::Bool(b) if b == "false" => Some(Some(b"false".map(u16::from).to_vec())),
        SymVal::Num(n) => {
            let mut digits = [0u16; 32];
            Some(Some(units_of(const_f64(n)?, &mut digits).to_vec()))
        }
        SymVal::Str(s) => resolve_concrete_smt_str(s, conds).map(Some),
        _ => None,
    }
}

pub(super) fn step_s15_builtin(
    ctx: &mut SymCtx<'_>,
    mut st: PathState,
    f_idx: usize,
    builtin: Builtin,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) -> Option<(PathState, SymVal)> {
    match builtin {
        Builtin::ObjOmit => match recv {
            SymVal::Null | SymVal::Undefined => q.catchable_error(st),
            SymVal::Obj(oid) => {
                let Some(kvals) = exact_arg_arr(&st, args, 0) else {
                    q.push_unwind(st.conds);
                    return None;
                };
                let mut obj = st.heap.object(oid).clone();
                for kv in kvals {
                    let SymVal::Str(s) = kv else {
                        q.push_unwind(st.conds);
                        return None;
                    };
                    let presence = |key: &str, field: &mut crate::types::SymField| {
                        field.present = crate::smt::smt_and_all(&[
                            field.present.clone(),
                            smt_not(&crate::obj_sym::matches_key(key, &s)),
                        ]);
                    };
                    for (&k, f) in &mut obj.fields {
                        presence(&smt_string_literal(q.env.names.units(k)), f);
                    }
                    for (k, f) in &mut obj.dyn_entries {
                        presence(k, f);
                    }
                    for (k, f) in &mut obj.open_reads {
                        presence(k, f);
                    }
                    if obj.open_kind.is_some() {
                        obj.omitted.push(s);
                    }
                }
                let out = st.heap.alloc_sym_obj(obj);
                q.push_val(st, f_idx, SymVal::Obj(out));
            }
            _ => q.unsupported(st),
        },
        Builtin::MapClear => {
            let (SymVal::Map(mid) | SymVal::Set(mid)) = recv else {
                q.catchable_error(st);
                return None;
            };
            *st.heap.map_mut(mid) = SymMap::empty(None);
            q.push_val(st, f_idx, SymVal::Undefined);
        }
        Builtin::ObjIs => {
            let arg0 = arg_or_undef(args, 0);
            for (st0, b) in branch_choices(&st, &arg0) {
                let eq = match (&recv, &b) {
                    (SymVal::Num(x), SymVal::Num(y)) => match (const_f64(x), const_f64(y)) {
                        (Some(af), Some(bf)) => ((af.is_nan() && bf.is_nan())
                            || af.to_bits() == bf.to_bits())
                        .to_string(),
                        _ if x == y => "true".to_string(),
                        _ => format!("(= {x} {y})"),
                    },
                    _ => sym_equal(&recv, &b),
                };
                q.push_val(st0, f_idx, SymVal::Bool(eq));
            }
        }
        Builtin::StrCodePointAt => step_str_code_point_at(ctx, st, f_idx, recv, args, q),
        Builtin::BitNot
        | Builtin::Pow
        | Builtin::MathImul
        | Builtin::BitAnd
        | Builtin::BitOr
        | Builtin::BitXor
        | Builtin::Shl
        | Builtin::Shr
        | Builtin::Ushr
        | Builtin::MathSqrt
        | Builtin::MathSign
        | Builtin::MathClz32
        | Builtin::StrFromCodePoint => {
            let SymVal::Num(n) = recv else {
                q.unsupported(st);
                return None;
            };
            match builtin {
                Builtin::BitNot => {
                    let out = if let Some(f) = const_f64(&n) {
                        SymVal::Num(smt_real_literal(f64::from(!to_i32(f))))
                    } else {
                        let iv = ctx.fresh_decl("bnot_i", "Int");
                        ctx.assert_global(&format!(
                            "(and (>= {iv} (- 2147483648)) (<= {iv} 2147483647) \
                             (=> (not (= (nkind {n}) 0)) (= {iv} (- 1))) \
                             (=> (and (num-is-int {n}) (>= (nval {n}) (- 2147483648.0)) (<= (nval {n}) 2147483647.0)) \
                                 (= (to_real {iv}) (- (- 1.0) (nval {n})))))"
                        ));
                        int_num(iv)
                    };
                    q.push_val(st, f_idx, out);
                }
                Builtin::MathSqrt | Builtin::MathSign => {
                    let out = if let Some(f) = const_f64(&n) {
                        let v = if builtin == Builtin::MathSqrt {
                            if f == 0.0 { f } else { f.sqrt() }
                        } else if f.is_nan() || f == 0.0 {
                            f
                        } else {
                            f.signum()
                        };
                        SymVal::Num(smt_real_literal(v))
                    } else if builtin == Builtin::MathSign {
                        SymVal::Num(format!(
                            "(ite (= (nkind {n}) 2) num-nan \
                             (ite (or (= (nkind {n}) 1) (and (= (nkind {n}) 0) (> (nval {n}) 0.0))) (num-finite 1.0) \
                             (ite (or (= (nkind {n}) (- 1)) (and (= (nkind {n}) 0) (< (nval {n}) 0.0))) (num-finite (- 1.0)) \
                             {n})))"
                        ))
                    } else {
                        let rv = ctx.fresh_decl("sqrt_v", "Real");
                        ctx.assert_global(&format!(
                            "(and (>= {rv} 0.0) \
                             (=> (and (= (nkind {n}) 0) (> (nval {n}) 0.0)) \
                                 (and (> {rv} 0.0) (<= {rv} (+ (* 0.5 (nval {n})) 0.5)) \
                                      (=> (= (nval {n}) 1.0) (= {rv} 1.0)) \
                                      (=> (< (nval {n}) 1.0) (and (>= {rv} (nval {n})) (<= {rv} 1.0))) \
                                      (=> (> (nval {n}) 1.0) (and (>= {rv} 1.0) (<= {rv} (nval {n})))))))"
                        ));
                        SymVal::Num(format!(
                            "(ite (or (= (nkind {n}) 2) (= (nkind {n}) (- 1)) (and (= (nkind {n}) 0) (< (nval {n}) 0.0))) num-nan \
                             (ite (= (nkind {n}) 1) num-pinf \
                             (ite (= (nval {n}) 0.0) {n} (num-finite {rv}))))"
                        ))
                    };
                    q.push_val(st, f_idx, out);
                }
                Builtin::MathClz32 => {
                    let out = if let Some(f) = const_f64(&n) {
                        SymVal::Num(smt_real_literal(f64::from(to_u32(f).leading_zeros())))
                    } else {
                        let iv = ctx.fresh_int("clz_i", IntConstraint::Range(0, Some(32), true));
                        ctx.assert_global(&format!(
                            "(=> (or (not (= (nkind {n}) 0)) (and (> (nval {n}) (- 1.0)) (< (nval {n}) 1.0))) (= {iv} 32))"
                        ));
                        int_num(iv)
                    };
                    q.push_val(st, f_idx, out);
                }
                Builtin::StrFromCodePoint => {
                    if let Some(f) = const_f64(&n) {
                        if !f.is_finite()
                            || f.trunc() != f
                            || f < 0.0
                            || f > f64::from(0x10_FFFFu32)
                        {
                            q.catchable_error(st);
                        } else {
                            let u = f as u32;
                            let mut buf = [0u16; 2];
                            let units = if u <= 0xFFFF {
                                buf[0] = u as u16;
                                &buf[..1]
                            } else {
                                char::from_u32(u).unwrap().encode_utf16(&mut buf)
                            };
                            q.push_val(st, f_idx, SymVal::Str(smt_string_literal(units)));
                        }
                        return None;
                    }
                    let valid = format!(
                        "(and {} (>= (nval {n}) 0.0) (<= (nval {n}) 1114111.0))",
                        ctx.is_int_smt(&n, false)
                    );
                    if let Some(ok_st) = fork_err_cond(st, smt_not(&valid), true, q) {
                        let cv = ctx.fresh_decl("sfcp_s", "String");
                        let len = ctx.utf16_len_smt(&cv, &[]);
                        let scalar_max = crate::smt::Z3_MAX_CODE_POINT;
                        ctx.assert_global(&format!(
                            "(and (= (str.len {cv}) (ite (> (nval {n}) {scalar_max}.0) 2 1))
                                (= {len} (ite (> (nval {n}) 65535.0) 2 1)))"
                        ));
                        q.push_val(ok_st, f_idx, SymVal::Str(cv));
                    }
                }
                _ => for_each_num_arg(&st, args, 0, q, |st0, b, q| {
                    let out = if let (Some(af), Some(bf)) = (const_f64(&n), const_f64(&b)) {
                        let v = match builtin {
                            Builtin::Pow => js_pow(af, bf),
                            Builtin::MathImul => f64::from(to_i32(af).wrapping_mul(to_i32(bf))),
                            Builtin::BitAnd => f64::from(to_i32(af) & to_i32(bf)),
                            Builtin::BitOr => f64::from(to_i32(af) | to_i32(bf)),
                            Builtin::BitXor => f64::from(to_i32(af) ^ to_i32(bf)),
                            Builtin::Shl => f64::from(to_i32(af).wrapping_shl(to_u32(bf) & 0x1F)),
                            Builtin::Shr => f64::from(to_i32(af).wrapping_shr(to_u32(bf) & 0x1F)),
                            Builtin::Ushr => f64::from(to_u32(af).wrapping_shr(to_u32(bf) & 0x1F)),
                            _ => unreachable!(),
                        };
                        SymVal::Num(smt_real_literal(v))
                    } else if builtin == Builtin::Pow {
                        match b.as_str() {
                            "(num-finite 0.0)" | "(num-finite (- 0.0))" => {
                                SymVal::Num("(num-finite 1.0)".to_string())
                            }
                            "(num-finite 1.0)" => SymVal::Num(n.clone()),
                            "(num-finite 2.0)" => SymVal::Num(ctx.sym_arith(Op::Mul, &n, &n)),
                            "(num-finite 3.0)" => {
                                let sq = ctx.sym_arith(Op::Mul, &n, &n);
                                SymVal::Num(ctx.sym_arith(Op::Mul, &sq, &n))
                            }
                            _ => ctx.fresh_num("pow", true),
                        }
                    } else if builtin == Builtin::MathImul
                        && (const_f64(&n).is_some_and(|c| to_i32(c) == 0)
                            || const_f64(&b).is_some_and(|c| to_i32(c) == 0))
                    {
                        SymVal::Num("(num-finite 0.0)".to_string())
                    } else {
                        let iv = if builtin == Builtin::Ushr {
                            let max_u = const_f64(&b)
                                .map_or(u32::MAX, |bf| u32::MAX >> (to_u32(bf) & 0x1F));
                            ctx.fresh_int(
                                "bit_i",
                                IntConstraint::Range(0, Some(i64::from(max_u)), true),
                            )
                        } else if builtin == Builtin::BitAnd
                            && let Some((mask, input)) = const_f64(&n)
                                .map(to_i32)
                                .filter(|&m| m >= 0)
                                .map(|m| (m, &b))
                                .or_else(|| {
                                    const_f64(&b)
                                        .map(to_i32)
                                        .filter(|&m| m >= 0)
                                        .map(|m| (m, &n))
                                })
                        {
                            let iv = ctx.fresh_int(
                                "bit_i",
                                IntConstraint::Range(0, Some(i64::from(mask)), true),
                            );
                            let modulus = mask as u32 + 1;
                            if modulus.is_power_of_two() {
                                ctx.assert_global(&format!("(=> (num-is-int {input}) (= {iv} (mod (to_int (nval {input})) {modulus})))"));
                            }
                            iv
                        } else {
                            let iv = ctx.fresh_int(
                                "bit_i",
                                IntConstraint::Range(
                                    i64::from(i32::MIN),
                                    Some(i64::from(i32::MAX)),
                                    false,
                                ),
                            );
                            if builtin == Builtin::MathImul {
                                ctx.assert_global(&format!(
                                    "(=> (or (not (= (nkind {n}) 0)) (= (nval {n}) 0.0) (not (= (nkind {b}) 0)) (= (nval {b}) 0.0)) (= {iv} 0))"
                                ));
                            }
                            iv
                        };
                        int_num(iv)
                    };
                    q.push_val(st0, f_idx, out);
                }),
            }
        }
        Builtin::ArrReverse
        | Builtin::ArrToReversed
        | Builtin::ArrShift
        | Builtin::ArrUnshift
        | Builtin::ArrToSorted
        | Builtin::ArrSort
        | Builtin::ArrWith
        | Builtin::ArrFill => {
            let SymVal::Arr(aid) = recv else {
                q.catchable_error(st);
                return None;
            };
            match builtin {
                Builtin::ArrReverse | Builtin::ArrToReversed => {
                    let next = match st.heap.array(aid).clone() {
                        SymArr::Exact(mut items) => {
                            items.reverse();
                            SymArr::Exact(items)
                        }
                        ref sym @ SymArr::Symbolic { .. } => SymArr::symbolic(
                            fresh_int_eq(ctx, "rev_len", &sym.sym_len_smt()),
                            sym.inferred_origin(),
                        ),
                    };
                    let out = alloc_or_update_arr(
                        &mut st.heap,
                        aid,
                        builtin == Builtin::ArrReverse,
                        next,
                    );
                    q.push_val(st, f_idx, SymVal::Arr(out));
                }
                Builtin::ArrShift => match st.heap.array(aid).clone() {
                    SymArr::Exact(mut items) => {
                        let out = if items.is_empty() {
                            SymVal::Undefined
                        } else {
                            items.remove(0)
                        };
                        *st.heap.array_mut(aid) = SymArr::Exact(items);
                        q.push_val(st, f_idx, out);
                    }
                    mut sym @ SymArr::Symbolic { .. } => {
                        ctx.consolidate_pushed(&mut sym);
                        let sl = sym.sym_len_smt();
                        if let Some(mut empty) = st.forked_with(format!("(= {sl} 0)")) {
                            *empty.heap.array_mut(aid) = SymArr::Exact(Vec::new());
                            q.push_val(empty, f_idx, SymVal::Undefined);
                        }
                        if st.push_cond(format!("(> {sl} 0)")) {
                            let first =
                                ctx.read_symbolic_elem(aid, &sym, "0", &mut st.heap, &st.conds);
                            if let SymArr::Symbolic {
                                len_var,
                                writes,
                                epoch,
                                ..
                            } = &mut sym
                            {
                                *len_var = fresh_int_eq(ctx, "shf_len", &format!("(- {sl} 1)"));
                                for (key, _) in writes {
                                    *key = format!("(- {key} 1)");
                                }
                                *epoch = epoch.wrapping_add(1);
                            }
                            *st.heap.array_mut(aid) = sym;
                            q.push_val(st, f_idx, first);
                        }
                    }
                },
                Builtin::ArrUnshift => {
                    let val = arg_or_undef(args, 0);
                    let new_len = match st.heap.array(aid).clone() {
                        SymArr::Exact(mut items) => {
                            items.insert(0, val);
                            let n = smt_real_literal(items.len() as f64);
                            *st.heap.array_mut(aid) = SymArr::Exact(items);
                            n
                        }
                        mut sym @ SymArr::Symbolic { .. } => {
                            ctx.consolidate_pushed(&mut sym);
                            if let SymArr::Symbolic {
                                len_var,
                                writes,
                                epoch,
                                ..
                            } = &mut sym
                            {
                                *len_var =
                                    fresh_int_eq(ctx, "ush_len", &format!("(+ {len_var} 1)"));
                                for (key, _) in &mut *writes {
                                    *key = format!("(+ {key} 1)");
                                }
                                writes.push(("0".to_string(), val));
                                *epoch = epoch.wrapping_add(1);
                            }
                            let length = sym.sym_len_num_smt();
                            *st.heap.array_mut(aid) = sym;
                            length
                        }
                    };
                    q.push_val(st, f_idx, SymVal::Num(new_len));
                }
                Builtin::ArrToSorted | Builtin::ArrSort => {
                    if !check_arr_no_composite(&st, aid, q) {
                        return None;
                    }
                    let sorted = match st.heap.array(aid).clone() {
                        SymArr::Exact(items) if items.len() <= 1 => SymArr::Exact(items),
                        ref arr @ SymArr::Exact(ref items) => {
                            let keyed: Option<Vec<_>> = items
                                .iter()
                                .map(|it| concrete_sort_key(it, &st.conds).map(|k| (k, it.clone())))
                                .collect();
                            if let Some(mut ks) = keyed {
                                ks.sort_by(|(ka, _), (kb, _)| {
                                    (ka.is_none(), ka).cmp(&(kb.is_none(), kb))
                                });
                                SymArr::Exact(ks.into_iter().map(|(_, v)| v).collect())
                            } else {
                                let lv = fresh_int_eq(ctx, "srt_len", &items.len().to_string());
                                SymArr::symbolic(lv, arr.inferred_origin())
                            }
                        }
                        ref sym @ SymArr::Symbolic { .. } => SymArr::symbolic(
                            fresh_int_eq(ctx, "srt_len", &sym.sym_len_smt()),
                            sym.inferred_origin(),
                        ),
                    };
                    let out =
                        alloc_or_update_arr(&mut st.heap, aid, builtin == Builtin::ArrSort, sorted);
                    q.push_val(st, f_idx, SymVal::Arr(out));
                }
                Builtin::ArrWith => step_arr_with(ctx, st, f_idx, aid, args, q),
                Builtin::ArrFill => step_arr_fill(ctx, st, f_idx, aid, args, q),
                _ => unreachable!(),
            }
        }
        _ => return Some((st, recv)),
    }
    None
}

fn step_str_code_point_at(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let SymVal::Str(s) = recv else {
        return q.catchable_error(st);
    };
    let arg0 = arg_or_undef(args, 0);
    for (st0, idx_v) in branch_choices(&st, &arg0) {
        let idx_f = match &idx_v {
            SymVal::Undefined => Some(0.0),
            SymVal::Num(n) => const_f64(n),
            _ => {
                q.unsupported(st0);
                continue;
            }
        };
        if let Some(f) = idx_f
            && ((!f.is_finite() && !f.is_nan()) || (!f.is_nan() && f.trunc() < 0.0))
        {
            q.push_val(st0, f_idx, SymVal::Undefined);
            continue;
        }
        if let (Some(units), Some(f)) = (resolve_concrete_smt_str(&s, &st0.conds), idx_f) {
            let i = if f.is_nan() { 0 } else { f.trunc() as usize };
            let out = if i >= units.len() {
                SymVal::Undefined
            } else {
                let first = u32::from(units[i]);
                let cp = if (0xD800..=0xDBFF).contains(&first)
                    && let Some(&second) = units.get(i + 1)
                    && (0xDC00..=0xDFFF).contains(&second)
                {
                    ((first - 0xD800) << 10) + (u32::from(second) - 0xDC00) + 0x10_000
                } else {
                    first
                };
                SymVal::Num(smt_real_literal(f64::from(cp)))
            };
            q.push_val(st0, f_idx, out);
            continue;
        }
        let cp_i = ctx.fresh_int("cp_i", IntConstraint::Range(0, Some(0x10_FFFF), true));
        let cond = if let Some(f) = idx_f {
            let k = if f.is_nan() { 0 } else { f.trunc() as i64 };
            if k == 0 {
                format!("(> (str.len {s}) 0)")
            } else {
                let ib = ctx.fresh_decl("cp_ib", "Bool");
                ctx.assert_global(&format!(
                    "(and (=> (> (str.len {s}) {k}) {ib}) (=> {ib} (> (* 2 (str.len {s})) {k})))"
                ));
                ib
            }
        } else if let SymVal::Num(n) = &idx_v {
            let ib = ctx.fresh_decl("cp_ib", "Bool");
            ctx.assert_global(&format!(
                "(and (=> {ib} (and (> (str.len {s}) 0) (not (= (nkind {n}) 1)) (not (= (nkind {n}) (- 1))) \
                                    (or (= (nkind {n}) 2) (> (nval {n}) (- 1.0))))) \
                      (=> (and (> (str.len {s}) 0) (or (= (nkind {n}) 2) (and (= (nkind {n}) 0) (> (nval {n}) (- 1.0)) (< (nval {n}) 1.0)))) {ib}))"
            ));
            ib
        } else {
            unreachable!()
        };
        q.push_val(
            st0,
            f_idx,
            SymVal::choice(cond, int_num(cp_i), SymVal::Undefined),
        );
    }
}

fn step_arr_fill(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    aid: usize,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let val = arg_or_undef(args, 0);
    let Some(b_items) = exact_arg_arr(&st, args, 1) else {
        return q.unsupported(st);
    };
    let (s_raw, e_raw) = (arg_or_undef(&b_items, 0), arg_or_undef(&b_items, 1));
    for_each_slice_bounds(&st, &s_raw, &e_raw, q, |mut st1, start_i64, end_opt, q| {
        let src_arr = st1.heap.array(aid).clone();
        let next_arr = match src_arr {
            SymArr::Exact(mut items) => {
                if let (Some(sr), Some(eo)) = (start_i64, end_opt) {
                    let (s, e) = clamp_slice_bounds(items.len(), sr, eo);
                    for it in items.iter_mut().take(e).skip(s) {
                        *it = val.clone();
                    }
                    SymArr::Exact(items)
                } else {
                    SymArr::Exact(
                        items
                            .into_iter()
                            .map(|old_v| {
                                SymVal::choice(ctx.fresh_decl("fill_c", "Bool"), val.clone(), old_v)
                            })
                            .collect(),
                    )
                }
            }
            mut sym @ SymArr::Symbolic { .. } => {
                if start_i64 == Some(0) && end_opt == Some(None) {
                    let lv = fresh_int_eq(ctx, "fill_len", &sym.sym_len_smt());
                    SymArr::symbolic(lv, ElemOrigin::Filled(Box::new(val.clone())))
                } else if let (Some(s), Some(Some(e))) = (start_i64, end_opt)
                    && s >= 0
                    && e >= 0
                    && e - s <= 16
                {
                    ctx.consolidate_pushed(&mut sym);
                    if let SymArr::Symbolic { writes, epoch, .. } = &mut sym {
                        writes.extend((s..e).map(|k| (k.to_string(), val.clone())));
                        *epoch = epoch.wrapping_add(1);
                    }
                    sym
                } else {
                    let lv = fresh_int_eq(ctx, "fill_len", &sym.sym_len_smt());
                    let origin = ElemOrigin::Union(vec![
                        sym.inferred_origin(),
                        ElemOrigin::Filled(Box::new(val.clone())),
                    ]);
                    SymArr::symbolic(lv, origin)
                }
            }
        };
        *st1.heap.array_mut(aid) = next_arr;
        q.push_val(st1, f_idx, SymVal::Arr(aid));
    });
}

fn step_arr_with(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    aid: usize,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_, '_>,
) {
    let (arg0, val) = (arg_or_undef(args, 0), arg_or_undef(args, 1));
    for (mut st0, idx_v) in branch_choices(&st, &arg0) {
        let n = match idx_v {
            SymVal::Undefined => "(num-finite 0.0)".to_string(),
            SymVal::Num(n) => n,
            _ => {
                q.unsupported(st0);
                continue;
            }
        };
        let src_arr = st0.heap.array(aid).clone();
        if let (Some(f), SymArr::Exact(mut items)) = (const_f64(&n), src_arr.clone()) {
            let t = if f.is_nan() { 0.0 } else { f.trunc() };
            let k_opt = (!f.is_infinite())
                .then(|| {
                    if t >= 0.0 {
                        (t < items.len() as f64).then_some(t as usize)
                    } else {
                        (-t <= items.len() as f64).then(|| items.len() - (-t as usize))
                    }
                })
                .flatten();
            if let Some(k) = k_opt {
                items[k] = val.clone();
                let out = st0.heap.alloc_arr(SymArr::Exact(items));
                q.push_val(st0, f_idx, SymVal::Arr(out));
            } else {
                q.catchable_error(st0);
            }
            continue;
        }
        let len_smt = src_arr.sym_len_smt();
        let k_iv = ctx.fresh_decl("with_k", "Int");
        let oob = ctx.fresh_decl("with_oob", "Bool");
        let oob_cond = format!(
            "(or (= {len_smt} 0) (= (nkind {n}) 1) (= (nkind {n}) (- 1)) \
             (and (= (nkind {n}) 0) (or (>= (nval {n}) (to_real {len_smt})) (<= (nval {n}) (- (+ (to_real {len_smt}) 1.0))))))"
        );
        let neg_shift = format!("(to_real (- {k_iv} {len_smt}))");
        let k_rel = format!(
            "(and (>= {k_iv} 0) (< {k_iv} {len_smt}) \
             (=> (or (= (nkind {n}) 2) (and (> (nval {n}) (- 1.0)) (< (nval {n}) 0.0))) (= {k_iv} 0)) \
             (=> (and (= (nkind {n}) 0) (>= (nval {n}) 0.0)) (and (<= (to_real {k_iv}) (nval {n})) (< (nval {n}) (+ (to_real {k_iv}) 1.0)))) \
             (=> (and (= (nkind {n}) 0) (<= (nval {n}) (- 1.0))) (and (< (- {neg_shift} 1.0) (nval {n})) (<= (nval {n}) {neg_shift}))))"
        );
        ctx.assert_global(&format!(
            "(and (= {oob} {oob_cond}) (=> (not {oob}) {k_rel}))"
        ));
        if let Some(mut ok_st) = fork_err_cond(st0, oob, true, q) {
            let next_arr = match src_arr {
                SymArr::Exact(items) => SymArr::Exact(
                    items
                        .into_iter()
                        .enumerate()
                        .map(|(i, old_v)| {
                            SymVal::choice(format!("(= {k_iv} {i})"), val.clone(), old_v)
                        })
                        .collect(),
                ),
                mut sym @ SymArr::Symbolic { .. } => {
                    ctx.consolidate_pushed(&mut sym);
                    if let SymArr::Symbolic { writes, epoch, .. } = &mut sym {
                        writes.push((k_iv, val.clone()));
                        *epoch = epoch.wrapping_add(1);
                    }
                    sym
                }
            };
            let out = ok_st.heap.alloc_arr(next_arr);
            q.push_val(ok_st, f_idx, SymVal::Arr(out));
        }
    }
}
