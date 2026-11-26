//! Symbolic execution models for Slice 15 & 16 builtins (`**`, bitwise/shift, `reverse`/`shift`/`unshift`, `toSorted`/`sort`, `ObjOmit`, `MapClear`, `ArrWith`, `MathSqrt`, `MathSign`).

use std::collections::HashSet;

use tts_engine::engine::number::{js_pow, units_of};
use tts_kernel::bytecode::Builtin;

use super::builtins_sym::check_arr_no_composite;
use super::builtins_sym_ext::{parse_const_slice_bound, resolve_concrete_smt_str};
use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymMap, SymVal, branch_choices, push_conds, smt_not, sym_equal,
    sym_mul,
};
use super::interp_sym::{PathState, parse_const_finite};
use super::smt::{smt_real_literal, smt_string_literal};
use super::unwind_sym::StepQueues;

fn const_f64(s: &str) -> Option<f64> {
    match s {
        "num-nan" => Some(f64::NAN),
        "num-pinf" => Some(f64::INFINITY),
        "num-ninf" => Some(f64::NEG_INFINITY),
        _ => parse_const_finite(s),
    }
}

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
    q: &mut StepQueues<'_, '_>,
) {
    match builtin {
        Builtin::BitNot => {
            let SymVal::Num(n) = recv else {
                q.unsupported(ctx.program, st);
                return;
            };
            let out = if let Some(f) = const_f64(&n) {
                SymVal::Num(smt_real_literal(f64::from(!to_i32(f))))
            } else {
                let iv = ctx.fresh("bnot_i");
                ctx.decl_const(&iv, "Int", false);
                ctx.assert_global(&format!(
                    "(and (>= {iv} (- 2147483648)) (<= {iv} 2147483647) \
                     (=> (not (= (nkind {n}) 0)) (= {iv} (- 1))) \
                     (=> (and (num-is-int {n}) (>= (nval {n}) (- 2147483648.0)) (<= (nval {n}) 2147483647.0)) \
                         (= (to_real {iv}) (- (- 1.0) (nval {n})))))"
                ));
                SymVal::Num(format!("(num-finite (to_real {iv}))"))
            };
            st.frames[f_idx].stack.push(out);
            q.worklist.push(st);
        }
        Builtin::Pow
        | Builtin::MathImul
        | Builtin::BitAnd
        | Builtin::BitOr
        | Builtin::BitXor
        | Builtin::Shl
        | Builtin::Shr
        | Builtin::Ushr => {
            let SymVal::Num(a) = recv else {
                q.unsupported(ctx.program, st);
                return;
            };
            let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
            for (mut st0, b_v) in branch_choices(&st, &arg0) {
                let SymVal::Num(b) = b_v else {
                    q.unsupported(ctx.program, st0);
                    continue;
                };
                let out = if let (Some(af), Some(bf)) = (const_f64(&a), const_f64(&b)) {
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
                    if b == "(num-finite 0.0)" || b == "(num-finite (- 0.0))" {
                        SymVal::Num("(num-finite 1.0)".to_string())
                    } else if b == "(num-finite 1.0)" {
                        SymVal::Num(a.clone())
                    } else if b == "(num-finite 2.0)" {
                        SymVal::Num(sym_mul(ctx, &a, &a))
                    } else if b == "(num-finite 3.0)" {
                        let sq = sym_mul(ctx, &a, &a);
                        SymVal::Num(sym_mul(ctx, &sq, &a))
                    } else {
                        ctx.fresh_num("pow", true, false).0
                    }
                } else if builtin == Builtin::MathImul
                    && (const_f64(&a).is_some_and(|c| to_i32(c) == 0)
                        || const_f64(&b).is_some_and(|c| to_i32(c) == 0))
                {
                    SymVal::Num("(num-finite 0.0)".to_string())
                } else {
                    let iv = ctx.fresh("bit_i");
                    ctx.decl_const(&iv, "Int", false);
                    if builtin == Builtin::Ushr {
                        let max_u =
                            const_f64(&b).map_or(u32::MAX, |bf| u32::MAX >> (to_u32(bf) & 0x1F));
                        ctx.assert_global(&format!("(and (>= {iv} 0) (<= {iv} {max_u}))"));
                        ctx.max_int_bounds.insert(iv.clone(), i64::from(max_u));
                    } else if builtin == Builtin::BitAnd
                        && let Some(mask) = const_f64(&a)
                            .map(to_i32)
                            .filter(|&m| m >= 0)
                            .or_else(|| const_f64(&b).map(to_i32).filter(|&m| m >= 0))
                    {
                        ctx.assert_global(&format!("(and (>= {iv} 0) (<= {iv} {mask}))"));
                        ctx.max_int_bounds.insert(iv.clone(), i64::from(mask));
                    } else {
                        ctx.assert_global(&format!(
                            "(and (>= {iv} (- 2147483648)) (<= {iv} 2147483647))"
                        ));
                        if builtin == Builtin::MathImul {
                            ctx.assert_global(&format!(
                                "(=> (or (not (= (nkind {a}) 0)) (= (nval {a}) 0.0) (not (= (nkind {b}) 0)) (= (nval {b}) 0.0)) (= {iv} 0))"
                            ));
                        }
                    }
                    SymVal::Num(format!("(num-finite (to_real {iv}))"))
                };
                st0.frames[f_idx].stack.push(out);
                q.worklist.push(st0);
            }
        }
        Builtin::ArrReverse => {
            let SymVal::Arr(aid) = recv else {
                q.catchable_error(ctx, st);
                return;
            };
            let src_arr = st.heap.arrays[aid].clone();
            let next = match src_arr {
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
            st.heap.arrays[aid] = next;
            st.frames[f_idx].stack.push(SymVal::Arr(aid));
            q.worklist.push(st);
        }
        Builtin::ArrShift => {
            let SymVal::Arr(aid) = recv else {
                q.catchable_error(ctx, st);
                return;
            };
            let src_arr = st.heap.arrays[aid].clone();
            match src_arr {
                SymArr::Exact(mut items) => {
                    let out = if items.is_empty() {
                        SymVal::Undefined
                    } else {
                        items.remove(0)
                    };
                    st.heap.arrays[aid] = SymArr::Exact(items);
                    st.frames[f_idx].stack.push(out);
                    q.worklist.push(st);
                }
                ref sym @ SymArr::Symbolic {
                    ref origin,
                    ref writes,
                    ref pushed,
                    ..
                } => {
                    let sl = sym.sym_len_smt();
                    let mut st_empty = st.clone();
                    if push_conds(&mut st_empty.conds, &[format!("(= {sl} 0)")]) {
                        st_empty.heap.arrays[aid] = SymArr::Exact(Vec::new());
                        st_empty.frames[f_idx].stack.push(SymVal::Undefined);
                        q.worklist.push(st_empty);
                    }
                    if push_conds(&mut st.conds, &[format!("(> {sl} 0)")]) {
                        let idx_k = if writes.is_empty() && pushed.is_empty() {
                            "0".to_string()
                        } else {
                            ctx.fresh("shf_i")
                        };
                        let first = ctx.symbolic_array_elem(aid, origin, &idx_k, &mut st.heap);
                        let lv = ctx.fresh_int_eq("shf_len", &format!("(- {sl} 1)"));
                        st.heap.arrays[aid] = SymArr::Symbolic {
                            len_var: lv,
                            origin: origin.clone(),
                            writes: Vec::new(),
                            pushed: Vec::new(),
                        };
                        st.frames[f_idx].stack.push(first);
                        q.worklist.push(st);
                    }
                }
            }
        }
        Builtin::ArrUnshift => {
            let SymVal::Arr(aid) = recv else {
                q.catchable_error(ctx, st);
                return;
            };
            let val = args.first().cloned().unwrap_or(SymVal::Undefined);
            let src_arr = st.heap.arrays[aid].clone();
            let new_len = match src_arr {
                SymArr::Exact(mut items) => {
                    items.insert(0, val);
                    let n = smt_real_literal(items.len() as f64);
                    st.heap.arrays[aid] = SymArr::Exact(items);
                    n
                }
                ref sym @ SymArr::Symbolic { ref origin, .. } => {
                    let sl = sym.sym_len_smt();
                    let lv = ctx.fresh_int_eq("ush_len", &format!("(+ {sl} 1)"));
                    st.heap.arrays[aid] = SymArr::Symbolic {
                        len_var: lv.clone(),
                        origin: origin.clone(),
                        writes: vec![("0".to_string(), val)],
                        pushed: Vec::new(),
                    };
                    format!("(num-finite (to_real {lv}))")
                }
            };
            st.frames[f_idx].stack.push(SymVal::Num(new_len));
            q.worklist.push(st);
        }
        Builtin::ArrToSorted | Builtin::ArrSort => {
            let SymVal::Arr(aid) = recv else {
                q.catchable_error(ctx, st);
                return;
            };
            if !check_arr_no_composite(ctx, &st, aid, q) {
                return;
            }
            let src_arr = st.heap.arrays[aid].clone();
            let sorted = match src_arr {
                SymArr::Exact(items) if items.len() <= 1 => SymArr::Exact(items),
                SymArr::Exact(items) => {
                    let keyed: Option<Vec<(Option<Vec<u16>>, SymVal)>> = items
                        .iter()
                        .map(|it| concrete_sort_key(it, &st.conds).map(|k| (k, it.clone())))
                        .collect();
                    if let Some(mut ks) = keyed {
                        ks.sort_by(|(ka, _), (kb, _)| (ka.is_none(), ka).cmp(&(kb.is_none(), kb)));
                        SymArr::Exact(ks.into_iter().map(|(_, v)| v).collect())
                    } else {
                        let lv = ctx.fresh_int_eq("srt_len", &items.len().to_string());
                        let orig = if matches!(items[0], SymVal::Str(_)) {
                            ElemOrigin::FreshString
                        } else {
                            ElemOrigin::FreshNumber
                        };
                        SymArr::Symbolic {
                            len_var: lv,
                            origin: orig,
                            writes: Vec::new(),
                            pushed: Vec::new(),
                        }
                    }
                }
                ref sym @ SymArr::Symbolic { ref origin, .. } => SymArr::Symbolic {
                    len_var: ctx.fresh_int_eq("srt_len", &sym.sym_len_smt()),
                    origin: origin.clone(),
                    writes: Vec::new(),
                    pushed: Vec::new(),
                },
            };
            if builtin == Builtin::ArrSort {
                st.heap.arrays[aid] = sorted;
                st.frames[f_idx].stack.push(SymVal::Arr(aid));
            } else {
                let out_id = st.heap.alloc_arr(sorted);
                st.frames[f_idx].stack.push(SymVal::Arr(out_id));
            }
            q.worklist.push(st);
        }
        Builtin::ObjOmit => match recv {
            SymVal::Null | SymVal::Undefined => q.catchable_error(ctx, st),
            SymVal::Obj(oid) => {
                let Some(SymVal::Arr(aid)) = args.first().cloned() else {
                    q.unsupported(ctx.program, st);
                    return;
                };
                let SymArr::Exact(ref kvals) = st.heap.arrays[aid] else {
                    q.unsupported(ctx.program, st);
                    return;
                };
                let mut omitted = HashSet::new();
                for kv in kvals {
                    if let SymVal::Str(s) = kv
                        && let Some(u) = resolve_concrete_smt_str(s, &st.conds)
                        && let Some(id) = ctx.names.find(&u)
                    {
                        omitted.insert(id);
                    }
                }
                let fields = st.heap.objs[oid]
                    .iter()
                    .filter(|(k, _)| !omitted.contains(k))
                    .map(|(&k, v)| (k, v.clone()))
                    .collect();
                let out = st.heap.alloc_obj(fields);
                st.frames[f_idx].stack.push(SymVal::Obj(out));
                q.worklist.push(st);
            }
            _ => q.unsupported(ctx.program, st),
        },
        Builtin::MapClear => {
            let SymVal::Map(mid) = recv else {
                q.catchable_error(ctx, st);
                return;
            };
            st.heap.maps[mid] = SymMap {
                entries: Vec::new(),
                deleted: Vec::new(),
                val_schema: None,
            };
            st.frames[f_idx].stack.push(SymVal::Undefined);
            q.worklist.push(st);
        }
        Builtin::ArrWith => step_arr_with(ctx, st, f_idx, recv, args, q),
        Builtin::ArrFill => step_arr_fill(ctx, st, f_idx, recv, args, q),
        Builtin::MathSqrt | Builtin::MathSign => {
            let SymVal::Num(n) = recv else {
                q.unsupported(ctx.program, st);
                return;
            };
            let out = if let Some(f) = const_f64(&n) {
                let v = if builtin == Builtin::MathSqrt {
                    if f == 0.0 {
                        f
                    } else if f < 0.0 {
                        f64::NAN
                    } else {
                        f.sqrt()
                    }
                } else if f.is_nan() || f == 0.0 {
                    f
                } else if f > 0.0 {
                    1.0
                } else {
                    -1.0
                };
                SymVal::Num(smt_real_literal(v))
            } else if builtin == Builtin::MathSign {
                SymVal::Num(format!(
                    "(ite (= (nkind {n}) 2) num-nan \
                     (ite (or (= (nkind {n}) 1) (and (= (nkind {n}) 0) (> (nval {n}) 0.0))) (num-finite 1.0) \
                     (ite (or (= (nkind {n}) (- 1)) (and (= (nkind {n}) 0) (< (nval {n}) 0.0))) (num-finite (- 1.0)) \
                     (num-finite 0.0))))"
                ))
            } else {
                let rv = ctx.fresh("sqrt_v");
                ctx.decl_const(&rv, "Real", false);
                ctx.assert_global(&format!(
                    "(and (>= {rv} 0.0) \
                     (=> (and (= (nkind {n}) 0) (> (nval {n}) 0.0)) \
                         (and (> {rv} 0.0) (<= {rv} (+ (* 0.5 (nval {n})) 0.5)) \
                              (= (= {rv} 1.0) (= (nval {n}) 1.0)) \
                              (=> (< (nval {n}) 1.0) (and (> {rv} (nval {n})) (< {rv} 1.0))) \
                              (=> (> (nval {n}) 1.0) (and (> {rv} 1.0) (< {rv} (nval {n})))))))"
                ));
                SymVal::Num(format!(
                    "(ite (or (= (nkind {n}) 2) (= (nkind {n}) (- 1)) (and (= (nkind {n}) 0) (< (nval {n}) 0.0))) num-nan \
                     (ite (= (nkind {n}) 1) num-pinf \
                     (ite (= (nval {n}) 0.0) (num-finite 0.0) (mk-num 0 {rv}))))"
                ))
            };
            st.frames[f_idx].stack.push(out);
            q.worklist.push(st);
        }
        Builtin::ObjIs => {
            let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
            for (mut st0, b) in branch_choices(&st, &arg0) {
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
                st0.frames[f_idx].stack.push(SymVal::Bool(eq));
                q.worklist.push(st0);
            }
        }
        Builtin::MathClz32 => {
            let SymVal::Num(n) = recv else {
                q.unsupported(ctx.program, st);
                return;
            };
            let out = if let Some(f) = const_f64(&n) {
                SymVal::Num(smt_real_literal(f64::from(to_u32(f).leading_zeros())))
            } else {
                let iv = ctx.fresh("clz_i");
                ctx.decl_const(&iv, "Int", false);
                ctx.assert_global(&format!(
                    "(and (>= {iv} 0) (<= {iv} 32) \
                     (=> (or (not (= (nkind {n}) 0)) (and (> (nval {n}) (- 1.0)) (< (nval {n}) 1.0))) (= {iv} 32)))"
                ));
                ctx.max_int_bounds.insert(iv.clone(), 32);
                SymVal::Num(format!("(num-finite (to_real {iv}))"))
            };
            st.frames[f_idx].stack.push(out);
            q.worklist.push(st);
        }
        Builtin::StrFromCodePoint => {
            let SymVal::Num(n) = recv else {
                q.unsupported(ctx.program, st);
                return;
            };
            if let Some(f) = const_f64(&n) {
                if !f.is_finite() || f.trunc() != f || f < 0.0 || f > f64::from(0x10_FFFFu32) {
                    q.catchable_error(ctx, st);
                } else {
                    let u = f as u32;
                    let s = if u <= 0xFFFF {
                        smt_string_literal(&[u as u16])
                    } else {
                        let off = u - 0x10_000;
                        smt_string_literal(&[
                            (0xD800 + (off >> 10)) as u16,
                            (0xDC00 + (off & 0x3FF)) as u16,
                        ])
                    };
                    st.frames[f_idx].stack.push(SymVal::Str(s));
                    q.worklist.push(st);
                }
                return;
            }
            let is_int = ctx
                .lookup_frac(&n)
                .map_or_else(|| format!("(num-is-int {n})"), |fi| fi.is_int_smt());
            let valid = format!("(and {is_int} (>= (nval {n}) 0.0) (<= (nval {n}) 1114111.0))");
            let mut err_st = st.clone();
            if push_conds(&mut err_st.conds, &[smt_not(&valid)]) {
                q.catchable_error(ctx, err_st);
            }
            if push_conds(&mut st.conds, &[valid]) {
                let ch = ctx.fresh_str("sfcp", false).0;
                if let SymVal::Str(ref cv) = ch {
                    ctx.assert_global(&format!(
                        "(and (>= (str.len {cv}) 1) (<= (str.len {cv}) 2))"
                    ));
                }
                st.frames[f_idx].stack.push(ch);
                q.worklist.push(st);
            }
        }
        Builtin::StrCodePointAt => step_str_code_point_at(ctx, st, f_idx, recv, args, q),
        _ => unreachable!(),
    }
}

fn step_str_code_point_at(
    ctx: &mut SymCtx<'_>,
    st: PathState,
    f_idx: usize,
    recv: SymVal,
    args: &[SymVal],
    q: &mut StepQueues<'_, '_>,
) {
    let SymVal::Str(s) = recv else {
        q.catchable_error(ctx, st);
        return;
    };
    let arg0 = args.first().cloned().unwrap_or(SymVal::Undefined);
    for (mut st0, idx_v) in branch_choices(&st, &arg0) {
        let idx_f = match &idx_v {
            SymVal::Undefined => Some(0.0),
            SymVal::Num(n) => const_f64(n),
            _ => {
                q.unsupported(ctx.program, st0);
                continue;
            }
        };
        if let Some(f) = idx_f
            && ((!f.is_finite() && !f.is_nan()) || (!f.is_nan() && f.trunc() < 0.0))
        {
            st0.frames[f_idx].stack.push(SymVal::Undefined);
            q.worklist.push(st0);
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
            st0.frames[f_idx].stack.push(out);
            q.worklist.push(st0);
            continue;
        }
        let cp_i = ctx.fresh("cp_i");
        ctx.decl_const(&cp_i, "Int", false);
        ctx.assert_global(&format!("(and (>= {cp_i} 0) (<= {cp_i} 1114111))"));
        ctx.max_int_bounds.insert(cp_i.clone(), 0x10_FFFF);
        let cond = if let Some(f) = idx_f {
            let k = if f.is_nan() { 0 } else { f.trunc() as i64 };
            if k == 0 {
                format!("(> (str.len {s}) 0)")
            } else {
                let ib = ctx.fresh("cp_ib");
                ctx.decl_const(&ib, "Bool", false);
                ctx.assert_global(&format!(
                    "(and (=> (> (str.len {s}) {k}) {ib}) (=> {ib} (> (* 2 (str.len {s})) {k})))"
                ));
                ib
            }
        } else if let SymVal::Num(n) = &idx_v {
            let ib = ctx.fresh("cp_ib");
            ctx.decl_const(&ib, "Bool", false);
            ctx.assert_global(&format!(
                "(and (=> {ib} (and (> (str.len {s}) 0) (not (= (nkind {n}) 1)) (not (= (nkind {n}) (- 1))) \
                                    (or (= (nkind {n}) 2) (> (nval {n}) (- 1.0))))) \
                      (=> (and (> (str.len {s}) 0) (or (= (nkind {n}) 2) (and (= (nkind {n}) 0) (> (nval {n}) (- 1.0)) (< (nval {n}) 1.0)))) {ib}))"
            ));
            ib
        } else {
            unreachable!()
        };
        st0.frames[f_idx].stack.push(SymVal::Choice {
            cond,
            then_val: Box::new(SymVal::Num(format!("(num-finite (to_real {cp_i}))"))),
            else_val: Box::new(SymVal::Undefined),
        });
        q.worklist.push(st0);
    }
}

fn step_arr_fill(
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
    let val = args.first().cloned().unwrap_or(SymVal::Undefined);
    let Some(SymVal::Arr(baid)) = args.get(1).cloned() else {
        q.unsupported(ctx.program, st);
        return;
    };
    let SymArr::Exact(b_items) = st.heap.arrays[baid].clone() else {
        q.unsupported(ctx.program, st);
        return;
    };
    let s_raw = b_items.first().cloned().unwrap_or(SymVal::Undefined);
    let e_raw = b_items.get(1).cloned().unwrap_or(SymVal::Undefined);
    for (st0, v0) in branch_choices(&st, &s_raw) {
        let start_i64 = match &v0 {
            SymVal::Undefined => Some(0),
            SymVal::Num(n) => parse_const_slice_bound(n),
            _ => {
                q.unsupported(ctx.program, st0);
                continue;
            }
        };
        for (mut st1, v1) in branch_choices(&st0, &e_raw) {
            let end_opt: Option<Option<i64>> = match &v1 {
                SymVal::Undefined => Some(None),
                SymVal::Num(n) => parse_const_slice_bound(n).map(Some),
                _ => {
                    q.unsupported(ctx.program, st1);
                    continue;
                }
            };
            let src_arr = st1.heap.arrays[aid].clone();
            let next_arr = match src_arr {
                SymArr::Exact(mut items) => {
                    if let (Some(sr), Some(eo)) = (start_i64, end_opt) {
                        let n = items.len() as i64;
                        let s = if sr < 0 { (n + sr).max(0) } else { sr.min(n) } as usize;
                        let er = eo.unwrap_or(n);
                        let e = if er < 0 { (n + er).max(0) } else { er.min(n) } as usize;
                        for it in items.iter_mut().take(e).skip(s) {
                            *it = val.clone();
                        }
                        SymArr::Exact(items)
                    } else {
                        SymArr::Exact(
                            items
                                .into_iter()
                                .map(|old_v| {
                                    let SymVal::Bool(cond) = ctx.fresh_bool("fill_c", false).0
                                    else {
                                        unreachable!()
                                    };
                                    SymVal::Choice {
                                        cond,
                                        then_val: Box::new(val.clone()),
                                        else_val: Box::new(old_v),
                                    }
                                })
                                .collect(),
                        )
                    }
                }
                SymArr::Symbolic {
                    ref origin,
                    ref writes,
                    ref pushed,
                    ..
                } => {
                    let lv = ctx.fresh_int_eq("fill_len", &src_arr.sym_len_smt());
                    if start_i64 == Some(0) && end_opt == Some(None) {
                        SymArr::Symbolic {
                            len_var: lv,
                            origin: ElemOrigin::Filled(Box::new(val.clone())),
                            writes: Vec::new(),
                            pushed: Vec::new(),
                        }
                    } else if let (Some(s), Some(Some(e))) = (start_i64, end_opt)
                        && s >= 0
                        && e >= 0
                        && e - s <= 16
                    {
                        if e <= s {
                            src_arr
                        } else {
                            let mut next_writes = if pushed.is_empty() {
                                writes.clone()
                            } else {
                                Vec::new()
                            };
                            for k in s..e {
                                next_writes.push((k.to_string(), val.clone()));
                            }
                            SymArr::Symbolic {
                                len_var: lv,
                                origin: origin.clone(),
                                writes: next_writes,
                                pushed: Vec::new(),
                            }
                        }
                    } else {
                        let next_origin = match origin {
                            ElemOrigin::Filled(_) => match &val {
                                SymVal::Str(_) => ElemOrigin::FreshString,
                                _ => ElemOrigin::FreshNumber,
                            },
                            other => other.clone(),
                        };
                        SymArr::Symbolic {
                            len_var: lv,
                            origin: next_origin,
                            writes: Vec::new(),
                            pushed: Vec::new(),
                        }
                    }
                }
            };
            st1.heap.arrays[aid] = next_arr;
            st1.frames[f_idx].stack.push(SymVal::Arr(aid));
            q.worklist.push(st1);
        }
    }
}

fn step_arr_with(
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
    let val = args.get(1).cloned().unwrap_or(SymVal::Undefined);
    for (mut st0, idx_v) in branch_choices(&st, &arg0) {
        let n = match idx_v {
            SymVal::Undefined => "(num-finite 0.0)".to_string(),
            SymVal::Num(n) => n,
            _ => {
                q.unsupported(ctx.program, st0);
                continue;
            }
        };
        let src_arr = st0.heap.arrays[aid].clone();
        if let (Some(f), SymArr::Exact(mut items)) = (const_f64(&n), src_arr.clone()) {
            if f.is_infinite() {
                q.catchable_error(ctx, st0);
                continue;
            }
            let t = if f.is_nan() { 0.0 } else { f.trunc() };
            let k_opt = if t >= 0.0 {
                (t < items.len() as f64).then_some(t as usize)
            } else {
                (-t <= items.len() as f64).then(|| items.len() - (-t as usize))
            };
            if let Some(k) = k_opt {
                items[k] = val.clone();
                let out = st0.heap.alloc_arr(SymArr::Exact(items));
                st0.frames[f_idx].stack.push(SymVal::Arr(out));
                q.worklist.push(st0);
            } else {
                q.catchable_error(ctx, st0);
            }
            continue;
        }
        let len_smt = src_arr.sym_len_smt();
        let k_iv = ctx.fresh("with_k");
        let oob = ctx.fresh("with_oob");
        ctx.decl_const(&k_iv, "Int", false);
        ctx.decl_const(&oob, "Bool", false);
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
        let mut err_st = st0.clone();
        if push_conds(&mut err_st.conds, std::slice::from_ref(&oob)) {
            q.catchable_error(ctx, err_st);
        }
        if push_conds(&mut st0.conds, &[smt_not(&oob)]) {
            let next_arr = match src_arr {
                SymArr::Exact(items) => SymArr::Exact(
                    items
                        .into_iter()
                        .enumerate()
                        .map(|(i, old_v)| SymVal::Choice {
                            cond: format!("(= {k_iv} {i})"),
                            then_val: Box::new(val.clone()),
                            else_val: Box::new(old_v),
                        })
                        .collect(),
                ),
                SymArr::Symbolic {
                    len_var,
                    origin,
                    mut writes,
                    pushed,
                } => {
                    let lv = if pushed.is_empty() {
                        writes.push((k_iv, val.clone()));
                        len_var
                    } else {
                        writes = vec![(k_iv, val.clone())];
                        ctx.fresh_int_eq("with_len", &len_smt)
                    };
                    SymArr::Symbolic {
                        len_var: lv,
                        origin,
                        writes,
                        pushed: Vec::new(),
                    }
                }
            };
            let out = st0.heap.alloc_arr(next_arr);
            st0.frames[f_idx].stack.push(SymVal::Arr(out));
            q.worklist.push(st0);
        }
    }
}
