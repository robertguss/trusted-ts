//! Symbolic execution models for Slice 15 builtins (`**`, bitwise/shift, `reverse`/`shift`/`unshift`, 0-arg `toSorted`/`sort`).

use std::cmp::Ordering;

use tts_engine::engine::number::units_of;
use tts_kernel::bytecode::Builtin;

use super::builtins_sym::check_arr_no_composite;
use super::builtins_sym_ext::{parse_const_num, resolve_concrete_smt_str};
use super::domain::{ElemOrigin, SymArr, SymCtx, SymVal, flatten_choices, push_conds, sym_mul};
use super::interp_sym::PathState;
use super::smt::smt_real_literal;
use super::unwind_sym::StepQueues;

fn const_f64(s: &str) -> Option<f64> {
    match s {
        "num-nan" => Some(f64::NAN),
        "num-pinf" => Some(f64::INFINITY),
        "num-ninf" => Some(f64::NEG_INFINITY),
        _ => parse_const_num(s),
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

fn eval_pow(base: f64, exp: f64) -> f64 {
    if exp.is_nan() {
        return f64::NAN;
    }
    if exp == 0.0 {
        return 1.0;
    }
    if base.is_nan() {
        return f64::NAN;
    }
    let odd = exp.is_finite() && exp.trunc() == exp && (exp % 2.0).abs() == 1.0;
    if base == f64::INFINITY {
        return if exp > 0.0 { f64::INFINITY } else { 0.0 };
    }
    if base == f64::NEG_INFINITY {
        return if exp > 0.0 {
            if odd {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        } else if odd {
            -0.0
        } else {
            0.0
        };
    }
    if base == 0.0 {
        return if base.is_sign_positive() {
            if exp > 0.0 { 0.0 } else { f64::INFINITY }
        } else if exp > 0.0 {
            if odd { -0.0 } else { 0.0 }
        } else if odd {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    if exp.is_infinite() {
        let ab = base.abs();
        return if ab == 1.0 {
            f64::NAN
        } else if (ab > 1.0) == (exp > 0.0) {
            f64::INFINITY
        } else {
            0.0
        };
    }
    if base < 0.0 && exp.trunc() != exp {
        f64::NAN
    } else {
        base.powf(exp)
    }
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
            for (cs_0, b_v) in flatten_choices(&arg0) {
                let mut st0 = st.clone();
                if !push_conds(&mut st0.conds, &cs_0) {
                    continue;
                }
                let SymVal::Num(b) = b_v else {
                    q.unsupported(ctx.program, st0);
                    continue;
                };
                let out = if let (Some(af), Some(bf)) = (const_f64(&a), const_f64(&b)) {
                    let v = match builtin {
                        Builtin::Pow => eval_pow(af, bf),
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
            let next = match st.heap.arrays[aid].clone() {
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
                    let sl = if pushed.is_empty() {
                        len_var
                    } else {
                        format!("(+ {len_var} {})", pushed.len())
                    };
                    ctx.assert_global(&format!("(= {lv} {sl})"));
                    SymArr::Symbolic {
                        len_var: lv,
                        origin,
                        writes: Vec::new(),
                        pushed: Vec::new(),
                    }
                }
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
            match st.heap.arrays[aid].clone() {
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
                SymArr::Symbolic {
                    len_var,
                    origin,
                    writes,
                    pushed,
                } => {
                    let sl = if pushed.is_empty() {
                        len_var
                    } else {
                        format!("(+ {len_var} {})", pushed.len())
                    };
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
                        let first = ctx.symbolic_array_elem(aid, &origin, &idx_k, &mut st.heap);
                        let lv = ctx.fresh("shf_len");
                        ctx.decl_const(&lv, "Int", false);
                        ctx.assert_global(&format!("(= {lv} (- {sl} 1))"));
                        st.heap.arrays[aid] = SymArr::Symbolic {
                            len_var: lv,
                            origin,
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
            let new_len = match st.heap.arrays[aid].clone() {
                SymArr::Exact(mut items) => {
                    items.insert(0, val);
                    let n = smt_real_literal(items.len() as f64);
                    st.heap.arrays[aid] = SymArr::Exact(items);
                    n
                }
                SymArr::Symbolic {
                    len_var,
                    origin,
                    pushed,
                    ..
                } => {
                    let sl = if pushed.is_empty() {
                        len_var
                    } else {
                        format!("(+ {len_var} {})", pushed.len())
                    };
                    let lv = ctx.fresh("ush_len");
                    ctx.decl_const(&lv, "Int", false);
                    ctx.assert_global(&format!("(= {lv} (+ {sl} 1))"));
                    st.heap.arrays[aid] = SymArr::Symbolic {
                        len_var: lv.clone(),
                        origin,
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
            let sorted = match st.heap.arrays[aid].clone() {
                SymArr::Exact(items) if items.len() <= 1 => SymArr::Exact(items),
                SymArr::Exact(items) => {
                    let keyed: Option<Vec<(Option<Vec<u16>>, SymVal)>> = items
                        .iter()
                        .map(|it| concrete_sort_key(it, &st.conds).map(|k| (k, it.clone())))
                        .collect();
                    if let Some(mut ks) = keyed {
                        ks.sort_by(|(ka, _), (kb, _)| match (ka, kb) {
                            (Some(a), Some(b)) => a.cmp(b),
                            (Some(_), None) => Ordering::Less,
                            (None, Some(_)) => Ordering::Greater,
                            (None, None) => Ordering::Equal,
                        });
                        SymArr::Exact(ks.into_iter().map(|(_, v)| v).collect())
                    } else {
                        let lv = ctx.fresh("srt_len");
                        ctx.decl_const(&lv, "Int", false);
                        ctx.assert_global(&format!("(= {lv} {})", items.len()));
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
                SymArr::Symbolic {
                    len_var,
                    origin,
                    pushed,
                    ..
                } => {
                    let lv = ctx.fresh("srt_len");
                    ctx.decl_const(&lv, "Int", false);
                    let sl = if pushed.is_empty() {
                        len_var
                    } else {
                        format!("(+ {len_var} {})", pushed.len())
                    };
                    ctx.assert_global(&format!("(= {lv} {sl})"));
                    SymArr::Symbolic {
                        len_var: lv,
                        origin,
                        writes: Vec::new(),
                        pushed: Vec::new(),
                    }
                }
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
        _ => unreachable!(),
    }
}
