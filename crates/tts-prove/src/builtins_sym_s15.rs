//! Symbolic execution models for Slice 15 & 16 builtins (`**`, bitwise/shift, `reverse`/`shift`/`unshift`, `toSorted`/`sort`, `ObjOmit`, `MapClear`, `ArrWith`, `MathSqrt`, `MathSign`).

use std::collections::HashSet;

use tts_engine::engine::number::{js_pow, units_of};
use tts_kernel::bytecode::Builtin;

use super::builtins_sym::check_arr_no_composite;
use super::builtins_sym_ext::{parse_const_num, resolve_concrete_smt_str};
use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymMap, SymVal, flatten_choices, push_conds, smt_not, sym_mul,
};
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

fn sym_len(lv: &str, pushed: &[SymVal]) -> String {
    if pushed.is_empty() {
        lv.to_string()
    } else {
        format!("(+ {lv} {})", pushed.len())
    }
}

fn fresh_len(ctx: &mut SymCtx<'_>, tag: &str, expr: &str) -> String {
    let lv = ctx.fresh(tag);
    ctx.decl_const(&lv, "Int", false);
    ctx.assert_global(&format!("(= {lv} {expr})"));
    lv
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
                        Builtin::Pow => js_pow(af, bf),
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
                } => SymArr::Symbolic {
                    len_var: fresh_len(ctx, "rev_len", &sym_len(&len_var, &pushed)),
                    origin,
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
                    let sl = sym_len(&len_var, &pushed);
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
                        let lv = fresh_len(ctx, "shf_len", &format!("(- {sl} 1)"));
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
                    let sl = sym_len(&len_var, &pushed);
                    let lv = fresh_len(ctx, "ush_len", &format!("(+ {sl} 1)"));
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
                        ks.sort_by(|(ka, _), (kb, _)| (ka.is_none(), ka).cmp(&(kb.is_none(), kb)));
                        SymArr::Exact(ks.into_iter().map(|(_, v)| v).collect())
                    } else {
                        let lv = fresh_len(ctx, "srt_len", &items.len().to_string());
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
                } => SymArr::Symbolic {
                    len_var: fresh_len(ctx, "srt_len", &sym_len(&len_var, &pushed)),
                    origin,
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
        _ => unreachable!(),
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
    for (cs0, idx_v) in flatten_choices(&arg0) {
        let mut st0 = st.clone();
        if !push_conds(&mut st0.conds, &cs0) {
            continue;
        }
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
        let len_smt = match &src_arr {
            SymArr::Exact(items) => items.len().to_string(),
            SymArr::Symbolic {
                len_var, pushed, ..
            } => sym_len(len_var, pushed),
        };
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
                        fresh_len(ctx, "with_len", &len_smt)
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
