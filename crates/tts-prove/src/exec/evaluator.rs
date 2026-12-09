use std::collections::{BTreeMap, BTreeSet, HashMap};

use tts_kernel::bytecode::Op;

use super::loop_inv::{InductOutcome, maybe_resume_await, synthesize_with_runner, try_induct_loop};
use crate::builtins::{step_builtin, step_length, step_new_map, step_prop_or_metric, step_size};
use crate::domain::SymCtx;
use crate::smt::{
    parse_const_finite, resolve_concrete_smt_str, smt_and_all, smt_not, smt_or_all,
    smt_real_literal, smt_string_literal,
};
use crate::types::{ProveEnv, SymArr, SymField, SymHeap, SymVal};
use crate::unwind_sym::{
    ExecSummary, PathState, RunMode, StepQueues, UnwindPath, branch_choices, format_loc,
    make_entry_frame, pop_n, sym_equal, sym_truthy,
};

fn parse_const_index(s: &str) -> Option<usize> {
    let f = parse_const_finite(s)?;
    ((0.0..=4_294_967_294.0).contains(&f) && f.fract() == 0.0).then_some(f as usize)
}

pub(crate) fn explore_fn<'p>(
    env: ProveEnv<'p>,
    ctx: &mut SymCtx<'p>,
    fn_id: u32,
    args: &[SymVal],
    initial_heap: SymHeap,
    initial_conds: Vec<String>,
    unwind: usize,
) -> ExecSummary {
    let init = PathState {
        frames: vec![make_entry_frame(env.program, fn_id, args)],
        heap: initial_heap,
        conds: initial_conds,
        back_edges: HashMap::new(),
        inducted_pcs: BTreeSet::new(),
    };
    run_states(env, ctx, vec![init], RunMode::Normal, unwind)
}

pub(crate) fn synthesize_candidates_for_unwind<'p>(
    env: ProveEnv<'p>,
    ctx: &mut SymCtx<'p>,
    unwind_path: &UnwindPath,
    unwind: usize,
) -> Vec<String> {
    let mut runner = run_states
        as fn(ProveEnv<'p>, &mut SymCtx<'p>, Vec<PathState>, RunMode<'_>, usize) -> ExecSummary;
    synthesize_with_runner(env, ctx, unwind_path, unwind, &mut runner)
}

fn pop_merged_state(worklist: &mut Vec<PathState>) -> Option<PathState> {
    let best = (0..worklist.len()).min_by_key(|&i| {
        let s = &worklist[i];
        let be: usize = s.back_edges.values().sum();
        (s.frames.len(), be, s.frames.last().map_or(0, |f| f.pc))
    })?;
    let mut st = worklist.swap_remove(best);
    let mut extra: Vec<Vec<String>> = Vec::new();
    for i in (0..worklist.len()).rev() {
        let o = &worklist[i];
        if o.frames == st.frames
            && o.heap == st.heap
            && o.back_edges == st.back_edges
            && o.inducted_pcs == st.inducted_pcs
        {
            extra.push(worklist.swap_remove(i).conds);
        }
    }
    if !extra.is_empty() {
        let pfx = extra.iter().fold(st.conds.len(), |p, c| {
            st.conds[..p.min(c.len())]
                .iter()
                .zip(c)
                .take_while(|(a, b)| a == b)
                .count()
        });
        if st.conds.len() == pfx || extra.iter().any(|c| c.len() == pfx) {
            st.conds.truncate(pfx);
        } else {
            let disj: Vec<String> = std::iter::once(&st.conds)
                .chain(&extra)
                .map(|c| smt_and_all(&c[pfx..]))
                .collect();
            st.conds.truncate(pfx);
            st.conds.push(smt_or_all(&disj));
        }
    }
    Some(st)
}

pub(super) fn run_states<'p>(
    env: ProveEnv<'p>,
    ctx: &mut SymCtx<'p>,
    mut worklist: Vec<PathState>,
    mode: RunMode<'_>,
    unwind: usize,
) -> ExecSummary {
    let mut out = ExecSummary::default();
    while let Some(mut state) = pop_merged_state(&mut worklist) {
        let total_done = out.paths_checked + out.back_edges.len() + out.exits.len();
        if total_done > 4096 {
            let top = state.frames.last().unwrap();
            out.unwinds.push(UnwindPath {
                conds: state.conds,
                location: format_loc(env.program, top.fn_id, top.pc),
                loop_head: None,
            });
            continue;
        }
        let f_idx = state.frames.len() - 1;
        let cur_fn = state.frames[f_idx].fn_id;
        let cur_pc = state.frames[f_idx].pc;

        if let RunMode::LoopBody {
            target_depth,
            fn_id,
            head_pc,
            exit_pc,
            ..
        } = mode
            && state.frames.len() == target_depth
            && cur_fn == fn_id
        {
            if cur_pc == exit_pc || (head_pc != u32::MAX && !(head_pc..exit_pc).contains(&cur_pc)) {
                out.exits.push(state);
                continue;
            }
            if cur_pc == head_pc
                && state
                    .back_edges
                    .get(&(fn_id, head_pc))
                    .copied()
                    .unwrap_or(0)
                    > 0
            {
                out.back_edges.push(state);
                continue;
            }
        }

        if !matches!(mode, RunMode::CustomFn(_)) && !state.inducted_pcs.contains(&(cur_fn, cur_pc))
        {
            let mut runner = run_states
                as fn(
                    ProveEnv<'p>,
                    &mut SymCtx<'p>,
                    Vec<PathState>,
                    RunMode<'_>,
                    usize,
                ) -> ExecSummary;
            match try_induct_loop(
                env,
                ctx,
                state,
                cur_fn,
                cur_pc,
                unwind,
                &mut worklist,
                &mut out,
                &mut runner,
            ) {
                InductOutcome::Handled => continue,
                InductOutcome::NotInducted(mut orig) => {
                    orig.inducted_pcs.insert((cur_fn, cur_pc));
                    state = *orig;
                }
            }
        }

        let op = match mode {
            RunMode::CustomFn(cf) if f_idx == 0 => cf.code[cur_pc as usize],
            _ => env.program.functions[cur_fn as usize].code[cur_pc as usize],
        };
        state.frames[f_idx].pc += 1;
        let mut q = StepQueues {
            env,
            cur_fn,
            cur_pc,
            mode,
            worklist: &mut worklist,
            faults: &mut out.faults,
            unwinds: &mut out.unwinds,
            exits: &mut out.exits,
            caller_returns: &mut out.caller_returns,
        };

        match op {
            Op::Number(at) => q.push_val(
                state,
                f_idx,
                SymVal::Num(smt_real_literal(env.program.numbers[at as usize])),
            ),
            Op::Text(at) => q.push_val(
                state,
                f_idx,
                SymVal::Str(smt_string_literal(&env.program.texts[at as usize])),
            ),
            Op::Undefined => q.push_val(state, f_idx, SymVal::Undefined),
            Op::Null => q.push_val(state, f_idx, SymVal::Null),
            Op::True => q.push_val(state, f_idx, SymVal::Bool("true".to_string())),
            Op::False => q.push_val(state, f_idx, SymVal::Bool("false".to_string())),
            Op::Load(slot) => {
                let v = state.frames[f_idx].slots[slot as usize].clone();
                q.push_val(state, f_idx, v);
            }
            Op::Store(_) | Op::Pop => {
                let v = state.frames[f_idx].stack.pop().unwrap();
                if let Op::Store(slot) = op {
                    state.frames[f_idx].slots[slot as usize] = v;
                }
                q.worklist.push(state);
            }
            Op::Object(shape) => {
                let keys = &env.program.shapes[shape as usize];
                let popped = pop_n(&mut state.frames[f_idx].stack, keys.len());
                let fields: BTreeMap<_, _> = keys
                    .iter()
                    .copied()
                    .zip(popped)
                    .map(|(k, v)| (k, SymField::definite(v)))
                    .collect();
                let oid = state.heap.alloc_obj(fields);
                q.push_val(state, f_idx, SymVal::Obj(oid));
            }
            Op::Array(len) => {
                let items = pop_n(&mut state.frames[f_idx].stack, len as usize);
                let aid = state.heap.alloc_arr(SymArr::Exact(items));
                q.push_val(state, f_idx, SymVal::Arr(aid));
            }
            Op::NewMap(argc) => step_new_map(state, f_idx, argc, &mut q),
            Op::Get(key) => {
                step_prop_or_metric(ctx, state, f_idx, key, &mut q, |_, _, _| SymVal::Undefined)
            }
            Op::Length => step_length(ctx, state, f_idx, &mut q),
            Op::Size => step_size(ctx, state, f_idx, &mut q),
            Op::Set(key) => {
                let val = state.frames[f_idx].stack.pop().unwrap();
                let target = state.frames[f_idx].stack.pop().unwrap();
                for (mut st, leaf) in branch_choices(&state, &target) {
                    match leaf {
                        SymVal::Obj(oid) => {
                            crate::builtins::obj_sym::set(
                                env.names,
                                st.heap.object_mut(oid),
                                key,
                                val.clone(),
                            );
                            q.worklist.push(st);
                        }
                        SymVal::Arr(_) | SymVal::Map(_) | SymVal::Set(_) => q.unsupported(st),
                        _ => q.catchable_error(st),
                    }
                }
            }
            Op::Index => {
                let idx_val = state.frames[f_idx].stack.pop().unwrap();
                let arr_val = state.frames[f_idx].stack.pop().unwrap();
                step_index(ctx, state, f_idx, &arr_val, &idx_val, &mut q);
            }
            Op::SetIndex => {
                let val = state.frames[f_idx].stack.pop().unwrap();
                let idx_val = state.frames[f_idx].stack.pop().unwrap();
                let arr_val = state.frames[f_idx].stack.pop().unwrap();
                step_set_index(ctx, state, &arr_val, &idx_val, val, &mut q);
            }
            Op::Receiver => {
                let top = state.frames[f_idx].stack.last().unwrap().clone();
                for (mut st, leaf) in branch_choices(&state, &top) {
                    if matches!(leaf, SymVal::Null | SymVal::Undefined) {
                        q.catchable_error(st);
                    } else {
                        *st.frames[f_idx].stack.last_mut().unwrap() = leaf;
                        q.worklist.push(st);
                    }
                }
            }
            Op::Push => {
                let item = state.frames[f_idx].stack.pop().unwrap();
                let arr_val = state.frames[f_idx].stack.pop().unwrap();
                for (mut st, leaf) in branch_choices(&state, &arr_val) {
                    if let SymVal::Arr(aid) = leaf {
                        match st.heap.array_mut(aid) {
                            SymArr::Exact(items) => items.push(item.clone()),
                            SymArr::Symbolic { pushed, .. } => pushed.push(item.clone()),
                        }
                        let new_len = st.heap.array(aid).sym_len_num_smt();
                        q.push_val(st, f_idx, SymVal::Num(new_len));
                    } else {
                        q.catchable_error(st);
                    }
                }
            }
            Op::Builtin(b, argc) => step_builtin(ctx, state, f_idx, b, argc, &mut q),
            Op::Call(callee) => {
                let params = env.program.functions[callee as usize].params as usize;
                let call_args = pop_n(&mut state.frames[f_idx].stack, params);
                if state.frames.len() > unwind {
                    q.push_unwind(state.conds);
                } else {
                    state
                        .frames
                        .push(make_entry_frame(env.program, callee, &call_args));
                    q.worklist.push(state);
                }
            }
            Op::Return => {
                let mut popped = state.frames.pop().unwrap();
                let ret = popped.stack.pop().unwrap();
                maybe_resume_await(env, ctx, &state, &popped, cur_fn, cur_pc, q.worklist);
                let caller_exit = matches!(
                    mode,
                    RunMode::LoopBody { target_depth, .. } if state.frames.len() < target_depth
                );
                if let Some(caller) = state.frames.last_mut() {
                    caller.stack.push(ret);
                    if caller_exit {
                        q.caller_returns.push(state);
                    } else {
                        q.worklist.push(state);
                    }
                } else {
                    out.paths_checked += 1;
                    out.returns.push((state.conds, state.heap, ret));
                }
            }
            Op::Throw => {
                let thrown = state.frames[f_idx].stack.pop().unwrap();
                q.unwind(state, thrown);
            }
            Op::Jump(to) => q.jump_to(state, f_idx, to, unwind),
            Op::JumpIfNot(to) => step_jump_if_not(state, f_idx, to, unwind, &mut q),
            Op::And(to) | Op::Or(to) => step_short_circuit(state, f_idx, op, to, unwind, &mut q),
            Op::Not | Op::Neg => {
                let val = state.frames[f_idx].stack.pop().unwrap();
                for (st, leaf) in branch_choices(&state, &val) {
                    if op == Op::Not {
                        q.push_val(st, f_idx, SymVal::Bool(smt_not(&sym_truthy(&leaf))));
                    } else if let SymVal::Num(n) = leaf {
                        let expr = parse_const_finite(&n)
                            .map_or_else(|| format!("(num-neg {n})"), |f| smt_real_literal(-f));
                        q.push_val(st, f_idx, SymVal::Num(expr));
                    } else {
                        q.unsupported(st);
                    }
                }
            }
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::Div
            | Op::Rem
            | Op::Lt
            | Op::Le
            | Op::Gt
            | Op::Ge
            | Op::Eq
            | Op::Ne => step_binary(ctx, state, f_idx, op, &mut q),
        }
        for conds in ctx.take_inst_unwinds() {
            q.push_unwind(conds);
        }
    }

    out
}

fn step_jump_if_not(
    mut state: PathState,
    f_idx: usize,
    to: u32,
    unwind: usize,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let test = state.frames[f_idx].stack.pop().unwrap();
    for (mut base_st, leaf) in branch_choices(&state, &test) {
        let cond = sym_truthy(&leaf);
        let neg = smt_not(&cond);
        if cond != "false"
            && let Some(t_st) = base_st.forked_with(cond)
        {
            q.worklist.push(t_st);
        }
        if neg != "false" && base_st.push_cond(neg) {
            q.jump_to(base_st, f_idx, to, unwind);
        }
    }
}

fn step_short_circuit(
    state: PathState,
    f_idx: usize,
    op: Op,
    to: u32,
    unwind: usize,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let is_or = matches!(op, Op::Or(_));
    let peeked = state.frames[f_idx].stack.last().unwrap().clone();
    for (mut base_st, leaf) in branch_choices(&state, &peeked) {
        let truth = sym_truthy(&leaf);
        let (jump_cond, fall_cond) = if is_or {
            (truth.clone(), smt_not(&truth))
        } else {
            (smt_not(&truth), truth)
        };
        if jump_cond != "false"
            && let Some(mut j_st) = base_st.forked_with(jump_cond)
        {
            if let Some(top) = j_st.frames[f_idx].stack.last_mut() {
                *top = match &leaf {
                    SymVal::Bool(_) => SymVal::Bool(is_or.to_string()),
                    _ => leaf.clone(),
                };
            }
            q.jump_to(j_st, f_idx, to, unwind);
        }
        if fall_cond != "false" && base_st.push_cond(fall_cond) {
            base_st.frames[f_idx].stack.pop();
            q.worklist.push(base_st);
        }
    }
}

fn step_binary(
    ctx: &mut SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    op: Op,
    q: &mut StepQueues<'_, '_, '_>,
) {
    let b_raw = state.frames[f_idx].stack.pop().unwrap();
    let a_raw = state.frames[f_idx].stack.pop().unwrap();
    for (st_a, a) in branch_choices(&state, &a_raw) {
        for (st, b) in branch_choices(&st_a, &b_raw) {
            match op {
                Op::Eq | Op::Ne => {
                    let eq = sym_equal(&a, &b);
                    let out = if op == Op::Eq { eq } else { smt_not(&eq) };
                    q.push_val(st, f_idx, SymVal::Bool(out));
                }
                Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Rem => match (&a, &b) {
                    (SymVal::Num(x), SymVal::Num(y)) => {
                        let expr = ctx.sym_arith(op, x, y);
                        q.push_val(st, f_idx, SymVal::Num(expr));
                    }
                    (SymVal::Str(_), SymVal::Str(_) | SymVal::Num(_))
                    | (SymVal::Num(_), SymVal::Str(_))
                        if op == Op::Add =>
                    {
                        let to_s = |ctx: &mut SymCtx<'_>, v: &SymVal| match v {
                            SymVal::Str(s) => s.clone(),
                            SymVal::Num(n) => ctx.num_to_smt_str(n),
                            _ => unreachable!(),
                        };
                        let (xs, ys) = (to_s(ctx, &a), to_s(ctx, &b));
                        q.push_val(st, f_idx, SymVal::Str(format!("(str.++ {xs} {ys})")));
                    }
                    _ => q.unsupported(st),
                },
                Op::Lt | Op::Le | Op::Gt | Op::Ge => match (&a, &b) {
                    (SymVal::Num(x), SymVal::Num(y)) => {
                        let expr = match (
                            parse_const_finite(x),
                            parse_const_finite(y),
                            ctx.max_int_bound_of_num(y),
                        ) {
                            (Some(fx), Some(fy), _) => match op {
                                Op::Lt => fx < fy,
                                Op::Le => fx <= fy,
                                Op::Gt => fx > fy,
                                _ => fx >= fy,
                            }
                            .to_string(),
                            (Some(fx), None, Some(my))
                                if fx > my as f64
                                    || (matches!(op, Op::Lt | Op::Ge) && fx >= my as f64) =>
                            {
                                matches!(op, Op::Gt | Op::Ge).to_string()
                            }
                            // A large integral real can still lie between binary64 values.
                            (None, Some(fy), _)
                                if fy.abs() >= 4503599627370496.0
                                    && matches!(op, Op::Lt | Op::Gt) =>
                            {
                                let (cmp, adjacent) = if op == Op::Lt {
                                    ("num-le", fy.next_down())
                                } else {
                                    ("num-ge", fy.next_up())
                                };
                                format!("({cmp} {x} {})", smt_real_literal(adjacent))
                            }
                            _ => format!(
                                "({} {x} {y})",
                                match op {
                                    Op::Lt => "num-lt",
                                    Op::Le => "num-le",
                                    Op::Gt => "num-gt",
                                    _ => "num-ge",
                                }
                            ),
                        };
                        let expr = if op == Op::Lt
                            && parse_const_index(x).is_some()
                            && y.starts_with("(num-finite (to_real ")
                            && st.conds.first().is_some_and(|pre| {
                                pre.contains(y) && ctx.excludes_guard(pre, &expr)
                            }) {
                            "false".to_string()
                        } else {
                            expr
                        };
                        q.push_val(st, f_idx, SymVal::Bool(expr));
                    }
                    (SymVal::Str(x), SymVal::Str(y)) => {
                        let (l, r) = if matches!(op, Op::Gt | Op::Ge) {
                            (y, x)
                        } else {
                            (x, y)
                        };
                        let inclusive = matches!(op, Op::Le | Op::Ge);
                        let expr = if l == r {
                            inclusive.to_string()
                        } else if let (Some(l), Some(r)) = (
                            resolve_concrete_smt_str(l, &st.conds),
                            resolve_concrete_smt_str(r, &st.conds),
                        ) {
                            (l < r || (inclusive && l == r)).to_string()
                        } else if ctx.str_is_bmp(l, &st.conds) && ctx.str_is_bmp(r, &st.conds) {
                            let cmp = if inclusive { "str.<=" } else { "str.<" };
                            format!("({cmp} {l} {r})")
                        } else {
                            // SMT strings may store a surrogate pair as one alphabet element.
                            ctx.fresh_decl("utf16_cmp", "Bool")
                        };
                        q.push_val(st, f_idx, SymVal::Bool(expr));
                    }
                    _ => q.unsupported(st),
                },
                _ => unreachable!(),
            }
        }
    }
}

fn validate_array_index(
    ctx: &SymCtx<'_>,
    mut st: PathState,
    idx: SymVal,
    q: &mut StepQueues<'_, '_, '_>,
) -> Option<(PathState, String, Option<usize>, String)> {
    let SymVal::Num(n_expr) = idx else {
        q.unsupported(st);
        return None;
    };
    let const_idx = parse_const_index(&n_expr);
    if const_idx.is_none() {
        let integer = ctx.is_int_smt(&n_expr, false);
        let valid_idx =
            format!("(and {integer} (>= (nval {n_expr}) 0.0) (<= (nval {n_expr}) 4294967294.0))");
        if let Some(bad_st) = st.forked_with(smt_not(&valid_idx)) {
            q.unsupported(bad_st);
        }
        if !st.push_cond(valid_idx) {
            return None;
        }
    }
    let idx_int = const_idx.map_or_else(|| format!("(to_int (nval {n_expr}))"), |k| k.to_string());
    Some((st, n_expr, const_idx, idx_int))
}

fn step_index(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    arr_val: &SymVal,
    idx_val: &SymVal,
    q: &mut StepQueues<'_, '_, '_>,
) {
    for (st_a, a) in branch_choices(&state, arr_val) {
        match a {
            SymVal::Null | SymVal::Undefined => q.catchable_error(st_a),
            SymVal::Arr(aid) => {
                for (st_i, idx) in branch_choices(&st_a, idx_val) {
                    let Some((mut st, n_expr, const_idx, idx_int)) =
                        validate_array_index(ctx, st_i, idx, q)
                    else {
                        continue;
                    };
                    let res = match st.heap.array(aid).clone() {
                        SymArr::Exact(items) => match const_idx {
                            Some(k) => items.get(k).cloned().unwrap_or(SymVal::Undefined),
                            None => items.into_iter().enumerate().rev().fold(
                                SymVal::Undefined,
                                |acc, (pos, item)| {
                                    SymVal::choice(
                                        format!("(= (nval {n_expr}) {pos}.0)"),
                                        item,
                                        acc,
                                    )
                                },
                            ),
                        },
                        arr @ SymArr::Symbolic { .. } => {
                            let len = arr.sym_len_smt();
                            let bound = format!("(< {idx_int} {len})");
                            let base = if let Some(mut in_bounds) = st.forked_with(bound.clone()) {
                                let val = ctx.read_symbolic_elem(
                                    aid,
                                    &arr,
                                    &idx_int,
                                    &mut in_bounds.heap,
                                    &in_bounds.conds,
                                );
                                st.heap = in_bounds.heap;
                                val
                            } else {
                                SymVal::Undefined
                            };
                            SymVal::choice(bound, base, SymVal::Undefined)
                        }
                    };
                    q.push_val(st, f_idx, res);
                }
            }
            _ => q.unsupported(st_a),
        }
    }
}

fn step_set_index(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    arr_val: &SymVal,
    idx_val: &SymVal,
    val: SymVal,
    q: &mut StepQueues<'_, '_, '_>,
) {
    for (st_a, a) in branch_choices(&state, arr_val) {
        match a {
            SymVal::Null
            | SymVal::Undefined
            | SymVal::Num(_)
            | SymVal::Bool(_)
            | SymVal::Str(_) => q.catchable_error(st_a),
            SymVal::Arr(aid) => {
                for (st_i, idx) in branch_choices(&st_a, idx_val) {
                    let Some((mut st, n_expr, const_idx, idx_int)) =
                        validate_array_index(ctx, st_i, idx, q)
                    else {
                        continue;
                    };
                    match st.heap.array(aid).clone() {
                        SymArr::Exact(mut items) => {
                            if let Some(k) = const_idx {
                                if k <= items.len() {
                                    if k < items.len() {
                                        items[k] = val.clone();
                                    } else {
                                        items.push(val.clone());
                                    }
                                    *st.heap.array_mut(aid) = SymArr::Exact(items);
                                    q.worklist.push(st);
                                } else {
                                    q.unsupported(st);
                                }
                                continue;
                            }
                            let len = items.len();
                            if let Some(oob) =
                                st.forked_with(format!("(> (nval {n_expr}) {len}.0)"))
                            {
                                q.unsupported(oob);
                            }
                            if let Some(mut eq_st) =
                                st.forked_with(format!("(= (nval {n_expr}) {len}.0)"))
                            {
                                let mut grown = items.clone();
                                grown.push(val.clone());
                                *eq_st.heap.array_mut(aid) = SymArr::Exact(grown);
                                q.worklist.push(eq_st);
                            }
                            if st.push_cond(format!("(< (nval {n_expr}) {len}.0)")) {
                                for (pos, item) in items.iter_mut().enumerate() {
                                    *item = SymVal::choice(
                                        format!("(= (nval {n_expr}) {pos}.0)"),
                                        val.clone(),
                                        item.clone(),
                                    );
                                }
                                *st.heap.array_mut(aid) = SymArr::Exact(items);
                                q.worklist.push(st);
                            }
                        }
                        mut arr @ SymArr::Symbolic { .. } => {
                            ctx.consolidate_pushed(&mut arr);
                            let total = arr.sym_len_smt();
                            if let Some(oob) = st.forked_with(format!("(> {idx_int} {total})")) {
                                q.unsupported(oob);
                            }
                            if let Some(mut eq_st) =
                                st.forked_with(format!("(= {idx_int} {total})"))
                            {
                                let mut appended = arr.clone();
                                if let SymArr::Symbolic { pushed, .. } = &mut appended {
                                    pushed.push(val.clone());
                                }
                                *eq_st.heap.array_mut(aid) = appended;
                                q.worklist.push(eq_st);
                            }
                            if st.push_cond(format!("(< {idx_int} {total})")) {
                                if let SymArr::Symbolic { writes, epoch, .. } = &mut arr {
                                    writes.push((idx_int, val.clone()));
                                    *epoch = epoch.wrapping_add(1);
                                }
                                *st.heap.array_mut(aid) = arr;
                                q.worklist.push(st);
                            }
                        }
                    }
                }
            }
            _ => q.unsupported(st_a),
        }
    }
}
