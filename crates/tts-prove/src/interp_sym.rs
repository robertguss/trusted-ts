//! Path-forking symbolic interpreter over all 41 `tts-kernel` bytecode opcodes (`contract.md` §10.2).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tts_kernel::End;
use tts_kernel::bytecode::{Function as BcFunction, Op, Program};

use super::builtins_sym::{step_builtin, step_new_map};
use super::builtins_sym_ext::{step_length, step_size};
use super::domain::{
    SymArr, SymCtx, SymField, SymHeap, SymVal, flatten_choices, num_to_smt_str, push_conds,
    smt_and_all, smt_not, smt_or_all, sym_add, sym_equal, sym_mul, sym_rem, sym_sub, sym_truthy,
};
use super::loop_inv::{InductOutcome, maybe_resume_await, try_induct_loop};
use super::smt::{smt_real_literal, smt_string_literal};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Frame {
    pub fn_id: u32,
    pub pc: u32,
    pub slots: Vec<SymVal>,
    pub stack: Vec<SymVal>,
}

#[derive(Clone, Debug)]
pub(super) struct PathState {
    pub frames: Vec<Frame>,
    pub heap: SymHeap,
    pub conds: Vec<String>,
    pub back_edges: HashMap<(u32, u32), usize>,
    pub inducted_pcs: BTreeSet<(u32, u32)>,
}

#[derive(Clone, Copy)]
pub(super) enum RunMode<'f> {
    Normal,
    CustomFn(&'f BcFunction),
    LoopBody {
        target_depth: usize,
        fn_id: u32,
        head_pc: u32,
        exit_pc: u32,
        dry_limit: Option<usize>,
    },
}

#[derive(Clone, Debug)]
pub(super) struct FaultPath {
    pub conds: Vec<String>,
    pub reason: End,
    pub location: String,
}

#[derive(Clone, Debug)]
pub(super) struct UnwindPath {
    pub conds: Vec<String>,
    pub location: String,
}

pub(super) struct ExecSummary {
    pub returns: Vec<(Vec<String>, SymHeap, SymVal)>,
    pub faults: Vec<FaultPath>,
    pub unwinds: Vec<UnwindPath>,
    pub back_edges: Vec<PathState>,
    pub exits: Vec<PathState>,
    pub caller_returns: Vec<PathState>,
    pub paths_checked: usize,
}

pub(super) fn format_loc(program: &Program, fn_id: u32, pc: u32) -> String {
    let Some(func) = program.functions.get(fn_id as usize) else {
        return "<unknown>:0:0".to_string();
    };
    let file = program
        .files
        .get(func.file as usize)
        .map_or("<input>", String::as_str);
    let (line, col) = func.spans.get(pc as usize).copied().unwrap_or((0, 0));
    format!("{file}:{line}:{col}")
}

pub(super) fn parse_const_finite(s: &str) -> Option<f64> {
    if let Some(neg) = s
        .strip_prefix("(num-finite (- ")
        .and_then(|r| r.strip_suffix("))"))
    {
        return neg.parse::<f64>().ok().map(|v| -v);
    }
    let pos = s.strip_prefix("(num-finite ")?.strip_suffix(')')?;
    pos.parse::<f64>().ok()
}

fn parse_const_index(s: &str) -> Option<usize> {
    let f = parse_const_finite(s)?;
    ((0.0..=4_294_967_294.0).contains(&f) && f.fract() == 0.0).then_some(f as usize)
}

pub(super) fn make_custom_frame(func: &BcFunction, args: &[SymVal]) -> Frame {
    let mut slots = vec![SymVal::Undefined; func.slots as usize];
    for (i, a) in args.iter().take(func.params as usize).enumerate() {
        slots[i] = a.clone();
    }
    Frame {
        fn_id: u32::MAX,
        pc: 0,
        slots,
        stack: Vec::new(),
    }
}

fn make_entry_frame(program: &Program, fn_id: u32, args: &[SymVal]) -> Frame {
    let mut f = make_custom_frame(&program.functions[fn_id as usize], args);
    f.fn_id = fn_id;
    f
}

pub(super) fn explore_fn(
    ctx: &mut SymCtx<'_>,
    fn_id: u32,
    args: &[SymVal],
    initial_heap: SymHeap,
    initial_conds: Vec<String>,
    unwind: usize,
) -> ExecSummary {
    let init = PathState {
        frames: vec![make_entry_frame(ctx.program, fn_id, args)],
        heap: initial_heap,
        conds: initial_conds,
        back_edges: HashMap::new(),
        inducted_pcs: BTreeSet::new(),
    };
    run_states(ctx, vec![init], RunMode::Normal, unwind)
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
        let mut pfx = st.conds.len();
        for c in &extra {
            pfx = pfx.min(c.len()).min(
                st.conds[..pfx.min(c.len())]
                    .iter()
                    .zip(c)
                    .take_while(|(a, b)| a == b)
                    .count(),
            );
        }
        if st.conds.len() == pfx || extra.iter().any(|c| c.len() == pfx) {
            st.conds.truncate(pfx);
        } else {
            let mut disj = Vec::with_capacity(1 + extra.len());
            disj.push(smt_and_all(&st.conds[pfx..]));
            for c in &extra {
                disj.push(smt_and_all(&c[pfx..]));
            }
            st.conds.truncate(pfx);
            st.conds.push(smt_or_all(&disj));
        }
    }
    Some(st)
}

pub(super) fn run_states(
    ctx: &mut SymCtx<'_>,
    mut worklist: Vec<PathState>,
    mode: RunMode<'_>,
    unwind: usize,
) -> ExecSummary {
    let mut returns = Vec::new();
    let mut faults = Vec::new();
    let mut unwinds = Vec::new();
    let mut back_edges = Vec::new();
    let mut exits = Vec::new();
    let mut caller_returns = Vec::new();
    let mut paths_checked = 0usize;
    let is_dry = matches!(
        mode,
        RunMode::LoopBody {
            dry_limit: Some(_),
            ..
        }
    );
    let path_cap = match mode {
        RunMode::LoopBody {
            dry_limit: Some(cap),
            ..
        } => cap,
        _ => 4096,
    };

    while let Some(mut state) = pop_merged_state(&mut worklist) {
        let total_done = paths_checked + back_edges.len() + exits.len();
        if total_done > path_cap {
            let top = state.frames.last().unwrap();
            unwinds.push(UnwindPath {
                conds: state.conds,
                location: format_loc(ctx.program, top.fn_id, top.pc),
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
            if cur_pc == exit_pc {
                exits.push(state);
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
                back_edges.push(state);
                continue;
            }
        }

        if !is_dry
            && !matches!(mode, RunMode::CustomFn(_))
            && !state.inducted_pcs.contains(&(cur_fn, cur_pc))
        {
            match try_induct_loop(
                ctx,
                state,
                cur_fn,
                cur_pc,
                unwind,
                &mut worklist,
                &mut returns,
                &mut faults,
                &mut unwinds,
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
            _ => ctx.program.functions[cur_fn as usize].code[cur_pc as usize],
        };
        state.frames[f_idx].pc += 1;

        match op {
            Op::Number(at) => {
                let lit = smt_real_literal(ctx.program.numbers[at as usize]);
                state.frames[f_idx].stack.push(SymVal::Num(lit));
                worklist.push(state);
            }
            Op::Text(at) => {
                let lit = smt_string_literal(&ctx.program.texts[at as usize]);
                state.frames[f_idx].stack.push(SymVal::Str(lit));
                worklist.push(state);
            }
            Op::Undefined => {
                state.frames[f_idx].stack.push(SymVal::Undefined);
                worklist.push(state);
            }
            Op::Null => {
                state.frames[f_idx].stack.push(SymVal::Null);
                worklist.push(state);
            }
            Op::True => {
                state.frames[f_idx]
                    .stack
                    .push(SymVal::Bool("true".to_string()));
                worklist.push(state);
            }
            Op::False => {
                state.frames[f_idx]
                    .stack
                    .push(SymVal::Bool("false".to_string()));
                worklist.push(state);
            }
            Op::Load(slot) => {
                let v = state.frames[f_idx].slots[slot as usize].clone();
                state.frames[f_idx].stack.push(v);
                worklist.push(state);
            }
            Op::Store(slot) => {
                let v = state.frames[f_idx].stack.pop().unwrap();
                state.frames[f_idx].slots[slot as usize] = v;
                worklist.push(state);
            }
            Op::Pop => {
                state.frames[f_idx].stack.pop();
                worklist.push(state);
            }
            Op::Object(shape) => {
                let keys = &ctx.program.shapes[shape as usize];
                let mut fields = BTreeMap::new();
                let mut popped = Vec::with_capacity(keys.len());
                for _ in 0..keys.len() {
                    popped.push(state.frames[f_idx].stack.pop().unwrap());
                }
                popped.reverse();
                for (&k, v) in keys.iter().zip(popped) {
                    fields.insert(k, SymField::definite(v));
                }
                let oid = state.heap.alloc_obj(fields);
                state.frames[f_idx].stack.push(SymVal::Obj(oid));
                worklist.push(state);
            }
            Op::Array(len) => {
                let n = len as usize;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(state.frames[f_idx].stack.pop().unwrap());
                }
                items.reverse();
                let aid = state.heap.alloc_arr(SymArr::Exact(items));
                state.frames[f_idx].stack.push(SymVal::Arr(aid));
                worklist.push(state);
            }
            Op::NewMap(argc) => {
                step_new_map(
                    ctx,
                    state,
                    f_idx,
                    cur_fn,
                    cur_pc,
                    argc,
                    &mut worklist,
                    &mut faults,
                    &mut unwinds,
                );
            }
            Op::Get(key) => {
                let target = state.frames[f_idx].stack.pop().unwrap();
                for (cs, leaf) in flatten_choices(&target) {
                    let mut st = state.clone();
                    if !push_conds(&mut st.conds, &cs) {
                        continue;
                    }
                    match leaf {
                        SymVal::Null | SymVal::Undefined => faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Error,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        }),
                        SymVal::Obj(oid) => {
                            let val = st.heap.objs[oid]
                                .get(&key)
                                .map_or(SymVal::Undefined, SymField::get_val);
                            st.frames[f_idx].stack.push(val);
                            worklist.push(st);
                        }
                        _ => {
                            st.frames[f_idx].stack.push(SymVal::Undefined);
                            worklist.push(st);
                        }
                    }
                }
            }
            Op::Length => {
                step_length(
                    ctx.program,
                    state,
                    f_idx,
                    cur_fn,
                    cur_pc,
                    &mut worklist,
                    &mut faults,
                );
            }
            Op::Size => {
                step_size(
                    ctx,
                    state,
                    f_idx,
                    cur_fn,
                    cur_pc,
                    &mut worklist,
                    &mut faults,
                );
            }
            Op::Set(key) => {
                let val = state.frames[f_idx].stack.pop().unwrap();
                let target = state.frames[f_idx].stack.pop().unwrap();
                for (cs, leaf) in flatten_choices(&target) {
                    let mut st = state.clone();
                    if !push_conds(&mut st.conds, &cs) {
                        continue;
                    }
                    match leaf {
                        SymVal::Obj(oid) => {
                            st.heap.objs[oid].insert(key, SymField::definite(val.clone()));
                            worklist.push(st);
                        }
                        SymVal::Arr(_) | SymVal::Map(_) => faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Unsupported,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        }),
                        _ => faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Error,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        }),
                    }
                }
            }
            Op::Index => {
                let idx_val = state.frames[f_idx].stack.pop().unwrap();
                let arr_val = state.frames[f_idx].stack.pop().unwrap();
                step_index(
                    ctx,
                    state,
                    f_idx,
                    cur_fn,
                    cur_pc,
                    &arr_val,
                    &idx_val,
                    &mut worklist,
                    &mut faults,
                );
            }
            Op::SetIndex => {
                let val = state.frames[f_idx].stack.pop().unwrap();
                let idx_val = state.frames[f_idx].stack.pop().unwrap();
                let arr_val = state.frames[f_idx].stack.pop().unwrap();
                step_set_index(
                    state,
                    cur_fn,
                    cur_pc,
                    ctx.program,
                    &arr_val,
                    &idx_val,
                    val,
                    &mut worklist,
                    &mut faults,
                );
            }
            Op::Receiver => {
                let top = state.frames[f_idx].stack.last().unwrap().clone();
                for (cs, leaf) in flatten_choices(&top) {
                    let mut st = state.clone();
                    if !push_conds(&mut st.conds, &cs) {
                        continue;
                    }
                    if matches!(leaf, SymVal::Null | SymVal::Undefined) {
                        faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Error,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        });
                    } else {
                        *st.frames[f_idx].stack.last_mut().unwrap() = leaf;
                        worklist.push(st);
                    }
                }
            }
            Op::Push => {
                let item = state.frames[f_idx].stack.pop().unwrap();
                let arr_val = state.frames[f_idx].stack.pop().unwrap();
                for (cs, leaf) in flatten_choices(&arr_val) {
                    let mut st = state.clone();
                    if !push_conds(&mut st.conds, &cs) {
                        continue;
                    }
                    if let SymVal::Arr(aid) = leaf {
                        let new_len = match &mut st.heap.arrays[aid] {
                            SymArr::Exact(items) => {
                                items.push(item.clone());
                                smt_real_literal(items.len() as f64)
                            }
                            SymArr::Symbolic {
                                len_var, pushed, ..
                            } => {
                                pushed.push(item.clone());
                                format!("(num-finite (+ (to_real {len_var}) {}.0))", pushed.len())
                            }
                        };
                        st.frames[f_idx].stack.push(SymVal::Num(new_len));
                        worklist.push(st);
                    } else {
                        faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Error,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        });
                    }
                }
            }
            Op::Builtin(b, argc) => {
                step_builtin(
                    ctx,
                    state,
                    f_idx,
                    cur_fn,
                    cur_pc,
                    b,
                    argc,
                    &mut worklist,
                    &mut faults,
                    &mut unwinds,
                );
            }
            Op::Call(callee) => {
                let params = ctx.program.functions[callee as usize].params as usize;
                let mut call_args = Vec::with_capacity(params);
                for _ in 0..params {
                    call_args.push(state.frames[f_idx].stack.pop().unwrap());
                }
                call_args.reverse();
                if state.frames.len() > unwind {
                    unwinds.push(UnwindPath {
                        conds: state.conds,
                        location: format_loc(ctx.program, cur_fn, cur_pc),
                    });
                } else {
                    state
                        .frames
                        .push(make_entry_frame(ctx.program, callee, &call_args));
                    worklist.push(state);
                }
            }
            Op::Return => {
                let mut popped = state.frames.pop().unwrap();
                let ret = popped.stack.pop().unwrap();
                maybe_resume_await(ctx, &state, &popped, cur_fn, cur_pc, is_dry, &mut worklist);
                if let RunMode::LoopBody { target_depth, .. } = mode
                    && state.frames.len() < target_depth
                {
                    if let Some(caller) = state.frames.last_mut() {
                        caller.stack.push(ret);
                        caller_returns.push(state);
                    } else {
                        paths_checked += 1;
                        returns.push((state.conds, state.heap, ret));
                    }
                } else if let Some(caller) = state.frames.last_mut() {
                    caller.stack.push(ret);
                    worklist.push(state);
                } else {
                    paths_checked += 1;
                    returns.push((state.conds, state.heap, ret));
                }
            }
            Op::Jump(to) => {
                if to <= cur_pc {
                    let hits = state.back_edges.entry((cur_fn, to)).or_insert(0);
                    *hits += 1;
                    if *hits > unwind {
                        unwinds.push(UnwindPath {
                            conds: state.conds,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        });
                        continue;
                    }
                }
                state.frames[f_idx].pc = to;
                worklist.push(state);
            }
            Op::JumpIfNot(to) => {
                step_jump_if_not(
                    ctx.program,
                    state,
                    f_idx,
                    cur_fn,
                    cur_pc,
                    to,
                    unwind,
                    &mut worklist,
                    &mut unwinds,
                );
            }
            Op::And(to) | Op::Or(to) => {
                step_short_circuit(
                    ctx.program,
                    state,
                    f_idx,
                    cur_fn,
                    cur_pc,
                    op,
                    to,
                    unwind,
                    &mut worklist,
                    &mut unwinds,
                );
            }
            Op::Not => {
                let val = state.frames[f_idx].stack.pop().unwrap();
                for (cs, leaf) in flatten_choices(&val) {
                    let mut st = state.clone();
                    if !push_conds(&mut st.conds, &cs) {
                        continue;
                    }
                    st.frames[f_idx]
                        .stack
                        .push(SymVal::Bool(smt_not(&sym_truthy(&leaf))));
                    worklist.push(st);
                }
            }
            Op::Neg => {
                let val = state.frames[f_idx].stack.pop().unwrap();
                for (cs, leaf) in flatten_choices(&val) {
                    let mut st = state.clone();
                    if !push_conds(&mut st.conds, &cs) {
                        continue;
                    }
                    if let SymVal::Num(n) = leaf {
                        let expr = match parse_const_finite(&n) {
                            Some(f) => smt_real_literal(-f),
                            None => format!("(num-neg {n})"),
                        };
                        st.frames[f_idx].stack.push(SymVal::Num(expr));
                        worklist.push(st);
                    } else {
                        faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Unsupported,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        });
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
            | Op::Ne => {
                step_binary(
                    ctx,
                    state,
                    f_idx,
                    cur_fn,
                    cur_pc,
                    op,
                    &mut worklist,
                    &mut faults,
                );
            }
        }
    }

    ExecSummary {
        returns,
        faults,
        unwinds,
        back_edges,
        exits,
        caller_returns,
        paths_checked,
    }
}

#[allow(clippy::too_many_arguments)]
fn step_jump_if_not(
    program: &Program,
    mut state: PathState,
    f_idx: usize,
    cur_fn: u32,
    cur_pc: u32,
    to: u32,
    unwind: usize,
    worklist: &mut Vec<PathState>,
    unwinds: &mut Vec<UnwindPath>,
) {
    let test = state.frames[f_idx].stack.pop().unwrap();
    for (cs, leaf) in flatten_choices(&test) {
        let mut base_st = state.clone();
        if !push_conds(&mut base_st.conds, &cs) {
            continue;
        }
        let cond = sym_truthy(&leaf);
        let neg = smt_not(&cond);
        if cond != "false" {
            let mut t_st = base_st.clone();
            if push_conds(&mut t_st.conds, &[cond]) {
                worklist.push(t_st);
            }
        }
        if neg != "false" {
            let mut f_st = base_st;
            if push_conds(&mut f_st.conds, &[neg]) {
                if to <= cur_pc {
                    let hits = f_st.back_edges.entry((cur_fn, to)).or_insert(0);
                    *hits += 1;
                    if *hits > unwind {
                        unwinds.push(UnwindPath {
                            conds: f_st.conds,
                            location: format_loc(program, cur_fn, cur_pc),
                        });
                        continue;
                    }
                }
                f_st.frames[f_idx].pc = to;
                worklist.push(f_st);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_short_circuit(
    program: &Program,
    state: PathState,
    f_idx: usize,
    cur_fn: u32,
    cur_pc: u32,
    op: Op,
    to: u32,
    unwind: usize,
    worklist: &mut Vec<PathState>,
    unwinds: &mut Vec<UnwindPath>,
) {
    let is_or = matches!(op, Op::Or(_));
    let peeked = state.frames[f_idx].stack.last().unwrap().clone();
    for (cs, leaf) in flatten_choices(&peeked) {
        let mut base_st = state.clone();
        if !push_conds(&mut base_st.conds, &cs) {
            continue;
        }
        let truth = sym_truthy(&leaf);
        let (jump_cond, fall_cond) = if is_or {
            (truth.clone(), smt_not(&truth))
        } else {
            (smt_not(&truth), truth)
        };
        if jump_cond != "false" {
            let mut j_st = base_st.clone();
            if push_conds(&mut j_st.conds, &[jump_cond]) {
                if let Some(top) = j_st.frames[f_idx].stack.last_mut() {
                    *top = match &leaf {
                        SymVal::Bool(_) => SymVal::Bool(is_or.to_string()),
                        _ => leaf.clone(),
                    };
                }
                if to <= cur_pc {
                    let hits = j_st.back_edges.entry((cur_fn, to)).or_insert(0);
                    *hits += 1;
                    if *hits > unwind {
                        unwinds.push(UnwindPath {
                            conds: j_st.conds,
                            location: format_loc(program, cur_fn, cur_pc),
                        });
                    } else {
                        j_st.frames[f_idx].pc = to;
                        worklist.push(j_st);
                    }
                } else {
                    j_st.frames[f_idx].pc = to;
                    worklist.push(j_st);
                }
            }
        }
        if fall_cond != "false" {
            let mut f_st = base_st;
            if push_conds(&mut f_st.conds, &[fall_cond]) {
                f_st.frames[f_idx].stack.pop();
                worklist.push(f_st);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_binary(
    ctx: &mut SymCtx<'_>,
    mut state: PathState,
    f_idx: usize,
    cur_fn: u32,
    cur_pc: u32,
    op: Op,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    let b_raw = state.frames[f_idx].stack.pop().unwrap();
    let a_raw = state.frames[f_idx].stack.pop().unwrap();
    for (cs_a, a) in flatten_choices(&a_raw) {
        let mut st_a = state.clone();
        if !push_conds(&mut st_a.conds, &cs_a) {
            continue;
        }
        for (cs_b, b) in flatten_choices(&b_raw) {
            let mut st = st_a.clone();
            if !push_conds(&mut st.conds, &cs_b) {
                continue;
            }
            match op {
                Op::Eq | Op::Ne => {
                    let eq = sym_equal(&a, &b);
                    let out = if op == Op::Eq { eq } else { smt_not(&eq) };
                    st.frames[f_idx].stack.push(SymVal::Bool(out));
                    worklist.push(st);
                }
                Op::Add => match (&a, &b) {
                    (SymVal::Num(x), SymVal::Num(y)) => {
                        let expr = sym_add(ctx, x, y);
                        st.frames[f_idx].stack.push(SymVal::Num(expr));
                        worklist.push(st);
                    }
                    (SymVal::Str(x), SymVal::Str(y)) => {
                        st.frames[f_idx]
                            .stack
                            .push(SymVal::Str(format!("(str.++ {x} {y})")));
                        worklist.push(st);
                    }
                    (SymVal::Str(x), SymVal::Num(y)) => {
                        let ys = num_to_smt_str(ctx, y);
                        st.frames[f_idx]
                            .stack
                            .push(SymVal::Str(format!("(str.++ {x} {ys})")));
                        worklist.push(st);
                    }
                    (SymVal::Num(x), SymVal::Str(y)) => {
                        let xs = num_to_smt_str(ctx, x);
                        st.frames[f_idx]
                            .stack
                            .push(SymVal::Str(format!("(str.++ {xs} {y})")));
                        worklist.push(st);
                    }
                    _ => faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Unsupported,
                        location: format_loc(ctx.program, cur_fn, cur_pc),
                    }),
                },
                Op::Sub | Op::Mul | Op::Div | Op::Rem => match (&a, &b) {
                    (SymVal::Num(x), SymVal::Num(y)) => {
                        let expr = match (op, parse_const_finite(x), parse_const_finite(y)) {
                            (Op::Div, Some(fx), Some(fy)) => smt_real_literal(fx / fy),
                            (Op::Rem, Some(fx), Some(fy)) => smt_real_literal(fx % fy),
                            (Op::Sub, _, _) => sym_sub(ctx, x, y),
                            (Op::Mul, _, _) => sym_mul(ctx, x, y),
                            (Op::Div, _, _) => format!("(num-div {x} {y})"),
                            (Op::Rem, _, _) => sym_rem(ctx, x, y),
                            _ => unreachable!(),
                        };
                        st.frames[f_idx].stack.push(SymVal::Num(expr));
                        worklist.push(st);
                    }
                    _ => faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Unsupported,
                        location: format_loc(ctx.program, cur_fn, cur_pc),
                    }),
                },
                Op::Lt | Op::Le | Op::Gt | Op::Ge => match (&a, &b) {
                    (SymVal::Num(x), SymVal::Num(y)) => {
                        let max_y = y
                            .strip_prefix("(num-finite (to_real ")
                            .and_then(|r| r.strip_suffix("))"))
                            .and_then(|v| ctx.max_int_bounds.get(v))
                            .copied();
                        let expr = match (op, parse_const_finite(x), parse_const_finite(y), max_y) {
                            (Op::Lt, Some(fx), Some(fy), _) => (fx < fy).to_string(),
                            (Op::Le, Some(fx), Some(fy), _) => (fx <= fy).to_string(),
                            (Op::Gt, Some(fx), Some(fy), _) => (fx > fy).to_string(),
                            (Op::Ge, Some(fx), Some(fy), _) => (fx >= fy).to_string(),
                            (Op::Lt, Some(fx), None, Some(my)) if fx >= my as f64 => {
                                "false".to_string()
                            }
                            (Op::Le, Some(fx), None, Some(my)) if fx > my as f64 => {
                                "false".to_string()
                            }
                            (Op::Ge, Some(fx), None, Some(my)) if fx >= my as f64 => {
                                "true".to_string()
                            }
                            (Op::Gt, Some(fx), None, Some(my)) if fx > my as f64 => {
                                "true".to_string()
                            }
                            (Op::Lt, _, _, _) => format!("(num-lt {x} {y})"),
                            (Op::Le, _, _, _) => format!("(num-le {x} {y})"),
                            (Op::Gt, _, _, _) => format!("(num-gt {x} {y})"),
                            (Op::Ge, _, _, _) => format!("(num-ge {x} {y})"),
                            _ => unreachable!(),
                        };
                        st.frames[f_idx].stack.push(SymVal::Bool(expr));
                        worklist.push(st);
                    }
                    (SymVal::Str(x), SymVal::Str(y)) => {
                        let expr = match op {
                            Op::Lt => format!("(str.< {x} {y})"),
                            Op::Le => format!("(str.<= {x} {y})"),
                            Op::Gt => format!("(str.< {y} {x})"),
                            Op::Ge => format!("(str.<= {y} {x})"),
                            _ => unreachable!(),
                        };
                        st.frames[f_idx].stack.push(SymVal::Bool(expr));
                        worklist.push(st);
                    }
                    _ => faults.push(FaultPath {
                        conds: st.conds,
                        reason: End::Unsupported,
                        location: format_loc(ctx.program, cur_fn, cur_pc),
                    }),
                },
                _ => unreachable!(),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_index(
    ctx: &mut SymCtx<'_>,
    state: PathState,
    f_idx: usize,
    cur_fn: u32,
    cur_pc: u32,
    arr_val: &SymVal,
    idx_val: &SymVal,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    for (cs_a, a) in flatten_choices(arr_val) {
        let mut st_a = state.clone();
        if !push_conds(&mut st_a.conds, &cs_a) {
            continue;
        }
        match a {
            SymVal::Null | SymVal::Undefined => faults.push(FaultPath {
                conds: st_a.conds,
                reason: End::Error,
                location: format_loc(ctx.program, cur_fn, cur_pc),
            }),
            SymVal::Arr(aid) => {
                for (cs_i, idx) in flatten_choices(idx_val) {
                    let mut st = st_a.clone();
                    if !push_conds(&mut st.conds, &cs_i) {
                        continue;
                    }
                    let SymVal::Num(n_expr) = idx else {
                        faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Unsupported,
                            location: format_loc(ctx.program, cur_fn, cur_pc),
                        });
                        continue;
                    };
                    let const_idx = parse_const_index(&n_expr);
                    if const_idx.is_none() {
                        let valid_idx = format!("(is-valid-index {n_expr})");
                        let mut bad_st = st.clone();
                        if push_conds(&mut bad_st.conds, &[smt_not(&valid_idx)]) {
                            faults.push(FaultPath {
                                conds: bad_st.conds,
                                reason: End::Unsupported,
                                location: format_loc(ctx.program, cur_fn, cur_pc),
                            });
                        }
                        if !push_conds(&mut st.conds, &[valid_idx]) {
                            continue;
                        }
                    }
                    let res = match st.heap.arrays[aid].clone() {
                        SymArr::Exact(items) => match const_idx {
                            Some(k) => items.get(k).cloned().unwrap_or(SymVal::Undefined),
                            None => {
                                let mut acc = SymVal::Undefined;
                                for (pos, item) in items.into_iter().enumerate().rev() {
                                    acc = SymVal::Choice {
                                        cond: format!("(= (nval {n_expr}) {pos}.0)"),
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
                            writes,
                            pushed,
                        } => {
                            let idx_int = match const_idx {
                                Some(k) => k.to_string(),
                                None => format!("(to_int (nval {n_expr}))"),
                            };
                            let mut in_base =
                                ctx.symbolic_array_elem(aid, &origin, &idx_int, &mut st.heap);
                            for (wi, wv) in writes {
                                in_base = SymVal::Choice {
                                    cond: format!("(= {idx_int} {wi})"),
                                    then_val: Box::new(wv),
                                    else_val: Box::new(in_base),
                                };
                            }
                            let mut tail = SymVal::Undefined;
                            for (pi, pv) in pushed.into_iter().enumerate().rev() {
                                tail = SymVal::Choice {
                                    cond: format!("(= {idx_int} (+ {len_var} {pi}))"),
                                    then_val: Box::new(pv),
                                    else_val: Box::new(tail),
                                };
                            }
                            SymVal::Choice {
                                cond: format!("(< {idx_int} {len_var})"),
                                then_val: Box::new(in_base),
                                else_val: Box::new(tail),
                            }
                        }
                    };
                    st.frames[f_idx].stack.push(res);
                    worklist.push(st);
                }
            }
            _ => faults.push(FaultPath {
                conds: st_a.conds,
                reason: End::Unsupported,
                location: format_loc(ctx.program, cur_fn, cur_pc),
            }),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_set_index(
    state: PathState,
    cur_fn: u32,
    cur_pc: u32,
    program: &Program,
    arr_val: &SymVal,
    idx_val: &SymVal,
    val: SymVal,
    worklist: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    for (cs_a, a) in flatten_choices(arr_val) {
        let mut st_a = state.clone();
        if !push_conds(&mut st_a.conds, &cs_a) {
            continue;
        }
        match a {
            SymVal::Null
            | SymVal::Undefined
            | SymVal::Num(_)
            | SymVal::Bool(_)
            | SymVal::Str(_) => {
                faults.push(FaultPath {
                    conds: st_a.conds,
                    reason: End::Error,
                    location: format_loc(program, cur_fn, cur_pc),
                });
            }
            SymVal::Arr(aid) => {
                for (cs_i, idx) in flatten_choices(idx_val) {
                    let mut st = st_a.clone();
                    if !push_conds(&mut st.conds, &cs_i) {
                        continue;
                    }
                    let SymVal::Num(n_expr) = idx else {
                        faults.push(FaultPath {
                            conds: st.conds,
                            reason: End::Unsupported,
                            location: format_loc(program, cur_fn, cur_pc),
                        });
                        continue;
                    };
                    let const_idx = parse_const_index(&n_expr);
                    if const_idx.is_none() {
                        let valid_idx = format!("(is-valid-index {n_expr})");
                        let mut bad_idx = st.clone();
                        if push_conds(&mut bad_idx.conds, &[smt_not(&valid_idx)]) {
                            faults.push(FaultPath {
                                conds: bad_idx.conds,
                                reason: End::Unsupported,
                                location: format_loc(program, cur_fn, cur_pc),
                            });
                        }
                        if !push_conds(&mut st.conds, &[valid_idx]) {
                            continue;
                        }
                    }
                    match st.heap.arrays[aid].clone() {
                        SymArr::Exact(mut items) => {
                            if let Some(k) = const_idx {
                                if k < items.len() {
                                    items[k] = val.clone();
                                    st.heap.arrays[aid] = SymArr::Exact(items);
                                    worklist.push(st);
                                } else if k == items.len() {
                                    items.push(val.clone());
                                    st.heap.arrays[aid] = SymArr::Exact(items);
                                    worklist.push(st);
                                } else {
                                    faults.push(FaultPath {
                                        conds: st.conds,
                                        reason: End::Unsupported,
                                        location: format_loc(program, cur_fn, cur_pc),
                                    });
                                }
                                continue;
                            }
                            let len = items.len();
                            let gt_len = format!("(> (nval {n_expr}) {len}.0)");
                            let mut oob = st.clone();
                            if push_conds(&mut oob.conds, std::slice::from_ref(&gt_len)) {
                                faults.push(FaultPath {
                                    conds: oob.conds,
                                    reason: End::Unsupported,
                                    location: format_loc(program, cur_fn, cur_pc),
                                });
                            }
                            let mut eq_st = st.clone();
                            if push_conds(
                                &mut eq_st.conds,
                                &[format!("(= (nval {n_expr}) {len}.0)")],
                            ) {
                                let mut grown = items.clone();
                                grown.push(val.clone());
                                eq_st.heap.arrays[aid] = SymArr::Exact(grown);
                                worklist.push(eq_st);
                            }
                            if push_conds(&mut st.conds, &[format!("(< (nval {n_expr}) {len}.0)")])
                            {
                                for (pos, item) in items.iter_mut().enumerate() {
                                    let prev = item.clone();
                                    *item = SymVal::Choice {
                                        cond: format!("(= (nval {n_expr}) {pos}.0)"),
                                        then_val: Box::new(val.clone()),
                                        else_val: Box::new(prev),
                                    };
                                }
                                st.heap.arrays[aid] = SymArr::Exact(items);
                                worklist.push(st);
                            }
                        }
                        SymArr::Symbolic {
                            len_var,
                            origin,
                            mut writes,
                            mut pushed,
                        } => {
                            let total = format!("(+ {len_var} {})", pushed.len());
                            let idx_int = match const_idx {
                                Some(k) => k.to_string(),
                                None => format!("(to_int (nval {n_expr}))"),
                            };
                            let mut oob = st.clone();
                            if push_conds(&mut oob.conds, &[format!("(> {idx_int} {total})")]) {
                                faults.push(FaultPath {
                                    conds: oob.conds,
                                    reason: End::Unsupported,
                                    location: format_loc(program, cur_fn, cur_pc),
                                });
                            }
                            let mut eq_st = st.clone();
                            if push_conds(&mut eq_st.conds, &[format!("(= {idx_int} {total})")]) {
                                let mut p2 = pushed.clone();
                                p2.push(val.clone());
                                eq_st.heap.arrays[aid] = SymArr::Symbolic {
                                    len_var: len_var.clone(),
                                    origin: origin.clone(),
                                    writes: writes.clone(),
                                    pushed: p2,
                                };
                                worklist.push(eq_st);
                            }
                            if push_conds(&mut st.conds, &[format!("(< {idx_int} {len_var})")]) {
                                writes.push((idx_int, val.clone()));
                                st.heap.arrays[aid] = SymArr::Symbolic {
                                    len_var,
                                    origin,
                                    writes,
                                    pushed: std::mem::take(&mut pushed),
                                };
                                worklist.push(st);
                            }
                        }
                    }
                }
            }
            _ => faults.push(FaultPath {
                conds: st_a.conds,
                reason: End::Unsupported,
                location: format_loc(program, cur_fn, cur_pc),
            }),
        }
    }
}
