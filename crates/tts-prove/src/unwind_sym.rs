//! Shared symbolic execution state, unwinding queues, and value predicates (`contract.md` §3.5, §10.2).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use tts_kernel::End;
use tts_kernel::bytecode::{Function as BcFunction, Program};
use tts_kernel::names::{MESSAGE, NAME, Names};

use super::domain::SymCtx;
use super::smt::{index_eq, parse_const_finite, push_conds, smt_and_all, smt_not, smt_or_all};
use super::types::{ElemOrigin, ProveEnv, SymArr, SymField, SymHeap, SymVal};

pub(crate) fn format_loc(program: &Program, fn_id: u32, pc: u32) -> String {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    pub fn_id: u32,
    pub pc: u32,
    pub slots: Vec<SymVal>,
    pub stack: Vec<SymVal>,
}

#[derive(Clone, Debug)]
pub(crate) struct PathState {
    pub frames: Vec<Frame>,
    pub heap: SymHeap,
    pub conds: Vec<String>,
    pub back_edges: HashMap<(u32, u32), usize>,
    pub inducted_pcs: BTreeSet<(u32, u32)>,
}

impl PathState {
    pub(crate) fn push_cond(&mut self, cond: String) -> bool {
        push_conds(&mut self.conds, &[cond])
    }

    pub(crate) fn forked_with(&self, cond: String) -> Option<Self> {
        let mut next = self.clone();
        next.push_cond(cond).then_some(next)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum RunMode<'f> {
    Normal,
    CustomFn(&'f BcFunction),
    LoopBody {
        target_depth: usize,
        fn_id: u32,
        head_pc: u32,
        exit_pc: u32,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct FaultPath {
    pub conds: Vec<String>,
    pub reason: End,
    pub location: String,
}

#[derive(Clone, Debug)]
pub(crate) struct UnwindPath {
    pub conds: Vec<String>,
    pub location: String,
}

#[derive(Default)]
pub(crate) struct ExecSummary {
    pub returns: Vec<(Vec<String>, SymHeap, SymVal)>,
    pub faults: Vec<FaultPath>,
    pub unwinds: Vec<UnwindPath>,
    pub back_edges: Vec<PathState>,
    pub exits: Vec<PathState>,
    pub caller_returns: Vec<PathState>,
    pub paths_checked: usize,
}

impl ExecSummary {
    pub(crate) fn absorb(
        &mut self,
        other: Self,
        include_exits: bool,
        worklist: &mut Vec<PathState>,
    ) {
        self.faults.extend(other.faults);
        self.unwinds.extend(other.unwinds);
        self.returns.extend(other.returns);
        worklist.extend(other.caller_returns);
        if include_exits {
            worklist.extend(other.exits);
        }
    }
}

pub(crate) fn pop_n(stack: &mut Vec<SymVal>, n: usize) -> Vec<SymVal> {
    let at = stack.len() - n;
    stack.split_off(at)
}

pub(crate) fn make_custom_frame(func: &BcFunction, args: &[SymVal]) -> Frame {
    make_frame_slots(u32::MAX, func.slots, func.params, args)
}

pub(crate) fn make_entry_frame(program: &Program, fn_id: u32, args: &[SymVal]) -> Frame {
    let f = &program.functions[fn_id as usize];
    make_frame_slots(fn_id, f.slots, f.params, args)
}

fn make_frame_slots(fn_id: u32, slot_count: u32, param_count: u32, args: &[SymVal]) -> Frame {
    let mut slots = vec![SymVal::Undefined; slot_count as usize];
    for (i, a) in args.iter().take(param_count as usize).enumerate() {
        slots[i] = a.clone();
    }
    Frame {
        fn_id,
        pc: 0,
        slots,
        stack: Vec::new(),
    }
}

pub(crate) fn flatten_choices(val: &SymVal) -> Vec<(Vec<String>, SymVal)> {
    match val {
        SymVal::Choice {
            cond,
            then_val,
            else_val,
        } => {
            let mut out = Vec::new();
            let neg = smt_not(cond);
            for (c, branch) in [(cond.as_str(), &**then_val), (neg.as_str(), &**else_val)] {
                if c != "false" {
                    for (mut cs, v) in flatten_choices(branch) {
                        if c != "true" {
                            cs.insert(0, c.to_string());
                        }
                        out.push((cs, v));
                    }
                }
            }
            out
        }
        leaf => vec![(Vec::new(), leaf.clone())],
    }
}

pub(crate) fn returns_true_smt(returns: &[(Vec<String>, SymHeap, SymVal)]) -> String {
    let mut disj = Vec::new();
    for (rc, _, rv) in returns {
        for (cs, leaf) in flatten_choices(rv) {
            if let SymVal::Bool(b) = leaf {
                let mut conj = rc.clone();
                if push_conds(&mut conj, &cs) && push_conds(&mut conj, &[b]) {
                    disj.push(smt_and_all(&conj));
                }
            }
        }
    }
    smt_or_all(&disj)
}

pub(crate) fn branch_choices(base: &PathState, val: &SymVal) -> Vec<(PathState, SymVal)> {
    flatten_choices(val)
        .into_iter()
        .filter_map(|(cs, leaf)| {
            let mut st = base.clone();
            push_conds(&mut st.conds, &cs).then_some((st, leaf))
        })
        .collect()
}

pub(crate) fn sym_truthy(val: &SymVal) -> String {
    match val {
        SymVal::Undefined | SymVal::Null => "false".to_string(),
        SymVal::Bool(b) => b.clone(),
        SymVal::Obj(_) | SymVal::Arr(_) | SymVal::Map(_) | SymVal::Set(_) => "true".to_string(),
        SymVal::Str(s) => {
            if s == "\"\"" {
                "false".to_string()
            } else if s.starts_with('"') && s.ends_with('"') && s.len() > 2 {
                "true".to_string()
            } else {
                format!("(not (= {s} \"\"))")
            }
        }
        SymVal::Num(n) => {
            if n == "num-nan" {
                "false".to_string()
            } else if let Some(f) = parse_const_finite(n) {
                (f != 0.0).to_string()
            } else {
                format!("(num-truthy {n})")
            }
        }
        SymVal::Choice { .. } => unreachable!("flattened before sym_truthy"),
    }
}

pub(crate) fn sym_equal(a: &SymVal, b: &SymVal) -> String {
    let rem1_int = |z: &str, rem: &str| {
        (parse_const_finite(z) == Some(0.0))
            .then(|| rem.strip_prefix("(num-rem1 ")?.strip_suffix(')'))
            .flatten()
            .map(|inner| format!("(num-is-int {inner})"))
    };
    match (a, b) {
        (SymVal::Undefined, SymVal::Undefined) | (SymVal::Null, SymVal::Null) => "true".to_string(),
        (SymVal::Obj(x), SymVal::Obj(y))
        | (SymVal::Arr(x), SymVal::Arr(y))
        | (SymVal::Map(x), SymVal::Map(y))
        | (SymVal::Set(x), SymVal::Set(y)) => (x == y).to_string(),
        (SymVal::Bool(x), SymVal::Bool(y)) => {
            if x == y {
                "true".to_string()
            } else if (x == "true" && y == "false") || (x == "false" && y == "true") {
                "false".to_string()
            } else {
                format!("(= {x} {y})")
            }
        }
        (SymVal::Str(x), SymVal::Str(y)) => {
            if x == y {
                "true".to_string()
            } else if x.starts_with('"') && y.starts_with('"') {
                "false".to_string()
            } else {
                format!("(= {x} {y})")
            }
        }
        (SymVal::Num(x), SymVal::Num(y)) => {
            if x == "num-nan" || y == "num-nan" {
                "false".to_string()
            } else if let Some(s) = rem1_int(y, x).or_else(|| rem1_int(x, y)) {
                s
            } else if let (Some(fx), Some(fy)) = (parse_const_finite(x), parse_const_finite(y)) {
                (fx == fy).to_string()
            } else {
                format!("(num-eq {x} {y})")
            }
        }
        _ => "false".to_string(),
    }
}

pub(crate) fn alloc_bounded_arr(
    ctx: &mut SymCtx<'_>,
    heap: &mut SymHeap,
    prefix: &str,
    max_expr: Option<&str>,
    origin: ElemOrigin,
) -> usize {
    let lv = ctx.fresh_decl(prefix, "Int");
    match max_expr {
        Some(mx) => ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} {mx}))")),
        None => ctx.assert_global(&format!("(>= {lv} 0)")),
    }
    heap.alloc_arr(SymArr::symbolic(lv, origin))
}

pub(crate) fn fold_val_choices(
    ctx: &mut SymCtx<'_>,
    prefix: &str,
    variants: Vec<SymVal>,
) -> SymVal {
    ctx.fold_choices(prefix, variants)
}

pub(crate) struct StepQueues<'a, 'p, 'f> {
    pub env: ProveEnv<'p>,
    pub cur_fn: u32,
    pub cur_pc: u32,
    pub mode: RunMode<'f>,
    pub worklist: &'a mut Vec<PathState>,
    pub faults: &'a mut Vec<FaultPath>,
    pub unwinds: &'a mut Vec<UnwindPath>,
    pub exits: &'a mut Vec<PathState>,
    pub caller_returns: &'a mut Vec<PathState>,
}

impl StepQueues<'_, '_, '_> {
    pub(crate) fn loc(&self) -> String {
        format_loc(self.env.program, self.cur_fn, self.cur_pc)
    }

    pub(crate) fn push_val(&mut self, mut st: PathState, f_idx: usize, val: SymVal) {
        st.frames[f_idx].stack.push(val);
        self.worklist.push(st);
    }

    pub(crate) fn push_fault(&mut self, conds: Vec<String>, reason: End) {
        self.faults.push(FaultPath {
            conds,
            reason,
            location: self.loc(),
        });
    }

    pub(crate) fn catchable_error(&mut self, mut state: PathState) {
        if find_covering_handler(self.env.program, self.mode, &state.frames, self.cur_pc).is_some()
        {
            let err_val = alloc_runtime_error_sym(&mut state.heap);
            self.unwind(state, err_val);
        } else {
            self.push_fault(state.conds, End::Error);
        }
    }

    pub(crate) fn unsupported(&mut self, state: PathState) {
        self.push_fault(state.conds, End::Unsupported);
    }

    pub(crate) fn push_unwind(&mut self, conds: Vec<String>) {
        self.unwinds.push(UnwindPath {
            conds,
            location: self.loc(),
        });
    }

    pub(crate) fn unwind(&mut self, mut state: PathState, thrown: SymVal) {
        let Some((frame_idx, h)) =
            find_covering_handler(self.env.program, self.mode, &state.frames, self.cur_pc)
        else {
            return self.push_fault(state.conds, End::Error);
        };
        let (stack_depth, target) = (h.stack_depth as usize, h.target);
        state.frames.truncate(frame_idx + 1);
        let frame = &mut state.frames[frame_idx];
        let cur_fn_id = frame.fn_id;
        frame.stack.truncate(stack_depth);
        frame.stack.push(thrown);
        frame.pc = target;
        if let RunMode::LoopBody {
            target_depth,
            fn_id,
            head_pc,
            exit_pc,
            ..
        } = self.mode
        {
            if state.frames.len() < target_depth {
                return self.caller_returns.push(state);
            }
            if state.frames.len() == target_depth
                && cur_fn_id == fn_id
                && !(head_pc..exit_pc).contains(&target)
            {
                return self.exits.push(state);
            }
        }
        self.worklist.push(state);
    }

    pub(crate) fn jump_to(&mut self, mut st: PathState, f_idx: usize, to: u32, unwind: usize) {
        if to <= self.cur_pc {
            let hits = st.back_edges.entry((self.cur_fn, to)).or_insert(0);
            *hits += 1;
            if *hits > unwind {
                return self.push_unwind(st.conds);
            }
        }
        st.frames[f_idx].pc = to;
        self.worklist.push(st);
    }
}

fn find_covering_handler<'a>(
    program: &'a Program,
    mode: RunMode<'a>,
    frames: &[Frame],
    orig_pc: u32,
) -> Option<(usize, &'a tts_kernel::bytecode::Handler)> {
    let mut pc = orig_pc;
    for idx in (0..frames.len()).rev() {
        let func = match mode {
            RunMode::CustomFn(cf) if idx == 0 => cf,
            _ => &program.functions[frames[idx].fn_id as usize],
        };
        if let Some(h) = func.handlers.iter().find(|h| h.start <= pc && pc < h.end) {
            return Some((idx, h));
        }
        if idx > 0 {
            pc = frames[idx - 1].pc - 1;
        }
    }
    None
}

fn alloc_runtime_error_sym(heap: &mut SymHeap) -> SymVal {
    let fields = BTreeMap::from([
        (
            NAME,
            SymField::definite(SymVal::Str("\"Error\"".to_string())),
        ),
        (
            MESSAGE,
            SymField::definite(SymVal::Str("\"runtime error\"".to_string())),
        ),
    ]);
    SymVal::Obj(heap.alloc_obj(fields))
}

pub(crate) fn sym_val_cycle_cond(
    ctx: &mut SymCtx<'_>,
    names: &Names,
    heap: &SymHeap,
    val: &SymVal,
) -> String {
    fn origin_cond(
        ctx: &mut SymCtx<'_>,
        names: &Names,
        heap: &SymHeap,
        origin: &ElemOrigin,
        active: &mut HashSet<(bool, usize)>,
    ) -> String {
        match origin {
            ElemOrigin::Filled(v) => visit(ctx, names, heap, v, active),
            ElemOrigin::Values(values) => smt_or_all(
                &values
                    .iter()
                    .map(|v| visit(ctx, names, heap, v, active))
                    .collect::<Vec<_>>(),
            ),
            ElemOrigin::Union(origins) => smt_or_all(
                &origins
                    .iter()
                    .map(|o| origin_cond(ctx, names, heap, o, active))
                    .collect::<Vec<_>>(),
            ),
            ElemOrigin::Entry(o, _) => origin_cond(ctx, names, heap, o, active),
            _ => "false".to_string(),
        }
    }
    fn visit(
        ctx: &mut SymCtx<'_>,
        names: &Names,
        heap: &SymHeap,
        val: &SymVal,
        active: &mut HashSet<(bool, usize)>,
    ) -> String {
        let key = match val {
            SymVal::Obj(id) => (false, *id),
            SymVal::Arr(id) => (true, *id),
            SymVal::Choice {
                cond,
                then_val,
                else_val,
            } => {
                return smt_or_all(&[
                    smt_and_all(&[cond.clone(), visit(ctx, names, heap, then_val, active)]),
                    smt_and_all(&[smt_not(cond), visit(ctx, names, heap, else_val, active)]),
                ]);
            }
            _ => return "false".to_string(),
        };
        if !active.insert(key) {
            return "true".to_string();
        }
        let mut conditions = Vec::new();
        if key.0 {
            match heap.array(key.1) {
                SymArr::Exact(items) => {
                    conditions.extend(items.iter().map(|v| visit(ctx, names, heap, v, active)))
                }
                SymArr::Symbolic {
                    len_var,
                    writes,
                    pushed,
                    origin,
                    ..
                } => {
                    conditions.extend(pushed.iter().map(|v| visit(ctx, names, heap, v, active)));
                    for (i, (idx, value)) in writes.iter().enumerate() {
                        let cycle = visit(ctx, names, heap, value, active);
                        if cycle == "false" {
                            continue;
                        }
                        let mut live =
                            vec![cycle, format!("(and (>= {idx} 0) (< {idx} {len_var}))")];
                        live.extend(
                            writes[i + 1..]
                                .iter()
                                .map(|(later, _)| smt_not(&index_eq(idx, later))),
                        );
                        conditions.push(smt_and_all(&live));
                    }
                    let mut base = vec![origin_cond(ctx, names, heap, origin, active)];
                    base.extend(
                        heap.composite_samples(key.1)
                            .map(|v| visit(ctx, names, heap, v, active)),
                    );
                    let maybe_base_cycle = smt_or_all(&base);
                    if maybe_base_cycle != "false" {
                        // Samples and origins do not identify an effective, unoverwritten slot.
                        let has_live_cycle = ctx.fresh_decl("arr_base_cycle", "Bool");
                        conditions.push(smt_and_all(&[
                            format!("(> {len_var} 0)"),
                            maybe_base_cycle,
                            has_live_cycle,
                        ]));
                    }
                }
            }
        } else {
            let obj = heap.object(key.1);
            let rows = obj.entries(names);
            for (key, field, later) in obj
                .open_reads
                .iter()
                .map(|(k, f)| (k, f, rows.as_slice()))
                .chain(
                    rows.iter()
                        .enumerate()
                        .map(|(i, (k, f))| (k, f, &rows[i + 1..])),
                )
            {
                let cycle = visit(ctx, names, heap, &field.val, active);
                if cycle == "false" || field.present == "false" {
                    continue;
                }
                let mut live = vec![field.present.clone(), cycle];
                live.extend(later.iter().map(|(later_key, f)| {
                    smt_not(&smt_and_all(&[
                        super::smt::matches_key(key, later_key),
                        f.present.clone(),
                    ]))
                }));
                conditions.push(smt_and_all(&live));
            }
            if let Some(crate::types::OpenObjKind::FromEntries(origin, len)) = &obj.open_kind {
                let possible = origin_cond(ctx, names, heap, origin, active);
                if possible != "false" {
                    let has_live_cycle = ctx.fresh_decl("obj_base_cycle", "Bool");
                    conditions.push(smt_and_all(&[
                        format!("(> {len} 0)"),
                        possible,
                        has_live_cycle,
                    ]));
                }
            }
        }
        active.remove(&key);
        smt_or_all(&conditions)
    }
    visit(ctx, names, heap, val, &mut HashSet::new())
}
