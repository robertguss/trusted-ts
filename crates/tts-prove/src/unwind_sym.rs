//! Symbolic exception unwinding over static `Function.handlers` tables (`contract.md` §3.5, §10.2).

use std::collections::{BTreeMap, HashSet};

use tts_kernel::End;
use tts_kernel::bytecode::{Function as BcFunction, Program};
use tts_kernel::names::{MESSAGE, NAME};

use super::domain::{ElemOrigin, SymArr, SymCtx, SymField, SymHeap, SymVal};
use super::interp_sym::{FaultPath, Frame, PathState, RunMode, UnwindPath, format_loc};

impl SymCtx<'_> {
    pub(super) fn alloc_bounded_arr(
        &mut self,
        heap: &mut SymHeap,
        prefix: &str,
        max_expr: Option<&str>,
        origin: ElemOrigin,
    ) -> usize {
        let lv = self.fresh_decl(prefix, "Int");
        match max_expr {
            Some(mx) => self.assert_global(&format!("(and (>= {lv} 0) (<= {lv} {mx}))")),
            None => self.assert_global(&format!("(>= {lv} 0)")),
        }
        heap.alloc_arr(SymArr::symbolic(lv, origin))
    }

    pub(super) fn fold_val_choices(&mut self, prefix: &str, mut variants: Vec<SymVal>) -> SymVal {
        let mut cur = variants.pop().unwrap_or(SymVal::Undefined);
        while let Some(v) = variants.pop() {
            cur = SymVal::Choice {
                cond: self.fresh_decl(prefix, "Bool"),
                then_val: Box::new(v),
                else_val: Box::new(cur),
            };
        }
        cur
    }
}

pub(super) struct StepQueues<'a, 'f> {
    pub cur_fn: u32,
    pub cur_pc: u32,
    pub mode: RunMode<'f>,
    pub worklist: &'a mut Vec<PathState>,
    pub faults: &'a mut Vec<FaultPath>,
    pub unwinds: &'a mut Vec<UnwindPath>,
    pub exits: &'a mut Vec<PathState>,
    pub caller_returns: &'a mut Vec<PathState>,
}

impl<'a, 'f> StepQueues<'a, 'f> {
    pub fn loc(&self, program: &Program) -> String {
        format_loc(program, self.cur_fn, self.cur_pc)
    }

    pub(super) fn push_val(&mut self, mut st: PathState, f_idx: usize, val: SymVal) {
        st.frames[f_idx].stack.push(val);
        self.worklist.push(st);
    }

    pub fn catchable_error(&mut self, ctx: &SymCtx<'_>, state: PathState) {
        record_catchable_error(
            ctx,
            state,
            self.cur_fn,
            self.cur_pc,
            self.mode,
            self.worklist,
            self.exits,
            self.caller_returns,
            self.faults,
        );
    }

    pub fn unsupported(&mut self, program: &Program, state: PathState) {
        self.faults.push(FaultPath {
            conds: state.conds,
            reason: End::Unsupported,
            location: self.loc(program),
        });
    }

    pub fn push_unwind(&mut self, program: &Program, conds: Vec<String>) {
        self.unwinds.push(UnwindPath {
            conds,
            location: self.loc(program),
        });
    }

    pub fn unwind(&mut self, ctx: &SymCtx<'_>, state: PathState, thrown: SymVal) {
        unwind_sym(
            ctx,
            state,
            self.cur_fn,
            self.cur_pc,
            thrown,
            self.mode,
            self.worklist,
            self.exits,
            self.caller_returns,
            self.faults,
        );
    }

    pub fn jump_to(
        &mut self,
        program: &Program,
        mut st: PathState,
        f_idx: usize,
        to: u32,
        unwind: usize,
    ) {
        if to <= self.cur_pc {
            let hits = st.back_edges.entry((self.cur_fn, to)).or_insert(0);
            *hits += 1;
            if *hits > unwind {
                self.push_unwind(program, st.conds);
                return;
            }
        }
        st.frames[f_idx].pc = to;
        self.worklist.push(st);
    }
}

fn frame_func<'a>(
    program: &'a Program,
    mode: RunMode<'a>,
    frame_idx: usize,
    fn_id: u32,
) -> &'a BcFunction {
    match mode {
        RunMode::CustomFn(cf) if frame_idx == 0 => cf,
        _ => &program.functions[fn_id as usize],
    }
}

fn has_covering_handler(
    program: &Program,
    mode: RunMode<'_>,
    frames: &[Frame],
    orig_pc: u32,
) -> bool {
    if frames.is_empty() {
        return false;
    }
    let mut idx = frames.len() - 1;
    let mut pc = orig_pc;
    loop {
        let func = frame_func(program, mode, idx, frames[idx].fn_id);
        if func.handlers.iter().any(|h| h.start <= pc && pc < h.end) {
            return true;
        }
        if idx == 0 {
            return false;
        }
        idx -= 1;
        pc = frames[idx].pc - 1;
    }
}

fn alloc_runtime_error_sym(heap: &mut SymHeap) -> SymVal {
    let mut fields = BTreeMap::new();
    fields.insert(
        NAME,
        SymField::definite(SymVal::Str("\"Error\"".to_string())),
    );
    fields.insert(
        MESSAGE,
        SymField::definite(SymVal::Str("\"runtime error\"".to_string())),
    );
    SymVal::Obj(heap.alloc_obj(fields))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn unwind_sym(
    ctx: &SymCtx<'_>,
    mut state: PathState,
    orig_fn: u32,
    orig_pc: u32,
    thrown: SymVal,
    mode: RunMode<'_>,
    worklist: &mut Vec<PathState>,
    exits: &mut Vec<PathState>,
    caller_returns: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    let mut fault_pc = orig_pc;
    loop {
        let Some(frame_idx) = state.frames.len().checked_sub(1) else {
            faults.push(FaultPath {
                conds: state.conds,
                reason: End::Error,
                location: format_loc(ctx.program, orig_fn, orig_pc),
            });
            return;
        };
        let cur_fn_id = state.frames[frame_idx].fn_id;
        let func = frame_func(ctx.program, mode, frame_idx, cur_fn_id);
        if let Some(h) = func
            .handlers
            .iter()
            .find(|h| h.start <= fault_pc && fault_pc < h.end)
        {
            let frame = &mut state.frames[frame_idx];
            frame.stack.truncate(h.stack_depth as usize);
            frame.stack.push(thrown);
            frame.pc = h.target;
            if let RunMode::LoopBody {
                target_depth,
                fn_id,
                head_pc,
                exit_pc,
                ..
            } = mode
            {
                let new_depth = state.frames.len();
                if new_depth < target_depth {
                    caller_returns.push(state);
                    return;
                }
                if new_depth == target_depth
                    && cur_fn_id == fn_id
                    && !(head_pc..exit_pc).contains(&h.target)
                {
                    exits.push(state);
                    return;
                }
            }
            worklist.push(state);
            return;
        }
        state.frames.pop();
        let Some(caller) = state.frames.last() else {
            faults.push(FaultPath {
                conds: state.conds,
                reason: End::Error,
                location: format_loc(ctx.program, orig_fn, orig_pc),
            });
            return;
        };
        fault_pc = caller.pc - 1;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_catchable_error(
    ctx: &SymCtx<'_>,
    mut state: PathState,
    cur_fn: u32,
    fault_pc: u32,
    mode: RunMode<'_>,
    worklist: &mut Vec<PathState>,
    exits: &mut Vec<PathState>,
    caller_returns: &mut Vec<PathState>,
    faults: &mut Vec<FaultPath>,
) {
    if has_covering_handler(ctx.program, mode, &state.frames, fault_pc) {
        let err_val = alloc_runtime_error_sym(&mut state.heap);
        unwind_sym(
            ctx,
            state,
            cur_fn,
            fault_pc,
            err_val,
            mode,
            worklist,
            exits,
            caller_returns,
            faults,
        );
    } else {
        faults.push(FaultPath {
            conds: state.conds,
            reason: End::Error,
            location: format_loc(ctx.program, cur_fn, fault_pc),
        });
    }
}

pub(super) fn fresh_json_val(ctx: &mut SymCtx<'_>, heap: &mut SymHeap) -> SymVal {
    let aid = ctx.alloc_bounded_arr(heap, "jp_alen", Some("4294967295"), ElemOrigin::FreshString);
    let oid = heap.alloc_obj(BTreeMap::new());
    let variants = vec![
        SymVal::Null,
        ctx.fresh_bool("jp_b", false).0,
        ctx.fresh_num("jp_n", false, false).0,
        ctx.fresh_str("jp_s", false).0,
        SymVal::Arr(aid),
        SymVal::Obj(oid),
    ];
    ctx.fold_val_choices("jp_k", variants)
}

pub(super) fn sym_val_has_cycle(
    heap: &SymHeap,
    val: &SymVal,
    active_objs: &mut HashSet<usize>,
    active_arrs: &mut HashSet<usize>,
) -> bool {
    match val {
        SymVal::Obj(oid) => {
            if !active_objs.insert(*oid) {
                return true;
            }
            let cyc = heap.objs[*oid].values().any(|f| {
                f.present == "true" && sym_val_has_cycle(heap, &f.val, active_objs, active_arrs)
            });
            active_objs.remove(oid);
            cyc
        }
        SymVal::Arr(aid) => {
            if !active_arrs.insert(*aid) {
                return true;
            }
            let cyc = match &heap.arrays[*aid] {
                SymArr::Exact(items) => items
                    .iter()
                    .any(|it| sym_val_has_cycle(heap, it, active_objs, active_arrs)),
                SymArr::Symbolic { pushed, .. } => pushed
                    .iter()
                    .any(|it| sym_val_has_cycle(heap, it, active_objs, active_arrs)),
            };
            active_arrs.remove(aid);
            cyc
        }
        _ => false,
    }
}
