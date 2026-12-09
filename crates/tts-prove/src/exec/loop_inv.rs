//! Z3 Floyd-Hoare inductive loop-invariant verifier (`/** @invariant ... */` & automatic bounded-counter induction, `contract/contract.md` §10.2).

use std::collections::{BTreeSet, HashMap};

use tts_engine::compiler::loop_meta::{LoopKindMeta, LoopMeta};
use tts_kernel::bytecode::{Builtin, Function, Op};

use super::loop_hints::{
    AuxPred, PredKind, PredTarget, extra_synthesis_preds, render_aux_candidates,
};
use super::mod_set::{ModSet, Tags, ValTag, discover_mod_set};
use crate::domain::{FracSnapshot, SymCtx};
use crate::smt::{
    CheckResult, parse_const_finite, push_conds, smt_and_all, smt_not, smt_or_all, smt_real_literal,
};
use crate::types::{
    ElemOrigin, InstSource, IntConstraint, LoopFailure, LoopRecord, ObligationStatus, ProveEnv,
    SymArr, SymField, SymHeap, SymMap, SymVal,
};
use crate::unwind_sym::{
    ExecSummary, FaultPath, Frame, PathState, RunMode, UnwindPath, fold_val_choices, format_loc,
    make_custom_frame, returns_true_smt,
};

pub(super) enum InductOutcome {
    Handled,
    NotInducted(Box<PathState>),
}

fn query_z3(ctx: &mut SymCtx<'_>, expr: &str) -> CheckResult {
    ctx.query(expr).unwrap_or_else(CheckResult::Unknown)
}

fn prune_step(
    ctx: &mut SymCtx<'_>,
    preds: Vec<AuxPred>,
    viol_fn: impl Fn(&AuxPred) -> Vec<String>,
) -> (Vec<AuxPred>, bool) {
    let (mut flat_exprs, mut owners, mut drop_set) = (Vec::new(), Vec::new(), BTreeSet::new());
    for (i, p) in preds.iter().enumerate() {
        match smt_or_all(&viol_fn(p)).as_str() {
            "true" => {
                drop_set.insert(i);
            }
            "false" => {}
            violation => {
                owners.push(i);
                flat_exprs.push(violation.to_string());
            }
        }
    }
    if !flat_exprs.is_empty() {
        match ctx.batch_statuses(1500, &flat_exprs) {
            Ok(statuses) if statuses.len() == flat_exprs.len() => {
                for (st, &owner) in statuses.iter().zip(&owners) {
                    if st != "unsat" {
                        drop_set.insert(owner);
                    }
                }
            }
            _ => return (Vec::new(), true),
        }
    }
    if drop_set.is_empty() {
        return (preds, true);
    }
    let kept = preds
        .into_iter()
        .enumerate()
        .filter_map(|(i, p)| (!drop_set.contains(&i)).then_some(p))
        .collect();
    (kept, false)
}

struct LoopRunner<'a, 'p, R> {
    env: ProveEnv<'p>,
    ctx: &'a mut SymCtx<'p>,
    run_fn: &'a mut R,
}

impl<'p, R> LoopRunner<'_, 'p, R>
where
    R: FnMut(ProveEnv<'p>, &mut SymCtx<'p>, Vec<PathState>, RunMode<'_>, usize) -> ExecSummary,
{
    fn run_range(
        &mut self,
        state: PathState,
        fn_id: u32,
        head_pc: u32,
        exit_pc: u32,
        unwind: usize,
    ) -> ExecSummary {
        let mode = RunMode::LoopBody {
            target_depth: state.frames.len(),
            fn_id,
            head_pc,
            exit_pc,
        };
        (self.run_fn)(self.env, self.ctx, vec![state], mode, unwind)
    }

    fn run_custom(
        &mut self,
        func: &Function,
        state: &PathState,
        live_slots: u32,
        keep_conds: bool,
        unwind: usize,
    ) -> ExecSummary {
        let init = PathState {
            frames: vec![make_custom_frame(
                func,
                &state.frames.last().unwrap().slots[..live_slots as usize],
            )],
            heap: state.heap.clone(),
            conds: if keep_conds {
                state.conds.clone()
            } else {
                Vec::new()
            },
            back_edges: HashMap::new(),
            inducted_pcs: BTreeSet::new(),
        };
        (self.run_fn)(
            self.env,
            self.ctx,
            vec![init],
            RunMode::CustomFn(func),
            unwind,
        )
    }

    fn eval_inv(
        &mut self,
        inv_fn: &Function,
        state: &PathState,
        live_slots: u32,
        unwind: usize,
    ) -> (String, Vec<FaultPath>, Vec<UnwindPath>) {
        let out = self.run_custom(inv_fn, state, live_slots, false, unwind);
        (returns_true_smt(&out.returns), out.faults, out.unwinds)
    }
}

fn query_under(ctx: &mut SymCtx<'_>, base: &[String], extra: String) -> Option<CheckResult> {
    let mut cs = base.to_vec();
    push_conds(&mut cs, &[extra]).then(|| query_z3(ctx, &smt_and_all(&cs)))
}

fn is_unsat_under(ctx: &mut SymCtx<'_>, base: &[String], viol: String) -> bool {
    query_under(ctx, base, viol).is_none_or(|r| matches!(r, CheckResult::Unsat))
}

fn is_sat_under(ctx: &mut SymCtx<'_>, base: &[String], extra: String) -> bool {
    matches!(query_under(ctx, base, extra), Some(CheckResult::Sat(_)))
}

fn pred_viols(pred: &AuxPred, states: &[PathState], fracs: &FracSnapshot) -> Vec<String> {
    let mut out = Vec::new();
    for st in states {
        let Some(pe) = pred.eval(st, fracs) else {
            return vec!["true".to_string()];
        };
        let mut vcs = st.conds.clone();
        if push_conds(&mut vcs, &[smt_not(&pe)]) {
            out.push(smt_and_all(&vcs));
        }
    }
    out
}

fn havoc_tags(
    ctx: &mut SymCtx<'_>,
    values: &Tags,
    heap: &mut SymHeap,
    modified: &ModSet,
    active: &mut BTreeSet<ValTag>,
) -> Option<SymVal> {
    if values.is_empty() {
        return None;
    }
    let mut variants = Vec::with_capacity(values.len());
    for &tag in values {
        let value = match tag {
            ValTag::Num => ctx.fresh_num("hnum", true),
            ValTag::Str => SymVal::Str(ctx.fresh_decl("hstr", "String")),
            ValTag::Bool => SymVal::Bool(ctx.fresh_decl("hbool", "Bool")),
            ValTag::Null => SymVal::Null,
            ValTag::Undef => SymVal::Undefined,
            ValTag::Obj(id) if heap.object(id).is_closed_shape() => SymVal::Obj(id),
            ValTag::Arr(id) => SymVal::Arr(id),
            ValTag::Map(id) => SymVal::Map(id),
            ValTag::Set(id) => SymVal::Set(id),
            ValTag::LocalObj(..) if active.insert(tag) => {
                let mut fields = std::collections::BTreeMap::new();
                for (key, kinds) in modified.fields(tag) {
                    let val = havoc_tags(ctx, kinds, heap, modified, active)?;
                    let present = if modified.definite_on_allocation(tag, key) {
                        "true".to_string()
                    } else {
                        ctx.fresh_decl("havoc_alloc_present", "Bool")
                    };
                    fields.insert(key, SymField { val, present });
                }
                SymVal::Obj(heap.alloc_obj(fields))
            }
            ValTag::LocalArr(..) if active.insert(tag) => {
                let origin =
                    havoc_origin(ctx, &modified.values(tag, None), heap, modified, active)?;
                SymVal::Arr(heap.alloc_arr(havoc_arr(ctx, origin)))
            }
            _ => return None,
        };
        variants.push(value);
    }
    Some(fold_val_choices(ctx, "hch", variants))
}

fn havoc_origin(
    ctx: &mut SymCtx<'_>,
    values: &Tags,
    heap: &mut SymHeap,
    modified: &ModSet,
    active: &mut BTreeSet<ValTag>,
) -> Option<ElemOrigin> {
    let refs: Tags = values
        .iter()
        .copied()
        .filter(|v| {
            !matches!(
                v,
                ValTag::Num | ValTag::Str | ValTag::Bool | ValTag::OpaqueTuple
            )
        })
        .collect();
    let mut origins = Vec::new();
    if values.contains(&ValTag::Num) {
        origins.push(ElemOrigin::FreshNumber);
    }
    if values.contains(&ValTag::Str) {
        origins.push(ElemOrigin::FreshString);
    }
    if values.contains(&ValTag::Bool) {
        origins.push(ElemOrigin::FreshBool);
    }
    if values.contains(&ValTag::OpaqueTuple) {
        origins.push(ElemOrigin::OpaqueTuple);
    }
    for tag in refs {
        if matches!(tag, ValTag::LocalObj(..) | ValTag::LocalArr(..)) {
            return None;
        }
        let value = havoc_tags(ctx, &Tags::from([tag]), heap, modified, active)?;
        origins.push(ElemOrigin::Filled(Box::new(value)));
    }
    match origins.len() {
        0 => Some(ElemOrigin::Values(Vec::new())),
        1 => origins.pop(),
        _ => Some(ElemOrigin::Union(origins)),
    }
}

fn havoc_arr(ctx: &mut SymCtx<'_>, origin: ElemOrigin) -> SymArr {
    let len = ctx.fresh_int(
        "havoc_len",
        IntConstraint::Range(0, Some(4_294_967_295), false),
    );
    SymArr::symbolic(len, origin)
}

fn build_havoc_base(
    ctx: &mut SymCtx<'_>,
    entry: &PathState,
    lm: &LoopMeta,
    modified: &ModSet,
) -> Option<PathState> {
    let mut h = entry.clone();
    let frame = h.frames.last_mut()?;
    frame.pc = lm.head_pc;
    h.inducted_pcs.insert((lm.fn_id, lm.head_pc));
    let mut active = BTreeSet::new();
    for (&slot, kinds) in &modified.slots {
        frame.slots[slot as usize] = havoc_tags(ctx, kinds, &mut h.heap, modified, &mut active)?;
    }
    for &(oid, key) in &modified.obj_fields {
        let obj = entry.heap.object(oid);
        if !obj.is_closed_shape() {
            return None;
        }
        let present = if obj.fields.get(&key).is_some_and(|f| f.present == "true") {
            "true".to_string()
        } else {
            ctx.fresh_decl("havoc_present", "Bool")
        };
        let kinds = modified.values(ValTag::Obj(oid), Some(key));
        let val = havoc_tags(ctx, &kinds, &mut h.heap, modified, &mut active)?;
        h.heap
            .object_mut(oid)
            .fields
            .insert(key, SymField { val, present });
    }
    for &aid in &modified.arrays {
        let kinds = modified.values(ValTag::Arr(aid), None);
        let origin = havoc_origin(ctx, &kinds, &mut h.heap, modified, &mut active)?;
        *h.heap.array_mut(aid) = havoc_arr(ctx, origin);
    }
    for &mid in &modified.maps {
        let kinds = modified.values(ValTag::Map(mid), None);
        let origin = havoc_origin(ctx, &kinds, &mut h.heap, modified, &mut active)?;
        *h.heap.map_mut(mid) = SymMap {
            val_origin: Some(origin),
            ..SymMap::empty(entry.heap.map(mid).val_schema.or(Some(0)))
        };
    }
    Some(h)
}

struct AutoBound {
    counter_slot: u32,
    init_smt: String,
    bound_smt: String,
    is_le: bool,
    desc: String,
}

fn arr_len_smt(heap: &SymHeap, val: &SymVal) -> Option<String> {
    let SymVal::Arr(aid) = val else { return None };
    Some(heap.array(*aid).sym_len_num_smt())
}

fn detect_auto_counter<'p, R>(
    r: &mut LoopRunner<'_, 'p, R>,
    entry: &PathState,
    lm: &LoopMeta,
    mod_set: &ModSet,
    unwind: usize,
) -> Option<AutoBound>
where
    R: FnMut(ProveEnv<'p>, &mut SymCtx<'p>, Vec<PathState>, RunMode<'_>, usize) -> ExecSummary,
{
    let f_idx = entry.frames.len() - 1;
    if let LoopKindMeta::ForOf {
        idx_slot,
        items_slot,
    } = lm.kind
    {
        if let SymVal::Arr(aid) = entry.frames[f_idx].slots[items_slot as usize]
            && mod_set.arrays.contains(&aid)
        {
            return None;
        }
        let bound_smt = arr_len_smt(&entry.heap, &entry.frames[f_idx].slots[items_slot as usize])?;
        if !is_sat_under(
            r.ctx,
            &entry.conds,
            format!("(> (nval {bound_smt}) {unwind}.0)"),
        ) {
            return None;
        }
        return Some(AutoBound {
            counter_slot: idx_slot,
            init_smt: "(num-finite 0.0)".to_string(),
            bound_smt,
            is_le: false,
            desc: "0 <= idx && idx <= items.length".to_string(),
        });
    }

    let guard_pc = lm.guard_jump_pc.filter(|&g| g >= lm.head_pc + 2)?;
    let code = &r.env.program.functions[lm.fn_id as usize].code;
    let Op::Load(counter_slot) = code[lm.head_pc as usize] else {
        return None;
    };
    let is_le = match code[(guard_pc - 1) as usize] {
        Op::Lt => false,
        Op::Le => true,
        _ => return None,
    };
    let SymVal::Num(init_smt) = &entry.frames[f_idx].slots[counter_slot as usize] else {
        return None;
    };
    let init_f = parse_const_finite(init_smt)
        .filter(|f| f.fract() == 0.0 && mod_set.slots.contains_key(&counter_slot))?;
    let slice = &code[(lm.head_pc + 1) as usize..(guard_pc - 1) as usize];
    if slice.iter().any(|op| match op {
        Op::Load(s) => mod_set.slots.contains_key(s),
        Op::Get(k) => mod_set.obj_fields.iter().any(|(_, mk)| mk == k),
        Op::Builtin(
            Builtin::Pop
            | Builtin::ArrReverse
            | Builtin::ArrShift
            | Builtin::ArrUnshift
            | Builtin::ArrSort
            | Builtin::ArrFill
            | Builtin::ArrSplice
            | Builtin::ObjAssign
            | Builtin::MapSet
            | Builtin::SetAdd
            | Builtin::MapDelete
            | Builtin::MapClear,
            _,
        )
        | Op::Store(_)
        | Op::Call(_)
        | Op::Set(_)
        | Op::SetIndex
        | Op::Push => true,
        _ => false,
    }) {
        return None;
    }

    let mut sub_code = slice.to_vec();
    sub_code.push(Op::Return);
    let sub_fn = Function {
        name: "__bound".to_string(),
        spans: vec![(0, 0); sub_code.len()],
        code: sub_code,
        params: lm.live_slots,
        handlers: Vec::new(),
        ..r.env.program.functions[lm.fn_id as usize]
    };
    let sub_out = r.run_custom(&sub_fn, entry, lm.live_slots, true, 4);
    let [(_, _, SymVal::Num(bound_smt))] = sub_out.returns.as_slice() else {
        return None;
    };
    if !sub_out.faults.is_empty() {
        return None;
    }

    let thresh = (unwind as f64) - f64::from(u8::from(is_le));
    if parse_const_finite(bound_smt).is_some_and(|bf| bf - init_f <= thresh)
        || r.ctx
            .max_int_bound_of_num(bound_smt)
            .is_some_and(|max_b| (max_b as f64) - init_f <= thresh)
    {
        return None;
    }

    let min_b = init_f - f64::from(u8::from(is_le));
    let valid_b = format!(
        "(and (num-is-finite {bound_smt}) (>= (nval {bound_smt}) (nval {})))",
        smt_real_literal(min_b)
    );
    let span_gt = format!(
        "(> (- (nval {bound_smt}) (nval {init_smt})) (nval {}))",
        smt_real_literal(thresh)
    );
    if !is_unsat_under(r.ctx, &entry.conds, smt_not(&valid_b))
        || !is_sat_under(r.ctx, &entry.conds, span_gt)
    {
        return None;
    }
    Some(AutoBound {
        counter_slot,
        init_smt: init_smt.clone(),
        bound_smt: bound_smt.clone(),
        is_le,
        desc: format!(
            "{init_f} <= counter && counter {}= bound (finite)",
            if is_le { "<=" } else { "<" }
        ),
    })
}

fn candidate_aux_preds(
    entry: &PathState,
    lm: &LoopMeta,
    mod_set: &ModSet,
    auto: Option<&AutoBound>,
) -> Vec<AuxPred> {
    let mut cands = Vec::new();
    let f_idx = entry.frames.len() - 1;
    let is_auto = lm.inv_fn.is_none();

    if let LoopKindMeta::ForOf {
        idx_slot,
        items_slot,
    } = lm.kind
        && let Some(bs) = arr_len_smt(&entry.heap, &entry.frames[f_idx].slots[items_slot as usize])
    {
        let t = PredTarget::Slot(idx_slot);
        cands.extend([
            AuxPred(t, PredKind::Int),
            AuxPred(t, PredKind::Ge("(num-finite 0.0)".to_string())),
            AuxPred(t, PredKind::Le(bs)),
        ]);
    }
    if let Some(ab) = auto {
        let t = PredTarget::Slot(ab.counter_slot);
        cands.extend([
            AuxPred(t, PredKind::Int),
            AuxPred(t, PredKind::Ge(ab.init_smt.clone())),
            AuxPred(
                t,
                PredKind::Lt(format!("(num-add {} (num-finite 1.0))", ab.bound_smt)),
            ),
        ]);
        if !ab.is_le {
            cands.push(AuxPred(t, PredKind::Le(ab.bound_smt.clone())));
        }
    }
    let mut add_num = |t: PredTarget, n: &String| {
        cands.push(AuxPred(t, PredKind::Int));
        if let Some(init_f) = parse_const_finite(n) {
            cands.push(AuxPred(t, PredKind::Ge(n.clone())));
            if is_auto {
                for &k in &mod_set.loop_consts {
                    if k >= init_f {
                        cands.push(AuxPred(t, PredKind::Le(smt_real_literal(k))));
                    }
                }
            } else if init_f <= 36028797018963968.0 {
                cands.push(AuxPred(
                    t,
                    PredKind::Le(smt_real_literal(36028797018963968.0)),
                ));
            }
        }
    };
    for &s in mod_set.slots.keys() {
        if let SymVal::Num(n) = &entry.frames[f_idx].slots[s as usize] {
            add_num(PredTarget::Slot(s), n);
        }
    }
    for &(oid, k) in &mod_set.obj_fields {
        if let Some(fld) = entry.heap.object(oid).fields.get(&k)
            && fld.present == "true"
            && let SymVal::Num(n) = &fld.val
        {
            add_num(PredTarget::Field(oid, k), n);
        }
    }
    cands
}

#[allow(clippy::too_many_arguments)]
pub(super) fn maybe_resume_await(
    env: ProveEnv<'_>,
    ctx: &mut SymCtx<'_>,
    base_state: &PathState,
    popped_frame: &Frame,
    cur_fn: u32,
    cur_pc: u32,
    worklist: &mut Vec<PathState>,
) {
    let Some(site) = env
        .meta
        .await_sites
        .iter()
        .find(|s| s.fn_id == cur_fn && s.suspend_pc == cur_pc)
    else {
        return;
    };
    let mut resumed = base_state.clone();
    let ans_val = ctx
        .instantiate(
            InstSource::CapAns(site.op_name),
            &mut resumed.heap,
            true,
            (0, &resumed.conds),
        )
        .0;
    let mut frame = popped_frame.clone();
    frame.stack.clear();
    if let Some(SymVal::Arr(aid)) = frame.slots.get(4).cloned() {
        let (SymArr::Exact(items) | SymArr::Symbolic { pushed: items, .. }) =
            resumed.heap.array_mut(aid);
        items.pop();
    }
    if frame.slots.len() > 3 {
        frame.slots[3] = SymVal::Num("(num-finite 0.0)".to_string());
    }
    if frame.slots.len() > 5 {
        frame.slots[5] = ans_val;
    }
    frame.pc = site.after_restore_pc;
    resumed.frames.push(frame);
    worklist.push(resumed);
}

fn record_fail(
    ctx: &mut SymCtx<'_>,
    status: ObligationStatus,
    location: &str,
    detail: String,
    model: Option<HashMap<String, crate::smt::SmtVal>>,
    candidate_invariants: Vec<String>,
) -> InductOutcome {
    ctx.record_loop(LoopRecord::Failure(LoopFailure {
        status,
        location: location.to_string(),
        detail,
        model,
        candidate_invariants,
    }));
    InductOutcome::Handled
}

fn verify_inv_on_states<'p, R>(
    r: &mut LoopRunner<'_, 'p, R>,
    states: &[PathState],
    lm: &LoopMeta,
    unwind: usize,
    phase: &str,
    candidates: Vec<String>,
) -> Option<InductOutcome>
where
    R: FnMut(ProveEnv<'p>, &mut SymCtx<'p>, Vec<PathState>, RunMode<'_>, usize) -> ExecSummary,
{
    let (Some(inv_fn), Some(inv_src)) = (&lm.inv_fn, &lm.inv_src) else {
        return None;
    };
    let mut viols = Vec::new();
    for st in states {
        let (inv_expr, inv_faults, inv_unwinds) = r.eval_inv(inv_fn, st, lm.live_slots, unwind);
        if inv_unwinds
            .iter()
            .any(|u| !is_unsat_under(r.ctx, &st.conds, smt_and_all(&u.conds)))
        {
            return Some(record_fail(
                r.ctx,
                ObligationStatus::Unproved,
                &lm.location,
                format!("loop `@invariant` exceeded the symbolic bound on {phase}"),
                None,
                candidates,
            ));
        }
        for f in &inv_faults {
            let mut fcs = st.conds.clone();
            if push_conds(&mut fcs, &f.conds)
                && let CheckResult::Sat(m) = query_z3(r.ctx, &smt_and_all(&fcs))
            {
                return Some(record_fail(
                    r.ctx,
                    ObligationStatus::Falsified,
                    &lm.location,
                    format!("loop `@invariant` faulted on {phase} (`{inv_src}`)"),
                    Some(m),
                    Vec::new(),
                ));
            }
        }
        let mut vcs = st.conds.clone();
        if push_conds(&mut vcs, &[smt_not(&inv_expr)]) {
            viols.push(smt_and_all(&vcs));
        }
    }
    let res = if phase == "initiation" {
        viols
            .first()
            .map_or(CheckResult::Unsat, |v| query_z3(r.ctx, v))
    } else {
        r.ctx
            .check_disjuncts(&viols)
            .unwrap_or_else(CheckResult::Unknown)
    };
    match res {
        CheckResult::Unsat => None,
        CheckResult::Sat(m) => Some(record_fail(
            r.ctx,
            ObligationStatus::Falsified,
            &lm.location,
            format!("loop `@invariant` {phase} falsified (`{inv_src}`)"),
            Some(m),
            candidates,
        )),
        CheckResult::Unknown(reason) => Some(record_fail(
            r.ctx,
            ObligationStatus::Unproved,
            &lm.location,
            format!("solver `{reason}` checking `@invariant` {phase} (`{inv_src}`)"),
            None,
            candidates,
        )),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn try_induct_loop<'p, R>(
    env: ProveEnv<'p>,
    ctx: &mut SymCtx<'p>,
    entry: PathState,
    cur_fn: u32,
    cur_pc: u32,
    unwind: usize,
    worklist: &mut Vec<PathState>,
    out: &mut ExecSummary,
    run_fn: &mut R,
) -> InductOutcome
where
    R: FnMut(ProveEnv<'p>, &mut SymCtx<'p>, Vec<PathState>, RunMode<'_>, usize) -> ExecSummary,
{
    let Some(lm) = env
        .meta
        .loops
        .iter()
        .find(|l| l.fn_id == cur_fn && l.head_pc == cur_pc)
    else {
        return InductOutcome::NotInducted(Box::new(entry));
    };
    let mut r = LoopRunner { env, ctx, run_fn };

    if let LoopKindMeta::Sort {
        arr_slot,
        src_slot,
        left_val_slot,
        right_val_slot,
        cmp_start_pc,
        cmp_end_pc,
        in_place,
    } = lm.kind
    {
        let f_idx = entry.frames.len() - 1;
        let SymVal::Arr(src_aid) = entry.frames[f_idx].slots[src_slot as usize] else {
            return InductOutcome::NotInducted(Box::new(entry));
        };
        let src = entry.heap.array(src_aid).clone();
        let (src_len, origin, exact_pair) = match &src {
            SymArr::Exact(items)
                if items.len() <= 4
                    || (items.len() <= 8
                        && items.iter().all(
                            |v| matches!(v, SymVal::Num(s) if parse_const_finite(s).is_some()),
                        )) =>
            {
                return InductOutcome::NotInducted(Box::new(entry));
            }
            arr @ SymArr::Exact(items) => {
                let rev_items: Vec<SymVal> = items.iter().rev().cloned().collect();
                let pair = (
                    fold_val_choices(r.ctx, "sort_el", rev_items.clone()),
                    fold_val_choices(r.ctx, "sort_er", rev_items),
                );
                (items.len().to_string(), arr.inferred_origin(), Some(pair))
            }
            sym @ SymArr::Symbolic { .. } => (sym.sym_len_smt(), sym.inferred_origin(), None),
        };
        if let Some(mut cmp_st) = entry.forked_with(format!("(>= {src_len} 2)")) {
            let (left_el, right_el) = exact_pair.unwrap_or_else(|| {
                (
                    r.ctx
                        .symbolic_array_elem(src_aid, &src, None, &mut cmp_st.heap, &cmp_st.conds),
                    r.ctx
                        .symbolic_array_elem(src_aid, &src, None, &mut cmp_st.heap, &cmp_st.conds),
                )
            });
            out.unwinds.extend(
                r.ctx
                    .take_inst_unwinds()
                    .into_iter()
                    .map(|conds| UnwindPath {
                        conds,
                        location: format_loc(env.program, lm.fn_id, lm.head_pc),
                        loop_head: Some((lm.fn_id, lm.head_pc)),
                    }),
            );
            let f = &mut cmp_st.frames[f_idx];
            f.slots[left_val_slot as usize] = left_el;
            f.slots[right_val_slot as usize] = right_el;
            f.stack.clear();
            f.pc = cmp_start_pc;
            let cmp_out = r.run_range(cmp_st, lm.fn_id, u32::MAX, cmp_end_pc, unwind);
            out.absorb(cmp_out, false, worklist);
        }
        let mut post = entry;
        let sorted = SymArr::symbolic(
            r.ctx
                .fresh_int("sort_len", IntConstraint::Eq(&src_len, None)),
            origin,
        );
        let f = &mut post.frames[f_idx];
        f.slots[src_slot as usize] = SymVal::Arr(post.heap.alloc_arr(sorted.clone()));
        if in_place && let SymVal::Arr(orig_aid) = f.slots[arr_slot as usize] {
            *post.heap.array_mut(orig_aid) = sorted;
        }
        f.stack.clear();
        f.pc = lm.exit_pc;
        post.inducted_pcs.insert((lm.fn_id, lm.head_pc));
        r.ctx.record_loop(LoopRecord::Cert {
            location: &lm.location,
            kind: "automatic (merge sort)",
            formula: "sorted.length == items.length",
        });
        worklist.push(post);
        return InductOutcome::Handled;
    }

    if let Some(outcome) = verify_inv_on_states(
        &mut r,
        std::slice::from_ref(&entry),
        lm,
        unwind,
        "initiation",
        Vec::new(),
    ) {
        return outcome;
    }

    let cannot_induct = |ctx: &mut SymCtx<'_>, entry: PathState| {
        if lm.inv_fn.is_some()
            && !matches!(
                query_z3(ctx, &smt_and_all(&entry.conds)),
                CheckResult::Unsat
            )
        {
            record_fail(
                ctx,
                ObligationStatus::Unproved,
                &lm.location,
                "could not establish loop `@invariant` consecution".to_string(),
                None,
                Vec::new(),
            )
        } else {
            ctx.record_uninducted_loop(lm.fn_id, lm.head_pc, &entry);
            InductOutcome::NotInducted(Box::new(entry))
        }
    };
    let Some(mod_set) = discover_mod_set(env, &entry, lm) else {
        return cannot_induct(r.ctx, entry);
    };
    let auto_bound = if lm.inv_fn.is_some() {
        None
    } else if let Some(ab) = detect_auto_counter(&mut r, &entry, lm, &mod_set, unwind) {
        Some(ab)
    } else {
        r.ctx.record_uninducted_loop(lm.fn_id, lm.head_pc, &entry);
        return InductOutcome::NotInducted(Box::new(entry));
    };

    let Some(mut havoc_base) = build_havoc_base(r.ctx, &entry, lm, &mod_set) else {
        return cannot_induct(r.ctx, entry);
    };
    havoc_base.back_edges.clear();
    if let Some(inv_fn) = &lm.inv_fn {
        let (h_inv, _, bounds) = r.eval_inv(inv_fn, &havoc_base, lm.live_slots, unwind);
        if !bounds.is_empty() {
            return cannot_induct(r.ctx, entry);
        }
        if !havoc_base.push_cond(h_inv) {
            return InductOutcome::Handled;
        }
    }

    let fracs = r.ctx.snapshot_fracs();
    let entry_slice = std::slice::from_ref(&entry);
    let mut active = candidate_aux_preds(&entry, lm, &mod_set, auto_bound.as_ref());
    while !active.is_empty() {
        let (next, ok) = prune_step(r.ctx, active, |p| pred_viols(p, entry_slice, &fracs));
        active = next;
        if ok {
            break;
        }
    }

    let mut iter_out;
    loop {
        let mut h_try = havoc_base.clone();
        let aux_exprs: Vec<String> = active
            .iter()
            .filter_map(|p| p.eval(&h_try, &fracs))
            .collect();
        let _ = push_conds(&mut h_try.conds, &aux_exprs);
        iter_out = r.run_range(h_try, lm.fn_id, lm.head_pc, lm.exit_pc, unwind);
        if active.is_empty() || iter_out.back_edges.is_empty() {
            break;
        }
        let fracs_step = r.ctx.snapshot_fracs();
        let (next, ok) = prune_step(r.ctx, active, |p| {
            pred_viols(p, &iter_out.back_edges, &fracs_step)
        });
        active = next;
        if ok {
            break;
        }
    }

    if let Some(inv_src) = &lm.inv_src {
        let cands = render_aux_candidates(env, &entry, lm, &active, &mod_set.loop_consts);
        if let Some(outcome) = verify_inv_on_states(
            &mut r,
            &iter_out.back_edges,
            lm,
            unwind,
            "consecution",
            cands,
        ) {
            return outcome;
        }
        r.ctx.record_loop(LoopRecord::Cert {
            location: &lm.location,
            kind: "explicit (@invariant)",
            formula: inv_src,
        });
    } else if let Some(ab) = &auto_bound {
        let SymVal::Num(pre_c) = &havoc_base.frames.last().unwrap().slots[ab.counter_slot as usize]
        else {
            r.ctx.record_uninducted_loop(lm.fn_id, lm.head_pc, &entry);
            return InductOutcome::NotInducted(Box::new(entry));
        };
        let progressed = iter_out.back_edges.iter().all(|b| {
            let Some(SymVal::Num(post_c)) = b
                .frames
                .last()
                .and_then(|f| f.slots.get(ab.counter_slot as usize))
            else {
                return false;
            };
            let integer = r.ctx.is_int_smt(post_c, false);
            let step_ok = format!("(and {integer} (>= (nval {post_c}) (+ (nval {pre_c}) 1.0)))");
            is_unsat_under(r.ctx, &b.conds, smt_not(&step_ok))
        });
        if !progressed {
            let cands = render_aux_candidates(env, &entry, lm, &active, &mod_set.loop_consts);
            r.ctx.record_loop_candidates(&lm.location, cands);
            r.ctx.record_uninducted_loop(lm.fn_id, lm.head_pc, &entry);
            return InductOutcome::NotInducted(Box::new(entry));
        }
        r.ctx.record_loop(LoopRecord::Cert {
            location: &lm.location,
            kind: "automatic (bounded counter)",
            formula: &ab.desc,
        });
    }

    out.absorb(iter_out, true, worklist);
    InductOutcome::Handled
}

pub(super) fn synthesize_with_runner<'p, R>(
    env: ProveEnv<'p>,
    ctx: &mut SymCtx<'p>,
    unwind_path: &UnwindPath,
    unwind: usize,
    run_fn: &mut R,
) -> Vec<String>
where
    R: FnMut(ProveEnv<'p>, &mut SymCtx<'p>, Vec<PathState>, RunMode<'_>, usize) -> ExecSummary,
{
    let lm = unwind_path
        .loop_head
        .and_then(|(fn_id, head_pc)| {
            env.meta
                .loops
                .iter()
                .find(|l| l.fn_id == fn_id && l.head_pc == head_pc)
        })
        .or_else(|| {
            env.meta
                .loops
                .iter()
                .find(|l| l.location == unwind_path.location)
        });
    let Some(lm) = lm else {
        return Vec::new();
    };
    let existing = ctx.loop_candidates_for(&lm.location);
    if !existing.is_empty() {
        return existing;
    }
    let Some(entry) = ctx.take_uninducted_loop(lm.fn_id, lm.head_pc) else {
        return Vec::new();
    };
    let Some(mod_set) = discover_mod_set(env, &entry, lm) else {
        return Vec::new();
    };
    let Some(mut havoc_base) = build_havoc_base(ctx, &entry, lm, &mod_set) else {
        return Vec::new();
    };
    havoc_base.back_edges.clear();
    let mut r = LoopRunner { env, ctx, run_fn };
    let fracs = r.ctx.snapshot_fracs();
    let entry_slice = std::slice::from_ref(&entry);
    let mut active = candidate_aux_preds(&entry, lm, &mod_set, None);
    active.extend(extra_synthesis_preds(env, &entry, lm, &mod_set));
    while !active.is_empty() {
        let (next, ok) = prune_step(r.ctx, active, |p| pred_viols(p, entry_slice, &fracs));
        active = next;
        if ok {
            break;
        }
    }
    while !active.is_empty() {
        let mut h_try = havoc_base.clone();
        let aux_exprs: Vec<String> = active
            .iter()
            .filter_map(|p| p.eval(&h_try, &fracs))
            .collect();
        let _ = push_conds(&mut h_try.conds, &aux_exprs);
        let iter_out = r.run_range(h_try, lm.fn_id, lm.head_pc, lm.exit_pc, unwind);
        if iter_out.back_edges.is_empty() {
            break;
        }
        let fracs_step = r.ctx.snapshot_fracs();
        let (next, ok) = prune_step(r.ctx, active, |p| {
            pred_viols(p, &iter_out.back_edges, &fracs_step)
        });
        active = next;
        if ok {
            break;
        }
    }
    let cands = render_aux_candidates(env, &entry, lm, &active, &mod_set.loop_consts);
    r.ctx.record_loop_candidates(&lm.location, cands.clone());
    cands
}
