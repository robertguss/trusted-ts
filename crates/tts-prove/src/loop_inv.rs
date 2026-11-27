//! Z3 Floyd-Hoare inductive loop-invariant verifier (`/** @invariant ... */` & automatic bounded-counter induction, `contract/contract.md` §10.2).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tts_kernel::bytecode::{Builtin, Function, Op};

use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymField, SymHeap, SymMap, SymVal, flatten_choices, push_conds,
    smt_and_all, smt_not, smt_or_all,
};
use super::interp_sym::{
    ExecSummary, FaultPath, Frame, PathState, RunMode, make_custom_frame, parse_const_finite,
    run_states,
};
use super::smt::{
    CheckResult, SmtVal, ctx_batch_statuses, ctx_check_disjuncts, ctx_query, smt_real_literal,
};
use super::symexec::ObligationStatus;
use tts_engine::compiler::loop_meta::{LoopKindMeta, LoopMeta};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LoopCertEntry {
    pub(super) location: String,
    pub(super) kind: &'static str,
    pub(super) formula: String,
    pub(super) status: ObligationStatus,
}

#[derive(Clone, Debug)]
pub(super) struct LoopFailure {
    pub status: ObligationStatus,
    pub location: String,
    pub detail: String,
    pub model: Option<HashMap<String, SmtVal>>,
}

pub(super) enum InductOutcome {
    Handled,
    NotInducted(Box<PathState>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ValTag {
    Num,
    Str,
    Bool,
    Null,
    Undef,
}

struct ModSet {
    slots: BTreeMap<u32, BTreeSet<ValTag>>,
    obj_fields: BTreeSet<(usize, u32)>,
    arrays: BTreeSet<usize>,
    maps: BTreeSet<usize>,
    loop_consts: Vec<f64>,
}

fn query_z3(timeout_ms: u64, ctx: &mut SymCtx<'_>, expr: &str) -> CheckResult {
    ctx_query(ctx, timeout_ms, expr).unwrap_or_else(CheckResult::Unknown)
}

fn prune_step(
    ctx: &mut SymCtx<'_>,
    timeout_ms: u64,
    mut preds: Vec<AuxPred>,
    viol_fn: impl Fn(&AuxPred) -> Vec<String>,
) -> (Vec<AuxPred>, bool) {
    let mut flat_exprs = Vec::new();
    let mut owners = Vec::new();
    let mut trivial_drop = BTreeSet::new();
    for (i, p) in preds.iter().enumerate() {
        for v in viol_fn(p) {
            if v == "true" {
                trivial_drop.insert(i);
            } else if v != "false" {
                owners.push(i);
                flat_exprs.push(v);
            }
        }
    }
    if flat_exprs.is_empty() && trivial_drop.is_empty() {
        return (preds, true);
    }
    let mut drop_set = trivial_drop;
    if !flat_exprs.is_empty() {
        let step_ms = timeout_ms.min(1500);
        match ctx_batch_statuses(ctx, step_ms, &flat_exprs) {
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
    let mut idx = 0usize;
    preds.retain(|_| {
        let keep = !drop_set.contains(&idx);
        idx += 1;
        keep
    });
    (preds, false)
}

fn run_custom_fn(
    ctx: &mut SymCtx<'_>,
    func: &Function,
    state: &PathState,
    live_slots: u32,
    keep_conds: bool,
    unwind: usize,
) -> super::interp_sym::ExecSummary {
    let args = &state.frames.last().unwrap().slots[..live_slots as usize];
    let init = PathState {
        frames: vec![make_custom_frame(func, args)],
        heap: state.heap.clone(),
        conds: if keep_conds {
            state.conds.clone()
        } else {
            Vec::new()
        },
        back_edges: HashMap::new(),
        inducted_pcs: BTreeSet::new(),
    };
    run_states(ctx, vec![init], RunMode::CustomFn(func), unwind)
}

fn eval_inv_fn(
    ctx: &mut SymCtx<'_>,
    inv_fn: &Function,
    state: &PathState,
    live_slots: u32,
    unwind: usize,
) -> (String, Vec<FaultPath>) {
    let out = run_custom_fn(ctx, inv_fn, state, live_slots, false, unwind);
    let mut disj = Vec::new();
    for (rc, _, rv) in &out.returns {
        for (cs, leaf) in flatten_choices(rv) {
            if let SymVal::Bool(b) = leaf {
                let mut conj = rc.clone();
                if push_conds(&mut conj, &cs) && push_conds(&mut conj, &[b]) {
                    disj.push(smt_and_all(&conj));
                }
            }
        }
    }
    (smt_or_all(&disj), out.faults)
}

fn query_under(
    ctx: &mut SymCtx<'_>,
    timeout_ms: u64,
    base: &[String],
    extra: String,
) -> Option<CheckResult> {
    let mut cs = base.to_vec();
    push_conds(&mut cs, &[extra]).then(|| query_z3(timeout_ms, ctx, &smt_and_all(&cs)))
}

fn is_unsat_under(ctx: &mut SymCtx<'_>, timeout_ms: u64, base: &[String], viol: String) -> bool {
    query_under(ctx, timeout_ms, base, viol).is_none_or(|r| matches!(r, CheckResult::Unsat))
}

fn is_sat_under(ctx: &mut SymCtx<'_>, timeout_ms: u64, base: &[String], extra: String) -> bool {
    matches!(
        query_under(ctx, timeout_ms, base, extra),
        Some(CheckResult::Sat(_))
    )
}

fn pred_viols(
    pred: &AuxPred,
    states: &[PathState],
    fracs: &HashMap<String, super::domain::FracInfo>,
) -> Vec<String> {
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

fn collect_val_tags(val: &SymVal, tags: &mut BTreeSet<ValTag>) {
    for (_, leaf) in flatten_choices(val) {
        let tag = match leaf {
            SymVal::Num(_) => ValTag::Num,
            SymVal::Str(_) => ValTag::Str,
            SymVal::Bool(_) => ValTag::Bool,
            SymVal::Null => ValTag::Null,
            SymVal::Undefined => ValTag::Undef,
            _ => continue,
        };
        tags.insert(tag);
    }
}

fn discover_mod_set(ctx: &mut SymCtx<'_>, entry: &PathState, lm: &LoopMeta) -> ModSet {
    let code = &ctx.program.functions[lm.fn_id as usize].code;
    let f_idx = entry.frames.len() - 1;
    let is_cps = ctx.meta.await_sites.iter().any(|s| s.fn_id == lm.fn_id);
    let mut slots: BTreeMap<u32, BTreeSet<ValTag>> = BTreeMap::new();
    let mut const_bits = BTreeSet::new();
    let mut loop_consts = Vec::new();

    for pc in lm.head_pc..lm.exit_pc {
        if ctx
            .meta
            .await_sites
            .iter()
            .any(|s| s.fn_id == lm.fn_id && pc > s.suspend_pc && pc < s.after_restore_pc)
        {
            continue;
        }
        match code[pc as usize] {
            Op::Store(s) if s < lm.live_slots && !(is_cps && (3..8).contains(&s)) => {
                collect_val_tags(
                    &entry.frames[f_idx].slots[s as usize],
                    slots.entry(s).or_default(),
                );
            }
            Op::Number(at) => {
                let n = ctx.program.numbers[at as usize];
                if n.is_finite() && const_bits.insert(n.to_bits()) {
                    loop_consts.push(n);
                }
            }
            _ => {}
        }
    }

    let saved_decls = ctx.decls.len();
    let saved_mvs = ctx.model_vars.len();
    let saved_fracs = ctx.num_frac_vars.len();
    let mut dry = entry.clone();
    dry.conds.clear();
    dry.frames[f_idx].pc = lm.body_pc;
    for (&s, tags) in &slots {
        if tags.contains(&ValTag::Num) {
            dry.frames[f_idx].slots[s as usize] = ctx.fresh_num("dry", true, false).0;
        }
    }
    let dry_out = run_states(
        ctx,
        vec![dry],
        RunMode::LoopBody {
            target_depth: entry.frames.len(),
            fn_id: lm.fn_id,
            head_pc: lm.head_pc,
            exit_pc: lm.exit_pc,
            dry_limit: Some(32),
        },
        2,
    );
    ctx.decls.truncate(saved_decls);
    ctx.model_vars.truncate(saved_mvs);
    if ctx.num_frac_vars.len() > saved_fracs {
        ctx.num_frac_vars.retain(|k, _| !k.contains("dry_"));
    }

    let mut obj_fields = BTreeSet::new();
    let mut arrays = BTreeSet::new();
    let mut maps = BTreeSet::new();
    for post in dry_out
        .back_edges
        .iter()
        .chain(&dry_out.exits)
        .chain(&dry_out.caller_returns)
    {
        if let Some(pf) = post.frames.get(f_idx) {
            for (&s, tags) in &mut slots {
                collect_val_tags(&pf.slots[s as usize], tags);
            }
        }
        for (oid, pre_obj) in entry.heap.objs.iter().enumerate() {
            for (&k, pf) in &post.heap.objs[oid] {
                if pre_obj.get(&k) != Some(pf) {
                    obj_fields.insert((oid, k));
                }
            }
        }
        for (aid, pre_arr) in entry.heap.arrays.iter().enumerate() {
            if pre_arr != &post.heap.arrays[aid] {
                arrays.insert(aid);
            }
        }
        for (mid, pre_map) in entry.heap.maps.iter().enumerate() {
            if pre_map != &post.heap.maps[mid] {
                maps.insert(mid);
            }
        }
    }
    if is_cps && let Some(SymVal::Arr(frames_aid)) = entry.frames[f_idx].slots.get(4) {
        arrays.remove(frames_aid);
    }
    ModSet {
        slots,
        obj_fields,
        arrays,
        maps,
        loop_consts,
    }
}

fn havoc_arr(ctx: &mut SymCtx<'_>, arr: &SymArr, prefix: &str) -> SymArr {
    let origin = match arr {
        SymArr::Symbolic { origin, .. } => origin.clone(),
        SymArr::Exact(items) if matches!(items.first(), Some(SymVal::Str(_))) => {
            ElemOrigin::FreshString
        }
        SymArr::Exact(_) => ElemOrigin::FreshNumber,
    };
    let lv = ctx.fresh_decl(prefix, "Int");
    ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} 4294967295))"));
    SymArr::symbolic(lv, origin)
}

fn havoc_sym_field(
    ctx: &mut SymCtx<'_>,
    orig: &SymField,
    opt_prefix: &str,
    heap: &mut SymHeap,
) -> SymField {
    let hv = havoc_value(ctx, &orig.val, None, heap);
    let present = if orig.present == "true" {
        "true".to_string()
    } else {
        ctx.fresh_decl(opt_prefix, "Bool")
    };
    SymField { present, val: hv }
}

fn havoc_value(
    ctx: &mut SymCtx<'_>,
    orig: &SymVal,
    extra_tags: Option<&BTreeSet<ValTag>>,
    heap: &mut SymHeap,
) -> SymVal {
    let mut tags = BTreeSet::new();
    collect_val_tags(orig, &mut tags);
    if let Some(ext) = extra_tags {
        tags.extend(ext.iter().copied());
    }
    if tags.is_empty() {
        for (_, leaf) in flatten_choices(orig) {
            match leaf {
                SymVal::Arr(aid) => {
                    let ha = havoc_arr(ctx, &heap.arrays[aid].clone(), "harr_len");
                    return SymVal::Arr(heap.alloc_arr(ha));
                }
                SymVal::Map(mid) => {
                    let vs = heap.maps[mid].val_schema.or(Some(0));
                    return SymVal::Map(heap.alloc_map(SymMap::empty(vs)));
                }
                SymVal::Set(mid) => {
                    let vs = heap.maps[mid].val_schema.or(Some(0));
                    return SymVal::Set(heap.alloc_map(SymMap::empty(vs)));
                }
                SymVal::Obj(oid) => {
                    let fields = heap.objs[oid]
                        .clone()
                        .into_iter()
                        .map(|(k, f)| (k, havoc_sym_field(ctx, &f, "hopt", heap)))
                        .collect();
                    return SymVal::Obj(heap.alloc_obj(fields));
                }
                _ => {}
            }
        }
        return ctx.fresh_num("hval", true, false).0;
    }
    let variants = tags
        .into_iter()
        .map(|tag| match tag {
            ValTag::Num => ctx.fresh_num("hnum", true, false).0,
            ValTag::Str => ctx.fresh_str("hstr", false).0,
            ValTag::Bool => ctx.fresh_bool("hbool", false).0,
            ValTag::Null => SymVal::Null,
            ValTag::Undef => SymVal::Undefined,
        })
        .collect();
    ctx.fold_val_choices("hch", variants)
}

fn build_havoc_base(
    ctx: &mut SymCtx<'_>,
    entry: &PathState,
    lm: &LoopMeta,
    mod_set: &ModSet,
) -> PathState {
    let mut h = entry.clone();
    let f_idx = h.frames.len() - 1;
    h.frames[f_idx].pc = lm.head_pc;
    h.inducted_pcs.insert((lm.fn_id, lm.head_pc));
    for (&s, tags) in &mod_set.slots {
        let orig = entry.frames[f_idx].slots[s as usize].clone();
        h.frames[f_idx].slots[s as usize] = havoc_value(ctx, &orig, Some(tags), &mut h.heap);
    }
    for &(oid, k) in &mod_set.obj_fields {
        let field = match entry.heap.objs[oid].get(&k) {
            Some(orig_f) => havoc_sym_field(ctx, orig_f, "hf_opt", &mut h.heap),
            None => SymField {
                present: ctx.fresh_decl("hf_new", "Bool"),
                val: ctx.fresh_num("hf_nv", true, false).0,
            },
        };
        h.heap.objs[oid].insert(k, field);
    }
    for &aid in &mod_set.arrays {
        h.heap.arrays[aid] = havoc_arr(ctx, &entry.heap.arrays[aid], "hm_alen");
    }
    for &mid in &mod_set.maps {
        h.heap.maps[mid] = SymMap::empty(entry.heap.maps[mid].val_schema.or(Some(0)));
    }
    h
}

#[derive(Clone, Copy)]
enum PredTarget {
    Slot(u32),
    Field(usize, u32),
}

#[derive(Clone)]
enum PredKind {
    Int,
    Ge(String),
    Le(String),
    Lt(String),
}

#[derive(Clone)]
struct AuxPred(PredTarget, PredKind);

impl AuxPred {
    fn eval(
        &self,
        st: &PathState,
        fracs: &HashMap<String, super::domain::FracInfo>,
    ) -> Option<String> {
        let val = match self.0 {
            PredTarget::Slot(s) => st.frames.last()?.slots.get(s as usize)?,
            PredTarget::Field(o, k) => {
                let fld = st.heap.objs.get(o)?.get(&k)?;
                (fld.present == "true").then_some(&fld.val)?
            }
        };
        let SymVal::Num(n) = val else { return None };
        Some(match &self.1 {
            PredKind::Int => fracs
                .get(n)
                .map_or_else(|| format!("(num-is-int {n})"), |fi| fi.is_int_smt()),
            PredKind::Ge(b) => format!("(num-ge {n} {b})"),
            PredKind::Le(b) => format!("(num-le {n} {b})"),
            PredKind::Lt(b) => format!("(num-lt {n} {b})"),
        })
    }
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
    Some(match &heap.arrays[*aid] {
        SymArr::Exact(items) => smt_real_literal(items.len() as f64),
        SymArr::Symbolic {
            len_var, pushed, ..
        } if pushed.is_empty() => format!("(num-finite (to_real {len_var}))"),
        SymArr::Symbolic {
            len_var, pushed, ..
        } => format!("(num-finite (+ (to_real {len_var}) {}.0))", pushed.len()),
    })
}

fn detect_auto_counter(
    ctx: &mut SymCtx<'_>,
    entry: &PathState,
    lm: &LoopMeta,
    mod_set: &ModSet,
    timeout_ms: u64,
    unwind: usize,
) -> Option<AutoBound> {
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
            ctx,
            timeout_ms,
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

    let guard_pc = lm.guard_jump_pc?;
    if guard_pc < lm.head_pc + 2 {
        return None;
    }
    let code = &ctx.program.functions[lm.fn_id as usize].code;
    let Op::Load(counter_slot) = code[lm.head_pc as usize] else {
        return None;
    };
    if !mod_set.slots.contains_key(&counter_slot) {
        return None;
    }
    let is_le = match code[(guard_pc - 1) as usize] {
        Op::Lt => false,
        Op::Le => true,
        _ => return None,
    };
    let SymVal::Num(init_smt) = &entry.frames[f_idx].slots[counter_slot as usize] else {
        return None;
    };
    let init_f = parse_const_finite(init_smt)?;
    if init_f.fract() != 0.0 {
        return None;
    }
    const MUT_BUILTINS: [Builtin; 12] = [
        Builtin::Pop,
        Builtin::ArrReverse,
        Builtin::ArrShift,
        Builtin::ArrUnshift,
        Builtin::ArrSort,
        Builtin::ArrFill,
        Builtin::ArrSplice,
        Builtin::ObjAssign,
        Builtin::MapSet,
        Builtin::SetAdd,
        Builtin::MapDelete,
        Builtin::MapClear,
    ];
    let slice = &code[(lm.head_pc + 1) as usize..(guard_pc - 1) as usize];
    if slice.iter().any(|op| match op {
        Op::Load(s) => mod_set.slots.contains_key(s),
        Op::Get(k) => mod_set.obj_fields.iter().any(|(_, mk)| mk == k),
        Op::Builtin(b, _) => MUT_BUILTINS.contains(b),
        Op::Store(_) | Op::Call(_) | Op::Set(_) | Op::SetIndex | Op::Push => true,
        _ => false,
    }) {
        return None;
    }

    let mut sub_code = slice.to_vec();
    sub_code.push(Op::Return);
    let base_fn = &ctx.program.functions[lm.fn_id as usize];
    let sub_fn = Function {
        name: "__bound".to_string(),
        spans: vec![(0, 0); sub_code.len()],
        code: sub_code,
        params: lm.live_slots,
        handlers: Vec::new(),
        ..*base_fn
    };
    let sub_out = run_custom_fn(ctx, &sub_fn, entry, lm.live_slots, true, 4);
    if !sub_out.faults.is_empty() || sub_out.returns.len() != 1 {
        return None;
    }
    let SymVal::Num(bound_smt) = &sub_out.returns[0].2 else {
        return None;
    };

    let thresh = if is_le {
        (unwind as f64) - 1.0
    } else {
        unwind as f64
    };
    if parse_const_finite(bound_smt).is_some_and(|bf| bf - init_f <= thresh) {
        return None;
    }
    if bound_smt
        .strip_prefix("(num-finite (to_real ")
        .and_then(|r| r.strip_suffix("))"))
        .and_then(|v| ctx.max_int_bounds.get(v))
        .is_some_and(|&max_b| (max_b as f64) - init_f <= thresh)
    {
        return None;
    }

    let min_b = if is_le { init_f - 1.0 } else { init_f };
    let valid_b = format!(
        "(and (num-is-finite {bound_smt}) (>= (nval {bound_smt}) (nval {})))",
        smt_real_literal(min_b)
    );
    let span_gt = format!(
        "(> (- (nval {bound_smt}) (nval {init_smt})) (nval {}))",
        smt_real_literal(thresh)
    );
    if !is_unsat_under(ctx, timeout_ms, &entry.conds, smt_not(&valid_b))
        || !is_sat_under(ctx, timeout_ms, &entry.conds, span_gt)
    {
        return None;
    }
    let op_str = if is_le { "<=" } else { "<" };
    Some(AutoBound {
        counter_slot,
        init_smt: init_smt.clone(),
        bound_smt: bound_smt.clone(),
        is_le,
        desc: format!("{init_f} <= counter && counter {op_str}= bound (finite)"),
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
    let mut num_targets: Vec<(PredTarget, &String)> = Vec::new();
    for &s in mod_set.slots.keys() {
        if let SymVal::Num(n) = &entry.frames[f_idx].slots[s as usize] {
            num_targets.push((PredTarget::Slot(s), n));
        }
    }
    for &(oid, k) in &mod_set.obj_fields {
        if let Some(fld) = entry.heap.objs[oid].get(&k)
            && fld.present == "true"
            && let SymVal::Num(n) = &fld.val
        {
            num_targets.push((PredTarget::Field(oid, k), n));
        }
    }
    for (t, n) in num_targets {
        cands.push(AuxPred(t, PredKind::Int));
        if let Some(init_f) = parse_const_finite(n) {
            cands.push(AuxPred(t, PredKind::Ge(n.clone())));
            if is_auto {
                for &k in &mod_set.loop_consts {
                    if k >= init_f {
                        cands.push(AuxPred(t, PredKind::Le(smt_real_literal(k))));
                    }
                }
            }
        }
    }
    cands
}

pub(super) fn maybe_resume_await(
    ctx: &mut SymCtx<'_>,
    base_state: &PathState,
    popped_frame: &Frame,
    cur_fn: u32,
    cur_pc: u32,
    dry: bool,
    worklist: &mut Vec<PathState>,
) {
    let Some(site) = ctx
        .meta
        .await_sites
        .iter()
        .find(|s| s.fn_id == cur_fn && s.suspend_pc == cur_pc)
        .cloned()
    else {
        return;
    };
    let mut resumed = base_state.clone();
    let ans_val =
        ctx.meta
            .caps_ans_schemas
            .get(site.op_name)
            .cloned()
            .map_or(SymVal::Undefined, |schema| {
                ctx.instantiate_schema_node(&schema, schema.root, &mut resumed.heap, false, !dry, 0)
                    .0
            });
    let mut frame = popped_frame.clone();
    frame.stack.clear();
    if let Some(SymVal::Arr(aid)) = frame.slots.get(4).cloned() {
        let (SymArr::Exact(items) | SymArr::Symbolic { pushed: items, .. }) =
            &mut resumed.heap.arrays[aid];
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

fn push_failure(
    ctx: &mut SymCtx<'_>,
    status: ObligationStatus,
    location: &str,
    detail: String,
    model: Option<HashMap<String, SmtVal>>,
) -> InductOutcome {
    ctx.loop_failures.push(LoopFailure {
        status,
        location: location.to_string(),
        detail,
        model,
    });
    InductOutcome::Handled
}

fn check_vc(
    ctx: &mut SymCtx<'_>,
    res: CheckResult,
    location: &str,
    phase: &str,
    inv_src: &str,
) -> Option<InductOutcome> {
    match res {
        CheckResult::Unsat => None,
        CheckResult::Sat(m) => Some(push_failure(
            ctx,
            ObligationStatus::Falsified,
            location,
            format!("loop `@invariant` {phase} falsified (`{inv_src}`)"),
            Some(m),
        )),
        CheckResult::Unknown(r) => Some(push_failure(
            ctx,
            ObligationStatus::Unproved,
            location,
            format!("solver `{r}` checking `@invariant` {phase} (`{inv_src}`)"),
            None,
        )),
    }
}

fn prune_until_fixed(
    ctx: &mut SymCtx<'_>,
    timeout_ms: u64,
    mut active: Vec<AuxPred>,
    viol_fn: impl Fn(&AuxPred) -> Vec<String>,
) -> Vec<AuxPred> {
    while !active.is_empty() {
        let (next, ok) = prune_step(ctx, timeout_ms, active, &viol_fn);
        active = next;
        if ok {
            break;
        }
    }
    active
}

fn verify_inv_on_states(
    ctx: &mut SymCtx<'_>,
    inv_fn: &Function,
    states: &[PathState],
    lm: &LoopMeta,
    unwind: usize,
    phase: &str,
    inv_src: &str,
) -> Option<InductOutcome> {
    let timeout_ms = ctx.timeout_ms;
    let mut viols = Vec::new();
    for st in states {
        let (inv_expr, inv_faults) = eval_inv_fn(ctx, inv_fn, st, lm.live_slots, unwind);
        for f in &inv_faults {
            let mut fcs = st.conds.clone();
            if push_conds(&mut fcs, &f.conds)
                && let CheckResult::Sat(m) = query_z3(timeout_ms, ctx, &smt_and_all(&fcs))
            {
                return Some(push_failure(
                    ctx,
                    ObligationStatus::Falsified,
                    &lm.location,
                    format!("loop `@invariant` faulted on {phase} (`{inv_src}`)"),
                    Some(m),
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
            .map_or(CheckResult::Unsat, |v| query_z3(timeout_ms, ctx, v))
    } else {
        ctx_check_disjuncts(ctx, timeout_ms, &viols).unwrap_or_else(CheckResult::Unknown)
    };
    check_vc(ctx, res, &lm.location, phase, inv_src)
}

pub(super) fn try_induct_loop(
    ctx: &mut SymCtx<'_>,
    entry: PathState,
    cur_fn: u32,
    cur_pc: u32,
    unwind: usize,
    worklist: &mut Vec<PathState>,
    out: &mut ExecSummary,
) -> InductOutcome {
    if ctx.session.is_none() && ctx.z3_bin.is_none() {
        return InductOutcome::NotInducted(Box::new(entry));
    }
    let timeout_ms = ctx.timeout_ms;
    let Some(lm) = ctx
        .meta
        .loops
        .iter()
        .find(|l| l.fn_id == cur_fn && l.head_pc == cur_pc)
        .cloned()
    else {
        return InductOutcome::NotInducted(Box::new(entry));
    };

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
        let (src_len, origin, exact_pair) = match &entry.heap.arrays[src_aid] {
            SymArr::Exact(items)
                if items.len() <= 4
                    || (items.len() <= 8
                        && items.iter().all(
                            |v| matches!(v, SymVal::Num(s) if parse_const_finite(s).is_some()),
                        )) =>
            {
                return InductOutcome::NotInducted(Box::new(entry));
            }
            SymArr::Exact(items) => {
                let rev_items: Vec<SymVal> = items.iter().rev().cloned().collect();
                let pair = (
                    ctx.fold_val_choices("sort_el", rev_items.clone()),
                    ctx.fold_val_choices("sort_er", rev_items),
                );
                let orig = if matches!(items.first(), Some(SymVal::Str(_))) {
                    ElemOrigin::FreshString
                } else {
                    ElemOrigin::FreshNumber
                };
                (items.len().to_string(), orig, Some(pair))
            }
            sym @ SymArr::Symbolic { origin, .. } => (sym.sym_len_smt(), origin.clone(), None),
        };
        let mut cmp_st = entry.clone();
        if push_conds(&mut cmp_st.conds, &[format!("(>= {src_len} 2)")]) {
            let (left_el, right_el) = exact_pair.unwrap_or_else(|| {
                let (li, ri) = (ctx.fresh("sort_l"), ctx.fresh("sort_r"));
                (
                    ctx.symbolic_array_elem(src_aid, &origin, &li, &mut cmp_st.heap),
                    ctx.symbolic_array_elem(src_aid, &origin, &ri, &mut cmp_st.heap),
                )
            });
            cmp_st.frames[f_idx].slots[left_val_slot as usize] = left_el;
            cmp_st.frames[f_idx].slots[right_val_slot as usize] = right_el;
            cmp_st.frames[f_idx].stack.clear();
            cmp_st.frames[f_idx].pc = cmp_start_pc;
            let cmp_out = run_states(
                ctx,
                vec![cmp_st],
                RunMode::LoopBody {
                    target_depth: entry.frames.len(),
                    fn_id: lm.fn_id,
                    head_pc: u32::MAX,
                    exit_pc: cmp_end_pc,
                    dry_limit: None,
                },
                unwind,
            );
            out.absorb(cmp_out, false, worklist);
        }
        let mut post = entry;
        let sorted = SymArr::symbolic(ctx.fresh_int_eq("sort_len", &src_len), origin);
        post.frames[f_idx].slots[src_slot as usize] =
            SymVal::Arr(post.heap.alloc_arr(sorted.clone()));
        if in_place && let SymVal::Arr(orig_aid) = post.frames[f_idx].slots[arr_slot as usize] {
            post.heap.arrays[orig_aid] = sorted;
        }
        post.frames[f_idx].stack.clear();
        post.frames[f_idx].pc = lm.exit_pc;
        post.inducted_pcs.insert((lm.fn_id, lm.head_pc));
        record_cert(
            ctx,
            &lm.location,
            "automatic (merge sort)",
            "sorted.length == items.length",
        );
        worklist.push(post);
        return InductOutcome::Handled;
    }

    let mod_set = discover_mod_set(ctx, &entry, &lm);
    let auto_bound = match lm.inv_fn {
        Some(_) => None,
        None => match detect_auto_counter(ctx, &entry, &lm, &mod_set, timeout_ms, unwind) {
            Some(ab) => Some(ab),
            None => return InductOutcome::NotInducted(Box::new(entry)),
        },
    };

    if let (Some(inv_fn), Some(inv_src)) = (&lm.inv_fn, &lm.inv_src)
        && let Some(out) = verify_inv_on_states(
            ctx,
            inv_fn,
            std::slice::from_ref(&entry),
            &lm,
            unwind,
            "initiation",
            inv_src,
        )
    {
        return out;
    }

    let mut havoc_base = build_havoc_base(ctx, &entry, &lm, &mod_set);
    havoc_base.back_edges.clear();
    if let Some(inv_fn) = &lm.inv_fn {
        let (h_inv, _) = eval_inv_fn(ctx, inv_fn, &havoc_base, lm.live_slots, unwind);
        if !push_conds(&mut havoc_base.conds, &[h_inv]) {
            return InductOutcome::Handled;
        }
    }

    let fracs = ctx.num_frac_vars.clone();
    let entry_slice = std::slice::from_ref(&entry);
    let mut active = prune_until_fixed(
        ctx,
        timeout_ms,
        candidate_aux_preds(&entry, &lm, &mod_set, auto_bound.as_ref()),
        |p| pred_viols(p, entry_slice, &fracs),
    );

    let target_depth = entry.frames.len();
    let mut iter_out;
    loop {
        let mut h_try = havoc_base.clone();
        let aux_exprs: Vec<String> = active
            .iter()
            .filter_map(|p| p.eval(&h_try, &fracs))
            .collect();
        let _ = push_conds(&mut h_try.conds, &aux_exprs);
        iter_out = run_states(
            ctx,
            vec![h_try],
            RunMode::LoopBody {
                target_depth,
                fn_id: lm.fn_id,
                head_pc: lm.head_pc,
                exit_pc: lm.exit_pc,
                dry_limit: None,
            },
            unwind,
        );
        if active.is_empty() || iter_out.back_edges.is_empty() {
            break;
        }
        let fracs_step = ctx.num_frac_vars.clone();
        let (next, ok) = prune_step(ctx, timeout_ms, active, |p| {
            pred_viols(p, &iter_out.back_edges, &fracs_step)
        });
        active = next;
        if ok {
            break;
        }
    }

    if let (Some(inv_fn), Some(inv_src)) = (&lm.inv_fn, &lm.inv_src) {
        if let Some(out) = verify_inv_on_states(
            ctx,
            inv_fn,
            &iter_out.back_edges,
            &lm,
            unwind,
            "consecution",
            inv_src,
        ) {
            return out;
        }
        record_cert(ctx, &lm.location, "explicit (@invariant)", inv_src);
    } else if let Some(ab) = &auto_bound {
        let f_idx = havoc_base.frames.len() - 1;
        let SymVal::Num(pre_c) = &havoc_base.frames[f_idx].slots[ab.counter_slot as usize] else {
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
            let step_ok =
                format!("(and (num-is-int {post_c}) (>= (nval {post_c}) (+ (nval {pre_c}) 1.0)))");
            is_unsat_under(ctx, timeout_ms, &b.conds, smt_not(&step_ok))
        });
        if !progressed {
            return InductOutcome::NotInducted(Box::new(entry));
        }
        record_cert(ctx, &lm.location, "automatic (bounded counter)", &ab.desc);
    }

    out.absorb(iter_out, true, worklist);
    InductOutcome::Handled
}

fn record_cert(ctx: &mut SymCtx<'_>, location: &str, kind: &'static str, formula: &str) {
    if !ctx
        .loop_certs
        .iter()
        .any(|c| c.location == location && c.kind == kind)
    {
        ctx.loop_certs.push(LoopCertEntry {
            location: location.to_string(),
            kind,
            formula: formula.to_string(),
            status: ObligationStatus::Proved,
        });
    }
}
