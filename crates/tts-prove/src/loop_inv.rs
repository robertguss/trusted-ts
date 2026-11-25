//! Z3 Floyd-Hoare inductive loop-invariant verifier (`/** @invariant ... */` & automatic bounded-counter induction, `contract/contract.md` §10.2).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tts_kernel::bytecode::{Builtin, Function, Op};

use super::domain::{
    ElemOrigin, SymArr, SymCtx, SymField, SymHeap, SymMap, SymVal, flatten_choices, push_conds,
    smt_and_all, smt_not, smt_or_all,
};
use super::interp_sym::{
    FaultPath, Frame, PathState, RunMode, UnwindPath, make_custom_frame, parse_const_finite,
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

fn eval_inv_fn(
    ctx: &mut SymCtx<'_>,
    inv_fn: &Function,
    state: &PathState,
    live_slots: u32,
    unwind: usize,
) -> (String, Vec<FaultPath>) {
    let args = &state.frames.last().unwrap().slots[..live_slots as usize];
    let init = PathState {
        frames: vec![make_custom_frame(inv_fn, args)],
        heap: state.heap.clone(),
        conds: Vec::new(),
        back_edges: HashMap::new(),
        inducted_pcs: BTreeSet::new(),
    };
    let out = run_states(ctx, vec![init], RunMode::CustomFn(inv_fn), unwind);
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

fn collect_val_tags(val: &SymVal, tags: &mut BTreeSet<ValTag>) {
    for (_, leaf) in flatten_choices(val) {
        match leaf {
            SymVal::Num(_) => {
                tags.insert(ValTag::Num);
            }
            SymVal::Str(_) => {
                tags.insert(ValTag::Str);
            }
            SymVal::Bool(_) => {
                tags.insert(ValTag::Bool);
            }
            SymVal::Null => {
                tags.insert(ValTag::Null);
            }
            SymVal::Undefined => {
                tags.insert(ValTag::Undef);
            }
            _ => {}
        }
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
                if pre_obj.get(&k).is_none_or(|ef| {
                    ef.present != pf.present || format!("{:?}", ef.val) != format!("{:?}", pf.val)
                }) {
                    obj_fields.insert((oid, k));
                }
            }
        }
        for (aid, pre_arr) in entry.heap.arrays.iter().enumerate() {
            if format!("{pre_arr:?}") != format!("{:?}", post.heap.arrays[aid]) {
                arrays.insert(aid);
            }
        }
        for (mid, pre_map) in entry.heap.maps.iter().enumerate() {
            if format!("{pre_map:?}") != format!("{:?}", post.heap.maps[mid]) {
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

fn fresh_bool_var(ctx: &mut SymCtx<'_>, prefix: &str) -> String {
    match ctx.fresh_bool(prefix, false).0 {
        SymVal::Bool(s) => s,
        _ => "true".to_string(),
    }
}

fn havoc_arr(ctx: &mut SymCtx<'_>, arr: &SymArr, prefix: &str) -> SymArr {
    let origin = match arr {
        SymArr::Symbolic { origin, .. } => origin.clone(),
        SymArr::Exact(items) => match items.first() {
            Some(SymVal::Str(_)) => ElemOrigin::FreshString,
            _ => ElemOrigin::FreshNumber,
        },
    };
    let lv = ctx.fresh(prefix);
    ctx.decl_const(&lv, "Int", false);
    ctx.assert_global(&format!("(and (>= {lv} 0) (<= {lv} 4294967295))"));
    SymArr::Symbolic {
        len_var: lv,
        origin,
        writes: Vec::new(),
        pushed: Vec::new(),
    }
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
                    return SymVal::Map(heap.alloc_map(SymMap {
                        entries: Vec::new(),
                        deleted: Vec::new(),
                        val_schema: vs,
                    }));
                }
                SymVal::Obj(oid) => {
                    let cloned = heap.objs[oid].clone();
                    let mut fields = BTreeMap::new();
                    for (k, f) in cloned {
                        let hv = havoc_value(ctx, &f.val, None, heap);
                        let pres = if f.present == "true" {
                            "true".to_string()
                        } else {
                            fresh_bool_var(ctx, "hopt")
                        };
                        fields.insert(
                            k,
                            SymField {
                                present: pres,
                                val: hv,
                            },
                        );
                    }
                    return SymVal::Obj(heap.alloc_obj(fields));
                }
                _ => {}
            }
        }
        return ctx.fresh_num("hval", true, false).0;
    }
    let mut variants: Vec<SymVal> = tags
        .into_iter()
        .map(|tag| match tag {
            ValTag::Num => ctx.fresh_num("hnum", true, false).0,
            ValTag::Str => ctx.fresh_str("hstr", false).0,
            ValTag::Bool => ctx.fresh_bool("hbool", false).0,
            ValTag::Null => SymVal::Null,
            ValTag::Undef => SymVal::Undefined,
        })
        .collect();
    let mut cur = variants.pop().unwrap();
    while let Some(v) = variants.pop() {
        let cv = ctx.fresh("hch");
        ctx.decl_const(&cv, "Bool", false);
        cur = SymVal::Choice {
            cond: cv,
            then_val: Box::new(v),
            else_val: Box::new(cur),
        };
    }
    cur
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
        let field = if let Some(orig_f) = entry.heap.objs[oid].get(&k).cloned() {
            let hv = havoc_value(ctx, &orig_f.val, None, &mut h.heap);
            let pres = if orig_f.present == "true" {
                "true".to_string()
            } else {
                fresh_bool_var(ctx, "hf_opt")
            };
            SymField {
                present: pres,
                val: hv,
            }
        } else {
            SymField {
                present: fresh_bool_var(ctx, "hf_new"),
                val: ctx.fresh_num("hf_nv", true, false).0,
            }
        };
        h.heap.objs[oid].insert(k, field);
    }
    for &aid in &mod_set.arrays {
        h.heap.arrays[aid] = havoc_arr(ctx, &entry.heap.arrays[aid], "hm_alen");
    }
    for &mid in &mod_set.maps {
        let vs = entry.heap.maps[mid].val_schema.or(Some(0));
        h.heap.maps[mid] = SymMap {
            entries: Vec::new(),
            deleted: Vec::new(),
            val_schema: vs,
        };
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
        let f = st.frames.last()?;
        let n = match self.0 {
            PredTarget::Slot(s) => match f.slots.get(s as usize)? {
                SymVal::Num(n) => n.as_str(),
                _ => return None,
            },
            PredTarget::Field(o, k) => {
                let fld = st.heap.objs.get(o)?.get(&k)?;
                match (&fld.val, fld.present.as_str()) {
                    (SymVal::Num(n), "true") => n.as_str(),
                    _ => return None,
                }
            }
        };
        Some(match &self.1 {
            PredKind::Int => match fracs.get(n) {
                Some(fi) => fi.is_int_smt(),
                None => format!("(num-is-int {n})"),
            },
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
        let mut ex_cs = entry.conds.clone();
        if !push_conds(&mut ex_cs, &[format!("(> (nval {bound_smt}) {unwind}.0)")])
            || !matches!(
                query_z3(timeout_ms, ctx, &smt_and_all(&ex_cs)),
                CheckResult::Sat(_)
            )
        {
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
    let slice = &code[(lm.head_pc + 1) as usize..(guard_pc - 1) as usize];
    if slice.iter().any(|op| match op {
        Op::Load(s) => mod_set.slots.contains_key(s),
        Op::Get(k) => mod_set.obj_fields.iter().any(|(_, mk)| mk == k),
        Op::Store(_)
        | Op::Call(_)
        | Op::Set(_)
        | Op::SetIndex
        | Op::Push
        | Op::Builtin(
            Builtin::Pop
            | Builtin::ArrReverse
            | Builtin::ArrShift
            | Builtin::ArrUnshift
            | Builtin::ArrSort,
            _,
        ) => true,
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
        slots: base_fn.slots,
        frame: base_fn.frame,
        file: base_fn.file,
        handlers: Vec::new(),
    };
    let sub_st = PathState {
        frames: vec![make_custom_frame(
            &sub_fn,
            &entry.frames[f_idx].slots[..lm.live_slots as usize],
        )],
        heap: entry.heap.clone(),
        conds: entry.conds.clone(),
        back_edges: HashMap::new(),
        inducted_pcs: BTreeSet::new(),
    };
    let sub_out = run_states(ctx, vec![sub_st], RunMode::CustomFn(&sub_fn), 4);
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
    if let Some(bf) = parse_const_finite(bound_smt)
        && bf - init_f <= thresh
    {
        return None;
    }
    if let Some(max_b) = bound_smt
        .strip_prefix("(num-finite (to_real ")
        .and_then(|r| r.strip_suffix("))"))
        .and_then(|v| ctx.max_int_bounds.get(v))
        .copied()
        && (max_b as f64) - init_f <= thresh
    {
        return None;
    }

    let min_b = if is_le { init_f - 1.0 } else { init_f };
    let valid_b = format!(
        "(and (num-is-finite {bound_smt}) (>= (nval {bound_smt}) (nval {})))",
        smt_real_literal(min_b)
    );
    let mut bad_b = entry.conds.clone();
    if push_conds(&mut bad_b, &[smt_not(&valid_b)])
        && !matches!(
            query_z3(timeout_ms, ctx, &smt_and_all(&bad_b)),
            CheckResult::Unsat
        )
    {
        return None;
    }
    let mut ex_cs = entry.conds.clone();
    let span_gt = format!(
        "(> (- (nval {bound_smt}) (nval {init_smt})) (nval {}))",
        smt_real_literal(thresh)
    );
    if !push_conds(&mut ex_cs, &[span_gt])
        || !matches!(
            query_z3(timeout_ms, ctx, &smt_and_all(&ex_cs)),
            CheckResult::Sat(_)
        )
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
        cands.push(AuxPred(t, PredKind::Int));
        cands.push(AuxPred(t, PredKind::Ge(ab.init_smt.clone())));
        if !ab.is_le {
            cands.push(AuxPred(t, PredKind::Le(ab.bound_smt.clone())));
        }
        cands.push(AuxPred(
            t,
            PredKind::Lt(format!("(num-add {} (num-finite 1.0))", ab.bound_smt)),
        ));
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
    let ans_val = if let Some(schema) = ctx.meta.caps_ans_schemas.get(site.op_name).cloned() {
        ctx.instantiate_schema_node(&schema, schema.root, &mut resumed.heap, false, !dry, 0)
            .0
    } else {
        SymVal::Undefined
    };
    let mut frame = popped_frame.clone();
    frame.stack.clear();
    if let Some(SymVal::Arr(aid)) = frame.slots.get(4).cloned() {
        match &mut resumed.heap.arrays[aid] {
            SymArr::Exact(items) => {
                items.pop();
            }
            SymArr::Symbolic { pushed, .. } => {
                pushed.pop();
            }
        }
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

fn check_faults_on_state(
    ctx: &mut SymCtx<'_>,
    base_conds: &[String],
    inv_faults: &[FaultPath],
    location: &str,
    phase: &str,
    inv_src: &str,
) -> Option<InductOutcome> {
    if ctx.session.is_none() && ctx.z3_bin.is_none() {
        return None;
    }
    let timeout_ms = ctx.timeout_ms;
    for f in inv_faults {
        let mut fcs = base_conds.to_vec();
        if push_conds(&mut fcs, &f.conds)
            && let CheckResult::Sat(m) = query_z3(timeout_ms, ctx, &smt_and_all(&fcs))
        {
            return Some(push_failure(
                ctx,
                ObligationStatus::Falsified,
                location,
                format!("loop `@invariant` faulted on {phase} (`{inv_src}`)"),
                Some(m),
            ));
        }
    }
    None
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

#[allow(clippy::too_many_arguments)]
pub(super) fn try_induct_loop(
    ctx: &mut SymCtx<'_>,
    entry: PathState,
    cur_fn: u32,
    cur_pc: u32,
    unwind: usize,
    worklist: &mut Vec<PathState>,
    returns: &mut Vec<(Vec<String>, SymHeap, SymVal)>,
    faults: &mut Vec<FaultPath>,
    unwinds: &mut Vec<UnwindPath>,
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
                let mut pick = |tag: &str| {
                    let mut acc = items[0].clone();
                    for it in &items[1..] {
                        let SymVal::Bool(cond) = ctx.fresh_bool(tag, false).0 else {
                            unreachable!()
                        };
                        acc = SymVal::Choice {
                            cond,
                            then_val: Box::new(it.clone()),
                            else_val: Box::new(acc),
                        };
                    }
                    acc
                };
                let pair = (pick("sort_el"), pick("sort_er"));
                let orig = if matches!(items.first(), Some(SymVal::Str(_))) {
                    ElemOrigin::FreshString
                } else {
                    ElemOrigin::FreshNumber
                };
                (items.len().to_string(), orig, Some(pair))
            }
            SymArr::Symbolic {
                len_var,
                origin,
                pushed,
                ..
            } => {
                let sl = if pushed.is_empty() {
                    len_var.clone()
                } else {
                    format!("(+ {len_var} {})", pushed.len())
                };
                (sl, origin.clone(), None)
            }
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
            faults.extend(cmp_out.faults);
            unwinds.extend(cmp_out.unwinds);
            returns.extend(cmp_out.returns);
            worklist.extend(cmp_out.caller_returns);
        }
        let mut post = entry;
        let lv = ctx.fresh("sort_len");
        ctx.decl_const(&lv, "Int", false);
        ctx.assert_global(&format!("(= {lv} {src_len})"));
        let sorted = SymArr::Symbolic {
            len_var: lv,
            origin,
            writes: Vec::new(),
            pushed: Vec::new(),
        };
        let sorted_aid = post.heap.alloc_arr(sorted.clone());
        post.frames[f_idx].slots[src_slot as usize] = SymVal::Arr(sorted_aid);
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
    let auto_bound = if lm.inv_fn.is_none() {
        let Some(ab) = detect_auto_counter(ctx, &entry, &lm, &mod_set, timeout_ms, unwind) else {
            return InductOutcome::NotInducted(Box::new(entry));
        };
        Some(ab)
    } else {
        None
    };

    if let (Some(inv_fn), Some(inv_src)) = (&lm.inv_fn, &lm.inv_src) {
        let (init_true, init_faults) = eval_inv_fn(ctx, inv_fn, &entry, lm.live_slots, unwind);
        if let Some(out) = check_faults_on_state(
            ctx,
            &entry.conds,
            &init_faults,
            &lm.location,
            "initiation",
            inv_src,
        ) {
            return out;
        }
        let mut init_viol = entry.conds.clone();
        if push_conds(&mut init_viol, &[smt_not(&init_true)]) {
            let res = query_z3(timeout_ms, ctx, &smt_and_all(&init_viol));
            if let Some(out) = check_vc(ctx, res, &lm.location, "initiation", inv_src) {
                return out;
            }
        }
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
    let mut active = candidate_aux_preds(&entry, &lm, &mod_set, auto_bound.as_ref());
    while !active.is_empty() {
        let (next, ok) = prune_step(ctx, timeout_ms, active, |p| {
            let Some(pe) = p.eval(&entry, &fracs) else {
                return vec!["true".to_string()];
            };
            let mut cs = entry.conds.clone();
            if push_conds(&mut cs, &[smt_not(&pe)]) {
                vec![smt_and_all(&cs)]
            } else {
                Vec::new()
            }
        });
        active = next;
        if ok {
            break;
        }
    }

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
            let mut bv = Vec::new();
            for b in &iter_out.back_edges {
                let Some(pe) = p.eval(b, &fracs_step) else {
                    return vec!["true".to_string()];
                };
                let mut vcs = b.conds.clone();
                if push_conds(&mut vcs, &[smt_not(&pe)]) {
                    bv.push(smt_and_all(&vcs));
                }
            }
            bv
        });
        active = next;
        if ok {
            break;
        }
    }

    if let (Some(inv_fn), Some(inv_src)) = (&lm.inv_fn, &lm.inv_src) {
        let mut cons_viols = Vec::new();
        for b in &iter_out.back_edges {
            let (post_true, post_faults) = eval_inv_fn(ctx, inv_fn, b, lm.live_slots, unwind);
            if let Some(out) = check_faults_on_state(
                ctx,
                &b.conds,
                &post_faults,
                &lm.location,
                "consecution",
                inv_src,
            ) {
                return out;
            }
            let mut vcs = b.conds.clone();
            if push_conds(&mut vcs, &[smt_not(&post_true)]) {
                cons_viols.push(smt_and_all(&vcs));
            }
        }
        let res =
            ctx_check_disjuncts(ctx, timeout_ms, &cons_viols).unwrap_or_else(CheckResult::Unknown);
        if let Some(out) = check_vc(ctx, res, &lm.location, "consecution", inv_src) {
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
            let mut vcs = b.conds.clone();
            !push_conds(&mut vcs, &[smt_not(&step_ok)])
                || matches!(
                    query_z3(timeout_ms, ctx, &smt_and_all(&vcs)),
                    CheckResult::Unsat
                )
        });
        if !progressed {
            return InductOutcome::NotInducted(Box::new(entry));
        }
        record_cert(ctx, &lm.location, "automatic (bounded counter)", &ab.desc);
    }

    faults.extend(iter_out.faults);
    unwinds.extend(iter_out.unwinds);
    returns.extend(iter_out.returns);
    worklist.extend(iter_out.caller_returns);
    worklist.extend(iter_out.exits);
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
