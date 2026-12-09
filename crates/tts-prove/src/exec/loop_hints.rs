//! Houdini auxiliary predicate definitions and candidate `/** @invariant ... */` rendering (`contract.md` §10.2).

use std::collections::BTreeSet;

use tts_engine::compiler::loop_meta::LoopMeta;

use super::mod_set::ModSet;
use crate::domain::FracSnapshot;
use crate::smt::parse_const_finite;
use crate::types::{PathState, ProveEnv, SymVal};

#[derive(Clone, Copy)]
pub(super) enum PredTarget {
    Slot(u32),
    Field(usize, u32),
}

#[derive(Clone)]
pub(super) enum PredKind {
    Int,
    Ge(String),
    Le(String),
    Lt(String),
}

#[derive(Clone)]
pub(super) struct AuxPred(pub(super) PredTarget, pub(super) PredKind);

impl AuxPred {
    pub(super) fn eval(&self, st: &PathState, fracs: &FracSnapshot) -> Option<String> {
        let val = match self.0 {
            PredTarget::Slot(s) => st.frames.last()?.slots.get(s as usize)?,
            PredTarget::Field(o, k) => {
                let fld = st.heap.object(o).fields.get(&k)?;
                (fld.present == "true").then_some(&fld.val)?
            }
        };
        let SymVal::Num(n) = val else { return None };
        Some(match &self.1 {
            PredKind::Int => fracs.is_int_smt(n),
            PredKind::Ge(b) => format!("(num-ge {n} {b})"),
            PredKind::Le(b) => format!("(num-le {n} {b})"),
            PredKind::Lt(b) => format!("(num-lt {n} {b})"),
        })
    }
}

fn is_valid_ts_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn format_ts_const(f: f64) -> Option<String> {
    if !f.is_finite() {
        return None;
    }
    if f == 0.0 {
        return Some("0".to_string());
    }
    if f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0 {
        return Some(format!("{}", f as i64));
    }
    Some(format!("{f}"))
}

fn resolve_ts_target(
    env: ProveEnv<'_>,
    entry: &PathState,
    lm: &LoopMeta,
    target: PredTarget,
) -> Option<String> {
    match target {
        PredTarget::Slot(s) => lm
            .slot_names
            .get(s as usize)
            .and_then(|n| n.as_deref())
            .filter(|n| is_valid_ts_ident(n))
            .map(str::to_string),
        PredTarget::Field(oid, key_id) => {
            let fname = String::from_utf16_lossy(env.names.units(key_id));
            if !is_valid_ts_ident(&fname) {
                return None;
            }
            let frame = entry.frames.last()?;
            for (slot_idx, slot_val) in frame.slots.iter().enumerate() {
                if matches!(slot_val, SymVal::Obj(o) if *o == oid)
                    && let Some(Some(obj_name)) = lm.slot_names.get(slot_idx)
                    && is_valid_ts_ident(obj_name)
                {
                    return Some(format!("{obj_name}.{fname}"));
                }
            }
            None
        }
    }
}

fn resolve_ts_bound(
    env: ProveEnv<'_>,
    entry: &PathState,
    lm: &LoopMeta,
    smt_expr: &str,
    loop_consts: &[f64],
) -> Option<String> {
    if let Some(f) = parse_const_finite(smt_expr) {
        if f == 36028797018963968.0 && !loop_consts.contains(&f) {
            return None;
        }
        return format_ts_const(f);
    }
    let frame = entry.frames.last()?;
    for (slot_idx, slot_val) in frame.slots.iter().enumerate() {
        let Some(Some(name)) = lm.slot_names.get(slot_idx) else {
            continue;
        };
        if !is_valid_ts_ident(name) {
            continue;
        }
        match slot_val {
            SymVal::Num(n) if n == smt_expr => return Some(name.clone()),
            SymVal::Arr(aid) if entry.heap.array(*aid).sym_len_num_smt() == smt_expr => {
                return Some(format!("{name}.length"));
            }
            SymVal::Obj(oid) => {
                for (&key_id, fld) in &entry.heap.object(*oid).fields {
                    if fld.present != "true" {
                        continue;
                    }
                    let fname = String::from_utf16_lossy(env.names.units(key_id));
                    if !is_valid_ts_ident(&fname) {
                        continue;
                    }
                    match &fld.val {
                        SymVal::Num(n) if n == smt_expr => return Some(format!("{name}.{fname}")),
                        SymVal::Arr(aid)
                            if entry.heap.array(*aid).sym_len_num_smt() == smt_expr =>
                        {
                            return Some(format!("{name}.{fname}.length"));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn render_aux_candidates(
    env: ProveEnv<'_>,
    entry: &PathState,
    lm: &LoopMeta,
    preds: &[AuxPred],
    loop_consts: &[f64],
) -> Vec<String> {
    let mut clauses: Vec<(String, u8, String)> = Vec::new();
    let mut le_bounds: BTreeSet<(String, String)> = BTreeSet::new();
    for p in preds {
        if let PredKind::Le(b) = &p.1
            && let (Some(lhs), Some(rhs)) = (
                resolve_ts_target(env, entry, lm, p.0),
                resolve_ts_bound(env, entry, lm, b, loop_consts),
            )
            && lhs != rhs
        {
            le_bounds.insert((lhs, rhs));
        }
    }
    for p in preds {
        let Some(lhs) = resolve_ts_target(env, entry, lm, p.0) else {
            continue;
        };
        let entry_clause = match &p.1 {
            PredKind::Int => Some((0u8, format!("Number.isInteger({lhs})"))),
            PredKind::Ge(b) => resolve_ts_bound(env, entry, lm, b, loop_consts)
                .filter(|rhs| rhs != &lhs)
                .map(|rhs| (1u8, format!("{lhs} >= {rhs}"))),
            PredKind::Le(b) => resolve_ts_bound(env, entry, lm, b, loop_consts)
                .filter(|rhs| rhs != &lhs)
                .map(|rhs| (2u8, format!("{lhs} <= {rhs}"))),
            PredKind::Lt(b) => {
                if let Some(inner) = b
                    .strip_prefix("(num-add ")
                    .and_then(|r| r.strip_suffix(" (num-finite 1.0))"))
                {
                    resolve_ts_bound(env, entry, lm, inner, loop_consts)
                        .filter(|rhs| {
                            rhs != &lhs && !le_bounds.contains(&(lhs.clone(), rhs.clone()))
                        })
                        .map(|rhs| (2u8, format!("{lhs} <= {rhs}")))
                } else {
                    resolve_ts_bound(env, entry, lm, b, loop_consts)
                        .filter(|rhs| rhs != &lhs)
                        .map(|rhs| (3u8, format!("{lhs} < {rhs}")))
                }
            }
        };
        if let Some((rank, clause)) = entry_clause {
            clauses.push((lhs, rank, clause));
        }
    }
    clauses.sort();
    clauses.dedup_by(|a, b| a.2 == b.2);
    if clauses.is_empty() {
        return Vec::new();
    }
    let body = clauses
        .into_iter()
        .map(|(_, _, c)| c)
        .collect::<Vec<_>>()
        .join(" && ");
    vec![format!("/** @invariant {body} */")]
}

pub(super) fn extra_synthesis_preds(
    env: ProveEnv<'_>,
    entry: &PathState,
    lm: &LoopMeta,
    mod_set: &ModSet,
) -> Vec<AuxPred> {
    let mut out = Vec::new();
    let Some(frame) = entry.frames.last() else {
        return out;
    };
    let mut bounds: Vec<String> = vec!["(num-finite 0.0)".to_string()];
    for (slot_idx, slot_val) in frame.slots.iter().enumerate() {
        if mod_set.slots.contains_key(&(slot_idx as u32)) {
            continue;
        }
        let Some(Some(name)) = lm.slot_names.get(slot_idx) else {
            continue;
        };
        if !is_valid_ts_ident(name) {
            continue;
        }
        match slot_val {
            SymVal::Num(n) => bounds.push(n.clone()),
            SymVal::Arr(aid) if !mod_set.arrays.contains(aid) => {
                bounds.push(entry.heap.array(*aid).sym_len_num_smt());
            }
            SymVal::Obj(oid) => {
                for (&key_id, fld) in &entry.heap.object(*oid).fields {
                    if fld.present != "true" || mod_set.obj_fields.contains(&(*oid, key_id)) {
                        continue;
                    }
                    let fname = String::from_utf16_lossy(env.names.units(key_id));
                    if !is_valid_ts_ident(&fname) {
                        continue;
                    }
                    match &fld.val {
                        SymVal::Num(n) => bounds.push(n.clone()),
                        SymVal::Arr(aid) if !mod_set.arrays.contains(aid) => {
                            bounds.push(entry.heap.array(*aid).sym_len_num_smt());
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        if bounds.len() >= 8 {
            break;
        }
    }
    bounds.sort();
    bounds.dedup();
    for &s in mod_set.slots.keys() {
        if lm
            .slot_names
            .get(s as usize)
            .and_then(|o| o.as_deref())
            .is_none()
        {
            continue;
        }
        if matches!(frame.slots.get(s as usize), Some(SymVal::Num(_))) {
            let t = PredTarget::Slot(s);
            for b in &bounds {
                out.push(AuxPred(t, PredKind::Ge(b.clone())));
                if b != "(num-finite 0.0)" {
                    out.push(AuxPred(t, PredKind::Le(b.clone())));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    use tts_engine::compiler::loop_meta::LoopKindMeta;
    use tts_engine::compiler::meta::{ProgramMeta, ShapeSchema};
    use tts_kernel::bytecode::Program;
    use tts_kernel::names::Names;

    use super::*;
    use crate::types::{ElemOrigin, Frame, SymArr, SymField, SymHeap};

    #[test]
    fn renders_constants_and_lt_predicates_cleanly() {
        assert!(!is_valid_ts_ident(""));
        assert!(!is_valid_ts_ident("9x"));
        assert!(is_valid_ts_ident("$i_1"));
        assert_eq!(format_ts_const(f64::NAN), None);
        assert_eq!(format_ts_const(0.0), Some("0".to_string()));
        assert_eq!(format_ts_const(12.0), Some("12".to_string()));
        assert_eq!(format_ts_const(1.5), Some("1.5".to_string()));

        let mut names = Names::default();
        let k_len = names.intern(&"items".encode_utf16().collect::<Vec<_>>());
        let prog = Program::default();
        let meta = ProgramMeta {
            module_sources: Vec::new(),
            state_schema: ShapeSchema::default(),
            prev_state_schema: None,
            state_schema_hash: String::new(),
            msg_schema: ShapeSchema::default(),
            out_schema: ShapeSchema::default(),
            async_handle: false,
            declared_labels: BTreeSet::new(),
            sanitizers: Vec::new(),
            sanitizer_calls: Vec::new(),
            handle_returns: Vec::new(),
            loops: Vec::new(),
            await_sites: Vec::new(),
            caps_ans_schemas: HashMap::new(),
        };
        let env = ProveEnv {
            program: &prog,
            names: &names,
            meta: &meta,
        };
        let mut heap = SymHeap::default();
        let arr_id = heap.alloc_arr(SymArr::symbolic(
            "a_len".to_string(),
            ElemOrigin::FreshNumber,
        ));
        let obj_id = heap.alloc_obj(BTreeMap::from([(
            k_len,
            SymField::definite(SymVal::Arr(arr_id)),
        )]));
        let entry = PathState {
            frames: vec![Frame {
                fn_id: 0,
                pc: 0,
                slots: vec![SymVal::Num("i0".into()), SymVal::Obj(obj_id)],
                stack: Vec::new(),
            }],
            heap,
            conds: Vec::new(),
            back_edges: HashMap::new(),
            inducted_pcs: BTreeSet::new(),
        };
        let lm = LoopMeta {
            fn_id: 0,
            head_pc: 0,
            guard_jump_pc: None,
            body_pc: 0,
            exit_pc: 1,
            live_slots: 2,
            slot_names: vec![Some("i".into()), Some("s".into())],
            kind: LoopKindMeta::While,
            location: "t.ts:1:1".to_string(),
            inv_src: None,
            inv_fn: None,
        };
        let len_smt = entry.heap.array(arr_id).sym_len_num_smt();
        let preds = vec![
            AuxPred(PredTarget::Slot(0), PredKind::Int),
            AuxPred(PredTarget::Slot(0), PredKind::Ge("(num-finite 0.0)".into())),
            AuxPred(
                PredTarget::Slot(0),
                PredKind::Lt(format!("(num-add {len_smt} (num-finite 1.0))")),
            ),
            AuxPred(
                PredTarget::Slot(0),
                PredKind::Lt("(num-finite 10.0)".into()),
            ),
        ];
        let rendered = render_aux_candidates(env, &entry, &lm, &preds, &[]);
        assert_eq!(rendered.len(), 1);
        assert!(rendered[0].contains("Number.isInteger(i)"));
        assert!(rendered[0].contains("i >= 0"));
        assert!(rendered[0].contains("i <= s.items.length"));
        assert!(rendered[0].contains("i < 10"));
        assert!(render_aux_candidates(env, &entry, &lm, &[], &[]).is_empty());
    }
}
