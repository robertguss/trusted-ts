use tts_kernel::names::Names;

use crate::domain::SymCtx;
use crate::smt::{matches_key, smt_and_all, smt_not, smt_or_all, smt_string_literal};
use crate::types::{ElemOrigin, OpenObjKind, SymField, SymObj, SymVal};
use crate::unwind_sym::PathState;

fn open_presence(obj: &SymObj, key: &str) -> String {
    let Some(kind) = &obj.open_kind else {
        return "false".to_string();
    };
    let predicate = obj
        .open_presence
        .as_deref()
        .expect("open object presence predicate");
    let mut conds = vec![format!("({predicate} {key})")];
    if let OpenObjKind::FromEntries(_, len) = kind {
        conds.push(format!("(> {len} 0)"));
    }
    conds.extend(obj.omitted.iter().map(|k| smt_not(&matches_key(key, k))));
    smt_and_all(&conds)
}

pub(crate) fn has(names: &Names, obj: &SymObj, key: &str) -> String {
    let mut disj = vec![open_presence(obj, key)];
    disj.extend(
        obj.entries(names)
            .into_iter()
            .map(|(k, f)| smt_and_all(&[matches_key(key, &k), f.present])),
    );
    smt_or_all(&disj)
}

pub(crate) fn get(
    ctx: &mut SymCtx<'_>,
    names: &Names,
    st: &mut PathState,
    oid: usize,
    key: &str,
) -> SymVal {
    let obj = st.heap.object(oid).clone();
    if obj.is_closed_shape() {
        return obj
            .entries(names)
            .into_iter()
            .fold(SymVal::Undefined, |out, (k, f)| {
                SymVal::choice(smt_and_all(&[matches_key(key, &k), f.present]), f.val, out)
            });
    }
    let rows = obj.entries(names);
    let mut out = SymVal::Undefined;
    if let Some(field) = obj.open_reads.get(key) {
        out = field.get_val();
    } else if let Some(kind) = &obj.open_kind {
        let present = open_presence(&obj, key);
        let mut conds = st.conds.clone();
        conds.push(present.clone());
        let origin = match kind {
            OpenObjKind::Json(depth) => ElemOrigin::JsonVal(*depth),
            OpenObjKind::FromEntries(origin, _) => origin.clone(),
        };
        let mut val = ctx.instantiate_elem(&origin, &mut st.heap, false, &conds).0;
        for (prior, sampled) in &obj.open_reads {
            val = SymVal::choice(matches_key(key, prior), sampled.val.clone(), val);
        }
        let field = SymField { val, present };
        out = field.get_val();
        st.heap
            .object_mut(oid)
            .open_reads
            .insert(key.to_string(), field);
    }
    rows.into_iter().fold(out, |prev, (k, f)| {
        SymVal::choice(smt_and_all(&[matches_key(key, &k), f.present]), f.val, prev)
    })
}

pub(crate) fn set(names: &Names, obj: &mut SymObj, key: u32, val: SymVal) {
    if obj.dyn_entries.is_empty() {
        obj.fields.insert(key, SymField::definite(val));
    } else {
        obj.dyn_entries.push((
            smt_string_literal(names.units(key)),
            SymField::definite(val),
        ));
    }
}
