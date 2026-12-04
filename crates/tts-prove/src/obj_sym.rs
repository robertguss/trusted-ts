use tts_kernel::names::Names;

use crate::domain::SymCtx;
use crate::smt::{smt_and_all, smt_not, smt_or_all, smt_string_literal};
use crate::types::{ElemOrigin, OpenObjKind, SymField, SymObj, SymVal};
use crate::unwind_sym::PathState;

pub(crate) fn entries(names: &Names, obj: &SymObj) -> Vec<(String, SymField)> {
    let mut named: Vec<_> = obj.fields.iter().collect();
    named.sort_by_key(|&(k, _)| names.index(*k).map_or((1u8, 0), |i| (0, i)));
    named
        .into_iter()
        .map(|(&k, field)| (smt_string_literal(names.units(k)), field.clone()))
        .chain(obj.dyn_entries.iter().cloned())
        .collect()
}

pub(crate) fn matches_key(query: &str, key: &str) -> String {
    if query == key {
        "true".to_string()
    } else if query.starts_with('"') && key.starts_with('"') {
        "false".to_string()
    } else {
        format!("(= {query} {key})")
    }
}

fn open_presence(ctx: &mut SymCtx<'_>, obj: &SymObj, key: &str) -> String {
    if let Some(field) = obj.open_reads.get(key) {
        return field.present.clone();
    }
    let Some(kind) = &obj.open_kind else {
        return "false".to_string();
    };
    let present = ctx.fresh_decl("open_has", "Bool");
    let mut conds = vec![present];
    if let OpenObjKind::FromEntries(_, len) = kind {
        conds.push(format!("(> {len} 0)"));
    }
    conds.extend(obj.omitted.iter().map(|k| smt_not(&matches_key(key, k))));
    smt_and_all(&conds)
}

pub(crate) fn has(ctx: &mut SymCtx<'_>, names: &Names, obj: &SymObj, key: &str) -> String {
    let mut disj = vec![open_presence(ctx, obj, key)];
    disj.extend(
        obj.open_reads
            .iter()
            .map(|(k, f)| smt_and_all(&[matches_key(key, k), f.present.clone()])),
    );
    disj.extend(
        entries(names, obj)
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
        return entries(names, &obj)
            .into_iter()
            .fold(SymVal::Undefined, |out, (k, f)| {
                SymVal::choice(smt_and_all(&[matches_key(key, &k), f.present]), f.val, out)
            });
    }
    let rows = entries(names, &obj);
    let mut out = SymVal::Undefined;
    if let Some(field) = obj.open_reads.get(key) {
        out = field.get_val();
    } else if let Some(kind) = &obj.open_kind {
        let present = open_presence(ctx, &obj, key);
        let mut conds = st.conds.clone();
        conds.push(present.clone());
        let origin = match kind {
            OpenObjKind::Json(depth) => ElemOrigin::JsonVal(*depth),
            OpenObjKind::FromEntries(origin, _) => origin.clone(),
        };
        let val = ctx.instantiate_elem(&origin, &mut st.heap, false, &conds).0;
        let field = SymField { val, present };
        out = field.get_val();
        for (prior, sampled) in &obj.open_reads {
            out = SymVal::choice(matches_key(key, prior), sampled.get_val(), out);
        }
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
