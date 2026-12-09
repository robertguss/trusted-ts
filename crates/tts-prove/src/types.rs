//! Pure symbolic domain value, heap, and environment types.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use tts_engine::compiler::meta::ProgramMeta;
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;

use super::smt::{SmtVal, push_conds, smt_real_literal, smt_string_literal};

#[derive(Clone, Copy)]
pub(crate) struct ProveEnv<'p> {
    pub program: &'p Program,
    pub names: &'p Names,
    pub meta: &'p ProgramMeta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObligationStatus {
    Proved,
    Falsified,
    Unproved,
}

impl ObligationStatus {
    pub fn label(self) -> &'static str {
        match self {
            ObligationStatus::Proved => "PROVED",
            ObligationStatus::Falsified => "FALSIFIED",
            ObligationStatus::Unproved => "UNPROVED",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoopCertEntry {
    pub location: String,
    pub kind: &'static str,
    pub formula: String,
    pub status: ObligationStatus,
}

#[derive(Clone, Debug)]
pub(crate) struct LoopFailure {
    pub status: ObligationStatus,
    pub location: String,
    pub detail: String,
    pub model: Option<HashMap<String, SmtVal>>,
    pub candidate_invariants: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SymVal {
    Num(String),
    Str(String),
    Bool(String),
    Null,
    Undefined,
    Obj(usize),
    Arr(usize),
    Map(usize),
    Set(usize),
    Choice {
        cond: String,
        then_val: Box<SymVal>,
        else_val: Box<SymVal>,
    },
}

impl SymVal {
    pub(crate) fn can_reference_heap(&self) -> bool {
        match self {
            Self::Obj(_) | Self::Arr(_) | Self::Map(_) | Self::Set(_) => true,
            Self::Choice {
                then_val, else_val, ..
            } => then_val.can_reference_heap() || else_val.can_reference_heap(),
            _ => false,
        }
    }

    pub(crate) fn choice(cond: String, then_val: Self, else_val: Self) -> Self {
        if cond == "true" || then_val == else_val {
            return then_val;
        }
        if cond == "false" {
            return else_val;
        }
        SymVal::Choice {
            cond,
            then_val: Box::new(then_val),
            else_val: Box::new(else_val),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum IntConstraint<'a> {
    Eq(&'a str, Option<i64>),
    Range(i64, Option<i64>, bool),
}

#[derive(Clone, Copy)]
pub(crate) enum InstSource {
    State(u32),
    PrevState(u32),
    Msg(u32),
    CapAns(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShapeSource {
    State,
    PrevState,
    Cap(&'static str),
}

impl ShapeSource {
    pub(crate) fn schema(
        self,
        meta: &ProgramMeta,
    ) -> Option<&tts_engine::compiler::meta::ShapeSchema> {
        match self {
            Self::State => Some(&meta.state_schema),
            Self::PrevState => meta.prev_state_schema.as_ref(),
            Self::Cap(op) => meta.caps_ans_schemas.get(op),
        }
    }
}

pub(crate) enum LoopRecord<'a> {
    Cert {
        location: &'a str,
        kind: &'static str,
        formula: &'a str,
    },
    Failure(LoopFailure),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ElemOrigin {
    Shape(ShapeSource, u32, usize),
    MsgType(u32, usize),
    FreshString,
    FreshBool,
    FreshNumber,
    OpaqueTuple,
    JsonVal(usize),
    Values(Vec<SymVal>),
    Union(Vec<ElemOrigin>),
    Entry(Box<ElemOrigin>, bool),
    Filled(Box<SymVal>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SymField {
    pub present: String,
    pub val: SymVal,
}

impl SymField {
    pub(crate) fn definite(val: SymVal) -> Self {
        SymField {
            present: "true".to_string(),
            val,
        }
    }

    pub(crate) fn get_val(&self) -> SymVal {
        if self.present == "true" {
            self.val.clone()
        } else {
            SymVal::choice(self.present.clone(), self.val.clone(), SymVal::Undefined)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SymArr {
    Exact(Vec<SymVal>),
    Symbolic {
        epoch: u32,
        len_var: String,
        origin: ElemOrigin,
        writes: Vec<(String, SymVal)>,
        pushed: Vec<SymVal>,
    },
}

impl SymArr {
    pub(crate) fn symbolic(len_var: String, origin: ElemOrigin) -> Self {
        SymArr::Symbolic {
            epoch: 0,
            len_var,
            origin,
            writes: Vec::new(),
            pushed: Vec::new(),
        }
    }

    pub(crate) fn sym_len_smt(&self) -> String {
        match self {
            SymArr::Exact(items) => items.len().to_string(),
            SymArr::Symbolic {
                len_var, pushed, ..
            } if pushed.is_empty() => len_var.clone(),
            SymArr::Symbolic {
                len_var, pushed, ..
            } => format!("(+ {len_var} {})", pushed.len()),
        }
    }

    pub(crate) fn sym_len_num_smt(&self) -> String {
        match self {
            SymArr::Exact(items) => smt_real_literal(items.len() as f64),
            SymArr::Symbolic {
                len_var, pushed, ..
            } if pushed.is_empty() => {
                format!("(num-finite (to_real {len_var}))")
            }
            SymArr::Symbolic {
                len_var, pushed, ..
            } => {
                format!("(num-finite (+ (to_real {len_var}) {}.0))", pushed.len())
            }
        }
    }

    pub(crate) fn inferred_origin(&self) -> ElemOrigin {
        match self {
            SymArr::Exact(items) => ElemOrigin::Values(items.clone()),
            SymArr::Symbolic {
                origin,
                writes,
                pushed,
                ..
            } if !writes.is_empty() || !pushed.is_empty() => {
                let added = writes
                    .iter()
                    .map(|(_, v)| v)
                    .chain(pushed)
                    .cloned()
                    .collect();
                ElemOrigin::Union(vec![origin.clone(), ElemOrigin::Values(added)])
            }
            SymArr::Symbolic { origin, .. } => origin.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SymMap {
    pub entries: Vec<(String, SymVal)>,
    pub deleted: Vec<String>,
    pub val_schema: Option<u32>,
    pub val_origin: Option<ElemOrigin>,
}

impl SymMap {
    pub(crate) fn empty(val_schema: Option<u32>) -> Self {
        SymMap {
            entries: Vec::new(),
            deleted: Vec::new(),
            val_schema,
            val_origin: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OpenObjKind {
    Json(usize),
    FromEntries(ElemOrigin, String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SymObj {
    pub fields: BTreeMap<u32, SymField>,
    pub dyn_entries: Vec<(String, SymField)>,
    pub open_kind: Option<OpenObjKind>,
    pub omitted: Vec<String>,
    pub open_presence: Option<String>,
    pub open_reads: BTreeMap<String, SymField>,
}

impl SymObj {
    pub(crate) fn is_closed_shape(&self) -> bool {
        self.open_kind.is_none() && self.dyn_entries.is_empty()
    }

    pub(crate) fn entries(&self, names: &Names) -> Vec<(String, SymField)> {
        let mut named: Vec<_> = self.fields.iter().collect();
        named.sort_by_key(|&(k, _)| names.index(*k).map_or((1u8, 0), |i| (0, i)));
        named
            .into_iter()
            .map(|(&k, field)| (smt_string_literal(names.units(k)), field.clone()))
            .chain(self.dyn_entries.iter().cloned())
            .collect()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SymHeap {
    objs: Vec<SymObj>,
    arrays: Vec<SymArr>,
    maps: Vec<SymMap>,
    sampled_elems: BTreeMap<usize, BTreeMap<(String, String), ElemSample>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ElemSample {
    value: SymVal,
    base: SymVal,
}

impl SymHeap {
    pub(crate) fn array(&self, id: usize) -> &SymArr {
        &self.arrays[id]
    }

    pub(crate) fn array_mut(&mut self, id: usize) -> &mut SymArr {
        &mut self.arrays[id]
    }

    pub(crate) fn indexed_arrays(&self) -> impl Iterator<Item = (usize, &SymArr)> {
        self.arrays.iter().enumerate()
    }

    pub(crate) fn object(&self, id: usize) -> &SymObj {
        &self.objs[id]
    }

    pub(crate) fn object_mut(&mut self, id: usize) -> &mut SymObj {
        &mut self.objs[id]
    }

    pub(crate) fn indexed_objs(&self) -> impl Iterator<Item = (usize, &SymObj)> {
        self.objs.iter().enumerate()
    }

    pub(crate) fn map(&self, id: usize) -> &SymMap {
        &self.maps[id]
    }

    pub(crate) fn map_mut(&mut self, id: usize) -> &mut SymMap {
        &mut self.maps[id]
    }

    pub(crate) fn indexed_maps(&self) -> impl Iterator<Item = (usize, &SymMap)> {
        self.maps.iter().enumerate()
    }

    pub(crate) fn sampled_elem(&self, array: usize, length: &str, index: &str) -> Option<&SymVal> {
        self.sampled_elems
            .get(&array)?
            .get(&(length.to_string(), index.to_string()))
            .map(|sample| &sample.value)
    }

    pub(crate) fn save_elem(
        &mut self,
        array: usize,
        length: &str,
        index: &str,
        value: SymVal,
        base: SymVal,
    ) {
        self.sampled_elems.entry(array).or_default().insert(
            (length.to_string(), index.to_string()),
            ElemSample { value, base },
        );
    }

    pub(crate) fn composite_samples(&self, array: usize) -> impl Iterator<Item = &SymVal> {
        self.sampled_elems
            .get(&array)
            .into_iter()
            .flat_map(BTreeMap::values)
            .map(|sample| &sample.base)
    }

    pub(crate) fn import_elem(&mut self, val: &SymVal, source: &Self) -> SymVal {
        if source.objs.is_empty() && source.arrays.is_empty() && source.maps.is_empty() {
            return val.clone();
        }
        let (bo, ba, bm) = (self.objs.len(), self.arrays.len(), self.maps.len());
        let rb = |v: &SymVal| rebase_elem_val(v, bo, ba, bm);
        self.objs.extend(source.objs.iter().map(|obj| {
            let field = |f: &SymField| SymField {
                present: f.present.clone(),
                val: rb(&f.val),
            };
            SymObj {
                fields: obj.fields.iter().map(|(&k, f)| (k, field(f))).collect(),
                dyn_entries: obj
                    .dyn_entries
                    .iter()
                    .map(|(k, f)| (k.clone(), field(f)))
                    .collect(),
                open_kind: obj.open_kind.clone(),
                omitted: obj.omitted.clone(),
                open_presence: obj.open_presence.clone(),
                open_reads: obj
                    .open_reads
                    .iter()
                    .map(|(key, value)| (key.clone(), field(value)))
                    .collect(),
            }
        }));
        self.arrays
            .extend(source.arrays.iter().map(|arr| match arr {
                SymArr::Exact(items) => SymArr::Exact(items.iter().map(rb).collect()),
                SymArr::Symbolic {
                    epoch,
                    len_var,
                    origin,
                    writes,
                    pushed,
                } => SymArr::Symbolic {
                    epoch: *epoch,
                    len_var: len_var.clone(),
                    origin: origin.clone(),
                    writes: writes.iter().map(|(k, v)| (k.clone(), rb(v))).collect(),
                    pushed: pushed.iter().map(rb).collect(),
                },
            }));
        self.maps.extend(source.maps.iter().map(|m| SymMap {
            entries: m.entries.iter().map(|(k, v)| (k.clone(), rb(v))).collect(),
            deleted: m.deleted.clone(),
            val_schema: m.val_schema,
            val_origin: m.val_origin.clone(),
        }));
        rb(val)
    }

    pub(crate) fn alloc_obj(&mut self, fields: BTreeMap<u32, SymField>) -> usize {
        self.alloc_sym_obj(SymObj {
            fields,
            ..SymObj::default()
        })
    }

    pub(crate) fn alloc_sym_obj(&mut self, obj: SymObj) -> usize {
        self.objs.push(obj);
        self.objs.len() - 1
    }

    pub(crate) fn alloc_arr(&mut self, arr: SymArr) -> usize {
        self.arrays.push(arr);
        self.arrays.len() - 1
    }

    pub(crate) fn alloc_map(&mut self, map: SymMap) -> usize {
        self.maps.push(map);
        self.maps.len() - 1
    }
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

#[derive(Clone, Debug)]
pub(crate) enum JsonTpl {
    Const(String),
    Num {
        kind_var: String,
        val_var: String,
        neg_zero_var: String,
    },
    Str(String),
    Bool(String),
    ArrayExact(Vec<JsonTpl>),
    ArraySym {
        arr_id: usize,
        len_var: String,
    },
    Object(Vec<(String, Option<String>, JsonTpl)>),
    OpenObject {
        fields: Vec<(String, Option<String>, JsonTpl)>,
        extra: Box<(String, JsonTpl, JsonTpl)>,
    },
    Collection {
        is_map: bool,
        row: Box<(String, JsonTpl, JsonTpl)>,
    },
    Undefined,
    Choice {
        cond_var: String,
        then_tpl: Box<JsonTpl>,
        else_tpl: Box<JsonTpl>,
    },
    Unserializable,
}

fn rebase_elem_val(val: &SymVal, bo: usize, ba: usize, bm: usize) -> SymVal {
    match val {
        SymVal::Obj(o) => SymVal::Obj(o + bo),
        SymVal::Arr(a) => SymVal::Arr(a + ba),
        SymVal::Map(m) => SymVal::Map(m + bm),
        SymVal::Set(s) => SymVal::Set(s + bm),
        SymVal::Choice {
            cond,
            then_val,
            else_val,
        } => SymVal::choice(
            cond.clone(),
            rebase_elem_val(then_val, bo, ba, bm),
            rebase_elem_val(else_val, bo, ba, bm),
        ),
        other => other.clone(),
    }
}
