//! Pure symbolic domain value, heap, and environment types.

use std::collections::{BTreeMap, HashMap};

use tts_engine::compiler::meta::ProgramMeta;
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;

use super::smt::{SmtVal, smt_real_literal};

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
    pub(crate) fn choice(cond: String, then_val: Self, else_val: Self) -> Self {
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
pub(crate) enum InstSource<'a> {
    State(u32),
    PrevState(u32),
    Msg(u32),
    CapAns(&'a str),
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
    StateSchema(u32),
    MsgType(u32),
    FreshString,
    FreshNumber,
    Filled(Box<SymVal>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SymField {
    pub present: String,
    pub val: SymVal,
}

impl SymField {
    pub fn definite(val: SymVal) -> Self {
        SymField {
            present: "true".to_string(),
            val,
        }
    }

    pub fn get_val(&self) -> SymVal {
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
        len_var: String,
        origin: ElemOrigin,
        writes: Vec<(String, SymVal)>,
        pushed: Vec<SymVal>,
    },
}

impl SymArr {
    pub(crate) fn symbolic(len_var: String, origin: ElemOrigin) -> Self {
        SymArr::Symbolic {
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
            SymArr::Symbolic { origin, .. } => origin.clone(),
            SymArr::Exact(items) if matches!(items.first(), Some(SymVal::Str(_))) => {
                ElemOrigin::FreshString
            }
            SymArr::Exact(_) => ElemOrigin::FreshNumber,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SymMap {
    pub entries: Vec<(String, SymVal)>,
    pub deleted: Vec<String>,
    pub val_schema: Option<u32>,
}

impl SymMap {
    pub(crate) fn empty(val_schema: Option<u32>) -> Self {
        SymMap {
            entries: Vec::new(),
            deleted: Vec::new(),
            val_schema,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SymHeap {
    pub objs: Vec<BTreeMap<u32, SymField>>,
    pub arrays: Vec<SymArr>,
    pub maps: Vec<SymMap>,
}

impl SymHeap {
    pub fn alloc_obj(&mut self, fields: BTreeMap<u32, SymField>) -> usize {
        self.objs.push(fields);
        self.objs.len() - 1
    }

    pub fn alloc_arr(&mut self, arr: SymArr) -> usize {
        self.arrays.push(arr);
        self.arrays.len() - 1
    }

    pub fn alloc_map(&mut self, map: SymMap) -> usize {
        self.maps.push(map);
        self.maps.len() - 1
    }
}

#[derive(Clone, Debug)]
pub(crate) enum JsonTpl {
    Const(String),
    Num {
        kind_var: String,
        val_var: String,
    },
    Str(String),
    Bool(String),
    ArrayExact(Vec<JsonTpl>),
    ArraySym {
        arr_id: usize,
        len_var: String,
    },
    Object(Vec<(String, Option<String>, JsonTpl)>),
    Choice {
        cond_var: String,
        then_tpl: Box<JsonTpl>,
        else_tpl: Box<JsonTpl>,
    },
    Unserializable,
}
