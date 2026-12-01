//! Taint lattice, crossing-effect, and sanitizer metadata data types (`contract.md` §10.2).

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::Function;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaintVal {
    pub direct: BTreeSet<String>,
    pub fields: BTreeMap<String, TaintVal>,
    pub elem: Option<Box<TaintVal>>,
}

impl TaintVal {
    pub fn from_labels(labels: BTreeSet<String>) -> Self {
        TaintVal {
            direct: labels,
            fields: BTreeMap::new(),
            elem: None,
        }
    }

    pub fn join(&mut self, other: &TaintVal) {
        self.direct.extend(other.direct.iter().cloned());
        for (k, v) in &other.fields {
            self.fields.entry(k.clone()).or_default().join(v);
        }
        if let Some(other_elem) = &other.elem {
            match &mut self.elem {
                Some(cur) => cur.join(other_elem),
                None => self.elem = Some(other_elem.clone()),
            }
        }
    }

    pub fn joined(mut self, other: &TaintVal) -> Self {
        self.join(other);
        self
    }

    pub fn all_labels(&self) -> BTreeSet<String> {
        let mut out = self.direct.clone();
        for v in self.fields.values() {
            out.extend(v.all_labels());
        }
        if let Some(e) = &self.elem {
            out.extend(e.all_labels());
        }
        out
    }

    pub fn strip_labels(&self, stripped: &BTreeSet<String>) -> Self {
        TaintVal {
            direct: self
                .direct
                .iter()
                .filter(|l| !stripped.contains(*l))
                .cloned()
                .collect(),
            fields: self
                .fields
                .iter()
                .map(|(k, v)| (k.clone(), v.strip_labels(stripped)))
                .collect(),
            elem: self
                .elem
                .as_ref()
                .map(|e| Box::new(e.strip_labels(stripped))),
        }
    }

    pub fn get_field(&self, name: &str) -> TaintVal {
        let mut out = TaintVal::from_labels(self.direct.clone());
        if let Some(f) = self.fields.get(name) {
            out.join(f);
        }
        if let Some(e) = &self.elem {
            out.join(e);
        }
        out
    }

    pub fn get_elem(&self) -> TaintVal {
        let mut out = TaintVal::from_labels(self.direct.clone());
        if let Some(e) = &self.elem {
            out.join(e);
        }
        for f in self.fields.values() {
            out.join(f);
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct SanitizerInfo {
    pub function: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub stripped_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SanitizerCallSite {
    pub function: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub stripped_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum CrossingEffect {
    StandaloneReply(TaintVal),
    HostReply {
        is_stop: bool,
        taint: TaintVal,
    },
    HostAsk {
        box_name: Option<String>,
        taint: TaintVal,
    },
    HostHttp {
        origin_name: Option<String>,
        taint: TaintVal,
    },
    HostPeer {
        to_name: Option<String>,
        taint: TaintVal,
    },
    HostKv {
        store_name: Option<String>,
        taint: TaintVal,
    },
    HostCrypto {
        key_name: Option<String>,
        taint: TaintVal,
    },
    HostTimer,
}

impl CrossingEffect {
    pub fn strip_labels(&self, stripped: &BTreeSet<String>) -> Self {
        let s = |t: &TaintVal| t.strip_labels(stripped);
        match self {
            Self::StandaloneReply(tv) => Self::StandaloneReply(s(tv)),
            Self::HostReply { is_stop, taint } => Self::HostReply {
                is_stop: *is_stop,
                taint: s(taint),
            },
            Self::HostAsk { box_name, taint } => Self::HostAsk {
                box_name: box_name.clone(),
                taint: s(taint),
            },
            Self::HostHttp { origin_name, taint } => Self::HostHttp {
                origin_name: origin_name.clone(),
                taint: s(taint),
            },
            Self::HostPeer { to_name, taint } => Self::HostPeer {
                to_name: to_name.clone(),
                taint: s(taint),
            },
            Self::HostKv { store_name, taint } => Self::HostKv {
                store_name: store_name.clone(),
                taint: s(taint),
            },
            Self::HostCrypto { key_name, taint } => Self::HostCrypto {
                key_name: key_name.clone(),
                taint: s(taint),
            },
            Self::HostTimer => Self::HostTimer,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HandleReturnSite {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub next_state_taint: TaintVal,
    pub effect: CrossingEffect,
}

impl HandleReturnSite {
    pub(crate) fn strip_labels(&self, stripped: &BTreeSet<String>) -> Self {
        Self {
            file: self.file.clone(),
            line: self.line,
            col: self.col,
            next_state_taint: self.next_state_taint.strip_labels(stripped),
            effect: self.effect.strip_labels(stripped),
        }
    }
}

pub(crate) struct FnAst<'a> {
    pub mod_idx: usize,
    pub func: &'a Function<'a>,
    pub sanitizer: Option<SanitizerInfo>,
    pub caps_param: Option<usize>,
}
