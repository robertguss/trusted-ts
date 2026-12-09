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
    Unclassified(TaintVal),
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
    ToolCall {
        tool_name: String,
        taint: TaintVal,
    },
    HostTimer,
}

impl CrossingEffect {
    pub(crate) fn with_payload(&self, taint: TaintVal) -> Self {
        match self {
            Self::StandaloneReply(_) => Self::StandaloneReply(taint),
            Self::Unclassified(_) => Self::Unclassified(taint),
            Self::HostReply { is_stop, .. } => Self::HostReply {
                is_stop: *is_stop,
                taint,
            },
            Self::HostAsk { box_name, .. } => Self::HostAsk {
                box_name: box_name.clone(),
                taint,
            },
            Self::HostHttp { origin_name, .. } => Self::HostHttp {
                origin_name: origin_name.clone(),
                taint,
            },
            Self::HostPeer { to_name, .. } => Self::HostPeer {
                to_name: to_name.clone(),
                taint,
            },
            Self::HostKv { store_name, .. } => Self::HostKv {
                store_name: store_name.clone(),
                taint,
            },
            Self::HostCrypto { key_name, .. } => Self::HostCrypto {
                key_name: key_name.clone(),
                taint,
            },
            Self::ToolCall { tool_name, .. } => Self::ToolCall {
                tool_name: tool_name.clone(),
                taint,
            },
            Self::HostTimer => Self::HostTimer,
        }
    }

    pub(crate) fn clear_target(&mut self) {
        match self {
            Self::HostAsk { box_name, .. } => *box_name = None,
            Self::HostHttp { origin_name, .. } => *origin_name = None,
            Self::HostPeer { to_name, .. } => *to_name = None,
            Self::HostKv { store_name, .. } => *store_name = None,
            Self::HostCrypto { key_name, .. } => *key_name = None,
            _ => {}
        }
    }

    pub fn strip_labels(&self, stripped: &BTreeSet<String>) -> Self {
        let taint = match self {
            Self::StandaloneReply(taint)
            | Self::Unclassified(taint)
            | Self::HostReply { taint, .. }
            | Self::HostAsk { taint, .. }
            | Self::HostHttp { taint, .. }
            | Self::HostPeer { taint, .. }
            | Self::HostKv { taint, .. }
            | Self::HostCrypto { taint, .. }
            | Self::ToolCall { taint, .. } => taint,
            Self::HostTimer => return Self::HostTimer,
        };
        self.with_payload(taint.strip_labels(stripped))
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

pub(crate) struct FnAst<'a> {
    pub mod_idx: usize,
    pub func: &'a Function<'a>,
    pub sanitizer: Option<SanitizerInfo>,
    pub caps_param: Option<usize>,
}
