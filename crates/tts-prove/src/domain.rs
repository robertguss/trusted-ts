//! Encapsulated symbolic execution context (`SymCtx`), schema instantiation, and JSON counterexample materializer.

mod inst;
mod numeric;
mod solver;

use std::collections::HashMap;
use std::fmt::Write;

use tts_engine::compiler::loop_meta::LoopKindMeta;
use tts_kernel::bytecode::{Builtin, Op};

use super::smt::smt_string_literal;
use super::types::{
    JsonTpl, LoopCertEntry, LoopFailure, LoopRecord, ObligationStatus, ProveEnv, SymHeap, SymVal,
};
use super::z3_session::Z3Session;

#[derive(Clone, Debug)]
pub(crate) struct FracSnapshot {
    frac: HashMap<String, FracInfo>,
    derived: HashMap<String, String>,
}

#[derive(Clone, Debug)]
struct FracInfo {
    kind_ok: String,
    frac_smt: String,
    min_i: i64,
    max_excl: i64,
}

const STR_WF: u8 = 1;
const STR_LATIN1: u8 = 2;
const STR_URI: u8 = 4;
const STR_B64: u8 = 8;
const STR_BMP: u8 = 16;

#[derive(Default)]
struct SymTables {
    decls: String,
    model_vars: Vec<String>,
    integer_inputs: Vec<String>,
    next_id: usize,
    arr_elem_cache: HashMap<(usize, u32, String, String), (SymVal, SymHeap)>,
    arr_elem_tpls: HashMap<(usize, usize), JsonTpl>,
    max_int_bounds: HashMap<String, i64>,
    num_frac_vars: HashMap<String, FracInfo>,
    int_derived_guards: HashMap<String, String>,
    rounded_nums: HashMap<(u8, String, String), String>,
    rounding_constraints: Vec<(String, String)>,
    str_props: HashMap<String, u8>,
    utf16_lens: HashMap<String, String>,
    excluded_guards: HashMap<(String, String), bool>,
    str_guards: HashMap<String, (Vec<String>, Vec<String>)>,
    inst_unwinds: Vec<Vec<String>>,
    loop_certs: Vec<LoopCertEntry>,
    loop_failures: Vec<LoopFailure>,
}

pub(crate) struct SymCtx<'p> {
    env: ProveEnv<'p>,
    session: &'p mut Z3Session,
    timeout_ms: u64,
    use_frac_decomp: bool,
    t: SymTables,
}

impl<'p> SymCtx<'p> {
    pub(crate) fn new(env: ProveEnv<'p>, session: &'p mut Z3Session, timeout_ms: u64) -> Self {
        let use_frac_decomp = env.meta.loops.iter().any(|l| l.kind == LoopKindMeta::Hof)
            || env.program.functions.iter().any(|f| {
                f.code.iter().any(|op| {
                    matches!(
                        op,
                        Op::Builtin(Builtin::NumIsInteger | Builtin::NumIsSafeInteger, _)
                    )
                })
            });
        SymCtx {
            env,
            session,
            timeout_ms,
            use_frac_decomp,
            t: SymTables::default(),
        }
    }

    fn fresh(&mut self, prefix: &str) -> String {
        let id = self.t.next_id;
        self.t.next_id += 1;
        format!("{prefix}_{id}")
    }

    fn fresh_const(&mut self, prefix: &str, sort: &str, record_model: bool) -> String {
        let name = self.fresh(prefix);
        let _ = writeln!(self.t.decls, "(declare-const {name} {sort})");
        if record_model {
            self.t.model_vars.push(name.clone());
        }
        name
    }

    pub(crate) fn fresh_decl(&mut self, prefix: &str, sort: &str) -> String {
        self.fresh_const(prefix, sort, false)
    }

    pub(crate) fn fresh_key_predicate(&mut self) -> String {
        let name = self.fresh("open_has");
        let _ = writeln!(self.t.decls, "(declare-fun {name} (String) Bool)");
        name
    }

    pub(crate) fn assert_global(&mut self, expr: &str) {
        let _ = writeln!(self.t.decls, "(assert {expr})");
    }

    pub(crate) fn str_is_bmp(&self, s: &str, conds: &[String]) -> bool {
        self.has_str_prop(s, STR_LATIN1 | STR_BMP)
            || crate::smt::resolve_concrete_smt_str(s, conds).is_some_and(|u| {
                char::decode_utf16(u).all(|c| c.is_err() || c.is_ok_and(|ch| ch.len_utf16() == 1))
            })
    }

    pub(crate) fn mark_bmp(&mut self, s: &str) {
        *self.t.str_props.entry(s.to_string()).or_default() |= STR_BMP;
    }

    pub(crate) fn utf16_len_smt(&mut self, s: &str, conds: &[String]) -> String {
        if let Some(units) = crate::smt::resolve_concrete_smt_str(s, conds) {
            return units.len().to_string();
        }
        let scalar = format!("(str.len {s})");
        if self.str_is_bmp(s, conds) {
            return scalar;
        }
        if let Some(len) = self.t.utf16_lens.get(s) {
            return len.clone();
        }
        let len = self.fresh_decl("u16_len", "Int");
        self.assert_global(&format!(
            "(and (<= {scalar} {len}) (<= {len} (* 2 {scalar})))"
        ));
        self.t.utf16_lens.insert(s.to_string(), len.clone());
        len
    }

    fn has_str_prop(&self, s: &str, bit: u8) -> bool {
        self.t.str_props.get(s).is_some_and(|&f| (f & bit) != 0)
    }

    pub(crate) fn step_str_well_formed(
        &mut self,
        s: String,
        to_wf: bool,
        conds: &[String],
    ) -> SymVal {
        let concrete = crate::smt::resolve_concrete_smt_str(&s, conds);
        let is_wf = self.has_str_prop(&s, STR_WF);
        if !to_wf {
            return SymVal::Bool(if let Some(units) = concrete {
                char::decode_utf16(units).all(|r| r.is_ok()).to_string()
            } else if is_wf {
                "true".to_string()
            } else {
                let wf = self.fresh_decl("str_wf", "Bool");
                self.assert_global(&format!("(=> (= {s} \"\") {wf})"));
                wf
            });
        }
        let res = if let Some(units) = concrete {
            let (mut buf, mut ch_buf) = (Vec::with_capacity(units.len()), [0u16; 2]);
            for item in char::decode_utf16(units) {
                match item {
                    Ok(ch) => buf.extend_from_slice(ch.encode_utf16(&mut ch_buf)),
                    Err(_) => buf.push(0xFFFD),
                }
            }
            smt_string_literal(&buf)
        } else if is_wf {
            return SymVal::Str(s);
        } else {
            let sv = self.fresh_decl("str_twf", "String");
            let before = self.utf16_len_smt(&s, conds);
            let after = self.utf16_len_smt(&sv, conds);
            self.assert_global(&format!("(= {before} {after})"));
            sv
        };
        *self.t.str_props.entry(res.clone()).or_default() |= STR_WF;
        SymVal::Str(res)
    }

    pub(crate) fn mark_str_props(
        &mut self,
        s: &str,
        wf: bool,
        latin1: bool,
        valid_uri: bool,
        valid_b64: bool,
    ) {
        let bits = (u8::from(wf) * STR_WF)
            | (u8::from(latin1) * STR_LATIN1)
            | (u8::from(valid_uri) * STR_URI)
            | (u8::from(valid_b64) * STR_B64);
        if bits != 0 {
            *self.t.str_props.entry(s.to_string()).or_default() |= bits;
        }
    }

    pub(crate) fn record_str_guard(&mut self, s: &str, guard: &str, latin1: bool) {
        let entry = self.t.str_guards.entry(s.to_string()).or_default();
        entry.0.push(guard.to_string());
        if latin1 {
            entry.1.push(guard.to_string());
        }
    }

    pub(crate) fn str_guards(&self, s: &str, latin1: bool) -> (bool, Vec<String>) {
        let bit = if latin1 { STR_LATIN1 } else { STR_WF };
        let gs = self
            .t
            .str_guards
            .get(s)
            .map_or_else(Vec::new, |g| if latin1 { g.1.clone() } else { g.0.clone() });
        (self.has_str_prop(s, bit), gs)
    }

    pub(crate) fn has_str_flag(&self, s: &str, uri: bool) -> bool {
        self.has_str_prop(s, if uri { STR_URI } else { STR_B64 })
    }

    pub(crate) fn record_loop(&mut self, rec: LoopRecord<'_>) {
        match rec {
            LoopRecord::Cert {
                location,
                kind,
                formula,
            } => push_unique_cert(
                &mut self.t.loop_certs,
                LoopCertEntry {
                    location: location.to_string(),
                    kind,
                    formula: formula.to_string(),
                    status: ObligationStatus::Proved,
                },
            ),
            LoopRecord::Failure(f) => self.t.loop_failures.push(f),
        }
    }

    pub(crate) fn finish_loop_results(
        &self,
        dst_certs: &mut Vec<LoopCertEntry>,
    ) -> Option<LoopFailure> {
        for lc in &self.t.loop_certs {
            push_unique_cert(dst_certs, lc.clone());
        }
        self.t.loop_failures.first().cloned()
    }
}

fn push_unique_cert(dst: &mut Vec<LoopCertEntry>, entry: LoopCertEntry) {
    if !dst
        .iter()
        .any(|c| c.location == entry.location && c.kind == entry.kind)
    {
        dst.push(entry);
    }
}
