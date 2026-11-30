//! Encapsulated symbolic execution context (`SymCtx`), schema instantiation, and JSON counterexample materializer.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

use tts_engine::compiler::loop_meta::LoopKindMeta;
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};
use tts_engine::sim::synth::quote_utf16;
use tts_kernel::bytecode::{Builtin, Op};
use tts_kernel::message::{Literal, MessageType, Type};

use super::smt::{
    CheckResult, SmtVal, parse_const_finite, smt_and_all, smt_int_lit, smt_or_all,
    smt_real_literal, smt_string_literal,
};
use super::types::{
    ElemOrigin, InstSource, IntConstraint, JsonTpl, LoopCertEntry, LoopFailure, LoopRecord,
    ObligationStatus, ProveEnv, SymArr, SymField, SymHeap, SymMap, SymVal,
};
use super::z3_session::Z3Session;

#[derive(Clone, Debug)]
pub(crate) struct FracSnapshot(HashMap<String, FracInfo>);

impl FracSnapshot {
    pub(crate) fn is_int_smt(&self, n: &str) -> String {
        self.0
            .get(n)
            .map_or_else(|| format!("(num-is-int {n})"), FracInfo::is_int_smt)
    }
}

#[derive(Clone, Debug)]
struct FracInfo {
    kind_ok: String,
    frac_smt: String,
    min_i: i64,
    max_excl: i64,
}

impl FracInfo {
    fn is_int_smt(&self) -> String {
        if self.frac_smt == "0.0" {
            return self.kind_ok.clone();
        }
        let eqs: Vec<String> = (self.min_i..self.max_excl)
            .map(|m| {
                let m_lit = if m < 0 {
                    format!("(- {}.0)", -m)
                } else {
                    format!("{m}.0")
                };
                format!("(= {} {m_lit})", self.frac_smt)
            })
            .collect();
        smt_and_all(&[self.kind_ok.clone(), smt_or_all(&eqs)])
    }
}

const STR_WF: u8 = 1;
const STR_LATIN1: u8 = 2;
const STR_URI: u8 = 4;
const STR_B64: u8 = 8;

#[derive(Default)]
struct SymTables {
    decls: String,
    model_vars: Vec<String>,
    next_id: usize,
    arr_elem_cache: HashMap<(usize, String), (SymVal, SymHeap)>,
    arr_elem_tpls: HashMap<(usize, usize), JsonTpl>,
    max_int_bounds: HashMap<String, i64>,
    num_frac_vars: HashMap<String, FracInfo>,
    str_props: HashMap<String, u8>,
    str_guards: HashMap<String, (Vec<String>, Vec<String>)>,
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

    fn query_ms(&mut self, timeout_ms: u64, assertion: &str) -> Result<CheckResult, String> {
        if assertion == "false" {
            return Ok(CheckResult::Unsat);
        }
        let mut q = self.t.decls.clone();
        let _ = writeln!(q, "(assert {assertion})");
        self.session.query(timeout_ms, &q, &self.t.model_vars)
    }

    pub(crate) fn query(&mut self, assertion: &str) -> Result<CheckResult, String> {
        self.query_ms(self.timeout_ms, assertion)
    }

    pub(crate) fn batch_statuses(
        &mut self,
        max_ms: u64,
        exprs: &[String],
    ) -> Result<Vec<String>, String> {
        self.session
            .batch_statuses(self.timeout_ms.min(max_ms), &self.t.decls, exprs)
    }

    pub(crate) fn check_disjuncts(&mut self, exprs: &[String]) -> Result<CheckResult, String> {
        let owned: Vec<String> = exprs
            .iter()
            .filter(|e| e.as_str() != "false")
            .cloned()
            .collect();
        if owned.is_empty() {
            return Ok(CheckResult::Unsat);
        }
        if owned.len() == 1 {
            return self.query(&owned[0]);
        }
        let fast_or = format!("(or {})", owned.join(" "));
        match self.query_ms(self.timeout_ms.min(150), &fast_or)? {
            CheckResult::Unknown(_) => {}
            decided => return Ok(decided),
        }
        let statuses = self.batch_statuses(self.timeout_ms, &owned)?;
        if statuses.len() == owned.len() && statuses.iter().all(|s| s == "unsat") {
            return Ok(CheckResult::Unsat);
        }
        for (i, st) in statuses.iter().enumerate() {
            if st == "sat"
                && let Some(e) = owned.get(i)
            {
                return self.query(e);
            }
        }
        Ok(CheckResult::Unknown(
            statuses
                .into_iter()
                .find(|s| s != "unsat")
                .unwrap_or_else(|| "incomplete batch z3 output".to_string()),
        ))
    }

    pub(crate) fn with_dry_scope<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let (decls_len, mvs_len, fracs_len) = (
            self.t.decls.len(),
            self.t.model_vars.len(),
            self.t.num_frac_vars.len(),
        );
        let out = f(self);
        self.t.decls.truncate(decls_len);
        self.t.model_vars.truncate(mvs_len);
        if self.t.num_frac_vars.len() > fracs_len {
            self.t.num_frac_vars.retain(|k, _| !k.contains("dry_"));
        }
        out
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

    pub(crate) fn assert_global(&mut self, expr: &str) {
        let _ = writeln!(self.t.decls, "(assert {expr})");
    }

    pub(crate) fn fresh_int(&mut self, prefix: &str, c: IntConstraint<'_>) -> String {
        let iv = self.fresh_decl(prefix, "Int");
        let (cond, bound) = match c {
            IntConstraint::Eq(expr, max_bound) => (format!("(= {iv} {expr})"), max_bound),
            IntConstraint::Range(min, Some(hi), rec) => (
                format!(
                    "(and (>= {iv} {}) (<= {iv} {}))",
                    smt_int_lit(min),
                    smt_int_lit(hi)
                ),
                rec.then_some(hi),
            ),
            IntConstraint::Range(min, None, _) => (format!("(>= {iv} {})", smt_int_lit(min)), None),
        };
        self.assert_global(&cond);
        if let Some(hi) = bound {
            self.t.max_int_bounds.insert(iv.clone(), hi);
        }
        iv
    }

    pub(crate) fn max_int_bound_of_num(&self, expr: &str) -> Option<i64> {
        expr.strip_prefix("(num-finite (to_real ")
            .and_then(|r| r.strip_suffix("))"))
            .and_then(|v| self.t.max_int_bounds.get(v))
            .copied()
    }

    fn insert_frac(
        &mut self,
        expr: &str,
        kind_ok: String,
        frac_smt: String,
        min_i: i64,
        max_excl: i64,
    ) {
        if max_excl - min_i <= 32 {
            self.t.num_frac_vars.insert(
                expr.to_string(),
                FracInfo {
                    kind_ok,
                    frac_smt,
                    min_i,
                    max_excl,
                },
            );
        }
    }

    pub(crate) fn mark_int_frac(&mut self, expr: &str, kind_ok: String) {
        if self.use_frac_decomp {
            self.insert_frac(expr, kind_ok, "0.0".to_string(), 0, 1);
        }
    }

    pub(crate) fn propagate_minmax_frac(&mut self, expr: &str, a: &str, b: &str) {
        if let (Some(fa), Some(fb)) = (self.lookup_frac(a), self.lookup_frac(b))
            && fa.frac_smt == "0.0"
            && fb.frac_smt == "0.0"
        {
            self.insert_frac(
                expr,
                format!("(= (nkind {expr}) 0)"),
                "0.0".to_string(),
                0,
                1,
            );
        }
    }

    fn lookup_frac(&self, expr: &str) -> Option<FracInfo> {
        if self.t.num_frac_vars.is_empty() {
            return None;
        }
        if let Some(fi) = self.t.num_frac_vars.get(expr) {
            return Some(fi.clone());
        }
        let c = parse_const_finite(expr)?;
        (c.fract() == 0.0).then(|| FracInfo {
            kind_ok: "true".to_string(),
            frac_smt: "0.0".to_string(),
            min_i: 0,
            max_excl: 1,
        })
    }

    pub(crate) fn is_int_smt(&self, n: &str, safe: bool) -> String {
        match (safe, self.lookup_frac(n)) {
            (false, Some(fi)) => fi.is_int_smt(),
            (false, None) => format!("(num-is-int {n})"),
            (true, Some(fi)) => format!(
                "(and {} (<= (- 9007199254740991.0) (nval {n})) (<= (nval {n}) 9007199254740991.0))",
                fi.is_int_smt()
            ),
            (true, None) => format!("(num-is-safe-int {n})"),
        }
    }

    pub(crate) fn snapshot_fracs(&self) -> FracSnapshot {
        FracSnapshot(self.t.num_frac_vars.clone())
    }

    pub(crate) fn num_to_smt_str(&mut self, n: &str) -> String {
        if let Some(f) = parse_const_finite(n)
            && f.fract() == 0.0
            && f.abs() <= 9_007_199_254_740_991.0
        {
            let units: Vec<u16> = format!("{}", f as i64).encode_utf16().collect();
            return smt_string_literal(&units);
        }
        let fallback = self.fresh_decl("n2s", "String");
        self.assert_global(&format!("(not (= {fallback} \"\"))"));
        format!(
            "(ite (= (nkind {n}) 2) \"NaN\" \
             (ite (= (nkind {n}) 1) \"Infinity\" \
             (ite (= (nkind {n}) (- 1)) \"-Infinity\" \
             (ite (and (>= (nval {n}) 0.0) (is_int (nval {n}))) (str.from_int (to_int (nval {n}))) \
             (ite (is_int (nval {n})) (str.++ \"-\" (str.from_int (to_int (- (nval {n}))))) {fallback})))))"
        )
    }

    pub(crate) fn sym_arith(&mut self, op: Op, x: &str, y: &str) -> String {
        match op {
            Op::Add => self.sym_add_sub(x, y, false),
            Op::Sub => self.sym_add_sub(x, y, true),
            Op::Mul => self.sym_mul(x, y),
            Op::Div => match (parse_const_finite(x), parse_const_finite(y)) {
                (Some(fx), Some(fy)) => smt_real_literal(fx / fy),
                _ => format!("(num-div {x} {y})"),
            },
            Op::Rem => match (parse_const_finite(x), parse_const_finite(y)) {
                (Some(fx), Some(fy)) => smt_real_literal(fx % fy),
                _ => self.sym_rem(x, y),
            },
            _ => unreachable!(),
        }
    }

    fn sym_rem(&mut self, a: &str, b: &str) -> String {
        if b == "(num-finite 1.0)" || b == "(num-finite (- 1.0))" {
            return format!("(num-rem1 {a})");
        }
        let q = self.fresh_decl("rem_q", "Int");
        let r_expr = format!("(- (nval {a}) (* (to_real {q}) (nval {b})))");
        let abs_b = format!("(ite (>= (nval {b}) 0.0) (nval {b}) (- (nval {b})))");
        self.assert_global(&format!(
            "(=> (and (= (nkind {a}) 0) (= (nkind {b}) 0) (not (= (nval {b}) 0.0))) \
                 (ite (>= (nval {a}) 0.0) \
                      (and (>= {r_expr} 0.0) (< {r_expr} {abs_b})) \
                      (and (<= {r_expr} 0.0) (< (- {r_expr}) {abs_b}))))"
        ));
        format!(
            "(ite (or (= (nkind {a}) 2) (= (nkind {b}) 2) (not (= (nkind {a}) 0))) num-nan \
             (ite (not (= (nkind {b}) 0)) {a} \
             (ite (= (nval {b}) 0.0) num-nan (mk-num 0 {r_expr}))))"
        )
    }

    fn sym_add_sub(&mut self, x: &str, y: &str, is_sub: bool) -> String {
        match (parse_const_finite(x), parse_const_finite(y)) {
            (Some(fx), Some(fy)) => {
                return smt_real_literal(if is_sub { fx - fy } else { fx + fy });
            }
            (Some(0.0), None) if !is_sub => return y.to_string(),
            (_, Some(0.0)) => return x.to_string(),
            _ => {}
        }
        let out = format!("({} {x} {y})", if is_sub { "num-sub" } else { "num-add" });
        if let (Some(fa), Some(fb)) = (self.lookup_frac(x), self.lookup_frac(y)) {
            let (frac_smt, min_i, max_excl) =
                match (fa.frac_smt.as_str(), fb.frac_smt.as_str(), is_sub) {
                    (_, "0.0", _) => (fa.frac_smt, fa.min_i, fa.max_excl),
                    ("0.0", _, true) => {
                        (format!("(- {})", fb.frac_smt), -fb.max_excl, 1 - fb.min_i)
                    }
                    ("0.0", _, false) => (fb.frac_smt, fb.min_i, fb.max_excl),
                    (_, _, true) => (
                        format!("(- {} {})", fa.frac_smt, fb.frac_smt),
                        fa.min_i - fb.max_excl,
                        fa.max_excl - fb.min_i,
                    ),
                    (_, _, false) => (
                        format!("(+ {} {})", fa.frac_smt, fb.frac_smt),
                        fa.min_i + fb.min_i,
                        fa.max_excl + fb.max_excl,
                    ),
                };
            self.insert_frac(
                &out,
                smt_and_all(&[fa.kind_ok, fb.kind_ok]),
                frac_smt,
                min_i,
                max_excl,
            );
        }
        out
    }

    fn sym_mul(&mut self, x: &str, y: &str) -> String {
        let (fx, fy) = (parse_const_finite(x), parse_const_finite(y));
        if let (Some(a), Some(b)) = (fx, fy) {
            return smt_real_literal(a * b);
        }
        if let Some((c, other)) = fx.map(|c| (c, y)).or_else(|| fy.map(|c| (c, x))) {
            match c {
                0.0 => return format!("(ite (= (nkind {other}) 0) (num-finite 0.0) num-nan)"),
                1.0 => return other.to_string(),
                -1.0 => return format!("(num-neg {other})"),
                _ => {}
            }
            if let Some(c_real) = smt_real_literal(c)
                .strip_prefix("(num-finite ")
                .and_then(|r| r.strip_suffix(')'))
            {
                let inf = if c > 0.0 {
                    other.to_string()
                } else {
                    format!("(num-neg {other})")
                };
                let out = format!(
                    "(ite (= (nkind {other}) 0) (mk-num 0 (* {c_real} (nval {other}))) {inf})"
                );
                if c.fract() == 0.0
                    && c.abs() <= 16.0
                    && let Some(fo) = self.lookup_frac(other)
                {
                    let ci = c as i64;
                    let (frac_smt, min_i, max_excl) = if fo.frac_smt == "0.0" {
                        ("0.0".to_string(), 0, 1)
                    } else if ci > 0 {
                        (
                            format!("(* {ci}.0 {})", fo.frac_smt),
                            ci * fo.min_i,
                            ci * fo.max_excl,
                        )
                    } else {
                        (
                            format!("(* (- {}.0) {})", -ci, fo.frac_smt),
                            ci * fo.max_excl,
                            ci * fo.min_i + 1,
                        )
                    };
                    self.insert_frac(&out, fo.kind_ok, frac_smt, min_i, max_excl);
                }
                return out;
            }
        }
        format!("(num-mul {x} {y})")
    }

    fn has_str_prop(&self, s: &str, bit: u8) -> bool {
        self.t.str_props.get(s).is_some_and(|&f| (f & bit) != 0)
    }

    pub(crate) fn step_str_well_formed(
        &mut self,
        s: String,
        to_wf: bool,
        concrete: Option<Vec<u16>>,
    ) -> SymVal {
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
            self.assert_global(&format!("(= (str.len {sv}) (str.len {s}))"));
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

    pub(crate) fn materialize(
        &self,
        tpl: &JsonTpl,
        model: &HashMap<String, SmtVal>,
    ) -> Option<String> {
        materialize_tpl(tpl, model, &self.t.arr_elem_tpls)
    }

    pub(crate) fn fresh_num(&mut self, prefix: &str, allow_nan: bool) -> SymVal {
        self.fresh_num_tpl(prefix, allow_nan, false).0
    }

    fn fresh_num_tpl(
        &mut self,
        prefix: &str,
        allow_nan: bool,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let kv = self.fresh_const(&format!("{prefix}_nk"), "Int", record_model);
        let rv = self.fresh_const(&format!("{prefix}_nv"), "Real", record_model);
        let expr = format!("(mk-num {kv} {rv})");
        if self.use_frac_decomp {
            let iv = self.fresh_decl(&format!("{prefix}_ni"), "Int");
            let fv = self.fresh_decl(&format!("{prefix}_nf"), "Real");
            self.assert_global(&format!(
                "(and (>= {fv} 0.0) (< {fv} 1.0) (= {rv} (+ (to_real {iv}) {fv})))"
            ));
            self.insert_frac(&expr, format!("(= {kv} 0)"), fv, 0, 1);
        } else if !self.env.meta.loops.is_empty() {
            let iv = self.fresh_decl(&format!("{prefix}_ni"), "Int");
            self.assert_global(&format!("(=> (is_int {rv}) (= {rv} (to_real {iv})))"));
        }
        let nan_arm = if allow_nan { " (= {kv} 2)" } else { "" };
        let kinds = format!(
            "(or (= {kv} 0) (= {kv} 1) (= {kv} (- 1)){})",
            nan_arm.replace("{kv}", &kv)
        );
        self.assert_global(&format!("(and {kinds} (=> (not (= {kv} 0)) (= {rv} 0.0)))"));
        (
            SymVal::Num(expr),
            JsonTpl::Num {
                kind_var: kv,
                val_var: rv,
            },
        )
    }

    fn fresh_str_tpl(&mut self, prefix: &str, record_model: bool) -> (SymVal, JsonTpl) {
        let sv = self.fresh_const(&format!("{prefix}_s"), "String", record_model);
        (SymVal::Str(sv.clone()), JsonTpl::Str(sv))
    }

    fn fresh_bool_tpl(&mut self, prefix: &str, record_model: bool) -> (SymVal, JsonTpl) {
        let bv = self.fresh_const(&format!("{prefix}_b"), "Bool", record_model);
        (SymVal::Bool(bv.clone()), JsonTpl::Bool(bv))
    }

    fn alloc_inst_sym_arr(
        &mut self,
        prefix: &str,
        origin: ElemOrigin,
        heap: &mut SymHeap,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let lv = self.fresh_const(prefix, "Int", record_model);
        self.assert_global(&format!("(and (>= {lv} 0) (<= {lv} 4294967295))"));
        let arr_id = heap.alloc_arr(SymArr::symbolic(lv.clone(), origin));
        (
            SymVal::Arr(arr_id),
            JsonTpl::ArraySym {
                arr_id,
                len_var: lv,
            },
        )
    }

    fn inst_tuple(items: Vec<(SymVal, JsonTpl)>, heap: &mut SymHeap) -> (SymVal, JsonTpl) {
        let (vals, tpls): (Vec<_>, Vec<_>) = items.into_iter().unzip();
        (
            SymVal::Arr(heap.alloc_arr(SymArr::Exact(vals))),
            JsonTpl::ArrayExact(tpls),
        )
    }

    fn inst_object(
        &mut self,
        prefix: &str,
        fields: Vec<(u32, String, bool, (SymVal, JsonTpl))>,
        heap: &mut SymHeap,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let (mut map, mut tpl_fields) = (BTreeMap::new(), Vec::with_capacity(fields.len()));
        for (key, name, optional, (val, t)) in fields {
            let opt_var = optional.then(|| self.fresh_const(prefix, "Bool", record_model));
            let present = opt_var.clone().unwrap_or_else(|| "true".to_string());
            map.insert(key, SymField { present, val });
            tpl_fields.push((name, opt_var, t));
        }
        (
            SymVal::Obj(heap.alloc_obj(map)),
            JsonTpl::Object(tpl_fields),
        )
    }

    fn fold_union_choices(
        &mut self,
        prefix: &str,
        mut built: Vec<(SymVal, JsonTpl)>,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let Some((mut cur_v, mut cur_t)) = built.pop() else {
            return (SymVal::Undefined, JsonTpl::Unserializable);
        };
        while let Some((v, t)) = built.pop() {
            let cv = self.fresh_const(prefix, "Bool", record_model);
            cur_v = SymVal::choice(cv.clone(), v, cur_v);
            cur_t = JsonTpl::Choice {
                cond_var: cv,
                then_tpl: Box::new(t),
                else_tpl: Box::new(cur_t),
            };
        }
        (cur_v, cur_t)
    }

    pub(crate) fn instantiate(
        &mut self,
        src: InstSource<'_>,
        heap: &mut SymHeap,
        record_model: bool,
        depth: usize,
    ) -> (SymVal, JsonTpl) {
        match src {
            InstSource::State(node_id) => {
                let schema = self.env.meta.state_schema.clone();
                self.instantiate_schema_node(&schema, node_id, heap, true, record_model, depth)
            }
            InstSource::PrevState(node_id) => {
                let schema = self
                    .env
                    .meta
                    .prev_state_schema
                    .clone()
                    .unwrap_or_default();
                self.instantiate_schema_node(&schema, node_id, heap, true, record_model, depth)
            }
            InstSource::Msg(ty_id) => self.instantiate_msg_type(
                &self.env.program.message,
                ty_id,
                heap,
                record_model,
                depth,
            ),
            InstSource::CapAns(op_name) => self
                .env
                .meta
                .caps_ans_schemas
                .get(op_name)
                .cloned()
                .map_or((SymVal::Undefined, JsonTpl::Unserializable), |schema| {
                    self.instantiate_schema_node(&schema, schema.root, heap, false, record_model, 0)
                }),
        }
    }

    fn instantiate_schema_node(
        &mut self,
        schema: &ShapeSchema,
        node_id: u32,
        heap: &mut SymHeap,
        allow_nan: bool,
        record_model: bool,
        depth: usize,
    ) -> (SymVal, JsonTpl) {
        if depth > 6 {
            return (SymVal::Null, JsonTpl::Const("null".to_string()));
        }
        let Some(node) = schema.nodes.get(node_id as usize) else {
            return self.fresh_num_tpl("st_any", allow_nan, record_model);
        };
        let next = depth + 1;
        let mut child = |id: u32, h: &mut SymHeap| {
            self.instantiate_schema_node(schema, id, h, allow_nan, record_model, next)
        };
        match &node.kind {
            ShapeKind::Any | ShapeKind::Number => self.fresh_num_tpl("st", allow_nan, record_model),
            ShapeKind::String => self.fresh_str_tpl("st", record_model),
            ShapeKind::Boolean => self.fresh_bool_tpl("st", record_model),
            ShapeKind::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
            ShapeKind::Undefined => (SymVal::Undefined, JsonTpl::Unserializable),
            ShapeKind::Literal(lit) => literal_val_and_tpl(lit),
            ShapeKind::Tuple(items) => {
                let built = items.iter().map(|&it| child(it, heap)).collect();
                Self::inst_tuple(built, heap)
            }
            ShapeKind::Array(elem_ty) => self.alloc_inst_sym_arr(
                "st_alen",
                ElemOrigin::StateSchema(*elem_ty),
                heap,
                record_model,
            ),
            ShapeKind::Map(ty) | ShapeKind::Set(ty) => {
                let id = heap.alloc_map(SymMap::empty(Some(*ty)));
                let v = if matches!(node.kind, ShapeKind::Map(_)) {
                    SymVal::Map(id)
                } else {
                    SymVal::Set(id)
                };
                (v, JsonTpl::Unserializable)
            }
            ShapeKind::Object(fields) => {
                let built = fields
                    .iter()
                    .map(|f| (f.key, f.name.clone(), f.optional, child(f.ty, heap)))
                    .collect();
                self.inst_object("st_opt", built, heap, record_model)
            }
            ShapeKind::Union(members) => {
                let built = members.iter().map(|&m| child(m, heap)).collect();
                self.fold_union_choices("st_u", built, record_model)
            }
        }
    }

    fn instantiate_msg_type(
        &mut self,
        mt: &MessageType,
        ty_id: u32,
        heap: &mut SymHeap,
        record_model: bool,
        depth: usize,
    ) -> (SymVal, JsonTpl) {
        if depth > 6 {
            return (SymVal::Null, JsonTpl::Const("null".to_string()));
        }
        let next = depth + 1;
        let names = self.env.names;
        let mut child =
            |id: u32, h: &mut SymHeap| self.instantiate_msg_type(mt, id, h, record_model, next);
        match &mt.types[ty_id as usize] {
            Type::Number => self.fresh_num_tpl("msg", false, record_model),
            Type::String => self.fresh_str_tpl("msg", record_model),
            Type::Boolean => self.fresh_bool_tpl("msg", record_model),
            Type::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
            Type::Undefined => (SymVal::Undefined, JsonTpl::Unserializable),
            Type::Literal(lit) => literal_val_and_tpl(lit),
            Type::Tuple(elems) => {
                let built = elems.iter().map(|&el| child(el, heap)).collect();
                Self::inst_tuple(built, heap)
            }
            Type::Array(elem_ty) => self.alloc_inst_sym_arr(
                "msg_alen",
                ElemOrigin::MsgType(*elem_ty),
                heap,
                record_model,
            ),
            Type::Object(obj) => {
                let built = obj
                    .fields
                    .iter()
                    .map(|f| {
                        let name = String::from_utf16_lossy(names.units(f.key));
                        (f.key, name, f.optional, child(f.ty, heap))
                    })
                    .collect();
                self.inst_object("msg_opt", built, heap, record_model)
            }
            Type::Union(members) => {
                let built = members.iter().map(|m| child(m.ty, heap)).collect();
                self.fold_union_choices("msg_u", built, record_model)
            }
        }
    }

    pub(crate) fn symbolic_array_elem(
        &mut self,
        arr_id: usize,
        origin: &ElemOrigin,
        idx_int_expr: Option<&str>,
        heap: &mut SymHeap,
    ) -> SymVal {
        if let ElemOrigin::Filled(v) = origin {
            return (**v).clone();
        }
        let idx_key = match idx_int_expr {
            Some(s) => s.to_string(),
            None => self.fresh("arr_i"),
        };
        let key = (arr_id, idx_key);
        if let Some((existing, elem_heap)) = self.t.arr_elem_cache.get(&key) {
            return import_elem_heap(existing, elem_heap, heap);
        }
        let concrete_idx = key.1.parse::<usize>().ok();
        let mut elem_heap = SymHeap::default();
        let (val, tpl) = match origin {
            ElemOrigin::StateSchema(ty) => self.instantiate(
                InstSource::State(*ty),
                &mut elem_heap,
                concrete_idx.is_some(),
                2,
            ),
            ElemOrigin::MsgType(ty) => self.instantiate(
                InstSource::Msg(*ty),
                &mut elem_heap,
                concrete_idx.is_some(),
                2,
            ),
            ElemOrigin::FreshString => self.fresh_str_tpl("arr_s", false),
            ElemOrigin::FreshNumber => self.fresh_num_tpl("arr_n", true, false),
            ElemOrigin::Filled(_) => unreachable!(),
        };
        if let Some(ci) = concrete_idx {
            self.t.arr_elem_tpls.insert((arr_id, ci), tpl);
        }
        let imported = import_elem_heap(&val, &elem_heap, heap);
        self.t.arr_elem_cache.insert(key, (val, elem_heap));
        imported
    }

    pub(crate) fn alias_slice_elems(
        &mut self,
        src_aid: usize,
        dst_aid: usize,
        origin: &ElemOrigin,
        count: usize,
    ) {
        let mut scratch = SymHeap::default();
        for i in 0..count {
            let idx_s = i.to_string();
            let _ = self.symbolic_array_elem(src_aid, origin, Some(&idx_s), &mut scratch);
            if let Some(entry) = self
                .t
                .arr_elem_cache
                .get(&(src_aid, idx_s.clone()))
                .cloned()
            {
                self.t.arr_elem_cache.insert((dst_aid, idx_s), entry);
            }
        }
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

fn import_elem_heap(val: &SymVal, elem_heap: &SymHeap, dst: &mut SymHeap) -> SymVal {
    if elem_heap.objs.is_empty() && elem_heap.arrays.is_empty() && elem_heap.maps.is_empty() {
        return val.clone();
    }
    let (bo, ba, bm) = (dst.objs.len(), dst.arrays.len(), dst.maps.len());
    let rb = |v: &SymVal| rebase_elem_val(v, bo, ba, bm);
    dst.objs.extend(elem_heap.objs.iter().map(|obj| {
        obj.iter()
            .map(|(&k, f)| {
                (
                    k,
                    SymField {
                        present: f.present.clone(),
                        val: rb(&f.val),
                    },
                )
            })
            .collect()
    }));
    dst.arrays
        .extend(elem_heap.arrays.iter().map(|arr| match arr {
            SymArr::Exact(items) => SymArr::Exact(items.iter().map(rb).collect()),
            SymArr::Symbolic {
                len_var,
                origin,
                writes,
                pushed,
            } => SymArr::Symbolic {
                len_var: len_var.clone(),
                origin: origin.clone(),
                writes: writes.iter().map(|(k, v)| (k.clone(), rb(v))).collect(),
                pushed: pushed.iter().map(rb).collect(),
            },
        }));
    dst.maps.extend(elem_heap.maps.iter().map(|m| SymMap {
        entries: m.entries.iter().map(|(k, v)| (k.clone(), rb(v))).collect(),
        deleted: m.deleted.clone(),
        val_schema: m.val_schema,
    }));
    rb(val)
}

fn literal_val_and_tpl(lit: &Literal) -> (SymVal, JsonTpl) {
    match lit {
        Literal::Number(n) => {
            let json = match (n.is_infinite(), n.is_sign_positive()) {
                (true, true) => "1e400".to_string(),
                (true, false) => "-1e400".to_string(),
                (false, _) => tts_engine::engine::number::format_f64(*n),
            };
            (SymVal::Num(smt_real_literal(*n)), JsonTpl::Const(json))
        }
        Literal::Text(units) => (
            SymVal::Str(smt_string_literal(units)),
            JsonTpl::Const(quote_utf16(units)),
        ),
        Literal::Bool(b) => {
            let s = b.to_string();
            (SymVal::Bool(s.clone()), JsonTpl::Const(s))
        }
        Literal::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
    }
}

fn model_bool(model: &HashMap<String, SmtVal>, var: &str) -> bool {
    matches!(model.get(var), Some(SmtVal::Bool(true)))
}

fn quote_str(s: &str) -> String {
    quote_utf16(&s.encode_utf16().collect::<Vec<u16>>())
}

fn materialize_tpl(
    tpl: &JsonTpl,
    model: &HashMap<String, SmtVal>,
    arr_elems: &HashMap<(usize, usize), JsonTpl>,
) -> Option<String> {
    match tpl {
        JsonTpl::Unserializable => None,
        JsonTpl::Const(s) => Some(s.clone()),
        JsonTpl::Bool(v) => Some(model_bool(model, v).to_string()),
        JsonTpl::Str(v) => Some(quote_str(match model.get(v) {
            Some(SmtVal::Str(s)) => s.as_str(),
            _ => "",
        })),
        JsonTpl::Num { kind_var, val_var } => {
            match model.get(kind_var) {
                Some(SmtVal::Int(2)) => return None,
                Some(SmtVal::Int(1)) => return Some("1e400".to_string()),
                Some(SmtVal::Int(-1)) => return Some("-1e400".to_string()),
                _ => {}
            }
            let r = match model.get(val_var) {
                Some(SmtVal::Real(f)) => *f,
                Some(SmtVal::Int(i)) => *i as f64,
                _ => 0.0,
            };
            r.is_finite()
                .then(|| tts_engine::engine::number::format_f64(r))
        }
        JsonTpl::ArrayExact(items) => Some(format!(
            "[{}]",
            items
                .iter()
                .map(|it| materialize_tpl(it, model, arr_elems))
                .collect::<Option<Vec<_>>>()?
                .join(",")
        )),
        JsonTpl::ArraySym { arr_id, len_var } => {
            let len = match model.get(len_var) {
                Some(SmtVal::Int(i)) if *i >= 0 => (*i as usize).min(24),
                _ => 0,
            };
            let parts = (0..len)
                .map(|i| {
                    arr_elems.get(&(*arr_id, i)).map_or_else(
                        || Some("0".to_string()),
                        |et| materialize_tpl(et, model, arr_elems),
                    )
                })
                .collect::<Option<Vec<_>>>()?;
            Some(format!("[{}]", parts.join(",")))
        }
        JsonTpl::Object(fields) => {
            let mut kvs = Vec::new();
            for (k, opt_var, ft) in fields {
                if opt_var.as_ref().is_none_or(|pv| model_bool(model, pv)) {
                    kvs.push(format!(
                        "{}:{}",
                        quote_str(k),
                        materialize_tpl(ft, model, arr_elems)?
                    ));
                }
            }
            Some(format!("{{{}}}", kvs.join(",")))
        }
        JsonTpl::Choice {
            cond_var,
            then_tpl,
            else_tpl,
        } => materialize_tpl(
            if model_bool(model, cond_var) {
                then_tpl
            } else {
                else_tpl
            },
            model,
            arr_elems,
        ),
    }
}
