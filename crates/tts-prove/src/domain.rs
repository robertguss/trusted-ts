//! Encapsulated symbolic execution context (`SymCtx`), schema instantiation, and JSON counterexample materializer.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

use tts_engine::compiler::loop_meta::LoopKindMeta;
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};
use tts_kernel::bytecode::{Builtin, Op};
use tts_kernel::message::{MessageType, Type};

use super::smt::{
    CheckResult, SmtVal, parse_const_finite, smt_and_all, smt_int_lit, smt_or_all,
    smt_real_literal, smt_string_literal,
};
use super::types::{
    ElemOrigin, InstSource, IntConstraint, JsonTpl, LoopCertEntry, LoopFailure, LoopRecord,
    ObligationStatus, OpenObjKind, ProveEnv, ShapeSource, SymArr, SymField, SymHeap, SymMap,
    SymObj, SymVal,
};
use super::z3_session::Z3Session;

#[derive(Clone, Debug)]
pub(crate) struct FracSnapshot {
    frac: HashMap<String, FracInfo>,
    derived: HashMap<String, String>,
}

impl FracSnapshot {
    pub(crate) fn is_int_smt(&self, n: &str) -> String {
        if let Some(integer) = self.derived.get(n) {
            return format!("(or {integer} (num-is-int {n}))");
        }
        self.frac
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

    fn query_ms(&mut self, timeout_ms: u64, assertion: &str) -> Result<CheckResult, String> {
        if assertion == "false" {
            return Ok(CheckResult::Unsat);
        }
        let mut q = self.declarations(std::iter::once(assertion));
        let _ = writeln!(q, "(assert {assertion})");
        self.session.query(timeout_ms, &q, &self.t.model_vars)
    }

    fn declarations<'a>(&'a self, queries: impl Iterator<Item = &'a str>) -> String {
        let mut required = HashSet::new();
        for expr in queries.chain(std::iter::once(self.t.decls.as_str())) {
            required.extend(rounding_refs(expr));
        }
        self.declare_rounding(&self.rounding_dependencies(required))
    }

    fn rounding_dependencies<'a>(&'a self, mut required: HashSet<&'a str>) -> Vec<usize> {
        let mut relevant = Vec::new();
        for (index, (name, constraint)) in self.t.rounding_constraints.iter().enumerate().rev() {
            if required.contains(name.as_str()) {
                required.extend(rounding_refs(constraint));
                relevant.push(index);
            }
        }
        relevant
    }

    fn declare_rounding(&self, relevant: &[usize]) -> String {
        let mut decls = String::new();
        for &index in relevant {
            let (name, _) = &self.t.rounding_constraints[index];
            let _ = writeln!(decls, "(declare-const {name} SymNum)");
            if let Some(integer) = self.t.int_derived_guards.get(name) {
                let _ = writeln!(decls, "(declare-const {integer} Bool)");
            }
        }
        decls.push_str(&self.t.decls);
        for &index in relevant.iter().rev() {
            decls.push_str(&self.t.rounding_constraints[index].1);
        }
        decls
    }

    pub(crate) fn query(&mut self, assertion: &str) -> Result<CheckResult, String> {
        self.query_ms(self.timeout_ms, assertion)
    }

    pub(crate) fn query_with_integer_inputs(
        &mut self,
        assertions: &[String],
    ) -> Result<CheckResult, String> {
        let guard = smt_and_all(&self.t.integer_inputs);
        self.query_ms(
            self.timeout_ms.min(2000),
            &smt_and_all(&[guard, smt_or_all(assertions)]),
        )
    }

    pub(crate) fn batch_statuses(
        &mut self,
        max_ms: u64,
        exprs: &[String],
    ) -> Result<Vec<String>, String> {
        let timeout = self.timeout_ms.min(max_ms);
        if self.t.rounding_constraints.is_empty() {
            return self.session.batch_statuses(timeout, &self.t.decls, exprs);
        }
        let global = rounding_refs(&self.t.decls).collect::<HashSet<_>>();
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for (idx, expr) in exprs.iter().enumerate() {
            let mut direct = global.clone();
            direct.extend(rounding_refs(expr));
            groups
                .entry(self.rounding_dependencies(direct))
                .or_default()
                .push(idx);
        }
        let mut result = vec![String::new(); exprs.len()];
        for (dependencies, indices) in groups {
            let decls = self.declare_rounding(&dependencies);
            let batch: Vec<_> = indices.iter().map(|&i| exprs[i].clone()).collect();
            let statuses = self.session.batch_statuses(timeout, &decls, &batch)?;
            if statuses.len() != indices.len() {
                return Err("solver returned the wrong number of statuses".into());
            }
            for (index, status) in indices.into_iter().zip(statuses) {
                result[index] = status;
            }
        }
        Ok(result)
    }

    pub(crate) fn quick_unsat(&mut self, disjuncts: &[String]) -> Result<bool, String> {
        Ok(matches!(
            self.query_ms(self.timeout_ms.min(150), &smt_or_all(disjuncts))?,
            CheckResult::Unsat
        ))
    }

    pub(crate) fn excludes_guard(&mut self, pre: &str, guard: &str) -> bool {
        let key = (pre.to_string(), guard.to_string());
        if let Some(excluded) = self.t.excluded_guards.get(&key) {
            return *excluded;
        }
        let query = format!("(and {pre} {guard})");
        let excluded = matches!(
            self.query_ms(self.timeout_ms.min(75), &query),
            Ok(CheckResult::Unsat)
        );
        self.t.excluded_guards.insert(key, excluded);
        excluded
    }

    pub(crate) fn check_disjuncts(&mut self, exprs: &[String]) -> Result<CheckResult, String> {
        self.check_disjuncts_with_retry(exprs, false)
    }

    pub(crate) fn check_disjuncts_with_retry(
        &mut self,
        exprs: &[String],
        retry_unknown: bool,
    ) -> Result<CheckResult, String> {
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
        if statuses.len() != owned.len() {
            return Ok(CheckResult::Unknown(
                "incomplete batch z3 output".to_string(),
            ));
        }
        let mut result = CheckResult::Unsat;
        for (expr, status) in owned.iter().zip(statuses) {
            match status.as_str() {
                "unsat" => {}
                "sat" => match self.query(expr)? {
                    sat @ CheckResult::Sat(_) => return Ok(sat),
                    unknown @ CheckResult::Unknown(_) => result = unknown,
                    CheckResult::Unsat => {
                        result = CheckResult::Unknown(
                            "solver did not recover a model for a satisfiable disjunct".to_string(),
                        )
                    }
                },
                _ if retry_unknown => match self.query(expr)? {
                    sat @ CheckResult::Sat(_) => return Ok(sat),
                    unknown @ CheckResult::Unknown(_) => return Ok(unknown),
                    CheckResult::Unsat => {}
                },
                _ => result = CheckResult::Unknown(status),
            }
        }
        Ok(result)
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
        if let Some(guard) = self.t.int_derived_guards.get(n) {
            let integer = format!("(or {guard} (num-is-int {n}))");
            return if safe {
                format!("(and {integer} (<= (abs-real (nval {n})) 9007199254740991.0))")
            } else {
                integer
            };
        }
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

    fn known_integer_smt(&self, n: &str) -> String {
        if n.starts_with("(num-finite (to_real ") {
            return "true".to_string();
        }
        self.t
            .int_derived_guards
            .get(n)
            .cloned()
            .unwrap_or_else(|| self.is_int_smt(n, false))
    }

    pub(crate) fn snapshot_fracs(&self) -> FracSnapshot {
        FracSnapshot {
            frac: self.t.num_frac_vars.clone(),
            derived: self.t.int_derived_guards.clone(),
        }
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
            Op::Add | Op::Sub | Op::Mul | Op::Div => {
                let (code, swap) = match op {
                    Op::Add => (0, y < x),
                    Op::Sub => (1, false),
                    Op::Mul => (2, y < x),
                    Op::Div => (3, false),
                    _ => unreachable!(),
                };
                let (lhs, rhs) = if swap { (y, x) } else { (x, y) };
                let key = (code, lhs.to_string(), rhs.to_string());
                if let Some(value) = self.t.rounded_nums.get(&key) {
                    return value.clone();
                }
                let value = crate::num_ieee::fold_arithmetic(op, lhs, rhs).unwrap_or_else(|| {
                    let raw = self.fresh("raw_num");
                    let operation = crate::num_ieee::exact_operation(op, lhs, rhs);
                    let rounded = self.fresh("rounded_num");
                    let bound = crate::num_ieee::rounding_constraint(op, lhs, rhs, &raw, &rounded);
                    let mut script = format!("(declare-const {raw} SymNum)\n(assert (= {raw} {operation}))\n(assert {bound})\n");
                    if matches!(op, Op::Add | Op::Sub | Op::Mul) {
                        let operands = smt_and_all(&[
                            self.known_integer_smt(lhs),
                            self.known_integer_smt(rhs),
                        ]);
                        let exact = format!("(and {operands} (<= (abs-real (nval {raw})) 9007199254740992.0))");
                        let known = if crate::num_ieee::small_integer_step(op, lhs, rhs).is_some() {
                            operands
                        } else {
                            format!("(and {operands} (num-is-finite {rounded}))")
                        };
                        let integer = format!("{rounded}_int");
                        let _ = writeln!(script, "(assert (= {integer} {known}))\n(assert (=> {exact} (= {rounded} {raw})))");
                        self.t.int_derived_guards.insert(rounded.clone(), integer);
                    }
                    self.t.rounding_constraints.push((rounded.clone(), script));
                    rounded
                });
                self.t.rounded_nums.insert(key, value.clone());
                value
            }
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
             (ite (= (nval {b}) 0.0) num-nan (num-signed {r_expr} (num-negative {a})))))"
        )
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

    pub(crate) fn materialize(
        &self,
        tpl: &JsonTpl,
        model: &HashMap<String, SmtVal>,
    ) -> Option<String> {
        crate::num_ieee::materialize_tpl(tpl, model, &self.t.arr_elem_tpls)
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
        let zv = self.fresh_const(&format!("{prefix}_nz"), "Bool", record_model);
        let expr = format!("(mk-num {kv} {rv} {zv})");
        self.assert_global(&crate::num_ieee::input_constraint(&kv, &rv, &zv));
        if record_model {
            self.t.integer_inputs.push(format!(
                "(and (= {kv} 0) (is_int {rv}) (<= (- 2147483648.0) {rv}) (<= {rv} 2147483647.0))"
            ));
        }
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
                neg_zero_var: zv,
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

    fn instantiation_bound(&mut self, depth: usize, conds: &[String]) -> bool {
        if depth <= 6 {
            return false;
        }
        self.t.inst_unwinds.push(conds.to_vec());
        true
    }

    pub(crate) fn take_inst_unwinds(&mut self) -> Vec<Vec<String>> {
        std::mem::take(&mut self.t.inst_unwinds)
    }

    pub(crate) fn instantiate(
        &mut self,
        src: InstSource,
        heap: &mut SymHeap,
        record_model: bool,
        scope: (usize, &[String]),
    ) -> (SymVal, JsonTpl) {
        let (source, node) = match src {
            InstSource::State(node) => (ShapeSource::State, Some(node)),
            InstSource::PrevState(node) => (ShapeSource::PrevState, Some(node)),
            InstSource::CapAns(op) => (ShapeSource::Cap(op), None),
            InstSource::Msg(ty) => {
                return self.instantiate_msg_type(
                    &self.env.program.message,
                    ty,
                    heap,
                    record_model,
                    scope,
                );
            }
        };
        let Some(schema) = source.schema(self.env.meta) else {
            return (SymVal::Undefined, JsonTpl::Unserializable);
        };
        self.instantiate_schema_node(
            (source, schema),
            node.unwrap_or(schema.root),
            heap,
            record_model,
            scope,
        )
    }

    fn instantiate_schema_node(
        &mut self,
        (source, schema): (ShapeSource, &ShapeSchema),
        node_id: u32,
        heap: &mut SymHeap,
        record_model: bool,
        scope: (usize, &[String]),
    ) -> (SymVal, JsonTpl) {
        let (depth, conds) = scope;
        if self.instantiation_bound(depth, conds) {
            return (SymVal::Null, JsonTpl::Unserializable);
        }
        let Some(node) = schema.nodes.get(node_id as usize) else {
            return (
                self.instantiate_elem(&ElemOrigin::JsonVal(depth), heap, false, conds)
                    .0,
                JsonTpl::Unserializable,
            );
        };
        let next = depth + 1;
        let mut child = |id: u32, h: &mut SymHeap| {
            self.instantiate_schema_node((source, schema), id, h, record_model, (next, conds))
        };
        match &node.kind {
            ShapeKind::Any => {
                let value = self
                    .instantiate_elem(&ElemOrigin::JsonVal(depth), heap, false, conds)
                    .0;
                let absent = self.fresh_decl("unknown_undef", "Bool");
                (
                    SymVal::choice(absent, SymVal::Undefined, value),
                    JsonTpl::Unserializable,
                )
            }
            ShapeKind::Number => {
                self.fresh_num_tpl("st", !matches!(source, ShapeSource::Cap(_)), record_model)
            }
            ShapeKind::String => self.fresh_str_tpl("st", record_model),
            ShapeKind::Boolean => self.fresh_bool_tpl("st", record_model),
            ShapeKind::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
            ShapeKind::Undefined => (SymVal::Undefined, JsonTpl::Unserializable),
            ShapeKind::Literal(lit) => crate::num_ieee::literal_val_and_tpl(lit),
            ShapeKind::Tuple(items) => {
                let built = items.iter().map(|&it| child(it, heap)).collect();
                Self::inst_tuple(built, heap)
            }
            ShapeKind::Array(elem_ty) => self.alloc_inst_sym_arr(
                "st_alen",
                ElemOrigin::Shape(source, *elem_ty, next),
                heap,
                record_model,
            ),
            ShapeKind::Map(ty) | ShapeKind::Set(ty) => {
                let id = heap.alloc_map(SymMap {
                    val_origin: Some(ElemOrigin::Shape(source, *ty, next)),
                    ..SymMap::empty(Some(*ty))
                });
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
        scope: (usize, &[String]),
    ) -> (SymVal, JsonTpl) {
        let (depth, conds) = scope;
        if self.instantiation_bound(depth, conds) {
            return (SymVal::Null, JsonTpl::Unserializable);
        }
        let next = depth + 1;
        let names = self.env.names;
        let mut child = |id: u32, h: &mut SymHeap| {
            self.instantiate_msg_type(mt, id, h, record_model, (next, conds))
        };
        match &mt.types[ty_id as usize] {
            Type::Number => self.fresh_num_tpl("msg", false, record_model),
            Type::String => self.fresh_str_tpl("msg", record_model),
            Type::Boolean => self.fresh_bool_tpl("msg", record_model),
            Type::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
            Type::Undefined => (SymVal::Undefined, JsonTpl::Unserializable),
            Type::Literal(lit) => crate::num_ieee::literal_val_and_tpl(lit),
            Type::Tuple(elems) => {
                let built = elems.iter().map(|&el| child(el, heap)).collect();
                Self::inst_tuple(built, heap)
            }
            Type::Array(elem_ty) => self.alloc_inst_sym_arr(
                "msg_alen",
                ElemOrigin::MsgType(*elem_ty, next),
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
        arr: &SymArr,
        idx_int_expr: Option<&str>,
        heap: &mut SymHeap,
        conds: &[String],
    ) -> SymVal {
        let SymArr::Symbolic {
            origin,
            epoch,
            len_var,
            ..
        } = arr
        else {
            return SymVal::Undefined;
        };
        if matches!(
            origin,
            ElemOrigin::Filled(_)
                | ElemOrigin::Values(_)
                | ElemOrigin::Union(_)
                | ElemOrigin::Entry(_)
        ) {
            return self.instantiate_elem(origin, heap, false, conds).0;
        }
        let idx_key = match idx_int_expr {
            Some(s) => s.to_string(),
            None => self.fresh("arr_i"),
        };
        let key = (arr_id, *epoch, len_var.clone(), idx_key);
        if let Some((existing, elem_heap)) = self.t.arr_elem_cache.get(&key) {
            return heap.import_elem(existing, elem_heap);
        }
        let concrete_idx = key.3.parse::<usize>().ok();
        let mut elem_heap = SymHeap::default();
        let prior_unwinds = self.t.inst_unwinds.len();
        let (val, tpl) =
            self.instantiate_elem(origin, &mut elem_heap, concrete_idx.is_some(), conds);
        if let Some(ci) = concrete_idx {
            self.t.arr_elem_tpls.insert((arr_id, ci), tpl);
        }
        let imported = heap.import_elem(&val, &elem_heap);
        if self.t.inst_unwinds.len() == prior_unwinds {
            self.t.arr_elem_cache.insert(key, (val, elem_heap));
        }
        imported
    }

    pub(crate) fn fold_choices(&mut self, prefix: &str, mut values: Vec<SymVal>) -> SymVal {
        let mut out = values.pop().unwrap_or(SymVal::Undefined);
        for value in values.into_iter().rev() {
            out = SymVal::choice(self.fresh_decl(prefix, "Bool"), value, out);
        }
        out
    }

    pub(crate) fn instantiate_elem(
        &mut self,
        origin: &ElemOrigin,
        heap: &mut SymHeap,
        record_model: bool,
        conds: &[String],
    ) -> (SymVal, JsonTpl) {
        match origin {
            ElemOrigin::Shape(source, ty, depth) => {
                let Some(schema) = source.schema(self.env.meta) else {
                    self.t.inst_unwinds.push(conds.to_vec());
                    return (SymVal::Undefined, JsonTpl::Unserializable);
                };
                self.instantiate_schema_node(
                    (*source, schema),
                    *ty,
                    heap,
                    record_model,
                    (*depth, conds),
                )
            }
            ElemOrigin::MsgType(ty, depth) => {
                self.instantiate(InstSource::Msg(*ty), heap, record_model, (*depth, conds))
            }
            ElemOrigin::FreshString => self.fresh_str_tpl("arr_s", false),
            ElemOrigin::FreshBool => self.fresh_bool_tpl("arr_b", false),
            ElemOrigin::FreshNumber => self.fresh_num_tpl("arr_n", true, false),
            ElemOrigin::OpaqueTuple => {
                self.t.inst_unwinds.push(conds.to_vec());
                (SymVal::Undefined, JsonTpl::Unserializable)
            }
            ElemOrigin::Filled(v) => ((**v).clone(), JsonTpl::Unserializable),
            ElemOrigin::Values(items) => (
                self.fold_choices("elem_value", items.clone()),
                JsonTpl::Unserializable,
            ),
            ElemOrigin::Union(origins) => {
                let values = origins
                    .iter()
                    .map(|o| self.instantiate_elem(o, heap, false, conds).0)
                    .collect();
                (
                    self.fold_choices("elem_union", values),
                    JsonTpl::Unserializable,
                )
            }
            ElemOrigin::Entry(value) => {
                let key = self.fresh_str_tpl("entry_key", false);
                let val = self.instantiate_elem(value, heap, false, conds);
                Self::inst_tuple(vec![key, val], heap)
            }
            ElemOrigin::JsonVal(depth) if self.instantiation_bound(*depth, conds) => {
                (SymVal::Null, JsonTpl::Unserializable)
            }
            ElemOrigin::JsonVal(depth) => {
                let array = self
                    .alloc_inst_sym_arr("json_len", ElemOrigin::JsonVal(depth + 1), heap, false)
                    .0;
                let object = SymVal::Obj(heap.alloc_sym_obj(SymObj {
                    open_kind: Some(OpenObjKind::Json(depth + 1)),
                    open_presence: Some(self.fresh_key_predicate()),
                    ..SymObj::default()
                }));
                let variants = vec![
                    SymVal::Null,
                    self.fresh_bool_tpl("json_b", false).0,
                    self.fresh_num("json_n", false),
                    self.fresh_str_tpl("json_s", false).0,
                    array,
                    object,
                ];
                (
                    self.fold_choices("json_kind", variants),
                    JsonTpl::Unserializable,
                )
            }
        }
    }

    pub(crate) fn alias_slice_elems(
        &mut self,
        src_aid: usize,
        dst_aid: usize,
        heap: &SymHeap,
        count: usize,
        conds: &[String],
    ) {
        let src = heap.array(src_aid);
        let dst = heap.array(dst_aid);
        let (
            SymArr::Symbolic {
                len_var: source,
                epoch: source_epoch,
                ..
            },
            SymArr::Symbolic {
                len_var: target,
                epoch: target_epoch,
                ..
            },
        ) = (src, dst)
        else {
            return;
        };
        let mut scratch = SymHeap::default();
        for i in 0..count {
            let idx = i.to_string();
            let _ = self.symbolic_array_elem(src_aid, src, Some(&idx), &mut scratch, conds);
            if let Some(entry) = self
                .t
                .arr_elem_cache
                .get(&(src_aid, *source_epoch, source.clone(), idx.clone()))
                .cloned()
            {
                self.t
                    .arr_elem_cache
                    .insert((dst_aid, *target_epoch, target.clone(), idx), entry);
            }
        }
    }

    pub(crate) fn read_symbolic_elem(
        &mut self,
        arr_id: usize,
        arr: &SymArr,
        idx: &str,
        heap: &mut SymHeap,
        conds: &[String],
    ) -> SymVal {
        let SymArr::Symbolic {
            len_var,
            writes,
            pushed,
            ..
        } = arr
        else {
            return SymVal::Undefined;
        };
        let mut arms: Vec<_> = writes
            .iter()
            .map(|(key, val)| (crate::smt::index_eq(idx, key), val.clone()))
            .collect();
        arms.extend(pushed.iter().enumerate().map(|(i, val)| {
            let key = if i == 0 {
                len_var.clone()
            } else {
                format!("(+ {len_var} {i})")
            };
            (crate::smt::index_eq(idx, &key), val.clone())
        }));
        let excludes = arms
            .iter()
            .rev()
            .map(|(case, _)| crate::smt::smt_not(case))
            .collect::<Vec<_>>();
        let mut conds = conds.to_vec();
        conds.push(format!("(and (>= {idx} 0) (< {idx} {len_var}))"));
        let base = if crate::smt::push_conds(&mut conds, &excludes) {
            if let Some(known) = heap.sampled_elem(arr_id, len_var, idx) {
                known.clone()
            } else {
                let sampled = self.symbolic_array_elem(arr_id, arr, Some(idx), heap, &conds);
                let mut candidates: Vec<_> = heap.composite_samples(arr_id).cloned().collect();
                candidates.push(sampled.clone());
                let value = self.fold_choices("element_alias", candidates);
                if value.can_reference_heap() {
                    heap.save_elem(arr_id, len_var, idx, value.clone(), sampled);
                }
                value
            }
        } else {
            SymVal::Undefined
        };
        arms.into_iter()
            .fold(base, |acc, (case, v)| SymVal::choice(case, v, acc))
    }

    pub(crate) fn consolidate_pushed(&mut self, arr: &mut SymArr) {
        let SymArr::Symbolic {
            len_var,
            writes,
            pushed,
            epoch,
            ..
        } = arr
        else {
            return;
        };
        if pushed.is_empty() {
            return;
        }
        let new_len = format!("(+ {len_var} {})", pushed.len());
        writes.extend(pushed.drain(..).enumerate().map(|(i, val)| {
            (
                if i == 0 {
                    len_var.clone()
                } else {
                    format!("(+ {len_var} {i})")
                },
                val,
            )
        }));
        *len_var = self.fresh_int("arr_len", IntConstraint::Eq(&new_len, None));
        *epoch = epoch.wrapping_add(1);
    }
}

fn rounding_refs(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|part| part.starts_with("rounded_num_"))
        .map(|part| part.strip_suffix("_int").unwrap_or(part))
}

fn push_unique_cert(dst: &mut Vec<LoopCertEntry>, entry: LoopCertEntry) {
    if !dst
        .iter()
        .any(|c| c.location == entry.location && c.kind == entry.kind)
    {
        dst.push(entry);
    }
}
