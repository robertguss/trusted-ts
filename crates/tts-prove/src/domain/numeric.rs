use std::fmt::Write;

use tts_kernel::bytecode::Op;

use crate::smt::{
    parse_const_finite, smt_and_all, smt_int_lit, smt_or_all, smt_real_literal, smt_string_literal,
};
use crate::types::IntConstraint;

use super::{FracInfo, FracSnapshot, SymCtx};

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

impl SymCtx<'_> {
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

    pub(super) fn insert_frac(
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
}
