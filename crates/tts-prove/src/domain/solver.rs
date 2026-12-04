use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;

use crate::smt::{CheckResult, smt_and_all, smt_or_all};

use super::SymCtx;

impl SymCtx<'_> {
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
}

fn rounding_refs(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|part| part.starts_with("rounded_num_"))
        .map(|part| part.strip_suffix("_int").unwrap_or(part))
}
