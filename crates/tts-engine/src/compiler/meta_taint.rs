//! Interprocedural taint & crossing-effect analyzer for `tts prove` (`contract.md` §10.2).

use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    ArrayExpressionElement, AssignmentExpression, AssignmentTarget, BindingPattern, Expression,
    ForStatementInit, ForStatementLeft, ObjectPropertyKind, PropertyKey, Statement,
};

use super::allow;
use super::bundle::{Module, line_col};
use super::meta::{CrossingEffect, FnAst, HandleReturnSite, SanitizerCallSite, TaintVal};
use super::meta_taint_expr::{extract_peer_target_prop, extract_string_prop};

#[derive(Clone, Debug, Default)]
pub(super) struct ValSummary {
    pub(super) taint: TaintVal,
    pub(super) effects: Vec<CrossingEffect>,
    pub(super) turn_sites: Vec<TurnReturnItem>,
}

#[derive(Clone, Debug)]
pub(super) struct TurnReturnItem {
    pub(super) file: String,
    pub(super) line: u32,
    pub(super) col: u32,
    pub(super) next_state_taint: TaintVal,
    pub(super) effect: CrossingEffect,
}

impl ValSummary {
    pub(super) fn from_taint(taint: TaintVal) -> Self {
        ValSummary {
            taint,
            effects: Vec::new(),
            turn_sites: Vec::new(),
        }
    }

    pub(super) fn join(&mut self, other: &ValSummary) {
        self.taint.join(&other.taint);
        self.effects.extend(other.effects.iter().cloned());
        self.turn_sites.extend(other.turn_sites.iter().cloned());
    }

    pub(super) fn joined(mut self, other: &ValSummary) -> Self {
        self.join(other);
        self
    }

    pub(super) fn strip_labels(&self, stripped: &BTreeSet<String>) -> Self {
        ValSummary {
            taint: self.taint.strip_labels(stripped),
            effects: self
                .effects
                .iter()
                .map(|e| e.strip_labels(stripped))
                .collect(),
            turn_sites: self
                .turn_sites
                .iter()
                .map(|item| TurnReturnItem {
                    file: item.file.clone(),
                    line: item.line,
                    col: item.col,
                    next_state_taint: item.next_state_taint.strip_labels(stripped),
                    effect: item.effect.strip_labels(stripped),
                })
                .collect(),
        }
    }
}

pub(super) fn join_env(dst: &mut HashMap<String, ValSummary>, src: &HashMap<String, ValSummary>) {
    for (k, v) in dst.iter_mut() {
        if let Some(sv) = src.get(k) {
            v.join(sv);
        }
    }
}

pub(super) struct TaintAnalyzer<'a, 'm> {
    pub(super) modules: &'m [Module<'a>],
    pub(super) fn_asts: &'m [FnAst<'a>],
    pub(super) local_fns: &'m [HashMap<&'a str, (u32, u32)>],
    pub(super) module_consts: &'m [HashMap<String, TaintVal>],
    pub(super) caps_name: Option<String>,
    pub(super) caps_ans_taint: HashMap<String, TaintVal>,
    pub(super) state_param_name: Option<String>,
    pub sanitizer_calls: Vec<SanitizerCallSite>,
    pub(super) seen_call_sites: HashSet<(usize, u32)>,
    pub handle_returns: Vec<HandleReturnSite>,
    pub(super) cur_thrown: TaintVal,
}

impl<'a, 'm> TaintAnalyzer<'a, 'm> {
    pub fn new(
        modules: &'m [Module<'a>],
        fn_asts: &'m [FnAst<'a>],
        local_fns: &'m [HashMap<&'a str, (u32, u32)>],
        module_consts: &'m [HashMap<String, TaintVal>],
        caps_name: Option<String>,
        caps_ans_taint: HashMap<String, TaintVal>,
    ) -> Self {
        TaintAnalyzer {
            modules,
            fn_asts,
            local_fns,
            module_consts,
            caps_name,
            caps_ans_taint,
            state_param_name: None,
            sanitizer_calls: Vec::new(),
            seen_call_sites: HashSet::new(),
            handle_returns: Vec::new(),
            cur_thrown: TaintVal::default(),
        }
    }

    pub fn run_handle(&mut self, handle_fn_id: usize, state_seed: TaintVal, msg_seed: TaintVal) {
        if let Some(entry) = self.fn_asts.get(handle_fn_id)
            && let Some(p0) = entry.func.params.items.first()
            && let BindingPattern::BindingIdentifier(id) = &p0.pattern
        {
            self.state_param_name = Some(id.name.to_string());
        }
        let args = [
            ValSummary::from_taint(state_seed),
            ValSummary::from_taint(msg_seed),
        ];
        let _ = self.eval_function(handle_fn_id, &args, true, &mut HashSet::new());
    }

    pub(super) fn eval_function(
        &mut self,
        fn_id: usize,
        args: &[ValSummary],
        is_handle: bool,
        call_stack: &mut HashSet<usize>,
    ) -> ValSummary {
        let Some(entry) = self.fn_asts.get(fn_id) else {
            return ValSummary::default();
        };
        if !call_stack.insert(fn_id) {
            let mut fallback = TaintVal::default();
            for a in args {
                fallback.join(&a.taint);
            }
            self.cur_thrown.join(&fallback);
            return ValSummary::from_taint(fallback);
        }
        let saved_thrown = std::mem::take(&mut self.cur_thrown);
        let mut env: HashMap<String, ValSummary> = self.module_consts[entry.mod_idx]
            .iter()
            .map(|(k, tv)| (k.clone(), ValSummary::from_taint(tv.clone())))
            .collect();
        for (idx, param) in entry.func.params.items.iter().enumerate() {
            if let Some((pname, _, def_expr)) = allow::param_binding_and_init(param) {
                let mut p_sv = args.get(idx).cloned().unwrap_or_default();
                if let Some(init) = def_expr {
                    let def_sv = self.eval_expr(entry.mod_idx, init, &mut env, call_stack);
                    if idx >= args.len() {
                        p_sv = def_sv;
                    } else {
                        p_sv.join(&def_sv);
                    }
                }
                env.insert(pname.to_string(), p_sv);
            }
        }
        let mut ret_acc = ValSummary::default();
        if let Some(body) = &entry.func.body {
            for stmt in &body.statements {
                self.eval_stmt(
                    entry.mod_idx,
                    stmt,
                    &mut env,
                    &mut ret_acc,
                    is_handle,
                    call_stack,
                );
            }
        }
        call_stack.remove(&fn_id);
        let callee_thrown = std::mem::replace(&mut self.cur_thrown, saved_thrown);
        self.cur_thrown.join(&callee_thrown);
        ret_acc
    }

    fn bind_pattern(
        &mut self,
        mod_idx: usize,
        pat: &BindingPattern<'a>,
        val: &ValSummary,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                env.insert(id.name.to_string(), val.clone());
            }
            BindingPattern::ObjectPattern(obj) => {
                let mut omitted = HashSet::new();
                for prop in &obj.properties {
                    if let PropertyKey::StaticIdentifier(k) = &prop.key {
                        let kname = k.name.as_str();
                        omitted.insert(kname);
                        let sub = ValSummary::from_taint(val.taint.get_field(kname));
                        self.bind_pattern(mod_idx, &prop.value, &sub, env, call_stack);
                    }
                }
                if let Some(rest) = &obj.rest {
                    let rest_tv = TaintVal {
                        direct: val.taint.direct.clone(),
                        fields: val
                            .taint
                            .fields
                            .iter()
                            .filter(|(k, _)| !omitted.contains(k.as_str()))
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect(),
                        elem: val.taint.elem.clone(),
                    };
                    self.bind_pattern(
                        mod_idx,
                        &rest.argument,
                        &ValSummary::from_taint(rest_tv),
                        env,
                        call_stack,
                    );
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                for (i, el) in arr.elements.iter().enumerate() {
                    if let Some(p) = el {
                        let sub_tv = val
                            .taint
                            .fields
                            .get(&i.to_string())
                            .cloned()
                            .unwrap_or_else(|| val.taint.get_elem());
                        self.bind_pattern(
                            mod_idx,
                            p,
                            &ValSummary::from_taint(sub_tv),
                            env,
                            call_stack,
                        );
                    }
                }
                if let Some(rest) = &arr.rest {
                    let k = arr.elements.len();
                    let mut tail_tv = TaintVal::from_labels(val.taint.direct.clone());
                    let mut elem_join = val.taint.elem.as_deref().cloned().unwrap_or_default();
                    for (fk, fv) in &val.taint.fields {
                        if let Ok(idx) = fk.parse::<usize>() {
                            if idx >= k {
                                elem_join.join(fv);
                                tail_tv.fields.insert((idx - k).to_string(), fv.clone());
                            }
                        } else {
                            elem_join.join(fv);
                        }
                    }
                    tail_tv.elem = Some(Box::new(elem_join));
                    self.bind_pattern(
                        mod_idx,
                        &rest.argument,
                        &ValSummary::from_taint(tail_tv),
                        env,
                        call_stack,
                    );
                }
            }
            BindingPattern::AssignmentPattern(a) => {
                let def_sv = self.eval_expr(mod_idx, &a.right, env, call_stack);
                let merged = val.clone().joined(&def_sv);
                self.bind_pattern(mod_idx, &a.left, &merged, env, call_stack);
            }
        }
    }

    fn eval_assignment(
        &mut self,
        mod_idx: usize,
        assign: &AssignmentExpression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) {
        match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let rhs = self.eval_expr(mod_idx, &assign.right, env, call_stack);
                let entry = env.entry(id.name.to_string()).or_default();
                if assign.operator.is_assign() {
                    *entry = rhs;
                } else {
                    entry.join(&rhs);
                }
            }
            AssignmentTarget::StaticMemberExpression(mem) => {
                if !matches!(&mem.object, Expression::Identifier(_)) {
                    let _ = self.eval_expr(mod_idx, &mem.object, env, call_stack);
                }
                let rhs = self.eval_expr(mod_idx, &assign.right, env, call_stack);
                if let Expression::Identifier(obj_id) = &mem.object {
                    let entry = env.entry(obj_id.name.to_string()).or_default();
                    let prop = mem.property.name.to_string();
                    if assign.operator.is_assign() {
                        entry.taint.fields.insert(prop, rhs.taint);
                    } else {
                        entry.taint.fields.entry(prop).or_default().join(&rhs.taint);
                    }
                }
            }
            AssignmentTarget::ComputedMemberExpression(comp) => {
                if !matches!(&comp.object, Expression::Identifier(_)) {
                    let _ = self.eval_expr(mod_idx, &comp.object, env, call_stack);
                }
                let _ = self.eval_expr(mod_idx, &comp.expression, env, call_stack);
                let rhs = self.eval_expr(mod_idx, &assign.right, env, call_stack);
                if let Expression::Identifier(arr_id) = &comp.object {
                    let entry = env.entry(arr_id.name.to_string()).or_default();
                    match &mut entry.taint.elem {
                        Some(el) => el.join(&rhs.taint),
                        None => entry.taint.elem = Some(Box::new(rhs.taint)),
                    }
                }
            }
            _ => {
                let _ = self.eval_expr(mod_idx, &assign.right, env, call_stack);
            }
        }
    }

    fn eval_expr_or_assign(
        &mut self,
        mod_idx: usize,
        expr: &Expression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) {
        if let Expression::AssignmentExpression(assign) = expr {
            self.eval_assignment(mod_idx, assign, env, call_stack);
        } else {
            let _ = self.eval_expr(mod_idx, expr, env, call_stack);
        }
    }

    pub(super) fn eval_stmts(
        &mut self,
        mod_idx: usize,
        stmts: &[Statement<'a>],
        env: &mut HashMap<String, ValSummary>,
        ret_acc: &mut ValSummary,
        is_handle: bool,
        call_stack: &mut HashSet<usize>,
    ) {
        for s in stmts {
            self.eval_stmt(mod_idx, s, env, ret_acc, is_handle, call_stack);
        }
    }

    pub(super) fn eval_stmt(
        &mut self,
        mod_idx: usize,
        stmt: &Statement<'a>,
        env: &mut HashMap<String, ValSummary>,
        ret_acc: &mut ValSummary,
        is_handle: bool,
        call_stack: &mut HashSet<usize>,
    ) {
        match stmt {
            Statement::BlockStatement(block) => {
                let mut inner = env.clone();
                self.eval_stmts(
                    mod_idx,
                    &block.body,
                    &mut inner,
                    ret_acc,
                    is_handle,
                    call_stack,
                );
                join_env(env, &inner);
            }
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    let sv = d.init.as_ref().map_or_else(ValSummary::default, |e| {
                        self.eval_expr(mod_idx, e, env, call_stack)
                    });
                    self.bind_pattern(mod_idx, &d.id, &sv, env, call_stack);
                }
            }
            Statement::ExpressionStatement(es) => {
                self.eval_expr_or_assign(mod_idx, &es.expression, env, call_stack);
            }
            Statement::IfStatement(ifs) => {
                let _ = self.eval_expr(mod_idx, &ifs.test, env, call_stack);
                let mut then_env = env.clone();
                self.eval_stmt(
                    mod_idx,
                    &ifs.consequent,
                    &mut then_env,
                    ret_acc,
                    is_handle,
                    call_stack,
                );
                let mut else_env = env.clone();
                if let Some(alt) = &ifs.alternate {
                    self.eval_stmt(mod_idx, alt, &mut else_env, ret_acc, is_handle, call_stack);
                }
                for (k, v) in env.iter_mut() {
                    if let Some(tv) = then_env.get(k) {
                        v.clone_from(tv);
                    }
                    if let Some(ev) = else_env.get(k) {
                        v.join(ev);
                    }
                }
            }
            Statement::WhileStatement(ws) => {
                for _ in 0..2 {
                    let _ = self.eval_expr(mod_idx, &ws.test, env, call_stack);
                    let mut body_env = env.clone();
                    self.eval_stmt(
                        mod_idx,
                        &ws.body,
                        &mut body_env,
                        ret_acc,
                        is_handle,
                        call_stack,
                    );
                    join_env(env, &body_env);
                }
            }
            Statement::DoWhileStatement(dws) => {
                for _ in 0..2 {
                    let mut body_env = env.clone();
                    self.eval_stmt(
                        mod_idx,
                        &dws.body,
                        &mut body_env,
                        ret_acc,
                        is_handle,
                        call_stack,
                    );
                    join_env(env, &body_env);
                    let _ = self.eval_expr(mod_idx, &dws.test, env, call_stack);
                }
            }
            Statement::ForStatement(fs) => {
                let mut loop_env = env.clone();
                if let Some(init) = &fs.init {
                    match init {
                        ForStatementInit::VariableDeclaration(vd) => {
                            for d in &vd.declarations {
                                let sv = d.init.as_ref().map_or_else(ValSummary::default, |e| {
                                    self.eval_expr(mod_idx, e, &mut loop_env, call_stack)
                                });
                                self.bind_pattern(mod_idx, &d.id, &sv, &mut loop_env, call_stack);
                            }
                        }
                        other => {
                            if let Some(expr) = other.as_expression() {
                                self.eval_expr_or_assign(mod_idx, expr, &mut loop_env, call_stack);
                            }
                        }
                    }
                }
                for _ in 0..2 {
                    if let Some(test) = &fs.test {
                        let _ = self.eval_expr(mod_idx, test, &mut loop_env, call_stack);
                    }
                    let mut body_env = loop_env.clone();
                    self.eval_stmt(
                        mod_idx,
                        &fs.body,
                        &mut body_env,
                        ret_acc,
                        is_handle,
                        call_stack,
                    );
                    if let Some(upd) = &fs.update {
                        self.eval_expr_or_assign(mod_idx, upd, &mut body_env, call_stack);
                    }
                    join_env(&mut loop_env, &body_env);
                }
                join_env(env, &loop_env);
            }
            Statement::ForOfStatement(fos) => {
                let iter_sv = self.eval_expr(mod_idx, &fos.right, env, call_stack);
                let elem_sv = ValSummary::from_taint(iter_sv.taint.get_elem());
                for _ in 0..2 {
                    let mut body_env = env.clone();
                    if let ForStatementLeft::VariableDeclaration(vd) = &fos.left {
                        for d in &vd.declarations {
                            self.bind_pattern(mod_idx, &d.id, &elem_sv, &mut body_env, call_stack);
                        }
                    }
                    self.eval_stmt(
                        mod_idx,
                        &fos.body,
                        &mut body_env,
                        ret_acc,
                        is_handle,
                        call_stack,
                    );
                    join_env(env, &body_env);
                }
            }
            Statement::SwitchStatement(sw) => {
                let _ = self.eval_expr(mod_idx, &sw.discriminant, env, call_stack);
                let orig = env.clone();
                for case in &sw.cases {
                    let mut c_env = orig.clone();
                    self.eval_stmts(
                        mod_idx,
                        &case.consequent,
                        &mut c_env,
                        ret_acc,
                        is_handle,
                        call_stack,
                    );
                    join_env(env, &c_env);
                }
            }
            Statement::ThrowStatement(thr) => {
                let sv = self.eval_expr(mod_idx, &thr.argument, env, call_stack);
                self.cur_thrown.join(&sv.taint);
            }
            Statement::TryStatement(ts) => {
                let ret_start = self.handle_returns.len();
                let outer_thrown = std::mem::take(&mut self.cur_thrown);
                let mut try_env = env.clone();
                self.eval_stmts(
                    mod_idx,
                    &ts.block.body,
                    &mut try_env,
                    ret_acc,
                    is_handle,
                    call_stack,
                );
                let try_thrown = std::mem::take(&mut self.cur_thrown);
                join_env(env, &try_env);
                let mut escaping_thrown = if let Some(catch_clause) = &ts.handler {
                    let mut catch_env = env.clone();
                    if let Some(param) = &catch_clause.param {
                        let caught_sv = ValSummary::from_taint(try_thrown);
                        self.bind_pattern(
                            mod_idx,
                            &param.pattern,
                            &caught_sv,
                            &mut catch_env,
                            call_stack,
                        );
                    }
                    self.eval_stmts(
                        mod_idx,
                        &catch_clause.body.body,
                        &mut catch_env,
                        ret_acc,
                        is_handle,
                        call_stack,
                    );
                    let catch_thrown = std::mem::take(&mut self.cur_thrown);
                    join_env(env, &catch_env);
                    catch_thrown
                } else {
                    try_thrown
                };
                if let Some(fin_block) = &ts.finalizer {
                    let mut fin_env = env.clone();
                    self.eval_stmts(
                        mod_idx,
                        &fin_block.body,
                        &mut fin_env,
                        ret_acc,
                        is_handle,
                        call_stack,
                    );
                    let fin_thrown = std::mem::take(&mut self.cur_thrown);
                    escaping_thrown.join(&fin_thrown);
                    join_env(env, &fin_env);
                    if is_handle
                        && let Some(st_name) = &self.state_param_name
                        && let Some(fin_st) = env.get(st_name)
                    {
                        for site in &mut self.handle_returns[ret_start..] {
                            site.next_state_taint.join(&fin_st.taint);
                        }
                    }
                }
                self.cur_thrown = outer_thrown.joined(&escaping_thrown);
            }
            Statement::ReturnStatement(ret) => {
                let mut sv = ret.argument.as_ref().map_or_else(ValSummary::default, |e| {
                    self.eval_expr(mod_idx, e, env, call_stack)
                });
                let (line, col) = line_col(self.modules[mod_idx].source, ret.span.start);
                let file = self.modules[mod_idx].shown.clone();
                if sv.turn_sites.is_empty()
                    && let Some(Expression::ArrayExpression(arr)) = &ret.argument
                    && !arr
                        .elements
                        .iter()
                        .any(|el| matches!(el, ArrayExpressionElement::SpreadElement(_)))
                {
                    let s_tv = arr
                        .elements
                        .first()
                        .and_then(|e| e.as_expression())
                        .map_or_else(TaintVal::default, |e| {
                            self.eval_expr(mod_idx, e, env, call_stack).taint
                        });
                    let eff_list = match arr.elements.get(1).and_then(|e| e.as_expression()) {
                        Some(e) => self.classify_effects(mod_idx, e, env, call_stack),
                        None => vec![CrossingEffect::StandaloneReply(TaintVal::default())],
                    };
                    for effect in eff_list {
                        sv.turn_sites.push(TurnReturnItem {
                            file: file.clone(),
                            line,
                            col,
                            next_state_taint: s_tv.clone(),
                            effect,
                        });
                    }
                }
                if is_handle && ret.argument.is_some() {
                    if !sv.turn_sites.is_empty() {
                        for item in &sv.turn_sites {
                            self.handle_returns.push(HandleReturnSite {
                                file: item.file.clone(),
                                line: item.line,
                                col: item.col,
                                next_state_taint: item.next_state_taint.clone(),
                                effect: item.effect.clone(),
                            });
                        }
                    } else {
                        self.handle_returns.push(HandleReturnSite {
                            file,
                            line,
                            col,
                            next_state_taint: sv.taint.get_field("0"),
                            effect: CrossingEffect::StandaloneReply(sv.taint.get_field("1")),
                        });
                    }
                }
                ret_acc.join(&sv);
            }
            _ => {}
        }
    }

    pub(super) fn classify_effects(
        &mut self,
        mod_idx: usize,
        expr: &Expression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> Vec<CrossingEffect> {
        let sv = self.eval_expr(mod_idx, expr, env, call_stack);
        if !sv.effects.is_empty() {
            return sv.effects;
        }
        vec![CrossingEffect::StandaloneReply(sv.taint)]
    }

    pub(super) fn eval_object_effect(
        &mut self,
        mod_idx: usize,
        obj: &oxc_ast::ast::ObjectExpression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> Option<CrossingEffect> {
        if obj.properties.len() != 1 {
            return None;
        }
        let ObjectPropertyKind::ObjectProperty(prop) = &obj.properties[0] else {
            return None;
        };
        let PropertyKey::StaticIdentifier(key_id) = &prop.key else {
            return None;
        };
        let key = key_id.name.as_str();
        if key == "timer" {
            return Some(CrossingEffect::HostTimer);
        }
        let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack).taint;
        match key {
            "reply" | "stop" => Some(CrossingEffect::HostReply {
                is_stop: key == "stop",
                taint: inner,
            }),
            "ask" => Some(CrossingEffect::HostAsk {
                box_name: extract_string_prop(&prop.value, "box"),
                taint: inner,
            }),
            "http" => Some(CrossingEffect::HostHttp {
                origin_name: extract_string_prop(&prop.value, "origin"),
                taint: inner,
            }),
            "peer" => Some(CrossingEffect::HostPeer {
                to_name: extract_peer_target_prop(&prop.value, "to"),
                taint: inner.get_field("msg"),
            }),
            _ => None,
        }
    }
}
