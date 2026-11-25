//! Interprocedural taint & crossing-effect analyzer for `tts prove` (`contract.md` §10.2).

use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    ArrayExpressionElement, AssignmentExpression, AssignmentTarget, BindingPattern, ChainElement,
    Expression, ForStatementInit, ForStatementLeft, ObjectPropertyKind, PropertyKey, Statement,
};
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};

use super::bundle::{Module, line_col};
use super::meta::{CrossingEffect, FnAst, HandleReturnSite, SanitizerCallSite, TaintVal};

#[derive(Clone, Debug, Default)]
struct ValSummary {
    taint: TaintVal,
    effects: Vec<CrossingEffect>,
    turn_sites: Vec<TurnReturnItem>,
}

#[derive(Clone, Debug)]
struct TurnReturnItem {
    file: String,
    line: u32,
    col: u32,
    next_state_taint: TaintVal,
    effect: CrossingEffect,
}

impl ValSummary {
    fn from_taint(taint: TaintVal) -> Self {
        ValSummary {
            taint,
            effects: Vec::new(),
            turn_sites: Vec::new(),
        }
    }

    fn join(&mut self, other: &ValSummary) {
        self.taint.join(&other.taint);
        self.effects.extend(other.effects.iter().cloned());
        self.turn_sites.extend(other.turn_sites.iter().cloned());
    }

    fn joined(mut self, other: &ValSummary) -> Self {
        self.join(other);
        self
    }

    fn strip_labels(&self, stripped: &BTreeSet<String>) -> Self {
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

pub(super) struct TaintAnalyzer<'a, 'm> {
    modules: &'m [Module<'a>],
    fn_asts: &'m [FnAst<'a>],
    local_fns: &'m [HashMap<&'a str, (u32, u32)>],
    caps_name: Option<String>,
    caps_ans_taint: HashMap<String, TaintVal>,
    state_param_name: Option<String>,
    pub sanitizer_calls: Vec<SanitizerCallSite>,
    seen_call_sites: HashSet<(usize, u32)>,
    pub handle_returns: Vec<HandleReturnSite>,
}

impl<'a, 'm> TaintAnalyzer<'a, 'm> {
    pub fn new(
        modules: &'m [Module<'a>],
        fn_asts: &'m [FnAst<'a>],
        local_fns: &'m [HashMap<&'a str, (u32, u32)>],
        caps_name: Option<String>,
        caps_ans_taint: HashMap<String, TaintVal>,
    ) -> Self {
        TaintAnalyzer {
            modules,
            fn_asts,
            local_fns,
            caps_name,
            caps_ans_taint,
            state_param_name: None,
            sanitizer_calls: Vec::new(),
            seen_call_sites: HashSet::new(),
            handle_returns: Vec::new(),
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

    fn eval_function(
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
            return ValSummary::from_taint(fallback);
        }
        let mut env: HashMap<String, ValSummary> = HashMap::new();
        for (idx, param) in entry.func.params.items.iter().enumerate() {
            if let BindingPattern::BindingIdentifier(id) = &param.pattern {
                env.insert(
                    id.name.to_string(),
                    args.get(idx).cloned().unwrap_or_default(),
                );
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
        ret_acc
    }

    fn bind_pattern(
        &self,
        pat: &BindingPattern<'a>,
        val: &ValSummary,
        env: &mut HashMap<String, ValSummary>,
    ) {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                env.insert(id.name.to_string(), val.clone());
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    if let PropertyKey::StaticIdentifier(k) = &prop.key {
                        let sub = ValSummary::from_taint(val.taint.get_field(k.name.as_str()));
                        self.bind_pattern(&prop.value, &sub, env);
                    }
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
                        self.bind_pattern(p, &ValSummary::from_taint(sub_tv), env);
                    }
                }
            }
            BindingPattern::AssignmentPattern(a) => self.bind_pattern(&a.left, val, env),
        }
    }

    fn eval_assignment(
        &mut self,
        mod_idx: usize,
        assign: &AssignmentExpression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) {
        let rhs = self.eval_expr(mod_idx, &assign.right, env, call_stack);
        match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let entry = env.entry(id.name.to_string()).or_default();
                if assign.operator.is_assign() {
                    *entry = rhs;
                } else {
                    entry.join(&rhs);
                }
            }
            AssignmentTarget::StaticMemberExpression(mem) => {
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
                if let Expression::Identifier(arr_id) = &comp.object {
                    let entry = env.entry(arr_id.name.to_string()).or_default();
                    match &mut entry.taint.elem {
                        Some(el) => el.join(&rhs.taint),
                        None => entry.taint.elem = Some(Box::new(rhs.taint)),
                    }
                }
            }
            _ => {}
        }
    }

    fn eval_stmt(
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
                for s in &block.body {
                    self.eval_stmt(mod_idx, s, &mut inner, ret_acc, is_handle, call_stack);
                }
                for (k, v) in env.iter_mut() {
                    if let Some(iv) = inner.get(k) {
                        v.join(iv);
                    }
                }
            }
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    let sv = d.init.as_ref().map_or_else(ValSummary::default, |e| {
                        self.eval_expr(mod_idx, e, env, call_stack)
                    });
                    self.bind_pattern(&d.id, &sv, env);
                }
            }
            Statement::ExpressionStatement(es) => {
                if let Expression::AssignmentExpression(assign) = &es.expression {
                    self.eval_assignment(mod_idx, assign, env, call_stack);
                } else {
                    let _ = self.eval_expr(mod_idx, &es.expression, env, call_stack);
                }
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
                    for (k, v) in env.iter_mut() {
                        if let Some(bv) = body_env.get(k) {
                            v.join(bv);
                        }
                    }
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
                                self.bind_pattern(&d.id, &sv, &mut loop_env);
                            }
                        }
                        other => {
                            if let Some(Expression::AssignmentExpression(assign)) =
                                other.as_expression()
                            {
                                self.eval_assignment(mod_idx, assign, &mut loop_env, call_stack);
                            } else if let Some(expr) = other.as_expression() {
                                let _ = self.eval_expr(mod_idx, expr, &mut loop_env, call_stack);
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
                        if let Expression::AssignmentExpression(assign) = upd {
                            self.eval_assignment(mod_idx, assign, &mut body_env, call_stack);
                        } else {
                            let _ = self.eval_expr(mod_idx, upd, &mut body_env, call_stack);
                        }
                    }
                    for (k, v) in loop_env.iter_mut() {
                        if let Some(bv) = body_env.get(k) {
                            v.join(bv);
                        }
                    }
                }
                for (k, v) in env.iter_mut() {
                    if let Some(lv) = loop_env.get(k) {
                        v.join(lv);
                    }
                }
            }
            Statement::ForOfStatement(fos) => {
                let iter_sv = self.eval_expr(mod_idx, &fos.right, env, call_stack);
                let elem_sv = ValSummary::from_taint(iter_sv.taint.get_elem());
                for _ in 0..2 {
                    let mut body_env = env.clone();
                    if let ForStatementLeft::VariableDeclaration(vd) = &fos.left {
                        for d in &vd.declarations {
                            self.bind_pattern(&d.id, &elem_sv, &mut body_env);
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
                    for (k, v) in env.iter_mut() {
                        if let Some(bv) = body_env.get(k) {
                            v.join(bv);
                        }
                    }
                }
            }
            Statement::SwitchStatement(sw) => {
                let _ = self.eval_expr(mod_idx, &sw.discriminant, env, call_stack);
                let orig = env.clone();
                for case in &sw.cases {
                    let mut c_env = orig.clone();
                    for s in &case.consequent {
                        self.eval_stmt(mod_idx, s, &mut c_env, ret_acc, is_handle, call_stack);
                    }
                    for (k, v) in env.iter_mut() {
                        if let Some(cv) = c_env.get(k) {
                            v.join(cv);
                        }
                    }
                }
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

    fn classify_effects(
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

    fn eval_object_effect(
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
        match key_id.name.as_str() {
            "reply" => {
                let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack).taint;
                Some(CrossingEffect::HostReply {
                    is_stop: false,
                    taint: inner,
                })
            }
            "stop" => {
                let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack).taint;
                Some(CrossingEffect::HostReply {
                    is_stop: true,
                    taint: inner,
                })
            }
            "ask" => {
                let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack).taint;
                let box_name = extract_string_prop(&prop.value, "box");
                Some(CrossingEffect::HostAsk {
                    box_name,
                    taint: inner,
                })
            }
            "http" => {
                let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack).taint;
                let origin_name = extract_string_prop(&prop.value, "origin");
                Some(CrossingEffect::HostHttp {
                    origin_name,
                    taint: inner,
                })
            }
            "peer" => {
                let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack).taint;
                let to_name = extract_peer_target_prop(&prop.value, "to");
                Some(CrossingEffect::HostPeer {
                    to_name,
                    taint: inner.get_field("msg"),
                })
            }
            "timer" => Some(CrossingEffect::HostTimer),
            _ => None,
        }
    }

    fn eval_chain_element(
        &mut self,
        mod_idx: usize,
        elem: &ChainElement<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> ValSummary {
        match elem {
            ChainElement::StaticMemberExpression(mem) => {
                let prop = mem.property.name.as_str();
                if matches!(prop, "length" | "size") {
                    let _ = self.eval_expr(mod_idx, &mem.object, env, call_stack);
                    return ValSummary::default();
                }
                let base = self.eval_expr(mod_idx, &mem.object, env, call_stack);
                ValSummary::from_taint(base.taint.get_field(prop))
            }
            ChainElement::ComputedMemberExpression(comp) => {
                let _ = self.eval_expr(mod_idx, &comp.expression, env, call_stack);
                let base = self.eval_expr(mod_idx, &comp.object, env, call_stack);
                ValSummary::from_taint(base.taint.get_elem())
            }
            ChainElement::CallExpression(call) => self.eval_call(mod_idx, call, env, call_stack),
            _ => ValSummary::default(),
        }
    }

    fn eval_call(
        &mut self,
        mod_idx: usize,
        call: &oxc_ast::ast::CallExpression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> ValSummary {
        let arg_svs: Vec<ValSummary> = call
            .arguments
            .iter()
            .filter_map(|a| a.as_expression())
            .map(|e| self.eval_expr(mod_idx, e, env, call_stack))
            .collect();
        match &call.callee {
            Expression::Identifier(id) => {
                if let Some(&(callee_id, _)) = self.local_fns[mod_idx].get(id.name.as_str()) {
                    let callee_idx = callee_id as usize;
                    let mut raw = self.eval_function(callee_idx, &arg_svs, false, call_stack);
                    if let Some(san) = &self.fn_asts[callee_idx].sanitizer {
                        let strip_set: BTreeSet<String> =
                            san.stripped_labels.iter().cloned().collect();
                        let mut input_labels = BTreeSet::new();
                        for a in &arg_svs {
                            input_labels.extend(a.taint.all_labels());
                        }
                        raw.taint.join(&TaintVal::from_labels(input_labels));
                        raw = raw.strip_labels(&strip_set);
                        if self.seen_call_sites.insert((mod_idx, call.span.start)) {
                            let (line, col) =
                                line_col(self.modules[mod_idx].source, call.span.start);
                            self.sanitizer_calls.push(SanitizerCallSite {
                                function: san.function.clone(),
                                file: self.modules[mod_idx].shown.clone(),
                                line,
                                col,
                                stripped_labels: san.stripped_labels.clone(),
                            });
                        }
                    }
                    return raw;
                }
                if matches!(id.name.as_str(), "parseInt" | "parseFloat") {
                    let mut all = BTreeSet::new();
                    for a in &arg_svs {
                        all.extend(a.taint.all_labels());
                    }
                    return ValSummary::from_taint(TaintVal::from_labels(all));
                }
                ValSummary::default()
            }
            Expression::StaticMemberExpression(mem) => {
                let method = mem.property.name.as_str();
                if let Expression::Identifier(ns_id) = &mem.object
                    && !env.contains_key(ns_id.name.as_str())
                    && !self.local_fns[mod_idx].contains_key(ns_id.name.as_str())
                {
                    match ns_id.name.as_str() {
                        "Number" => return ValSummary::default(),
                        "Math" | "JSON" => {
                            let mut all = BTreeSet::new();
                            for a in &arg_svs {
                                all.extend(a.taint.all_labels());
                            }
                            return ValSummary::from_taint(TaintVal::from_labels(all));
                        }
                        "Object" if method == "keys" => {
                            let direct = arg_svs
                                .first()
                                .map_or_else(BTreeSet::new, |a| a.taint.direct.clone());
                            let tv = TaintVal {
                                elem: Some(Box::new(TaintVal::from_labels(direct))),
                                ..Default::default()
                            };
                            return ValSummary::from_taint(tv);
                        }
                        "Object" if method == "values" => {
                            let elem_tv = arg_svs
                                .first()
                                .map_or_else(TaintVal::default, |a| a.taint.get_elem());
                            let tv = TaintVal {
                                elem: Some(Box::new(elem_tv)),
                                ..Default::default()
                            };
                            return ValSummary::from_taint(tv);
                        }
                        "Object" if method == "entries" => {
                            let obj_tv = arg_svs
                                .first()
                                .map_or_else(TaintVal::default, |a| a.taint.clone());
                            let key_tv = TaintVal::from_labels(obj_tv.direct.clone());
                            let val_tv = obj_tv.get_elem();
                            let mut pair_elem = key_tv.clone();
                            pair_elem.join(&val_tv);
                            let mut pair_tv = TaintVal::default();
                            pair_tv.fields.insert("0".to_string(), key_tv);
                            pair_tv.fields.insert("1".to_string(), val_tv);
                            pair_tv.elem = Some(Box::new(pair_elem));
                            let tv = TaintVal {
                                elem: Some(Box::new(pair_tv)),
                                ..Default::default()
                            };
                            return ValSummary::from_taint(tv);
                        }
                        "Object" if method == "fromEntries" => {
                            let entries_tv = arg_svs
                                .first()
                                .map_or_else(TaintVal::default, |a| a.taint.clone());
                            let pair_tv = entries_tv.get_elem();
                            let mut tv = TaintVal::from_labels(entries_tv.all_labels());
                            tv.elem = Some(Box::new(pair_tv.get_field("1")));
                            return ValSummary::from_taint(tv);
                        }
                        _ => {}
                    }
                }
                let mut recv_tv = self.eval_expr(mod_idx, &mem.object, env, call_stack).taint;
                if matches!(
                    method,
                    "map" | "filter" | "reduce" | "find" | "findIndex" | "some" | "every"
                ) {
                    let hof_tv = self
                        .eval_hof_call(mod_idx, method, recv_tv, call, &arg_svs, env, call_stack);
                    return ValSummary::from_taint(hof_tv);
                }
                if let Expression::Identifier(obj_id) = &mem.object
                    && matches!(method, "push" | "set")
                {
                    let val_tv = arg_svs
                        .get(if method == "set" { 1 } else { 0 })
                        .map(|s| s.taint.clone())
                        .unwrap_or_default();
                    let entry = env.entry(obj_id.name.to_string()).or_default();
                    match &mut entry.taint.elem {
                        Some(el) => el.join(&val_tv),
                        None => entry.taint.elem = Some(Box::new(val_tv.clone())),
                    }
                    recv_tv.join(&entry.taint);
                }
                let out_tv = match method {
                    "has" | "delete" | "startsWith" | "endsWith" | "indexOf" | "lastIndexOf"
                    | "includes" => TaintVal::default(),
                    "pop" | "get" | "at" => recv_tv.get_elem(),
                    "slice" => recv_tv,
                    "toReversed" => {
                        let elem = recv_tv.get_elem();
                        let mut tv = TaintVal::from_labels(recv_tv.direct);
                        tv.elem = Some(Box::new(elem));
                        tv
                    }
                    "flat" => {
                        let mut elem = recv_tv.get_elem();
                        for _ in 0..4 {
                            let inner = elem.get_elem();
                            elem.join(&inner);
                        }
                        let mut tv = TaintVal::from_labels(recv_tv.direct);
                        tv.elem = Some(Box::new(elem));
                        tv
                    }
                    "concat" => {
                        let mut elem = recv_tv.get_elem();
                        if let Some(a0) = arg_svs.first() {
                            elem.join(&a0.taint.get_elem());
                        }
                        let mut tv = TaintVal::from_labels(recv_tv.direct);
                        tv.elem = Some(Box::new(elem));
                        tv
                    }
                    "split" => TaintVal {
                        elem: Some(Box::new(TaintVal::from_labels(recv_tv.all_labels()))),
                        ..Default::default()
                    },
                    "charAt" | "charCodeAt" | "substring" | "trim" | "trimStart" | "trimEnd"
                    | "toLowerCase" | "toUpperCase" | "repeat" | "replace" | "replaceAll"
                    | "padStart" | "padEnd" | "join" => {
                        let mut all = recv_tv.all_labels();
                        for a in &arg_svs {
                            all.extend(a.taint.all_labels());
                        }
                        TaintVal::from_labels(all)
                    }
                    _ => recv_tv,
                };
                ValSummary::from_taint(out_tv)
            }
            _ => ValSummary::default(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_hof_call(
        &mut self,
        mod_idx: usize,
        method: &str,
        recv_tv: TaintVal,
        call: &oxc_ast::ast::CallExpression<'a>,
        arg_svs: &[ValSummary],
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> TaintVal {
        let Some(Expression::ArrowFunctionExpression(arrow)) =
            call.arguments.first().and_then(|a| a.as_expression())
        else {
            return recv_tv;
        };
        let elem_sv = ValSummary::from_taint(recv_tv.get_elem());
        match method {
            "map" => {
                let cb_out = self.eval_arrow(
                    mod_idx,
                    arrow,
                    &[elem_sv, ValSummary::default()],
                    env,
                    call_stack,
                );
                let mut tv = TaintVal::from_labels(recv_tv.direct);
                tv.elem = Some(Box::new(cb_out.taint));
                tv
            }
            "filter" => {
                let _ = self.eval_arrow(
                    mod_idx,
                    arrow,
                    &[elem_sv, ValSummary::default()],
                    env,
                    call_stack,
                );
                recv_tv
            }
            "find" => {
                let _ = self.eval_arrow(
                    mod_idx,
                    arrow,
                    &[elem_sv.clone(), ValSummary::default()],
                    env,
                    call_stack,
                );
                elem_sv.taint
            }
            "findIndex" | "some" | "every" => {
                let _ = self.eval_arrow(
                    mod_idx,
                    arrow,
                    &[elem_sv, ValSummary::default()],
                    env,
                    call_stack,
                );
                TaintVal::default()
            }
            "reduce" => {
                let mut acc_sv = arg_svs.get(1).cloned().unwrap_or_default();
                for _ in 0..2 {
                    let step = self.eval_arrow(
                        mod_idx,
                        arrow,
                        &[acc_sv.clone(), elem_sv.clone(), ValSummary::default()],
                        env,
                        call_stack,
                    );
                    acc_sv.join(&step);
                }
                acc_sv.taint.join(&TaintVal::from_labels(recv_tv.direct));
                acc_sv.taint
            }
            _ => recv_tv,
        }
    }

    fn eval_arrow(
        &mut self,
        mod_idx: usize,
        arrow: &oxc_ast::ast::ArrowFunctionExpression<'a>,
        params: &[ValSummary],
        env: &HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> ValSummary {
        let mut cb_env = env.clone();
        for (idx, p) in arrow.params.items.iter().enumerate() {
            if let BindingPattern::BindingIdentifier(id) = &p.pattern {
                cb_env.insert(
                    id.name.to_string(),
                    params.get(idx).cloned().unwrap_or_default(),
                );
            }
        }
        if let Some(expr) = arrow.body.as_expression() {
            return self.eval_expr(mod_idx, expr, &mut cb_env, call_stack);
        }
        let mut cb_ret = ValSummary::default();
        if let Some(fb) = arrow.body.as_function_body() {
            for s in &fb.statements {
                self.eval_stmt(mod_idx, s, &mut cb_env, &mut cb_ret, false, call_stack);
            }
        }
        cb_ret
    }

    fn eval_expr(
        &mut self,
        mod_idx: usize,
        expr: &Expression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> ValSummary {
        match expr {
            Expression::ParenthesizedExpression(p) => {
                self.eval_expr(mod_idx, &p.expression, env, call_stack)
            }
            Expression::Identifier(id) => env.get(id.name.as_str()).cloned().unwrap_or_default(),
            Expression::TemplateLiteral(tpl) => {
                let mut direct = BTreeSet::new();
                for sub in &tpl.expressions {
                    direct.extend(
                        self.eval_expr(mod_idx, sub, env, call_stack)
                            .taint
                            .all_labels(),
                    );
                }
                ValSummary::from_taint(TaintVal::from_labels(direct))
            }
            Expression::ObjectExpression(obj) => {
                let mut tv = TaintVal::default();
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            if let PropertyKey::StaticIdentifier(k) = &p.key {
                                let v_tv = self.eval_expr(mod_idx, &p.value, env, call_stack).taint;
                                tv.fields.insert(k.name.to_string(), v_tv);
                            }
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            let sp_tv =
                                self.eval_expr(mod_idx, &sp.argument, env, call_stack).taint;
                            tv.direct.extend(sp_tv.direct);
                            for (fk, fv) in sp_tv.fields {
                                tv.fields.entry(fk).or_default().join(&fv);
                            }
                            if let Some(el) = sp_tv.elem {
                                tv.direct.extend(el.all_labels());
                            }
                        }
                    }
                }
                let mut effects = Vec::new();
                if let Some(eff) = self.eval_object_effect(mod_idx, obj, env, call_stack) {
                    effects.push(eff);
                }
                ValSummary {
                    taint: tv,
                    effects,
                    turn_sites: Vec::new(),
                }
            }
            Expression::ArrayExpression(arr) => {
                let mut tv = TaintVal::default();
                let mut elem_join = TaintVal::default();
                let mut saw_spread = false;
                for (i, el) in arr.elements.iter().enumerate() {
                    match el {
                        ArrayExpressionElement::SpreadElement(sp) => {
                            saw_spread = true;
                            let sp_tv =
                                self.eval_expr(mod_idx, &sp.argument, env, call_stack).taint;
                            elem_join.join(&sp_tv.get_elem());
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                let sub = self.eval_expr(mod_idx, e, env, call_stack).taint;
                                elem_join.join(&sub);
                                if !saw_spread {
                                    tv.fields.insert(i.to_string(), sub);
                                }
                            }
                        }
                    }
                }
                tv.elem = Some(Box::new(elem_join));
                let mut turn_sites = Vec::new();
                if !saw_spread && arr.elements.len() == 2 {
                    let s_tv = arr
                        .elements
                        .first()
                        .and_then(|e| e.as_expression())
                        .map_or_else(TaintVal::default, |e| {
                            self.eval_expr(mod_idx, e, env, call_stack).taint
                        });
                    if let Some(eff_expr) = arr.elements.get(1).and_then(|e| e.as_expression()) {
                        let (line, col) = line_col(self.modules[mod_idx].source, arr.span.start);
                        let file = self.modules[mod_idx].shown.clone();
                        for effect in self.classify_effects(mod_idx, eff_expr, env, call_stack) {
                            turn_sites.push(TurnReturnItem {
                                file: file.clone(),
                                line,
                                col,
                                next_state_taint: s_tv.clone(),
                                effect,
                            });
                        }
                    }
                }
                ValSummary {
                    taint: tv,
                    effects: Vec::new(),
                    turn_sites,
                }
            }
            Expression::NewExpression(ne) => {
                let mut tv = TaintVal::default();
                for arg in &ne.arguments {
                    if let Some(e) = arg.as_expression() {
                        let sub = self.eval_expr(mod_idx, e, env, call_stack).taint;
                        tv.elem = Some(Box::new(sub.get_elem()));
                    }
                }
                ValSummary::from_taint(tv)
            }
            Expression::ChainExpression(chain) => {
                self.eval_chain_element(mod_idx, &chain.expression, env, call_stack)
            }
            Expression::StaticMemberExpression(mem) => {
                let prop = mem.property.name.as_str();
                if matches!(prop, "length" | "size") {
                    let _ = self.eval_expr(mod_idx, &mem.object, env, call_stack);
                    return ValSummary::default();
                }
                let base = self.eval_expr(mod_idx, &mem.object, env, call_stack);
                ValSummary::from_taint(base.taint.get_field(prop))
            }
            Expression::ComputedMemberExpression(comp) => {
                let _ = self.eval_expr(mod_idx, &comp.expression, env, call_stack);
                let base = self.eval_expr(mod_idx, &comp.object, env, call_stack);
                ValSummary::from_taint(base.taint.get_elem())
            }
            Expression::UpdateExpression(_) => ValSummary::default(),
            Expression::UnaryExpression(u) => {
                if u.operator == UnaryOperator::LogicalNot {
                    let _ = self.eval_expr(mod_idx, &u.argument, env, call_stack);
                    ValSummary::default()
                } else {
                    let inner = self
                        .eval_expr(mod_idx, &u.argument, env, call_stack)
                        .taint
                        .all_labels();
                    ValSummary::from_taint(TaintVal::from_labels(inner))
                }
            }
            Expression::BinaryExpression(b) => {
                let l = self.eval_expr(mod_idx, &b.left, env, call_stack).taint;
                let r = self.eval_expr(mod_idx, &b.right, env, call_stack).taint;
                if b.operator.is_equality()
                    || b.operator.is_compare()
                    || b.operator == BinaryOperator::In
                {
                    ValSummary::default()
                } else {
                    let mut direct = l.all_labels();
                    direct.extend(r.all_labels());
                    ValSummary::from_taint(TaintVal::from_labels(direct))
                }
            }
            Expression::LogicalExpression(log) => {
                let l = self.eval_expr(mod_idx, &log.left, env, call_stack);
                let r = self.eval_expr(mod_idx, &log.right, env, call_stack);
                l.joined(&r)
            }
            Expression::ConditionalExpression(cond) => {
                let _ = self.eval_expr(mod_idx, &cond.test, env, call_stack);
                let c = self.eval_expr(mod_idx, &cond.consequent, env, call_stack);
                let a = self.eval_expr(mod_idx, &cond.alternate, env, call_stack);
                c.joined(&a)
            }
            Expression::CallExpression(call) => self.eval_call(mod_idx, call, env, call_stack),
            Expression::AwaitExpression(aw) => self.eval_await(mod_idx, aw, env, call_stack),
            _ => ValSummary::default(),
        }
    }

    fn eval_await(
        &mut self,
        mod_idx: usize,
        aw: &oxc_ast::ast::AwaitExpression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> ValSummary {
        let Expression::CallExpression(call) = &aw.argument else {
            return ValSummary::default();
        };
        let Expression::StaticMemberExpression(mem) = &call.callee else {
            return ValSummary::default();
        };
        let Expression::Identifier(recv) = &mem.object else {
            return ValSummary::default();
        };
        if self.caps_name.as_deref() != Some(recv.name.as_str()) {
            return ValSummary::default();
        }
        let op = mem.property.name.as_str();
        let arg_exprs: Vec<&Expression<'a>> = call
            .arguments
            .iter()
            .filter_map(|a| a.as_expression())
            .collect();
        let arg_taints: Vec<TaintVal> = arg_exprs
            .iter()
            .map(|e| self.eval_expr(mod_idx, e, env, call_stack).taint)
            .collect();

        let effect = match op {
            "ask" => {
                let box_name = arg_exprs.first().and_then(|e| match e {
                    Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
                    _ => None,
                });
                let mut joined = TaintVal::default();
                for t in &arg_taints {
                    joined.join(t);
                }
                Some(CrossingEffect::HostAsk {
                    box_name,
                    taint: joined,
                })
            }
            "peer" => {
                let to_name = arg_exprs
                    .first()
                    .and_then(|e| extract_direct_peer_target(e));
                let msg_taint = arg_taints.get(1).cloned().unwrap_or_default();
                Some(CrossingEffect::HostPeer {
                    to_name,
                    taint: msg_taint,
                })
            }
            "http" => {
                let origin_name = arg_exprs
                    .first()
                    .and_then(|e| extract_string_prop(e, "origin"));
                let req_taint = arg_taints.first().cloned().unwrap_or_default();
                Some(CrossingEffect::HostHttp {
                    origin_name,
                    taint: req_taint,
                })
            }
            "timer" => Some(CrossingEffect::HostTimer),
            _ => None,
        };

        if let Some(eff) = effect {
            let (line, col) = line_col(self.modules[mod_idx].source, aw.span.start);
            let st_taint = self
                .state_param_name
                .as_ref()
                .and_then(|n| env.get(n))
                .map_or_else(TaintVal::default, |s| s.taint.clone());
            self.handle_returns.push(HandleReturnSite {
                file: self.modules[mod_idx].shown.clone(),
                line,
                col,
                next_state_taint: st_taint,
                effect: eff,
            });
        }

        ValSummary::from_taint(self.caps_ans_taint.get(op).cloned().unwrap_or_default())
    }
}

fn extract_direct_peer_target<'a>(expr: &'a Expression<'a>) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
        Expression::TemplateLiteral(tpl) => {
            if let Some(first) = tpl
                .quasis
                .first()
                .and_then(|q| q.value.cooked.as_ref())
                .and_then(|s| s.as_str())
                && let Some((pool, _)) = first.split_once(':')
                && !pool.is_empty()
            {
                return Some(format!("{pool}:*"));
            }
            None
        }
        Expression::BinaryExpression(bin) if bin.operator == BinaryOperator::Addition => {
            if let Expression::StringLiteral(s) = &bin.left
                && let Some(text) = s.value.as_str()
                && let Some((pool, _)) = text.split_once(':')
                && !pool.is_empty()
            {
                return Some(format!("{pool}:*"));
            }
            None
        }
        _ => None,
    }
}

fn extract_string_prop<'a>(expr: &'a Expression<'a>, key_name: &str) -> Option<String> {
    if let Expression::ObjectExpression(obj) = expr {
        for prop in &obj.properties {
            if let ObjectPropertyKind::ObjectProperty(p) = prop
                && let PropertyKey::StaticIdentifier(k) = &p.key
                && k.name == key_name
                && let Expression::StringLiteral(s) = &p.value
            {
                return s.value.as_str().map(str::to_string);
            }
        }
    }
    None
}

fn extract_peer_target_prop<'a>(expr: &'a Expression<'a>, key_name: &str) -> Option<String> {
    if let Expression::ObjectExpression(obj) = expr {
        for prop in &obj.properties {
            if let ObjectPropertyKind::ObjectProperty(p) = prop
                && let PropertyKey::StaticIdentifier(k) = &p.key
                && k.name == key_name
                && let Some(target) = extract_direct_peer_target(&p.value)
            {
                return Some(target);
            }
        }
    }
    None
}
