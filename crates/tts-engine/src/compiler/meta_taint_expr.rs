//! Expression, call, HOF callback, and capability `await` taint rules (`contract.md` §10.2).

use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    ArrayExpressionElement, BindingPattern, ChainElement, Expression, ObjectPropertyKind,
    PropertyKey,
};
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};

use super::bundle::line_col;
use super::meta::{CrossingEffect, HandleReturnSite, SanitizerCallSite, TaintVal};
use super::meta_taint::{TaintAnalyzer, TurnReturnItem, ValSummary};

impl<'a> TaintAnalyzer<'a, '_> {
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
                if !env.contains_key(id.name.as_str())
                    && matches!(id.name.as_str(), "parseInt" | "parseFloat")
                {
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
                        "Array" if method == "isArray" => return ValSummary::default(),
                        "String" if method == "fromCharCode" => {
                            let mut all = BTreeSet::new();
                            for a in &arg_svs {
                                all.extend(a.taint.all_labels());
                            }
                            return ValSummary::from_taint(TaintVal::from_labels(all));
                        }
                        "Math" | "JSON" => {
                            let mut all = BTreeSet::new();
                            for a in &arg_svs {
                                all.extend(a.taint.all_labels());
                            }
                            return ValSummary::from_taint(TaintVal::from_labels(all));
                        }
                        "Object" if method == "hasOwn" => return ValSummary::default(),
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
                    "map"
                        | "filter"
                        | "forEach"
                        | "flatMap"
                        | "reduce"
                        | "reduceRight"
                        | "find"
                        | "findIndex"
                        | "findLast"
                        | "findLastIndex"
                        | "some"
                        | "every"
                ) {
                    let hof_tv = self
                        .eval_hof_call(mod_idx, method, recv_tv, call, &arg_svs, env, call_stack);
                    return ValSummary::from_taint(hof_tv);
                }
                if matches!(method, "toSorted" | "sort")
                    && let Some(Expression::ArrowFunctionExpression(arrow)) =
                        call.arguments.first().and_then(|a| a.as_expression())
                {
                    let elem_sv = ValSummary::from_taint(recv_tv.get_elem());
                    let _ = self.eval_arrow(
                        mod_idx,
                        arrow,
                        &[elem_sv.clone(), elem_sv],
                        env,
                        call_stack,
                    );
                }
                if let Expression::Identifier(obj_id) = &mem.object {
                    if matches!(method, "push" | "set") {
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
                    } else if matches!(method, "reverse" | "sort" | "shift" | "unshift") {
                        let entry = env.entry(obj_id.name.to_string()).or_default();
                        let mut elem = entry.taint.get_elem();
                        if method == "unshift"
                            && let Some(a0) = arg_svs.first()
                        {
                            elem.join(&a0.taint);
                        }
                        entry.taint.fields.clear();
                        entry.taint.elem = Some(Box::new(elem));
                        recv_tv.join(&entry.taint);
                    }
                }
                let out_tv = match method {
                    "has" | "delete" | "startsWith" | "endsWith" | "indexOf" | "lastIndexOf"
                    | "includes" | "unshift" => TaintVal::default(),
                    "pop" | "shift" | "get" | "at" => recv_tv.get_elem(),
                    "slice" => recv_tv,
                    "toReversed" | "reverse" | "toSorted" | "sort" => {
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
            "flatMap" => {
                let cb_out = self.eval_arrow(
                    mod_idx,
                    arrow,
                    &[elem_sv, ValSummary::default()],
                    env,
                    call_stack,
                );
                let mut flat_elem = cb_out.taint.clone();
                flat_elem.join(&cb_out.taint.get_elem());
                let mut tv = TaintVal::from_labels(recv_tv.direct);
                tv.elem = Some(Box::new(flat_elem));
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
            "find" | "findLast" => {
                let _ = self.eval_arrow(
                    mod_idx,
                    arrow,
                    &[elem_sv.clone(), ValSummary::default()],
                    env,
                    call_stack,
                );
                elem_sv.taint
            }
            "forEach" | "findIndex" | "findLastIndex" | "some" | "every" => {
                let _ = self.eval_arrow(
                    mod_idx,
                    arrow,
                    &[elem_sv, ValSummary::default()],
                    env,
                    call_stack,
                );
                TaintVal::default()
            }
            "reduce" | "reduceRight" => {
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
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> ValSummary {
        let mut cb_env = env.clone();
        let mut shadowed = HashSet::new();
        for (idx, p) in arrow.params.items.iter().enumerate() {
            if let BindingPattern::BindingIdentifier(id) = &p.pattern {
                shadowed.insert(id.name.as_str());
                cb_env.insert(
                    id.name.to_string(),
                    params.get(idx).cloned().unwrap_or_default(),
                );
            }
        }
        let cb_ret = if let Some(expr) = arrow.body.as_expression() {
            self.eval_expr(mod_idx, expr, &mut cb_env, call_stack)
        } else {
            let mut acc = ValSummary::default();
            if let Some(fb) = arrow.body.as_function_body() {
                for s in &fb.statements {
                    self.eval_stmt(mod_idx, s, &mut cb_env, &mut acc, false, call_stack);
                }
            }
            acc
        };
        for (k, v) in env.iter_mut() {
            if !shadowed.contains(k.as_str())
                && let Some(cv) = cb_env.get(k)
            {
                v.join(cv);
            }
        }
        cb_ret
    }

    pub(super) fn eval_expr(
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

pub(super) fn extract_string_prop<'a>(expr: &'a Expression<'a>, key_name: &str) -> Option<String> {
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

pub(super) fn extract_peer_target_prop<'a>(
    expr: &'a Expression<'a>,
    key_name: &str,
) -> Option<String> {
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
