//! Expression, call, HOF callback, and capability `await` taint rules (`contract.md` §10.2).

use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    ArrayExpressionElement, BindingPattern, ChainElement, Expression, ObjectPropertyKind,
    PropertyKey,
};
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};

use super::bundle::line_col;
use super::meta::{CrossingEffect, HandleReturnSite, SanitizerCallSite, TaintVal};
use super::meta_taint::{TaintAnalyzer, ValSummary};

fn arr_taint(direct: BTreeSet<String>, elem: TaintVal) -> TaintVal {
    TaintVal {
        direct,
        elem: Some(Box::new(elem)),
        ..Default::default()
    }
}

fn merge_obj_spread(dst: &mut TaintVal, src: TaintVal) {
    dst.direct.extend(src.direct);
    for (fk, fv) in src.fields {
        dst.fields.entry(fk).or_default().join(&fv);
    }
    if let Some(el) = src.elem {
        dst.direct.extend(el.all_labels());
    }
}

fn entry_list_taint(src: &TaintVal) -> TaintVal {
    let key_tv = TaintVal::from_labels(src.direct.clone());
    let val_tv = src.get_elem();
    let mut pair_tv = TaintVal {
        elem: Some(Box::new(key_tv.clone().joined(&val_tv))),
        ..Default::default()
    };
    pair_tv.fields.insert("0".to_string(), key_tv);
    pair_tv.fields.insert("1".to_string(), val_tv);
    arr_taint(BTreeSet::new(), pair_tv)
}

fn args_labels(args: &[ValSummary]) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    for a in args {
        all.extend(a.taint.all_labels());
    }
    all
}

impl<'a> TaintAnalyzer<'a, '_> {
    fn eval_static_member(
        &mut self,
        mod_idx: usize,
        mem: &oxc_ast::ast::StaticMemberExpression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> ValSummary {
        let prop = mem.property.name.as_str();
        let base = self.eval_expr(mod_idx, &mem.object, env, call_stack);
        if matches!(prop, "length" | "size") {
            ValSummary::default()
        } else {
            ValSummary::from_taint(base.taint.get_field(prop))
        }
    }

    fn eval_computed_member(
        &mut self,
        mod_idx: usize,
        comp: &oxc_ast::ast::ComputedMemberExpression<'a>,
        env: &mut HashMap<String, ValSummary>,
        call_stack: &mut HashSet<usize>,
    ) -> ValSummary {
        let _ = self.eval_expr(mod_idx, &comp.expression, env, call_stack);
        let base = self.eval_expr(mod_idx, &comp.object, env, call_stack);
        ValSummary::from_taint(base.taint.get_elem())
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
                self.eval_static_member(mod_idx, mem, env, call_stack)
            }
            ChainElement::ComputedMemberExpression(comp) => {
                self.eval_computed_member(mod_idx, comp, env, call_stack)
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
                        raw.taint
                            .join(&TaintVal::from_labels(args_labels(&arg_svs)));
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
                    return ValSummary::from_taint(TaintVal::from_labels(args_labels(&arg_svs)));
                }
                ValSummary::default()
            }
            Expression::StaticMemberExpression(mem) => {
                let method = mem.property.name.as_str();
                if let Expression::Identifier(ns_id) = &mem.object
                    && !env.contains_key(ns_id.name.as_str())
                    && !self.local_fns[mod_idx].contains_key(ns_id.name.as_str())
                {
                    let a0 = arg_svs.first().map(|a| &a.taint);
                    match ns_id.name.as_str() {
                        "Number" => return ValSummary::default(),
                        "Array" if method == "isArray" => return ValSummary::default(),
                        "String" if matches!(method, "fromCharCode" | "fromCodePoint") => {
                            return ValSummary::from_taint(TaintVal::from_labels(args_labels(
                                &arg_svs,
                            )));
                        }
                        "Math" | "JSON" => {
                            return ValSummary::from_taint(TaintVal::from_labels(args_labels(
                                &arg_svs,
                            )));
                        }
                        "Object" if matches!(method, "hasOwn" | "is") => {
                            return ValSummary::default();
                        }
                        "Object" if method == "keys" => {
                            let d = a0.map_or_else(BTreeSet::new, |t| t.direct.clone());
                            return ValSummary::from_taint(arr_taint(
                                BTreeSet::new(),
                                TaintVal::from_labels(d),
                            ));
                        }
                        "Object" if method == "values" => {
                            let el = a0.map_or_else(TaintVal::default, TaintVal::get_elem);
                            return ValSummary::from_taint(arr_taint(BTreeSet::new(), el));
                        }
                        "Object" if method == "entries" => {
                            let default_tv = TaintVal::default();
                            return ValSummary::from_taint(entry_list_taint(
                                a0.unwrap_or(&default_tv),
                            ));
                        }
                        "Object" if method == "fromEntries" => {
                            let entries_tv = a0.cloned().unwrap_or_default();
                            return ValSummary::from_taint(arr_taint(
                                entries_tv.all_labels(),
                                entries_tv.get_elem().get_field("1"),
                            ));
                        }
                        "Object" if method == "assign" => {
                            let mut dst = a0.cloned().unwrap_or_default();
                            if let Some(src) = arg_svs.get(1) {
                                merge_obj_spread(&mut dst, src.taint.clone());
                            }
                            if let Some(Expression::Identifier(tid)) =
                                call.arguments.first().and_then(|a| a.as_expression())
                            {
                                env.entry(tid.name.to_string())
                                    .or_default()
                                    .taint
                                    .join(&dst);
                            }
                            return ValSummary::from_taint(dst);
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
                let orig_recv_tv = recv_tv.clone();
                if let Expression::Identifier(obj_id) = &mem.object {
                    if matches!(method, "push" | "set" | "add") {
                        let val_tv = arg_svs
                            .get(usize::from(method == "set"))
                            .map(|s| s.taint.clone())
                            .unwrap_or_default();
                        let entry = env.entry(obj_id.name.to_string()).or_default();
                        if method == "set"
                            && let Some(k_sv) = arg_svs.first()
                        {
                            entry.taint.direct.extend(k_sv.taint.all_labels());
                        } else if method == "add" {
                            entry.taint.direct.extend(val_tv.all_labels());
                        }
                        match &mut entry.taint.elem {
                            Some(el) => el.join(&val_tv),
                            None => entry.taint.elem = Some(Box::new(val_tv.clone())),
                        }
                        recv_tv.join(&entry.taint);
                    } else if method == "clear" {
                        let entry = env.entry(obj_id.name.to_string()).or_default();
                        entry.taint.direct.clear();
                        entry.taint.fields.clear();
                        entry.taint.elem = None;
                    } else if matches!(
                        method,
                        "reverse" | "sort" | "shift" | "unshift" | "fill" | "splice"
                    ) {
                        let entry = env.entry(obj_id.name.to_string()).or_default();
                        let mut elem = entry.taint.get_elem();
                        if matches!(method, "unshift" | "fill")
                            && let Some(a0) = arg_svs.first()
                        {
                            elem.join(&a0.taint);
                        } else if method == "splice"
                            && let Some(ins) = arg_svs.get(2)
                        {
                            elem.join(&ins.taint);
                        }
                        entry.taint.fields.clear();
                        entry.taint.elem = Some(Box::new(elem));
                        recv_tv.join(&entry.taint);
                    }
                }
                let out_tv = match method {
                    "has" | "delete" | "clear" | "startsWith" | "endsWith" | "indexOf"
                    | "lastIndexOf" | "includes" | "unshift" | "isWellFormed" => {
                        TaintVal::default()
                    }
                    "add" => {
                        let mut out = recv_tv;
                        if let Some(v_sv) = arg_svs.first() {
                            out.direct.extend(v_sv.taint.all_labels());
                            match &mut out.elem {
                                Some(el) => el.join(&v_sv.taint),
                                None => out.elem = Some(Box::new(v_sv.taint.clone())),
                            }
                        }
                        out
                    }
                    "pop" | "shift" | "get" | "at" => recv_tv.get_elem(),
                    "slice" => recv_tv,
                    "splice" => arr_taint(orig_recv_tv.direct.clone(), orig_recv_tv.get_elem()),
                    "toSpliced" => {
                        let mut elem = recv_tv.get_elem();
                        if let Some(ins) = arg_svs.get(2) {
                            elem.join(&ins.taint);
                        }
                        arr_taint(recv_tv.direct, elem)
                    }
                    "with" | "fill" => {
                        let mut elem = recv_tv.get_elem();
                        let v_idx = usize::from(method == "with");
                        if let Some(v_sv) = arg_svs.get(v_idx) {
                            elem.join(&v_sv.taint);
                        }
                        arr_taint(recv_tv.direct, elem)
                    }
                    "keys" => arr_taint(BTreeSet::new(), TaintVal::from_labels(recv_tv.direct)),
                    "values" => arr_taint(BTreeSet::new(), recv_tv.get_elem()),
                    "entries" => entry_list_taint(&recv_tv),
                    "toReversed" | "reverse" | "toSorted" | "sort" => {
                        let el = recv_tv.get_elem();
                        arr_taint(recv_tv.direct, el)
                    }
                    "flat" => {
                        let mut elem = recv_tv.get_elem();
                        for _ in 0..4 {
                            let inner = elem.get_elem();
                            elem.join(&inner);
                        }
                        arr_taint(recv_tv.direct, elem)
                    }
                    "concat" => {
                        let mut elem = recv_tv.get_elem();
                        if let Some(a0) = arg_svs.first() {
                            elem.join(&a0.taint.get_elem());
                        }
                        arr_taint(recv_tv.direct, elem)
                    }
                    "split" => {
                        arr_taint(BTreeSet::new(), TaintVal::from_labels(recv_tv.all_labels()))
                    }
                    "charAt" | "charCodeAt" | "codePointAt" | "substring" | "toWellFormed"
                    | "trim" | "trimStart" | "trimEnd" | "toLowerCase" | "toUpperCase"
                    | "repeat" | "replace" | "replaceAll" | "padStart" | "padEnd" | "join" => {
                        let mut all = recv_tv.all_labels();
                        all.extend(args_labels(&arg_svs));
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
        if matches!(method, "reduce" | "reduceRight") {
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
            return acc_sv.taint;
        }
        let cb_out = self.eval_arrow(
            mod_idx,
            arrow,
            &[elem_sv.clone(), ValSummary::default()],
            env,
            call_stack,
        );
        match method {
            "map" => arr_taint(recv_tv.direct, cb_out.taint),
            "flatMap" => {
                let mut flat_elem = cb_out.taint.clone();
                flat_elem.join(&cb_out.taint.get_elem());
                arr_taint(recv_tv.direct, flat_elem)
            }
            "filter" => recv_tv,
            "find" | "findLast" => elem_sv.taint,
            "forEach" | "findIndex" | "findLastIndex" | "some" | "every" => TaintVal::default(),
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
                            merge_obj_spread(&mut tv, sp_tv);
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
                let turn_sites = if !saw_spread && arr.elements.len() == 2 {
                    self.collect_tuple_turn_sites(
                        mod_idx,
                        arr.span.start,
                        arr,
                        false,
                        env,
                        call_stack,
                    )
                } else {
                    Vec::new()
                };
                ValSummary {
                    taint: tv,
                    effects: Vec::new(),
                    turn_sites,
                }
            }
            Expression::NewExpression(ne) => {
                let is_set = matches!(&ne.callee, Expression::Identifier(id) if id.name == "Set");
                let mut tv = TaintVal::default();
                for arg in &ne.arguments {
                    if let Some(e) = arg.as_expression() {
                        let sub = self.eval_expr(mod_idx, e, env, call_stack).taint;
                        let el = sub.get_elem();
                        if is_set {
                            tv.direct.extend(el.all_labels());
                        }
                        tv.elem = Some(Box::new(el));
                    }
                }
                ValSummary::from_taint(tv)
            }
            Expression::ChainExpression(chain) => {
                self.eval_chain_element(mod_idx, &chain.expression, env, call_stack)
            }
            Expression::StaticMemberExpression(mem) => {
                self.eval_static_member(mod_idx, mem, env, call_stack)
            }
            Expression::ComputedMemberExpression(comp) => {
                self.eval_computed_member(mod_idx, comp, env, call_stack)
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
    let prefix = match expr {
        Expression::StringLiteral(s) => return s.value.as_str().map(str::to_string),
        Expression::TemplateLiteral(tpl) => tpl
            .quasis
            .first()
            .and_then(|q| q.value.cooked.as_ref()?.as_str()),
        Expression::BinaryExpression(bin) if bin.operator == BinaryOperator::Addition => {
            match &bin.left {
                Expression::StringLiteral(s) => s.value.as_str(),
                _ => None,
            }
        }
        _ => None,
    }?;
    let (pool, _) = prefix.split_once(':')?;
    (!pool.is_empty()).then(|| format!("{pool}:*"))
}

fn find_obj_prop<'a>(expr: &'a Expression<'a>, key_name: &str) -> Option<&'a Expression<'a>> {
    let Expression::ObjectExpression(obj) = expr else {
        return None;
    };
    obj.properties.iter().find_map(|prop| {
        if let ObjectPropertyKind::ObjectProperty(p) = prop
            && let PropertyKey::StaticIdentifier(k) = &p.key
            && k.name == key_name
        {
            Some(&p.value)
        } else {
            None
        }
    })
}

pub(super) fn extract_string_prop<'a>(expr: &'a Expression<'a>, key_name: &str) -> Option<String> {
    match find_obj_prop(expr, key_name)? {
        Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
        _ => None,
    }
}

pub(super) fn extract_peer_target_prop<'a>(
    expr: &'a Expression<'a>,
    key_name: &str,
) -> Option<String> {
    extract_direct_peer_target(find_obj_prop(expr, key_name)?)
}
