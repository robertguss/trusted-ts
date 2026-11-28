//! Interprocedural taint & crossing-effect analyzer for `tts prove` (`contract.md` §10.2).

use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    ArrayExpressionElement, AssignmentExpression, AssignmentTarget, BindingPattern, ChainElement,
    Expression, ForStatementInit, ForStatementLeft, ObjectPropertyKind, PropertyKey, Statement,
};
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};

use super::super::bundle::Module;
use super::super::diag::line_col;
use super::allow;
use super::taint_types::{CrossingEffect, FnAst, HandleReturnSite, SanitizerCallSite, TaintVal};

type Env = HashMap<String, ValSummary>;

#[derive(Clone, Debug, Default)]
struct ValSummary {
    taint: TaintVal,
    effects: Vec<CrossingEffect>,
    turn_sites: Vec<HandleReturnSite>,
}

impl ValSummary {
    fn from_taint(taint: TaintVal) -> Self {
        Self {
            taint,
            ..Self::default()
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
                .map(|i| i.strip_labels(stripped))
                .collect(),
        }
    }
}

fn join_env(dst: &mut Env, src: &Env) {
    for (k, v) in dst.iter_mut() {
        if let Some(sv) = src.get(k) {
            v.join(sv);
        }
    }
}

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

fn join_elem(target: &mut Option<Box<TaintVal>>, extra: &TaintVal) {
    match target {
        Some(el) => el.join(extra),
        None => *target = Some(Box::new(extra.clone())),
    }
}

fn entry_list_taint(src: &TaintVal) -> TaintVal {
    let (key_tv, val_tv) = (TaintVal::from_labels(src.direct.clone()), src.get_elem());
    let mut pair_tv = arr_taint(BTreeSet::new(), key_tv.clone().joined(&val_tv));
    pair_tv.fields.insert("0".to_string(), key_tv);
    pair_tv.fields.insert("1".to_string(), val_tv);
    arr_taint(BTreeSet::new(), pair_tv)
}

fn args_labels(args: &[ValSummary]) -> BTreeSet<String> {
    args.iter().flat_map(|a| a.taint.all_labels()).collect()
}

fn str_lit(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
        _ => None,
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
    obj.properties.iter().find_map(|prop| match prop {
        ObjectPropertyKind::ObjectProperty(p)
            if matches!(&p.key, PropertyKey::StaticIdentifier(k) if k.name == key_name) =>
        {
            Some(&p.value)
        }
        _ => None,
    })
}

pub(crate) struct TaintAnalyzer<'a, 'm> {
    modules: &'m [Module<'a>],
    fn_asts: &'m [FnAst<'a>],
    local_fns: &'m [HashMap<&'a str, (u32, u32)>],
    module_consts: &'m [HashMap<String, TaintVal>],
    caps_name: Option<String>,
    caps_ans_taint: HashMap<String, TaintVal>,
    state_param_name: Option<String>,
    mod_idx: usize,
    call_stack: HashSet<usize>,
    seen_call_sites: HashSet<(usize, u32)>,
    cur_thrown: TaintVal,
    pub sanitizer_calls: Vec<SanitizerCallSite>,
    pub handle_returns: Vec<HandleReturnSite>,
}

impl<'a, 'm> TaintAnalyzer<'a, 'm> {
    pub(crate) fn new(
        modules: &'m [Module<'a>],
        fn_asts: &'m [FnAst<'a>],
        local_fns: &'m [HashMap<&'a str, (u32, u32)>],
        module_consts: &'m [HashMap<String, TaintVal>],
        caps_name: Option<String>,
        caps_ans_taint: HashMap<String, TaintVal>,
    ) -> Self {
        Self {
            modules,
            fn_asts,
            local_fns,
            module_consts,
            caps_name,
            caps_ans_taint,
            state_param_name: None,
            mod_idx: 0,
            call_stack: HashSet::new(),
            seen_call_sites: HashSet::new(),
            cur_thrown: TaintVal::default(),
            sanitizer_calls: Vec::new(),
            handle_returns: Vec::new(),
        }
    }

    fn make_return_site(
        &self,
        span_start: u32,
        next_state_taint: TaintVal,
        effect: CrossingEffect,
    ) -> HandleReturnSite {
        let (line, col) = line_col(self.modules[self.mod_idx].source, span_start);
        HandleReturnSite {
            file: self.modules[self.mod_idx].shown.clone(),
            line,
            col,
            next_state_taint,
            effect,
        }
    }

    pub(crate) fn run_handle(
        &mut self,
        handle_fn_id: usize,
        state_seed: TaintVal,
        msg_seed: TaintVal,
    ) {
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
        let _ = self.eval_function(handle_fn_id, &args, true);
    }

    fn eval_function(&mut self, fn_id: usize, args: &[ValSummary], is_handle: bool) -> ValSummary {
        let Some(entry) = self.fn_asts.get(fn_id) else {
            return ValSummary::default();
        };
        if !self.call_stack.insert(fn_id) {
            let mut fallback = TaintVal::default();
            for a in args {
                fallback.join(&a.taint);
            }
            self.cur_thrown.join(&fallback);
            return ValSummary::from_taint(fallback);
        }
        let saved_mod = std::mem::replace(&mut self.mod_idx, entry.mod_idx);
        let saved_thrown = std::mem::take(&mut self.cur_thrown);
        let mut env: Env = self.module_consts[entry.mod_idx]
            .iter()
            .map(|(k, tv)| (k.clone(), ValSummary::from_taint(tv.clone())))
            .collect();
        for (idx, param) in entry.func.params.items.iter().enumerate() {
            if let Some((pname, _, def_expr)) = allow::param_binding_and_init(param) {
                let mut p_sv = args.get(idx).cloned().unwrap_or_default();
                if let Some(init) = def_expr {
                    let def_sv = self.eval_expr(init, &mut env);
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
            self.eval_stmts(&body.statements, &mut env, &mut ret_acc, is_handle);
        }
        self.call_stack.remove(&fn_id);
        self.mod_idx = saved_mod;
        let callee_thrown = std::mem::replace(&mut self.cur_thrown, saved_thrown);
        self.cur_thrown.join(&callee_thrown);
        ret_acc
    }

    fn bind_pattern(&mut self, pat: &BindingPattern<'a>, val: &ValSummary, env: &mut Env) {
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
                        self.bind_pattern(
                            &prop.value,
                            &ValSummary::from_taint(val.taint.get_field(kname)),
                            env,
                        );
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
                    self.bind_pattern(&rest.argument, &ValSummary::from_taint(rest_tv), env);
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
                if let Some(rest) = &arr.rest {
                    let k = arr.elements.len();
                    let mut tail_tv = TaintVal::from_labels(val.taint.direct.clone());
                    let mut elem_join = val.taint.elem.as_deref().cloned().unwrap_or_default();
                    for (fk, fv) in &val.taint.fields {
                        match fk.parse::<usize>() {
                            Ok(idx) if idx >= k => {
                                elem_join.join(fv);
                                tail_tv.fields.insert((idx - k).to_string(), fv.clone());
                            }
                            Ok(_) => {}
                            Err(_) => elem_join.join(fv),
                        }
                    }
                    tail_tv.elem = Some(Box::new(elem_join));
                    self.bind_pattern(&rest.argument, &ValSummary::from_taint(tail_tv), env);
                }
            }
            BindingPattern::AssignmentPattern(a) => {
                let def_sv = self.eval_expr(&a.right, env);
                self.bind_pattern(&a.left, &val.clone().joined(&def_sv), env);
            }
        }
    }

    fn eval_assignment(&mut self, assign: &AssignmentExpression<'a>, env: &mut Env) {
        match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let rhs = self.eval_expr(&assign.right, env);
                let entry = env.entry(id.name.to_string()).or_default();
                if assign.operator.is_assign() {
                    *entry = rhs;
                } else {
                    entry.join(&rhs);
                }
            }
            AssignmentTarget::StaticMemberExpression(mem) => {
                if !matches!(&mem.object, Expression::Identifier(_)) {
                    let _ = self.eval_expr(&mem.object, env);
                }
                let rhs = self.eval_expr(&assign.right, env);
                if let Expression::Identifier(obj_id) = &mem.object {
                    let fields = &mut env.entry(obj_id.name.to_string()).or_default().taint.fields;
                    let prop = mem.property.name.to_string();
                    if assign.operator.is_assign() {
                        fields.insert(prop, rhs.taint);
                    } else {
                        fields.entry(prop).or_default().join(&rhs.taint);
                    }
                }
            }
            AssignmentTarget::ComputedMemberExpression(comp) => {
                if !matches!(&comp.object, Expression::Identifier(_)) {
                    let _ = self.eval_expr(&comp.object, env);
                }
                let _ = self.eval_expr(&comp.expression, env);
                let rhs = self.eval_expr(&assign.right, env);
                if let Expression::Identifier(arr_id) = &comp.object {
                    let entry = env.entry(arr_id.name.to_string()).or_default();
                    join_elem(&mut entry.taint.elem, &rhs.taint);
                }
            }
            _ => {
                let _ = self.eval_expr(&assign.right, env);
            }
        }
    }

    fn eval_expr_or_assign(&mut self, expr: &Expression<'a>, env: &mut Env) {
        if let Expression::AssignmentExpression(assign) = expr {
            self.eval_assignment(assign, env);
        } else {
            let _ = self.eval_expr(expr, env);
        }
    }

    fn eval_decls(&mut self, decls: &[oxc_ast::ast::VariableDeclarator<'a>], env: &mut Env) {
        for d in decls {
            let sv = d
                .init
                .as_ref()
                .map_or_else(ValSummary::default, |e| self.eval_expr(e, env));
            self.bind_pattern(&d.id, &sv, env);
        }
    }

    fn collect_tuple_turn_sites(
        &mut self,
        span_start: u32,
        arr: &oxc_ast::ast::ArrayExpression<'a>,
        default_empty_reply: bool,
        env: &mut Env,
    ) -> Vec<HandleReturnSite> {
        let s_tv = arr
            .elements
            .first()
            .and_then(|e| e.as_expression())
            .map_or_else(TaintVal::default, |e| self.eval_expr(e, env).taint);
        let eff_list = match arr.elements.get(1).and_then(|e| e.as_expression()) {
            Some(e) => {
                let sv = self.eval_expr(e, env);
                if sv.effects.is_empty() {
                    vec![CrossingEffect::StandaloneReply(sv.taint)]
                } else {
                    sv.effects
                }
            }
            None if default_empty_reply => {
                vec![CrossingEffect::StandaloneReply(TaintVal::default())]
            }
            None => return Vec::new(),
        };
        eff_list
            .into_iter()
            .map(|effect| self.make_return_site(span_start, s_tv.clone(), effect))
            .collect()
    }

    fn eval_scoped(&mut self, env: &mut Env, f: impl FnOnce(&mut Self, &mut Env)) {
        let mut inner = env.clone();
        f(self, &mut inner);
        join_env(env, &inner);
    }

    fn eval_stmts(
        &mut self,
        stmts: &[Statement<'a>],
        env: &mut Env,
        ret_acc: &mut ValSummary,
        is_handle: bool,
    ) {
        for s in stmts {
            self.eval_stmt(s, env, ret_acc, is_handle);
        }
    }

    fn eval_stmt(
        &mut self,
        stmt: &Statement<'a>,
        env: &mut Env,
        ret_acc: &mut ValSummary,
        is_handle: bool,
    ) {
        match stmt {
            Statement::BlockStatement(block) => {
                self.eval_scoped(env, |s, inner| {
                    s.eval_stmts(&block.body, inner, ret_acc, is_handle)
                });
            }
            Statement::VariableDeclaration(decl) => self.eval_decls(&decl.declarations, env),
            Statement::ExpressionStatement(es) => self.eval_expr_or_assign(&es.expression, env),
            Statement::IfStatement(ifs) => {
                let _ = self.eval_expr(&ifs.test, env);
                let (mut then_env, mut else_env) = (env.clone(), env.clone());
                self.eval_stmt(&ifs.consequent, &mut then_env, ret_acc, is_handle);
                if let Some(alt) = &ifs.alternate {
                    self.eval_stmt(alt, &mut else_env, ret_acc, is_handle);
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
                    let _ = self.eval_expr(&ws.test, env);
                    self.eval_scoped(env, |s, inner| {
                        s.eval_stmt(&ws.body, inner, ret_acc, is_handle)
                    });
                }
            }
            Statement::DoWhileStatement(dws) => {
                for _ in 0..2 {
                    self.eval_scoped(env, |s, inner| {
                        s.eval_stmt(&dws.body, inner, ret_acc, is_handle)
                    });
                    let _ = self.eval_expr(&dws.test, env);
                }
            }
            Statement::ForStatement(fs) => {
                self.eval_scoped(env, |s, loop_env| {
                    match &fs.init {
                        Some(ForStatementInit::VariableDeclaration(vd)) => {
                            s.eval_decls(&vd.declarations, loop_env);
                        }
                        Some(other) if other.as_expression().is_some() => {
                            s.eval_expr_or_assign(other.as_expression().unwrap(), loop_env);
                        }
                        _ => {}
                    }
                    for _ in 0..2 {
                        if let Some(test) = &fs.test {
                            let _ = s.eval_expr(test, loop_env);
                        }
                        s.eval_scoped(loop_env, |s, body_env| {
                            s.eval_stmt(&fs.body, body_env, ret_acc, is_handle);
                            if let Some(upd) = &fs.update {
                                s.eval_expr_or_assign(upd, body_env);
                            }
                        });
                    }
                });
            }
            Statement::ForOfStatement(fos) => {
                let elem_sv =
                    ValSummary::from_taint(self.eval_expr(&fos.right, env).taint.get_elem());
                for _ in 0..2 {
                    self.eval_scoped(env, |s, body_env| {
                        if let ForStatementLeft::VariableDeclaration(vd) = &fos.left {
                            for d in &vd.declarations {
                                s.bind_pattern(&d.id, &elem_sv, body_env);
                            }
                        }
                        s.eval_stmt(&fos.body, body_env, ret_acc, is_handle);
                    });
                }
            }
            Statement::LabeledStatement(ls) => self.eval_stmt(&ls.body, env, ret_acc, is_handle),
            Statement::SwitchStatement(sw) => {
                let _ = self.eval_expr(&sw.discriminant, env);
                let orig = env.clone();
                for case in &sw.cases {
                    let mut c_env = orig.clone();
                    self.eval_stmts(&case.consequent, &mut c_env, ret_acc, is_handle);
                    join_env(env, &c_env);
                }
            }
            Statement::ThrowStatement(thr) => {
                let sv = self.eval_expr(&thr.argument, env);
                self.cur_thrown.join(&sv.taint);
            }
            Statement::TryStatement(ts) => {
                let ret_start = self.handle_returns.len();
                let outer_thrown = std::mem::take(&mut self.cur_thrown);
                self.eval_scoped(env, |s, inner| {
                    s.eval_stmts(&ts.block.body, inner, ret_acc, is_handle)
                });
                let try_thrown = std::mem::take(&mut self.cur_thrown);
                let mut escaping = if let Some(catch_clause) = &ts.handler {
                    self.eval_scoped(env, |s, catch_env| {
                        if let Some(param) = &catch_clause.param {
                            s.bind_pattern(
                                &param.pattern,
                                &ValSummary::from_taint(try_thrown),
                                catch_env,
                            );
                        }
                        s.eval_stmts(&catch_clause.body.body, catch_env, ret_acc, is_handle);
                    });
                    std::mem::take(&mut self.cur_thrown)
                } else {
                    try_thrown
                };
                if let Some(fin_block) = &ts.finalizer {
                    self.eval_scoped(env, |s, inner| {
                        s.eval_stmts(&fin_block.body, inner, ret_acc, is_handle);
                    });
                    escaping.join(&std::mem::take(&mut self.cur_thrown));
                    if is_handle
                        && let Some(st_name) = &self.state_param_name
                        && let Some(fin_st) = env.get(st_name)
                    {
                        for site in &mut self.handle_returns[ret_start..] {
                            site.next_state_taint.join(&fin_st.taint);
                        }
                    }
                }
                self.cur_thrown = outer_thrown.joined(&escaping);
            }
            Statement::ReturnStatement(ret) => {
                let mut sv = ret
                    .argument
                    .as_ref()
                    .map_or_else(ValSummary::default, |e| self.eval_expr(e, env));
                if sv.turn_sites.is_empty()
                    && let Some(Expression::ArrayExpression(arr)) = &ret.argument
                    && !arr
                        .elements
                        .iter()
                        .any(|el| matches!(el, ArrayExpressionElement::SpreadElement(_)))
                {
                    sv.turn_sites = self.collect_tuple_turn_sites(ret.span.start, arr, true, env);
                }
                if is_handle && ret.argument.is_some() {
                    if !sv.turn_sites.is_empty() {
                        self.handle_returns.extend(sv.turn_sites.iter().cloned());
                    } else {
                        let site = self.make_return_site(
                            ret.span.start,
                            sv.taint.get_field("0"),
                            CrossingEffect::StandaloneReply(sv.taint.get_field("1")),
                        );
                        self.handle_returns.push(site);
                    }
                }
                ret_acc.join(&sv);
            }
            _ => {}
        }
    }

    fn eval_object_effect(
        &mut self,
        obj: &oxc_ast::ast::ObjectExpression<'a>,
        env: &mut Env,
    ) -> Option<CrossingEffect> {
        let [ObjectPropertyKind::ObjectProperty(prop)] = obj.properties.as_slice() else {
            return None;
        };
        let PropertyKey::StaticIdentifier(key_id) = &prop.key else {
            return None;
        };
        let key = key_id.name.as_str();
        if key == "timer" {
            return Some(CrossingEffect::HostTimer);
        }
        let inner = self.eval_expr(&prop.value, env).taint;
        match key {
            "reply" | "stop" => Some(CrossingEffect::HostReply {
                is_stop: key == "stop",
                taint: inner,
            }),
            "ask" => Some(CrossingEffect::HostAsk {
                box_name: find_obj_prop(&prop.value, "box").and_then(str_lit),
                taint: inner,
            }),
            "http" => Some(CrossingEffect::HostHttp {
                origin_name: find_obj_prop(&prop.value, "origin").and_then(str_lit),
                taint: inner,
            }),
            "peer" => Some(CrossingEffect::HostPeer {
                to_name: find_obj_prop(&prop.value, "to").and_then(extract_direct_peer_target),
                taint: inner.get_field("msg"),
            }),
            _ => None,
        }
    }

    fn eval_ns_call(
        ns: &str,
        method: &str,
        call: &oxc_ast::ast::CallExpression<'a>,
        arg_svs: &[ValSummary],
        env: &mut Env,
    ) -> Option<TaintVal> {
        let a0 = arg_svs.first().map(|a| &a.taint);
        Some(match (ns, method) {
            ("Number", _) | ("Array", "isArray") | ("Object", "hasOwn" | "is") => {
                TaintVal::default()
            }
            ("Math" | "JSON", _) | ("String", "fromCharCode" | "fromCodePoint") => {
                TaintVal::from_labels(args_labels(arg_svs))
            }
            ("Object", "keys") => arr_taint(
                BTreeSet::new(),
                TaintVal::from_labels(a0.map_or_else(BTreeSet::new, |t| t.direct.clone())),
            ),
            ("Object", "values") => arr_taint(
                BTreeSet::new(),
                a0.map_or_else(TaintVal::default, TaintVal::get_elem),
            ),
            ("Object", "entries") => entry_list_taint(a0.unwrap_or(&TaintVal::default())),
            ("Object", "fromEntries") => {
                let entries_tv = a0.cloned().unwrap_or_default();
                arr_taint(
                    entries_tv.all_labels(),
                    entries_tv.get_elem().get_field("1"),
                )
            }
            ("Object", "assign") => {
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
                dst
            }
            _ => return None,
        })
    }

    fn eval_call(&mut self, call: &oxc_ast::ast::CallExpression<'a>, env: &mut Env) -> ValSummary {
        let arg_svs: Vec<ValSummary> = call
            .arguments
            .iter()
            .filter_map(|a| a.as_expression())
            .map(|e| self.eval_expr(e, env))
            .collect();
        match &call.callee {
            Expression::Identifier(id) => {
                if let Some(&(callee_id, _)) = self.local_fns[self.mod_idx].get(id.name.as_str()) {
                    let callee_idx = callee_id as usize;
                    let mut raw = self.eval_function(callee_idx, &arg_svs, false);
                    if let Some(san) = &self.fn_asts[callee_idx].sanitizer {
                        let strip_set: BTreeSet<String> =
                            san.stripped_labels.iter().cloned().collect();
                        raw.taint
                            .join(&TaintVal::from_labels(args_labels(&arg_svs)));
                        raw = raw.strip_labels(&strip_set);
                        if self.seen_call_sites.insert((self.mod_idx, call.span.start)) {
                            let (line, col) =
                                line_col(self.modules[self.mod_idx].source, call.span.start);
                            self.sanitizer_calls.push(SanitizerCallSite {
                                function: san.function.clone(),
                                file: self.modules[self.mod_idx].shown.clone(),
                                line,
                                col,
                                stripped_labels: san.stripped_labels.clone(),
                            });
                        }
                    }
                    return raw;
                }
                if !env.contains_key(id.name.as_str())
                    && matches!(
                        id.name.as_str(),
                        "parseInt"
                            | "parseFloat"
                            | "encodeURIComponent"
                            | "decodeURIComponent"
                            | "btoa"
                            | "atob"
                    )
                {
                    return ValSummary::from_taint(TaintVal::from_labels(args_labels(&arg_svs)));
                }
                ValSummary::default()
            }
            Expression::StaticMemberExpression(mem) => {
                let method = mem.property.name.as_str();
                if let Expression::Identifier(ns_id) = &mem.object
                    && !env.contains_key(ns_id.name.as_str())
                    && !self.local_fns[self.mod_idx].contains_key(ns_id.name.as_str())
                    && let Some(tv) =
                        Self::eval_ns_call(ns_id.name.as_str(), method, call, &arg_svs, env)
                {
                    return ValSummary::from_taint(tv);
                }
                let mut recv_tv = self.eval_expr(&mem.object, env).taint;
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
                    return ValSummary::from_taint(
                        self.eval_hof_call(method, recv_tv, call, &arg_svs, env),
                    );
                }
                if matches!(method, "toSorted" | "sort")
                    && let Some(Expression::ArrowFunctionExpression(arrow)) =
                        call.arguments.first().and_then(|a| a.as_expression())
                {
                    let elem_sv = ValSummary::from_taint(recv_tv.get_elem());
                    let _ = self.eval_arrow(arrow, &[elem_sv.clone(), elem_sv], env);
                }
                let orig_recv_tv = recv_tv.clone();
                if let Expression::Identifier(obj_id) = &mem.object {
                    match method {
                        "push" | "set" | "add" => {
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
                            join_elem(&mut entry.taint.elem, &val_tv);
                            recv_tv.join(&entry.taint);
                        }
                        "clear" => {
                            env.entry(obj_id.name.to_string()).or_default().taint =
                                TaintVal::default()
                        }
                        "reverse" | "sort" | "shift" | "unshift" | "fill" | "splice" => {
                            let entry = env.entry(obj_id.name.to_string()).or_default();
                            let mut elem = entry.taint.get_elem();
                            let ins_idx = match method {
                                "unshift" | "fill" => Some(0),
                                "splice" => Some(2),
                                _ => None,
                            };
                            if let Some(a) = ins_idx.and_then(|i| arg_svs.get(i)) {
                                elem.join(&a.taint);
                            }
                            entry.taint.fields.clear();
                            entry.taint.elem = Some(Box::new(elem));
                            recv_tv.join(&entry.taint);
                        }
                        _ => {}
                    }
                }
                let out_tv = match method {
                    "has" | "delete" | "clear" | "startsWith" | "endsWith" | "indexOf"
                    | "lastIndexOf" | "includes" | "unshift" | "isWellFormed" | "test" => {
                        TaintVal::default()
                    }
                    "add" => {
                        if let Some(v_sv) = arg_svs.first() {
                            recv_tv.direct.extend(v_sv.taint.all_labels());
                            join_elem(&mut recv_tv.elem, &v_sv.taint);
                        }
                        recv_tv
                    }
                    "pop" | "shift" | "get" | "at" => recv_tv.get_elem(),
                    "splice" => arr_taint(orig_recv_tv.direct.clone(), orig_recv_tv.get_elem()),
                    "toSpliced" | "with" | "fill" | "toReversed" | "reverse" | "toSorted"
                    | "sort" | "concat" | "flat" => {
                        let mut elem = recv_tv.get_elem();
                        match method {
                            "toSpliced" | "with" | "fill" => {
                                let idx = if method == "toSpliced" {
                                    2
                                } else {
                                    usize::from(method == "with")
                                };
                                if let Some(v_sv) = arg_svs.get(idx) {
                                    elem.join(&v_sv.taint);
                                }
                            }
                            "concat" => {
                                if let Some(a0) = arg_svs.first() {
                                    elem.join(&a0.taint.get_elem());
                                }
                            }
                            "flat" => {
                                for _ in 0..4 {
                                    let inner = elem.get_elem();
                                    elem.join(&inner);
                                }
                            }
                            _ => {}
                        }
                        arr_taint(recv_tv.direct, elem)
                    }
                    "keys" => arr_taint(BTreeSet::new(), TaintVal::from_labels(recv_tv.direct)),
                    "values" => arr_taint(BTreeSet::new(), recv_tv.get_elem()),
                    "entries" => entry_list_taint(&recv_tv),
                    "split" | "match" => {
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

    fn eval_hof_call(
        &mut self,
        method: &str,
        recv_tv: TaintVal,
        call: &oxc_ast::ast::CallExpression<'a>,
        arg_svs: &[ValSummary],
        env: &mut Env,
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
                    arrow,
                    &[acc_sv.clone(), elem_sv.clone(), ValSummary::default()],
                    env,
                );
                acc_sv.join(&step);
            }
            acc_sv.taint.join(&TaintVal::from_labels(recv_tv.direct));
            return acc_sv.taint;
        }
        let cb_out = self.eval_arrow(arrow, &[elem_sv.clone(), ValSummary::default()], env);
        match method {
            "map" => arr_taint(recv_tv.direct, cb_out.taint),
            "flatMap" => {
                let mut flat_elem = cb_out.taint.clone();
                flat_elem.join(&cb_out.taint.get_elem());
                arr_taint(recv_tv.direct, flat_elem)
            }
            "find" | "findLast" => elem_sv.taint,
            "forEach" | "findIndex" | "findLastIndex" | "some" | "every" => TaintVal::default(),
            _ => recv_tv,
        }
    }

    fn eval_arrow(
        &mut self,
        arrow: &oxc_ast::ast::ArrowFunctionExpression<'a>,
        params: &[ValSummary],
        env: &mut Env,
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
            self.eval_expr(expr, &mut cb_env)
        } else {
            let mut acc = ValSummary::default();
            if let Some(fb) = arrow.body.as_function_body() {
                self.eval_stmts(&fb.statements, &mut cb_env, &mut acc, false);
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

    fn eval_static_member(
        &mut self,
        mem: &oxc_ast::ast::StaticMemberExpression<'a>,
        env: &mut Env,
    ) -> ValSummary {
        let prop = mem.property.name.as_str();
        let base = self.eval_expr(&mem.object, env);
        if matches!(prop, "length" | "size") {
            ValSummary::default()
        } else {
            ValSummary::from_taint(base.taint.get_field(prop))
        }
    }

    fn eval_computed_member(
        &mut self,
        comp: &oxc_ast::ast::ComputedMemberExpression<'a>,
        env: &mut Env,
    ) -> ValSummary {
        let _ = self.eval_expr(&comp.expression, env);
        ValSummary::from_taint(self.eval_expr(&comp.object, env).taint.get_elem())
    }

    fn eval_expr(&mut self, expr: &Expression<'a>, env: &mut Env) -> ValSummary {
        match expr {
            Expression::ParenthesizedExpression(p) => self.eval_expr(&p.expression, env),
            Expression::Identifier(id) => env.get(id.name.as_str()).cloned().unwrap_or_default(),
            Expression::TemplateLiteral(tpl) => {
                let direct = tpl
                    .expressions
                    .iter()
                    .flat_map(|sub| self.eval_expr(sub, env).taint.all_labels())
                    .collect();
                ValSummary::from_taint(TaintVal::from_labels(direct))
            }
            Expression::ObjectExpression(obj) => {
                let mut tv = TaintVal::default();
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            if let PropertyKey::StaticIdentifier(k) = &p.key {
                                let v_tv = self.eval_expr(&p.value, env).taint;
                                tv.fields.insert(k.name.to_string(), v_tv);
                            }
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            let sp_tv = self.eval_expr(&sp.argument, env).taint;
                            merge_obj_spread(&mut tv, sp_tv);
                        }
                    }
                }
                ValSummary {
                    taint: tv,
                    effects: self.eval_object_effect(obj, env).into_iter().collect(),
                    turn_sites: Vec::new(),
                }
            }
            Expression::ArrayExpression(arr) => {
                let (mut tv, mut elem_join, mut saw_spread) =
                    (TaintVal::default(), TaintVal::default(), false);
                for (i, el) in arr.elements.iter().enumerate() {
                    match el {
                        ArrayExpressionElement::SpreadElement(sp) => {
                            saw_spread = true;
                            elem_join.join(&self.eval_expr(&sp.argument, env).taint.get_elem());
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                let sub = self.eval_expr(e, env).taint;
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
                    self.collect_tuple_turn_sites(arr.span.start, arr, false, env)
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
                for e in ne.arguments.iter().filter_map(|a| a.as_expression()) {
                    let el = self.eval_expr(e, env).taint.get_elem();
                    if is_set {
                        tv.direct.extend(el.all_labels());
                    }
                    tv.elem = Some(Box::new(el));
                }
                ValSummary::from_taint(tv)
            }
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::StaticMemberExpression(mem) => self.eval_static_member(mem, env),
                ChainElement::ComputedMemberExpression(comp) => {
                    self.eval_computed_member(comp, env)
                }
                ChainElement::CallExpression(call) => self.eval_call(call, env),
                _ => ValSummary::default(),
            },
            Expression::StaticMemberExpression(mem) => self.eval_static_member(mem, env),
            Expression::ComputedMemberExpression(comp) => self.eval_computed_member(comp, env),
            Expression::UnaryExpression(u) => {
                let inner = self.eval_expr(&u.argument, env).taint;
                if u.operator == UnaryOperator::LogicalNot {
                    ValSummary::default()
                } else {
                    ValSummary::from_taint(TaintVal::from_labels(inner.all_labels()))
                }
            }
            Expression::BinaryExpression(b) => {
                let (l, r) = (
                    self.eval_expr(&b.left, env).taint,
                    self.eval_expr(&b.right, env).taint,
                );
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
                let l = self.eval_expr(&log.left, env);
                let r = self.eval_expr(&log.right, env);
                l.joined(&r)
            }
            Expression::ConditionalExpression(cond) => {
                let _ = self.eval_expr(&cond.test, env);
                let c = self.eval_expr(&cond.consequent, env);
                let a = self.eval_expr(&cond.alternate, env);
                c.joined(&a)
            }
            Expression::CallExpression(call) => self.eval_call(call, env),
            Expression::AwaitExpression(aw) => self.eval_await(aw, env),
            _ => ValSummary::default(),
        }
    }

    fn eval_await(&mut self, aw: &oxc_ast::ast::AwaitExpression<'a>, env: &mut Env) -> ValSummary {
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
            .map(|e| self.eval_expr(e, env).taint)
            .collect();

        let effect = match op {
            "ask" => {
                let mut taint = TaintVal::default();
                for t in &arg_taints {
                    taint.join(t);
                }
                Some(CrossingEffect::HostAsk {
                    box_name: arg_exprs.first().and_then(|e| str_lit(e)),
                    taint,
                })
            }
            "peer" => Some(CrossingEffect::HostPeer {
                to_name: arg_exprs
                    .first()
                    .and_then(|e| extract_direct_peer_target(e)),
                taint: arg_taints.get(1).cloned().unwrap_or_default(),
            }),
            "http" => Some(CrossingEffect::HostHttp {
                origin_name: arg_exprs
                    .first()
                    .and_then(|e| find_obj_prop(e, "origin").and_then(str_lit)),
                taint: arg_taints.first().cloned().unwrap_or_default(),
            }),
            "timer" => Some(CrossingEffect::HostTimer),
            _ => None,
        };
        if let Some(eff) = effect {
            let st_taint = self
                .state_param_name
                .as_ref()
                .and_then(|n| env.get(n))
                .map_or_else(TaintVal::default, |s| s.taint.clone());
            let site = self.make_return_site(aw.span.start, st_taint, eff);
            self.handle_returns.push(site);
        }
        ValSummary::from_taint(self.caps_ans_taint.get(op).cloned().unwrap_or_default())
    }
}
