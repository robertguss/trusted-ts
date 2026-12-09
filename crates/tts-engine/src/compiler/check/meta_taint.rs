//! Interprocedural taint & crossing-effect analyzer for `tts prove` (`contract.md` §10.2).

use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    ArrayExpressionElement, AssignmentExpression, AssignmentTarget, BindingPattern, ChainElement,
    Expression, ForStatementInit, ForStatementLeft, ObjectPropertyKind, Statement,
};
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};

use self::taint_heap::{AbsTaintVal, TaintCell, TaintHeap};
use super::super::bundle::Module;
use super::super::diag::line_col;
use super::allow;

include!("taint_heap.rs");
use super::taint_types::{CrossingEffect, FnAst, HandleReturnSite, SanitizerCallSite, TaintVal};

type Env = HashMap<String, ValSummary>;

#[derive(Clone, Debug, Default)]
struct ValSummary {
    taint: AbsTaintVal,
    effects: Vec<PendingEffect>,
    turn_sites: Vec<PendingTurn>,
}

fn sv(taint: AbsTaintVal) -> ValSummary {
    ValSummary {
        taint,
        ..ValSummary::default()
    }
}

impl ValSummary {
    fn join(&mut self, other: &ValSummary) {
        self.taint.join(&other.taint);
        self.effects.extend(other.effects.iter().cloned());
        self.turn_sites.extend(other.turn_sites.iter().cloned());
    }

    fn joined(mut self, other: &ValSummary) -> Self {
        self.join(other);
        self
    }
}

const MAX_TAINT_LOOP_ITERS: usize = 32;

#[derive(Default)]
struct CtrlFrame {
    label: Option<String>,
    is_loop: bool,
    break_env: Env,
    continue_env: Env,
}

fn join_env(dst: &mut Env, src: &Env) {
    for (k, v) in dst.iter_mut() {
        if let Some(sv) = src.get(k) {
            v.join(sv);
        }
    }
}

fn join_env_union(dst: &mut Env, src: &Env) {
    for (k, sv) in src {
        dst.entry(k.clone()).or_default().join(sv);
    }
}

fn env_taint_eq(a: &Env, b: &Env) -> bool {
    a.len() == b.len()
        && a.iter()
            .all(|(k, v)| b.get(k).is_some_and(|bv| bv.taint == v.taint))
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
            if super::allow::static_key(&p.key).is_some_and(|(key, _)| key == key_name) =>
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
    async_fns: &'m [HashMap<&'a str, usize>],
    module_consts: &'m [HashMap<String, TaintVal>],
    caps_name: Option<String>,
    caps_ans_taint: HashMap<String, TaintVal>,
    mod_idx: usize,
    heap: TaintHeap,
    calls: Vec<(usize, u32)>,
    state_root: AbsTaintVal,
    known_labels: &'m BTreeSet<String>,
    call_stack: HashSet<usize>,
    seen_call_sites: HashSet<(usize, u32)>,
    cur_thrown: AbsTaintVal,
    ctrl_stack: Vec<CtrlFrame>,
    try_escapes: Vec<Env>,
    pending_label: Option<String>,
    pub sanitizer_calls: Vec<SanitizerCallSite>,
    pub handle_returns: Vec<HandleReturnSite>,
    pending_returns: Vec<PendingTurn>,
    return_depth: usize,
    eval_mode: bool,
}

impl<'a, 'm> TaintAnalyzer<'a, 'm> {
    pub(crate) fn analyze(
        modules: &'m [Module<'a>],
        fn_asts: &'m [FnAst<'a>],
        local_fns: &'m [HashMap<&'a str, (u32, u32)>],
        async_fns: &'m [HashMap<&'a str, usize>],
        module_consts: &'m [HashMap<String, TaintVal>],
        (caps_name, caps_ans_taint, known_labels, eval_mode): (
            Option<String>,
            HashMap<String, TaintVal>,
            &'m BTreeSet<String>,
            bool,
        ),
        entries: ((usize, TaintVal, TaintVal), Option<(usize, TaintVal)>),
    ) -> (Vec<SanitizerCallSite>, Vec<HandleReturnSite>) {
        let ((handle_fn_id, state_seed, msg_seed), migrate) = entries;
        let mut this = Self {
            modules,
            fn_asts,
            local_fns,
            async_fns,
            module_consts,
            caps_name,
            caps_ans_taint,
            mod_idx: 0,
            heap: TaintHeap::default(),
            calls: Vec::new(),
            state_root: AbsTaintVal::default(),
            known_labels,
            call_stack: HashSet::new(),
            seen_call_sites: HashSet::new(),
            cur_thrown: AbsTaintVal::default(),
            ctrl_stack: Vec::new(),
            try_escapes: Vec::new(),
            pending_label: None,
            sanitizer_calls: Vec::new(),
            handle_returns: Vec::new(),
            pending_returns: Vec::new(),
            return_depth: 0,
            eval_mode,
        };
        if let Some(entry) = this.fn_asts.get(handle_fn_id) {
            let st = entry.func.span.start;
            if eval_mode {
                let input = this.seed(st, 0, msg_seed);
                let _ = this.eval_function(handle_fn_id, &[sv(input)], true);
            } else {
                let state = this.seed(st, 0, state_seed);
                let msg = this.seed(st, 1, msg_seed);
                this.state_root = state.clone();
                let _ = this.eval_function(handle_fn_id, &[sv(state), sv(msg)], true);
            }
        }
        if let Some((migrate_fn_id, prev_seed)) = migrate
            && let Some(entry) = this.fn_asts.get(migrate_fn_id)
        {
            this.mod_idx = entry.mod_idx;
            let prev = this.seed(entry.func.span.start, 2, prev_seed);
            let migrated = this.eval_function(migrate_fn_id, &[sv(prev)], false);
            let site = this.make_return_site(
                entry.func.span.start,
                this.heap.materialize(&migrated.taint),
                CrossingEffect::HostTimer,
            );
            this.handle_returns.push(site);
        }
        (this.sanitizer_calls, this.handle_returns)
    }

    fn alloc(&mut self, at: u32, cell: TaintCell) -> AbsTaintVal {
        self.heap.alloc_at(&self.calls, self.mod_idx, at, 0, cell)
    }

    fn seed(&mut self, at: u32, part: usize, val: TaintVal) -> AbsTaintVal {
        self.heap.seed_at(&self.calls, self.mod_idx, at, part, val)
    }

    fn array(&mut self, at: u32, direct: BTreeSet<String>, elem: AbsTaintVal) -> AbsTaintVal {
        self.alloc(
            at,
            TaintCell {
                direct,
                elem,
                ..TaintCell::default()
            },
        )
    }

    fn entries(&mut self, at: u32, recv: &AbsTaintVal) -> AbsTaintVal {
        let key = AbsTaintVal::from_labels(self.heap.contents(recv).direct);
        let value = self.heap.element(recv);
        let pair = self.heap.alloc_at(
            &self.calls,
            self.mod_idx,
            at,
            1,
            TaintCell {
                fields: [("0".to_string(), key), ("1".to_string(), value)].into(),
                ..TaintCell::default()
            },
        );
        self.array(at, BTreeSet::new(), pair)
    }

    fn args_labels(&self, args: &[ValSummary]) -> BTreeSet<String> {
        args.iter()
            .flat_map(|a| self.heap.labels(&a.taint))
            .collect()
    }

    fn call_function(&mut self, fn_id: usize, at: u32, args: &[ValSummary]) -> ValSummary {
        let start = self.handle_returns.len();
        self.calls.push((self.mod_idx, at));
        let mut raw = self.eval_function(fn_id, args, false);
        self.calls.pop();
        if let Some(san) = &self.fn_asts[fn_id].sanitizer {
            let strip: BTreeSet<_> = san.stripped_labels.iter().cloned().collect();
            raw.taint.direct.extend(self.args_labels(args));
            raw.taint = self.declassify(at, 2, &raw.taint, &strip);
            for (i, effect) in raw
                .effects
                .iter_mut()
                .chain(raw.turn_sites.iter_mut().map(|s| &mut s.effect))
                .enumerate()
            {
                effect.value = self.declassify(at, 3 + i, &effect.value, &strip);
            }
            let base = 3 + raw.effects.len() + raw.turn_sites.len();
            for (i, site) in raw.turn_sites.iter_mut().enumerate() {
                site.tuple = self.declassify(at, base + i, &site.tuple, &strip);
            }
            for site in &mut self.handle_returns[start..] {
                site.effect = site.effect.strip_labels(&strip);
            }
            if self.seen_call_sites.insert((self.mod_idx, at)) {
                let (line, col) = line_col(self.modules[self.mod_idx].source, at);
                self.sanitizer_calls.push(SanitizerCallSite {
                    function: san.function.clone(),
                    file: self.modules[self.mod_idx].shown.clone(),
                    line,
                    col,
                    stripped_labels: san.stripped_labels.clone(),
                });
            }
        }
        raw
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

    fn eval_function(&mut self, fn_id: usize, args: &[ValSummary], is_handle: bool) -> ValSummary {
        let Some(entry) = self.fn_asts.get(fn_id) else {
            return ValSummary::default();
        };
        if !self.call_stack.insert(fn_id) {
            let fallback = args.iter().fold(AbsTaintVal::default(), |mut f, a| {
                f.join(&a.taint);
                f
            });
            self.cur_thrown.join(&fallback);
            let extra = TaintCell {
                direct: self.heap.labels(&fallback),
                ..TaintCell::default()
            };
            for arg in args {
                self.heap.write(&arg.taint, &extra);
            }
            self.heap.write(&self.state_root, &extra);
            return sv(fallback);
        }
        let saved_mod = std::mem::replace(&mut self.mod_idx, entry.mod_idx);
        let saved_thrown = std::mem::take(&mut self.cur_thrown);
        let saved_ctrl = std::mem::take(&mut self.ctrl_stack);
        let saved_try = std::mem::take(&mut self.try_escapes);
        let saved_label = self.pending_label.take();
        let mut constants: Vec<_> = self.module_consts[entry.mod_idx].iter().collect();
        constants.sort_unstable_by_key(|(key, _)| *key);
        let mut env: Env = constants
            .into_iter()
            .enumerate()
            .map(|(idx, (k, tv))| {
                (
                    k.clone(),
                    sv(self.seed(entry.func.span.start, idx + 3, tv.clone())),
                )
            })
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
            let _ = self.eval_stmts(&body.statements, &mut env, &mut ret_acc, is_handle);
        }
        self.call_stack.remove(&fn_id);
        self.mod_idx = saved_mod;
        self.ctrl_stack = saved_ctrl;
        self.try_escapes = saved_try;
        self.pending_label = saved_label;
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
                let mut rest_cell = self.heap.contents(&val.taint);
                for prop in &obj.properties {
                    if let Some((key, _)) = super::allow::static_key(&prop.key) {
                        rest_cell.fields.remove(key);
                        let field = self.heap.field(&val.taint, key);
                        self.bind_pattern(&prop.value, &sv(field), env);
                    }
                }
                if let Some(rest) = &obj.rest {
                    let rest_val = self.alloc(obj.span.start, rest_cell);
                    self.bind_pattern(&rest.argument, &sv(rest_val), env);
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                let mut tail = self.heap.contents(&val.taint);
                for (i, el) in arr.elements.iter().enumerate() {
                    if let Some(p) = el {
                        let sub = self.heap.field(&val.taint, &i.to_string());
                        self.bind_pattern(p, &sv(sub), env);
                    }
                }
                if let Some(rest) = &arr.rest {
                    let count = arr.elements.len();
                    tail.fields = tail
                        .fields
                        .into_iter()
                        .filter_map(|(key, item)| {
                            let index = key.parse::<usize>().ok()?.checked_sub(count)?;
                            Some((index.to_string(), item))
                        })
                        .collect();
                    let rest_val = self.alloc(arr.span.start, tail);
                    self.bind_pattern(&rest.argument, &sv(rest_val), env);
                }
            }
            BindingPattern::AssignmentPattern(a) => {
                let def_sv = self.eval_expr(&a.right, env);
                self.bind_pattern(&a.left, &val.clone().joined(&def_sv), env);
            }
        }
    }

    fn eval_assignment(&mut self, assign: &AssignmentExpression<'a>, env: &mut Env) -> ValSummary {
        let (target, key) = match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let rhs = self.eval_expr(&assign.right, env);
                let entry = env.entry(id.name.to_string()).or_default();
                if assign.operator.is_assign() {
                    *entry = rhs;
                } else {
                    entry.join(&rhs);
                }
                return entry.clone();
            }
            AssignmentTarget::StaticMemberExpression(mem) => (
                self.eval_expr(&mem.object, env).taint,
                Some(mem.property.name.to_string()),
            ),
            AssignmentTarget::ComputedMemberExpression(comp) => {
                let receiver = self.eval_expr(&comp.object, env).taint;
                let _ = self.eval_expr(&comp.expression, env);
                let key = match &comp.expression {
                    Expression::NumericLiteral(n) => Some(n.value.to_string()),
                    expr => str_lit(expr),
                };
                (receiver, key)
            }
            _ => return self.eval_expr(&assign.right, env),
        };
        let mut rhs = self.eval_expr(&assign.right, env);
        if !assign.operator.is_assign() {
            let prior = key.as_deref().map_or_else(
                || self.heap.element(&target),
                |key| self.heap.field(&target, key),
            );
            rhs.taint.join(&prior);
        }
        let mut extra = TaintCell::default();
        if let Some(key) = key {
            extra.fields.insert(key, rhs.taint.clone());
        } else {
            extra.elem = rhs.taint.clone();
        }
        self.heap.write(&target, &extra);
        rhs
    }

    fn eval_expr_or_assign(&mut self, expr: &Expression<'a>, env: &mut Env) {
        if let Expression::AssignmentExpression(assign) = expr {
            let _ = self.eval_assignment(assign, env);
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

    fn tuple_turn_sites(
        &self,
        span: u32,
        tuple: &AbsTaintVal,
        reply: ValSummary,
    ) -> Vec<PendingTurn> {
        let effects = if reply.effects.is_empty() {
            vec![PendingEffect::new(
                CrossingEffect::StandaloneReply(TaintVal::default()),
                reply.taint,
            )]
        } else {
            reply.effects
        };
        let (line, col) = line_col(self.modules[self.mod_idx].source, span);
        let file = self.modules[self.mod_idx].shown.clone();
        effects
            .into_iter()
            .map(|effect| PendingTurn {
                location: (file.clone(), line, col),
                tuple: tuple.clone(),
                effect,
            })
            .collect()
    }

    fn finish_returns(&mut self) {
        if self.return_depth == 0 {
            self.handle_returns.extend(
                self.pending_returns
                    .drain(..)
                    .map(|site| site.materialize(&self.heap)),
            );
        }
    }

    fn record_try_escape(&mut self, env: &Env) {
        for esc in &mut self.try_escapes {
            join_env(esc, env);
        }
    }

    fn eval_loop(
        &mut self,
        label: Option<String>,
        env: &mut Env,
        mut step: impl FnMut(&mut Self, &mut Env) -> bool,
    ) -> bool {
        self.ctrl_stack.push(CtrlFrame {
            label,
            is_loop: true,
            ..CtrlFrame::default()
        });
        for iter in 0..=MAX_TAINT_LOOP_ITERS {
            let heap_rev = self.heap.revision();
            let prev = env.clone();
            let mut iter_env = env.clone();
            let falls = step(self, &mut iter_env);
            let cont = self
                .ctrl_stack
                .last_mut()
                .map(|f| std::mem::take(&mut f.continue_env))
                .unwrap_or_default();
            if falls {
                join_env(env, &iter_env);
            }
            if !cont.is_empty() {
                join_env(env, &cont);
            }
            if env_taint_eq(&prev, env) && self.heap.revision() == heap_rev {
                break;
            }
            if iter + 1 == MAX_TAINT_LOOP_ITERS {
                let direct = self.known_labels.clone();
                for value in env.values_mut() {
                    value.taint.direct.extend(direct.iter().cloned());
                    self.heap.write(
                        &value.taint,
                        &TaintCell {
                            direct: direct.clone(),
                            ..TaintCell::default()
                        },
                    );
                }
                self.heap.write(
                    &self.state_root,
                    &TaintCell {
                        direct,
                        ..TaintCell::default()
                    },
                );
            }
        }
        if let Some(frame) = self.ctrl_stack.pop()
            && !frame.break_env.is_empty()
        {
            join_env(env, &frame.break_env);
        }
        true
    }

    fn eval_stmts(
        &mut self,
        stmts: &[Statement<'a>],
        env: &mut Env,
        ret_acc: &mut ValSummary,
        is_handle: bool,
    ) -> bool {
        for s in stmts {
            let falls = self.eval_stmt(s, env, ret_acc, is_handle);
            if !self.try_escapes.is_empty() {
                self.record_try_escape(env);
            }
            if !falls {
                return false;
            }
        }
        true
    }

    fn eval_stmt(
        &mut self,
        stmt: &Statement<'a>,
        env: &mut Env,
        ret_acc: &mut ValSummary,
        is_handle: bool,
    ) -> bool {
        let label = self.pending_label.take();
        match stmt {
            Statement::BlockStatement(block) => {
                let has_label = label.is_some();
                if has_label {
                    self.ctrl_stack.push(CtrlFrame {
                        label,
                        is_loop: false,
                        ..CtrlFrame::default()
                    });
                }
                let mut inner = env.clone();
                let falls = self.eval_stmts(&block.body, &mut inner, ret_acc, is_handle);
                if falls {
                    join_env(env, &inner);
                }
                if let Some(frame) = has_label.then(|| self.ctrl_stack.pop()).flatten() {
                    let broke = !frame.break_env.is_empty();
                    if broke {
                        join_env(env, &frame.break_env);
                    }
                    return falls || broke;
                }
                falls
            }
            Statement::VariableDeclaration(decl) => {
                self.eval_decls(&decl.declarations, env);
                true
            }
            Statement::ExpressionStatement(es) => {
                self.eval_expr_or_assign(&es.expression, env);
                true
            }
            Statement::IfStatement(ifs) => {
                let _ = self.eval_expr(&ifs.test, env);
                let (mut then_env, mut else_env) = (env.clone(), env.clone());
                let before =
                    (is_handle && self.ctrl_stack.is_empty() && self.try_escapes.is_empty())
                        .then(|| self.heap.clone());
                let then_falls = self.eval_stmt(&ifs.consequent, &mut then_env, ret_acc, is_handle);
                let then_heap = before.as_ref().and_then(|prior| {
                    let after = then_falls.then(|| self.heap.clone());
                    self.heap.restore(prior);
                    after
                });
                let else_falls = if let Some(alt) = &ifs.alternate {
                    self.eval_stmt(alt, &mut else_env, ret_acc, is_handle)
                } else {
                    true
                };
                if let Some(then_heap) = then_heap {
                    if !else_falls {
                        self.heap.restore(&then_heap);
                    } else {
                        self.heap.join_branch(&then_heap);
                    }
                }
                match (then_falls, else_falls) {
                    (true, true) => {
                        for (k, v) in env.iter_mut() {
                            *v = then_env[k].clone().joined(&else_env[k]);
                        }
                        true
                    }
                    (true, false) => {
                        for (k, v) in env.iter_mut() {
                            *v = then_env[k].clone();
                        }
                        true
                    }
                    (false, true) => {
                        for (k, v) in env.iter_mut() {
                            *v = else_env[k].clone();
                        }
                        true
                    }
                    (false, false) => false,
                }
            }
            Statement::WhileStatement(ws) => self.eval_loop(label, env, |s, iter_env| {
                let _ = s.eval_expr(&ws.test, iter_env);
                s.eval_stmt(&ws.body, iter_env, ret_acc, is_handle)
            }),
            Statement::DoWhileStatement(dws) => self.eval_loop(label, env, |s, iter_env| {
                let falls = s.eval_stmt(&dws.body, iter_env, ret_acc, is_handle);
                let cont = s
                    .ctrl_stack
                    .last_mut()
                    .map(|f| std::mem::take(&mut f.continue_env))
                    .unwrap_or_default();
                if falls || !cont.is_empty() {
                    if !falls {
                        for (k, v) in iter_env.iter_mut() {
                            if let Some(cv) = cont.get(k) {
                                *v = cv.clone();
                            }
                        }
                    } else {
                        join_env(iter_env, &cont);
                    }
                    let _ = s.eval_expr(&dws.test, iter_env);
                    true
                } else {
                    false
                }
            }),
            Statement::ForStatement(fs) => {
                let mut loop_env = env.clone();
                match &fs.init {
                    Some(ForStatementInit::VariableDeclaration(vd)) => {
                        self.eval_decls(&vd.declarations, &mut loop_env);
                    }
                    Some(other) => {
                        if let Some(e) = other.as_expression() {
                            self.eval_expr_or_assign(e, &mut loop_env);
                        }
                    }
                    None => {}
                }
                let falls = self.eval_loop(label, &mut loop_env, |s, iter_env| {
                    if let Some(test) = &fs.test {
                        let _ = s.eval_expr(test, iter_env);
                    }
                    let body_falls = s.eval_stmt(&fs.body, iter_env, ret_acc, is_handle);
                    let cont = s
                        .ctrl_stack
                        .last_mut()
                        .map(|f| std::mem::take(&mut f.continue_env))
                        .unwrap_or_default();
                    if body_falls || !cont.is_empty() {
                        if !body_falls {
                            for (k, v) in iter_env.iter_mut() {
                                if let Some(cv) = cont.get(k) {
                                    *v = cv.clone();
                                }
                            }
                        } else {
                            join_env(iter_env, &cont);
                        }
                        if let Some(upd) = &fs.update {
                            s.eval_expr_or_assign(upd, iter_env);
                        }
                        true
                    } else {
                        false
                    }
                });
                join_env(env, &loop_env);
                falls
            }
            Statement::ForOfStatement(fos) => {
                let source = self.eval_expr(&fos.right, env).taint;
                let elem_sv = sv(self.heap.element(&source));
                self.eval_loop(label, env, |s, iter_env| {
                    let mut body_env = iter_env.clone();
                    if let ForStatementLeft::VariableDeclaration(vd) = &fos.left {
                        for d in &vd.declarations {
                            s.bind_pattern(&d.id, &elem_sv, &mut body_env);
                        }
                    }
                    let falls = s.eval_stmt(&fos.body, &mut body_env, ret_acc, is_handle);
                    if falls {
                        join_env(iter_env, &body_env);
                    }
                    falls
                })
            }
            Statement::LabeledStatement(ls) => {
                self.pending_label = Some(ls.label.name.to_string());
                self.eval_stmt(&ls.body, env, ret_acc, is_handle)
            }
            Statement::BreakStatement(brk) => {
                self.record_try_escape(env);
                let target_lbl = brk.label.as_ref().map(|l| l.name.as_str());
                if let Some(frame) = self.ctrl_stack.iter_mut().rev().find(|f| match target_lbl {
                    Some(lbl) => f.label.as_deref() == Some(lbl),
                    None => true,
                }) {
                    join_env_union(&mut frame.break_env, env);
                }
                false
            }
            Statement::ContinueStatement(cnt) => {
                self.record_try_escape(env);
                let target_lbl = cnt.label.as_ref().map(|l| l.name.as_str());
                if let Some(frame) = self.ctrl_stack.iter_mut().rev().find(|f| {
                    f.is_loop
                        && match target_lbl {
                            Some(lbl) => f.label.as_deref() == Some(lbl),
                            None => true,
                        }
                }) {
                    join_env_union(&mut frame.continue_env, env);
                }
                false
            }
            Statement::SwitchStatement(sw) => {
                let _ = self.eval_expr(&sw.discriminant, env);
                self.ctrl_stack.push(CtrlFrame {
                    label,
                    is_loop: false,
                    ..CtrlFrame::default()
                });
                let orig = env.clone();
                let mut fallthrough: Option<Env> = None;
                let mut has_default = false;
                for case in &sw.cases {
                    if let Some(test) = &case.test {
                        let _ = self.eval_expr(test, env);
                    } else {
                        has_default = true;
                    }
                    let mut c_env = orig.clone();
                    if let Some(ft) = &fallthrough {
                        join_env(&mut c_env, ft);
                    }
                    let falls = self.eval_stmts(&case.consequent, &mut c_env, ret_acc, is_handle);
                    fallthrough = falls.then_some(c_env);
                }
                let mut exits = self
                    .ctrl_stack
                    .pop()
                    .map(|f| f.break_env)
                    .unwrap_or_default();
                if let Some(ft) = &fallthrough {
                    join_env_union(&mut exits, ft);
                }
                if !has_default {
                    join_env_union(&mut exits, &orig);
                }
                if exits.is_empty() {
                    false
                } else {
                    for (k, v) in env.iter_mut() {
                        if let Some(ev) = exits.get(k) {
                            *v = ev.clone();
                        }
                    }
                    true
                }
            }
            Statement::ThrowStatement(thr) => {
                let sv = self.eval_expr(&thr.argument, env);
                self.cur_thrown.join(&sv.taint);
                self.record_try_escape(env);
                false
            }
            Statement::TryStatement(ts) => {
                let finalizes_return = is_handle && ts.finalizer.is_some();
                let first_pending = self.pending_returns.len();
                self.return_depth += usize::from(finalizes_return);
                let outer_thrown = std::mem::take(&mut self.cur_thrown);
                self.try_escapes.push(env.clone());
                let mut try_env = env.clone();
                let try_falls = self.eval_stmts(&ts.block.body, &mut try_env, ret_acc, is_handle);
                let try_esc = self.try_escapes.pop().unwrap_or_default();
                let try_thrown = std::mem::take(&mut self.cur_thrown);

                let mut fin_seed = try_esc.clone();
                if try_falls {
                    join_env(&mut fin_seed, &try_env);
                }

                let mut post_env = Env::new();
                if try_falls {
                    join_env_union(&mut post_env, &try_env);
                }
                let mut post_falls = try_falls;

                let mut escaping = if let Some(catch_clause) = &ts.handler {
                    if ts.finalizer.is_some() {
                        self.try_escapes.push(try_esc.clone());
                    }
                    let mut catch_env = try_esc.clone();
                    if let Some(param) = &catch_clause.param {
                        self.bind_pattern(&param.pattern, &sv(try_thrown), &mut catch_env);
                    }
                    let catch_falls = self.eval_stmts(
                        &catch_clause.body.body,
                        &mut catch_env,
                        ret_acc,
                        is_handle,
                    );
                    if ts.finalizer.is_some()
                        && let Some(catch_esc) = self.try_escapes.pop()
                    {
                        join_env(&mut fin_seed, &catch_esc);
                    }
                    if catch_falls {
                        join_env(&mut fin_seed, &catch_env);
                        join_env_union(&mut post_env, &catch_env);
                        post_falls = true;
                    }
                    std::mem::take(&mut self.cur_thrown)
                } else {
                    try_thrown
                };

                if let Some(fin_block) = &ts.finalizer {
                    let mut fin_env = fin_seed;
                    let first_finally_return = self.pending_returns.len();
                    let fin_falls =
                        self.eval_stmts(&fin_block.body, &mut fin_env, ret_acc, is_handle);
                    if finalizes_return {
                        if !fin_falls {
                            self.pending_returns
                                .drain(first_pending..first_finally_return);
                        }
                        self.return_depth -= 1;
                        self.finish_returns();
                    }
                    escaping.join(&std::mem::take(&mut self.cur_thrown));
                    self.cur_thrown = outer_thrown.joined(&escaping);
                    if fin_falls && post_falls {
                        join_env(env, &post_env);
                        join_env(env, &fin_env);
                        return true;
                    }
                    return false;
                }
                self.cur_thrown = outer_thrown.joined(&escaping);
                if post_falls {
                    for (k, v) in env.iter_mut() {
                        if let Some(pv) = post_env.get(k) {
                            *v = pv.clone();
                        }
                    }
                }
                post_falls
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    let s = self.eval_expr(arg, env);
                    if is_handle {
                        if self.eval_mode {
                            let (line, col) =
                                line_col(self.modules[self.mod_idx].source, ret.span.start);
                            self.pending_returns.push(PendingTurn {
                                location: (self.modules[self.mod_idx].shown.clone(), line, col),
                                tuple: AbsTaintVal::default(),
                                effect: PendingEffect::new(
                                    CrossingEffect::StandaloneReply(TaintVal::default()),
                                    s.taint.clone(),
                                ),
                            });
                        } else if !s.turn_sites.is_empty() {
                            self.pending_returns.extend(s.turn_sites.iter().cloned());
                        } else {
                            self.pending_returns.extend(self.tuple_turn_sites(
                                ret.span.start,
                                &s.taint,
                                sv(self.heap.field(&s.taint, "1")),
                            ));
                        }
                        self.finish_returns();
                    }
                    ret_acc.join(&s);
                }
                self.record_try_escape(env);
                false
            }
            _ => true,
        }
    }
}
