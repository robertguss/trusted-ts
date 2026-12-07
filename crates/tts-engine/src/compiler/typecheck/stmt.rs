use std::collections::{HashMap, HashSet};

use oxc_ast::ast::*;
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::AssignmentOperator;

use crate::compiler::bundle::Module;
use crate::compiler::diag::{top_function, top_var_decl};

use super::env::{Checker, Diagnostic, FlowEnv, PathKey};
use super::ty::*;

pub(super) fn check_modules<'a>(modules: &'a [Module<'a>]) -> Vec<Diagnostic> {
    let mut checker = Checker::new(
        modules,
        function_body,
        check_function,
        bind_pattern,
        Checker::assignment,
        Checker::update,
    );
    let mut exported = vec![HashSet::new(); modules.len()];
    for (index, module) in modules.iter().enumerate() {
        checker.enter_module(index);
        checker.declared_types(index);
        for import in &module.imports {
            let value = exported[import.target_module]
                .contains(import.imported)
                .then(|| checker.global_ty(import.target_module, import.imported))
                .flatten();
            if let Some(ty) = value
                && !import.type_only
            {
                checker.global(index, import.local, ty);
            } else if value.is_none() && !checker.has_imported_type(import.local) {
                checker.error(
                    import.local_span,
                    2305,
                    format!("Module has no exported member '{}'.", import.imported),
                );
            }
        }

        for stmt in &module.program.body {
            if let Some((function, export)) = top_function(stmt)
                && let Some(id) = &function.id
            {
                let signature = checker.signature(
                    index,
                    &function.params,
                    function.return_type.as_deref(),
                    &HashMap::new(),
                    0,
                );
                let ty = checker.types().add(Ty::Func(signature));
                checker.global(index, id.name.as_str(), ty);
                if function.return_type.is_none() && function.body.is_some() {
                    checker.defer_function(id.name.as_str(), function);
                }
                if export {
                    exported[index].insert(id.name.as_str());
                }
            }
        }

        for stmt in &module.program.body {
            if let Some((vars, export)) = top_var_decl(stmt) {
                for var in &vars.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &var.id {
                        let (declared, _) = binding_type(&mut checker, var, vars.kind.is_const());
                        checker.global(index, id.name.as_str(), declared);
                        if export {
                            exported[index].insert(id.name.as_str());
                        }
                    }
                }
            }
        }
        for stmt in &module.program.body {
            if let Some((function, _)) = top_function(stmt)
                && let (Some(id), Some(body)) = (&function.id, &function.body)
            {
                if function.return_type.is_none() {
                    checker.infer_global(id.name.as_str());
                } else {
                    let ty = check_function(&mut checker, function, body);
                    checker.global(index, id.name.as_str(), ty);
                }
            }
        }
        check_actor(&mut checker, module, &exported[index]);
    }
    checker.into_diagnostics()
}

fn check_function<'a>(
    checker: &mut Checker<'a>,
    function: &Function<'a>,
    body: &FunctionBody<'a>,
) -> TyId {
    checker.reset_flow();
    checker.push_scope();
    let params = checker.parameters(&function.params, None);
    let declared = function
        .return_type
        .as_ref()
        .map(|ann| checker.annotation(ann));
    let expected = if function.r#async {
        declared.map(|ty| {
            if !matches!(checker.types().get(ty), Ty::Promise(_)) {
                checker.error(
                    function.span,
                    1064,
                    "An async function must return a Promise.",
                );
            }
            checker.types().await_ty(ty)
        })
    } else {
        declared
    };
    let ret = function_body(checker, body, expected, function.r#async);
    checker.pop_scope();
    let result = declared.unwrap_or_else(|| {
        let widened = checker.types().widen(ret);
        if function.r#async {
            checker.types().add(Ty::Promise(widened))
        } else {
            widened
        }
    });
    checker.types().add(Ty::Func(FuncSig {
        params,
        ret: result,
        rest: None,
    }))
}

fn check_actor(checker: &mut Checker<'_>, module: &Module<'_>, exports: &HashSet<&str>) {
    if !exports.contains("handle") || !exports.contains("start") {
        return;
    }
    let Some(handle) = checker.global_ty(checker.module_index(), "handle") else {
        return;
    };
    let Ty::Func(sig) = checker.types().get(handle) else {
        return;
    };
    let Some(state) = sig.params.first().map(|param| param.ty) else {
        return;
    };
    let start = checker
        .global_ty(checker.module_index(), "start")
        .unwrap_or(INVALID);
    let span = module.program.body.iter().find_map(|stmt| {
        let (decl, _) = top_var_decl(stmt)?;
        decl.declarations.iter().find_map(|decl| {
            matches!(&decl.id, BindingPattern::BindingIdentifier(binding) if binding.name == "start").then_some(decl.span)
        })
    }).unwrap_or_default();
    checker.expect(start, state, span, false);
    let previous = checker
        .global_ty(checker.module_index(), "migrate")
        .and_then(|ty| {
            if let Ty::Func(sig) = checker.types().get(ty) {
                sig.params.first().map(|field| field.ty)
            } else {
                None
            }
        })
        .unwrap_or(UNKNOWN);
    for stmt in &module.program.body {
        let Some((f, true)) = top_function(stmt) else {
            continue;
        };
        let Some(id) = &f.id else {
            continue;
        };
        let Some(ty) = checker.global_ty(checker.module_index(), id.name.as_str()) else {
            continue;
        };
        let Ty::Func(sig) = checker.types().get(ty) else {
            continue;
        };
        let ret = sig.ret;
        let param = sig.params.first().map_or(INVALID, |param| param.ty);
        match id.name.as_str() {
            "invariant" => {
                checker.expect(state, param, id.span, false);
                checker.expect(ret, BOOLEAN, id.span, false);
            }
            "prevInvariant" => {
                checker.expect(previous, param, id.span, false);
                checker.expect(ret, BOOLEAN, id.span, false);
            }
            "migrate" => checker.expect(ret, state, id.span, false),
            _ => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit {
    Break(usize),
    Continue(usize),
    Return(TyId),
    Throw,
}

struct Returns {
    expected: Option<TyId>,
    asynchronous: bool,
}

struct Statements<'c, 'a> {
    checker: &'c mut Checker<'a>,
    returns: Returns,
    targets: Vec<bool>, // true for a loop, false for a switch
    labels: Vec<(&'a str, usize)>,
    exits: Vec<(Exit, FlowEnv)>,
}

fn function_body<'a>(
    checker: &mut Checker<'a>,
    body: &FunctionBody<'a>,
    expected: Option<TyId>,
    asynchronous: bool,
) -> TyId {
    let mut scope = Statements {
        checker,
        returns: Returns {
            expected,
            asynchronous,
        },
        targets: Vec::new(),
        labels: Vec::new(),
        exits: Vec::new(),
    };
    let falls = scope.sequence(&body.statements);
    let mut values: Vec<_> = scope
        .exits
        .into_iter()
        .filter_map(|(exit, _)| match exit {
            Exit::Return(ty) => Some(ty),
            _ => None,
        })
        .collect();
    if falls {
        if let Some(expected) = expected
            && !scope.checker.types().is_assignable(UNDEFINED, expected)
        {
            scope.checker.error(
                body.span,
                2355,
                "A function with this return type must return a value on every reachable path.",
            );
        }
        values.push(if values.is_empty() { VOID } else { UNDEFINED });
    }
    scope.checker.types().union(values)
}

fn binding_type<'a>(
    checker: &mut Checker<'a>,
    var: &VariableDeclarator<'a>,
    immutable: bool,
) -> (TyId, TyId) {
    let declared = var
        .type_annotation
        .as_ref()
        .map(|annotation| checker.annotation(annotation));
    let actual = var.init.as_ref().map_or(UNDEFINED, |init| {
        if let Some(declared) = declared {
            checker.check(init, declared)
        } else if matches!(init.without_parentheses(), Expression::ArrayExpression(array) if array.elements.is_empty()) {
            checker.error(init.span(), 7034, "An empty array binding requires a contextual element type.");
            checker.infer(init)
        } else if matches!(var.id, BindingPattern::ArrayPattern(_)) {
            checker.destructuring_source(init, true)
        } else {
            checker.infer(init)
        }
    });
    let ty = declared.unwrap_or_else(|| {
        if immutable {
            actual
        } else {
            checker.types().widen(actual)
        }
    });
    (ty, checker.assignment_type(actual, ty))
}

fn bind_pattern<'a>(
    checker: &mut Checker<'a>,
    pattern: &BindingPattern<'a>,
    ty: TyId,
    mutable: bool,
    current: TyId,
) {
    match pattern {
        BindingPattern::BindingIdentifier(id) => {
            checker.define(id.name.as_str(), ty, mutable, current)
        }
        BindingPattern::AssignmentPattern(pattern) => {
            let ty = checker.default_value(ty, Some(&pattern.right));
            bind_pattern(checker, &pattern.left, ty, mutable, ty);
        }
        BindingPattern::ObjectPattern(pattern) => {
            let mut removed = Vec::new();
            for entry in &pattern.properties {
                if let Some(name) = entry.key.static_name().and_then(|name| name.into_cow_str()) {
                    let ty = checker.read_key(current, &name, entry.span);
                    bind_pattern(checker, &entry.value, ty, mutable, ty);
                    removed.push(name.into_owned());
                }
            }
            if let Some(rest) = &pattern.rest {
                let ty = checker.rest_object(current, &removed, rest.span);
                bind_pattern(checker, &rest.argument, ty, mutable, ty);
            }
        }
        BindingPattern::ArrayPattern(pattern) => {
            for (index, entry) in pattern.elements.iter().enumerate() {
                if let Some(entry) = entry {
                    let ty = checker.read_index(current, index, entry.span());
                    bind_pattern(checker, entry, ty, mutable, ty);
                }
            }
            if let Some(rest) = &pattern.rest {
                let ty = checker.rest_array(current, pattern.elements.len(), rest.span);
                bind_pattern(checker, &rest.argument, ty, mutable, ty);
            }
        }
    }
}

impl<'a> Statements<'_, 'a> {
    fn sequence(&mut self, statements: &[Statement<'a>]) -> bool {
        for (idx, stmt) in statements.iter().enumerate() {
            if !self.statement(stmt) {
                // Continue checking lexical bindings and diagnostics, but discard dead effects.
                let flow = self.checker.flow_snapshot();
                let count = self.exits.len();
                let writes = self.checker.writes.as_ref().map(Vec::len);
                let exceptions = self.checker.exceptions.take();
                let changes = self.checker.finally_writes.take();
                for dead in &statements[idx + 1..] {
                    self.statement(dead);
                }
                self.checker.finally_writes = changes;
                self.checker.exceptions = exceptions;
                if let (Some(writes), Some(n)) = (&mut self.checker.writes, writes) {
                    writes.truncate(n);
                }
                self.checker.restore_flow(flow);
                self.exits.truncate(count);
                return false;
            }
        }
        true
    }

    fn scoped(&mut self, body: &[Statement<'a>]) -> bool {
        self.checker.push_scope();
        let falls = self.sequence(body);
        self.checker.pop_scope();
        falls
    }

    fn declarations(&mut self, vars: &VariableDeclaration<'a>) {
        for var in &vars.declarations {
            let (declared, current) = binding_type(self.checker, var, vars.kind.is_const());
            bind_pattern(
                self.checker,
                &var.id,
                declared,
                !vars.kind.is_const(),
                current,
            );
        }
    }

    fn statement(&mut self, statement: &Statement<'a>) -> bool {
        match statement {
            Statement::BlockStatement(block) => self.scoped(&block.body),
            Statement::VariableDeclaration(vars) => {
                self.declarations(vars);
                true
            }
            Statement::ExpressionStatement(expr) => {
                self.checker.infer(&expr.expression);
                true
            }
            Statement::ReturnStatement(node) => {
                let actual = node.argument.as_ref().map_or(UNDEFINED, |expr| {
                    self.checker.expression(expr, self.returns.expected)
                });
                let actual = if self.returns.asynchronous {
                    self.checker.types().await_ty(actual)
                } else {
                    actual
                };
                if let Some(expected) = self.returns.expected
                    && (expected != VOID || node.argument.is_some())
                {
                    let fresh = node.argument.as_ref().is_some_and(|expr| {
                        matches!(expr.without_parentheses(), Expression::ObjectExpression(_))
                    });
                    self.checker.expect(actual, expected, node.span, fresh);
                }
                self.exits
                    .push((Exit::Return(actual), self.checker.flow_snapshot()));
                false
            }
            Statement::ThrowStatement(node) => {
                self.checker.infer(&node.argument);
                self.exits.push((Exit::Throw, self.checker.flow_snapshot()));
                false
            }
            Statement::IfStatement(node) => self.branch(node),
            Statement::SwitchStatement(node) => self.switch(node),
            Statement::WhileStatement(node) => {
                self.iteration(Some(&node.test), &node.body, None, false)
            }
            Statement::DoWhileStatement(node) => {
                self.iteration(Some(&node.test), &node.body, None, true)
            }
            Statement::ForStatement(node) => {
                self.checker.push_scope();
                if let Some(init) = &node.init {
                    if let ForStatementInit::VariableDeclaration(vars) = init {
                        self.declarations(vars);
                    } else if let Some(expr) = init.as_expression() {
                        self.checker.infer(expr);
                    }
                }
                let falls =
                    self.iteration(node.test.as_ref(), &node.body, node.update.as_ref(), false);
                self.checker.pop_scope();
                falls
            }
            Statement::ForOfStatement(node) => self.for_of(node),
            Statement::LabeledStatement(node) => {
                self.labels
                    .push((node.label.name.as_str(), self.targets.len()));
                let falls = self.statement(&node.body);
                self.labels.pop();
                falls
            }
            Statement::BreakStatement(node) => self.jump(node.label.as_ref(), false),
            Statement::ContinueStatement(node) => self.jump(node.label.as_ref(), true),
            Statement::TryStatement(node) => self.try_statement(node),
            _ => true,
        }
    }

    fn jump(&mut self, label: Option<&LabelIdentifier<'a>>, continuing: bool) -> bool {
        let index = match label {
            Some(label) => self
                .labels
                .iter()
                .rev()
                .find(|(name, _)| *name == label.name.as_str())
                .map(|(_, index)| *index),
            None => self
                .targets
                .iter()
                .rposition(|is_loop| !continuing || *is_loop),
        };
        if let Some(index) = index {
            let exit = if continuing {
                Exit::Continue(index)
            } else {
                Exit::Break(index)
            };
            self.exits.push((exit, self.checker.flow_snapshot()));
        }
        false
    }

    fn pop_target(&mut self) -> (Vec<FlowEnv>, Vec<FlowEnv>) {
        self.targets.pop();
        let index = self.targets.len();
        let (mut breaks, mut continues) = (Vec::new(), Vec::new());
        let mut pending = Vec::new();
        for (exit, flow) in self.exits.drain(..) {
            match exit {
                Exit::Break(i) if i == index => breaks.push(flow),
                Exit::Continue(i) if i == index => continues.push(flow),
                _ => pending.push((exit, flow)),
            }
        }
        self.exits = pending;
        (breaks, continues)
    }

    fn branch(&mut self, node: &IfStatement<'a>) -> bool {
        self.checker.infer(&node.test);
        let initial = self.checker.flow_snapshot();
        self.checker.refine(&node.test, true);
        let then_falls = self.statement(&node.consequent);
        let then_flow = self.checker.replace_flow(initial);
        self.checker.refine(&node.test, false);
        let else_falls = node
            .alternate
            .as_ref()
            .is_none_or(|alt| self.statement(alt));
        match (then_falls, else_falls) {
            (true, true) => {
                let else_flow = self.checker.take_flow();
                let flow = self.checker.merge(then_flow, &else_flow);
                self.checker.restore_flow(flow);
            }
            (true, false) => self.checker.restore_flow(then_flow),
            _ => {}
        }
        then_falls || else_falls
    }

    fn switch(&mut self, node: &SwitchStatement<'a>) -> bool {
        self.checker.infer(&node.discriminant);
        let entry = self.checker.flow_snapshot();
        let mut residual = entry.clone();
        let mut case_types = Vec::new();
        let mut exhaustive = false;
        for case in &node.cases {
            let case_type = case.test.as_ref().map(|expr| {
                self.checker.restore_flow(entry.clone());
                let ty = self.checker.infer(expr);
                self.checker.restore_flow(std::mem::take(&mut residual));
                exhaustive = self.checker.refine_equal(&node.discriminant, ty, false) == NEVER;
                residual = self.checker.take_flow();
                ty
            });
            case_types.push(case_type);
        }
        let has_default = case_types.iter().any(Option::is_none);
        self.targets.push(false);
        self.checker.push_scope();
        let mut fallthrough = None;
        for (case, ty) in node.cases.iter().zip(case_types) {
            if let Some(ty) = ty {
                self.checker.restore_flow(entry.clone());
                self.checker.refine_equal(&node.discriminant, ty, true);
            } else {
                self.checker.restore_flow(residual.clone());
            }
            if let Some(previous) = fallthrough.take() {
                let current = self.checker.take_flow();
                let flow = self.checker.merge(previous, &current);
                self.checker.restore_flow(flow);
            }
            if self.sequence(&case.consequent) {
                fallthrough = Some(self.checker.take_flow());
            }
        }
        let (breaks, _) = self.pop_target();
        let remaining = (!has_default && !exhaustive).then_some(residual);
        let paths = breaks.into_iter().chain(fallthrough).chain(remaining);
        let joined = self.join(paths);
        self.checker.restore_flow(joined.clone().unwrap_or(entry));
        self.checker.pop_scope();
        joined.is_some()
    }

    fn join(&mut self, paths: impl IntoIterator<Item = FlowEnv>) -> Option<FlowEnv> {
        paths
            .into_iter()
            .reduce(|left, right| self.checker.merge(left, &right))
    }

    fn try_statement(&mut self, node: &TryStatement<'a>) -> bool {
        let base = self.exits.len();
        let initial = self.checker.flow_snapshot();
        let outer = self.checker.exceptions.replace(initial);
        let try_falls = self.scoped(&node.block.body);
        let mut normal = try_falls.then(|| self.checker.flow_snapshot());
        // An operation may also fault between assignments, before reaching an explicit throw.
        let implicit = self.checker.exceptions.take().unwrap_or_default();
        self.exits.push((Exit::Throw, implicit));
        if let Some(catch) = &node.handler {
            let mut thrown = Vec::new();
            for (exit, flow) in self.exits.split_off(base) {
                if exit == Exit::Throw {
                    thrown.push(flow);
                } else {
                    self.exits.push((exit, flow));
                }
            }
            let caught = self.join(thrown).unwrap_or_default();
            self.checker.restore_flow(caught.clone());
            self.checker.exceptions = Some(caught);
            self.checker.push_scope();
            if let Some(param) = &catch.param {
                bind_pattern(self.checker, &param.pattern, UNKNOWN, true, UNKNOWN);
            }
            let falls = self.sequence(&catch.body.body);
            self.checker.pop_scope();
            if falls {
                let path = self.checker.flow_snapshot();
                normal =
                    Some(normal.map_or_else(|| path.clone(), |n| self.checker.merge(n, &path)));
            }
            self.exits.push((
                Exit::Throw,
                self.checker.exceptions.take().unwrap_or_default(),
            ));
        }
        self.checker.exceptions = outer;
        if let Some(body) = &node.finalizer {
            let pending = self.exits.split_off(base);
            let entry = self
                .join(
                    normal
                        .iter()
                        .cloned()
                        .chain(pending.iter().map(|(_, f)| f.clone())),
                )
                .unwrap_or_default();
            self.checker.restore_flow(entry);
            let outer_writes = self.checker.finally_writes.replace(Vec::new());
            let falls = self.scoped(&body.body);
            let changes = self.checker.finally_writes.take().unwrap_or_default();
            self.checker.finally_writes = outer_writes;
            if let Some(outer) = &mut self.checker.finally_writes {
                outer.extend_from_slice(&changes);
            }
            if !falls {
                return false;
            }
            // Keep the correlation between a completion and the facts untouched by finally.
            let after = self.checker.flow_snapshot();
            let transfer = |mut f: FlowEnv| {
                let touched = |key: &PathKey| {
                    changes.iter().any(|w| match w {
                        Some(w) => key.invalidated_by(w) || w.invalidated_by(key),
                        None => !key.fields.is_empty(),
                    })
                };
                f.retain(|key, _| !touched(key));
                f.extend(
                    after
                        .iter()
                        .filter(|(k, _)| touched(k))
                        .map(|(k, v)| (k.clone(), *v)),
                );
                f
            };
            self.exits
                .extend(pending.into_iter().map(|(e, f)| (e, transfer(f))));
            normal = normal.map(transfer);
        }
        let falls = normal.is_some();
        if let Some(flow) = normal {
            self.checker.restore_flow(flow);
        }
        falls
    }

    fn widen_loop(&mut self, visit: impl FnOnce(&mut Self)) {
        let widen = !self.checker.is_collecting_writes();
        if widen {
            self.collect_loop_writes(visit);
        }
    }

    fn collect_loop_writes(&mut self, visit: impl FnOnce(&mut Self)) {
        let before = self.checker.start_loop_pass();
        let exit_count = self.exits.len();
        let exceptions = self.checker.exceptions.take();
        let changes = self.checker.finally_writes.take();
        self.targets.push(true);
        visit(self);
        self.targets.pop();
        self.exits.truncate(exit_count);
        self.checker.exceptions = exceptions;
        self.checker.finally_writes = changes;
        self.checker.finish_loop_pass(before);
    }

    fn iteration(
        &mut self,
        guard: Option<&Expression<'a>>,
        body: &Statement<'a>,
        update: Option<&Expression<'a>>,
        do_first: bool,
    ) -> bool {
        self.widen_loop(|scope| {
            if let Some(guard) = guard {
                scope.checker.infer(guard);
                if !do_first {
                    scope.checker.refine(guard, true);
                }
            }
            scope.statement(body);
            if let Some(update) = update {
                scope.checker.infer(update);
            }
        });
        let entry = self.checker.flow_snapshot();
        let mut exits = Vec::new();
        let always = guard.is_none_or(|expr| matches!(expr.without_parentheses(), Expression::BooleanLiteral(lit) if lit.value));
        if !do_first && let Some(guard) = guard {
            self.checker.infer(guard);
            self.checker.refine(guard, false);
            if !always {
                exits.push(self.checker.take_flow());
            }
            self.checker.restore_flow(entry.clone());
            self.checker.refine(guard, true);
        }
        self.targets.push(true);
        let falls = self.statement(body);
        let (breaks, continues) = self.pop_target();
        let back = falls.then(|| self.checker.take_flow());
        if let Some(back) = self.join(back.into_iter().chain(continues)) {
            self.checker.restore_flow(back);
            if let Some(update) = update {
                self.checker.infer(update);
            }
            if let Some(guard) = guard {
                if do_first {
                    self.checker.infer(guard);
                }
                self.checker.refine(guard, false);
            }
            if !always {
                exits.push(self.checker.take_flow());
            }
        }
        exits.extend(breaks);
        let joined = self.join(exits);
        let falls = joined.is_some();
        self.checker.restore_flow(joined.unwrap_or(entry));
        falls
    }

    fn for_of(&mut self, node: &ForOfStatement<'a>) -> bool {
        let iterable = self.checker.infer(&node.right);
        let element = self.checker.iterable(iterable, node.right.span());
        self.checker.push_scope();
        if let ForStatementLeft::VariableDeclaration(vars) = &node.left {
            for var in &vars.declarations {
                let declared = var
                    .type_annotation
                    .as_ref()
                    .map_or(element, |ann| self.checker.annotation(ann));
                self.checker.expect(element, declared, var.span, false);
                bind_pattern(
                    self.checker,
                    &var.id,
                    declared,
                    !vars.kind.is_const(),
                    declared,
                );
            }
        }
        self.widen_loop(|scope| {
            if let Some(target) = node.left.as_assignment_target() {
                scope.checker.assign_pattern(target, element);
            }
            scope.statement(&node.body);
        });
        let entry = self.checker.flow_snapshot();
        self.targets.push(true);
        if let Some(target) = node.left.as_assignment_target() {
            self.checker.assign_pattern(target, element);
        }
        let falls = self.statement(&node.body);
        let (breaks, continues) = self.pop_target();
        let body = falls.then(|| self.checker.take_flow());
        let flow = self
            .join(
                [entry]
                    .into_iter()
                    .chain(body)
                    .chain(breaks)
                    .chain(continues),
            )
            .unwrap_or_default();
        self.checker.restore_flow(flow);
        self.checker.pop_scope();
        true
    }
}

struct Place {
    current: TyId,
    target: TyId,
    optional: bool,
    path: Option<PathKey>,
}

impl<'a> Checker<'a> {
    fn place(&mut self, target: &AssignmentTarget<'a>) -> Place {
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = target {
            if let Some(binding) = self.lookup(id.name.as_str()) {
                if !binding.mutable {
                    self.error(id.span, 2588, "Cannot assign to a constant.");
                }
                return Place {
                    current: self.value(binding),
                    target: binding.declared,
                    optional: false,
                    path: Some(PathKey {
                        root: binding.id,
                        fields: Vec::new(),
                    }),
                };
            }
            self.identifier(id);
        } else if let Some(member) = target.as_member_expression() {
            let receiver = self.infer(member.object());
            let (name, index) = self.member_key(member);
            let (target_ty, optional) =
                self.access(receiver, name.as_deref(), index, target.span(), true);
            let path = self.member_path(member);
            let current = path
                .as_ref()
                .and_then(|path| self.flow.get(path))
                .copied()
                .unwrap_or_else(|| {
                    self.access(receiver, name.as_deref(), index, target.span(), false)
                        .0
                });
            return Place {
                current,
                target: target_ty,
                optional,
                path,
            };
        }
        Place {
            current: INVALID,
            target: INVALID,
            optional: false,
            path: None,
        }
    }

    fn store(&mut self, place: Place, ty: TyId, span: Span, fresh: bool) {
        let rejects_undefined = place.optional
            && self.types.members(ty).contains(&UNDEFINED)
            && !self.types.is_assignable(UNDEFINED, place.target);
        let expected = self.types.optional(Field {
            optional: place.optional,
            ..Field::required(place.target)
        });
        if rejects_undefined {
            self.error(
                span,
                2412,
                "Cannot assign undefined with exactOptionalPropertyTypes.",
            );
        } else {
            self.expect(ty, expected, span, fresh);
        }
        let current = self.assignment_type(ty, place.target);
        self.write_path(place.path, current);
    }

    pub(super) fn assignment_type(&mut self, value: TyId, declared: TyId) -> TyId {
        if matches!(self.types.get(declared), Ty::Union(_)) {
            let members = self
                .types
                .members(declared)
                .into_iter()
                .filter(|&member| self.types.overlap(value, member))
                .collect::<Vec<_>>();
            self.types.union(members)
        } else {
            declared
        }
    }

    pub(super) fn rest_array(&mut self, id: TyId, from: usize, span: Span) -> TyId {
        if let Ty::Tuple(fields, _) = self.types.get(id) {
            let rest = fields.get(from..).unwrap_or_default().to_vec();
            self.types.add(Ty::Tuple(rest, false))
        } else {
            let item = self.iterable(id, span);
            self.types.add(Ty::Array(item, false))
        }
    }

    pub(super) fn rest_object(&mut self, id: TyId, remove: &[String], span: Span) -> TyId {
        let mut rest = Object::default();
        self.spread_object(&mut rest, id, span);
        rest.fields.retain(|key, _| !remove.contains(key));
        self.types.add(Ty::Object(rest))
    }

    fn destructuring_source(&mut self, source: &Expression<'a>, widen: bool) -> TyId {
        if let Expression::ArrayExpression(array) = source.without_parentheses()
            && array
                .elements
                .iter()
                .all(|elem| elem.as_expression().is_some())
        {
            let fields = array
                .elements
                .iter()
                .filter_map(|elem| elem.as_expression())
                .map(|expr| {
                    let ty = self.infer(expr);
                    Field::required(if widen { self.types.widen(ty) } else { ty })
                })
                .collect();
            self.types.add(Ty::Tuple(fields, false))
        } else {
            self.infer(source)
        }
    }

    fn assignment(&mut self, node: &AssignmentExpression<'a>) -> TyId {
        if node.left.as_assignment_target_pattern().is_some() {
            let actual = if matches!(node.left, AssignmentTarget::ArrayAssignmentTarget(_)) {
                self.destructuring_source(&node.right, false)
            } else {
                self.infer(&node.right)
            };
            self.assign_pattern(&node.left, actual);
            return actual;
        }
        let place = self.place(&node.left);
        if let Some(operator) = node.operator.to_logical_operator() {
            let initial = self.flow.clone();
            let kept = self.left_assignment_value(place.current, operator);
            let path = place.path.clone();
            let written = self.expression(&node.right, Some(place.target));
            let next = self.assignment_type(written, place.target);
            self.store(
                place,
                written,
                node.span,
                matches!(
                    node.right.without_parentheses(),
                    Expression::ObjectExpression(_)
                ),
            );
            let modified = self.take_flow();
            self.flow = self.merge(initial, &modified);
            let result = self.types.union([kept, next]);
            self.write_path(path, result);
            return result;
        }
        let ty = match node.operator {
            AssignmentOperator::Assign => self.expression(&node.right, Some(place.target)),
            AssignmentOperator::Addition => {
                let rhs = self.infer(&node.right);
                self.addition(place.current, rhs, node.span)
            }
            _ => {
                let rhs = self.infer(&node.right);
                self.expect(place.current, NUMBER, node.span, false);
                self.expect(rhs, NUMBER, node.span, false);
                NUMBER
            }
        };
        self.store(
            place,
            ty,
            node.span,
            matches!(
                node.right.without_parentheses(),
                Expression::ObjectExpression(_)
            ),
        );
        ty
    }

    pub(super) fn assign_pattern(&mut self, target: &AssignmentTarget<'a>, ty: TyId) {
        match target {
            AssignmentTarget::ArrayAssignmentTarget(node) => {
                for (index, element) in node.elements.iter().enumerate() {
                    if let Some(element) = element {
                        let value = self.read_index(ty, index, element.span());
                        self.assign_default(element, value);
                    }
                }
                if let Some(rest) = &node.rest {
                    let value = self.rest_array(ty, node.elements.len(), rest.span);
                    self.assign_pattern(&rest.target, value);
                }
            }
            AssignmentTarget::ObjectAssignmentTarget(node) => {
                let mut removed = Vec::new();
                for property in &node.properties {
                    match property {
                        AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(p) => {
                            let name = p.binding.name.as_str();
                            let value = self.read_key(ty, name, p.span);
                            let value = self.default_value(value, p.init.as_ref());
                            if let Some(binding) = self.lookup(name) {
                                if !binding.mutable {
                                    self.error(p.span, 2588, "Cannot assign to a constant.");
                                }
                                let path = PathKey {
                                    root: binding.id,
                                    fields: Vec::new(),
                                };
                                let place = Place {
                                    current: self.value(binding),
                                    target: binding.declared,
                                    optional: false,
                                    path: Some(path),
                                };
                                self.store(place, value, p.span, false);
                            }
                            removed.push(name.to_owned());
                        }
                        AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => {
                            if let Some(name) =
                                p.name.static_name().and_then(|name| name.into_cow_str())
                            {
                                let value = self.read_key(ty, &name, p.span);
                                self.assign_default(&p.binding, value);
                                removed.push(name.into_owned());
                            }
                        }
                    }
                }
                if let Some(rest) = &node.rest {
                    let value = self.rest_object(ty, &removed, rest.span);
                    self.assign_pattern(&rest.target, value);
                }
            }
            _ => {
                let place = self.place(target);
                self.store(place, ty, target.span(), false);
            }
        }
    }

    fn assign_default(&mut self, target: &AssignmentTargetMaybeDefault<'a>, ty: TyId) {
        if let AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(default) = target {
            let ty = self.default_value(ty, Some(&default.init));
            self.assign_pattern(&default.binding, ty);
        } else {
            self.assign_pattern(target.to_assignment_target(), ty);
        }
    }

    pub(super) fn default_value(&mut self, ty: TyId, init: Option<&Expression<'a>>) -> TyId {
        let Some(init) = init else {
            return ty;
        };
        let base = self.types.without(ty, |_, id| id == UNDEFINED);
        let fallback = self.expression(init, (base != NEVER).then_some(base));
        if self.types.is_assignable(fallback, base) {
            base
        } else {
            self.types.union([base, fallback])
        }
    }

    fn update(&mut self, node: &UpdateExpression<'a>) -> TyId {
        let place = self.place(node.argument.as_assignment_target());
        self.expect(place.current, NUMBER, node.span, false);
        self.expect(NUMBER, place.target, node.span, false);
        self.write_path(place.path, NUMBER);
        NUMBER
    }
}
