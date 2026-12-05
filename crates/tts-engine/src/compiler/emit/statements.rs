use super::*;

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn emit_undef_default(
        &mut self,
        slot: u32,
        init_expr: &'a Expression<'a>,
    ) -> Allowed<()> {
        let prev_span = self.current_span;
        self.current_span = init_expr.span();
        self.emit_ops(&[Op::Load(slot), Op::Undefined, Op::Eq]);
        let keep = self.jump(Op::JumpIfNot);
        self.expression(init_expr)?;
        self.current_span = prev_span;
        self.emit(Op::Store(slot));
        self.land(keep);
        Ok(())
    }

    fn emit_for_step_expr(&mut self, expr: &'a Expression<'a>, err: &str) -> Allowed<()> {
        match expr {
            Expression::AssignmentExpression(assign) => self.assignment(assign),
            Expression::UpdateExpression(upd) => self.update_expression(upd, false),
            other => refuse(other.span(), err),
        }
    }

    fn push_loop_flow(&mut self, label: Option<&'a str>) {
        self.flows.push(Flow {
            label,
            kind: FlowKind::Loop {
                continue_jumps: Vec::new(),
            },
            break_jumps: Vec::new(),
        });
    }

    fn land_continues(&mut self, flow: &Flow<'a>, target: u32) {
        if let FlowKind::Loop { continue_jumps } = &flow.kind {
            for &c in continue_jumps {
                self.land_to(c, target);
            }
        }
    }

    fn land_loop_exit(&mut self, flow: Flow<'a>, back_target: u32, exit: Option<usize>) {
        self.emit(Op::Jump(back_target));
        if let Some(e) = exit {
            self.land(e);
        }
        for b in flow.break_jumps {
            self.land(b);
        }
    }

    pub(super) fn while_statement(
        &mut self,
        repeat: &'a WhileStatement<'a>,
        label: Option<&'a str>,
        stmt_start: u32,
    ) -> Allowed<()> {
        let (again, live_slots) = (self.code.len() as u32, self.slots);
        let inv = self.compile_loop_inv(stmt_start)?;
        self.expression(&repeat.test)?;
        let exit = self.jump(Op::JumpIfNot);
        let body_pc = self.code.len() as u32;
        self.push_loop_flow(label);
        self.block(std::slice::from_ref(&repeat.body))?;
        let flow = self.flows.pop().unwrap();
        self.land_continues(&flow, again);
        self.land_loop_exit(flow, again, Some(exit));
        self.finish_loop_meta(
            (again, Some(exit as u32), body_pc, live_slots, stmt_start),
            LoopKindMeta::While,
            inv,
        );
        Ok(())
    }

    pub(super) fn do_while_statement(
        &mut self,
        repeat: &'a DoWhileStatement<'a>,
        label: Option<&'a str>,
        stmt_start: u32,
    ) -> Allowed<()> {
        let (body_pc, live_slots) = (self.code.len() as u32, self.slots);
        let inv = self.compile_loop_inv(stmt_start)?;
        self.push_loop_flow(label);
        self.block(std::slice::from_ref(&repeat.body))?;
        let flow = self.flows.pop().unwrap();
        self.land_continues(&flow, self.code.len() as u32);
        self.expression(&repeat.test)?;
        let exit = self.jump(Op::JumpIfNot);
        self.land_loop_exit(flow, body_pc, Some(exit));
        self.finish_loop_meta(
            (body_pc, None, body_pc, live_slots, stmt_start),
            LoopKindMeta::DoWhile,
            inv,
        );
        Ok(())
    }

    pub(super) fn for_statement(
        &mut self,
        for_stmt: &'a ForStatement<'a>,
        label: Option<&'a str>,
        stmt_start: u32,
    ) -> Allowed<()> {
        let saved_slots = self.slots;
        let mut init_later = HashSet::new();
        if let Some(ForStatementInit::VariableDeclaration(decl)) = &for_stmt.init {
            for declarator in &decl.declarations {
                collect_pattern_names(&declarator.id, &mut init_later);
            }
        }
        self.push_scope(init_later);
        if let Some(init) = &for_stmt.init {
            let msg =
                "for initialiser must be a const or let declaration, assignment or ++/-- update";
            match init {
                ForStatementInit::VariableDeclaration(decl) => self.declaration(decl)?,
                other => match other.as_expression() {
                    Some(expr) => self.emit_for_step_expr(expr, msg)?,
                    None => return refuse(other.span(), msg),
                },
            }
        }
        let (head, live_slots) = (self.code.len() as u32, self.slots);
        let inv = self.compile_loop_inv(stmt_start)?;
        let exit = if let Some(test) = &for_stmt.test {
            self.expression(test)?;
            Some(self.jump(Op::JumpIfNot))
        } else {
            None
        };
        let body_pc = self.code.len() as u32;
        self.push_loop_flow(label);
        self.block(std::slice::from_ref(&for_stmt.body))?;
        let flow = self.flows.pop().unwrap();
        self.land_continues(&flow, self.code.len() as u32);
        if let Some(upd) = &for_stmt.update {
            self.emit_for_step_expr(upd, "for update must be an assignment or ++/-- update")?;
        }
        self.land_loop_exit(flow, head, exit);
        self.finish_loop_meta(
            (
                head,
                exit.map(|e| e as u32),
                body_pc,
                live_slots,
                stmt_start,
            ),
            LoopKindMeta::For,
            inv,
        );
        self.scopes.pop();
        self.slots = saved_slots;
        Ok(())
    }

    fn validate_rest(
        &self,
        rest: &'a oxc_ast::ast::BindingRestElement<'a>,
        seen: &mut HashSet<&'a str>,
        depth: usize,
    ) -> Allowed<()> {
        if !matches!(&rest.argument, BindingPattern::BindingIdentifier(_)) {
            return refuse(rest.span, "rest destructuring must bind a plain identifier");
        }
        self.validate_pattern(&rest.argument, seen, depth + 1)
    }
    pub(super) fn validate_pattern(
        &self,
        pattern: &'a BindingPattern<'a>,
        seen: &mut HashSet<&'a str>,
        depth: usize,
    ) -> Allowed<()> {
        if depth > MAX_NESTING {
            return too_deep(pattern.span().start as usize);
        }
        match pattern {
            BindingPattern::BindingIdentifier(name) => {
                self.check_local_name(&name.name, name.span)?;
                if !seen.insert(name.name.as_str())
                    || self.scopes.last().is_some_and(|scope| {
                        scope.declared.contains_key(name.name.as_str())
                            || scope.regexes.contains_key(name.name.as_str())
                    })
                {
                    return refuse(
                        name.span,
                        format!("{} is declared twice in one block", name.name),
                    );
                }
                Ok(())
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    if prop.computed {
                        return refuse(prop.span, "computed keys in destructuring are not allowed");
                    }
                    let Some((key, span)) = allow::static_key(&prop.key) else {
                        return refuse(
                            prop.span,
                            "expected an identifier or quoted destructuring key",
                        );
                    };
                    allow::property(span, key)?;
                    self.validate_pattern(&prop.value, seen, depth + 1)?;
                }
                if let Some(rest) = &obj.rest {
                    self.validate_rest(rest, seen, depth)?;
                }
                Ok(())
            }
            BindingPattern::ArrayPattern(arr) => {
                for elem in &arr.elements {
                    let Some(inner) = elem else {
                        return refuse(arr.span, "holes in array destructuring are not allowed");
                    };
                    self.validate_pattern(inner, seen, depth + 1)?;
                }
                if let Some(rest) = &arr.rest {
                    self.validate_rest(rest, seen, depth)?;
                }
                Ok(())
            }
            BindingPattern::AssignmentPattern(assign) => {
                self.validate_pattern(&assign.left, seen, depth + 1)
            }
        }
    }

    pub(super) fn emit_pattern_bind(
        &mut self,
        pattern: &'a BindingPattern<'a>,
        constant: bool,
    ) -> Allowed<()> {
        match pattern {
            BindingPattern::BindingIdentifier(name) => {
                let slot = self.declare(name.name.as_str(), constant);
                self.emit(Op::Store(slot));
            }
            BindingPattern::ObjectPattern(obj) => {
                if obj.properties.is_empty() && obj.rest.is_none() {
                    self.emit_ops(&[Op::Receiver, Op::Pop]);
                    return Ok(());
                }
                let tmp = self.emit_store_scratch();
                let mut omitted: Vec<&'a str> = Vec::new();
                for prop in &obj.properties {
                    let Some((kname, _)) = allow::static_key(&prop.key) else {
                        return refuse(
                            prop.span,
                            "expected an identifier or quoted destructuring key",
                        );
                    };
                    if obj.rest.is_some() && !omitted.contains(&kname) {
                        omitted.push(kname);
                    }
                    self.emit(Op::Load(tmp));
                    let op = match kname {
                        "length" => Op::Length,
                        "size" => Op::Size,
                        other => Op::Get(self.intern(other)),
                    };
                    self.emit(op);
                    self.emit_pattern_bind(&prop.value, constant)?;
                }
                if let Some(rest) = &obj.rest {
                    self.emit(Op::Load(tmp));
                    for kname in &omitted {
                        self.emit_text_str(kname);
                    }
                    self.emit_ops(&[
                        Op::Array(omitted.len() as u32),
                        Op::Builtin(Builtin::ObjOmit, 1),
                    ]);
                    self.emit_pattern_bind(&rest.argument, constant)?;
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                let tmp = self.emit_store_scratch();
                if arr.elements.is_empty() {
                    if let Some(rest) = &arr.rest {
                        self.emit_ops(&[
                            Op::Array(0),
                            Op::Load(tmp),
                            Op::Builtin(Builtin::ArrSpread, 1),
                        ]);
                        self.emit_pattern_bind(&rest.argument, constant)?;
                    } else {
                        self.emit(Op::Load(tmp));
                        self.emit_number(0.0);
                        self.emit_ops(&[Op::Index, Op::Pop]);
                    }
                    return Ok(());
                }
                for (idx, elem) in arr.elements.iter().enumerate() {
                    let inner = elem.as_ref().expect("invariant: validated non-hole");
                    self.emit(Op::Load(tmp));
                    self.emit_number(idx as f64);
                    self.emit(Op::Index);
                    self.emit_pattern_bind(inner, constant)?;
                }
                if let Some(rest) = &arr.rest {
                    self.emit(Op::Load(tmp));
                    self.emit_number(arr.elements.len() as f64);
                    self.emit(Op::Builtin(Builtin::Slice, 1));
                    self.emit_pattern_bind(&rest.argument, constant)?;
                }
            }
            BindingPattern::AssignmentPattern(assign) => {
                let val_slot = self.emit_store_scratch();
                self.emit_undef_default(val_slot, &assign.right)?;
                self.emit(Op::Load(val_slot));
                self.emit_pattern_bind(&assign.left, constant)?;
            }
        }
        Ok(())
    }

    pub(super) fn declaration(&mut self, declaration: &'a VariableDeclaration<'a>) -> Allowed<()> {
        let constant = allow::decl_is_const(declaration.kind, declaration.span)?;
        let [declarator] = declaration.declarations.as_slice() else {
            return refuse(
                declaration.span,
                "two names in one declaration are not allowed",
            );
        };
        if declaration.declare || declarator.definite {
            return refuse(
                declaration.span,
                "declare and definite declarations are not allowed",
            );
        }
        self.validate_pattern(&declarator.id, &mut HashSet::new(), 0)?;
        let Some(initialiser) = &declarator.init else {
            return refuse(
                declarator.span,
                "a declaration without an initialiser is not allowed",
            );
        };
        let mut init_unwrapped = initialiser;
        while let Expression::ParenthesizedExpression(p) = init_unwrapped {
            init_unwrapped = &p.expression;
        }
        if constant
            && let BindingPattern::BindingIdentifier(id) = &declarator.id
            && let Expression::RegExpLiteral(re) = init_unwrapped
        {
            if !allow::is_regexp_annotation(&declarator.type_annotation) {
                self.check_annotation(&declarator.type_annotation)?;
            }
            let (spec, has_g) = allow::regex_const(re)?;
            if let Some(scope) = self.scopes.last_mut() {
                scope.regexes.insert(id.name.as_str(), (spec, has_g));
            }
            return Ok(());
        }
        if self.test_async
            && constant
            && let BindingPattern::BindingIdentifier(id) = &declarator.id
            && let Expression::ObjectExpression(object) = init_unwrapped
            && self.declare_test_mock(id.name.as_str(), object)?
        {
            return Ok(());
        }
        self.check_annotation(&declarator.type_annotation)?;
        if self.allow_await
            && let Expression::AwaitExpression(aw) = initialiser
        {
            self.emit_await_suspend(aw)?;
            self.emit(Op::Load(cps::SLOT_ANS));
        } else {
            self.expression(initialiser)?;
        }
        self.emit_pattern_bind(&declarator.id, constant)
    }

    pub(super) fn for_of(
        &mut self,
        for_of: &'a ForOfStatement<'a>,
        label: Option<&'a str>,
        stmt_start: u32,
    ) -> Allowed<()> {
        if for_of.r#await {
            return refuse(for_of.span, "for await ... of is not allowed");
        }
        let ForStatementLeft::VariableDeclaration(decl) = &for_of.left else {
            return refuse(
                for_of.left.span(),
                "for ... of requires a const or let declaration",
            );
        };
        let constant = allow::decl_is_const(decl.kind, decl.span)?;
        let [declarator] = decl.declarations.as_slice() else {
            return refuse(decl.span, "for ... of requires a single binding");
        };
        if decl.declare || declarator.definite || declarator.init.is_some() {
            return refuse(declarator.span, "invalid for ... of binding");
        }
        self.check_annotation(&declarator.type_annotation)?;

        let saved_slots = self.slots;
        if !self.try_emit_map_iter_entries(&for_of.right)? {
            self.expression(&for_of.right)?;
            self.emit(Op::Builtin(Builtin::MapEntries, 0));
        }
        let items_slot = self.emit_store_scratch();
        let idx_slot = self.emit_num_scratch(0.0);

        let (head, live_slots) = (self.code.len() as u32, self.slots);
        let inv = self.compile_loop_inv(stmt_start)?;
        self.emit_ops(&[Op::Load(idx_slot), Op::Load(items_slot), Op::Length, Op::Lt]);
        let exit = self.jump(Op::JumpIfNot);
        let body_pc = self.code.len() as u32;

        let iter_slots = self.slots;
        let body_stmts = match &for_of.body {
            Statement::BlockStatement(b) => b.body.as_slice(),
            single => std::slice::from_ref(single),
        };
        let mut body_later = declared_in(body_stmts);
        collect_pattern_names(&declarator.id, &mut body_later);
        self.push_scope(body_later);
        self.validate_pattern(&declarator.id, &mut HashSet::new(), 0)?;
        self.emit_ops(&[Op::Load(items_slot), Op::Load(idx_slot), Op::Index]);
        self.emit_pattern_bind(&declarator.id, constant)?;

        self.push_loop_flow(label);
        for stmt in body_stmts {
            self.statement(stmt)?;
        }
        let flow = self.flows.pop().unwrap();
        self.scopes.pop();
        self.slots = iter_slots;

        self.land_continues(&flow, self.code.len() as u32);
        self.emit_inc_slot(idx_slot);
        self.land_loop_exit(flow, head, Some(exit));
        self.finish_loop_meta(
            (head, Some(exit as u32), body_pc, live_slots, stmt_start),
            LoopKindMeta::ForOf {
                idx_slot,
                items_slot,
            },
            inv,
        );
        self.slots = saved_slots;
        Ok(())
    }

    pub(super) fn switch_statement(&mut self, sw: &'a SwitchStatement<'a>) -> Allowed<()> {
        let saved_slots = self.slots;
        let mut all_later = HashSet::new();
        for case in &sw.cases {
            all_later.extend(declared_in(&case.consequent));
        }
        self.expression(&sw.discriminant)?;
        let disc_slot = self.emit_store_scratch();
        self.push_scope(all_later);

        let mut case_hits = Vec::with_capacity(sw.cases.len());
        let mut default_idx = None;
        for (idx, case) in sw.cases.iter().enumerate() {
            match &case.test {
                Some(test_expr) => {
                    self.emit(Op::Load(disc_slot));
                    self.expression(test_expr)?;
                    self.emit(Op::Ne);
                    case_hits.push(Some(self.jump(Op::JumpIfNot)));
                }
                None => {
                    if default_idx.is_some() {
                        return refuse(case.span, "a switch may have at most one default clause");
                    }
                    default_idx = Some(idx);
                    case_hits.push(None);
                }
            }
        }
        let unmatched = self.jump(Op::Jump);

        self.flows.push(Flow {
            label: None,
            kind: FlowKind::Switch,
            break_jumps: Vec::new(),
        });
        for (idx, case) in sw.cases.iter().enumerate() {
            self.land(case_hits[idx].unwrap_or(unmatched));
            for stmt in &case.consequent {
                self.statement(stmt)?;
            }
        }
        let flow = self.flows.pop().unwrap();
        if default_idx.is_none() {
            self.land(unmatched);
        }
        for b in flow.break_jumps {
            self.land(b);
        }
        self.scopes.pop();
        self.slots = saved_slots;
        Ok(())
    }
}
