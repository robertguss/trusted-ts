use super::*;

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn into_function(
        self,
        name: impl Into<String>,
        params: u32,
        min_slots: u32,
    ) -> bytecode::Function {
        let slots = self.most_slots.max(min_slots);
        bytecode::Function {
            name: name.into(),
            code: self.code,
            params,
            slots,
            frame: slots + 2 + self.most_depth,
            file: self.context.file_id,
            spans: self.spans,
            handlers: self.handlers,
        }
    }

    pub(super) fn intern(&mut self, name: &str) -> u32 {
        self.context.names.intern_str(name)
    }

    pub(super) fn emit(&mut self, op: Op) {
        let (pops, pushes) =
            bytecode::stack_effect(op, &self.context.program.shapes, &self.context.arity);
        self.depth = self.depth - pops + pushes;
        self.most_depth = self.most_depth.max(self.depth);
        self.code.push(op);
        self.spans
            .push(line_col(self.context.source, self.current_span.start));
    }

    pub(super) fn emit_ops(&mut self, ops: &[Op]) {
        for &op in ops {
            self.emit(op);
        }
    }

    pub(super) fn emit_store_scratch(&mut self) -> u32 {
        let slot = self.scratch_slot();
        self.emit(Op::Store(slot));
        slot
    }

    pub(super) fn emit_num_store(&mut self, value: f64, slot: u32) {
        self.emit_number(value);
        self.emit(Op::Store(slot));
    }

    pub(super) fn emit_num_scratch(&mut self, value: f64) -> u32 {
        self.emit_number(value);
        self.emit_store_scratch()
    }

    pub(super) fn push_scope(&mut self, later: HashSet<&'a str>) {
        self.scopes.push(Scope {
            later,
            ..Scope::default()
        });
    }

    pub(super) fn emit_number(&mut self, value: f64) {
        let at = *self
            .context
            .numbers
            .entry(value.to_bits())
            .or_insert_with(|| {
                let at = self.context.program.numbers.len() as u32;
                self.context.program.numbers.push(value);
                at
            });
        self.emit(Op::Number(at));
    }

    pub(super) fn emit_text_units(&mut self, units: Box<[u16]>) {
        let at = intern_pool(
            &mut self.context.texts,
            &mut self.context.program.texts,
            units,
        );
        self.emit(Op::Text(at));
    }

    pub(super) fn emit_text_str(&mut self, s: &str) {
        self.emit_text_units(s.encode_utf16().collect());
    }

    pub(super) fn intern_shape(&mut self, keys: Vec<u32>) -> u32 {
        intern_pool(
            &mut self.context.shapes,
            &mut self.context.program.shapes,
            keys.into(),
        )
    }

    pub(super) fn jump(&mut self, make: fn(u32) -> Op) -> usize {
        self.emit(make(0));
        self.code.len() - 1
    }

    pub(super) fn land(&mut self, jump: usize) {
        let here = self.code.len() as u32;
        self.land_to(jump, here);
    }

    pub(super) fn land_to(&mut self, jump: usize, target: u32) {
        self.code[jump] = match self.code[jump] {
            Op::JumpIfNot(_) => Op::JumpIfNot(target),
            Op::And(_) => Op::And(target),
            Op::Or(_) => Op::Or(target),
            _ => Op::Jump(target),
        };
    }

    pub(super) fn scratch_slot(&mut self) -> u32 {
        let slot = self.slots;
        self.slots += 1;
        self.most_slots = self.most_slots.max(self.slots);
        slot
    }

    pub(super) fn declare(&mut self, name: &'a str, constant: bool) -> u32 {
        let slot = self.scratch_slot();
        if let Some(scope) = self.scopes.last_mut() {
            scope.declared.insert(name, Local { slot, constant });
        }
        slot
    }

    pub(super) fn lookup_scope(&self, name: &str, span: Span) -> Allowed<ScopeHit<'_>> {
        for scope in self.scopes.iter().rev() {
            if let Some(&local) = scope.declared.get(name) {
                return Ok(Ok(Some(local)));
            }
            if let Some(re) = scope.regexes.get(name) {
                return Ok(Err(re));
            }
            if scope.later.contains(name) {
                return refuse(span, format!("{name} is used before its declaration"));
            }
        }
        Ok(Ok(None))
    }

    pub(super) fn resolve(&self, name: &str, span: Span) -> Allowed<Option<Local>> {
        Ok(self.lookup_scope(name, span)?.ok().flatten())
    }

    pub(super) fn has_local_regex(&self, name: &str) -> bool {
        self.scopes
            .iter()
            .rev()
            .find_map(|s| {
                s.declared
                    .contains_key(name)
                    .then_some(false)
                    .or_else(|| s.regexes.contains_key(name).then_some(true))
            })
            .unwrap_or(false)
    }

    pub(super) fn resolve_regex(
        &self,
        mut expr: &'a Expression<'a>,
    ) -> Allowed<Option<ResolvedRegex>> {
        while let Expression::ParenthesizedExpression(p) = expr {
            expr = &p.expression;
        }
        match expr {
            Expression::RegExpLiteral(re) => {
                let (spec, has_g) = allow::regex_const(re)?;
                Ok(Some((spec, has_g, re.span)))
            }
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                match self.lookup_scope(name, id.span)? {
                    Ok(Some(_)) => Ok(None),
                    Err((spec, has_g)) => Ok(Some((spec.clone(), *has_g, id.span))),
                    Ok(None) => {
                        if self.caps_name != Some(name)
                            && let Some(allow::PrimConst::RegExp { spec, has_g }) =
                                self.context.consts.get(name)
                        {
                            Ok(Some((spec.clone(), *has_g, id.span)))
                        } else {
                            Ok(None)
                        }
                    }
                }
            }
            _ => Ok(None),
        }
    }

    pub(super) fn with_span_nesting(
        &mut self,
        span: Span,
        f: impl FnOnce(&mut Self) -> Allowed<()>,
    ) -> Allowed<()> {
        if self.nesting >= MAX_NESTING {
            return too_deep(span.start as usize);
        }
        let prev_span = self.current_span;
        self.current_span = span;
        self.nesting += 1;
        let result = f(self);
        self.nesting -= 1;
        self.current_span = prev_span;
        result
    }

    pub(super) fn check_local_name(&self, name: &str, span: Span) -> Allowed<()> {
        if self.caps_name == Some(name) {
            return refuse(
                span,
                format!("the caps parameter {name} may not be shadowed"),
            );
        }
        allow::local(name, span, &self.context.functions)
    }

    pub(super) fn emit_inc_slot(&mut self, slot: u32) {
        self.emit(Op::Load(slot));
        self.emit_number(1.0);
        self.emit_ops(&[Op::Add, Op::Store(slot)]);
    }

    pub(super) fn emit_arr_push_slot(&mut self, arr_slot: u32, val_slot: u32) {
        self.emit_ops(&[Op::Load(arr_slot), Op::Load(val_slot), Op::Push, Op::Pop]);
    }

    pub(super) fn check_annotation(
        &self,
        annotation: &Option<oxc_allocator::Box<TSTypeAnnotation>>,
    ) -> Allowed<()> {
        allow::annotation(annotation, &self.context.aliases)?;
        if let Some(ann) = annotation {
            allow::check_no_disallowed_alias(
                &ann.type_annotation,
                &self.context.disallowed_aliases,
                0,
            )?;
        }
        Ok(())
    }
}

fn intern_pool<T: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<T, u32>,
    pool: &mut Vec<T>,
    item: T,
) -> u32 {
    if let Some(&at) = map.get(&item) {
        return at;
    }
    let at = pool.len() as u32;
    pool.push(item.clone());
    map.insert(item, at);
    at
}
