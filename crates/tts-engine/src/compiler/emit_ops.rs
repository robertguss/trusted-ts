use oxc_ast::ast::{
    Argument, ArrayExpression, ArrayExpressionElement, CallExpression, ChainElement,
    ChainExpression, ComputedMemberExpression, Expression, IdentifierReference, ObjectExpression,
    ObjectPropertyKind, StaticMemberExpression, TemplateLiteral,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};

use super::allow::{self, Allowed, PrimConst, refuse, refuse_kind, refuse_operator};
use super::emit::Emitter;
use tts_kernel::bytecode::{Builtin, Op};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MapIterKind {
    Keys,
    Values,
    Entries,
}

fn method_builtin(name: &str) -> Option<(Builtin, usize, usize)> {
    Some(match name {
        "pop" => (Builtin::Pop, 0, 0),
        "shift" => (Builtin::ArrShift, 0, 0),
        "unshift" => (Builtin::ArrUnshift, 1, 1),
        "reverse" => (Builtin::ArrReverse, 0, 0),
        "join" => (Builtin::ArrJoin, 0, 1),
        "concat" => (Builtin::ArrConcat, 1, 1),
        "flat" => (Builtin::ArrFlat, 0, 1),
        "toReversed" => (Builtin::ArrToReversed, 0, 0),
        "with" => (Builtin::ArrWith, 2, 2),
        "at" => (Builtin::At, 1, 1),
        "slice" => (Builtin::Slice, 0, 2),
        "indexOf" => (Builtin::IndexOf, 1, 2),
        "lastIndexOf" => (Builtin::LastIndexOf, 1, 2),
        "includes" => (Builtin::Includes, 1, 2),
        "startsWith" => (Builtin::StartsWith, 1, 2),
        "endsWith" => (Builtin::EndsWith, 1, 2),
        "charAt" => (Builtin::StrCharAt, 1, 1),
        "charCodeAt" => (Builtin::CharCodeAt, 1, 1),
        "codePointAt" => (Builtin::StrCodePointAt, 1, 1),
        "substring" => (Builtin::StrSubstring, 1, 2),
        "trim" => (Builtin::Trim, 0, 0),
        "trimStart" => (Builtin::TrimStart, 0, 0),
        "trimEnd" => (Builtin::TrimEnd, 0, 0),
        "toLowerCase" => (Builtin::ToLowerCase, 0, 0),
        "toUpperCase" => (Builtin::ToUpperCase, 0, 0),
        "split" => (Builtin::Split, 1, 2),
        "replace" => (Builtin::Replace, 2, 2),
        "replaceAll" => (Builtin::ReplaceAll, 2, 2),
        "padStart" => (Builtin::PadStart, 1, 2),
        "padEnd" => (Builtin::PadEnd, 1, 2),
        "repeat" => (Builtin::Repeat, 1, 1),
        "get" => (Builtin::MapGet, 1, 1),
        "set" => (Builtin::MapSet, 2, 2),
        "has" => (Builtin::MapHas, 1, 1),
        "delete" => (Builtin::MapDelete, 1, 1),
        "clear" => (Builtin::MapClear, 0, 0),
        _ => return None,
    })
}

fn is_method_only_property(name: &str) -> bool {
    !matches!(name, "get" | "set" | "has" | "delete" | "clear")
        && (method_builtin(name).is_some()
            || super::emit_hof::HofKind::parse(name).is_some()
            || matches!(name, "toSorted" | "sort" | "fill"))
}

fn recv_namespace_builtin(ns: &str, prop: &str) -> Option<(Builtin, u8)> {
    Some(match (ns, prop) {
        ("Math", "sqrt") => (Builtin::MathSqrt, 0),
        ("Math", "sign") => (Builtin::MathSign, 0),
        ("Math", "clz32") => (Builtin::MathClz32, 0),
        ("Math", "pow") => (Builtin::Pow, 1),
        ("Math", "imul") => (Builtin::MathImul, 1),
        ("String", "fromCodePoint") => (Builtin::StrFromCodePoint, 0),
        ("Object", "assign") => (Builtin::ObjAssign, 1),
        ("Object", "is") => (Builtin::ObjIs, 1),
        _ => return None,
    })
}

fn namespace_const(ns: &str, prop: &str) -> Option<f64> {
    Some(match (ns, prop) {
        ("Math", "PI") => std::f64::consts::PI,
        ("Math", "E") => std::f64::consts::E,
        ("Math", "LN2") => std::f64::consts::LN_2,
        ("Math", "LN10") => std::f64::consts::LN_10,
        ("Math", "SQRT2") => std::f64::consts::SQRT_2,
        ("Number", "MAX_SAFE_INTEGER") => 9_007_199_254_740_991.0,
        ("Number", "MIN_SAFE_INTEGER") => -9_007_199_254_740_991.0,
        ("Number", "EPSILON") => f64::EPSILON,
        ("Number", "POSITIVE_INFINITY") => f64::INFINITY,
        ("Number", "NEGATIVE_INFINITY") => f64::NEG_INFINITY,
        ("Number", "NaN") => f64::NAN,
        _ => return None,
    })
}

fn global_builtin(name: &str) -> Option<(Builtin, usize, usize)> {
    Some(match name {
        "parseInt" => (Builtin::ParseInt, 1, 2),
        "parseFloat" => (Builtin::ParseFloat, 1, 1),
        _ => return None,
    })
}

fn namespace_builtin(ns: &str, prop: &str) -> Option<(Builtin, usize, usize)> {
    Some(match (ns, prop) {
        ("Array", "isArray") => (Builtin::ArrIsArray, 1, 1),
        ("String", "fromCharCode") => (Builtin::StrFromCharCode, 1, 1),
        ("Math", "floor") => (Builtin::MathFloor, 1, 1),
        ("Math", "ceil") => (Builtin::MathCeil, 1, 1),
        ("Math", "round") => (Builtin::MathRound, 1, 1),
        ("Math", "trunc") => (Builtin::MathTrunc, 1, 1),
        ("Math", "abs") => (Builtin::MathAbs, 1, 1),
        ("Math", "min") => (Builtin::MathMin, 2, 2),
        ("Math", "max") => (Builtin::MathMax, 2, 2),
        ("Number", "isFinite") => (Builtin::NumIsFinite, 1, 1),
        ("Number", "isNaN") => (Builtin::NumIsNaN, 1, 1),
        ("Number", "isInteger") => (Builtin::NumIsInteger, 1, 1),
        ("Number", "isSafeInteger") => (Builtin::NumIsSafeInteger, 1, 1),
        ("Object", "keys") => (Builtin::ObjKeys, 1, 1),
        ("Object", "values") => (Builtin::ObjValues, 1, 1),
        ("Object", "entries") => (Builtin::ObjEntries, 1, 1),
        ("Object", "fromEntries") => (Builtin::ObjFromEntries, 1, 1),
        ("Object", "hasOwn") => (Builtin::ObjHasOwn, 2, 2),
        ("JSON", "stringify") => (Builtin::JsonStringify, 1, 1),
        ("JSON", "parse") => (Builtin::JsonParse, 1, 1),
        _ => return None,
    })
}

impl<'a> Emitter<'a, '_, '_> {
    fn is_unshadowed_global(&self, name: &str, span: Span) -> Allowed<bool> {
        Ok(self.caps_name != Some(name)
            && self.resolve(name, span)?.is_none()
            && !self.context.consts.contains_key(name)
            && !self.context.functions.contains_key(name))
    }

    fn unshadowed_ns(&self, expr: &'a Expression<'a>) -> Allowed<Option<&'a str>> {
        if let Expression::Identifier(id) = expr
            && matches!(
                id.name.as_str(),
                "Array" | "String" | "Math" | "Number" | "Object" | "JSON"
            )
            && self.is_unshadowed_global(id.name.as_str(), id.span)?
        {
            return Ok(Some(id.name.as_str()));
        }
        Ok(None)
    }

    pub(super) fn emit_is_nullish(&mut self, slot: u32) {
        self.emit(Op::Load(slot));
        self.emit(Op::Null);
        self.emit(Op::Eq);
        let is_null = self.jump(Op::Or);
        self.emit(Op::Load(slot));
        self.emit(Op::Undefined);
        self.emit(Op::Eq);
        self.land(is_null);
    }

    fn check_argc(
        span: Span,
        label: &str,
        argc: usize,
        min_args: usize,
        max_args: usize,
    ) -> Allowed<()> {
        if argc < min_args || argc > max_args {
            return refuse(
                span,
                format!("{label} takes between {min_args} and {max_args} arguments"),
            );
        }
        Ok(())
    }

    fn argument(&mut self, argument: &'a Argument<'a>) -> Allowed<()> {
        match argument.as_expression() {
            Some(expression) => self.expression(expression),
            None => refuse_kind(argument),
        }
    }

    fn emit_method_after_receiver(
        &mut self,
        call_span: Span,
        callee_span: Span,
        method_name: &str,
        arguments: &'a [Argument<'a>],
    ) -> Allowed<()> {
        if let Some(hof) = super::emit_hof::HofKind::parse(method_name) {
            return self.emit_array_hof(call_span, hof, arguments);
        }
        if matches!(method_name, "toSorted" | "sort") {
            let in_place = method_name == "sort";
            return match arguments {
                [] => {
                    self.emit(Op::Receiver);
                    let b = if in_place {
                        Builtin::ArrSort
                    } else {
                        Builtin::ArrToSorted
                    };
                    self.emit(Op::Builtin(b, 0));
                    Ok(())
                }
                [arg] => self.emit_array_sort(call_span, method_name, in_place, arg),
                _ => refuse(call_span, format!("{method_name} takes at most 1 argument")),
            };
        }
        for argument in arguments {
            if argument.as_expression().is_none() {
                return refuse_kind(argument);
            }
        }
        if method_name == "push" {
            let [argument] = arguments else {
                return refuse(call_span, "push takes exactly one argument");
            };
            self.emit(Op::Receiver);
            self.argument(argument)?;
            self.emit(Op::Push);
            return Ok(());
        }
        if method_name == "fill" {
            Self::check_argc(call_span, "fill", arguments.len(), 1, 3)?;
            self.emit(Op::Receiver);
            self.argument(&arguments[0])?;
            for idx in 1..=2 {
                match arguments.get(idx) {
                    Some(arg) => self.argument(arg)?,
                    None => self.emit(Op::Undefined),
                }
            }
            self.emit(Op::Array(2));
            self.emit(Op::Builtin(Builtin::ArrFill, 2));
            return Ok(());
        }
        let Some((builtin, min_args, max_args)) = method_builtin(method_name) else {
            return refuse(
                callee_span,
                "only a declared function or built-in method may be called",
            );
        };
        let argc = arguments.len();
        Self::check_argc(call_span, method_name, argc, min_args, max_args)?;
        self.emit(Op::Receiver);
        for argument in arguments {
            self.argument(argument)?;
        }
        self.emit(Op::Builtin(builtin, argc as u8));
        Ok(())
    }

    fn emit_undef_builtin_call(
        &mut self,
        span: Span,
        label: &str,
        builtin: Builtin,
        bounds: (usize, usize),
        arguments: &'a [Argument<'a>],
    ) -> Allowed<()> {
        let argc = arguments.len();
        Self::check_argc(span, label, argc, bounds.0, bounds.1)?;
        self.emit(Op::Undefined);
        for argument in arguments {
            self.argument(argument)?;
        }
        self.emit(Op::Builtin(builtin, argc as u8));
        Ok(())
    }

    fn call(&mut self, call: &'a CallExpression<'a>) -> Allowed<()> {
        if call.optional || call.type_arguments.is_some() {
            return refuse(
                call.span,
                "optional calls and type arguments are not allowed",
            );
        }
        for argument in &call.arguments {
            if argument.as_expression().is_none() {
                return refuse_kind(argument);
            }
        }
        match &call.callee {
            Expression::Identifier(name) => {
                if self.resolve(name.name.as_str(), name.span)?.is_some()
                    || self.context.consts.contains_key(name.name.as_str())
                {
                    return refuse(
                        name.span,
                        "only a declared function or built-in method may be called",
                    );
                }
                if let Some(&(callee, params)) = self.context.functions.get(name.name.as_str()) {
                    for (at, argument) in call.arguments.iter().enumerate() {
                        self.argument(argument)?;
                        if at as u32 >= params {
                            self.emit(Op::Pop);
                        }
                    }
                    for _ in call.arguments.len() as u32..params {
                        self.emit(Op::Undefined);
                    }
                    self.emit(Op::Call(callee));
                    return Ok(());
                }
                if let Some((builtin, min_args, max_args)) = global_builtin(name.name.as_str()) {
                    return self.emit_undef_builtin_call(
                        call.span,
                        &name.name,
                        builtin,
                        (min_args, max_args),
                        &call.arguments,
                    );
                }
                refuse(
                    name.span,
                    format!("{} is not a declared function", name.name),
                )
            }
            Expression::StaticMemberExpression(member) if !member.optional => {
                if let Some(ns) = self.unshadowed_ns(&member.object)? {
                    let prop = member.property.name.as_str();
                    let label = format!("{ns}.{prop}");
                    if let Some((b, extra_argc)) = recv_namespace_builtin(ns, prop) {
                        let req = 1 + usize::from(extra_argc);
                        Self::check_argc(call.span, &label, call.arguments.len(), req, req)?;
                        for argument in &call.arguments {
                            self.argument(argument)?;
                        }
                        self.emit(Op::Builtin(b, extra_argc));
                        return Ok(());
                    }
                    let Some((builtin, min_args, max_args)) = namespace_builtin(ns, prop) else {
                        return refuse(
                            call.callee.span(),
                            format!("{label} is not an allowed built-in call"),
                        );
                    };
                    return self.emit_undef_builtin_call(
                        call.span,
                        &label,
                        builtin,
                        (min_args, max_args),
                        &call.arguments,
                    );
                }
                self.expression(&member.object)?;
                self.emit_method_after_receiver(
                    call.span,
                    call.callee.span(),
                    member.property.name.as_str(),
                    &call.arguments,
                )
            }
            other => refuse(
                other.span(),
                "only a declared function or built-in method may be called",
            ),
        }
    }

    fn emit_optional_guard(&mut self, short_jumps: &mut Vec<usize>) {
        let tmp = self.scratch_slot();
        self.emit(Op::Store(tmp));
        self.emit_is_nullish(tmp);
        self.emit(Op::Not);
        let sc = self.jump(Op::JumpIfNot);
        short_jumps.push(sc);
        self.emit(Op::Load(tmp));
    }

    fn emit_static_read_after_receiver(
        &mut self,
        member: &'a StaticMemberExpression<'a>,
    ) -> Allowed<()> {
        let prop = member.property.name.as_str();
        if prop == "length" {
            self.emit(Op::Length);
            return Ok(());
        }
        if prop == "size" {
            self.emit(Op::Size);
            return Ok(());
        }
        if prop == "push" {
            return refuse(
                member.property.span,
                "push may appear only as a call a.push(v)",
            );
        }
        if is_method_only_property(prop) {
            return refuse(
                member.property.span,
                format!("{prop} may appear only as a method call"),
            );
        }
        allow::property(member.property.span, prop)?;
        let key = self.context.names.intern_str(prop);
        self.emit(Op::Get(key));
        Ok(())
    }

    fn emit_chain_static_member(
        &mut self,
        member: &'a StaticMemberExpression<'a>,
        short_jumps: &mut Vec<usize>,
    ) -> Allowed<()> {
        self.emit_chain_spine(&member.object, short_jumps)?;
        if member.optional {
            self.emit_optional_guard(short_jumps);
        }
        self.emit_static_read_after_receiver(member)
    }

    fn emit_chain_computed_member(
        &mut self,
        member: &'a ComputedMemberExpression<'a>,
        short_jumps: &mut Vec<usize>,
    ) -> Allowed<()> {
        self.emit_chain_spine(&member.object, short_jumps)?;
        if member.optional {
            self.emit_optional_guard(short_jumps);
        }
        self.expression(&member.expression)?;
        self.emit(Op::Index);
        Ok(())
    }

    fn emit_chain_call(
        &mut self,
        call: &'a CallExpression<'a>,
        short_jumps: &mut Vec<usize>,
    ) -> Allowed<()> {
        if call.optional || call.type_arguments.is_some() {
            return refuse(
                call.span,
                "optional calls and type arguments are not allowed",
            );
        }
        let Expression::StaticMemberExpression(member) = &call.callee else {
            return refuse(
                call.callee.span(),
                "only a declared function or built-in method may be called",
            );
        };
        if self.unshadowed_ns(&member.object)?.is_some() {
            return refuse(
                call.callee.span(),
                "optional chaining is not allowed on globals",
            );
        }
        self.emit_chain_spine(&member.object, short_jumps)?;
        if member.optional {
            self.emit_optional_guard(short_jumps);
        }
        self.emit_method_after_receiver(
            call.span,
            call.callee.span(),
            member.property.name.as_str(),
            &call.arguments,
        )
    }

    fn emit_chain_spine(
        &mut self,
        expr: &'a Expression<'a>,
        short_jumps: &mut Vec<usize>,
    ) -> Allowed<()> {
        if self.nesting >= allow::MAX_NESTING {
            return allow::too_deep(expr.span().start as usize);
        }
        let prev_span = self.current_span;
        self.current_span = expr.span();
        self.nesting += 1;
        let res = match expr {
            Expression::StaticMemberExpression(m) => self.emit_chain_static_member(m, short_jumps),
            Expression::ComputedMemberExpression(m) => {
                self.emit_chain_computed_member(m, short_jumps)
            }
            Expression::CallExpression(c)
                if matches!(&c.callee, Expression::StaticMemberExpression(_)) =>
            {
                self.emit_chain_call(c, short_jumps)
            }
            other => {
                self.nesting -= 1;
                self.current_span = prev_span;
                return self.expression(other);
            }
        };
        self.nesting -= 1;
        self.current_span = prev_span;
        res
    }

    fn chain_expression(&mut self, chain: &'a ChainExpression<'a>) -> Allowed<()> {
        let saved_slots = self.slots;
        let base_depth = self.depth;
        let mut short_jumps = Vec::new();
        match &chain.expression {
            ChainElement::StaticMemberExpression(m) => {
                self.emit_chain_static_member(m, &mut short_jumps)?;
            }
            ChainElement::ComputedMemberExpression(m) => {
                self.emit_chain_computed_member(m, &mut short_jumps)?;
            }
            ChainElement::CallExpression(c) => {
                self.emit_chain_call(c, &mut short_jumps)?;
            }
            other => return refuse_kind(other),
        }
        if !short_jumps.is_empty() {
            let to_end = self.jump(Op::Jump);
            self.depth = base_depth;
            for sc in short_jumps {
                self.land(sc);
            }
            self.emit(Op::Undefined);
            self.land(to_end);
        }
        self.slots = saved_slots;
        Ok(())
    }

    fn object_expression(&mut self, object: &'a ObjectExpression<'a>) -> Allowed<()> {
        let has_spread = object
            .properties
            .iter()
            .any(|p| matches!(p, ObjectPropertyKind::SpreadProperty(_)));
        let mut seen_written = Vec::new();
        for property in &object.properties {
            if let ObjectPropertyKind::SpreadProperty(_) = property {
                continue;
            }
            let (name, span, _) = allow::key(property)?;
            let key = self.context.names.intern_str(name);
            if seen_written.contains(&key) {
                return refuse(span, format!("the key {name} is repeated"));
            }
            seen_written.push(key);
        }
        if !has_spread {
            for property in &object.properties {
                let (_, _, value) = allow::key(property)?;
                self.expression(value)?;
            }
            let at = self.intern_shape(seen_written);
            self.emit(Op::Object(at));
            return Ok(());
        }
        let saved = self.slots;
        let obj_slot = self.scratch_slot();
        let empty_shape = self.intern_shape(Vec::new());
        self.emit(Op::Object(empty_shape));
        self.emit(Op::Store(obj_slot));
        for property in &object.properties {
            match property {
                ObjectPropertyKind::SpreadProperty(spread) => {
                    self.emit(Op::Load(obj_slot));
                    self.expression(&spread.argument)?;
                    self.emit(Op::Builtin(Builtin::ObjAssign, 1));
                    self.emit(Op::Store(obj_slot));
                }
                plain => {
                    let (name, _, value) = allow::key(plain)?;
                    let key = self.context.names.intern_str(name);
                    self.emit(Op::Load(obj_slot));
                    self.expression(value)?;
                    self.emit(Op::Set(key));
                }
            }
        }
        self.emit(Op::Load(obj_slot));
        self.slots = saved;
        Ok(())
    }

    pub(super) fn try_emit_map_iter_entries(
        &mut self,
        expr: &'a Expression<'a>,
    ) -> Allowed<Option<MapIterKind>> {
        let Expression::CallExpression(call) = expr else {
            return Ok(None);
        };
        let Expression::StaticMemberExpression(member) = &call.callee else {
            return Ok(None);
        };
        let kind = match member.property.name.as_str() {
            "keys" => MapIterKind::Keys,
            "values" => MapIterKind::Values,
            "entries" => MapIterKind::Entries,
            _ => return Ok(None),
        };
        if self.unshadowed_ns(&member.object)?.is_some() {
            return Ok(None);
        }
        if call.optional || call.type_arguments.is_some() || member.optional {
            return refuse(
                call.span,
                "optional calls and type arguments are not allowed",
            );
        }
        if !call.arguments.is_empty() {
            return refuse(
                call.span,
                format!("{} takes 0 arguments", member.property.name),
            );
        }
        let saved = self.slots;
        self.expression(&member.object)?;
        let m_slot = self.scratch_slot();
        self.emit(Op::Store(m_slot));
        self.emit(Op::Load(m_slot));
        self.emit_text_units(Box::from([]));
        self.emit(Op::Builtin(Builtin::MapHas, 1));
        self.emit(Op::Pop);
        self.emit(Op::Load(m_slot));
        self.emit(Op::Builtin(Builtin::MapEntries, 0));
        self.slots = saved;
        Ok(Some(kind))
    }

    fn array_expression(&mut self, array: &'a ArrayExpression<'a>) -> Allowed<()> {
        let has_spread = array
            .elements
            .iter()
            .any(|el| matches!(el, ArrayExpressionElement::SpreadElement(_)));
        if !has_spread {
            for element in &array.elements {
                match element.as_expression() {
                    Some(item) => self.expression(item)?,
                    None => return refuse_kind(element),
                }
            }
            self.emit(Op::Array(array.elements.len() as u32));
            return Ok(());
        }
        for element in &array.elements {
            if !matches!(element, ArrayExpressionElement::SpreadElement(_))
                && element.as_expression().is_none()
            {
                return refuse_kind(element);
            }
        }
        let saved = self.slots;
        let arr_slot = self.scratch_slot();
        self.emit(Op::Array(0));
        self.emit(Op::Store(arr_slot));
        for element in &array.elements {
            match element {
                ArrayExpressionElement::SpreadElement(spread) => {
                    match self.try_emit_map_iter_entries(&spread.argument)? {
                        None => {
                            self.emit(Op::Load(arr_slot));
                            self.expression(&spread.argument)?;
                            self.emit(Op::Builtin(Builtin::ArrSpread, 1));
                            self.emit(Op::Pop);
                        }
                        Some(MapIterKind::Entries) => {
                            let entries_slot = self.scratch_slot();
                            self.emit(Op::Store(entries_slot));
                            self.emit(Op::Load(arr_slot));
                            self.emit(Op::Load(entries_slot));
                            self.emit(Op::Builtin(Builtin::ArrSpread, 1));
                            self.emit(Op::Pop);
                        }
                        Some(kind @ (MapIterKind::Keys | MapIterKind::Values)) => {
                            let loop_saved = self.slots;
                            let entries_slot = self.scratch_slot();
                            self.emit(Op::Store(entries_slot));
                            let i_slot = self.scratch_slot();
                            self.emit_number(0.0);
                            self.emit(Op::Store(i_slot));
                            let head = self.code.len() as u32;
                            let live_slots = self.slots;
                            self.emit(Op::Load(i_slot));
                            self.emit(Op::Load(entries_slot));
                            self.emit(Op::Length);
                            self.emit(Op::Lt);
                            let exit = self.jump(Op::JumpIfNot);
                            let body_pc = self.code.len() as u32;
                            self.emit(Op::Load(arr_slot));
                            self.emit(Op::Load(entries_slot));
                            self.emit(Op::Load(i_slot));
                            self.emit(Op::Index);
                            self.emit_number(if kind == MapIterKind::Keys { 0.0 } else { 1.0 });
                            self.emit(Op::Index);
                            self.emit(Op::Push);
                            self.emit(Op::Pop);
                            self.emit(Op::Load(i_slot));
                            self.emit_number(1.0);
                            self.emit(Op::Add);
                            self.emit(Op::Store(i_slot));
                            self.emit(Op::Jump(head));
                            self.land(exit);
                            self.finish_loop_meta(
                                head,
                                Some(exit as u32),
                                body_pc,
                                live_slots,
                                super::loop_meta::LoopKindMeta::Hof,
                                spread.span.start,
                                None,
                            );
                            self.slots = loop_saved;
                        }
                    }
                }
                other => {
                    let item = other
                        .as_expression()
                        .expect("invariant: checked expression");
                    self.emit(Op::Load(arr_slot));
                    self.expression(item)?;
                    self.emit(Op::Push);
                    self.emit(Op::Pop);
                }
            }
        }
        self.emit(Op::Load(arr_slot));
        self.slots = saved;
        Ok(())
    }

    pub(super) fn expression(&mut self, expression: &'a Expression<'a>) -> Allowed<()> {
        if self.nesting >= allow::MAX_NESTING {
            return allow::too_deep(expression.span().start as usize);
        }
        let prev_span = self.current_span;
        self.current_span = expression.span();
        self.nesting += 1;
        let result = self.expression_inner(expression);
        self.nesting -= 1;
        self.current_span = prev_span;
        result
    }

    fn expression_inner(&mut self, expression: &'a Expression<'a>) -> Allowed<()> {
        match expression {
            Expression::NumericLiteral(literal) => {
                let value = allow::number(literal)?;
                self.emit_number(value);
            }
            Expression::StringLiteral(literal) => {
                self.emit_text_units(literal.value.encode_utf16().collect());
            }
            Expression::TemplateLiteral(tpl) => self.template_literal(tpl)?,
            Expression::BooleanLiteral(literal) => {
                self.emit(if literal.value { Op::True } else { Op::False })
            }
            Expression::NullLiteral(_) => self.emit(Op::Null),
            Expression::Identifier(name) => self.load(name)?,
            Expression::ObjectExpression(object) => self.object_expression(object)?,
            Expression::ArrayExpression(array) => self.array_expression(array)?,
            Expression::NewExpression(made) => {
                let Expression::Identifier(name) = &made.callee else {
                    return refuse_kind(expression);
                };
                if name.name != "Map" || !self.is_unshadowed_global("Map", name.span)? {
                    return refuse_kind(expression);
                }
                if let Some(targs) = &made.type_arguments {
                    if targs.params.len() != 2 {
                        return refuse(targs.span, "Map requires exactly two type arguments");
                    }
                    allow::type_of(&targs.params[0], &self.context.aliases)?;
                    allow::type_of(&targs.params[1], &self.context.aliases)?;
                    allow::check_no_disallowed_alias(
                        &targs.params[0],
                        &self.context.disallowed_aliases,
                        0,
                    )?;
                    allow::check_no_disallowed_alias(
                        &targs.params[1],
                        &self.context.disallowed_aliases,
                        0,
                    )?;
                }
                match made.arguments.as_slice() {
                    [] => self.emit(Op::NewMap(0)),
                    [arg] => {
                        self.argument(arg)?;
                        self.emit(Op::NewMap(1));
                    }
                    _ => return refuse(made.span, "new Map takes at most one argument"),
                }
            }
            Expression::ChainExpression(chain) => self.chain_expression(chain)?,
            Expression::StaticMemberExpression(member) if !member.optional => {
                if let Some(ns) = self.unshadowed_ns(&member.object)? {
                    let prop = member.property.name.as_str();
                    let Some(val) = namespace_const(ns, prop) else {
                        return refuse(
                            member.span,
                            format!("{ns}.{prop} is not an allowed constant"),
                        );
                    };
                    self.emit_number(val);
                } else {
                    self.expression(&member.object)?;
                    self.emit_static_read_after_receiver(member)?;
                }
            }
            Expression::StaticMemberExpression(member) => {
                let key = self.member(member)?;
                self.emit(Op::Get(key));
            }
            Expression::ComputedMemberExpression(member) if !member.optional => {
                self.expression(&member.object)?;
                self.expression(&member.expression)?;
                self.emit(Op::Index);
            }
            Expression::UpdateExpression(upd) => self.update_expression(upd, true)?,
            Expression::CallExpression(call) => self.call(call)?,
            Expression::UnaryExpression(unary) => {
                if unary.operator == UnaryOperator::Typeof {
                    self.expression(&unary.argument)?;
                    self.emit(Op::Builtin(Builtin::Typeof, 0));
                } else {
                    let op = match unary.operator {
                        UnaryOperator::UnaryNegation => Op::Neg,
                        UnaryOperator::LogicalNot => Op::Not,
                        UnaryOperator::BitwiseNot => Op::Builtin(Builtin::BitNot, 0),
                        other => return refuse_operator(unary.span, other.as_str()),
                    };
                    self.expression(&unary.argument)?;
                    self.emit(op);
                }
            }
            Expression::BinaryExpression(binary) => {
                if binary.operator == BinaryOperator::In {
                    let mut lhs = &binary.left;
                    while let Expression::ParenthesizedExpression(p) = lhs {
                        lhs = &p.expression;
                    }
                    if let Expression::StringLiteral(lit) = lhs
                        && let Some(name) = lit.value.as_str()
                    {
                        allow::property(lit.span, name)?;
                    }
                    self.expression(&binary.left)?;
                    self.expression(&binary.right)?;
                    self.emit(Op::Builtin(Builtin::HasKey, 1));
                    return Ok(());
                }
                let op = match binary.operator {
                    BinaryOperator::Addition => Op::Add,
                    BinaryOperator::Subtraction => Op::Sub,
                    BinaryOperator::Multiplication => Op::Mul,
                    BinaryOperator::Division => Op::Div,
                    BinaryOperator::Remainder => Op::Rem,
                    BinaryOperator::Exponential => Op::Builtin(Builtin::Pow, 1),
                    BinaryOperator::BitwiseAnd => Op::Builtin(Builtin::BitAnd, 1),
                    BinaryOperator::BitwiseOR => Op::Builtin(Builtin::BitOr, 1),
                    BinaryOperator::BitwiseXOR => Op::Builtin(Builtin::BitXor, 1),
                    BinaryOperator::ShiftLeft => Op::Builtin(Builtin::Shl, 1),
                    BinaryOperator::ShiftRight => Op::Builtin(Builtin::Shr, 1),
                    BinaryOperator::ShiftRightZeroFill => Op::Builtin(Builtin::Ushr, 1),
                    BinaryOperator::LessThan => Op::Lt,
                    BinaryOperator::LessEqualThan => Op::Le,
                    BinaryOperator::GreaterThan => Op::Gt,
                    BinaryOperator::GreaterEqualThan => Op::Ge,
                    BinaryOperator::StrictEquality => Op::Eq,
                    BinaryOperator::StrictInequality => Op::Ne,
                    other => return refuse_operator(binary.span, other.as_str()),
                };
                self.expression(&binary.left)?;
                self.expression(&binary.right)?;
                self.emit(op);
            }
            Expression::LogicalExpression(logical) => match logical.operator {
                LogicalOperator::And => {
                    self.expression(&logical.left)?;
                    let skip = self.jump(Op::And);
                    self.expression(&logical.right)?;
                    self.land(skip);
                }
                LogicalOperator::Or => {
                    self.expression(&logical.left)?;
                    let skip = self.jump(Op::Or);
                    self.expression(&logical.right)?;
                    self.land(skip);
                }
                LogicalOperator::Coalesce => {
                    let saved = self.slots;
                    let base_depth = self.depth;
                    self.expression(&logical.left)?;
                    let tmp = self.scratch_slot();
                    self.emit(Op::Store(tmp));
                    self.emit_is_nullish(tmp);
                    let keep_left = self.jump(Op::JumpIfNot);
                    self.expression(&logical.right)?;
                    let to_end = self.jump(Op::Jump);
                    self.depth = base_depth;
                    self.land(keep_left);
                    self.emit(Op::Load(tmp));
                    self.land(to_end);
                    self.slots = saved;
                }
            },
            Expression::ConditionalExpression(cond) => {
                let base_depth = self.depth;
                self.expression(&cond.test)?;
                let to_alt = self.jump(Op::JumpIfNot);
                self.expression(&cond.consequent)?;
                let to_end = self.jump(Op::Jump);
                self.depth = base_depth;
                self.land(to_alt);
                self.expression(&cond.alternate)?;
                self.land(to_end);
            }
            Expression::ParenthesizedExpression(inner) => self.expression(&inner.expression)?,
            Expression::AssignmentExpression(assignment) => {
                return refuse(
                    assignment.span,
                    "an assignment inside an expression is not allowed",
                );
            }
            Expression::AwaitExpression(aw) => {
                return refuse(
                    aw.span,
                    "await is only allowed as a direct statement, const/let initialiser, or local assignment in async handle",
                );
            }
            other => return refuse_kind(other),
        }
        Ok(())
    }

    pub(super) fn member(&mut self, member: &'a StaticMemberExpression<'a>) -> Allowed<u32> {
        if member.optional {
            return refuse(member.span, "optional chaining is not allowed");
        }
        self.expression(&member.object)?;
        allow::property(member.property.span, &member.property.name)?;
        Ok(self.context.names.intern_str(&member.property.name))
    }

    pub(super) fn load(&mut self, name: &IdentifierReference<'a>) -> Allowed<()> {
        let text = name.name.as_str();
        if self.caps_name == Some(text) {
            return refuse(
                name.span,
                format!("the caps parameter {text} may appear only in await {text}.<op>(...)"),
            );
        }
        match self.resolve(text, name.span)? {
            Some(local) => self.emit(Op::Load(local.slot)),
            None if text == "undefined" => self.emit(Op::Undefined),
            None if text == "start" => {
                return refuse(name.span, "a function may not refer to start");
            }
            None if self.context.consts.contains_key(text) => {
                match self.context.consts.get(text).cloned().unwrap() {
                    PrimConst::Number(n) => self.emit_number(n),
                    PrimConst::String(units) => self.emit_text_units(units),
                    PrimConst::Bool(b) => self.emit(if b { Op::True } else { Op::False }),
                    PrimConst::Null => self.emit(Op::Null),
                    PrimConst::Undefined => self.emit(Op::Undefined),
                }
            }
            None if self.context.functions.contains_key(text) => {
                return refuse(name.span, format!("the function {text} is used as a value"));
            }
            None => {
                return refuse(
                    name.span,
                    format!("{text} is not declared (globals are not allowed)"),
                );
            }
        }
        Ok(())
    }

    pub(super) fn template_literal(&mut self, tpl: &'a TemplateLiteral<'a>) -> Allowed<()> {
        for quasi in &tpl.quasis {
            if quasi.value.cooked.is_none() {
                return refuse(quasi.span, "invalid escape sequence in template literal");
            }
        }
        let first: Box<[u16]> = tpl.quasis[0]
            .value
            .cooked
            .as_ref()
            .unwrap()
            .encode_utf16()
            .collect();
        self.emit_text_units(first);
        for (idx, expr) in tpl.expressions.iter().enumerate() {
            self.expression(expr)?;
            self.emit(Op::Add);
            let next_units: Box<[u16]> = tpl.quasis[idx + 1]
                .value
                .cooked
                .as_ref()
                .unwrap()
                .encode_utf16()
                .collect();
            if !next_units.is_empty() {
                self.emit_text_units(next_units);
                self.emit(Op::Add);
            }
        }
        Ok(())
    }
}
