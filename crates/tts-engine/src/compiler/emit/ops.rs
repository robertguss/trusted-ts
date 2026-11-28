use oxc_ast::ast::{
    Argument, ArrayExpression, ArrayExpressionElement, CallExpression, ChainElement,
    ChainExpression, Expression, IdentifierReference, ObjectExpression, ObjectPropertyKind,
    StaticMemberExpression, TemplateLiteral,
};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};

use super::super::check::allow::{self, PrimConst};
use super::super::diag::{Allowed, refuse, refuse_kind, refuse_operator};
use super::Emitter;
use super::hof::HofKind;
use tts_kernel::bytecode::{Builtin, Op};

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
        "isWellFormed" => (Builtin::StrIsWellFormed, 0, 0),
        "toWellFormed" => (Builtin::StrToWellFormed, 0, 0),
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
        "add" => (Builtin::SetAdd, 1, 1),
        "has" => (Builtin::MapHas, 1, 1),
        "delete" => (Builtin::MapDelete, 1, 1),
        "clear" => (Builtin::MapClear, 0, 0),
        _ => return None,
    })
}

fn is_method_only_property(name: &str) -> bool {
    !matches!(name, "get" | "set" | "add" | "has" | "delete" | "clear")
        && (method_builtin(name).is_some()
            || HofKind::parse(name).is_some()
            || matches!(
                name,
                "toSorted" | "sort" | "fill" | "splice" | "toSpliced" | "match"
            ))
}

fn recv_namespace_builtin(ns: &str, prop: &str) -> Option<(Builtin, u8)> {
    Some(match (ns, prop) {
        ("Math", "sqrt") => (Builtin::MathSqrt, 0),
        ("Math", "sign") => (Builtin::MathSign, 0),
        ("Math", "clz32") => (Builtin::MathClz32, 0),
        ("Math", "fround") => (Builtin::MathFround, 0),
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
        ("Number", "MAX_VALUE") => f64::MAX,
        ("Number", "MIN_VALUE") => f64::from_bits(1),
        ("Number", "POSITIVE_INFINITY") => f64::INFINITY,
        ("Number", "NEGATIVE_INFINITY") => f64::NEG_INFINITY,
        ("Number", "NaN") => f64::NAN,
        _ => return None,
    })
}

fn recv_global_builtin(name: &str) -> Option<Builtin> {
    Some(match name {
        "encodeURIComponent" => Builtin::EncodeUriComponent,
        "decodeURIComponent" => Builtin::DecodeUriComponent,
        "btoa" => Builtin::Btoa,
        "atob" => Builtin::Atob,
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
            && !self.has_local_regex(name)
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

    fn emit_if_else(
        &mut self,
        then_fn: impl FnOnce(&mut Self) -> Allowed<()>,
        else_fn: impl FnOnce(&mut Self) -> Allowed<()>,
    ) -> Allowed<()> {
        let to_else = self.jump(Op::JumpIfNot);
        let base_depth = self.depth;
        then_fn(self)?;
        let to_end = self.jump(Op::Jump);
        self.depth = base_depth;
        self.land(to_else);
        else_fn(self)?;
        self.land(to_end);
        Ok(())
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

    fn emit_args(&mut self, arguments: &'a [Argument<'a>]) -> Allowed<()> {
        for argument in arguments {
            self.argument(argument)?;
        }
        Ok(())
    }

    fn emit_checked_builtin(
        &mut self,
        span: Span,
        label: &str,
        recv: Op,
        builtin: Builtin,
        bounds: (usize, usize),
        arguments: &'a [Argument<'a>],
    ) -> Allowed<()> {
        Self::check_argc(span, label, arguments.len(), bounds.0, bounds.1)?;
        self.emit(recv);
        self.emit_args(arguments)?;
        self.emit(Op::Builtin(builtin, arguments.len() as u8));
        Ok(())
    }

    fn emit_method_after_receiver(
        &mut self,
        call_span: Span,
        callee_span: Span,
        method_name: &str,
        arguments: &'a [Argument<'a>],
    ) -> Allowed<()> {
        if let Some(hof) = HofKind::parse(method_name) {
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
        match method_name {
            "push" => {
                let [argument] = arguments else {
                    return refuse(call_span, "push takes exactly one argument");
                };
                self.emit(Op::Receiver);
                self.argument(argument)?;
                self.emit(Op::Push);
                Ok(())
            }
            "fill" => {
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
                Ok(())
            }
            "splice" | "toSpliced" => {
                Self::check_argc(call_span, method_name, arguments.len(), 1, 3)?;
                self.emit(Op::Receiver);
                self.emit_args(arguments)?;
                self.emit(Op::Array((arguments.len() - 1) as u32));
                let b = if method_name == "splice" {
                    Builtin::ArrSplice
                } else {
                    Builtin::ArrToSpliced
                };
                self.emit(Op::Builtin(b, 2));
                Ok(())
            }
            "match" => {
                Self::check_argc(call_span, "match", arguments.len(), 1, 1)?;
                let arg0 = arguments[0].as_expression().expect("checked expression");
                let Some((spec, _, _)) = self.resolve_regex(arg0)? else {
                    return refuse(
                        arg0.span(),
                        "match requires a regular expression literal or const regex binding",
                    );
                };
                self.emit(Op::Receiver);
                self.emit_text_units(spec);
                self.emit(Op::Builtin(Builtin::RegexMatch, 1));
                Ok(())
            }
            "replace" => {
                Self::check_argc(call_span, "replace", arguments.len(), 2, 2)?;
                let arg0 = arguments[0].as_expression().expect("checked expression");
                if let Some((spec, _, _)) = self.resolve_regex(arg0)? {
                    self.emit(Op::Receiver);
                    self.emit_text_units(spec);
                    self.argument(&arguments[1])?;
                    self.emit(Op::Builtin(Builtin::RegexReplace, 2));
                    return Ok(());
                }
                self.emit_checked_builtin(
                    call_span,
                    "replace",
                    Op::Receiver,
                    Builtin::Replace,
                    (2, 2),
                    arguments,
                )
            }
            "split" => {
                if let Some(arg0) = arguments.first().and_then(|a| a.as_expression())
                    && let Some((spec, _, _)) = self.resolve_regex(arg0)?
                {
                    if arguments.len() != 1 {
                        return refuse(
                            call_span,
                            "split with a regular expression takes 1 argument",
                        );
                    }
                    self.emit(Op::Receiver);
                    self.emit_text_units(spec);
                    self.emit(Op::Builtin(Builtin::RegexSplit, 1));
                    return Ok(());
                }
                self.emit_checked_builtin(
                    call_span,
                    "split",
                    Op::Receiver,
                    Builtin::Split,
                    (1, 2),
                    arguments,
                )
            }
            _ => {
                let Some((builtin, min_args, max_args)) = method_builtin(method_name) else {
                    return refuse(
                        callee_span,
                        "only a declared function or built-in method may be called",
                    );
                };
                self.emit_checked_builtin(
                    call_span,
                    method_name,
                    Op::Receiver,
                    builtin,
                    (min_args, max_args),
                    arguments,
                )
            }
        }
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
                if self.caps_name == Some(name.name.as_str())
                    || self.resolve(name.name.as_str(), name.span)?.is_some()
                    || self.has_local_regex(name.name.as_str())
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
                if let Some(builtin) = recv_global_builtin(name.name.as_str()) {
                    Self::check_argc(call.span, &name.name, call.arguments.len(), 1, 1)?;
                    self.argument(&call.arguments[0])?;
                    self.emit(Op::Builtin(builtin, 0));
                    return Ok(());
                }
                if let Some((builtin, min_args, max_args)) = global_builtin(name.name.as_str()) {
                    return self.emit_checked_builtin(
                        call.span,
                        &name.name,
                        Op::Undefined,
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
                        self.emit_args(&call.arguments)?;
                        self.emit(Op::Builtin(b, extra_argc));
                        return Ok(());
                    }
                    let Some((builtin, min_args, max_args)) = namespace_builtin(ns, prop) else {
                        return refuse(
                            call.callee.span(),
                            format!("{label} is not an allowed built-in call"),
                        );
                    };
                    return self.emit_checked_builtin(
                        call.span,
                        &label,
                        Op::Undefined,
                        builtin,
                        (min_args, max_args),
                        &call.arguments,
                    );
                }
                if let Some((spec, has_g, re_span)) = self.resolve_regex(&member.object)? {
                    if member.property.name.as_str() != "test" {
                        return refuse(
                            member.property.span,
                            "only .test(s) is allowed on a regular expression",
                        );
                    }
                    if has_g {
                        return refuse(re_span, "flag 'g' is not allowed on RegExp.test()");
                    }
                    Self::check_argc(call.span, "test", call.arguments.len(), 1, 1)?;
                    self.argument(&call.arguments[0])?;
                    self.emit_text_units(spec);
                    self.emit(Op::Builtin(Builtin::RegexTest, 1));
                    return Ok(());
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
        match prop {
            "length" => self.emit(Op::Length),
            "size" => self.emit(Op::Size),
            "push" => {
                return refuse(
                    member.property.span,
                    "push may appear only as a call a.push(v)",
                );
            }
            _ if is_method_only_property(prop) => {
                return refuse(
                    member.property.span,
                    format!("{prop} may appear only as a method call"),
                );
            }
            _ => {
                allow::property(member.property.span, prop)?;
                let key = self.context.names.intern_str(prop);
                self.emit(Op::Get(key));
            }
        }
        Ok(())
    }

    fn emit_chain_receiver(
        &mut self,
        object: &'a Expression<'a>,
        optional: bool,
        short_jumps: &mut Vec<usize>,
    ) -> Allowed<()> {
        self.emit_chain_spine(object, short_jumps)?;
        if optional {
            self.emit_optional_guard(short_jumps);
        }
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
        self.emit_chain_receiver(&member.object, member.optional, short_jumps)?;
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
        match expr {
            Expression::StaticMemberExpression(m) => self.with_span_nesting(expr.span(), |this| {
                this.emit_chain_receiver(&m.object, m.optional, short_jumps)?;
                this.emit_static_read_after_receiver(m)
            }),
            Expression::ComputedMemberExpression(m) => {
                self.with_span_nesting(expr.span(), |this| {
                    this.emit_chain_receiver(&m.object, m.optional, short_jumps)?;
                    this.expression(&m.expression)?;
                    this.emit(Op::Index);
                    Ok(())
                })
            }
            Expression::CallExpression(c)
                if matches!(&c.callee, Expression::StaticMemberExpression(_)) =>
            {
                self.with_span_nesting(expr.span(), |this| this.emit_chain_call(c, short_jumps))
            }
            other => self.expression(other),
        }
    }

    fn chain_expression(&mut self, chain: &'a ChainExpression<'a>) -> Allowed<()> {
        let (saved_slots, base_depth) = (self.slots, self.depth);
        let mut short_jumps = Vec::new();
        match &chain.expression {
            ChainElement::StaticMemberExpression(m) => {
                self.emit_chain_receiver(&m.object, m.optional, &mut short_jumps)?;
                self.emit_static_read_after_receiver(m)?;
            }
            ChainElement::ComputedMemberExpression(m) => {
                self.emit_chain_receiver(&m.object, m.optional, &mut short_jumps)?;
                self.expression(&m.expression)?;
                self.emit(Op::Index);
            }
            ChainElement::CallExpression(c) => self.emit_chain_call(c, &mut short_jumps)?,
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

    pub(super) fn try_emit_map_iter_entries(&mut self, expr: &'a Expression<'a>) -> Allowed<bool> {
        let Expression::CallExpression(call) = expr else {
            return Ok(false);
        };
        let Expression::StaticMemberExpression(member) = &call.callee else {
            return Ok(false);
        };
        let mode = match member.property.name.as_str() {
            "keys" => 0.0,
            "values" => 1.0,
            "entries" => 2.0,
            _ => return Ok(false),
        };
        if self.unshadowed_ns(&member.object)?.is_some() {
            return Ok(false);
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
        self.expression(&member.object)?;
        self.emit_number(mode);
        self.emit(Op::Builtin(Builtin::SetValues, 1));
        Ok(true)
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
                    self.emit(Op::Load(arr_slot));
                    if !self.try_emit_map_iter_entries(&spread.argument)? {
                        self.expression(&spread.argument)?;
                    }
                    self.emit(Op::Builtin(Builtin::ArrSpread, 1));
                    self.emit(Op::Pop);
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
        self.with_span_nesting(expression.span(), |this| this.expression_inner(expression))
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
                let cname = name.name.as_str();
                if !matches!(cname, "Map" | "Set")
                    || !self.is_unshadowed_global(cname, name.span)?
                {
                    return refuse_kind(expression);
                }
                let is_set = cname == "Set";
                if let Some(targs) = &made.type_arguments {
                    if targs.params.len() != if is_set { 1 } else { 2 } {
                        return refuse(
                            targs.span,
                            if is_set {
                                "Set requires exactly one type argument"
                            } else {
                                "Map requires exactly two type arguments"
                            },
                        );
                    }
                    for param in &targs.params {
                        allow::type_of(param, &self.context.aliases)?;
                        allow::check_no_disallowed_alias(
                            param,
                            &self.context.disallowed_aliases,
                            0,
                        )?;
                    }
                }
                if made.arguments.len() > 1 {
                    return refuse(made.span, format!("new {cname} takes at most one argument"));
                }
                if is_set {
                    self.emit(Op::Undefined);
                }
                if let Some(arg) = made.arguments.first() {
                    self.argument(arg)?;
                }
                let argc = made.arguments.len() as u8;
                self.emit(if is_set {
                    Op::Builtin(Builtin::SetNew, argc)
                } else {
                    Op::NewMap(argc)
                });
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
                let op = match unary.operator {
                    UnaryOperator::Typeof => Op::Builtin(Builtin::Typeof, 0),
                    UnaryOperator::UnaryNegation => Op::Neg,
                    UnaryOperator::LogicalNot => Op::Not,
                    UnaryOperator::BitwiseNot => Op::Builtin(Builtin::BitNot, 0),
                    other => return refuse_operator(unary.span, other.as_str()),
                };
                self.expression(&unary.argument)?;
                self.emit(op);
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
                LogicalOperator::And | LogicalOperator::Or => {
                    self.expression(&logical.left)?;
                    let skip = self.jump(if logical.operator == LogicalOperator::And {
                        Op::And
                    } else {
                        Op::Or
                    });
                    self.expression(&logical.right)?;
                    self.land(skip);
                }
                LogicalOperator::Coalesce => {
                    let saved = self.slots;
                    self.expression(&logical.left)?;
                    let tmp = self.scratch_slot();
                    self.emit(Op::Store(tmp));
                    self.emit_is_nullish(tmp);
                    self.emit_if_else(
                        |this| this.expression(&logical.right),
                        |this| {
                            this.emit(Op::Load(tmp));
                            Ok(())
                        },
                    )?;
                    self.slots = saved;
                }
            },
            Expression::ConditionalExpression(cond) => {
                self.expression(&cond.test)?;
                self.emit_if_else(
                    |this| this.expression(&cond.consequent),
                    |this| this.expression(&cond.alternate),
                )?;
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
            Expression::RegExpLiteral(re) => {
                return refuse(
                    re.span,
                    "regular expression literals may only be used in const bindings or .test(), .match(), .replace(), or .split()",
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
        if let Some(local) = self.resolve(text, name.span)? {
            self.emit(Op::Load(local.slot));
        } else if self.has_local_regex(text) {
            return refuse(
                name.span,
                format!(
                    "regular expression binding {text} may only be used in .test(), .match(), .replace(), or .split()"
                ),
            );
        } else if text == "undefined" {
            self.emit(Op::Undefined);
        } else if text == "start" {
            return refuse(name.span, "a function may not refer to start");
        } else if let Some(c) = self.context.consts.get(text).cloned() {
            match c {
                PrimConst::Number(n) => self.emit_number(n),
                PrimConst::String(units) => self.emit_text_units(units),
                PrimConst::Bool(b) => self.emit(if b { Op::True } else { Op::False }),
                PrimConst::Null => self.emit(Op::Null),
                PrimConst::Undefined => self.emit(Op::Undefined),
                PrimConst::RegExp { .. } => {
                    return refuse(
                        name.span,
                        format!(
                            "regular expression binding {text} may only be used in .test(), .match(), .replace(), or .split()"
                        ),
                    );
                }
            }
        } else if self.context.functions.contains_key(text) {
            return refuse(name.span, format!("the function {text} is used as a value"));
        } else {
            return refuse(
                name.span,
                format!("{text} is not declared (globals are not allowed)"),
            );
        }
        Ok(())
    }

    pub(super) fn template_literal(&mut self, tpl: &'a TemplateLiteral<'a>) -> Allowed<()> {
        let mut cooked_units = Vec::with_capacity(tpl.quasis.len());
        for quasi in &tpl.quasis {
            let Some(cooked) = &quasi.value.cooked else {
                return refuse(quasi.span, "invalid escape sequence in template literal");
            };
            cooked_units.push(cooked.encode_utf16().collect::<Box<[u16]>>());
        }
        let mut quasis = cooked_units.into_iter();
        self.emit_text_units(quasis.next().unwrap());
        for (expr, next_units) in tpl.expressions.iter().zip(quasis) {
            self.expression(expr)?;
            self.emit(Op::Add);
            if !next_units.is_empty() {
                self.emit_text_units(next_units);
                self.emit(Op::Add);
            }
        }
        Ok(())
    }
}
