//! Entry `export const start` constant-image builder and AST call scanner (`contract/contract.md` §2.1).

use std::collections::HashSet;

use oxc_ast::ast::{BindingPattern, Declaration, Expression, Statement, VariableDeclarationKind};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;
use tts_kernel::image::Image;
use tts_kernel::names::Names;
use tts_kernel::value::Value;

use super::allow::{self, Allowed, refuse};

pub(super) fn find_direct_call_in_fn(
    func: &oxc_ast::ast::Function<'_>,
    fn_name: &str,
) -> Option<Span> {
    for param in &func.params.items {
        if let Some((_, _, Some(init))) = allow::param_binding_and_init(param)
            && let Some(s) = find_direct_call_expr(init, fn_name)
        {
            return Some(s);
        }
    }
    func.body
        .as_ref()
        .and_then(|b| find_direct_call(&b.statements, fn_name))
}

fn find_direct_call_pat(pat: &BindingPattern<'_>, fn_name: &str) -> Option<Span> {
    match pat {
        BindingPattern::BindingIdentifier(_) => None,
        BindingPattern::ObjectPattern(obj) => obj
            .properties
            .iter()
            .find_map(|p| find_direct_call_pat(&p.value, fn_name)),
        BindingPattern::ArrayPattern(arr) => arr
            .elements
            .iter()
            .flatten()
            .find_map(|el| find_direct_call_pat(el, fn_name)),
        BindingPattern::AssignmentPattern(assign) => find_direct_call_expr(&assign.right, fn_name)
            .or_else(|| find_direct_call_pat(&assign.left, fn_name)),
    }
}

pub(super) fn find_direct_call(stmts: &[Statement<'_>], fn_name: &str) -> Option<Span> {
    for st in stmts {
        match st {
            Statement::BlockStatement(b) => {
                if let Some(s) = find_direct_call(&b.body, fn_name) {
                    return Some(s);
                }
            }
            Statement::VariableDeclaration(d) => {
                for v in &d.declarations {
                    if let Some(s) = v
                        .init
                        .as_ref()
                        .and_then(|init| find_direct_call_expr(init, fn_name))
                        .or_else(|| find_direct_call_pat(&v.id, fn_name))
                    {
                        return Some(s);
                    }
                }
            }
            Statement::ExpressionStatement(e) => {
                if let Some(s) = find_direct_call_expr(&e.expression, fn_name) {
                    return Some(s);
                }
            }
            Statement::IfStatement(i) => {
                if let Some(s) = find_direct_call_expr(&i.test, fn_name)
                    .or_else(|| find_direct_call(std::slice::from_ref(&i.consequent), fn_name))
                    .or_else(|| {
                        i.alternate
                            .as_ref()
                            .and_then(|a| find_direct_call(std::slice::from_ref(a), fn_name))
                    })
                {
                    return Some(s);
                }
            }
            Statement::WhileStatement(w) => {
                if let Some(s) = find_direct_call_expr(&w.test, fn_name)
                    .or_else(|| find_direct_call(std::slice::from_ref(&w.body), fn_name))
                {
                    return Some(s);
                }
            }
            Statement::ForStatement(f) => {
                if let Some(init) = &f.init {
                    match init {
                        oxc_ast::ast::ForStatementInit::VariableDeclaration(vd) => {
                            for v in &vd.declarations {
                                if let Some(s) = v
                                    .init
                                    .as_ref()
                                    .and_then(|e| find_direct_call_expr(e, fn_name))
                                    .or_else(|| find_direct_call_pat(&v.id, fn_name))
                                {
                                    return Some(s);
                                }
                            }
                        }
                        other => {
                            if let Some(e) = other.as_expression()
                                && let Some(s) = find_direct_call_expr(e, fn_name)
                            {
                                return Some(s);
                            }
                        }
                    }
                }
                if let Some(s) = f
                    .test
                    .as_ref()
                    .and_then(|t| find_direct_call_expr(t, fn_name))
                    .or_else(|| {
                        f.update
                            .as_ref()
                            .and_then(|u| find_direct_call_expr(u, fn_name))
                    })
                    .or_else(|| find_direct_call(std::slice::from_ref(&f.body), fn_name))
                {
                    return Some(s);
                }
            }
            Statement::ForOfStatement(fo) => {
                let left_hit = match &fo.left {
                    oxc_ast::ast::ForStatementLeft::VariableDeclaration(vd) => vd
                        .declarations
                        .iter()
                        .find_map(|v| find_direct_call_pat(&v.id, fn_name)),
                    _ => None,
                };
                if let Some(s) = find_direct_call_expr(&fo.right, fn_name)
                    .or(left_hit)
                    .or_else(|| find_direct_call(std::slice::from_ref(&fo.body), fn_name))
                {
                    return Some(s);
                }
            }
            Statement::SwitchStatement(sw) => {
                if let Some(s) = find_direct_call_expr(&sw.discriminant, fn_name) {
                    return Some(s);
                }
                for c in &sw.cases {
                    if let Some(s) = c
                        .test
                        .as_ref()
                        .and_then(|t| find_direct_call_expr(t, fn_name))
                        .or_else(|| find_direct_call(&c.consequent, fn_name))
                    {
                        return Some(s);
                    }
                }
            }
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument
                    && let Some(s) = find_direct_call_expr(arg, fn_name)
                {
                    return Some(s);
                }
            }
            Statement::ThrowStatement(t) => {
                if let Some(s) = find_direct_call_expr(&t.argument, fn_name) {
                    return Some(s);
                }
            }
            Statement::TryStatement(t) => {
                if let Some(s) = find_direct_call(&t.block.body, fn_name)
                    .or_else(|| {
                        t.handler
                            .as_ref()
                            .and_then(|c| find_direct_call(&c.body.body, fn_name))
                    })
                    .or_else(|| {
                        t.finalizer
                            .as_ref()
                            .and_then(|f| find_direct_call(&f.body, fn_name))
                    })
                {
                    return Some(s);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_direct_call_expr(expr: &Expression<'_>, fn_name: &str) -> Option<Span> {
    match expr {
        Expression::CallExpression(c) => {
            if matches!(&c.callee, Expression::Identifier(id) if id.name == fn_name) {
                return Some(c.span);
            }
            find_direct_call_expr(&c.callee, fn_name).or_else(|| {
                c.arguments.iter().find_map(|a| {
                    a.as_expression()
                        .and_then(|e| find_direct_call_expr(e, fn_name))
                })
            })
        }
        Expression::ParenthesizedExpression(p) => find_direct_call_expr(&p.expression, fn_name),
        Expression::AwaitExpression(a) => find_direct_call_expr(&a.argument, fn_name),
        Expression::AssignmentExpression(a) => find_direct_call_expr(&a.right, fn_name),
        Expression::UnaryExpression(u) => find_direct_call_expr(&u.argument, fn_name),
        Expression::BinaryExpression(b) => find_direct_call_expr(&b.left, fn_name)
            .or_else(|| find_direct_call_expr(&b.right, fn_name)),
        Expression::LogicalExpression(l) => find_direct_call_expr(&l.left, fn_name)
            .or_else(|| find_direct_call_expr(&l.right, fn_name)),
        Expression::ConditionalExpression(c) => find_direct_call_expr(&c.test, fn_name)
            .or_else(|| find_direct_call_expr(&c.consequent, fn_name))
            .or_else(|| find_direct_call_expr(&c.alternate, fn_name)),
        Expression::ArrayExpression(arr) => arr.elements.iter().find_map(|el| {
            el.as_expression()
                .and_then(|e| find_direct_call_expr(e, fn_name))
        }),
        Expression::ObjectExpression(obj) => obj.properties.iter().find_map(|p| match p {
            oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => {
                find_direct_call_expr(&op.value, fn_name)
            }
            oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                find_direct_call_expr(&sp.argument, fn_name)
            }
        }),
        Expression::TemplateLiteral(t) => t
            .expressions
            .iter()
            .find_map(|e| find_direct_call_expr(e, fn_name)),
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(expr) = arrow.body.as_expression() {
                find_direct_call_expr(expr, fn_name)
            } else if let Some(fb) = arrow.body.as_function_body() {
                find_direct_call(&fb.statements, fn_name)
            } else {
                None
            }
        }
        Expression::ChainExpression(ch) => match &ch.expression {
            oxc_ast::ast::ChainElement::CallExpression(c) => {
                find_direct_call_expr(&c.callee, fn_name).or_else(|| {
                    c.arguments.iter().find_map(|a| {
                        a.as_expression()
                            .and_then(|e| find_direct_call_expr(e, fn_name))
                    })
                })
            }
            oxc_ast::ast::ChainElement::StaticMemberExpression(m) => {
                find_direct_call_expr(&m.object, fn_name)
            }
            oxc_ast::ast::ChainElement::ComputedMemberExpression(m) => {
                find_direct_call_expr(&m.object, fn_name)
                    .or_else(|| find_direct_call_expr(&m.expression, fn_name))
            }
            _ => None,
        },
        _ => None,
    }
}

pub(super) fn starting_state<'a>(
    declaration: &'a Declaration<'a>,
    aliases: &HashSet<&str>,
    disallowed_aliases: &HashSet<&str>,
) -> Allowed<&'a Expression<'a>> {
    if let Declaration::VariableDeclaration(variable) = declaration
        && let [declarator] = variable.declarations.as_slice()
        && let BindingPattern::BindingIdentifier(name) = &declarator.id
        && let Some(initialiser) = &declarator.init
        && variable.kind == VariableDeclarationKind::Const
        && name.name == "start"
        && !variable.declare
    {
        allow::annotation(&declarator.type_annotation, aliases)?;
        if let Some(ann) = &declarator.type_annotation {
            allow::check_no_disallowed_alias(&ann.type_annotation, disallowed_aliases, 0)?;
        }
        return Ok(initialiser);
    }
    refuse(
        declaration.span(),
        "only `const start = <constant data>`, `function handle` and `function invariant` may be exported",
    )
}

pub(super) fn constant(
    expression: &Expression,
    image: &mut Image,
    names: &mut Names,
    aliases: &HashSet<&str>,
    map_shadowed: bool,
) -> Allowed<Value> {
    constant_at(expression, image, names, aliases, map_shadowed, 0)
}

fn constant_at(
    expression: &Expression,
    image: &mut Image,
    names: &mut Names,
    aliases: &HashSet<&str>,
    map_shadowed: bool,
    depth: usize,
) -> Allowed<Value> {
    if depth > allow::MAX_NESTING {
        return allow::too_deep(expression.span().start as usize);
    }
    Ok(match expression {
        Expression::NumericLiteral(literal) => Value::number(allow::number(literal)?),
        Expression::StringLiteral(literal) => {
            image.string(&literal.value.encode_utf16().collect::<Vec<u16>>())
        }
        Expression::BooleanLiteral(literal) => Value::boolean(literal.value),
        Expression::NullLiteral(_) => Value::NULL,
        Expression::Identifier(name) if name.name == "undefined" => Value::UNDEFINED,
        Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::UnaryNegation => {
            match &unary.argument {
                Expression::NumericLiteral(literal) => Value::number(-allow::number(literal)?),
                other => return refuse(other.span(), "the starting state must be constant data"),
            }
        }
        Expression::ObjectExpression(object) => {
            let mut entries: Vec<(u64, Value)> = Vec::new();
            for property in &object.properties {
                let (name, span, value) = allow::key(property)?;
                let key = u64::from(names.intern_str(name));
                if entries.iter().any(|entry| entry.0 == key) {
                    return refuse(span, format!("the key {name} is repeated"));
                }
                entries.push((
                    key,
                    constant_at(value, image, names, aliases, map_shadowed, depth + 1)?,
                ));
            }
            image.object(entries.into_iter())
        }
        Expression::ArrayExpression(array) => {
            let mut items = Vec::new();
            for element in &array.elements {
                match element.as_expression() {
                    Some(item) => items.push(constant_at(
                        item,
                        image,
                        names,
                        aliases,
                        map_shadowed,
                        depth + 1,
                    )?),
                    None => {
                        return refuse(element.span(), "the starting state must be constant data");
                    }
                }
            }
            image.array(&items)
        }
        Expression::NewExpression(made)
            if !map_shadowed
                && matches!(&made.callee, Expression::Identifier(id) if id.name == "Map") =>
        {
            if let Some(targs) = &made.type_arguments {
                if targs.params.len() != 2 {
                    return refuse(targs.span, "Map requires exactly two type arguments");
                }
                allow::type_of(&targs.params[0], aliases)?;
                allow::type_of(&targs.params[1], aliases)?;
            }
            match made.arguments.as_slice() {
                [] => image.map(&[]),
                [arg] => {
                    let Some(Expression::ArrayExpression(arr)) = arg.as_expression() else {
                        return refuse(arg.span(), "the starting state must be constant data");
                    };
                    let mut keys_seen: Vec<Vec<u16>> = Vec::new();
                    let mut entries: Vec<(Value, Value)> = Vec::new();
                    for element in &arr.elements {
                        let Some(Expression::ArrayExpression(pair_arr)) = element.as_expression()
                        else {
                            return refuse(
                                element.span(),
                                "the starting state must be constant data",
                            );
                        };
                        let [k_el, v_el] = pair_arr.elements.as_slice() else {
                            return refuse(
                                pair_arr.span,
                                "the starting state must be constant data",
                            );
                        };
                        let (Some(Expression::StringLiteral(k_lit)), Some(v_expr)) =
                            (k_el.as_expression(), v_el.as_expression())
                        else {
                            return refuse(
                                pair_arr.span,
                                "the starting state must be constant data",
                            );
                        };
                        let units: Vec<u16> = k_lit.value.encode_utf16().collect();
                        let val =
                            constant_at(v_expr, image, names, aliases, map_shadowed, depth + 1)?;
                        if let Some(pos) = keys_seen.iter().position(|seen| seen == &units) {
                            entries[pos].1 = val;
                        } else {
                            let k_val = image.string(&units);
                            keys_seen.push(units);
                            entries.push((k_val, val));
                        }
                    }
                    image.map(&entries)
                }
                _ => return refuse(made.span, "the starting state must be constant data"),
            }
        }
        other => return refuse(other.span(), "the starting state must be constant data"),
    })
}
