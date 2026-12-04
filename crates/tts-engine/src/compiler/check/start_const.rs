//! Entry `export const start` constant-image builder and AST call scanner (`contract/contract.md` §2.1).

use std::collections::HashSet;

use oxc_ast::ast::{BindingPattern, Declaration, Expression, Statement, VariableDeclarationKind};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;
use tts_kernel::image::Image;
use tts_kernel::names::Names;
use tts_kernel::value::Value;

use super::super::diag::{Allowed, MAX_NESTING, refuse, too_deep};
use super::allow;

pub(crate) fn find_direct_call_in_fn(
    func: &oxc_ast::ast::Function<'_>,
    fn_name: &str,
) -> Option<Span> {
    let mut is_call = |e: &Expression<'_>| match e {
        Expression::CallExpression(c) if matches!(&c.callee, Expression::Identifier(id) if id.name == fn_name) => {
            Some(c.span)
        }
        _ => None,
    };
    for param in &func.params.items {
        if let Some((_, _, Some(init))) = allow::param_binding_and_init(param)
            && let Some(s) = find_in_expr(init, &mut is_call)
        {
            return Some(s);
        }
    }
    func.body
        .as_ref()
        .and_then(|b| find_in_stmts(&b.statements, &mut is_call))
}

fn find_in_pat<'a>(
    pat: &'a BindingPattern<'a>,
    pred: &mut impl FnMut(&'a Expression<'a>) -> Option<Span>,
) -> Option<Span> {
    match pat {
        BindingPattern::BindingIdentifier(_) => None,
        BindingPattern::ObjectPattern(obj) => obj
            .properties
            .iter()
            .find_map(|p| find_in_pat(&p.value, pred))
            .or_else(|| {
                obj.rest
                    .as_ref()
                    .and_then(|r| find_in_pat(&r.argument, pred))
            }),
        BindingPattern::ArrayPattern(arr) => arr
            .elements
            .iter()
            .flatten()
            .find_map(|el| find_in_pat(el, pred))
            .or_else(|| {
                arr.rest
                    .as_ref()
                    .and_then(|r| find_in_pat(&r.argument, pred))
            }),
        BindingPattern::AssignmentPattern(assign) => {
            find_in_expr(&assign.right, pred).or_else(|| find_in_pat(&assign.left, pred))
        }
    }
}

fn find_in_decls<'a>(
    decls: &'a [oxc_ast::ast::VariableDeclarator<'a>],
    pred: &mut impl FnMut(&'a Expression<'a>) -> Option<Span>,
) -> Option<Span> {
    decls.iter().find_map(|v| {
        v.init
            .as_ref()
            .and_then(|e| find_in_expr(e, pred))
            .or_else(|| find_in_pat(&v.id, pred))
    })
}

pub(crate) fn find_in_stmt<'a>(
    st: &'a Statement<'a>,
    pred: &mut impl FnMut(&'a Expression<'a>) -> Option<Span>,
) -> Option<Span> {
    match st {
        Statement::BlockStatement(b) => find_in_stmts(&b.body, pred),
        Statement::VariableDeclaration(d) => find_in_decls(&d.declarations, pred),
        Statement::ExpressionStatement(e) => find_in_expr(&e.expression, pred),
        Statement::IfStatement(i) => find_in_expr(&i.test, pred)
            .or_else(|| find_in_stmt(&i.consequent, pred))
            .or_else(|| i.alternate.as_ref().and_then(|a| find_in_stmt(a, pred))),
        Statement::WhileStatement(w) => {
            find_in_expr(&w.test, pred).or_else(|| find_in_stmt(&w.body, pred))
        }
        Statement::DoWhileStatement(d) => {
            find_in_stmt(&d.body, pred).or_else(|| find_in_expr(&d.test, pred))
        }
        Statement::ForStatement(f) => f
            .init
            .as_ref()
            .and_then(|init| match init {
                oxc_ast::ast::ForStatementInit::VariableDeclaration(vd) => {
                    find_in_decls(&vd.declarations, pred)
                }
                other => other.as_expression().and_then(|e| find_in_expr(e, pred)),
            })
            .or_else(|| f.test.as_ref().and_then(|t| find_in_expr(t, pred)))
            .or_else(|| f.update.as_ref().and_then(|u| find_in_expr(u, pred)))
            .or_else(|| find_in_stmt(&f.body, pred)),
        Statement::ForOfStatement(fo) => {
            let left_hit = match &fo.left {
                oxc_ast::ast::ForStatementLeft::VariableDeclaration(vd) => {
                    find_in_decls(&vd.declarations, pred)
                }
                _ => None,
            };
            find_in_expr(&fo.right, pred)
                .or(left_hit)
                .or_else(|| find_in_stmt(&fo.body, pred))
        }
        Statement::SwitchStatement(sw) => find_in_expr(&sw.discriminant, pred).or_else(|| {
            sw.cases.iter().find_map(|c| {
                c.test
                    .as_ref()
                    .and_then(|t| find_in_expr(t, pred))
                    .or_else(|| find_in_stmts(&c.consequent, pred))
            })
        }),
        Statement::ReturnStatement(r) => r.argument.as_ref().and_then(|a| find_in_expr(a, pred)),
        Statement::ThrowStatement(t) => find_in_expr(&t.argument, pred),
        Statement::LabeledStatement(l) => find_in_stmt(&l.body, pred),
        Statement::TryStatement(t) => find_in_stmts(&t.block.body, pred)
            .or_else(|| {
                t.handler
                    .as_ref()
                    .and_then(|c| find_in_stmts(&c.body.body, pred))
            })
            .or_else(|| {
                t.finalizer
                    .as_ref()
                    .and_then(|f| find_in_stmts(&f.body, pred))
            }),
        _ => None,
    }
}

pub(crate) fn find_in_stmts<'a>(
    stmts: &'a [Statement<'a>],
    pred: &mut impl FnMut(&'a Expression<'a>) -> Option<Span>,
) -> Option<Span> {
    stmts.iter().find_map(|st| find_in_stmt(st, pred))
}

fn const_err<T>(span: Span) -> Allowed<T> {
    refuse(span, "the starting state must be constant data")
}

fn find_in_call<'a>(
    c: &'a oxc_ast::ast::CallExpression<'a>,
    pred: &mut impl FnMut(&'a Expression<'a>) -> Option<Span>,
) -> Option<Span> {
    find_in_expr(&c.callee, pred).or_else(|| {
        c.arguments
            .iter()
            .find_map(|a| a.as_expression().and_then(|e| find_in_expr(e, pred)))
    })
}

pub(crate) fn find_in_expr<'a>(
    expr: &'a Expression<'a>,
    pred: &mut impl FnMut(&'a Expression<'a>) -> Option<Span>,
) -> Option<Span> {
    if let Some(sp) = pred(expr) {
        return Some(sp);
    }
    match expr {
        Expression::CallExpression(c) => find_in_call(c, pred),
        Expression::StaticMemberExpression(m) => find_in_expr(&m.object, pred),
        Expression::ParenthesizedExpression(p) => find_in_expr(&p.expression, pred),
        Expression::AwaitExpression(a) => find_in_expr(&a.argument, pred),
        Expression::AssignmentExpression(a) => find_in_expr(&a.right, pred),
        Expression::UnaryExpression(u) => find_in_expr(&u.argument, pred),
        Expression::ComputedMemberExpression(m) => {
            find_in_expr(&m.object, pred).or_else(|| find_in_expr(&m.expression, pred))
        }
        Expression::BinaryExpression(b) => {
            find_in_expr(&b.left, pred).or_else(|| find_in_expr(&b.right, pred))
        }
        Expression::LogicalExpression(l) => {
            find_in_expr(&l.left, pred).or_else(|| find_in_expr(&l.right, pred))
        }
        Expression::ConditionalExpression(c) => find_in_expr(&c.test, pred)
            .or_else(|| find_in_expr(&c.consequent, pred))
            .or_else(|| find_in_expr(&c.alternate, pred)),
        Expression::ArrayExpression(arr) => arr
            .elements
            .iter()
            .find_map(|el| el.as_expression().and_then(|e| find_in_expr(e, pred))),
        Expression::ObjectExpression(obj) => obj.properties.iter().find_map(|p| match p {
            oxc_ast::ast::ObjectPropertyKind::ObjectProperty(op) => find_in_expr(&op.value, pred),
            oxc_ast::ast::ObjectPropertyKind::SpreadProperty(sp) => {
                find_in_expr(&sp.argument, pred)
            }
        }),
        Expression::TemplateLiteral(t) => t.expressions.iter().find_map(|e| find_in_expr(e, pred)),
        Expression::ArrowFunctionExpression(arrow) => arrow
            .body
            .as_expression()
            .and_then(|e| find_in_expr(e, pred))
            .or_else(|| {
                arrow
                    .body
                    .as_function_body()
                    .and_then(|fb| find_in_stmts(&fb.statements, pred))
            }),
        Expression::ChainExpression(ch) => match &ch.expression {
            oxc_ast::ast::ChainElement::CallExpression(c) => find_in_call(c, pred),
            oxc_ast::ast::ChainElement::StaticMemberExpression(m) => find_in_expr(&m.object, pred),
            oxc_ast::ast::ChainElement::ComputedMemberExpression(m) => {
                find_in_expr(&m.object, pred).or_else(|| find_in_expr(&m.expression, pred))
            }
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn starting_state<'a>(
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

struct ConstBuilder<'a, 'n> {
    image: &'a mut Image,
    names: &'n mut Names,
    aliases: &'a HashSet<&'a str>,
    shadowed: (bool, bool),
}

pub(crate) fn constant(
    expression: &Expression,
    image: &mut Image,
    names: &mut Names,
    aliases: &HashSet<&str>,
    shadowed: (bool, bool),
) -> Allowed<Value> {
    let mut b = ConstBuilder {
        image,
        names,
        aliases,
        shadowed,
    };
    b.build(expression, 0)
}

impl ConstBuilder<'_, '_> {
    fn build(&mut self, expression: &Expression, depth: usize) -> Allowed<Value> {
        let (map_shadowed, set_shadowed) = self.shadowed;
        if depth > MAX_NESTING {
            return too_deep(expression.span().start as usize);
        }
        Ok(match expression {
            Expression::NumericLiteral(literal) => Value::number(allow::number(literal)?),
            Expression::StringLiteral(literal) => {
                let units: Vec<u16> = literal.value.encode_utf16().collect();
                self.image.string(&units)
            }
            Expression::BooleanLiteral(literal) => Value::boolean(literal.value),
            Expression::NullLiteral(_) => Value::NULL,
            Expression::Identifier(name) if name.name == "undefined" => Value::UNDEFINED,
            Expression::UnaryExpression(unary)
                if unary.operator == UnaryOperator::UnaryNegation =>
            {
                match &unary.argument {
                    Expression::NumericLiteral(literal) => Value::number(-allow::number(literal)?),
                    other => return const_err(other.span()),
                }
            }
            Expression::ObjectExpression(object) => {
                let mut entries: Vec<(u64, Value)> = Vec::new();
                for property in &object.properties {
                    let (name, span, value) = allow::key(property)?;
                    let key = u64::from(self.names.intern_str(name));
                    if entries.iter().any(|entry| entry.0 == key) {
                        return refuse(span, format!("the key {name} is repeated"));
                    }
                    entries.push((key, self.build(value, depth + 1)?));
                }
                entries.sort_by_key(|(key, _)| self.names.index(*key as u32).unwrap_or(u32::MAX));
                self.image.object(entries.into_iter())
            }
            Expression::ArrayExpression(array) => {
                let mut items = Vec::with_capacity(array.elements.len());
                for element in &array.elements {
                    let Some(item) = element.as_expression() else {
                        return const_err(element.span());
                    };
                    items.push(self.build(item, depth + 1)?);
                }
                self.image.array(&items)
            }
            Expression::NewExpression(made)
                if matches!(
                    &made.callee,
                    Expression::Identifier(id)
                        if (id.name == "Map" && !map_shadowed)
                            || (id.name == "Set" && !set_shadowed)
                ) =>
            {
                let is_map = matches!(&made.callee, Expression::Identifier(id) if id.name == "Map");
                allow::check_collection_targs(&made.type_arguments, !is_map, self.aliases, None)?;
                match made.arguments.as_slice() {
                    [] => {
                        if is_map {
                            self.image.map(&[])
                        } else {
                            self.image.set(&[])
                        }
                    }
                    [arg] => {
                        let Some(Expression::ArrayExpression(arr)) = arg.as_expression() else {
                            return const_err(arg.span());
                        };
                        let mut keys_seen: Vec<Vec<u16>> = Vec::new();
                        if is_map {
                            let mut entries: Vec<(Value, Value)> = Vec::new();
                            for element in &arr.elements {
                                let Some(Expression::ArrayExpression(pair_arr)) =
                                    element.as_expression()
                                else {
                                    return const_err(element.span());
                                };
                                let [k_el, v_el] = pair_arr.elements.as_slice() else {
                                    return const_err(pair_arr.span);
                                };
                                let (Some(Expression::StringLiteral(k_lit)), Some(v_expr)) =
                                    (k_el.as_expression(), v_el.as_expression())
                                else {
                                    return const_err(pair_arr.span);
                                };
                                let units: Vec<u16> = k_lit.value.encode_utf16().collect();
                                let val = self.build(v_expr, depth + 1)?;
                                if let Some(pos) = keys_seen.iter().position(|seen| seen == &units)
                                {
                                    entries[pos].1 = val;
                                } else {
                                    entries.push((self.image.string(&units), val));
                                    keys_seen.push(units);
                                }
                            }
                            self.image.map(&entries)
                        } else {
                            let mut keys: Vec<Value> = Vec::new();
                            for element in &arr.elements {
                                let Some(Expression::StringLiteral(k_lit)) =
                                    element.as_expression()
                                else {
                                    return const_err(element.span());
                                };
                                let units: Vec<u16> = k_lit.value.encode_utf16().collect();
                                if !keys_seen.contains(&units) {
                                    keys.push(self.image.string(&units));
                                    keys_seen.push(units);
                                }
                            }
                            self.image.set(&keys)
                        }
                    }
                    _ => return const_err(made.span),
                }
            }
            other => return const_err(other.span()),
        })
    }
}
