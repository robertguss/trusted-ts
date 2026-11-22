mod allow;
mod emit;
pub mod message;

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    self, BindingPattern, Declaration, Expression, Function, Statement, TSType,
    VariableDeclarationKind,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use oxc_syntax::operator::UnaryOperator;
use tts_kernel::bytecode::Program;
use tts_kernel::image::Image;
use tts_kernel::names::Names;
use tts_kernel::value::Value;

use self::allow::{Allowed, Refused, refuse};
use self::emit::Context;

#[derive(Debug)]
pub struct Refusal {
    pub line: usize,
    pub column: usize,
    pub message: String,
}

pub fn compile(source: &str, names: &mut Names) -> Result<Program, Refusal> {
    parse(source, names).map_err(|refused| {
        let before = &source[..refused.at as usize];
        let line_start = before.rfind('\n').map_or(0, |at| at + 1);
        Refusal {
            line: before.matches('\n').count() + 1,
            column: before[line_start..].encode_utf16().count() + 1,
            message: refused.what,
        }
    })
}

fn parse(source: &str, names: &mut Names) -> Allowed<Program> {
    allow::nesting(source)?;
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::ts().with_module(true)).parse();
    match parsed.diagnostics.errors().next() {
        Some(error) => Err(Refused {
            at: error.labels.first().map_or(0, |label| label.offset()),
            what: error.message.to_string(),
        }),
        None => translate(source, &parsed.program, names),
    }
}

fn top_function<'a>(statement: &'a Statement<'a>) -> Option<(&'a Function<'a>, bool)> {
    match statement {
        Statement::FunctionDeclaration(function) => Some((function, false)),
        Statement::ExportDeclaration(export) => match &export.declaration {
            Declaration::FunctionDeclaration(function) => Some((function, true)),
            _ => None,
        },
        _ => None,
    }
}

fn translate<'a>(
    source: &'a str,
    program: &'a ast::Program<'a>,
    names: &mut Names,
) -> Allowed<Program> {
    let first = program.hashbang.as_ref().map(|hashbang| hashbang.span);
    if let Some(span) = first.or(program.directives.first().map(|directive| directive.span)) {
        return refuse(
            span,
            "a top-level statement that is not allowed: directive or hashbang",
        );
    }
    let mut context = Context {
        functions: HashMap::new(),
        arity: Vec::new(),
        aliases: HashSet::new(),
        names,
        program: Program::default(),
        numbers: HashMap::new(),
        texts: HashMap::new(),
        shapes: HashMap::new(),
    };
    let mut alias_defs: HashMap<&str, Option<&TSType>> = HashMap::new();
    for statement in &program.body {
        if let Some((function, _)) = top_function(statement) {
            let name = function.id.as_ref().map_or("", |id| id.name.as_str());
            let entry = (
                context.arity.len() as u32,
                function.params.items.len() as u32,
            );
            context.functions.entry(name).or_insert(entry);
            context.arity.push(entry.1);
        } else if let Statement::TSTypeAliasDeclaration(alias) = statement {
            let name = alias.id.name.as_str();
            context.aliases.insert(name);
            alias_defs
                .entry(name)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(&alias.type_annotation));
        }
    }
    let mut start = false;
    let mut handle: Option<&Function> = None;
    for statement in &program.body {
        if let Some((function, exported)) = top_function(statement) {
            let name = function.id.as_ref().map_or("", |id| id.name.as_str());
            let index = context.program.functions.len() as u32;
            if name == "undefined" || name == "start" || exported != (name == "handle") {
                return refuse(
                    function.span,
                    format!("a function may not be named {name} here; only handle is exported"),
                );
            }
            if context
                .functions
                .get(name)
                .is_some_and(|entry| entry.0 != index)
            {
                return refuse(
                    function.span,
                    format!("the function {name} is declared twice"),
                );
            }
            let compiled = emit::function(&mut context, function)?;
            context.program.functions.push(compiled);
            if exported {
                context.program.handle = index;
                handle = Some(function);
            }
            continue;
        }
        match statement {
            Statement::TSTypeAliasDeclaration(alias)
                if alias.type_parameters.is_none() && !alias.declare =>
            {
                allow::type_of(&alias.type_annotation, &context.aliases)?;
            }
            Statement::ExportDeclaration(export) => {
                let initialiser = starting_state(&export.declaration, &context.aliases)?;
                if start {
                    return refuse(export.span, "start is exported twice");
                }
                let root = constant(
                    initialiser,
                    &mut context.program.start,
                    context.names,
                    &context.aliases,
                )?;
                context.program.start.seal(root);
                start = true;
            }
            other => {
                return refuse(
                    other.span(),
                    format!(
                        "a top-level statement that is not allowed: {}",
                        allow::kind(other)
                    ),
                );
            }
        }
    }
    match (start, handle) {
        (true, Some(handle)) => {
            context.program.message = message::build(source, handle, &alias_defs, context.names)?;
            debug_assert!(context.program.verify_stack_safety());
            debug_assert!(context.program.message.is_well_formed());
            Ok(context.program)
        }
        (false, _) => refuse(Span::default(), "missing export: start"),
        (_, None) => refuse(Span::default(), "missing export: handle"),
    }
}

fn starting_state<'a>(
    declaration: &'a Declaration<'a>,
    aliases: &HashSet<&str>,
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
        return Ok(initialiser);
    }
    refuse(
        declaration.span(),
        "only `const start = <constant data>` and `function handle` may be exported",
    )
}

fn constant(
    expression: &Expression,
    image: &mut Image,
    names: &mut Names,
    aliases: &HashSet<&str>,
) -> Allowed<Value> {
    constant_at(expression, image, names, aliases, 0)
}

fn constant_at(
    expression: &Expression,
    image: &mut Image,
    names: &mut Names,
    aliases: &HashSet<&str>,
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
                entries.push((key, constant_at(value, image, names, aliases, depth + 1)?));
            }
            image.object(entries.into_iter())
        }
        Expression::ArrayExpression(array) => {
            let mut items = Vec::new();
            for element in &array.elements {
                match element.as_expression() {
                    Some(item) => items.push(constant_at(item, image, names, aliases, depth + 1)?),
                    None => {
                        return refuse(element.span(), "the starting state must be constant data");
                    }
                }
            }
            image.array(&items)
        }
        Expression::NewExpression(made) if matches!(&made.callee, Expression::Identifier(id) if id.name == "Map") =>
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
                        let val = constant_at(v_expr, image, names, aliases, depth + 1)?;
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
