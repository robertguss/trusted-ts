use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    BindingPattern, Declaration, Function, Statement, TSInterfaceDeclaration,
    TSTypeAliasDeclaration, VariableDeclaration, VariableDeclarationKind,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use tts_kernel::bytecode::Program;
use tts_kernel::image::Image;
use tts_kernel::names::Names;

use super::allow::{self, Allowed, PrimConst, Refused, refuse};
use super::bundle::{Module, format_refused};
use super::cps;
use super::cps_caps;
use super::emit::{self, Context};
use super::message::{self, AliasEntry, AliasTarget};
use super::meta;
use super::start_const::{constant, find_direct_call_in_fn, starting_state};

pub(super) fn parse_in_memory(source: &str, names: &mut Names) -> Allowed<Program> {
    allow::nesting(source)?;
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::ts().with_module(true)).parse();
    if let Some(error) = parsed.diagnostics.errors().next() {
        return Err(Refused {
            at: error.labels.first().map_or(0, |label| label.offset()),
            what: error.message.to_string(),
        });
    }
    for stmt in &parsed.program.body {
        if let Statement::ImportDeclaration(imp) = stmt {
            return refuse(
                imp.span,
                "a top-level statement that is not allowed: ImportDeclaration (compile_file is required for imports)",
            );
        }
    }
    let module = Module {
        shown: "<input>".to_string(),
        source,
        program: parsed.program,
        imports: Vec::new(),
        is_entry: true,
    };
    let mut single_err: Option<Refused> = None;
    translate_modules_with_err(std::slice::from_ref(&module), names, &mut single_err)
        .map_err(|msg| single_err.unwrap_or(Refused { at: 0, what: msg }))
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryMode {
    Actor,
    Test,
}

fn top_type_alias<'a>(
    statement: &'a Statement<'a>,
) -> Option<(&'a TSTypeAliasDeclaration<'a>, bool)> {
    match statement {
        Statement::TSTypeAliasDeclaration(alias) => Some((alias, false)),
        Statement::ExportDeclaration(export) => match &export.declaration {
            Declaration::TSTypeAliasDeclaration(alias) => Some((alias, true)),
            _ => None,
        },
        _ => None,
    }
}

fn top_interface<'a>(
    statement: &'a Statement<'a>,
) -> Option<(&'a TSInterfaceDeclaration<'a>, bool)> {
    match statement {
        Statement::TSInterfaceDeclaration(iface) => Some((iface, false)),
        Statement::ExportDeclaration(export) => match &export.declaration {
            Declaration::TSInterfaceDeclaration(iface) => Some((iface, true)),
            _ => None,
        },
        _ => None,
    }
}

fn top_var_decl<'a>(statement: &'a Statement<'a>) -> Option<(&'a VariableDeclaration<'a>, bool)> {
    match statement {
        Statement::VariableDeclaration(v)
            if !v.declare && v.kind == VariableDeclarationKind::Const =>
        {
            Some((v, false))
        }
        Statement::ExportDeclaration(export) => match &export.declaration {
            Declaration::VariableDeclaration(v)
                if !v.declare && v.kind == VariableDeclarationKind::Const =>
            {
                Some((v, true))
            }
            _ => None,
        },
        _ => None,
    }
}

pub(super) fn translate_modules<'a>(
    modules: &'a [Module<'a>],
    names: &mut Names,
) -> Result<Program, String> {
    let mut ignored = None;
    translate_modules_full(modules, names, &mut ignored, false).map(|(p, _)| p)
}

pub(super) fn translate_test_modules<'a>(
    modules: &'a [Module<'a>],
    names: &mut Names,
) -> Result<(Program, Vec<(String, u32)>), String> {
    let mut ignored = None;
    translate_modules_inner(modules, names, &mut ignored, false, EntryMode::Test)
        .map(|out| (out.program, out.test_fns))
}

fn translate_modules_with_err<'a>(
    modules: &'a [Module<'a>],
    names: &mut Names,
    raw_out: &mut Option<Refused>,
) -> Result<Program, String> {
    translate_modules_full(modules, names, raw_out, false).map(|(p, _)| p)
}

pub(super) fn translate_modules_full<'a>(
    modules: &'a [Module<'a>],
    names: &mut Names,
    raw_out: &mut Option<Refused>,
    want_meta: bool,
) -> Result<(Program, Option<meta::ProgramMeta>), String> {
    translate_modules_inner(modules, names, raw_out, want_meta, EntryMode::Actor)
        .map(|out| (out.program, out.meta))
}

struct TranslatedModules {
    program: Program,
    meta: Option<meta::ProgramMeta>,
    test_fns: Vec<(String, u32)>,
}

fn translate_modules_inner<'a>(
    modules: &'a [Module<'a>],
    names: &mut Names,
    raw_out: &mut Option<Refused>,
    want_meta: bool,
    entry_mode: EntryMode,
) -> Result<TranslatedModules, String> {
    let fail = |mod_idx: usize, r: Refused, raw: &mut Option<Refused>| -> String {
        let msg = format_refused(
            &modules[mod_idx].shown,
            modules[mod_idx].source,
            Refused {
                at: r.at,
                what: r.what.clone(),
            },
        );
        *raw = Some(r);
        msg
    };

    let n_mods = modules.len();
    let entry_idx = n_mods - 1;
    let sources: Vec<&'a str> = modules.iter().map(|m| m.source).collect();
    let files: Vec<String> = modules.iter().map(|m| m.shown.clone()).collect();
    let mut context = Context::new_base(names, files, want_meta);

    let mut exported_fns: Vec<HashMap<&'a str, (u32, u32)>> = vec![HashMap::new(); n_mods];
    let mut exported_consts: Vec<HashMap<&'a str, PrimConst>> = vec![HashMap::new(); n_mods];
    let mut exported_async_fns: Vec<HashSet<&'a str>> = vec![HashSet::new(); n_mods];
    let mut exported_types: Vec<HashMap<&'a str, AliasEntry<'a>>> = vec![HashMap::new(); n_mods];
    let mut local_fns: Vec<HashMap<&'a str, (u32, u32)>> = vec![HashMap::new(); n_mods];
    let mut local_consts: Vec<HashMap<&'a str, PrimConst>> = vec![HashMap::new(); n_mods];
    let mut local_types: Vec<HashSet<&'a str>> = vec![HashSet::new(); n_mods];
    let mut alias_maps: Vec<HashMap<&'a str, AliasEntry<'a>>> = vec![HashMap::new(); n_mods];

    // Pass 1: Resolve imports, register function signatures, consts & type aliases in topological order.
    for (m_idx, module) in modules.iter().enumerate() {
        let ast_prog = &module.program;
        let first = ast_prog.hashbang.as_ref().map(|h| h.span);
        if let Some(span) = first.or(ast_prog.directives.first().map(|d| d.span)) {
            return Err(fail(
                m_idx,
                Refused {
                    at: span.start,
                    what: "a top-level statement that is not allowed: directive or hashbang"
                        .to_string(),
                },
                raw_out,
            ));
        }

        let mut seen_import_locals = HashSet::new();
        for imp in &module.imports {
            if imp.local == "undefined"
                || imp.local == "start"
                || imp.imported == "start"
                || (module.is_entry
                    && entry_mode == EntryMode::Actor
                    && (imp.local == "handle" || imp.local == "invariant"))
            {
                return Err(fail(
                    m_idx,
                    Refused {
                        at: imp.local_span.start,
                        what: format!("may not import under the reserved name {}", imp.local),
                    },
                    raw_out,
                ));
            }
            if !seen_import_locals.insert(imp.local) {
                return Err(fail(
                    m_idx,
                    Refused {
                        at: imp.local_span.start,
                        what: format!("the imported name {} is declared twice", imp.local),
                    },
                    raw_out,
                ));
            }
            if !imp.type_only && exported_async_fns[imp.target_module].contains(imp.imported) {
                return Err(fail(
                    m_idx,
                    Refused {
                        at: imp.local_span.start,
                        what: format!("importing async function {} is not allowed", imp.imported),
                    },
                    raw_out,
                ));
            }
            let found_fn = (!imp.type_only)
                .then(|| exported_fns[imp.target_module].get(imp.imported).copied())
                .flatten();
            let found_const = (!imp.type_only)
                .then(|| {
                    exported_consts[imp.target_module]
                        .get(imp.imported)
                        .cloned()
                })
                .flatten();
            let found_ty = exported_types[imp.target_module].get(imp.imported).copied();
            if found_fn.is_none() && found_const.is_none() && found_ty.is_none() {
                return Err(fail(
                    m_idx,
                    Refused {
                        at: imp.local_span.start,
                        what: format!(
                            "module {} does not export {}",
                            modules[imp.target_module].shown, imp.imported
                        ),
                    },
                    raw_out,
                ));
            }
            if let Some(fn_entry) = found_fn {
                local_fns[m_idx].insert(imp.local, fn_entry);
            }
            if let Some(const_val) = found_const {
                local_consts[m_idx].insert(imp.local, const_val);
            }
            if let Some(ty_entry) = found_ty {
                local_types[m_idx].insert(imp.local);
                alias_maps[m_idx].insert(imp.local, ty_entry);
            }
        }

        let mut seen_interfaces = HashSet::new();
        for statement in &ast_prog.body {
            if let Some((function, is_exported)) = top_function(statement) {
                let name = function.id.as_ref().map_or("", |id| id.name.as_str());
                if seen_import_locals.contains(name) || local_consts[m_idx].contains_key(name) {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: function.span.start,
                            what: format!("the function {name} is declared twice"),
                        },
                        raw_out,
                    ));
                }
                if !module.is_entry && is_exported && name == "handle" && function.r#async {
                    exported_async_fns[m_idx].insert(name);
                    continue;
                }
                let fn_arity = if module.is_entry
                    && entry_mode == EntryMode::Actor
                    && is_exported
                    && name == "handle"
                    && function.r#async
                {
                    2
                } else {
                    function.params.items.len() as u32
                };
                let entry = (context.arity.len() as u32, fn_arity);
                local_fns[m_idx].entry(name).or_insert(entry);
                context.arity.push(entry.1);
                if !module.is_entry && is_exported {
                    exported_fns[m_idx].entry(name).or_insert(entry);
                }
            } else if let Some((vdecl, is_exported)) = top_var_decl(statement) {
                if vdecl.declare || vdecl.kind != VariableDeclarationKind::Const {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: vdecl.span.start,
                            what: "only primitive const declarations are allowed at top level"
                                .to_string(),
                        },
                        raw_out,
                    ));
                }
                let [declarator] = vdecl.declarations.as_slice() else {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: vdecl.span.start,
                            what: "two names in one declaration are not allowed".to_string(),
                        },
                        raw_out,
                    ));
                };
                if declarator.definite {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: declarator.span.start,
                            what: "declare and definite declarations are not allowed".to_string(),
                        },
                        raw_out,
                    ));
                }
                let BindingPattern::BindingIdentifier(id) = &declarator.id else {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: declarator.id.span().start,
                            what: "top-level const binding must be a plain identifier".to_string(),
                        },
                        raw_out,
                    ));
                };
                let Some(init) = &declarator.init else {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: declarator.span.start,
                            what: "a declaration without an initialiser is not allowed".to_string(),
                        },
                        raw_out,
                    ));
                };
                let name = id.name.as_str();
                if name == "start" {
                    let allow_start = is_exported
                        && ((module.is_entry && entry_mode == EntryMode::Actor)
                            || !module.is_entry);
                    if !allow_start {
                        return Err(fail(
                            m_idx,
                            Refused {
                                at: id.span.start,
                                what: "a constant may not be named start here".to_string(),
                            },
                            raw_out,
                        ));
                    }
                    continue;
                }
                if name == "undefined"
                    || (module.is_entry
                        && entry_mode == EntryMode::Actor
                        && (name == "handle" || name == "invariant"))
                {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: id.span.start,
                            what: format!("a constant may not be named {name} here"),
                        },
                        raw_out,
                    ));
                }
                if seen_import_locals.contains(name)
                    || local_fns[m_idx].contains_key(name)
                    || local_consts[m_idx].contains_key(name)
                {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: id.span.start,
                            what: format!("the constant {name} is declared twice"),
                        },
                        raw_out,
                    ));
                }
                let pval = allow::prim_const(init).map_err(|r| fail(m_idx, r, raw_out))?;
                local_consts[m_idx].insert(name, pval.clone());
                if !module.is_entry && is_exported {
                    exported_consts[m_idx].insert(name, pval);
                }
            } else if let Some((alias, is_exported)) = top_type_alias(statement) {
                let name = alias.id.name.as_str();
                if seen_interfaces.contains(name) {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: alias.id.span.start,
                            what: format!("the type {name} is declared twice"),
                        },
                        raw_out,
                    ));
                }
                local_types[m_idx].insert(name);
                let next_entry =
                    if seen_import_locals.contains(name) || alias_maps[m_idx].contains_key(name) {
                        AliasEntry::Duplicate
                    } else {
                        AliasEntry::Defined {
                            module: m_idx,
                            target: AliasTarget::Type(&alias.type_annotation),
                        }
                    };
                alias_maps[m_idx].insert(name, next_entry);
                if !module.is_entry && is_exported {
                    exported_types[m_idx].insert(name, next_entry);
                }
            } else if let Some((iface, is_exported)) = top_interface(statement) {
                let name = iface.id.name.as_str();
                if seen_import_locals.contains(name) || alias_maps[m_idx].contains_key(name) {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: iface.id.span.start,
                            what: format!("the type {name} is declared twice"),
                        },
                        raw_out,
                    ));
                }
                seen_interfaces.insert(name);
                local_types[m_idx].insert(name);
                let next_entry = AliasEntry::Defined {
                    module: m_idx,
                    target: AliasTarget::Interface(iface),
                };
                alias_maps[m_idx].insert(name, next_entry);
                if !module.is_entry && is_exported {
                    exported_types[m_idx].insert(name, next_entry);
                }
            }
        }
    }

    let entry_async_handle: Option<&Function<'a>> = (entry_mode == EntryMode::Actor)
        .then(|| {
            modules[entry_idx].program.body.iter().find_map(|st| {
                top_function(st).and_then(|(f, exp)| {
                    let fname = f.id.as_ref().map_or("", |id| id.name.as_str());
                    (exp && fname == "handle" && f.r#async).then_some(f)
                })
            })
        })
        .flatten();
    let mut caps_aliases: HashSet<(usize, &'a str)> = HashSet::new();
    for (m_idx, module) in modules.iter().enumerate() {
        if m_idx < entry_idx || entry_mode == EntryMode::Actor {
            for st in &module.program.body {
                if let Some((f, true)) = top_function(st)
                    && f.r#async
                    && f.id.as_ref().is_some_and(|id| id.name == "handle")
                {
                    caps_aliases.extend(cps_caps::collect_caps_aliases(m_idx, f, &alias_maps));
                }
            }
        }
    }

    // Pass 2: Check type aliases, emit functions, and compile entry `start` + `handle`.
    let mut start = false;
    let mut handle: Option<&Function> = None;
    let mut handle_caps_info: Option<cps_caps::CapsInfo<'a>> = None;
    let mut test_fns: Vec<(String, u32)> = Vec::new();
    for (m_idx, module) in modules.iter().enumerate() {
        let mut mod_start = false;
        context.functions = local_fns[m_idx].clone();
        context.consts = local_consts[m_idx].clone();
        context.aliases = local_types[m_idx].clone();
        context.disallowed_aliases = alias_maps[m_idx]
            .iter()
            .filter_map(|(&lname, entry)| match *entry {
                AliasEntry::Defined { module: tm, target } => caps_aliases
                    .iter()
                    .any(|&(cm, cn)| {
                        cm == tm
                            && alias_maps[cm].get(cn).is_some_and(|ce| {
                                matches!(
                                    *ce,
                                    AliasEntry::Defined { target: ct, .. } if ct.ptr_eq(target)
                                )
                            })
                    })
                    .then_some(lname),
                AliasEntry::Duplicate => None,
            })
            .collect();
        context.source = module.source;
        context.comments = &module.program.comments;
        context.file_id = m_idx as u32;

        for statement in &module.program.body {
            if matches!(statement, Statement::ImportDeclaration(_)) {
                continue;
            }
            if let Some((function, exported)) = top_function(statement) {
                let name = function.id.as_ref().map_or("", |id| id.name.as_str());
                if !module.is_entry && exported && name == "handle" && function.r#async {
                    continue;
                }
                let index = context.program.functions.len() as u32;
                context.cur_fn_id = index;
                let entry_export = name == "handle" || name == "invariant";
                let bad_name = name == "undefined"
                    || name == "start"
                    || (module.is_entry
                        && entry_mode == EntryMode::Actor
                        && !exported
                        && entry_export);
                if bad_name {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: function.span.start,
                            what: format!("a function may not be named {name} here"),
                        },
                        raw_out,
                    ));
                }
                if module.is_entry
                    && entry_mode == EntryMode::Test
                    && exported
                    && name.starts_with("test_")
                {
                    if function.r#async {
                        return Err(fail(
                            m_idx,
                            Refused {
                                at: function.span.start,
                                what: "test functions may not be async".to_string(),
                            },
                            raw_out,
                        ));
                    }
                    if !function.params.items.is_empty() || function.params.rest.is_some() {
                        return Err(fail(
                            m_idx,
                            Refused {
                                at: function.params.span.start,
                                what: "test functions must take zero parameters".to_string(),
                            },
                            raw_out,
                        ));
                    }
                }
                if context
                    .functions
                    .get(name)
                    .is_some_and(|entry| entry.0 != index)
                {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: function.span.start,
                            what: format!("the function {name} is declared twice"),
                        },
                        raw_out,
                    ));
                }
                if module.is_entry
                    && entry_async_handle.is_some()
                    && let Some(call_span) = find_direct_call_in_fn(function, "handle")
                {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: call_span.start,
                            what: "async function handle may not be called directly".to_string(),
                        },
                        raw_out,
                    ));
                }
                let is_async_entry_handle = module.is_entry
                    && entry_mode == EntryMode::Actor
                    && exported
                    && name == "handle"
                    && function.r#async;
                if is_async_entry_handle {
                    let cinfo = cps_caps::validate_async_handle(
                        &sources,
                        m_idx,
                        function,
                        &local_types,
                        &alias_maps,
                        &context.functions,
                        &caps_aliases,
                        context.names,
                    )
                    .map_err(|r| fail(m_idx, r, raw_out))?;
                    let compiled = cps::compile_async_handle(&mut context, function, &cinfo)
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                    context.program.functions.push(compiled);
                    context.program.handle = index;
                    context.program.async_handle = cinfo.caps_name.is_some();
                    handle = Some(function);
                    handle_caps_info = Some(cinfo);
                    continue;
                }
                if module.is_entry
                    && entry_mode == EntryMode::Actor
                    && exported
                    && name == "handle"
                    && !function.r#async
                    && function.params.items.len() >= 3
                {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: function.params.items[2].span.start,
                            what: "non-async handle may not declare a third parameter".to_string(),
                        },
                        raw_out,
                    ));
                }
                for param in &function.params.items {
                    if let Some(ann) = &param.type_annotation {
                        message::check_type_brands(
                            m_idx,
                            &ann.type_annotation,
                            &alias_maps,
                            false,
                            0,
                        )
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                    }
                }
                if let Some(ret) = &function.return_type {
                    message::check_type_brands(m_idx, &ret.type_annotation, &alias_maps, false, 0)
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                }
                if module.is_entry
                    && entry_mode == EntryMode::Actor
                    && exported
                    && name == "invariant"
                {
                    if function.params.items.len() != 1 {
                        return Err(fail(
                            m_idx,
                            Refused {
                                at: function.params.span.start,
                                what: "invariant must take exactly one parameter".to_string(),
                            },
                            raw_out,
                        ));
                    }
                    if let Some(ret) = &function.return_type
                        && !message::is_boolean_annotation(m_idx, &ret.type_annotation, &alias_maps)
                    {
                        return Err(fail(
                            m_idx,
                            Refused {
                                at: ret.span.start,
                                what: "invariant must have return type boolean".to_string(),
                            },
                            raw_out,
                        ));
                    }
                }
                let allow_defaults = !(module.is_entry
                    && entry_mode == EntryMode::Actor
                    && exported
                    && entry_export);
                let compiled = emit::function(&mut context, function, allow_defaults)
                    .map_err(|r| fail(m_idx, r, raw_out))?;
                context.program.functions.push(compiled);
                if module.is_entry && entry_mode == EntryMode::Actor && exported {
                    if name == "handle" {
                        context.program.handle = index;
                        handle = Some(function);
                    } else if name == "invariant" {
                        context.program.invariant = Some(index);
                    }
                } else if module.is_entry
                    && entry_mode == EntryMode::Test
                    && exported
                    && name.starts_with("test_")
                {
                    test_fns.push((name.to_string(), index));
                }
                continue;
            }
            if let Some((alias, _)) = top_type_alias(statement)
                && alias.type_parameters.is_none()
                && !alias.declare
            {
                if !caps_aliases.contains(&(m_idx, alias.id.name.as_str())) {
                    allow::alias_type(&alias.type_annotation, &context.aliases)
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                    allow::check_no_disallowed_alias(
                        &alias.type_annotation,
                        &context.disallowed_aliases,
                        0,
                    )
                    .map_err(|r| fail(m_idx, r, raw_out))?;
                    message::check_type_brands(m_idx, &alias.type_annotation, &alias_maps, true, 0)
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                }
                continue;
            }
            if let Some((iface, _)) = top_interface(statement) {
                if !caps_aliases.contains(&(m_idx, iface.id.name.as_str())) {
                    allow::interface_declaration(iface, &context.aliases)
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                    for h in &iface.extends {
                        if let oxc_ast::ast::TSTypeName::IdentifierReference(pid) = &h.type_name
                            && context.disallowed_aliases.contains(pid.name.as_str())
                        {
                            return Err(fail(
                                m_idx,
                                Refused {
                                    at: h.span.start,
                                    what: "Caps type may not be used outside async handle"
                                        .to_string(),
                                },
                                raw_out,
                            ));
                        }
                    }
                    let props = message::flatten_interface_props(m_idx, iface, &alias_maps, 0)
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                    for (pmod, _, _, fty) in props {
                        if pmod == m_idx {
                            allow::check_no_disallowed_alias(fty, &context.disallowed_aliases, 0)
                                .map_err(|r| fail(m_idx, r, raw_out))?;
                        }
                        message::check_type_brands(pmod, fty, &alias_maps, false, 0)
                            .map_err(|r| fail(m_idx, r, raw_out))?;
                    }
                }
                continue;
            }
            if let Some((vdecl, _)) = top_var_decl(statement) {
                let declarator = &vdecl.declarations[0];
                if let BindingPattern::BindingIdentifier(id) = &declarator.id
                    && id.name != "start"
                {
                    allow::annotation(&declarator.type_annotation, &context.aliases)
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                    if let Some(ann) = &declarator.type_annotation {
                        allow::check_no_disallowed_alias(
                            &ann.type_annotation,
                            &context.disallowed_aliases,
                            0,
                        )
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                        message::check_type_brands(
                            m_idx,
                            &ann.type_annotation,
                            &alias_maps,
                            false,
                            0,
                        )
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                    }
                    continue;
                }
            }
            match statement {
                Statement::ExportDeclaration(export)
                    if (module.is_entry && entry_mode == EntryMode::Actor) || !module.is_entry =>
                {
                    let initialiser = starting_state(
                        &export.declaration,
                        &context.aliases,
                        &context.disallowed_aliases,
                    )
                    .map_err(|r| fail(m_idx, r, raw_out))?;
                    if mod_start {
                        return Err(fail(
                            m_idx,
                            Refused {
                                at: export.span.start,
                                what: "start is exported twice".to_string(),
                            },
                            raw_out,
                        ));
                    }
                    mod_start = true;
                    let map_shadowed =
                        context.consts.contains_key("Map") || context.functions.contains_key("Map");
                    if module.is_entry {
                        let root = constant(
                            initialiser,
                            &mut context.program.start,
                            context.names,
                            &context.aliases,
                            map_shadowed,
                        )
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                        context.program.start.seal(root);
                        start = true;
                    } else {
                        let mut ignored_img = Image::default();
                        let _ = constant(
                            initialiser,
                            &mut ignored_img,
                            context.names,
                            &context.aliases,
                            map_shadowed,
                        )
                        .map_err(|r| fail(m_idx, r, raw_out))?;
                    }
                }
                other => {
                    return Err(fail(
                        m_idx,
                        Refused {
                            at: other.span().start,
                            what: format!(
                                "a top-level statement that is not allowed: {}",
                                allow::kind(other)
                            ),
                        },
                        raw_out,
                    ));
                }
            }
        }
    }

    if entry_mode == EntryMode::Test {
        debug_assert!(
            context
                .program
                .functions
                .iter()
                .all(|f| context.program.verify_function_stack(f))
        );
        return Ok(TranslatedModules {
            program: context.program,
            meta: None,
            test_fns,
        });
    }

    match (start, handle) {
        (true, Some(handle)) => {
            if context.program.async_handle
                && let Some(user_inv) = context.program.invariant
            {
                let wrap_idx = context.program.functions.len() as u32;
                context.arity.push(1);
                let wrap_fn = cps::emit_invariant_wrapper(&mut context, user_inv, entry_idx as u32);
                context.program.functions.push(wrap_fn);
                context.program.invariant = Some(wrap_idx);
            }
            let envs = handle_caps_info
                .as_ref()
                .map_or(&[][..], |c| c.envelopes.as_slice());
            context.program.message = message::build_with_envelopes(
                &sources,
                entry_idx,
                handle,
                &alias_maps,
                envs,
                context.names,
            )
            .map_err(|r| fail(entry_idx, r, raw_out))?;
            debug_assert!(context.program.verify_stack_safety());
            debug_assert!(context.program.message.is_well_formed());
            let loops = context.loop_invs.take().unwrap_or_default();
            let await_sites = context.await_sites.take().unwrap_or_default();
            let built_meta = want_meta.then(|| {
                meta::extract_meta(
                    modules,
                    &alias_maps,
                    &local_fns,
                    context.program.handle,
                    loops,
                    await_sites,
                    context.names,
                )
            });
            Ok(TranslatedModules {
                program: context.program,
                meta: built_meta,
                test_fns: Vec::new(),
            })
        }
        (false, _) => Err(fail(
            entry_idx,
            Refused {
                at: Span::default().start,
                what: "missing export: start".to_string(),
            },
            raw_out,
        )),
        (_, None) => Err(fail(
            entry_idx,
            Refused {
                at: Span::default().start,
                what: "missing export: handle".to_string(),
            },
            raw_out,
        )),
    }
}
