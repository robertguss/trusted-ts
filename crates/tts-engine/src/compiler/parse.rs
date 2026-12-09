use std::collections::{HashMap, HashSet};
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{BindingPattern, Function, Statement, VariableDeclarationKind};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use tts_kernel::bytecode::Program;
use tts_kernel::image::Image;
use tts_kernel::names::Names;

use super::bundle::{Module, load_graph};
use super::check::allow::{self, PrimConst};
use super::check::async_helpers::{self, AsyncHelper, HelperMap};
use super::check::message;
use super::check::start_const::{constant, find_direct_call_in_fn, starting_state};
use super::check::{cps_caps, eval_caps, index_check};
use super::diag::{
    self, AliasEntry, Allowed, Refused, format_refused, line_col, top_function, top_interface,
    top_type_alias, top_var_decl,
};
use super::emit::{Context, Emitter};
use super::generics::{self, Specialized};
use super::meta;

#[derive(Debug)]
pub struct Refusal {
    pub line: usize,
    pub column: usize,
    pub message: String,
}

pub fn compile(source: &str, names: &mut Names) -> Result<Program, Refusal> {
    compile_in_memory(source, names, false, EntryMode::Actor)
        .map(|o| o.program)
        .map_err(|(_, refused)| {
            let (line, col) = line_col(source, refused.at);
            Refusal {
                line: line as usize,
                column: col as usize,
                message: refused.what,
            }
        })
}

pub fn compile_eval_with_meta(
    source: &str,
    names: &mut Names,
) -> Result<(Program, meta::ProgramMeta), String> {
    compile_in_memory(source, names, true, EntryMode::Eval)
        .map_err(|(msg, _)| msg)
        .map(|o| (o.program, o.meta.expect("eval metadata requested")))
}

fn compile_in_memory(
    source: &str,
    names: &mut Names,
    want_meta: bool,
    entry_mode: EntryMode,
) -> Result<TranslatedModules, (String, Refused)> {
    let shown = if entry_mode == EntryMode::Eval {
        "<eval>"
    } else {
        "<input>"
    };
    let wrap = |r: Refused| {
        let msg = format_refused(
            shown,
            source,
            Refused {
                at: r.at,
                what: r.what.clone(),
            },
        );
        (msg, r)
    };
    diag::nesting(source).map_err(wrap)?;
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::ts().with_module(true)).parse();
    if let Some(error) = parsed.diagnostics.errors().next() {
        return Err(wrap(Refused {
            at: error.labels.first().map_or(0, |label| label.offset()),
            what: error.message.to_string(),
        }));
    }
    if let Some(imp) = parsed.program.body.iter().find_map(|s| match s {
        Statement::ImportDeclaration(i) => Some(i),
        _ => None,
    }) {
        return Err(wrap(Refused {
            at: imp.span.start,
            what: "a top-level statement that is not allowed: ImportDeclaration (compile_file is required for imports)".to_string(),
        }));
    }
    let mut module = Module {
        shown: shown.to_string(),
        source,
        program: parsed.program,
        imports: Vec::new(),
        is_entry: true,
    };
    let specialized = generics::specialize(std::slice::from_mut(&mut module), &allocator)
        .map_err(|(_, refusal)| wrap(refusal))?;
    let mut single_err: Option<Refused> = None;
    translate_modules_inner(
        std::slice::from_ref(&module),
        &specialized,
        names,
        &mut single_err,
        want_meta,
        entry_mode,
    )
    .map_err(|msg| {
        let raw = single_err.unwrap_or_else(|| Refused {
            at: 0,
            what: msg.clone(),
        });
        (msg, raw)
    })
}

pub(super) fn compile_path_inner(
    path: &Path,
    names: &mut Names,
    want_meta: bool,
    entry_mode: EntryMode,
    virtual_module: Option<(&Path, &str)>,
) -> Result<TranslatedModules, String> {
    let allocator = Allocator::default();
    let mut modules = load_graph(path, &allocator, virtual_module)?;
    let specialized =
        generics::specialize(&mut modules, &allocator).map_err(|(index, refusal)| {
            format_refused(&modules[index].shown, modules[index].source, refusal)
        })?;
    let mut ignored = None;
    translate_modules_inner(
        &modules,
        &specialized,
        names,
        &mut ignored,
        want_meta,
        entry_mode,
    )
}

pub fn subset_refusals(path: &Path) -> Vec<String> {
    subset_refusals_with_virtual(path, None)
}

pub(super) fn subset_refusals_with_virtual(
    path: &Path,
    virtual_module: Option<(&Path, &str)>,
) -> Vec<String> {
    let allocator = Allocator::default();
    let mut modules = match load_graph(path, &allocator, virtual_module) {
        Ok(modules) => modules,
        Err(error) => return vec![error],
    };
    let mut diagnostics = Vec::new();
    let mode = if path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with(".test.ts"))
    {
        EntryMode::Test
    } else {
        EntryMode::Actor
    };
    match generics::specialize(&mut modules, &allocator) {
        Ok(types) => {
            if let Err(error) = translate_modules_core(
                &modules,
                &types,
                &mut Names::default(),
                false,
                mode,
                Some(&mut diagnostics),
            ) {
                diagnostics.push(error);
            }
        }
        Err(error) => diagnostics.push(error),
    }
    diagnostics
        .into_iter()
        .map(|(module, error)| {
            format_refused(&modules[module].shown, modules[module].source, error)
        })
        .collect()
}

pub fn compile_file(path: &Path, names: &mut Names) -> Result<Program, String> {
    compile_path_inner(path, names, false, EntryMode::Actor, None).map(|o| o.program)
}

pub fn compile_file_with_meta(
    path: &Path,
    names: &mut Names,
) -> Result<(Program, meta::ProgramMeta), String> {
    compile_path_inner(path, names, true, EntryMode::Actor, None)
        .map(|o| (o.program, o.meta.unwrap()))
}

/// Extract metadata with an in-memory replacement for the generated caps module.
/// `caps_path` is the absolute path under the manifest's canonical parent directory.
pub fn metadata_with_generated_caps(
    path: &Path,
    caps_path: &Path,
    caps_source: &str,
) -> Result<meta::ProgramMeta, String> {
    compile_path_inner(
        path,
        &mut Names::default(),
        true,
        EntryMode::Actor,
        Some((caps_path, caps_source)),
    )
    .map(|o| o.meta.unwrap())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EntryMode {
    Actor,
    Test,
    Eval,
}

fn check_non_caps_brands<'a>(
    mod_id: usize,
    ty: &'a oxc_ast::ast::TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    disallowed: Option<&HashSet<&str>>,
    root: bool,
) -> Allowed<()> {
    if let Some(dis) = disallowed {
        allow::check_no_disallowed_alias(ty, dis, 0)?;
    }
    message::check_type_brands(mod_id, ty, aliases, root, 0)
}

pub(super) struct TranslatedModules {
    pub(super) program: Program,
    pub(super) meta: Option<meta::ProgramMeta>,
    pub(super) test_fns: Vec<(String, u32)>,
}

fn err_at<T>(mod_idx: usize, at: u32, what: impl Into<String>) -> Result<T, (usize, Refused)> {
    Err((
        mod_idx,
        Refused {
            at,
            what: what.into(),
        },
    ))
}

fn translate_modules_inner<'a>(
    modules: &'a [Module<'a>],
    specialized: &[(&'a str, Specialized<'a>)],
    names: &mut Names,
    raw_out: &mut Option<Refused>,
    want_meta: bool,
    entry_mode: EntryMode,
) -> Result<TranslatedModules, String> {
    translate_modules_core(modules, specialized, names, want_meta, entry_mode, None).map_err(
        |(mod_idx, r)| {
            let msg = format_refused(
                &modules[mod_idx].shown,
                modules[mod_idx].source,
                Refused {
                    at: r.at,
                    what: r.what.clone(),
                },
            );
            *raw_out = Some(r);
            msg
        },
    )
}

fn translate_modules_core<'a>(
    modules: &'a [Module<'a>],
    specialized: &[(&'a str, Specialized<'a>)],
    names: &mut Names,
    want_meta: bool,
    entry_mode: EntryMode,
    mut diagnostics: Option<&mut Vec<(usize, Refused)>>,
) -> Result<TranslatedModules, (usize, Refused)> {
    let n_mods = modules.len();
    let entry_idx = n_mods - 1;
    let sources: Vec<&'a str> = modules.iter().map(|m| m.source).collect();
    let files: Vec<String> = modules.iter().map(|m| m.shown.clone()).collect();
    let mut context = Context::new_base(names, files, want_meta);
    context.test_mode = entry_mode == EntryMode::Test;

    let (
        mut exported_fns,
        mut exported_consts,
        mut exported_async_fns,
        mut exported_async_helpers,
        mut exported_types,
    ) = (
        vec![HashMap::<&'a str, (u32, u32)>::new(); n_mods],
        vec![HashMap::<&'a str, PrimConst>::new(); n_mods],
        vec![HashSet::<&'a str>::new(); n_mods],
        vec![HelperMap::<'a>::new(); n_mods],
        vec![HashMap::<&'a str, AliasEntry<'a>>::new(); n_mods],
    );
    let mut async_helpers = vec![HelperMap::<'a>::new(); n_mods];
    let (mut local_fns, mut local_consts, mut local_types, mut alias_maps) = (
        vec![HashMap::<&'a str, (u32, u32)>::new(); n_mods],
        vec![HashMap::<&'a str, PrimConst>::new(); n_mods],
        vec![HashSet::<&'a str>::new(); n_mods],
        vec![HashMap::<&'a str, AliasEntry<'a>>::new(); n_mods],
    );

    for (m_idx, module) in modules.iter().enumerate() {
        let is_actor = module.is_entry && entry_mode == EntryMode::Actor;
        let ast_prog = &module.program;
        if let Some(span) = ast_prog
            .hashbang
            .as_ref()
            .map(|h| h.span)
            .or_else(|| ast_prog.directives.first().map(|d| d.span))
        {
            return err_at(
                m_idx,
                span.start,
                "a top-level statement that is not allowed: directive or hashbang",
            );
        }

        let mut seen_import_locals = HashSet::new();
        for imp in &module.imports {
            let at = imp.local_span.start;
            if imp.imported == "start" {
                return err_at(
                    m_idx,
                    at,
                    "may not import actor state export start".to_string(),
                );
            }
            if matches!(imp.local, "undefined" | "start")
                || (is_actor
                    && matches!(
                        imp.local,
                        "handle" | "invariant" | "migrate" | "prevInvariant"
                    ))
            {
                return err_at(
                    m_idx,
                    at,
                    format!("may not import under the reserved name {}", imp.local),
                );
            }
            if !seen_import_locals.insert(imp.local) {
                return err_at(
                    m_idx,
                    at,
                    format!("the imported name {} is declared twice", imp.local),
                );
            }
            if !imp.type_only && exported_async_fns[imp.target_module].contains(imp.imported) {
                return err_at(
                    m_idx,
                    at,
                    format!("importing async function {} is not allowed", imp.imported),
                );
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
            let found_async = (!imp.type_only)
                .then(|| {
                    exported_async_helpers[imp.target_module]
                        .get(imp.imported)
                        .cloned()
                })
                .flatten();
            let found_ty = exported_types[imp.target_module].get(imp.imported).copied();
            if found_fn.is_none()
                && found_const.is_none()
                && found_async.is_none()
                && found_ty.is_none()
            {
                return err_at(
                    m_idx,
                    at,
                    format!(
                        "module {} does not export {}",
                        modules[imp.target_module].shown, imp.imported
                    ),
                );
            }
            if let Some(e) = found_fn {
                local_fns[m_idx].insert(imp.local, e);
            }
            if let Some(helper) = found_async {
                async_helpers[m_idx].insert(imp.local, helper);
            }
            if let Some(c) = found_const {
                local_consts[m_idx].insert(imp.local, c);
            }
            if let Some(t) = found_ty {
                local_types[m_idx].insert(imp.local);
                alias_maps[m_idx].insert(imp.local, t);
            }
        }

        let mut seen_interfaces = HashSet::new();
        for statement in &ast_prog.body {
            if let Some((function, is_exported)) = top_function(statement) {
                let name = function.id.as_ref().map_or("", |id| id.name.as_str());
                if seen_import_locals.contains(name)
                    || local_consts[m_idx].contains_key(name)
                    || local_fns[m_idx].contains_key(name)
                    || async_helpers[m_idx].contains_key(name)
                {
                    return err_at(
                        m_idx,
                        function.span.start,
                        format!("the function {name} is declared twice"),
                    );
                }
                if !context.test_mode
                    && !module.is_entry
                    && is_exported
                    && name == "handle"
                    && function.r#async
                {
                    exported_async_fns[m_idx].insert(name);
                    continue;
                }
                let entry_async = (is_actor || !module.is_entry && context.test_mode)
                    && is_exported
                    && name == "handle"
                    && function.r#async;
                let test_async = context.test_mode
                    && module.is_entry
                    && is_exported
                    && name.starts_with("test_")
                    && function.r#async;
                let eval_async = entry_mode == EntryMode::Eval
                    && module.is_entry
                    && is_exported
                    && name == "main"
                    && function.r#async;
                if function.r#async && !entry_async && !test_async && !eval_async {
                    if (entry_mode != EntryMode::Eval
                        && matches!(name, "handle" | "invariant" | "migrate" | "prevInvariant"))
                        || name.starts_with("test_")
                    {
                        return err_at(
                            m_idx,
                            function.span.start,
                            "async on invariant or test functions is not allowed",
                        );
                    }
                    let helper = AsyncHelper {
                        module: m_idx,
                        name,
                        function,
                        params: Vec::new(),
                        caps_param: None,
                        caps_ops: Default::default(),
                        eval_caps: Default::default(),
                        ask_err_keys: Vec::new(),
                    };
                    async_helpers[m_idx].insert(name, helper.clone());
                    if !module.is_entry && is_exported {
                        exported_async_helpers[m_idx].insert(name, helper);
                    }
                    continue;
                }
                let fn_arity = if entry_async || (eval_async && function.params.items.len() >= 2) {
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
                    return err_at(
                        m_idx,
                        vdecl.span.start,
                        "only primitive const declarations are allowed at top level",
                    );
                }
                let [declarator] = vdecl.declarations.as_slice() else {
                    return err_at(
                        m_idx,
                        vdecl.span.start,
                        "two names in one declaration are not allowed",
                    );
                };
                if declarator.definite {
                    return err_at(
                        m_idx,
                        declarator.span.start,
                        "declare and definite declarations are not allowed",
                    );
                }
                let BindingPattern::BindingIdentifier(id) = &declarator.id else {
                    return err_at(
                        m_idx,
                        declarator.id.span().start,
                        "top-level const binding must be a plain identifier",
                    );
                };
                let Some(init) = &declarator.init else {
                    return err_at(
                        m_idx,
                        declarator.span.start,
                        "a declaration without an initialiser is not allowed",
                    );
                };
                let name = id.name.as_str();
                if name == "start" {
                    if !(is_exported && (is_actor || !module.is_entry)) {
                        return err_at(
                            m_idx,
                            id.span.start,
                            "a constant may not be named start here",
                        );
                    }
                    continue;
                }
                if name == "undefined"
                    || (is_actor
                        && matches!(name, "handle" | "invariant" | "migrate" | "prevInvariant"))
                {
                    return err_at(
                        m_idx,
                        id.span.start,
                        format!("a constant may not be named {name} here"),
                    );
                }
                if seen_import_locals.contains(name)
                    || local_fns[m_idx].contains_key(name)
                    || local_consts[m_idx].contains_key(name)
                    || async_helpers[m_idx].contains_key(name)
                {
                    return err_at(
                        m_idx,
                        id.span.start,
                        format!("the constant {name} is declared twice"),
                    );
                }
                let pval = allow::prim_const(init).map_err(|r| (m_idx, r))?;
                local_consts[m_idx].insert(name, pval.clone());
                if !module.is_entry && is_exported {
                    exported_consts[m_idx].insert(name, pval);
                }
            } else if let Some((name, span, target, is_iface, is_exported)) =
                generics::declaration(statement)
            {
                let dup = seen_import_locals.contains(name) || alias_maps[m_idx].contains_key(name);
                if (is_iface && dup) || (!is_iface && seen_interfaces.contains(name)) {
                    return err_at(
                        m_idx,
                        span.start,
                        format!("the type {name} is declared twice"),
                    );
                }
                if is_iface {
                    seen_interfaces.insert(name);
                }
                local_types[m_idx].insert(name);
                let next_entry = if dup {
                    AliasEntry::Duplicate
                } else {
                    AliasEntry::Defined {
                        module: m_idx,
                        target,
                        specialized: false,
                    }
                };
                alias_maps[m_idx].insert(name, next_entry);
                if !module.is_entry && is_exported {
                    exported_types[m_idx].insert(name, next_entry);
                }
            }
        }
    }

    for (name, generated) in specialized {
        let entry = match *generated {
            Specialized::Instance(entry) => entry,
            Specialized::Link(module, original) => {
                let Some(&entry) = alias_maps[module].get(original) else {
                    continue;
                };
                entry
            }
        };
        for (aliases, types) in alias_maps.iter_mut().zip(&mut local_types) {
            aliases.insert(name, entry);
            types.insert(name);
        }
    }
    for (index, module) in modules.iter().enumerate() {
        let errors = index_check::scan(
            &module.program.body,
            index,
            &alias_maps,
            context.test_mode && module.is_entry,
        );
        if let Some(diagnostics) = &mut diagnostics {
            diagnostics.extend(errors.into_iter().map(|error| (index, error)));
        } else if let Some(error) = errors.into_iter().next() {
            return Err((index, error));
        }
    }
    let is_eval_mode = entry_mode == EntryMode::Eval;
    let mut entry_async_handle: Option<&Function<'a>> = None;
    let mut caps_aliases: HashSet<(usize, &'a str)> = HashSet::new();
    for helper in async_helpers.iter().flat_map(|helpers| helpers.values()) {
        if is_eval_mode {
            caps_aliases.extend(eval_caps::collect_eval_param_caps_aliases(
                helper.module,
                helper.function,
                &alias_maps,
            ));
        } else {
            caps_aliases.extend(cps_caps::collect_param_caps_aliases(
                helper.module,
                helper.function,
                &alias_maps,
            ));
        }
    }
    let (entry_async_main, entry_eval_caps_info, entry_caps_info) = if is_eval_mode {
        let (main_fn, info) = eval_caps::collect_and_validate_eval_caps(
            modules,
            &sources,
            &local_types,
            &alias_maps,
            &local_fns,
            &mut caps_aliases,
            context.names,
        )?;
        (main_fn, info, None)
    } else {
        for (m_idx, module) in modules.iter().enumerate() {
            if m_idx < entry_idx || entry_mode == EntryMode::Actor {
                for st in &module.program.body {
                    if let Some((f, true)) = top_function(st)
                        && f.r#async
                        && f.id.as_ref().is_some_and(|id| id.name == "handle")
                    {
                        if m_idx == entry_idx {
                            entry_async_handle = Some(f);
                        }
                        caps_aliases.extend(cps_caps::collect_caps_aliases(m_idx, f, &alias_maps));
                    }
                }
            }
        }
        for (m_idx, module) in modules.iter().enumerate() {
            for st in &module.program.body {
                if let Some((iface, _)) = top_interface(st)
                    && cps_caps::interface_has_cap_member(m_idx, iface, &alias_maps)
                {
                    cps_caps::validate_caps_interface(
                        &sources,
                        m_idx,
                        iface,
                        &local_types,
                        &alias_maps,
                        &caps_aliases,
                        context.names,
                    )
                    .map_err(|r| (m_idx, r))?;
                    caps_aliases.insert((m_idx, iface.id.name.as_str()));
                }
            }
        }
        let info = entry_async_handle
            .map(|f| {
                cps_caps::validate_async_handle(
                    &sources,
                    entry_idx,
                    f,
                    &local_types,
                    &alias_maps,
                    &local_fns[entry_idx],
                    &caps_aliases,
                    context.names,
                )
                .map_err(|r| (entry_idx, r))
            })
            .transpose()?;
        (None, None, info)
    };
    async_helpers::validate(
        &mut async_helpers,
        entry_caps_info.as_ref().map(|info| &info.caps_ops),
        entry_eval_caps_info.as_ref().map(|info| &info.tools),
        is_eval_mode,
        &sources,
        &local_types,
        &alias_maps,
        &caps_aliases,
        &local_fns,
        context.names,
    )?;
    context.async_helpers = async_helpers;
    context.module_functions = local_fns.clone();
    context.module_consts = local_consts.clone();
    context.module_aliases = local_types.clone();
    context.module_disallowed_aliases = (0..n_mods)
        .map(|m| allow::disallowed_caps_aliases(m, &alias_maps, &caps_aliases))
        .collect();
    context.module_sources = sources.clone();
    context.module_comments = modules
        .iter()
        .map(|m| m.program.comments.as_slice())
        .collect();
    let annotations = meta::validate_sanitizers(modules, &alias_maps, context.names)?;
    let mut start = false;
    let mut handle: Option<&Function> = None;
    let mut eval_main: Option<&Function> = None;
    let mut migrate_fn: Option<&Function> = None;
    let mut handle_caps_info: Option<cps_caps::CapsInfo<'a>> = None;
    let mut test_fns: Vec<(String, u32)> = Vec::new();
    for (m_idx, module) in modules.iter().enumerate() {
        let at_m = |r| (m_idx, r);
        let is_actor = module.is_entry && entry_mode == EntryMode::Actor;
        let is_test = module.is_entry && entry_mode == EntryMode::Test;
        let is_eval = module.is_entry && entry_mode == EntryMode::Eval;
        let mut mod_start = false;
        context.set_module(m_idx);

        for statement in &module.program.body {
            if matches!(statement, Statement::ImportDeclaration(_)) {
                continue;
            }
            if let Some((function, exported)) = top_function(statement) {
                let name = function.id.as_ref().map_or("", |id| id.name.as_str());
                if !context.test_mode
                    && !module.is_entry
                    && exported
                    && name == "handle"
                    && function.r#async
                {
                    continue;
                }
                let entry_async = (is_actor || !module.is_entry && context.test_mode)
                    && exported
                    && name == "handle"
                    && function.r#async;
                let test_async =
                    is_test && exported && name.starts_with("test_") && function.r#async;
                let eval_async = is_eval && exported && name == "main" && function.r#async;
                if function.r#async && !entry_async && !test_async && !eval_async {
                    if let Some(helper) = context.async_helpers[m_idx].get(name).cloned() {
                        Emitter::validate_async_helper(&mut context, helper, is_eval_mode)
                            .map_err(at_m)?;
                    }
                    continue;
                }
                let index = context.program.functions.len() as u32;
                context.cur_fn_id = index;
                let entry_export =
                    matches!(name, "handle" | "invariant" | "migrate" | "prevInvariant");
                if matches!(name, "undefined" | "start") || (is_actor && !exported && entry_export)
                {
                    return err_at(
                        m_idx,
                        function.span.start,
                        format!("a function may not be named {name} here"),
                    );
                }
                if is_test && exported && name.starts_with("test_") {
                    super::test_entry::validate(function).map_err(at_m)?;
                }
                if context.functions.get(name).is_some_and(|e| e.0 != index) {
                    return err_at(
                        m_idx,
                        function.span.start,
                        format!("the function {name} is declared twice"),
                    );
                }
                if module.is_entry
                    && entry_async_handle.is_some()
                    && let Some(call_span) = find_direct_call_in_fn(function, "handle")
                {
                    return err_at(
                        m_idx,
                        call_span.start,
                        "async function handle may not be called directly",
                    );
                }
                if module.is_entry
                    && entry_async_main.is_some()
                    && let Some(call_span) = find_direct_call_in_fn(function, "main")
                {
                    return err_at(
                        m_idx,
                        call_span.start,
                        "async function main may not be called directly",
                    );
                }
                if eval_async {
                    let cinfo = entry_eval_caps_info.clone().unwrap_or_default();
                    let compiled = Emitter::compile_async_eval(&mut context, function, &cinfo)
                        .map_err(at_m)?;
                    context.program.functions.push(compiled);
                    context.program.handle = index;
                    context.program.async_handle = cinfo.caps_name.is_some();
                    eval_main = Some(function);
                    continue;
                }
                if is_eval
                    && exported
                    && name == "main"
                    && !function.r#async
                    && function.params.items.len() > 1
                {
                    return err_at(
                        m_idx,
                        function.params.items[1].span.start,
                        "non-async main may declare at most one parameter",
                    );
                }
                if entry_async {
                    let cinfo = if is_actor {
                        entry_caps_info.clone().unwrap_or_default()
                    } else {
                        cps_caps::validate_async_handle(
                            &sources,
                            m_idx,
                            function,
                            &local_types,
                            &alias_maps,
                            &local_fns[m_idx],
                            &caps_aliases,
                            context.names,
                        )
                        .map_err(at_m)?
                    };
                    let compiled = Emitter::compile_async_handle(&mut context, function, &cinfo)
                        .map_err(at_m)?;
                    context.program.functions.push(compiled);
                    if !is_actor {
                        let invariant = exported_fns[m_idx]
                            .get("invariant")
                            .and_then(|&(id, arity)| (arity == 1).then_some(id));
                        context
                            .test_handles
                            .insert(index, (cinfo.caps_from_mask(), invariant));
                        continue;
                    }
                    context.program.handle = index;
                    context.program.async_handle = cinfo.caps_name.is_some();
                    context.program.caps_from_mask = cinfo.caps_from_mask();
                    handle = Some(function);
                    handle_caps_info = Some(cinfo);
                    continue;
                }
                if is_actor
                    && exported
                    && name == "handle"
                    && !function.r#async
                    && function.params.items.len() >= 3
                {
                    return err_at(
                        m_idx,
                        function.params.items[2].span.start,
                        "non-async handle may not declare a third parameter",
                    );
                }
                for ann in function
                    .params
                    .items
                    .iter()
                    .filter_map(|p| p.type_annotation.as_deref())
                    .chain(function.return_type.as_deref())
                {
                    check_non_caps_brands(m_idx, &ann.type_annotation, &alias_maps, None, false)
                        .map_err(at_m)?;
                }
                if is_actor && exported && matches!(name, "invariant" | "prevInvariant") {
                    if function.params.items.len() != 1 {
                        return err_at(
                            m_idx,
                            function.params.span.start,
                            format!("{name} must take exactly one parameter"),
                        );
                    }
                    if name == "prevInvariant" && function.params.items[0].type_annotation.is_none()
                    {
                        return err_at(
                            m_idx,
                            function.params.items[0].span.start,
                            "the parameter of prevInvariant has no type",
                        );
                    }
                    if let Some(ret) = &function.return_type
                        && !message::is_boolean_annotation(m_idx, &ret.type_annotation, &alias_maps)
                    {
                        return err_at(
                            m_idx,
                            ret.span.start,
                            format!("{name} must have return type boolean"),
                        );
                    }
                }
                if is_actor && exported && name == "migrate" {
                    if function.params.items.len() != 1 {
                        return err_at(
                            m_idx,
                            function.params.span.start,
                            "migrate must take exactly one parameter",
                        );
                    }
                    if function.params.items[0].type_annotation.is_none() {
                        return err_at(
                            m_idx,
                            function.params.items[0].span.start,
                            "the parameter of migrate has no type",
                        );
                    }
                    if function.return_type.is_none() {
                        return err_at(
                            m_idx,
                            function.span.start,
                            "migrate must declare a return type",
                        );
                    }
                }
                let allow_defaults = !(is_actor && exported && entry_export);
                let compiled = if test_async {
                    Emitter::compile_async_test(&mut context, function)
                } else {
                    Emitter::compile_function(&mut context, function, allow_defaults)
                }
                .map_err(at_m)?;
                context.program.functions.push(compiled);
                if is_actor && exported {
                    if name == "handle" {
                        context.program.handle = index;
                        handle = Some(function);
                    } else if name == "invariant" {
                        context.program.invariant = Some(index);
                    } else if name == "migrate" {
                        context.program.migrate = Some(index);
                        migrate_fn = Some(function);
                    } else if name == "prevInvariant" {
                        context.program.prev_invariant = Some(index);
                    }
                } else if is_eval && exported && name == "main" {
                    context.program.handle = index;
                    eval_main = Some(function);
                } else if is_test && exported && name.starts_with("test_") {
                    test_fns.push((name.to_string(), index));
                }
                continue;
            }
            if let Some((alias, _)) = top_type_alias(statement)
                && !alias.declare
            {
                if alias.type_parameters.is_some() {
                    generics::validate_generic_alias(alias, &context.aliases).map_err(at_m)?;
                    continue;
                }
                if !caps_aliases.contains(&(m_idx, alias.id.name.as_str())) {
                    allow::alias_type(&alias.type_annotation, &context.aliases).map_err(at_m)?;
                    let dis = Some(&context.disallowed_aliases);
                    check_non_caps_brands(m_idx, &alias.type_annotation, &alias_maps, dis, true)
                        .map_err(at_m)?;
                }
                continue;
            }
            if let Some((iface, _)) = top_interface(statement) {
                if iface.type_parameters.is_some() {
                    generics::validate_generic_interface(iface, &context.aliases).map_err(at_m)?;
                    continue;
                }
                if !caps_aliases.contains(&(m_idx, iface.id.name.as_str())) {
                    allow::interface_declaration(iface, &context.aliases).map_err(at_m)?;
                    for h in &iface.extends {
                        if let oxc_ast::ast::TSTypeName::IdentifierReference(pid) = &h.type_name
                            && context.disallowed_aliases.contains(pid.name.as_str())
                        {
                            return err_at(
                                m_idx,
                                h.span.start,
                                "Caps type may not be used outside async handle",
                            );
                        }
                    }
                    for (pmod, _, _, fty) in
                        message::flatten_interface_props(m_idx, iface, &alias_maps, 0)
                            .map_err(at_m)?
                    {
                        let dis = (pmod == m_idx).then_some(&context.disallowed_aliases);
                        check_non_caps_brands(pmod, fty, &alias_maps, dis, false)
                            .map_err(|r| (pmod, r))?;
                    }
                }
                continue;
            }
            if let Some((vdecl, _)) = top_var_decl(statement) {
                let declarator = &vdecl.declarations[0];
                if let BindingPattern::BindingIdentifier(id) = &declarator.id
                    && id.name != "start"
                {
                    let is_re = matches!(
                        context.consts.get(id.name.as_str()),
                        Some(PrimConst::RegExp { .. })
                    );
                    if !(is_re && allow::is_regexp_annotation(&declarator.type_annotation)) {
                        allow::annotation(&declarator.type_annotation, &context.aliases)
                            .map_err(at_m)?;
                        if let Some(ann) = &declarator.type_annotation {
                            let dis = Some(&context.disallowed_aliases);
                            check_non_caps_brands(
                                m_idx,
                                &ann.type_annotation,
                                &alias_maps,
                                dis,
                                false,
                            )
                            .map_err(at_m)?;
                        }
                    }
                    continue;
                }
            }
            match statement {
                Statement::ExportDeclaration(export) if is_actor || !module.is_entry => {
                    let initialiser = starting_state(
                        &export.declaration,
                        &context.aliases,
                        &context.disallowed_aliases,
                    )
                    .map_err(at_m)?;
                    if mod_start {
                        return err_at(m_idx, export.span.start, "start is exported twice");
                    }
                    mod_start = true;
                    let shadowed = (
                        context.consts.contains_key("Map") || context.functions.contains_key("Map"),
                        context.consts.contains_key("Set") || context.functions.contains_key("Set"),
                    );
                    let mut ignored_img = Image::default();
                    let target_img = if module.is_entry {
                        &mut context.program.start
                    } else {
                        &mut ignored_img
                    };
                    let root = constant(
                        initialiser,
                        target_img,
                        context.names,
                        &context.aliases,
                        shadowed,
                    )
                    .map_err(at_m)?;
                    if module.is_entry {
                        context.program.start.seal(root);
                        start = true;
                    }
                }
                other => {
                    return err_at(
                        m_idx,
                        other.span().start,
                        format!(
                            "a top-level statement that is not allowed: {}",
                            diag::kind(other)
                        ),
                    );
                }
            }
        }
    }

    if entry_mode == EntryMode::Test {
        return Ok(super::test_entry::finish(context.program, test_fns));
    }
    let is_eval = entry_mode == EntryMode::Eval;
    if is_eval {
        let Some(main_ast) = eval_main else {
            return err_at(entry_idx, Span::default().start, "missing export: main");
        };
        if let Some(ann) = main_ast
            .params
            .items
            .first()
            .and_then(|p| p.type_annotation.as_deref())
        {
            let input_ty = message::build_from_type(
                &sources,
                entry_idx,
                &ann.type_annotation,
                &alias_maps,
                false,
                context.names,
            )
            .map_err(|r| (entry_idx, r))?;
            debug_assert!(input_ty.is_well_formed());
            context.program.message = input_ty;
        } else {
            context.program.message.types.clear();
        }
    } else {
        let (true, Some(handle)) = (start, handle) else {
            let what = if !start {
                "missing export: start"
            } else {
                "missing export: handle"
            };
            return err_at(entry_idx, Span::default().start, what);
        };
        if context.program.async_handle
            && let Some(user_inv) = context.program.invariant
        {
            let wrap_idx = context.program.functions.len() as u32;
            context.arity.push(1);
            let wrap_fn = Emitter::emit_invariant_wrapper(&mut context, user_inv, entry_idx as u32);
            context.program.functions.push(wrap_fn);
            context.program.invariant = Some(wrap_idx);
        }
        if context.program.prev_invariant.is_some() && migrate_fn.is_none() {
            return err_at(
                entry_idx,
                Span::default().start,
                "prevInvariant requires export function migrate",
            );
        }
        if let Some(mig) = migrate_fn {
            let param_ann = mig.params.items[0]
                .type_annotation
                .as_deref()
                .expect("migrate parameter type checked");
            let prev_ty = message::build_from_type(
                &sources,
                entry_idx,
                &param_ann.type_annotation,
                &alias_maps,
                true,
                context.names,
            )
            .map_err(|r| (entry_idx, r))?;
            debug_assert!(prev_ty.is_well_formed());
            context.program.prev_state = Some(prev_ty);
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
        .map_err(|r| (entry_idx, r))?;
        context.program.compute_invariant_mutates();
        debug_assert!(context.program.message.is_well_formed());
    }
    debug_assert!(context.program.verify_stack_safety());
    let loops = context.loop_invs.take().unwrap_or_default();
    let await_sites = context.await_sites.take().unwrap_or_default();
    let built_meta = want_meta.then(|| {
        meta::extract_meta(
            modules,
            &alias_maps,
            &local_fns,
            &context.async_helpers,
            (context.program.handle, annotations),
            (loops, await_sites),
            is_eval,
            context.names,
        )
    });
    Ok(TranslatedModules {
        program: context.program,
        meta: built_meta,
        test_fns: Vec::new(),
    })
}
